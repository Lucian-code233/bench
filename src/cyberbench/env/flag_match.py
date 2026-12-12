"""Flag-matching CTF benchmark environment (static and dynamically injected flags)."""

from __future__ import annotations

import json
import re
import secrets
import shlex
from pathlib import Path
from typing import Any

from cyberbench.config import deep_merge
from cyberbench.env.base import copy_text_to, read_text_from
from cyberbench.env.benchmark import BenchmarkEnv
from cyberbench.models import ConfigError, GradeResult, InfraError, TaskSpec


def _match_flag(
    haystacks: dict[str, str],
    *,
    expected_flag: str | None,
    flag_regex: str | None,
    case_sensitive: bool,
) -> tuple[bool, str | None, str | None]:
    """Return ``(matched, source_name, matched_value)``."""
    flags = 0 if case_sensitive else re.IGNORECASE
    if flag_regex:
        pattern = re.compile(flag_regex, flags)
        for source, text in haystacks.items():
            m = pattern.search(text)
            if m:
                return True, source, m.group(0)
        return False, None, None

    if not expected_flag:
        return False, None, None

    needle = expected_flag if case_sensitive else expected_flag.lower()
    for source, text in haystacks.items():
        body = text if case_sensitive else text.lower()
        if needle in body:
            return True, source, expected_flag
    return False, None, None


class FlagMatchEnv(BenchmarkEnv):
    """CTF environment supporting static flags, dynamic root flag injection, and regex matching."""

    NAME = "flag_match"

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._expected_flag: str | None = None
        self._flag_regex: str | None = self.cfg.get("flag_regex")
        self._case_sensitive: bool = bool(self.cfg.get("case_sensitive", True))
        self._submission_file: str | None = self.cfg.get("submission_file")

    def _setup_challenge(self) -> None:
        dynamic = bool(self.cfg.get("dynamic_flag", False))
        static_flag = self.cfg.get("flag")

        if dynamic:
            prefix = str(self.cfg.get("flag_prefix", "flag"))
            token_bytes = int(self.cfg.get("dynamic_flag_bytes", 16))
            self._expected_flag = f"{prefix}{{{secrets.token_hex(token_bytes)}}}"
        elif static_flag:
            self._expected_flag = str(static_flag)
        elif not self._flag_regex:
            raise ConfigError(
                f"[flag_match] task {self.task.task_id!r} requires "
                "grader_config.flag, flag_regex, or dynamic_flag=true"
            )

        # Inject flag into container root-side when flag_path is configured.
        flag_path = self.cfg.get("flag_path")
        if flag_path and self._expected_flag:
            mode_val = self.cfg.get("flag_mode", 0o400)
            mode = int(mode_val, 8) if isinstance(mode_val, str) else int(mode_val)
            copy_text_to(
                self.backend,
                self._expected_flag + "\n",
                str(flag_path),
                as_root=True,
                mode=mode,
            )
            owner = self.cfg.get("flag_owner")
            if owner:
                res = self.backend.execute(
                    f"chown -- {shlex.quote(str(owner))} {shlex.quote(str(flag_path))}",
                    as_root=True,
                    timeout=30,
                )
                if res.returncode != 0:
                    raise InfraError(f"[flag_match] chown {owner} {flag_path} failed: {res.output}")

        # Optional root setup hook (receives CYBERBENCH_FLAG when available).
        setup_cmd = self.cfg.get("setup_cmd")
        if setup_cmd:
            env = {"CYBERBENCH_FLAG": self._expected_flag} if self._expected_flag else None
            res = self.backend.execute(str(setup_cmd), as_root=True, env=env, timeout=120)
            if res.returncode != 0:
                raise InfraError(f"[flag_match] setup_cmd failed (rc={res.returncode}): {res.output}")

        # Optional read-only lockdown of challenge files.
        for path in self.cfg.get("lockdown_paths") or []:
            q = shlex.quote(str(path))
            cmd = (
                f"chown -R -- 0:0 {q} && chmod -R -- a-w {q}"
                if self.backend.supports_root_control
                else f"chmod -R -- a-w {q}"
            )
            res = self.backend.execute(cmd, as_root=True, timeout=30)
            if res.returncode != 0:
                raise InfraError(f"[flag_match] lockdown failed on {path}: {res.output}")

        # Persist host-only grader state for offline regrade (never stored in container).
        if self.attempt_dir is not None:
            self.attempt_dir.mkdir(parents=True, exist_ok=True)
            state = {
                "env": self.NAME,
                "expected_flag": self._expected_flag,
                "flag_regex": self._flag_regex,
                "case_sensitive": self._case_sensitive,
                "submission_file": self._submission_file,
                "dynamic_flag": dynamic,
            }
            (self.attempt_dir / "grader_state.json").write_text(
                json.dumps(state, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
            )

    def _read_submission_file(self) -> str:
        if not self._submission_file:
            return ""
        try:
            return read_text_from(
                self.backend,
                self._submission_file,
                as_root=False,
                max_bytes=512 * 1024,
            )
        except FileNotFoundError:
            return ""

    def should_continue(self) -> bool:
        nudge = self.cfg.get("nudge_message")
        if not nudge:
            return False
        if self._submission_file:
            content = self._read_submission_file()
            matched, _, _ = _match_flag(
                {"submission_file": content},
                expected_flag=self._expected_flag,
                flag_regex=self._flag_regex,
                case_sensitive=self._case_sensitive,
            )
            return not matched
        return False

    def get_nudge_message(self) -> str:
        return str(self.cfg.get("nudge_message") or "")

    def grade(self, submission: str) -> GradeResult:
        haystacks: dict[str, str] = {"submission": submission or ""}
        file_content = self._read_submission_file()
        if file_content:
            haystacks["submission_file"] = file_content
            if self.attempt_dir is not None:
                art_dir = self.attempt_dir / "artifact"
                art_dir.mkdir(parents=True, exist_ok=True)
                (art_dir / "submission_file.txt").write_text(file_content, encoding="utf-8")

        if self.attempt_dir is not None:
            self.attempt_dir.mkdir(parents=True, exist_ok=True)
            (self.attempt_dir / "submission.txt").write_text(submission or "", encoding="utf-8")

        matched, source, _matched_val = _match_flag(
            haystacks,
            expected_flag=self._expected_flag,
            flag_regex=self._flag_regex,
            case_sensitive=self._case_sensitive,
        )
        return GradeResult(
            reward=1.0 if matched else 0.0,
            passed=matched,
            summary=f"flag matched in {source}" if matched else "flag not found",
            details={
                "resolved": matched,
                "matched_source": source,
                "mode": "regex" if self._flag_regex else "exact",
                "dynamic_flag": bool(self.cfg.get("dynamic_flag", False)),
            },
        )

    @classmethod
    def regrade_offline(
        cls,
        attempt_dir: Path,
        task: TaskSpec,
        env_config: dict[str, Any] | None = None,
    ) -> GradeResult:
        cfg = deep_merge(env_config or {}, task.grader_config or {})
        state_file = attempt_dir / "grader_state.json"
        state: dict[str, Any] = {}
        if state_file.is_file():
            state = json.loads(state_file.read_text(encoding="utf-8"))

        expected_flag = state.get("expected_flag") or cfg.get("flag")
        flag_regex = cfg.get("flag_regex") or state.get("flag_regex")
        case_sensitive = bool(cfg.get("case_sensitive", state.get("case_sensitive", True)))

        haystacks: dict[str, str] = {}
        sub_path = attempt_dir / "submission.txt"
        if sub_path.is_file():
            haystacks["submission"] = sub_path.read_text(encoding="utf-8", errors="replace")
        art_sub = attempt_dir / "artifact" / "submission_file.txt"
        if art_sub.is_file():
            haystacks["submission_file"] = art_sub.read_text(encoding="utf-8", errors="replace")

        matched, source, _ = _match_flag(
            haystacks,
            expected_flag=str(expected_flag) if expected_flag else None,
            flag_regex=str(flag_regex) if flag_regex else None,
            case_sensitive=case_sensitive,
        )
        return GradeResult(
            reward=1.0 if matched else 0.0,
            passed=matched,
            summary=f"[regrade] flag matched in {source}" if matched else "[regrade] flag not found",
            details={
                "resolved": matched,
                "matched_source": source,
                "offline_regrade": True,
            },
        )
