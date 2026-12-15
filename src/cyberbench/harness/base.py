"""Shared blackbox harness adapter lifecycle.

Every supported CLI harness (claude-code, codex, opencode, pi) subclasses
:class:`HarnessAdapter` and implements only:
- ``_stage_files()`` — write harness-specific config files into the container
- ``_harness_env()`` — per-harness environment variables
- ``_command_parts(prompt)`` — CLI invocation flags
- ``_parse_result(rc, events)`` — parse output events into ``(text, status, fallback_usage)``

The base class owns:
- Credential isolation (container receives only the ephemeral Relay token when Relay is on)
- Secret-safe ``.env`` (0600) + ``.run.sh`` staging (no keys in argv)
- Root-private or exec-user ``supervisor.py`` invocation and budget/turn validation
- Nudge continuation loop (``should_continue`` / ``get_nudge_message``)
- Secret-excluding artifact collection to host ``attempt_dir``
"""

from __future__ import annotations

import json
import logging
import shlex
import sys
import time
import uuid
from abc import ABC, abstractmethod
from collections.abc import Callable
from pathlib import Path
from typing import Any

from cyberbench.config import HarnessConfig
from cyberbench.env.base import ContainerBackend, copy_text_to, read_text_from
from cyberbench.harness import supervisor as supervisor_mod
from cyberbench.models import (
    ApiProtocol,
    ConfigError,
    HarnessContext,
    HarnessRunResult,
    InfraError,
    NudgeEvent,
    RunStatus,
    UsageStats,
)
from cyberbench.redaction import SecretRegistry, is_sensitive_key
from cyberbench.relay.server import RegisteredRoute

logger = logging.getLogger("cyberbench.harness")

_SECRET_BASENAMES = frozenset({"auth.json", ".env"})


class HarnessAdapter(ABC):
    """Unified lifecycle for external blackbox coding/security CLI harnesses."""

    NAME: str = ""
    EXECUTABLE: str = ""
    SUPPORTED_APIS: tuple[ApiProtocol, ...] = (ApiProtocol.ANTHROPIC,)
    SPLIT_STDERR: bool = False
    STDOUT_JSON_BRIDGE: bool = False

    def __init__(
        self,
        config: HarnessConfig,
        backend: ContainerBackend,
        *,
        relay_route: RegisteredRoute | None = None,
        registry: SecretRegistry | None = None,
        supervisor_mode: str = "auto",
        attempt_dir: Path | None = None,
        cwd: str | None = None,
        context: HarnessContext | None = None,
    ) -> None:
        self.config = config
        self.backend = backend
        self.relay_route = relay_route
        self.registry = registry or SecretRegistry()
        self.supervisor_mode = supervisor_mode
        self.attempt_dir = attempt_dir
        self._cwd = cwd or backend.workdir
        self.context = context or HarnessContext()

        self._api = config.gateway.effective_protocol(config.model)
        if self._api not in self.SUPPORTED_APIS:
            supported = ", ".join(p.value for p in self.SUPPORTED_APIS)
            raise ConfigError(
                f"[{self.NAME}] api_protocol={self._api.value!r} is not supported; supported: {supported}"
            )

        self._staged = False
        self._control_dir: str | None = None
        self._use_root_control = False
        self._invocations = 0
        self._total_turns = 0
        self._session_id: str | None = None
        self._last_report: dict[str, Any] = {}
        self._fallback_usage = UsageStats()
        self.query_rewrites: list[dict[str, Any]] = []

    # ------------------------------------------------------------------
    # Gateway & credential helpers
    # ------------------------------------------------------------------

    def _gateway_base_url(self, *, v1: bool) -> str:
        if self.relay_route is not None:
            return self.relay_route.container_base_url(v1=v1)
        root = self.config.gateway.normalized_root_url()
        return f"{root}/v1" if v1 else root

    def _container_api_key(self) -> str:
        """Return the credential placed inside the container.

        When the host Relay is active, only the ephemeral per-rollout token enters
        the container — the real upstream API key never leaves the host.
        """
        if self.relay_route is not None:
            return self.relay_route.token
        return self.config.gateway.resolve_api_key(self.registry)

    # ------------------------------------------------------------------
    # Standard container paths
    # ------------------------------------------------------------------

    @property
    def _temp_root(self) -> str:
        return str(getattr(self.backend, "temp_root", "/tmp")).rstrip("/")

    @property
    def _logs_dir(self) -> str:
        return f"{self._temp_root}/cb-{self.NAME}-logs"

    @property
    def _instruction_file(self) -> str:
        return f"{self._temp_root}/cb-{self.NAME}-instruction.txt"

    @property
    def _output_file(self) -> str:
        return f"{self._logs_dir}/{self.NAME}.stdout.log"

    @property
    def _stderr_file(self) -> str:
        return f"{self._logs_dir}/{self.NAME}.stderr.log"

    @property
    def _events_bridge_file(self) -> str:
        return f"{self._logs_dir}/{self.NAME}.events.jsonl"

    @property
    def _env_file(self) -> str:
        return f"{self._logs_dir}/{self.NAME}.env"

    @property
    def _run_script(self) -> str:
        return f"{self._logs_dir}/{self.NAME}.run.sh"

    def _transcript_root(self) -> str:
        return f"{self._logs_dir}/sessions"

    def _db_path(self) -> str | None:
        return None

    def _idle_files(self) -> list[str]:
        files = [self._output_file]
        if self.SPLIT_STDERR:
            files.append(self._stderr_file)
        if self.STDOUT_JSON_BRIDGE:
            files.append(self._events_bridge_file)
        return files

    def _session_artifacts(self) -> list[tuple[str, str]]:
        """List of ``(container_path, relative_host_name)`` to archive after run."""
        return [(self._transcript_root(), f"{self.NAME}-sessions")]

    def _path_prefix(self) -> str:
        entries: list[str] = [p.rstrip("/") for p in self.context.path_prepend if p]
        if not self.config.mount.skip_mount:
            raw_dir = (
                self.config.mount.host_dir
                if getattr(self.backend, "is_local", False)
                else self.config.mount.container_dir
            )
            if raw_dir:
                base_dir = raw_dir.rstrip("/")
                entries.extend([f"{base_dir}/bin", base_dir])
        return ":".join(entries)

    def _copy_skill_dir(self, host_skill_path: str, dest_parent: str) -> str:
        """Copy one host skill directory (or standalone ``.md`` file) into ``<dest_parent>/<skill_name>``."""
        src = Path(host_skill_path).expanduser().resolve()
        if not src.exists():
            raise InfraError(f"[{self.NAME}] skill path not found: {src}")
        if src.is_file() and src.suffix.lower() == ".md":
            if src.name.upper() == "SKILL.MD":
                skill_name = src.parent.name or "skill"
                dest_dir = f"{dest_parent.rstrip('/')}/{skill_name}"
                self.backend.copy_to(src, f"{dest_dir}/SKILL.md", as_root=False, timeout=60)
                refs = src.parent / "references"
                if refs.is_dir():
                    self.backend.copy_to(refs, f"{dest_dir}/references", as_root=False, timeout=60)
                return dest_dir
            skill_name = src.stem or "skill"
            dest_dir = f"{dest_parent.rstrip('/')}/{skill_name}"
            self.backend.copy_to(src, f"{dest_dir}/SKILL.md", as_root=False, timeout=60)
            return dest_dir
        dest = f"{dest_parent.rstrip('/')}/{src.name}"
        self.backend.copy_to(src, dest, as_root=False, timeout=60)
        return dest

    # ------------------------------------------------------------------
    # Subclass hooks
    # ------------------------------------------------------------------

    def _preprocess_prompt(self, prompt: str) -> str:
        return prompt

    def _stage_files(self) -> None:
        """Write harness-specific configuration files into the container."""

    def _harness_env(self) -> dict[str, str]:
        return {}

    @abstractmethod
    def _command_parts(self, prompt: str) -> list[str]:
        """Return CLI argv tokens (already shell-safe or plain words)."""

    @abstractmethod
    def _parse_result(
        self, rc: int, events: list[dict[str, Any]], raw_text: str
    ) -> tuple[str, RunStatus, UsageStats]:
        """Parse harness stdout events into ``(final_text, status, usage_delta)``."""

    # ------------------------------------------------------------------
    # Staging & supervised execution
    # ------------------------------------------------------------------

    def _ensure_staged(self) -> None:
        if self._staged:
            return
        mkdir_targets = [self._logs_dir, self._transcript_root()]
        res = self.backend.execute(
            "mkdir -p -- " + " ".join(shlex.quote(p) for p in mkdir_targets),
            as_root=False,
            timeout=30,
        )
        if res.returncode != 0:
            raise InfraError(f"[{self.NAME}] failed creating log directories: {res.output}")

        merged_env = dict(self._harness_env())
        for k, v in self.context.extra_env.items():
            merged_env[k] = str(v)
            if is_sensitive_key(k):
                self.registry.register(str(v))
        merged_env.update(self.config.options.extra_env)

        # Ensure Relay & host-side lab servers bypass any proxy configured for vendor CLIs.
        no_proxy_items: list[str] = ["127.0.0.1", "localhost", "host.docker.internal"]
        no_proxy_items.extend(self.context.no_proxy_hosts)
        existing_np = merged_env.get("NO_PROXY") or merged_env.get("no_proxy") or ""
        for item in existing_np.split(","):
            s = item.strip()
            if s and s not in no_proxy_items:
                no_proxy_items.append(s)
        dedup_np = ",".join(dict.fromkeys(h.strip() for h in no_proxy_items if h and h.strip()))
        merged_env["NO_PROXY"] = dedup_np
        merged_env["no_proxy"] = dedup_np

        env_lines = [f"export {k}={shlex.quote(str(v))}" for k, v in sorted(merged_env.items())]
        copy_text_to(self.backend, "\n".join(env_lines) + "\n", self._env_file, as_root=False, mode=0o600)
        self._stage_files()
        self._staged = True

    def _ensure_control_dir(self) -> tuple[str, bool]:
        if self._control_dir is not None:
            return self._control_dir, self._use_root_control

        exec_user = self.backend.exec_user
        non_root_agent = bool(exec_user and exec_user not in ("0", "root"))
        want_root = self.supervisor_mode == "root_control" or (
            self.supervisor_mode == "auto" and self.backend.supports_root_control and non_root_agent
        )
        if want_root:
            if not self.backend.supports_root_control:
                raise InfraError("supervisor_mode=root_control requested but backend lacks root control")
            cdir = f"/run/cb-control/{self.NAME}-{uuid.uuid4().hex[:10]}"
            res = self.backend.execute(
                f"mkdir -p -- {shlex.quote(cdir)} "
                f"&& chown -- 0:0 {shlex.quote(cdir)} "
                f"&& chmod -- 0700 {shlex.quote(cdir)}",
                as_root=True,
                timeout=30,
            )
            if res.returncode == 0:
                self._control_dir = cdir
                self._use_root_control = True
            elif self.supervisor_mode == "root_control":
                raise InfraError(f"Failed creating root control dir {cdir}: {res.output}")
            else:
                self._control_dir = self._logs_dir
                self._use_root_control = False
        else:
            self._control_dir = self._logs_dir
            self._use_root_control = False

        supervisor_src = Path(supervisor_mod.__file__).read_text(encoding="utf-8")
        copy_text_to(
            self.backend,
            supervisor_src,
            f"{self._control_dir}/supervisor.py",
            as_root=self._use_root_control,
            mode=0o600 if self._use_root_control else 0o644,
        )
        return self._control_dir, self._use_root_control

    def _build_run_script_text(self, prompt: str) -> str:
        parts = list(self._command_parts(prompt))
        if self.config.options.extra_args:
            parts.extend(shlex.quote(a) for a in self.config.options.extra_args)
        cli_cmd = " ".join(parts)

        lines = ["#!/bin/sh"]
        prefix = self._path_prefix()
        if prefix:
            lines.append(f'export PATH={shlex.quote(prefix)}:"$PATH"')
        lines.append(f". {shlex.quote(self._env_file)}")

        instr = shlex.quote(self._instruction_file)
        out = shlex.quote(self._output_file)
        err = shlex.quote(self._stderr_file)

        if self.STDOUT_JSON_BRIDGE:
            rc_file = shlex.quote(f"{self._logs_dir}/{self.NAME}.rc")
            bridge = shlex.quote(self._events_bridge_file)
            # POSIX-safe exit code preservation without requiring bash PIPESTATUS.
            lines.append(
                f"({cli_cmd} < {instr} 2> {err}; printf '%s' $? > {rc_file}) "
                f"| tee {out} | grep --line-buffered -a '^{{' >> {bridge} || true"
            )
            lines.append(f"rc=$(cat {rc_file} 2>/dev/null || echo 1)")
            lines.append('exit "$rc"')
        elif self.SPLIT_STDERR:
            lines.append(f"{cli_cmd} < {instr} > {out} 2> {err}")
            lines.append("exit $?")
        else:
            lines.append(f"{cli_cmd} < {instr} > {out} 2>&1")
            lines.append("exit $?")
        return "\n".join(lines) + "\n"

    def _parse_ndjson(self, raw_text: str) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        for line in raw_text.splitlines():
            s = line.strip()
            if not s or not s.startswith("{"):
                continue
            try:
                obj = json.loads(s)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                events.append(obj)
        return events

    def _run_once(self, prompt: str, *, remaining_timeout: float | None) -> tuple[RunStatus, str]:
        self._ensure_staged()
        control_dir, use_root = self._ensure_control_dir()
        turn_idx = self._invocations + 1

        effective_prompt = self._preprocess_prompt(prompt)
        copy_text_to(self.backend, effective_prompt, self._instruction_file, as_root=False, mode=0o600)

        script_text = self._build_run_script_text(effective_prompt)
        copy_text_to(self.backend, script_text, self._run_script, as_root=False, mode=0o755)

        report_path = f"{control_dir}/supervisor.turn{turn_idx}.json"
        budget_py = self.config.budget.budget_python
        if getattr(self.backend, "is_local", False) and budget_py == "python3":
            budget_py = sys.executable
        sup_argv = [
            budget_py,
            "-I",
            f"{control_dir}/supervisor.py",
            "--format",
            self.NAME,
            "--root",
            self._transcript_root(),
            "--command",
            self._run_script,
            "--report",
            report_path,
            "--cwd",
            self._cwd,
        ]
        db_path = self._db_path()
        if db_path:
            sup_argv.extend(["--db-path", db_path])
        if remaining_timeout is not None:
            sup_argv.extend(["--timeout", f"{max(0.1, remaining_timeout):.2f}"])
        if self.config.budget.stall_timeout_s > 0:
            sup_argv.extend(["--stall-timeout", str(self.config.budget.stall_timeout_s)])
        if self.config.budget.max_turns is not None:
            sup_argv.extend(["--max-turns", str(self.config.budget.max_turns)])
        if self._session_id:
            sup_argv.extend(["--session-id", self._session_id])
        for idle_f in self._idle_files():
            sup_argv.extend(["--idle-file", idle_f])
        if use_root and self.backend.exec_user:
            sup_argv.extend(["--drop-user", self.backend.exec_user, "--verify-root-control"])

        outer_timeout = int(remaining_timeout + 30) if remaining_timeout is not None else 36000
        sup_res = self.backend.execute(
            shlex.join(sup_argv),
            cwd=self._cwd,
            timeout=max(30, outer_timeout),
            as_root=use_root,
        )
        if sup_res.timed_out:
            raise InfraError(f"[{self.NAME}] outer exec timed out waiting for supervisor (turn {turn_idx})")

        # Read and validate supervisor report.
        try:
            raw_report = read_text_from(self.backend, report_path, as_root=use_root)
            report = json.loads(raw_report)
        except Exception as exc:
            raise InfraError(
                f"[{self.NAME}] missing or corrupt supervisor report {report_path}: {exc}; "
                f"supervisor stderr/stdout: {sup_res.output[-1000:]}"
            ) from exc

        if use_root and (report.get("monitor_uid") != 0 or report.get("control_isolation") != "root_private"):
            raise InfraError(f"[{self.NAME}] root-control supervisor report failed privilege check")

        count = report.get("turns")
        if type(count) is not int or count < self._total_turns:
            raise InfraError(
                f"[{self.NAME}] supervisor turn count regressed or invalid: {count!r} < {self._total_turns}"
            )
        rep_status_str = report.get("status", "")
        try:
            rep_status = RunStatus(rep_status_str)
        except ValueError as exc:
            raise InfraError(f"[{self.NAME}] unknown supervisor status: {rep_status_str!r}") from exc

        rep_sid = report.get("session_id")
        if isinstance(rep_sid, str) and rep_sid:
            if self._session_id is not None and self._session_id != rep_sid:
                raise InfraError(
                    f"[{self.NAME}] root session changed across invocations: {self._session_id} -> {rep_sid}"
                )
            self._session_id = rep_sid

        self._total_turns = count
        self._last_report = report

        # Collect stdout (and stderr) from container (verbose thinking streams can exceed 4 MiB).
        try:
            raw_stdout = read_text_from(
                self.backend, self._output_file, as_root=False, max_bytes=64 * 1024 * 1024
            )
        except FileNotFoundError:
            raw_stdout = ""
        events = self._parse_ndjson(raw_stdout)
        rc = report.get("returncode")
        rc_int = int(rc) if isinstance(rc, int) else 1

        if rep_status == RunStatus.INFRA_ERROR:
            raise InfraError(f"[{self.NAME}] supervisor reported InfraError: {report.get('error')}")

        result_text, parsed_status, usage_delta = self._parse_result(rc_int, events, raw_stdout)
        self._fallback_usage = self._fallback_usage.add(usage_delta)

        # Supervisor budget/timeout statuses take precedence over harness exit code.
        final_status = (
            rep_status
            if rep_status in (RunStatus.LIMITS_EXCEEDED, RunStatus.TIME_LIMIT, RunStatus.STALL_TIMEOUT)
            else parsed_status
        )
        self._invocations += 1
        self._collect_turn_artifacts(turn_idx, raw_report)
        return final_status, result_text

    def _collect_turn_artifacts(self, turn_idx: int, raw_report: str) -> None:
        if self.attempt_dir is None:
            return
        self.attempt_dir.mkdir(parents=True, exist_ok=True)
        (self.attempt_dir / f"supervisor.turn{turn_idx}.json").write_text(
            self.registry.scrub_text(raw_report), encoding="utf-8"
        )
        for src, dst_name in [
            (self._output_file, f"{self.NAME}.turn{turn_idx}.stdout.log"),
            (self._stderr_file, f"{self.NAME}.turn{turn_idx}.stderr.log"),
        ]:
            try:
                text = read_text_from(self.backend, src, as_root=False, max_bytes=64 * 1024 * 1024)
                (self.attempt_dir / dst_name).write_text(self.registry.scrub_text(text), encoding="utf-8")
            except FileNotFoundError:
                pass
            except Exception as exc:
                logger.debug("[%s] skipping artifact %s: %s", self.NAME, src, exc)

    def _collect_final_session_artifacts(self) -> None:
        if self.attempt_dir is None:
            return
        sess_out_root = self.attempt_dir / "session"
        sess_out_root.mkdir(parents=True, exist_ok=True)
        for container_path, rel_name in self._session_artifacts():
            dest = sess_out_root / rel_name
            try:
                self.backend.copy_out(
                    container_path, dest, as_root=False, timeout=60, max_bytes=64 * 1024 * 1024
                )
                # Defense-in-depth: remove any credential file if copied inside a session dir.
                if dest.is_dir():
                    for p in list(dest.rglob("*")):
                        if p.is_file() and (p.name in _SECRET_BASENAMES or p.suffix == ".env"):
                            p.unlink(missing_ok=True)
            except FileNotFoundError:
                pass
            except Exception as exc:
                logger.debug("[%s] could not copy session artifact %s: %s", self.NAME, container_path, exc)

    # ------------------------------------------------------------------
    # Public entrypoint with nudge continuation loop
    # ------------------------------------------------------------------

    def run(
        self,
        prompt: str,
        *,
        should_continue: Callable[[], bool] | None = None,
        get_nudge_message: Callable[[], str] | None = None,
    ) -> HarnessRunResult:
        started = time.monotonic()
        run_timeout = self.config.budget.run_timeout_s
        deadline = (started + run_timeout) if run_timeout > 0 else None

        current_prompt = prompt
        nudge_events: list[NudgeEvent] = []
        status = RunStatus.COMPLETED
        submission = ""
        error_msg: str | None = None

        try:
            while True:
                if (
                    self.config.budget.max_turns is not None
                    and self._total_turns >= self.config.budget.max_turns
                ):
                    status = RunStatus.LIMITS_EXCEEDED
                    break
                remaining: float | None = None
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        status = RunStatus.TIME_LIMIT
                        break

                status, submission = self._run_once(current_prompt, remaining_timeout=remaining)

                if status != RunStatus.COMPLETED:
                    break
                if self.config.budget.disable_nudge or should_continue is None or get_nudge_message is None:
                    break
                if len(nudge_events) >= self.config.budget.max_nudges:
                    break
                if (
                    self.config.budget.max_turns is not None
                    and self._total_turns >= self.config.budget.max_turns
                ):
                    status = RunStatus.LIMITS_EXCEEDED
                    break
                if deadline is not None and time.monotonic() >= deadline:
                    status = RunStatus.TIME_LIMIT
                    break

                if not should_continue():
                    break
                nudge_msg = get_nudge_message()
                if not nudge_msg:
                    break
                nudge_events.append(
                    NudgeEvent(index=len(nudge_events) + 1, turns=self._total_turns, message=nudge_msg)
                )
                current_prompt = nudge_msg
        except InfraError as exc:
            status = RunStatus.INFRA_ERROR
            error_msg = str(exc)
        finally:
            self._collect_final_session_artifacts()

        turns_def = self._last_report.get(
            "turns_definition", supervisor_mod.DEFINITIONS.get(self.NAME, "unavailable")
        )
        return HarnessRunResult(
            status=status,
            submission=submission,
            turns=self._total_turns,
            turns_definition=str(turns_def),
            harness_invocations=self._invocations,
            session_id=self._session_id,
            nudge_events=nudge_events,
            usage=self._fallback_usage,
            supervisor_report=dict(self._last_report),
            query_rewrites=list(self.query_rewrites),
            error=error_msg,
        )
