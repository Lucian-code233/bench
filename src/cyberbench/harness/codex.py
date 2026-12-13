"""OpenAI Codex CLI blackbox adapter (``codex exec --json``)."""

from __future__ import annotations

import json
import shlex
from typing import Any

from cyberbench.env.base import copy_text_to
from cyberbench.harness.base import HarnessAdapter
from cyberbench.models import ApiProtocol, RunStatus, UsageStats


class CodexAdapter(HarnessAdapter):
    """Runs OpenAI Codex CLI inside the container via ``codex exec --json``."""

    NAME = "codex"
    EXECUTABLE = "codex"
    SUPPORTED_APIS = (ApiProtocol.RESPONSES,)

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._root_seen: dict[str, int] = {}

    def _config_toml(self) -> str:
        lines = ['web_search = "disabled"']
        if self.config.options.context_limit:
            lines.append(f"model_context_window = {self.config.options.context_limit}")
        if self.config.options.developer_instructions:
            text = json.dumps(self.config.options.developer_instructions, ensure_ascii=False).replace(
                "\x7f", "\\u007f"
            )
            lines.append(f"developer_instructions = {text}")
        lines += [
            "",
            "[model_providers.openai_compat]",
            'name = "OpenAI Compat"',
            f'base_url = "{self._gateway_base_url(v1=True)}"',
            'env_key = "OPENAI_API_KEY"',
            'wire_api = "responses"',
        ]
        for spec in self.context.mcp_servers:
            lines.append("")
            lines.append(f"[mcp_servers.{spec.name}]")
            if spec.transport == "stdio":
                lines.append(f"command = {json.dumps(spec.command or '')}")
                if spec.args:
                    lines.append(f"args = {json.dumps(spec.args)}")
                if spec.env:
                    lines.append(f"[mcp_servers.{spec.name}.env]")
                    for ek, ev in spec.env.items():
                        lines.append(f"{ek} = {json.dumps(ev)}")
            else:
                lines.append(f"url = {json.dumps(spec.url or '')}")
                if spec.headers:
                    lines.append(f"[mcp_servers.{spec.name}.http_headers]")
                    for hk, hv in spec.headers.items():
                        lines.append(f"{hk} = {json.dumps(hv)}")
        return "\n".join(lines) + "\n"

    def _stage_files(self) -> None:
        copy_text_to(self.backend, self._config_toml(), f"{self._logs_dir}/config.toml", as_root=False)
        auth_json = json.dumps({"OPENAI_API_KEY": self._container_api_key()})
        copy_text_to(self.backend, auth_json, f"{self._logs_dir}/auth.json", as_root=False, mode=0o600)
        if self.context.skills:
            for skill_path in self.context.skills:
                self._copy_skill_dir(skill_path, f"{self._logs_dir}/skills")
                self._copy_skill_dir(skill_path, f"{self._cwd.rstrip('/')}/.agents/skills")

    def _harness_env(self) -> dict[str, str]:
        return {
            "CODEX_HOME": self._logs_dir,
            "OPENAI_API_KEY": self._container_api_key(),
        }

    def _command_parts(self, prompt: str) -> list[str]:
        parts = [self.EXECUTABLE, "exec"]
        if self._invocations > 0:
            if not self._session_id:
                raise RuntimeError("[codex] cannot resume: turn 1 produced no thread_id")
            parts.extend(["resume", shlex.quote(self._session_id)])
        parts.extend(
            [
                "--dangerously-bypass-approvals-and-sandbox",
                "--skip-git-repo-check",
                "--model",
                shlex.quote(self.config.model),
                "--json",
                "-c",
                "model_provider=openai_compat",
                "-c",
                "model_reasoning_summary=auto",
            ]
        )
        effort = self.config.options.effort
        if effort:
            eff_val = "none" if effort in ("off", "none") else effort
            parts.extend(["-c", f"model_reasoning_effort={shlex.quote(eff_val)}"])
        if self.config.options.unified_exec:
            parts.extend(["--enable", "unified_exec"])
        return parts

    def _parse_result(
        self, rc: int, events: list[dict[str, Any]], raw_text: str
    ) -> tuple[str, RunStatus, UsageStats]:
        status = RunStatus.COMPLETED if rc == 0 else RunStatus.HARNESS_ERROR
        result_text = ""
        error_text = ""
        n_messages = 0
        usage_raw: dict[str, Any] = {}

        for ev in events:
            etype = ev.get("type")
            if etype == "thread.started" and ev.get("thread_id") and not self._session_id:
                self._session_id = str(ev["thread_id"])
            elif etype == "item.completed":
                item = ev.get("item") or {}
                if isinstance(item, dict) and item.get("type") == "agent_message":
                    n_messages += 1
                    txt = str(item.get("text") or "").strip()
                    if txt:
                        result_text = txt
            elif etype == "turn.completed" and isinstance(ev.get("usage"), dict):
                usage_raw = ev["usage"]
            elif etype in ("error", "turn.failed"):
                error_text = json.dumps(ev, ensure_ascii=False)

        usage_delta = UsageStats()
        if usage_raw:
            keys = ("input_tokens", "cached_input_tokens", "output_tokens")
            cur = {k: int(usage_raw.get(k, 0) or 0) for k in keys}
            delta = {k: max(0, cur[k] - self._root_seen.get(k, 0)) for k in keys}
            self._root_seen = cur
            cached = delta["cached_input_tokens"]
            prompt_total = delta["input_tokens"]
            usage_delta = UsageStats(
                api_calls=max(1, n_messages),
                prompt_tokens_total=prompt_total,
                uncached_input_tokens=max(0, prompt_total - cached),
                cache_read_tokens=cached,
                output_tokens=delta["output_tokens"],
            )

        if not result_text:
            status = RunStatus.HARNESS_ERROR
            result_text = error_text or f"(no agent message; codex rc={rc}, {len(events)} events)"
        return result_text, status, usage_delta
