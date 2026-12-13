"""Claude Code CLI blackbox adapter (headless ``claude -p``)."""

from __future__ import annotations

import json
import shlex
from typing import Any

from cyberbench.env.base import copy_text_to
from cyberbench.harness.base import HarnessAdapter
from cyberbench.models import ApiProtocol, McpServerSpec, RunStatus, UsageStats

_MODEL_USAGE_MAP = {
    "uncached_input_tokens": "inputTokens",
    "output_tokens": "outputTokens",
    "cache_read_tokens": "cacheReadInputTokens",
    "cache_write_tokens": "cacheCreationInputTokens",
}


class ClaudeCodeAdapter(HarnessAdapter):
    """Runs Anthropic Claude Code CLI in headless ``claude -p`` stream-json mode."""

    NAME = "claude-code"
    EXECUTABLE = "claude"
    SUPPORTED_APIS = (ApiProtocol.ANTHROPIC,)
    SPLIT_STDERR = True

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._usage_seen: dict[str, int] = {}
        self._append_prompt_path: str | None = None
        self._mcp_config_path: str | None = None

    def _transcript_root(self) -> str:
        return f"{self._logs_dir}/sessions/projects"

    def _preprocess_prompt(self, prompt: str) -> str:
        """Prepend a space if prompt starts with ``/`` to avoid slash-command parsing."""
        if not self.config.options.escape_leading_slash:
            return prompt
        if prompt.startswith("/"):
            self.query_rewrites.append(
                {
                    "turn": self._invocations + 1,
                    "kind": "leading_space",
                    "reason": "avoid claude -p parsing leading '/' as a slash command",
                }
            )
            return " " + prompt
        return prompt

    @staticmethod
    def _format_mcp_server(spec: McpServerSpec) -> dict[str, Any]:
        if spec.transport == "stdio":
            entry: dict[str, Any] = {"type": "stdio", "command": spec.command or "", "args": list(spec.args)}
            if spec.env:
                entry["env"] = dict(spec.env)
            return entry
        entry = {"type": spec.transport, "url": spec.url or ""}
        if spec.headers:
            entry["headers"] = dict(spec.headers)
        return entry

    def _stage_files(self) -> None:
        if self.config.options.append_system_prompt:
            path = f"{self._logs_dir}/append-system-prompt.txt"
            copy_text_to(self.backend, self.config.options.append_system_prompt, path, as_root=False)
            self._append_prompt_path = path
        if self.context.skills:
            skills_dest = f"{self._cwd.rstrip('/')}/.claude/skills"
            for skill_path in self.context.skills:
                self._copy_skill_dir(skill_path, skills_dest)
        if self.context.mcp_servers:
            mcp_payload = {
                "mcpServers": {s.name: self._format_mcp_server(s) for s in self.context.mcp_servers}
            }
            mcp_path = f"{self._logs_dir}/mcp.json"
            copy_text_to(
                self.backend,
                json.dumps(mcp_payload, ensure_ascii=False, indent=2),
                mcp_path,
                as_root=False,
                mode=0o600,
            )
            self._mcp_config_path = mcp_path

    def _harness_env(self) -> dict[str, str]:
        model = self.config.model
        env = {
            "IS_SANDBOX": "1",
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
            "CLAUDE_CODE_ATTRIBUTION_HEADER": "0",
            "CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1",
            "API_TIMEOUT_MS": "1800000",
            "CLAUDE_STREAM_IDLE_TIMEOUT_MS": "900000",
            "CLAUDE_CODE_THINKING_DISPLAY_UPDATES": "0",
            "CLAUDE_CODE_PRINT_BG_WAIT_CEILING_MS": "0",
            "CLAUDE_CONFIG_DIR": f"{self._logs_dir}/sessions",
            "ANTHROPIC_API_KEY": self._container_api_key(),
            # Anthropic SDK appends /v1/messages itself, so omit /v1.
            "ANTHROPIC_BASE_URL": self._gateway_base_url(v1=False),
            "ANTHROPIC_MODEL": model,
            "ANTHROPIC_DEFAULT_SONNET_MODEL": model,
            "ANTHROPIC_DEFAULT_OPUS_MODEL": model,
            "ANTHROPIC_DEFAULT_HAIKU_MODEL": model,
            "CLAUDE_CODE_SUBAGENT_MODEL": model,
        }
        if self.config.options.context_limit:
            lim = str(self.config.options.context_limit)
            env["CLAUDE_CODE_MAX_CONTEXT_TOKENS"] = lim
            env["CLAUDE_CODE_AUTO_COMPACT_WINDOW"] = lim
        if self.config.options.output_limit:
            env["CLAUDE_CODE_MAX_OUTPUT_TOKENS"] = str(self.config.options.output_limit)
        return env

    def _command_parts(self, prompt: str) -> list[str]:
        parts = [
            self.EXECUTABLE,
            "-p",
            "--output-format",
            "stream-json",
            "--verbose",
            "--dangerously-skip-permissions",
            "--model",
            shlex.quote(self.config.model),
        ]
        effort = self.config.options.effort
        if effort and effort not in ("off", "none"):
            parts.extend(["--effort", shlex.quote(effort)])

        disallowed = (
            ["WebSearch"]
            if self.config.options.disallowed_tools is None
            else self.config.options.disallowed_tools
        )
        if disallowed:
            parts.extend(["--disallowedTools", shlex.quote(",".join(disallowed))])

        if self._append_prompt_path:
            parts.extend(["--append-system-prompt-file", shlex.quote(self._append_prompt_path)])
        if self._mcp_config_path:
            parts.extend(["--mcp-config", shlex.quote(self._mcp_config_path)])
        if self.context.disable_external_skills or self.context.skills:
            parts.extend(["--setting-sources", "project"])

        for k, v in self.config.options.cli_args.items():
            flag = f"--{k.lstrip('-')}"
            if v is None:
                parts.append(flag)
            else:
                parts.extend([flag, shlex.quote(str(v))])

        if self._invocations > 0:
            if not self._session_id:
                raise RuntimeError("[claude-code] cannot resume: turn 1 produced no session_id")
            parts.extend(["--resume", shlex.quote(self._session_id)])
        return parts

    def _parse_result(
        self, rc: int, events: list[dict[str, Any]], raw_text: str
    ) -> tuple[str, RunStatus, UsageStats]:
        for ev in reversed(events):
            sid = ev.get("session_id")
            if isinstance(sid, str) and sid:
                self._session_id = sid
                break

        results = [ev for ev in events if ev.get("type") == "result"]
        if not results:
            tail = raw_text[-3000:].strip()
            msg = tail or f"(no result event; claude-code rc={rc}, {len(events)} events)"
            return msg, RunStatus.HARNESS_ERROR, UsageStats()

        last = results[-1]
        usage = self._extract_usage_delta(last, events)
        is_error = bool(last.get("is_error"))
        status = RunStatus.HARNESS_ERROR if (rc != 0 or is_error) else RunStatus.COMPLETED
        text = str(last.get("result") or "")
        return text, status, usage

    def _extract_usage_delta(self, result_ev: dict[str, Any], events: list[dict[str, Any]]) -> UsageStats:
        totals = {k: 0 for k in _MODEL_USAGE_MAP}
        model_usage = result_ev.get("modelUsage")
        if isinstance(model_usage, dict):
            for entry in model_usage.values():
                if not isinstance(entry, dict):
                    continue
                for dst, src in _MODEL_USAGE_MAP.items():
                    totals[dst] += int(entry.get(src, 0) or 0)
        elif isinstance(result_ev.get("usage"), dict):
            u = result_ev["usage"]
            totals["uncached_input_tokens"] = int(u.get("input_tokens", 0) or 0)
            totals["output_tokens"] = int(u.get("output_tokens", 0) or 0)
            totals["cache_read_tokens"] = int(u.get("cache_read_input_tokens", 0) or 0)
            totals["cache_write_tokens"] = int(u.get("cache_creation_input_tokens", 0) or 0)

        delta = {k: max(0, totals[k] - self._usage_seen.get(k, 0)) for k in totals}
        self._usage_seen = totals

        msg_ids = {
            (ev.get("message") or {}).get("id")
            for ev in events
            if ev.get("type") == "assistant" and isinstance(ev.get("message"), dict)
        }
        msg_ids.discard(None)
        api_calls = len(msg_ids) or (1 if any(delta.values()) else 0)
        return UsageStats(
            api_calls=api_calls,
            prompt_tokens_total=(
                delta["uncached_input_tokens"] + delta["cache_read_tokens"] + delta["cache_write_tokens"]
            ),
            uncached_input_tokens=delta["uncached_input_tokens"],
            cache_read_tokens=delta["cache_read_tokens"],
            cache_write_tokens=delta["cache_write_tokens"],
            output_tokens=delta["output_tokens"],
        )
