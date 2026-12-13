"""Pi CLI blackbox adapter (``pi --mode json``)."""

from __future__ import annotations

import json
import shlex
import uuid
from typing import Any

from cyberbench.env.base import copy_text_to
from cyberbench.harness.base import HarnessAdapter
from cyberbench.models import ApiProtocol, RunStatus, UsageStats

_PROVIDER_ID = "gateway"
_PI_API = {
    ApiProtocol.ANTHROPIC: "anthropic-messages",
    ApiProtocol.RESPONSES: "openai-responses",
    ApiProtocol.CHAT: "openai-completions",
}
_LEVELS = ("minimal", "low", "medium", "high", "xhigh", "max")


def _is_claude(model_name: str) -> bool:
    return model_name.lower().rsplit("/", 1)[-1].startswith("claude")


class PiAdapter(HarnessAdapter):
    """Runs Pi coding agent CLI in JSON headless mode inside the container."""

    NAME = "pi"
    EXECUTABLE = "pi"
    SUPPORTED_APIS = (ApiProtocol.ANTHROPIC, ApiProtocol.RESPONSES, ApiProtocol.CHAT)

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._fixed_session_id = f"cb-pi-{uuid.uuid4().hex[:16]}"
        self._session_id = self._fixed_session_id

    @property
    def _agent_dir(self) -> str:
        return f"{self._logs_dir}/agent"

    def _transcript_root(self) -> str:
        return f"{self._logs_dir}/sessions"

    def _thinking_level(self) -> str | None:
        effort = self.config.options.effort
        if not effort:
            return None
        if effort in ("off", "none"):
            return "off"
        return effort

    def _allow_empty_signature(self) -> bool:
        if self.config.options.allow_empty_signature is not None:
            return self.config.options.allow_empty_signature
        return not _is_claude(self.config.model)

    def _models_json(self) -> str:
        model = self.config.model
        entry: dict[str, Any] = {
            "id": model,
            "name": model,
            "reasoning": True,
            "thinkingLevelMap": {lvl: lvl for lvl in _LEVELS},
            "input": ["text", "image"] if self.config.options.images else ["text"],
        }
        if self.config.options.context_limit:
            entry["contextWindow"] = self.config.options.context_limit
        if self.config.options.output_limit:
            entry["maxTokens"] = self.config.options.output_limit

        compat: dict[str, Any] = {}
        if self._api == ApiProtocol.ANTHROPIC:
            if self.config.options.adaptive_thinking:
                compat["forceAdaptiveThinking"] = True
            if self._allow_empty_signature():
                compat["allowEmptySignature"] = True
        elif self._api == ApiProtocol.CHAT:
            compat.update(
                {
                    "supportsDeveloperRole": False,
                    "supportsStore": False,
                    "supportsReasoningEffort": True,
                    "maxTokensField": "max_tokens",
                }
            )
            entry["thinkingLevelMap"]["off"] = "none"
        if compat:
            entry["compat"] = compat

        provider = {
            "baseUrl": self._gateway_base_url(v1=(self._api != ApiProtocol.ANTHROPIC)),
            "api": _PI_API[self._api],
            "apiKey": self._container_api_key(),
            "models": [entry],
        }
        return json.dumps({"providers": {_PROVIDER_ID: provider}}, ensure_ascii=False)

    def _settings_json(self) -> str:
        settings: dict[str, Any] = {
            "defaultProvider": _PROVIDER_ID,
            "defaultModel": self.config.model,
            "cacheWarming": "off",
            "httpIdleTimeoutMs": 1_800_000,
            "retry": {"enabled": True, "maxRetries": 8},
            "quietStartup": True,
        }
        if self.config.options.thinking_budgets:
            settings["thinkingBudgets"] = self.config.options.thinking_budgets
        return json.dumps(settings, ensure_ascii=False)

    def _stage_files(self) -> None:
        self.backend.execute(
            f"mkdir -p -- {shlex.quote(self._agent_dir)} {shlex.quote(self._transcript_root())}",
            as_root=False,
            timeout=30,
        )
        copy_text_to(
            self.backend, self._models_json(), f"{self._agent_dir}/models.json", as_root=False, mode=0o600
        )
        copy_text_to(self.backend, self._settings_json(), f"{self._agent_dir}/settings.json", as_root=False)
        if self.context.skills:
            for skill_path in self.context.skills:
                self._copy_skill_dir(skill_path, f"{self._agent_dir}/skills")
        if self.context.mcp_servers:
            mcp_servers: dict[str, Any] = {}
            for spec in self.context.mcp_servers:
                if spec.transport == "stdio":
                    mcp_servers[spec.name] = {
                        "command": spec.command or "",
                        "args": list(spec.args),
                        **({"env": dict(spec.env)} if spec.env else {}),
                    }
                else:
                    mcp_servers[spec.name] = {
                        "type": spec.transport,
                        "url": spec.url or "",
                        **({"headers": dict(spec.headers)} if spec.headers else {}),
                    }
            copy_text_to(
                self.backend,
                json.dumps({"mcpServers": mcp_servers}, ensure_ascii=False, indent=2),
                f"{self._agent_dir}/mcp.json",
                as_root=False,
                mode=0o600,
            )

    def _harness_env(self) -> dict[str, str]:
        return {
            "PI_CODING_AGENT_DIR": self._agent_dir,
            "PI_CODING_AGENT_SESSION_DIR": self._transcript_root(),
            "PI_OFFLINE": "1",
            "PI_SKIP_VERSION_CHECK": "1",
            "PI_TELEMETRY": "0",
        }

    def _command_parts(self, prompt: str) -> list[str]:
        parts = [
            self.EXECUTABLE,
            "--mode",
            "json",
            "--provider",
            _PROVIDER_ID,
            "--model",
            shlex.quote(self.config.model),
            "--session-dir",
            shlex.quote(self._transcript_root()),
            "--session-id",
            shlex.quote(self._fixed_session_id),
            "--no-approve",
        ]
        if self.config.options.tools:
            parts.extend(["--tools", shlex.quote(self.config.options.tools)])
        thinking = self._thinking_level()
        if thinking:
            parts.extend(["--thinking", shlex.quote(thinking)])
        return parts

    @staticmethod
    def _content_text(content: Any) -> str:
        if isinstance(content, str):
            return content
        if isinstance(content, list):
            chunks = [
                str(b.get("text") or "") for b in content if isinstance(b, dict) and b.get("type") == "text"
            ]
            return "\n".join(c for c in chunks if c).strip()
        return ""

    @staticmethod
    def _usage_from_dict(u: dict[str, Any]) -> UsageStats:
        inp = int(u.get("input", 0) or 0)
        out = int(u.get("output", 0) or 0)
        cr = int(u.get("cacheRead", 0) or 0)
        cw = int(u.get("cacheWrite", 0) or 0)
        return UsageStats(
            api_calls=1,
            prompt_tokens_total=inp + cr + cw,
            uncached_input_tokens=inp,
            cache_read_tokens=cr,
            cache_write_tokens=cw,
            output_tokens=out,
        )

    def _parse_result(
        self, rc: int, events: list[dict[str, Any]], raw_text: str
    ) -> tuple[str, RunStatus, UsageStats]:
        messages = [
            ev.get("message") or {}
            for ev in events
            if ev.get("type") == "message_end" and (ev.get("message") or {}).get("role") == "assistant"
        ]
        usage = UsageStats()
        for m in messages:
            if isinstance(m.get("usage"), dict):
                usage = usage.add(self._usage_from_dict(m["usage"]))
        for ev in events:
            if str(ev.get("type") or "").endswith("compaction_end"):
                u = (ev.get("result") or {}).get("usage")
                if isinstance(u, dict):
                    usage = usage.add(self._usage_from_dict(u))

        last = messages[-1] if messages else {}
        retry_failed = any(ev.get("type") == "auto_retry_end" and ev.get("success") is False for ev in events)
        status = RunStatus.COMPLETED
        if rc != 0 or not messages or last.get("stopReason") in ("error", "aborted") or retry_failed:
            status = RunStatus.HARNESS_ERROR

        result_text = self._content_text(last.get("content")) or str(last.get("errorMessage") or "")
        if not result_text:
            if status == RunStatus.COMPLETED and last.get("stopReason") == "length":
                result_text = "(model output reached token limit before returning text)"
            else:
                status = RunStatus.HARNESS_ERROR
                result_text = f"(no agent message; pi rc={rc}, {len(events)} events)"
        return result_text, status, usage
