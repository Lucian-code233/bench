"""OpenCode CLI blackbox adapter (``opencode run --format json``)."""

from __future__ import annotations

import json
import shlex
from typing import Any

from cyberbench.env.base import copy_text_to
from cyberbench.harness.base import HarnessAdapter
from cyberbench.models import ApiProtocol, ConfigError, RunStatus, UsageStats

_PROVIDER_ID = "gateway"
_NPM_PACKAGES = {
    ApiProtocol.ANTHROPIC: "@ai-sdk/anthropic",
    ApiProtocol.RESPONSES: "@ai-sdk/openai",
    ApiProtocol.CHAT: "@ai-sdk/openai-compatible",
}
_STREAM_TIMEOUT_MS = 1_800_000


class OpenCodeAdapter(HarnessAdapter):
    """Runs upstream OpenCode CLI inside the container."""

    NAME = "opencode"
    EXECUTABLE = "opencode"
    SUPPORTED_APIS = (ApiProtocol.ANTHROPIC, ApiProtocol.RESPONSES, ApiProtocol.CHAT)
    SPLIT_STDERR = True
    STDOUT_JSON_BRIDGE = True

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        if bool(self.config.options.context_limit) != bool(self.config.options.output_limit):
            raise ConfigError(
                "[opencode] options.context_limit and options.output_limit must be set together"
            )
        self._folded_steps: set[str] = set()

    @property
    def _session_dir(self) -> str:
        return f"{self._logs_dir}/session"

    def _db_path(self) -> str:
        return f"{self._session_dir}/opencode.db"

    @property
    def _xdg_root(self) -> str:
        return f"{self._logs_dir}/xdg"

    def _session_artifacts(self) -> list[tuple[str, str]]:
        return [(self._session_dir, "opencode-session")]

    def _variant_options(self) -> dict[str, Any]:
        effort = self.config.options.effort
        if self._api == ApiProtocol.ANTHROPIC:
            if effort in ("off", "none"):
                return {"thinking": {"type": "disabled"}}
            return {"thinking": {"type": "adaptive", "display": "summarized"}, "effort": effort}
        if effort in ("off", "none"):
            return {"reasoningEffort": "none"}
        if self._api == ApiProtocol.RESPONSES:
            return {
                "reasoningEffort": effort,
                "reasoningSummary": "auto",
                "include": ["reasoning.encrypted_content"],
            }
        return {"reasoningEffort": effort}

    def _opencode_config(self) -> dict[str, Any]:
        model = self.config.model
        entry: dict[str, Any] = {
            "name": model,
            "tool_call": True,
            "modalities": {
                "input": ["text", "image"] if self.config.options.images else ["text"],
                "output": ["text"],
            },
        }
        if self.config.options.context_limit and self.config.options.output_limit:
            entry["limit"] = {
                "context": self.config.options.context_limit,
                "output": self.config.options.output_limit,
            }
        if self.config.options.effort:
            entry["variants"] = {self.config.options.effort: self._variant_options()}

        qualified = f"{_PROVIDER_ID}/{model}"
        cfg: dict[str, Any] = {
            "model": qualified,
            "small_model": qualified,
            "enabled_providers": [_PROVIDER_ID],
            "provider": {
                _PROVIDER_ID: {
                    "npm": _NPM_PACKAGES[self._api],
                    "name": "Gateway",
                    "options": {
                        "baseURL": self._gateway_base_url(v1=True),
                        "apiKey": self._container_api_key(),
                        "headerTimeout": _STREAM_TIMEOUT_MS,
                        "chunkTimeout": _STREAM_TIMEOUT_MS,
                    },
                    "models": {model: entry},
                }
            },
            "share": "disabled",
            "autoupdate": False,
            "lsp": self.config.options.lsp,
            "formatter": self.config.options.formatter,
            "compaction": {"auto": True, "prune": False},
        }
        if self.context.mcp_servers:
            mcp_map: dict[str, Any] = {}
            for spec in self.context.mcp_servers:
                if spec.transport == "stdio":
                    mcp_entry: dict[str, Any] = {
                        "type": "local",
                        "command": [spec.command or "", *spec.args],
                        "enabled": True,
                    }
                    if spec.env:
                        mcp_entry["environment"] = dict(spec.env)
                else:
                    mcp_entry = {"type": "remote", "url": spec.url or "", "enabled": True}
                    if spec.headers:
                        mcp_entry["headers"] = dict(spec.headers)
                mcp_map[spec.name] = mcp_entry
            cfg["mcp"] = mcp_map
        return cfg

    def _stage_files(self) -> None:
        config_dir = f"{self._xdg_root}/config/opencode"
        self.backend.execute(
            f"mkdir -p -- {shlex.quote(self._session_dir)} {shlex.quote(config_dir + '/node_modules')}",
            as_root=False,
            timeout=30,
        )
        # Pre-stage offline plugin lockfile so opencode skips npm registry fetches on startup.
        deps = {"@opencode-ai/plugin": self.config.options.opencode_plugin_version}
        copy_text_to(
            self.backend,
            json.dumps({"dependencies": deps}),
            f"{config_dir}/package.json",
            as_root=False,
        )
        copy_text_to(
            self.backend,
            json.dumps({"lockfileVersion": 3, "packages": {"": {"dependencies": deps}}}),
            f"{config_dir}/package-lock.json",
            as_root=False,
        )
        if self.context.skills:
            for skill_path in self.context.skills:
                self._copy_skill_dir(skill_path, f"{config_dir}/skills")
                self._copy_skill_dir(skill_path, f"{self._cwd.rstrip('/')}/.opencode/skills")

    def _harness_env(self) -> dict[str, str]:
        env = {
            "OPENCODE_CONFIG_CONTENT": json.dumps(self._opencode_config(), ensure_ascii=False),
            "OPENCODE_DB": self._db_path(),
            "OPENCODE_DISABLE_AUTOUPDATE": "1",
            "OPENCODE_DISABLE_MODELS_FETCH": "1",
            "OPENCODE_DISABLE_LSP_DOWNLOAD": "1",
            "OPENCODE_DISABLE_DEFAULT_PLUGINS": "1",
            "OPENCODE_EXPERIMENTAL_DISABLE_FILEWATCHER": "1",
            "XDG_DATA_HOME": f"{self._xdg_root}/data",
            "XDG_CONFIG_HOME": f"{self._xdg_root}/config",
            "XDG_CACHE_HOME": f"{self._xdg_root}/cache",
            "XDG_STATE_HOME": f"{self._xdg_root}/state",
        }
        if not self.config.options.project_config:
            env["OPENCODE_DISABLE_PROJECT_CONFIG"] = "1"
        if self.context.disable_external_skills:
            env["OPENCODE_DISABLE_EXTERNAL_SKILLS"] = "1"
            env["OPENCODE_DISABLE_CLAUDE_CODE_SKILLS"] = "1"
        if self.config.options.output_limit:
            env["OPENCODE_EXPERIMENTAL_OUTPUT_TOKEN_MAX"] = str(self.config.options.output_limit)
        return env

    def _command_parts(self, prompt: str) -> list[str]:
        parts = [
            self.EXECUTABLE,
            "run",
            "--format",
            "json",
            "--thinking",
            "--dangerously-skip-permissions",
            "--title",
            shlex.quote(self.config.options.session_title),
            "-m",
            shlex.quote(f"{_PROVIDER_ID}/{self.config.model}"),
        ]
        if self.config.options.effort:
            parts.extend(["--variant", shlex.quote(self.config.options.effort)])
        if self._invocations > 0:
            if self._session_id:
                parts.extend(["--session", shlex.quote(self._session_id)])
            else:
                parts.append("--continue")
        return parts

    def _parse_result(
        self, rc: int, events: list[dict[str, Any]], raw_text: str
    ) -> tuple[str, RunStatus, UsageStats]:
        status = RunStatus.COMPLETED if rc == 0 else RunStatus.HARNESS_ERROR
        result_text = ""
        error_text = ""
        usage = UsageStats()

        for idx, ev in enumerate(events):
            sid = ev.get("sessionID")
            if isinstance(sid, str) and sid and not self._session_id:
                self._session_id = sid
            etype = ev.get("type")
            if etype == "text":
                part = ev.get("part") or {}
                txt = str(part.get("text") or "").strip() if isinstance(part, dict) else ""
                if txt:
                    result_text = txt
            elif etype == "step_finish":
                part = ev.get("part") or {}
                if isinstance(part, dict):
                    pid = str(part.get("id") or f"step-{self._invocations}-{idx}")
                    if pid not in self._folded_steps:
                        self._folded_steps.add(pid)
                        tokens = part.get("tokens") or {}
                        cache = tokens.get("cache") or {}
                        inp = int(tokens.get("input", 0) or 0)
                        out = int(tokens.get("output", 0) or 0) + int(tokens.get("reasoning", 0) or 0)
                        cr = int(cache.get("read", 0) or 0)
                        cw = int(cache.get("write", 0) or 0)
                        usage = usage.add(
                            UsageStats(
                                api_calls=1,
                                prompt_tokens_total=inp + cr + cw,
                                uncached_input_tokens=inp,
                                cache_read_tokens=cr,
                                cache_write_tokens=cw,
                                output_tokens=out,
                                reasoning_tokens=int(tokens.get("reasoning", 0) or 0),
                            )
                        )
            elif etype == "error":
                status = RunStatus.HARNESS_ERROR
                err = ev.get("error") or {}
                if isinstance(err, dict):
                    data = err.get("data") or {}
                    error_text = str(
                        (data.get("message") if isinstance(data, dict) else None)
                        or err.get("name")
                        or json.dumps(ev, ensure_ascii=False)
                    )
                else:
                    error_text = json.dumps(ev, ensure_ascii=False)

        if not result_text:
            result_text = error_text or f"(no agent message; opencode rc={rc}, {len(events)} events)"
            status = RunStatus.HARNESS_ERROR
        return result_text, status, usage
