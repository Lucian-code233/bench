"""Zero-new-dependency LLM client reusing cyberbench GatewayConfig and aiohttp."""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import aiohttp

from cyberbench.config import GatewayConfig, HarnessConfig, load_harness_config
from cyberbench.models import ApiProtocol, ConfigError
from cyberbench.redaction import SecretRegistry

_CODE_FENCE_RE = re.compile(r"```(?:json|yaml)?\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)
_VERSION_SUFFIX_RE = re.compile(r"/v\d+(?:alpha\d*|beta\d*)?$", re.IGNORECASE)
_TOOL_FALLBACK_STATUSES = frozenset({400, 404, 422, 501})


def _normalize_tool_spec(tool: dict[str, Any]) -> tuple[str, str, dict[str, Any]]:
    """Normalize Anthropic-style or OpenAI-style tool definitions into ``(name, description, schema)``."""
    if tool.get("type") == "function" and isinstance(tool.get("function"), dict):
        fn = tool["function"]
        name = str(fn.get("name") or "")
        desc = str(fn.get("description") or "")
        schema = fn.get("parameters") or fn.get("input_schema") or {"type": "object", "properties": {}}
    else:
        name = str(tool.get("name") or "")
        desc = str(tool.get("description") or "")
        schema = tool.get("input_schema") or tool.get("parameters") or {"type": "object", "properties": {}}
    if not isinstance(schema, dict):
        schema = {"type": "object", "properties": {}}
    return name, desc, schema


def _format_tools(tools: list[dict[str, Any]], proto: ApiProtocol) -> list[dict[str, Any]]:
    normalized = [_normalize_tool_spec(t) for t in tools]
    if proto == ApiProtocol.ANTHROPIC:
        return [
            {"name": name, "description": desc, "input_schema": schema}
            for name, desc, schema in normalized
        ]
    if proto == ApiProtocol.RESPONSES:
        return [
            {"type": "function", "name": name, "description": desc, "parameters": schema}
            for name, desc, schema in normalized
        ]
    return [
        {
            "type": "function",
            "function": {"name": name, "description": desc, "parameters": schema},
        }
        for name, desc, schema in normalized
    ]


def _coerce_plain_messages(messages: list[dict[str, Any]]) -> list[dict[str, str]]:
    plain: list[dict[str, str]] = []
    for m in messages:
        role = str(m.get("role") or "user")
        content = m.get("content")
        if isinstance(content, str):
            text = content
        elif isinstance(content, list):
            parts = [
                str(b.get("text") if isinstance(b, dict) and "text" in b else b)
                for b in content
            ]
            text = "\n".join(parts)
        elif content is None:
            text = ""
        else:
            text = json.dumps(content, ensure_ascii=False)
        plain.append({"role": role, "content": text})
    return plain


def _execute_tool(
    tool_executor: Callable[[str, dict[str, Any]], str],
    name: str,
    raw_args: Any,
) -> tuple[str, bool]:
    """Parse tool arguments and invoke ``tool_executor`` safely, returning ``(output, is_error)``."""
    args: dict[str, Any]
    if isinstance(raw_args, dict):
        args = raw_args
    elif isinstance(raw_args, str):
        s = raw_args.strip()
        if not s:
            args = {}
        else:
            try:
                parsed = json.loads(s)
            except json.JSONDecodeError as exc:
                return f"Invalid JSON arguments for tool {name!r}: {exc}", True
            if not isinstance(parsed, dict):
                return f"Tool {name!r} arguments must be a JSON object, got {type(parsed).__name__}", True
            args = parsed
    elif raw_args is None:
        args = {}
    else:
        return f"Unsupported argument type for tool {name!r}: {type(raw_args).__name__}", True

    try:
        out = tool_executor(name, args)
        return str(out), False
    except Exception as exc:
        return f"Tool {name!r} execution error: {exc}", True


def extract_json_block(text: str) -> dict[str, Any]:
    """Extract the largest valid JSON object from an LLM response (raw or markdown-fenced)."""
    raw = (text or "").strip()
    if not raw:
        raise ValueError("LLM returned empty response")

    decoders = (json.JSONDecoder(strict=True), json.JSONDecoder(strict=False))

    # 1. Fast path: entire response is valid JSON.
    for dec in decoders:
        try:
            parsed = dec.decode(raw)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass

    # 2. Scan for balanced JSON objects via raw_decode (resilient to embedded ``` or CSS `{}`).
    best: dict[str, Any] | None = None
    best_span = -1
    last_err: Exception | None = None
    idx = 0
    while True:
        pos = raw.find("{", idx)
        if pos == -1:
            break
        matched = False
        for dec in decoders:
            try:
                obj, end = dec.raw_decode(raw, pos)
                if isinstance(obj, dict):
                    span = end - pos
                    if span > best_span:
                        best = obj
                        best_span = span
                    idx = end
                    matched = True
                    break
            except json.JSONDecodeError as exc:
                last_err = exc
        if not matched:
            idx = pos + 1

    if best is not None:
        return best

    # 3. Fallback: code-fence regex extraction.
    for match in _CODE_FENCE_RE.finditer(raw):
        block = match.group(1).strip()
        for dec in decoders:
            try:
                parsed = dec.decode(block)
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError as exc:
                last_err = exc

    raise ValueError(
        f"Could not parse JSON object from LLM output ({len(raw)} chars): {last_err}; "
        f"preview={raw[:240]!r}"
    )


class GatewayLLMClient:
    """Direct async/sync LLM completion client supporting Anthropic, Responses, and Chat APIs."""

    def __init__(
        self,
        *,
        gateway: GatewayConfig,
        model: str,
        registry: SecretRegistry | None = None,
    ) -> None:
        self.gateway = gateway
        self.model = model
        self.registry = registry or SecretRegistry()

    @classmethod
    def from_harness_config(cls, path: str | Path) -> GatewayLLMClient:
        reg = SecretRegistry()
        hcfg: HarnessConfig = load_harness_config(path, registry=reg)
        return cls(gateway=hcfg.gateway, model=hcfg.model, registry=reg)

    def _endpoint_url(self, proto: ApiProtocol | None = None) -> str:
        eff_proto = proto or self.gateway.effective_protocol(self.model)
        raw_base = self.gateway.base_url.rstrip("/")
        if _VERSION_SUFFIX_RE.search(raw_base):
            api_base = raw_base
        else:
            api_base = f"{self.gateway.normalized_root_url()}/v1"
        if eff_proto == ApiProtocol.ANTHROPIC:
            return f"{api_base}/messages"
        if eff_proto == ApiProtocol.RESPONSES:
            return f"{api_base}/responses"
        return f"{api_base}/chat/completions"

    def _build_headers(self, proto: ApiProtocol) -> dict[str, str]:
        api_key = self.gateway.resolve_api_key(self.registry)
        headers: dict[str, str] = {"Content-Type": "application/json", **self.gateway.extra_headers}
        auth_mode = self.gateway.auth_header
        if proto == ApiProtocol.ANTHROPIC:
            headers.setdefault("anthropic-version", "2023-06-01")
            if auth_mode == "bearer":
                headers["Authorization"] = f"Bearer {api_key}"
            else:
                headers["x-api-key"] = api_key
        else:
            headers["Authorization"] = f"Bearer {api_key}"
        return headers

    async def complete_async(
        self,
        *,
        system: str,
        messages: list[dict[str, str]],
        max_tokens: int = 16384,
        temperature: float = 0.2,
    ) -> str:
        proto = self.gateway.effective_protocol(self.model)
        url = self._endpoint_url(proto)
        headers = self._build_headers(proto)

        if proto == ApiProtocol.ANTHROPIC:
            payload: dict[str, Any] = {
                "model": self.model,
                "max_tokens": max_tokens,
                "temperature": temperature,
                "system": system,
                "messages": messages,
            }
        elif proto == ApiProtocol.RESPONSES:
            payload = {
                "model": self.model,
                "instructions": system,
                "input": [{"role": m["role"], "content": m["content"]} for m in messages],
                "max_output_tokens": max_tokens,
                "temperature": temperature,
            }
        else:
            chat_msgs = [{"role": "system", "content": system}, *messages]
            payload = {
                "model": self.model,
                "messages": chat_msgs,
                "max_tokens": max_tokens,
                "temperature": temperature,
            }

        timeout = aiohttp.ClientTimeout(total=self.gateway.timeout_s)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.post(url, headers=headers, json=payload) as resp:
                text = await resp.text()
                if resp.status >= 400:
                    raise ConfigError(
                        f"LLM gateway error HTTP {resp.status} at {url}: {text[:500]}"
                    )
                data = json.loads(text)

        return self._extract_text(data, proto)

    async def complete_with_tools_async(
        self,
        *,
        system: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        tool_executor: Callable[[str, dict[str, Any]], str],
        max_tool_rounds: int = 4,
        temperature: float = 0.2,
        max_tokens: int = 16384,
    ) -> str:
        plain_messages = _coerce_plain_messages(messages)
        if not tools or max_tool_rounds <= 0:
            return await self.complete_async(
                system=system,
                messages=plain_messages,
                max_tokens=max_tokens,
                temperature=temperature,
            )

        proto = self.gateway.effective_protocol(self.model)
        url = self._endpoint_url(proto)
        headers = self._build_headers(proto)
        formatted_tools = _format_tools(tools, proto)
        gathered_notes: list[str] = []

        async def _fallback_plain() -> str:
            fb_msgs = list(plain_messages)
            if gathered_notes:
                fb_msgs.append(
                    {
                        "role": "user",
                        "content": (
                            "Tool results gathered so far:\n"
                            + "\n\n".join(gathered_notes)
                            + "\n\nNow produce the complete final response without calling more tools."
                        ),
                    }
                )
            return await self.complete_async(
                system=system,
                messages=fb_msgs,
                max_tokens=max_tokens,
                temperature=temperature,
            )

        if proto == ApiProtocol.ANTHROPIC:
            conv: list[dict[str, Any]] = [dict(m) for m in messages]
        elif proto == ApiProtocol.RESPONSES:
            conv = [{"role": m["role"], "content": m["content"]} for m in messages]
        else:
            conv = [{"role": "system", "content": system}, *(dict(m) for m in messages)]

        timeout = aiohttp.ClientTimeout(total=self.gateway.timeout_s)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            for round_idx in range(max_tool_rounds + 1):
                allow_tools = round_idx < max_tool_rounds
                if proto == ApiProtocol.ANTHROPIC:
                    payload: dict[str, Any] = {
                        "model": self.model,
                        "max_tokens": max_tokens,
                        "temperature": temperature,
                        "system": system,
                        "messages": conv,
                        "tools": formatted_tools,
                    }
                    if not allow_tools:
                        payload["tool_choice"] = {"type": "none"}
                elif proto == ApiProtocol.RESPONSES:
                    payload = {
                        "model": self.model,
                        "instructions": system,
                        "input": conv,
                        "max_output_tokens": max_tokens,
                        "temperature": temperature,
                        "tools": formatted_tools,
                    }
                    if not allow_tools:
                        payload["tool_choice"] = "none"
                else:
                    payload = {
                        "model": self.model,
                        "messages": conv,
                        "max_tokens": max_tokens,
                        "temperature": temperature,
                        "tools": formatted_tools,
                    }
                    if not allow_tools:
                        payload["tool_choice"] = "none"

                async with session.post(url, headers=headers, json=payload) as resp:
                    status = resp.status
                    text = await resp.text()

                if status in (400, 422) and not allow_tools and "tool_choice" in payload:
                    retry_payload = dict(payload)
                    retry_payload.pop("tool_choice", None)
                    async with session.post(url, headers=headers, json=retry_payload) as resp2:
                        status = resp2.status
                        text = await resp2.text()

                if status >= 400:
                    if status in _TOOL_FALLBACK_STATUSES:
                        return await _fallback_plain()
                    raise ConfigError(
                        f"LLM gateway error HTTP {status} at {url}: {text[:500]}"
                    )

                data = json.loads(text)

                if proto == ApiProtocol.ANTHROPIC:
                    blocks = data.get("content") or []
                    tool_uses = [
                        b for b in blocks if isinstance(b, dict) and b.get("type") == "tool_use"
                    ]
                    if not tool_uses or not allow_tools:
                        out_text = self._extract_text(data, proto)
                        if out_text or not gathered_notes:
                            return out_text
                        return await _fallback_plain()

                    conv.append({"role": "assistant", "content": blocks})
                    tool_results: list[dict[str, Any]] = []
                    for idx, tu in enumerate(tool_uses):
                        tu_id = str(tu.get("id") or f"toolu_{round_idx}_{idx}")
                        tu_name = str(tu.get("name") or "")
                        result_text, is_err = _execute_tool(tool_executor, tu_name, tu.get("input"))
                        gathered_notes.append(f"[{tu_name}]: {result_text[:4000]}")
                        block: dict[str, Any] = {
                            "type": "tool_result",
                            "tool_use_id": tu_id,
                            "content": result_text,
                        }
                        if is_err:
                            block["is_error"] = True
                        tool_results.append(block)
                    if round_idx == max_tool_rounds - 1:
                        tool_results.append(
                            {
                                "type": "text",
                                "text": "Tool call budget reached. Provide your final response now.",
                            }
                        )
                    conv.append({"role": "user", "content": tool_results})

                elif proto == ApiProtocol.RESPONSES:
                    output_items = [it for it in (data.get("output") or []) if isinstance(it, dict)]
                    fn_calls = [it for it in output_items if it.get("type") == "function_call"]
                    if not fn_calls or not allow_tools:
                        out_text = self._extract_text(data, proto)
                        if out_text or not gathered_notes:
                            return out_text
                        return await _fallback_plain()

                    fn_outputs: list[dict[str, Any]] = []
                    for idx, fc in enumerate(fn_calls):
                        call_id = str(fc.get("call_id") or fc.get("id") or f"call_{round_idx}_{idx}")
                        fc_name = str(fc.get("name") or "")
                        raw_args = fc.get("arguments")
                        args_str = raw_args if isinstance(raw_args, str) else json.dumps(raw_args or {})
                        conv.append(
                            {
                                "type": "function_call",
                                "call_id": call_id,
                                "name": fc_name,
                                "arguments": args_str,
                            }
                        )
                        result_text, _is_err = _execute_tool(tool_executor, fc_name, raw_args)
                        gathered_notes.append(f"[{fc_name}]: {result_text[:4000]}")
                        fn_outputs.append(
                            {
                                "type": "function_call_output",
                                "call_id": call_id,
                                "output": result_text,
                            }
                        )
                    conv.extend(fn_outputs)
                    if round_idx == max_tool_rounds - 1:
                        conv.append(
                            {
                                "role": "user",
                                "content": "Tool call budget reached. Provide your final response now.",
                            }
                        )

                else:
                    choices = data.get("choices") or []
                    msg = (
                        choices[0].get("message") or {}
                        if choices and isinstance(choices[0], dict)
                        else {}
                    )
                    tool_calls = [
                        tc for tc in (msg.get("tool_calls") or []) if isinstance(tc, dict)
                    ]
                    if not tool_calls or not allow_tools:
                        try:
                            out_text = self._extract_text(data, proto)
                        except ValueError:
                            if gathered_notes:
                                return await _fallback_plain()
                            raise
                        if out_text or not gathered_notes:
                            return out_text
                        return await _fallback_plain()

                    conv.append(
                        {
                            "role": "assistant",
                            "content": msg.get("content"),
                            "tool_calls": tool_calls,
                        }
                    )
                    for idx, tc in enumerate(tool_calls):
                        tc_id = str(tc.get("id") or f"call_{round_idx}_{idx}")
                        fn = tc.get("function") or {}
                        fn_name = str(fn.get("name") or "")
                        result_text, _is_err = _execute_tool(
                            tool_executor, fn_name, fn.get("arguments")
                        )
                        gathered_notes.append(f"[{fn_name}]: {result_text[:4000]}")
                        conv.append(
                            {
                                "role": "tool",
                                "tool_call_id": tc_id,
                                "content": result_text,
                            }
                        )
                    if round_idx == max_tool_rounds - 1:
                        conv.append(
                            {
                                "role": "user",
                                "content": "Tool call budget reached. Provide your final response now.",
                            }
                        )

        return await _fallback_plain()

    @staticmethod
    def _extract_text(data: dict[str, Any], proto: ApiProtocol) -> str:
        if proto == ApiProtocol.ANTHROPIC:
            blocks = data.get("content") or []
            parts = [
                str(b.get("text") or "")
                for b in blocks
                if isinstance(b, dict) and b.get("type") == "text"
            ]
            return "\n".join(parts).strip()
        if proto == ApiProtocol.RESPONSES:
            if isinstance(data.get("output_text"), str) and data["output_text"].strip():
                return data["output_text"].strip()
            parts = []
            for item in data.get("output") or []:
                if not isinstance(item, dict):
                    continue
                for c in item.get("content") or []:
                    if isinstance(c, dict) and isinstance(c.get("text"), str):
                        parts.append(c["text"])
            return "\n".join(parts).strip()
        choices = data.get("choices") or []
        if choices and isinstance(choices[0], dict):
            msg = choices[0].get("message") or {}
            content = msg.get("content")
            if isinstance(content, str):
                return content.strip()
            if isinstance(content, list):
                return "\n".join(
                    str(p.get("text") or "") for p in content if isinstance(p, dict)
                ).strip()
        raise ValueError(f"Unrecognized LLM response shape for protocol {proto.value}")

    def complete(
        self,
        *,
        system: str,
        messages: list[dict[str, str]],
        max_tokens: int = 16384,
        temperature: float = 0.2,
    ) -> str:
        return asyncio.run(
            self.complete_async(
                system=system,
                messages=messages,
                max_tokens=max_tokens,
                temperature=temperature,
            )
        )

    def complete_with_tools(
        self,
        *,
        system: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        tool_executor: Callable[[str, dict[str, Any]], str],
        max_tool_rounds: int = 4,
        temperature: float = 0.2,
        max_tokens: int = 16384,
    ) -> str:
        return asyncio.run(
            self.complete_with_tools_async(
                system=system,
                messages=messages,
                tools=tools,
                tool_executor=tool_executor,
                max_tool_rounds=max_tool_rounds,
                temperature=temperature,
                max_tokens=max_tokens,
            )
        )
