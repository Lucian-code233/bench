"""Unified cross-provider LLM usage parser (Anthropic Messages, OpenAI Responses, Chat)."""

from __future__ import annotations

import json
from typing import Any

from cyberbench.models import UsageStats


def _int(val: Any) -> int:
    try:
        return int(val or 0)
    except (TypeError, ValueError):
        return 0


def _anthropic_usage(usage: dict[str, Any]) -> UsageStats:
    uncached = _int(usage.get("input_tokens"))
    cache_read = _int(usage.get("cache_read_input_tokens"))
    cache_write = _int(usage.get("cache_creation_input_tokens"))
    output = _int(usage.get("output_tokens"))
    return UsageStats(
        api_calls=1,
        prompt_tokens_total=uncached + cache_read + cache_write,
        uncached_input_tokens=uncached,
        cache_read_tokens=cache_read,
        cache_write_tokens=cache_write,
        output_tokens=output,
    )


def _openai_responses_usage(usage: dict[str, Any]) -> UsageStats:
    prompt_total = _int(usage.get("input_tokens"))
    in_details = usage.get("input_tokens_details") or {}
    out_details = usage.get("output_tokens_details") or {}
    cache_read = _int(in_details.get("cached_tokens"))
    output = _int(usage.get("output_tokens"))
    reasoning = _int(out_details.get("reasoning_tokens"))
    return UsageStats(
        api_calls=1,
        prompt_tokens_total=prompt_total,
        uncached_input_tokens=max(0, prompt_total - cache_read),
        cache_read_tokens=cache_read,
        cache_write_tokens=0,
        output_tokens=output,
        reasoning_tokens=reasoning,
    )


def _openai_chat_usage(usage: dict[str, Any]) -> UsageStats:
    prompt_total = _int(usage.get("prompt_tokens"))
    p_details = usage.get("prompt_tokens_details") or {}
    c_details = usage.get("completion_tokens_details") or {}
    cache_read = _int(p_details.get("cached_tokens") or usage.get("prompt_cache_hit_tokens"))
    output = _int(usage.get("completion_tokens"))
    reasoning = _int(c_details.get("reasoning_tokens"))
    return UsageStats(
        api_calls=1,
        prompt_tokens_total=prompt_total,
        uncached_input_tokens=max(0, prompt_total - cache_read),
        cache_read_tokens=cache_read,
        cache_write_tokens=0,
        output_tokens=output,
        reasoning_tokens=reasoning,
    )


def extract_usage_from_json(path: str, payload: dict[str, Any]) -> UsageStats | None:
    """Extract normalized UsageStats from a non-streaming JSON LLM response."""
    usage = payload.get("usage")
    if not isinstance(usage, dict):
        return None
    clean = path.rstrip("/")
    if clean.endswith("/messages") or (
        "cache_read_input_tokens" in usage or "cache_creation_input_tokens" in usage
    ):
        return _anthropic_usage(usage)
    if clean.endswith("/responses") or "input_tokens_details" in usage:
        return _openai_responses_usage(usage)
    if "prompt_tokens" in usage or "completion_tokens" in usage:
        return _openai_chat_usage(usage)
    if "input_tokens" in usage or "output_tokens" in usage:
        # Ambiguous fallback: Anthropic messages carry type == "message"
        if payload.get("type") == "message":
            return _anthropic_usage(usage)
        return _openai_responses_usage(usage)
    return None


def _iter_sse_data_objects(sse_text: str) -> list[dict[str, Any]]:
    objs: list[dict[str, Any]] = []
    data_lines: list[str] = []
    for raw_line in sse_text.splitlines():
        line = raw_line.rstrip("\r")
        if not line:
            if data_lines:
                joined = "\n".join(data_lines).strip()
                data_lines.clear()
                if joined and joined != "[DONE]":
                    try:
                        parsed = json.loads(joined)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(parsed, dict):
                        objs.append(parsed)
            continue
        if line.startswith("data:"):
            data_lines.append(line[5:].lstrip(" "))
    if data_lines:
        joined = "\n".join(data_lines).strip()
        if joined and joined != "[DONE]":
            try:
                parsed = json.loads(joined)
                if isinstance(parsed, dict):
                    objs.append(parsed)
            except json.JSONDecodeError:
                pass
    return objs


def extract_usage_from_sse(path: str, sse_text: str) -> UsageStats | None:
    """Extract normalized UsageStats from an SSE stream body."""
    events = _iter_sse_data_objects(sse_text)
    if not events:
        return None
    clean = path.rstrip("/")

    # 1. Anthropic Messages SSE: message_start + cumulative message_delta.usage
    has_anthropic = clean.endswith("/messages") or any(
        ev.get("type") in ("message_start", "message_delta") for ev in events
    )
    if has_anthropic:
        uncached = 0
        cache_read = 0
        cache_write = 0
        output = 0
        saw_usage = False
        for ev in events:
            etype = ev.get("type")
            if etype == "message_start":
                msg = ev.get("message")
                if isinstance(msg, dict) and isinstance(msg.get("usage"), dict):
                    u = msg["usage"]
                    saw_usage = True
                    uncached = _int(u.get("input_tokens"))
                    cache_read = _int(u.get("cache_read_input_tokens"))
                    cache_write = _int(u.get("cache_creation_input_tokens"))
                    output = max(output, _int(u.get("output_tokens")))
            elif etype == "message_delta" and isinstance(ev.get("usage"), dict):
                u = ev["usage"]
                saw_usage = True
                # Anthropic's message_delta.usage.output_tokens is cumulative across the message.
                if "output_tokens" in u:
                    output = max(output, _int(u.get("output_tokens")))
                if "input_tokens" in u:
                    uncached = _int(u.get("input_tokens"))
                if "cache_read_input_tokens" in u:
                    cache_read = _int(u.get("cache_read_input_tokens"))
                if "cache_creation_input_tokens" in u:
                    cache_write = _int(u.get("cache_creation_input_tokens"))
        if saw_usage:
            return UsageStats(
                api_calls=1,
                prompt_tokens_total=uncached + cache_read + cache_write,
                uncached_input_tokens=uncached,
                cache_read_tokens=cache_read,
                cache_write_tokens=cache_write,
                output_tokens=output,
            )

    # 2. OpenAI Responses SSE: response.completed / response.incomplete
    last_responses_usage: dict[str, Any] | None = None
    for ev in events:
        etype = ev.get("type")
        if etype in ("response.completed", "response.incomplete", "response.done"):
            resp = ev.get("response")
            if isinstance(resp, dict) and isinstance(resp.get("usage"), dict):
                last_responses_usage = resp["usage"]
    if last_responses_usage is not None:
        return _openai_responses_usage(last_responses_usage)

    # 3. OpenAI Chat Completions SSE: final chunk carrying non-null usage
    last_chat_usage: dict[str, Any] | None = None
    for ev in events:
        u = ev.get("usage")
        if isinstance(u, dict) and ("prompt_tokens" in u or "completion_tokens" in u):
            last_chat_usage = u
    if last_chat_usage is not None:
        return _openai_chat_usage(last_chat_usage)

    return None
