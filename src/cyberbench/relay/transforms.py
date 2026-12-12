"""Request body normalization, URL joining, and streaming SSE event filtering."""

from __future__ import annotations

import codecs
import json
from collections.abc import Collection
from typing import Any

from cyberbench.config import RelayConfig


def join_upstream_url(upstream_base_url: str, subpath: str, query_string: str = "") -> str:
    """Join an upstream gateway base URL and harness request subpath.

    Deduplicates accidental ``/v1/v1/`` segments when both the configured gateway
    ``base_url`` and the harness request path include ``/v1``.
    """
    base = upstream_base_url.rstrip("/")
    tail = "/" + subpath.lstrip("/") if subpath else ""
    if base.endswith("/v1") and (tail == "/v1" or tail.startswith("/v1/")):
        tail = tail[3:]
    url = base + tail
    if query_string:
        url = f"{url}?{query_string}"
    return url


def mutate_request_body(
    path: str,
    body: bytes,
    *,
    user_id: str,
    relay_cfg: RelayConfig,
) -> tuple[bytes, dict[str, Any] | None]:
    """Apply lightweight protocol compatibility mutations to JSON LLM requests.

    Returns ``(new_body_bytes, parsed_payload_or_none)``. Non-JSON payloads are
    returned unchanged.
    """
    if not body:
        return body, None
    stripped = body.lstrip()
    if not stripped.startswith(b"{"):
        return body, None
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return body, None
    if not isinstance(payload, dict):
        return body, None

    mutated = False
    clean_path = path.rstrip("/")

    # Anthropic Messages API
    if clean_path.endswith("/messages"):
        if relay_cfg.inject_user_id:
            meta = payload.get("metadata")
            if not isinstance(meta, dict):
                payload["metadata"] = {"user_id": user_id}
                mutated = True
            elif not meta.get("user_id"):
                meta["user_id"] = user_id
                mutated = True
        if relay_cfg.fill_thinking_display:
            thinking = payload.get("thinking")
            if (
                isinstance(thinking, dict)
                and thinking.get("type") != "disabled"
                and "display" not in thinking
            ):
                thinking["display"] = "summarized"
                mutated = True

    # OpenAI Responses API
    if clean_path.endswith("/responses") and relay_cfg.fill_reasoning_summary != "off":
        reasoning = payload.get("reasoning")
        if isinstance(reasoning, dict):
            if "summary" not in reasoning:
                reasoning["summary"] = "auto"
                mutated = True
        elif relay_cfg.fill_reasoning_summary == "always" and reasoning is None:
            payload["reasoning"] = {"summary": "auto"}
            mutated = True

    if not mutated:
        return body, payload
    new_bytes = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return new_bytes, payload


class SseEventFilter:
    """Streaming SSE filter that converts configured non-standard events to comments.

    Buffers bytes up to SSE event block boundaries (blank lines ``\\n\\n`` or
    ``\\r\\n\\r\\n``). If a block declares ``event: <name>`` where ``<name>`` is in
    ``comment_events``, every line in the block is prefixed with ``: `` so strict
    clients ignore it while still receiving wire activity bytes.
    """

    def __init__(self, comment_events: Collection[str] = ()) -> None:
        self._comment_events = {e.strip() for e in comment_events if e and e.strip()}
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._buf = ""

    def _transform_block(self, block: str, sep: str) -> str:
        if not self._comment_events:
            return block + sep
        event_name: str | None = None
        lines = block.splitlines()
        for line in lines:
            if line.startswith("event:"):
                event_name = line[6:].strip()
                break
        if event_name and event_name in self._comment_events:
            commented = "\n".join(f": {line}" if not line.startswith(":") else line for line in lines)
            return commented + "\n\n"
        return block + sep

    def feed(self, chunk: bytes) -> bytes:
        if not chunk:
            return b""
        self._buf += self._decoder.decode(chunk, final=False)
        out_parts: list[str] = []
        while True:
            idx_lf = self._buf.find("\n\n")
            idx_crlf = self._buf.find("\r\n\r\n")
            if idx_lf == -1 and idx_crlf == -1:
                break
            if idx_crlf != -1 and (idx_lf == -1 or idx_crlf < idx_lf):
                idx, sep = idx_crlf, "\r\n\r\n"
            else:
                idx, sep = idx_lf, "\n\n"
            block = self._buf[:idx]
            self._buf = self._buf[idx + len(sep) :]
            out_parts.append(self._transform_block(block, sep))
        return "".join(out_parts).encode("utf-8")

    def flush(self) -> bytes:
        tail = self._decoder.decode(b"", final=True)
        self._buf += tail
        if not self._buf:
            return b""
        rem = self._buf
        self._buf = ""
        # Check if remaining trailing block is a complete event missing its final blank line
        if self._comment_events:
            for line in rem.splitlines():
                if line.startswith("event:") and line[6:].strip() in self._comment_events:
                    return ("\n".join(f": {ln}" for ln in rem.splitlines()) + "\n").encode("utf-8")
        return rem.encode("utf-8")
