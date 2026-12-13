"""Tests for local HTTP RelayServer, credential swap, SSE filter, transforms, and usage."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from cyberbench.config import GatewayConfig, RelayConfig
from cyberbench.redaction import REDACTED, SecretRegistry
from cyberbench.relay.server import RelayServer
from cyberbench.relay.transforms import SseEventFilter, join_upstream_url
from tests.conftest import MockUpstreamLLMServer


def test_join_upstream_url_dedups_v1() -> None:
    assert join_upstream_url("https://gw.test/v1", "/v1/responses") == "https://gw.test/v1/responses"
    assert join_upstream_url("https://gw.test/v1/", "v1/messages", "beta=true") == (
        "https://gw.test/v1/messages?beta=true"
    )
    assert join_upstream_url("https://gw.test", "/v1/messages") == "https://gw.test/v1/messages"


def test_sse_event_filter_comments_nonstandard_events_across_chunks() -> None:
    flt = SseEventFilter(["response.metadata", "keepalive"])
    raw = (
        b"event: response.metadata\n"
        b'data: {"foo":"bar"}\n\n'
        b"event: response.completed\n"
        b'data: {"ok":true}\n\n'
        b"event: keepalive\n"
        b"data: {}\n\n"
    )
    # Feed byte-by-byte / small chunks to exercise boundary buffering.
    out = b"".join(flt.feed(raw[i : i + 7]) for i in range(0, len(raw), 7)) + flt.flush()
    text = out.decode("utf-8")
    assert ": event: response.metadata" in text
    assert ': data: {"foo":"bar"}' in text
    assert ": event: keepalive" in text
    assert 'event: response.completed\ndata: {"ok":true}\n\n' in text


def test_relay_auth_credential_swap_transforms_sse_and_usage(tmp_path: Path) -> None:
    upstream = MockUpstreamLLMServer()
    upstream.start()
    real_key = "sk-real-upstream-secret-9876543210"
    registry = SecretRegistry()
    relay = RelayServer(RelayConfig(bind_host="127.0.0.1", port=0), registry)
    relay.start()

    try:
        wire_path = tmp_path / "wire.jsonl"
        gw = GatewayConfig(base_url=upstream.base_url + "/v1", api_key=real_key)
        route = relay.register_route(
            run_id="run-1",
            unit_id="claude/task-1/rollout_0",
            gateway=gw,
            wire_log_path=wire_path,
            container_host="127.0.0.1",
        )
        assert route.token != real_key

        # 1. Invalid token -> 401
        bad_req = urllib.request.Request(
            route.host_base_url(v1=True) + "/messages",
            data=b'{"model":"claude"}',
            headers={"x-api-key": "wrong-token", "Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(bad_req, timeout=5)
        assert exc_info.value.code == 401

        # 2. Unknown route -> 404
        unknown_req = urllib.request.Request(
            f"http://127.0.0.1:{relay.port}/r/no-such-route/v1/messages",
            data=b"{}",
            headers={"x-api-key": route.token},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(unknown_req, timeout=5)
        assert exc_info.value.code == 404

        # 3. Valid Anthropic SSE request: verify credential swap, metadata.user_id, thinking.display, SSE filter
        anth_req = urllib.request.Request(
            route.host_base_url(v1=False) + "/v1/messages",
            data=json.dumps(
                {"model": "claude-sonnet-4-6", "stream": True, "thinking": {"type": "adaptive"}}
            ).encode(),
            headers={"x-api-key": route.token, "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(anth_req, timeout=5) as resp:
            sse_body = resp.read().decode("utf-8")
        assert ": event: keepalive" in sse_body
        assert "event: message_delta" in sse_body

        # Check upstream received real_key (not route.token) and injected fields
        last_up = upstream.received[-1]
        assert last_up["headers"].get("x-api-key") == real_key
        assert route.token not in json.dumps(last_up["headers"])
        assert last_up["body"]["metadata"]["user_id"]
        assert last_up["body"]["thinking"]["display"] == "summarized"

        # 4. Valid OpenAI Responses SSE request: verify reasoning.summary + response.metadata comment + usage
        resp_req = urllib.request.Request(
            route.host_base_url(v1=True) + "/responses",
            data=json.dumps(
                {"model": "gpt-5.3-codex", "stream": True, "reasoning": {"effort": "high"}}
            ).encode(),
            headers={"Authorization": f"Bearer {route.token}", "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(resp_req, timeout=5) as resp:
            resp_sse = resp.read().decode("utf-8")
        assert ": event: response.metadata" in resp_sse
        assert upstream.received[-1]["headers"].get("Authorization") == f"Bearer {real_key}"
        assert upstream.received[-1]["body"]["reasoning"]["summary"] == "auto"

        # 5. Valid OpenAI Chat non-streaming JSON request
        chat_req = urllib.request.Request(
            route.host_base_url(v1=True) + "/chat/completions",
            data=json.dumps({"model": "mimo", "stream": False}).encode(),
            headers={"Authorization": f"Bearer {route.token}", "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(chat_req, timeout=5) as resp:
            assert resp.status == 200

        usage = relay.unregister_route(route.route_id)
        # Anthropic SSE: 100 uncached + 400 cache_read + 50 cache_write = 550 prompt, 42 output (cumulative, not 5+42!)
        # OpenAI Responses SSE: 500 prompt (150 uncached + 350 cache_read), 80 output, 30 reasoning
        # OpenAI Chat JSON: 200 prompt (150 uncached + 50 cache_read), 25 output, 5 reasoning
        assert usage.api_calls == 3
        assert usage.failed_api_calls == 0
        assert usage.prompt_tokens_total == 550 + 500 + 200
        assert usage.uncached_input_tokens == 100 + 150 + 150
        assert usage.cache_read_tokens == 400 + 350 + 50
        assert usage.cache_write_tokens == 50
        assert usage.output_tokens == 42 + 80 + 25
        assert usage.reasoning_tokens == 35

        # 6. Verify wire.jsonl scrubbed BOTH real_key and ephemeral route.token
        wire_text = wire_path.read_text(encoding="utf-8")
        assert real_key not in wire_text
        assert route.token not in wire_text
        assert REDACTED in wire_text
        assert len(wire_text.splitlines()) == 3
    finally:
        relay.stop()
        upstream.stop()


def test_relay_sse_client_early_close_preserves_status_and_usage(tmp_path: Path) -> None:
    """Clients like Codex close the socket immediately on response.completed before EOF."""
    import http.client
    import time
    from urllib.parse import urlparse

    upstream = MockUpstreamLLMServer()
    upstream.start()
    registry = SecretRegistry()
    real_key = "sk-early-close-test-999999"
    registry.register(real_key)
    relay = RelayServer(RelayConfig(bind_host="127.0.0.1", port=0), registry)
    relay.start()
    try:
        wire_path = tmp_path / "wire-early.jsonl"
        gw = GatewayConfig(base_url=upstream.base_url + "/v1", api_key=real_key, auth_header="bearer")
        route = relay.register_route(
            run_id="run-early",
            unit_id="u-early",
            gateway=gw,
            wire_log_path=wire_path,
        )
        parsed = urlparse(route.host_base_url(v1=True))
        conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=10)
        conn.request(
            "POST",
            f"{parsed.path}/responses",
            body=json.dumps({"model": "gpt-6.1-sol", "stream": True, "input": "hi"}).encode(),
            headers={"Authorization": f"Bearer {route.token}", "Content-Type": "application/json"},
        )
        resp = conn.getresponse()
        assert resp.status == 200
        # Read until response.completed arrives, then abruptly close TCP socket before EOF.
        buf = b""
        while b"response.completed" not in buf:
            chunk = resp.read1(128)
            if not chunk:
                break
            buf += chunk
        conn.close()

        # Give relay coroutine a moment to finalize wire/usage.
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and not wire_path.is_file():
            time.sleep(0.05)

        usage = relay.unregister_route(route.route_id)
        assert usage.failed_api_calls == 0
        assert usage.prompt_tokens_total == 500
        assert usage.output_tokens == 80
        rec = json.loads(wire_path.read_text(encoding="utf-8").splitlines()[0])
        assert rec["status"] == 200
    finally:
        relay.stop()
        upstream.stop()

