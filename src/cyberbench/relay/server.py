"""Background thread-hosted aiohttp HTTP Relay server.

Features:
- Per-rollout route isolation at ``/r/<route_id>/<subpath>`` with 256-bit ephemeral
  container tokens; the real upstream API key stays strictly on the host.
- Transparent SSE and JSON forwarding with optional protocol transforms
  (``metadata.user_id``, ``thinking.display``, ``reasoning.summary``, SSE event
  comment filtering).
- Redacted ``wire.jsonl`` recording and unified cross-provider token/cache accounting.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import re
import secrets
import socket
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import aiohttp
from aiohttp import web

from cyberbench.config import GatewayConfig, RelayConfig
from cyberbench.models import UsageStats, utc_now_iso
from cyberbench.redaction import SecretRegistry
from cyberbench.relay.transforms import SseEventFilter, join_upstream_url, mutate_request_body
from cyberbench.relay.usage import extract_usage_from_json, extract_usage_from_sse

logger = logging.getLogger("cyberbench.relay")

_HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "host",
        "content-length",
        "content-encoding",
    }
)

_MAX_WIRE_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB capture cap per exchange


def _safe_slug(value: str, max_len: int = 40) -> str:
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "-", value).strip("-")
    return (slug or "unit")[:max_len]


def _can_bind_ipv4(ip: str) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((ip, 0))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def resolve_docker_bridge_gateway(docker_executable: str = "docker", network: str = "bridge") -> str:
    """Resolve a bindable Docker bridge gateway IP, falling back to 0.0.0.0."""
    if network == "host":
        return "127.0.0.1"
    try:
        res = subprocess.run(
            [
                docker_executable,
                "network",
                "inspect",
                network,
                "--format",
                "{{(index .IPAM.Config 0).Gateway}}",
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        ip = (res.stdout or "").strip()
        if res.returncode == 0 and ip and re.match(r"^\d+\.\d+\.\d+\.\d+$", ip) and _can_bind_ipv4(ip):
            return ip
    except Exception:
        pass
    return "0.0.0.0"


@dataclass
class _RouteState:
    route_id: str
    run_id: str
    unit_id: str
    token: str
    user_id: str
    upstream_base_url: str
    upstream_api_key: str
    auth_header: str
    extra_headers: dict[str, str]
    timeout_s: int
    wire_log_path: Path | None
    usage: UsageStats = field(default_factory=UsageStats)
    lock: threading.Lock = field(default_factory=threading.Lock)


@dataclass(frozen=True)
class RegisteredRoute:
    route_id: str
    token: str
    container_host: str
    port: int

    def container_base_url(self, *, v1: bool = False) -> str:
        base = f"http://{self.container_host}:{self.port}/r/{self.route_id}"
        return f"{base}/v1" if v1 else base

    def host_base_url(self, *, v1: bool = False, host: str = "127.0.0.1") -> str:
        base = f"http://{host}:{self.port}/r/{self.route_id}"
        return f"{base}/v1" if v1 else base


class RelayServer:
    """Host-side HTTP reverse proxy running in a dedicated background asyncio thread."""

    def __init__(
        self,
        relay_cfg: RelayConfig,
        registry: SecretRegistry,
        *,
        docker_executable: str = "docker",
        docker_network: str = "bridge",
    ) -> None:
        self._cfg = relay_cfg
        self._registry = registry
        self._docker_executable = docker_executable
        self._docker_network = docker_network

        self._routes: dict[str, _RouteState] = {}
        self._routes_lock = threading.Lock()

        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._runner: web.AppRunner | None = None
        self._client: aiohttp.ClientSession | None = None
        self._ready = threading.Event()
        self._startup_error: BaseException | None = None

        self.bind_host: str = ""
        self.port: int = 0

    def _resolve_bind_host(self) -> str:
        if self._cfg.bind_host == "auto":
            return resolve_docker_bridge_gateway(self._docker_executable, self._docker_network)
        return self._cfg.bind_host

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self.bind_host = self._resolve_bind_host()
        self._ready.clear()
        self._startup_error = None
        self._thread = threading.Thread(target=self._run_loop, name="cyberbench-relay", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=15.0)
        if self._startup_error is not None:
            raise RuntimeError(
                f"Failed to start RelayServer on {self.bind_host}: {self._startup_error}"
            ) from (self._startup_error)
        if not self._ready.is_set() or self.port <= 0:
            raise RuntimeError("RelayServer did not become ready within 15s")
        logger.info("RelayServer listening on %s:%d", self.bind_host, self.port)

    def stop(self) -> None:
        loop = self._loop
        thread = self._thread
        if loop is None or thread is None:
            return
        if loop.is_running():
            fut = asyncio.run_coroutine_threadsafe(self._shutdown(), loop)
            try:
                fut.result(timeout=10.0)
            except Exception as exc:
                logger.warning("Error during RelayServer shutdown: %s", exc)
            loop.call_soon_threadsafe(loop.stop)
        thread.join(timeout=10.0)
        self._loop = None
        self._thread = None

    def register_route(
        self,
        *,
        run_id: str,
        unit_id: str,
        gateway: GatewayConfig,
        wire_log_path: Path | None = None,
        container_host: str | None = None,
    ) -> RegisteredRoute:
        upstream_key = gateway.resolve_api_key(self._registry)
        ephemeral_token = f"cb-relay-{secrets.token_urlsafe(24)}"
        self._registry.register(ephemeral_token)

        route_id = f"{_safe_slug(run_id, 24)}--{_safe_slug(unit_id, 40)}--{secrets.token_hex(4)}"
        user_id = hashlib.sha256(f"{run_id}:{unit_id}".encode()).hexdigest()[:32]
        state = _RouteState(
            route_id=route_id,
            run_id=run_id,
            unit_id=unit_id,
            token=ephemeral_token,
            user_id=user_id,
            upstream_base_url=gateway.base_url,
            upstream_api_key=upstream_key,
            auth_header=gateway.auth_header,
            extra_headers=dict(gateway.extra_headers),
            timeout_s=gateway.timeout_s,
            wire_log_path=wire_log_path,
        )
        with self._routes_lock:
            self._routes[route_id] = state
        eff_host = container_host or (
            "127.0.0.1" if self._docker_network == "host" else self._cfg.container_host
        )
        return RegisteredRoute(
            route_id=route_id, token=ephemeral_token, container_host=eff_host, port=self.port
        )

    def unregister_route(self, route_id: str) -> UsageStats:
        with self._routes_lock:
            state = self._routes.pop(route_id, None)
        if state is None:
            return UsageStats()
        with state.lock:
            return state.usage.model_copy(deep=True)

    def get_route_usage(self, route_id: str) -> UsageStats:
        with self._routes_lock:
            state = self._routes.get(route_id)
        if state is None:
            return UsageStats()
        with state.lock:
            return state.usage.model_copy(deep=True)

    # ------------------------------------------------------------------
    # Asyncio event loop & HTTP handlers
    # ------------------------------------------------------------------

    def _run_loop(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        try:
            loop.run_until_complete(self._startup())
        except BaseException as exc:
            self._startup_error = exc
            self._ready.set()
            loop.close()
            return
        self._ready.set()
        try:
            loop.run_forever()
        finally:
            pending = asyncio.all_tasks(loop)
            for task in pending:
                task.cancel()
            if pending:
                loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            loop.close()

    async def _startup(self) -> None:
        app = web.Application(client_max_size=64 * 1024 * 1024)
        app.router.add_get("/health", self._handle_health)
        app.router.add_route("*", "/r/{route_id}/{subpath:.*}", self._handle_proxy)
        app.router.add_route("*", "/r/{route_id}", self._handle_proxy)

        self._client = aiohttp.ClientSession(auto_decompress=True)
        self._runner = web.AppRunner(app, access_log=None)
        try:
            await self._runner.setup()
            site = web.TCPSite(self._runner, host=self.bind_host, port=self._cfg.port)
            await site.start()
            sockets = site._server.sockets if site._server else []
            if not sockets:
                raise RuntimeError("RelayServer failed to bind a listening socket")
            self.port = int(sockets[0].getsockname()[1])
        except BaseException:
            await self._shutdown()
            raise

    async def _shutdown(self) -> None:
        if self._client is not None:
            await self._client.close()
            self._client = None
        if self._runner is not None:
            await self._runner.cleanup()
            self._runner = None

    async def _handle_health(self, _request: web.Request) -> web.Response:
        return web.json_response({"status": "ok"})

    @staticmethod
    def _extract_incoming_token(request: web.Request) -> tuple[str | None, str]:
        """Return ``(token, header_style)`` where style is ``'x-api-key'`` or ``'bearer'``."""
        x_key = request.headers.get("x-api-key")
        if x_key:
            return x_key.strip(), "x-api-key"
        auth = request.headers.get("authorization")
        if auth:
            parts = auth.strip().split(None, 1)
            if len(parts) == 2 and parts[0].lower() == "bearer":
                return parts[1].strip(), "bearer"
            return auth.strip(), "bearer"
        api_key = request.headers.get("api-key")
        if api_key:
            return api_key.strip(), "x-api-key"
        return None, "bearer"

    def _build_upstream_headers(
        self,
        request: web.Request,
        state: _RouteState,
        subpath: str,
        incoming_style: str,
    ) -> dict[str, str]:
        headers: dict[str, str] = {}
        for k, v in request.headers.items():
            kl = k.lower()
            if kl in _HOP_BY_HOP or kl in ("authorization", "x-api-key", "api-key", "accept-encoding"):
                continue
            headers[k] = v
        # Request uncompressed responses so SSE filtering & wire capture stay clean.
        headers["Accept-Encoding"] = "identity"

        # Inject upstream authentication
        style = state.auth_header
        if style == "auto":
            style = (
                "x-api-key"
                if (incoming_style == "x-api-key" or subpath.rstrip("/").endswith("/messages"))
                else "bearer"
            )
        if style == "x-api-key":
            headers["x-api-key"] = state.upstream_api_key
        else:
            headers["Authorization"] = f"Bearer {state.upstream_api_key}"

        for ek, ev in state.extra_headers.items():
            headers[ek] = ev
        return headers

    def _record_wire(self, state: _RouteState, record: dict[str, Any]) -> None:
        if state.wire_log_path is None:
            return
        scrubbed = self._registry.scrub_obj(record)
        line = json.dumps(scrubbed, ensure_ascii=False) + "\n"
        with state.lock:
            state.wire_log_path.parent.mkdir(parents=True, exist_ok=True)
            with state.wire_log_path.open("a", encoding="utf-8") as fh:
                fh.write(line)

    def _record_usage(self, state: _RouteState, delta: UsageStats | None, *, failed: bool = False) -> None:
        with state.lock:
            if delta is not None:
                state.usage = state.usage.add(delta)
            elif failed:
                state.usage = state.usage.add(UsageStats(api_calls=1, failed_api_calls=1))

    async def _handle_proxy(self, request: web.Request) -> web.StreamResponse:
        route_id = request.match_info.get("route_id", "")
        subpath = request.match_info.get("subpath", "")

        with self._routes_lock:
            state = self._routes.get(route_id)
        if state is None:
            return web.json_response({"error": "unknown relay route"}, status=404)

        incoming_token, incoming_style = self._extract_incoming_token(request)
        if not incoming_token or not hmac.compare_digest(incoming_token, state.token):
            return web.json_response({"error": "invalid relay token"}, status=401)

        started = time.monotonic()
        started_iso = utc_now_iso()
        raw_req_body = await request.read()
        norm_subpath = "/" + subpath.lstrip("/") if subpath else "/"
        req_body, req_json = mutate_request_body(
            norm_subpath,
            raw_req_body,
            user_id=state.user_id,
            relay_cfg=self._cfg,
        )
        upstream_url = join_upstream_url(state.upstream_base_url, norm_subpath, request.query_string)
        upstream_headers = self._build_upstream_headers(request, state, norm_subpath, incoming_style)

        assert self._client is not None
        timeout = aiohttp.ClientTimeout(total=state.timeout_s, sock_read=state.timeout_s)
        try:
            async with self._client.request(
                request.method,
                upstream_url,
                headers=upstream_headers,
                data=req_body,
                timeout=timeout,
            ) as upstream_resp:
                resp_status = upstream_resp.status
                content_type = upstream_resp.headers.get("Content-Type", "")
                is_sse = "text/event-stream" in content_type.lower()

                resp_headers = {
                    k: v for k, v in upstream_resp.headers.items() if k.lower() not in _HOP_BY_HOP
                }

                if is_sse:
                    stream_resp = web.StreamResponse(status=resp_status, headers=resp_headers)
                    await stream_resp.prepare(request)
                    sse_filter = SseEventFilter(self._cfg.comment_sse_events)
                    raw_capture = bytearray()
                    truncated = False
                    client_closed_early = False
                    async for chunk in upstream_resp.content.iter_any():
                        if not chunk:
                            continue
                        if len(raw_capture) < _MAX_WIRE_BODY_BYTES:
                            take = _MAX_WIRE_BODY_BYTES - len(raw_capture)
                            raw_capture.extend(chunk[:take])
                            if len(chunk) > take:
                                truncated = True
                        else:
                            truncated = True
                        filtered = sse_filter.feed(chunk)
                        if filtered and not client_closed_early:
                            try:
                                await stream_resp.write(filtered)
                            except (ConnectionResetError, BrokenPipeError):
                                client_closed_early = True
                                break
                    if not client_closed_early:
                        tail = sse_filter.flush()
                        try:
                            if tail:
                                await stream_resp.write(tail)
                            await stream_resp.write_eof()
                        except (ConnectionResetError, BrokenPipeError):
                            client_closed_early = True

                    sse_text = raw_capture.decode("utf-8", errors="replace")
                    usage = extract_usage_from_sse(norm_subpath, sse_text)
                    self._record_usage(state, usage, failed=resp_status >= 400)
                    self._record_wire(
                        state,
                        {
                            "ts": started_iso,
                            "duration_s": round(time.monotonic() - started, 4),
                            "method": request.method,
                            "path": norm_subpath,
                            "status": resp_status,
                            "is_sse": True,
                            "client_closed_early": client_closed_early,
                            "request_headers": dict(request.headers),
                            "request_body": req_json
                            if req_json is not None
                            else req_body[:_MAX_WIRE_BODY_BYTES].decode("utf-8", errors="replace"),
                            "response_headers": resp_headers,
                            "response_body": sse_text,
                            "response_truncated": truncated,
                            "usage": usage.model_dump() if usage else None,
                        },
                    )
                    return stream_resp

                # Non-streaming response
                resp_body = await upstream_resp.read()
                resp_json: Any = None
                usage = None
                if resp_body and resp_body.lstrip().startswith(b"{"):
                    try:
                        resp_json = json.loads(resp_body.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        resp_json = None
                if isinstance(resp_json, dict) and resp_status < 400:
                    usage = extract_usage_from_json(norm_subpath, resp_json)
                self._record_usage(state, usage, failed=resp_status >= 400)
                self._record_wire(
                    state,
                    {
                        "ts": started_iso,
                        "duration_s": round(time.monotonic() - started, 4),
                        "method": request.method,
                        "path": norm_subpath,
                        "status": resp_status,
                        "is_sse": False,
                        "request_headers": dict(request.headers),
                        "request_body": req_json
                        if req_json is not None
                        else req_body[:_MAX_WIRE_BODY_BYTES].decode("utf-8", errors="replace"),
                        "response_headers": resp_headers,
                        "response_body": resp_json
                        if resp_json is not None
                        else resp_body[:_MAX_WIRE_BODY_BYTES].decode("utf-8", errors="replace"),
                        "response_truncated": len(resp_body) > _MAX_WIRE_BODY_BYTES,
                        "usage": usage.model_dump() if usage else None,
                    },
                )
                return web.Response(status=resp_status, body=resp_body, headers=resp_headers)
        except Exception as exc:
            self._record_usage(state, None, failed=True)
            self._record_wire(
                state,
                {
                    "ts": started_iso,
                    "duration_s": round(time.monotonic() - started, 4),
                    "method": request.method,
                    "path": norm_subpath,
                    "status": 502,
                    "error": f"{type(exc).__name__}: {exc}",
                },
            )
            return web.json_response({"error": f"relay upstream error: {type(exc).__name__}"}, status=502)
