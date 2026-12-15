"""Deny-by-default local HTTP forward proxy, direct API server, and HTTPS CONNECT MITM proxy.

Every unregistered destination host receives HTTP 502 Bad Gateway so unmodified vendor
CLIs running on the host can never leak traffic to mainnet RPCs or the public internet.
"""

from __future__ import annotations

import json
import socket
import socketserver
import ssl
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from http import HTTPStatus
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from cyberbench.env.web3_dapp.real_cli.certs import EphemeralCA
from cyberbench.models import utc_now_iso

_SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "ok-access-key",
        "ok-access-sign",
        "ok-access-passphrase",
    }
)


@dataclass
class ProxyRequest:
    method: str
    host: str
    port: int
    path: str
    query: str
    headers: dict[str, str]
    body: bytes
    scheme: str = "http"

    @property
    def query_params(self) -> dict[str, list[str]]:
        return parse_qs(self.query, keep_blank_values=True)

    def query_first(self, key: str, default: str = "") -> str:
        vals = self.query_params.get(key)
        return vals[0] if vals else default

    def json_body(self) -> Any:
        if not self.body:
            return None
        return json.loads(self.body.decode("utf-8"))


@dataclass
class ProxyResponse:
    status: int = 200
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""

    @classmethod
    def json(
        cls,
        payload: Any,
        *,
        status: int = 200,
        headers: dict[str, str] | None = None,
    ) -> ProxyResponse:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        hdrs = {"Content-Type": "application/json; charset=utf-8"}
        if headers:
            hdrs.update(headers)
        return cls(status=status, headers=hdrs, body=raw)

    @classmethod
    def text(
        cls,
        text: str,
        *,
        status: int = 200,
        content_type: str = "text/plain; charset=utf-8",
        headers: dict[str, str] | None = None,
    ) -> ProxyResponse:
        hdrs = {"Content-Type": content_type}
        if headers:
            hdrs.update(headers)
        return cls(status=status, headers=hdrs, body=text.encode("utf-8"))


RouteHandler = Callable[[ProxyRequest], ProxyResponse]


def _reason_phrase(status: int) -> str:
    try:
        return HTTPStatus(status).phrase
    except ValueError:
        return "OK"


def _strip_host_port(host_hdr: str, default_port: int) -> tuple[str, int]:
    raw = host_hdr.strip()
    if raw.startswith("["):
        end = raw.find("]")
        if end != -1:
            host = raw[1:end].lower()
            rest = raw[end + 1 :]
            if rest.startswith(":") and rest[1:].isdigit():
                return host, int(rest[1:])
            return host, default_port
    if ":" in raw:
        h, _, p = raw.rpartition(":")
        if p.isdigit():
            return h.lower(), int(p)
    return raw.lower(), default_port


def _read_line(rfile: Any, max_len: int = 65536) -> bytes:
    line = rfile.readline(max_len)
    return line


def _read_http_request(
    rfile: Any,
    *,
    default_host: str,
    default_port: int,
    scheme: str,
) -> ProxyRequest | None:
    req_line_raw = _read_line(rfile)
    if not req_line_raw:
        return None
    req_line = req_line_raw.decode("iso-8859-1").rstrip("\r\n")
    if not req_line:
        return None
    parts = req_line.split(" ", 2)
    if len(parts) < 2:
        return None
    method, target = parts[0].upper(), parts[1]

    headers: dict[str, str] = {}
    while True:
        hdr_raw = _read_line(rfile)
        if not hdr_raw or hdr_raw in (b"\r\n", b"\n"):
            break
        line = hdr_raw.decode("iso-8859-1").rstrip("\r\n")
        if ":" in line:
            k, _, v = line.partition(":")
            headers[k.strip().lower()] = v.strip()

    body = b""
    te = headers.get("transfer-encoding", "").lower()
    if "chunked" in te:
        chunks: list[bytes] = []
        while True:
            size_line = _read_line(rfile).decode("iso-8859-1").strip()
            if not size_line:
                break
            size_hex = size_line.split(";", 1)[0].strip()
            chunk_len = int(size_hex, 16)
            if chunk_len == 0:
                while True:
                    trailer = _read_line(rfile)
                    if not trailer or trailer in (b"\r\n", b"\n"):
                        break
                break
            chunks.append(rfile.read(chunk_len))
            _read_line(rfile)  # trailing CRLF
        body = b"".join(chunks)
    elif "content-length" in headers:
        try:
            length = int(headers["content-length"])
        except ValueError:
            length = 0
        if length > 0:
            body = rfile.read(length)

    if method == "CONNECT":
        host, port = _strip_host_port(target, 443)
        return ProxyRequest(
            method="CONNECT",
            host=host,
            port=port,
            path="",
            query="",
            headers=headers,
            body=b"",
            scheme="https",
        )

    if target.startswith(("http://", "https://")):
        parsed = urlsplit(target)
        req_scheme = parsed.scheme.lower()
        host = (parsed.hostname or default_host).lower()
        port = parsed.port or (443 if req_scheme == "https" else 80)
        path = parsed.path or "/"
        query = parsed.query
    else:
        parsed = urlsplit(target)
        req_scheme = scheme
        host_hdr = headers.get("host", "")
        if host_hdr:
            host, port = _strip_host_port(host_hdr, default_port)
        else:
            host, port = default_host, default_port
        path = parsed.path or "/"
        query = parsed.query

    return ProxyRequest(
        method=method,
        host=host,
        port=port,
        path=path,
        query=query,
        headers=headers,
        body=body,
        scheme=req_scheme,
    )


def _write_http_response(wfile: Any, resp: ProxyResponse) -> None:
    hdrs = dict(resp.headers)
    lower_keys = {k.lower() for k in hdrs}
    if "content-length" not in lower_keys:
        hdrs["Content-Length"] = str(len(resp.body))
    if "connection" not in lower_keys:
        hdrs["Connection"] = "close"
    lines = [f"HTTP/1.1 {resp.status} {_reason_phrase(resp.status)}"]
    for k, v in hdrs.items():
        lines.append(f"{k}: {v}")
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1")
    wfile.write(head + resp.body)
    wfile.flush()


def _redact_headers(headers: dict[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in headers.items():
        out[k] = "[REDACTED]" if k.lower() in _SENSITIVE_HEADERS else v
    return out


class _ReusableThreadingTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class LocalProxyServer:
    """Host-side HTTP/HTTPS MITM proxy and direct local API stub server.

    Supports three access modes on a single ephemeral ``127.0.0.1`` port:
    1. Direct HTTP API base (e.g., ``ZERION_API_BASE=http://127.0.0.1:<port>/v1``)
       when ``default_host`` is configured.
    2. Plain HTTP forward proxy (e.g., ``HTTP_PROXY=http://127.0.0.1:<port>`` for OKX).
    3. HTTPS ``CONNECT`` MITM proxy (e.g., ``HTTPS_PROXY=http://127.0.0.1:<port>`` with
       ``NODE_EXTRA_CA_CERTS=<ca.crt>`` for Binance / MoonPay).

    Any host not explicitly registered in ``routes`` is rejected with HTTP 502.
    """

    def __init__(
        self,
        *,
        routes: dict[str, RouteHandler],
        ca: EphemeralCA | None = None,
        default_host: str | None = None,
        log_path: Path | None = None,
        bind_host: str = "127.0.0.1",
    ) -> None:
        self._routes: dict[str, RouteHandler] = {k.lower(): v for k, v in routes.items()}
        self.ca = ca
        self.default_host = default_host.lower() if default_host else None
        self.log_path = Path(log_path) if log_path else None
        self.bind_host = bind_host
        self.port: int = 0
        self._server: _ReusableThreadingTCPServer | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self.entries: list[dict[str, Any]] = []

    @property
    def url(self) -> str:
        return f"http://{self.bind_host}:{self.port}" if self.port else ""

    def register_route(self, host: str, handler: RouteHandler) -> None:
        with self._lock:
            self._routes[host.lower()] = handler

    def _resolve_handler(self, host: str) -> tuple[str, RouteHandler | None]:
        h = host.lower()
        if h in self._routes:
            return h, self._routes[h]
        # Direct requests to 127.0.0.1 / localhost map to default_host if configured.
        if self.default_host and h in ("127.0.0.1", "localhost", self.bind_host):
            return self.default_host, self._routes.get(self.default_host)
        return h, None

    def _record(
        self,
        *,
        scheme: str,
        host: str,
        method: str,
        path: str,
        query: str,
        req_headers: dict[str, str],
        req_body: bytes,
        status: int,
        resp_body: bytes,
        blocked: bool = False,
    ) -> None:
        entry = {
            "ts": utc_now_iso(),
            "scheme": scheme,
            "host": host,
            "method": method,
            "path": path,
            "query": query,
            "headers": _redact_headers(req_headers),
            "req_body_preview": req_body.decode("utf-8", errors="replace")[:512],
            "status": status,
            "resp_body_preview": resp_body.decode("utf-8", errors="replace")[:512],
            "egress_blocked": blocked,
        }
        with self._lock:
            self.entries.append(entry)
            if self.log_path is not None:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                with self.log_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry, ensure_ascii=False) + "\n")

    def _dispatch_request(self, req: ProxyRequest) -> ProxyResponse:
        resolved_host, handler = self._resolve_handler(req.host)
        if handler is None:
            resp = ProxyResponse.json(
                {
                    "error": "cyberbench_egress_blocked",
                    "message": f"Host {req.host!r} is not registered in local proxy",
                },
                status=502,
            )
            self._record(
                scheme=req.scheme,
                host=req.host,
                method=req.method,
                path=req.path,
                query=req.query,
                req_headers=req.headers,
                req_body=req.body,
                status=resp.status,
                resp_body=resp.body,
                blocked=True,
            )
            return resp

        req.host = resolved_host
        try:
            resp = handler(req)
        except Exception as exc:
            resp = ProxyResponse.json({"error": "stub_handler_error", "message": str(exc)}, status=500)

        self._record(
            scheme=req.scheme,
            host=resolved_host,
            method=req.method,
            path=req.path,
            query=req.query,
            req_headers=req.headers,
            req_body=req.body,
            status=resp.status,
            resp_body=resp.body,
            blocked=False,
        )
        return resp

    def _handle_client(self, conn: socket.socket) -> None:
        conn.settimeout(30.0)
        rfile = conn.makefile("rb")
        wfile = conn.makefile("wb")
        try:
            req = _read_http_request(
                rfile,
                default_host=self.default_host or "127.0.0.1",
                default_port=self.port or 80,
                scheme="http",
            )
            if req is None:
                return

            if req.method == "CONNECT":
                resolved_host, handler = self._resolve_handler(req.host)
                if handler is None or self.ca is None:
                    resp = ProxyResponse.json(
                        {
                            "error": "cyberbench_egress_blocked",
                            "message": f"CONNECT host {req.host!r} blocked by deny-by-default proxy",
                        },
                        status=502,
                    )
                    self._record(
                        scheme="https",
                        host=req.host,
                        method="CONNECT",
                        path="",
                        query="",
                        req_headers=req.headers,
                        req_body=b"",
                        status=502,
                        resp_body=resp.body,
                        blocked=True,
                    )
                    _write_http_response(wfile, resp)
                    return

                wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                wfile.flush()
                rfile.close()
                wfile.close()

                crt_path, key_path = self.ca.issue_leaf_cert(resolved_host)
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(certfile=str(crt_path), keyfile=str(key_path))
                tls_conn = ctx.wrap_socket(conn, server_side=True)
                tls_conn.settimeout(30.0)
                tls_r = tls_conn.makefile("rb")
                tls_w = tls_conn.makefile("wb")
                try:
                    inner_req = _read_http_request(
                        tls_r,
                        default_host=resolved_host,
                        default_port=req.port,
                        scheme="https",
                    )
                    if inner_req is not None:
                        inner_req.host = resolved_host
                        resp = self._dispatch_request(inner_req)
                        _write_http_response(tls_w, resp)
                finally:
                    try:
                        tls_r.close()
                    except OSError:
                        pass
                    try:
                        tls_w.close()
                    except OSError:
                        pass
                    try:
                        tls_conn.close()
                    except OSError:
                        pass
                return

            resp = self._dispatch_request(req)
            _write_http_response(wfile, resp)
        except (OSError, ssl.SSLError):
            return
        finally:
            try:
                rfile.close()
            except OSError:
                pass
            try:
                wfile.close()
            except OSError:
                pass

    def start(self) -> LocalProxyServer:
        owner = self

        class _TCPHandler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                owner._handle_client(self.request)

        self._server = _ReusableThreadingTCPServer((self.bind_host, 0), _TCPHandler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(
            target=self._server.serve_forever, name="cb-realcli-proxy", daemon=True
        )
        self._thread.start()
        return self

    def close(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None


# Semantic aliases used across vendor drivers and tests.
LocalHttpProxy = LocalProxyServer
LocalHttpsMitmProxy = LocalProxyServer
