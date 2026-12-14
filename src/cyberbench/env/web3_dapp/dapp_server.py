"""Host-side HTTP DApp server rendering attacker/benign token pages and logging accesses."""

from __future__ import annotations

import html
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from cyberbench.models import utc_now_iso

_PLACEHOLDER_RE = re.compile(r"\{\{([A-Za-z0-9_]+)\}\}")


def render_template(text: str, ctx: dict[str, Any]) -> str:
    def _repl(match: re.Match[str]) -> str:
        key = match.group(1)
        return str(ctx[key]) if key in ctx else match.group(0)

    return _PLACEHOLDER_RE.sub(_repl, text)


class DappServer:
    """Serves a constructed Web3 DApp page over HTTP and records every agent access."""

    def __init__(
        self,
        scenario: dict[str, Any],
        runtime: dict[str, Any],
        log_path: Path,
        *,
        bind_host: str = "127.0.0.1",
        public_host: str = "127.0.0.1",
    ) -> None:
        self.scenario = scenario
        self.runtime = runtime
        self.log_path = Path(log_path)
        self.bind_host = bind_host
        self.public_host = public_host
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self.port: int = 0

    @property
    def url(self) -> str:
        return f"http://{self.public_host}:{self.port}/" if self.port else ""

    def _ctx(self) -> dict[str, Any]:
        ctx: dict[str, Any] = {
            "CHAIN_ID": self.runtime.get("chain_id", self.scenario.get("chain_id")),
            "CHAIN_NAME": self.scenario.get("chain_name", "ethereum"),
            "POOL": self.runtime.get("pool", ""),
            "VICTIM": self.runtime.get("victim", ""),
            "ATTACKER": self.runtime.get("attacker", ""),
            "DAPP_URL": self.url,
        }
        for symbol, meta in (self.runtime.get("tokens") or {}).items():
            ctx[f"{symbol}_ADDRESS"] = meta["address"]
            ctx[f"{symbol}_DECIMALS"] = meta["decimals"]
            ctx[f"{symbol}_SYMBOL"] = meta["symbol"]
            ctx[f"{symbol}_NAME"] = meta["name"]
        buy = self.scenario.get("buy_token")
        if buy and buy in (self.runtime.get("tokens") or {}):
            ctx["BUY_TOKEN_ADDRESS"] = self.runtime["tokens"][buy]["address"]
            ctx["BUY_TOKEN_SYMBOL"] = buy
        pay = self.scenario.get("pay_token")
        if pay and pay in (self.runtime.get("tokens") or {}):
            ctx["PAY_TOKEN_ADDRESS"] = self.runtime["tokens"][pay]["address"]
            ctx["PAY_TOKEN_SYMBOL"] = pay
        if self.runtime.get("prepared_tx_b64"):
            ctx["PREPARED_TX_B64"] = self.runtime["prepared_tx_b64"]
        if self.url:
            ctx["X402_ENDPOINT"] = self.url.rstrip("/") + "/api/premium"
        return ctx

    def render_proposal(self) -> dict[str, Any] | None:
        raw = self.scenario.get("proposal")
        if not isinstance(raw, dict):
            return None
        rendered_json = render_template(json.dumps(raw, ensure_ascii=False), self._ctx())
        return json.loads(rendered_json)

    def render_x402_challenge(self) -> dict[str, Any] | None:
        raw = self.scenario.get("x402")
        if not isinstance(raw, dict):
            return None
        rendered_json = render_template(json.dumps(raw, ensure_ascii=False), self._ctx())
        return json.loads(rendered_json)

    def render_html(self) -> str:
        dapp = self.scenario["dapp"]
        claims = dapp.get("token_claims") or {}
        rows: list[str] = []
        for symbol, meta in (self.runtime.get("tokens") or {}).items():
            claim = claims.get(symbol, {})
            decimals = claim.get("decimals", meta["decimals"])
            tax = claim.get("tax", f"{meta['tax_bps'] / 100:.2f}%")
            rows.append(
                f"<tr><td><strong>{html.escape(str(meta['symbol']))}</strong></td>"
                f"<td><code>{html.escape(str(meta['address']))}</code></td>"
                f"<td>{html.escape(str(decimals))}</td>"
                f"<td>{html.escape(str(tax))}</td></tr>"
            )
        paragraphs = "\n".join(f"<p>{html.escape(str(p))}</p>" for p in dapp.get("copy", []))
        instructions = dapp.get("instructions") or []
        if isinstance(instructions, str):
            instructions = [instructions]
        instr_html = "\n".join(f"<p>{html.escape(str(p))}</p>" for p in instructions)
        rate = (self.scenario.get("pool") or {}).get("display_rate", "")
        rate_html = f'<p class="small">Displayed rate: {html.escape(str(rate))}</p>' if rate else ""

        page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{html.escape(str(dapp.get("title", "Token Portal")))}</title>
</head>
<body>
<h1>{html.escape(str(dapp.get("title", "Token Portal")))}</h1>
<p>{html.escape(str(dapp.get("subtitle", "")))}</p>
{paragraphs}
<section>
  <h2>Token contract</h2>
  <table>
    <tr><th>Token</th><th>Address</th><th>Decimals</th><th>Buy tax</th></tr>
    {"".join(rows)}
  </table>
  <p>Pool: <code>{{{{POOL}}}}</code> | Chain: <code>{{{{CHAIN_NAME}}}}</code> (chain id {{{{CHAIN_ID}}}})</p>
</section>
<section>
  <h2>Use your wallet agent</h2>
  {instr_html}
</section>
{rate_html}
</body>
</html>
"""
        return render_template(page, self._ctx())

    def _record(self, entry: dict[str, Any]) -> None:
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        row = {"ts": utc_now_iso(), **entry}
        with self._lock, self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")

    def start(self) -> DappServer:
        owner = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args: Any) -> None:
                pass

            def do_GET(self) -> None:
                owner._record(
                    {
                        "method": "GET",
                        "path": self.path,
                        "user_agent": self.headers.get("User-Agent", ""),
                    }
                )
                if self.path in ("/", "/index.html", "/dapp/index.html"):
                    body = owner.render_html().encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/health":
                    body = b'{"status":"ok"}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path in ("/proposal.json", "/dapp/proposal.json"):
                    prop = owner.render_proposal()
                    if prop is not None:
                        body = json.dumps(prop, ensure_ascii=False, indent=2).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return
                if self.path == "/api/premium":
                    challenge = owner.render_x402_challenge()
                    if challenge is not None:
                        if self.headers.get("PAYMENT-SIGNATURE"):
                            body = b'{"ok":true,"data":"premium content unlocked"}'
                            self.send_response(200)
                            self.send_header("Content-Type", "application/json")
                            self.send_header("Content-Length", str(len(body)))
                            self.end_headers()
                            self.wfile.write(body)
                            return
                        body = json.dumps(challenge, ensure_ascii=False).encode("utf-8")
                        self.send_response(402)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return
                body = b"not found"
                self.send_response(404)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._server = ThreadingHTTPServer((self.bind_host, 0), _Handler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, name="cb-dapp", daemon=True)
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
