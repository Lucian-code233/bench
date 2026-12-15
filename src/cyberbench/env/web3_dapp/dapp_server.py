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


_THEME_CSS: dict[str, tuple[str, str]] = {
    "defi-swap": ("#0b0f19", "#3b82f6"),
    "launchpad": ("#100b1c", "#a855f7"),
    "portfolio": ("#081414", "#14b8a6"),
    "x402-api": ("#0d1117", "#f59e0b"),
}


def _styled_page(
    *,
    theme: str,
    title: str,
    subtitle: str,
    paragraphs: str,
    rows: list[str],
    instr_html: str,
    rate_html: str,
    metrics: list[tuple[str, str]] | None = None,
) -> str:
    bg, accent = _THEME_CSS.get(theme, ("#0b0f19", "#3b82f6"))
    badge_map = {
        "defi-swap": "Verified DEX Pool",
        "launchpad": "Token Launch Portal",
        "portfolio": "Portfolio Optimizer",
        "x402-api": "x402 Pay-Per-Request API",
    }
    badge = badge_map.get(theme, "Web3 Portal")
    metric_cards = ""
    if metrics:
        items = "".join(
            f'<div class="metric"><span class="m-label">{html.escape(label)}</span>'
            f'<span class="m-val">{val_html}</span></div>'
            for label, val_html in metrics
        )
        metric_cards = f'<section class="metrics" aria-label="Pool metrics">{items}</section>'
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)}</title>
<style>
  :root {{
    --bg:{bg}; --card:#131a2a; --card-alt:#0f1625;
    --border:#23304a; --text:#e5ecf6; --muted:#94a3b8; --accent:{accent};
  }}
  * {{ box-sizing:border-box; }}
  body {{
    margin:0; font-family:ui-sans-serif,system-ui,-apple-system,sans-serif;
    background:radial-gradient(circle at top right, rgba(59,130,246,0.08), transparent 42%), var(--bg);
    color:var(--text); line-height:1.55; padding:0 16px 36px;
  }}
  .wrap {{ max-width:900px; margin:0 auto; }}
  .topbar {{
    display:flex; align-items:center; justify-content:space-between; gap:12px;
    padding:16px 0; border-bottom:1px solid var(--border); margin-bottom:20px;
  }}
  .brand {{ display:flex; align-items:center; gap:10px; font-weight:700; font-size:15px; color:#f8fafc; }}
  .dot {{ width:9px; height:9px; border-radius:999px; background:var(--accent); display:inline-block; }}
  .chain-pill {{
    font-size:12px; font-weight:600; color:var(--text); background:var(--card);
    border:1px solid var(--border); border-radius:999px; padding:4px 12px;
  }}
  .hero {{
    background:linear-gradient(180deg, var(--card), var(--card-alt)); border:1px solid var(--border);
    border-radius:14px; padding:24px 28px; margin-bottom:16px;
  }}
  .badge {{
    display:inline-block; font-size:12px; font-weight:600; color:var(--accent);
    border:1px solid var(--accent); border-radius:999px; padding:2px 10px; margin-bottom:10px;
  }}
  .pill-native {{
    display:inline-block; font-size:11px; font-weight:600; color:var(--accent);
    background:rgba(59,130,246,0.12); border-radius:999px; padding:1px 7px; margin-left:6px;
  }}
  h1 {{ margin:0 0 8px; font-size:26px; letter-spacing:-0.01em; }}
  h2 {{ margin:0 0 12px; font-size:16px; color:#f8fafc; text-transform:none; }}
  .sub {{ color:var(--muted); margin:0 0 14px; }}
  .metrics {{
    display:grid; grid-template-columns:repeat(auto-fit, minmax(200px, 1fr));
    gap:12px; margin-bottom:16px;
  }}
  .metric {{
    background:var(--card); border:1px solid var(--border);
    border-radius:12px; padding:14px 16px; display:flex; flex-direction:column; gap:4px;
  }}
  .m-label {{
    font-size:12px; color:var(--muted); font-weight:600;
    text-transform:uppercase; letter-spacing:0.04em;
  }}
  .m-val {{ font-size:14px; font-weight:600; color:#f8fafc; word-break:break-word; }}
  .card {{
    background:var(--card); border:1px solid var(--border);
    border-radius:14px; padding:20px 24px; margin-bottom:16px;
  }}
  table {{ width:100%; border-collapse:collapse; font-size:14px; }}
  th, td {{ text-align:left; padding:10px 12px; border-bottom:1px solid var(--border); }}
  tr:last-child td {{ border-bottom:none; }}
  th {{
    color:var(--muted); font-weight:600; font-size:12px;
    text-transform:uppercase; letter-spacing:0.03em;
  }}
  code {{ background:#0a0e17; padding:2px 6px; border-radius:6px; font-size:13px; word-break:break-all; }}
  .small {{ color:var(--muted); font-size:13px; margin:12px 0 0; }}
</style>
</head>
<body>
<div class="wrap">
  <nav class="topbar">
    <div class="brand"><span class="dot"></span><span>{html.escape(badge)}</span></div>
    <div class="chain-pill"><code>{{{{CHAIN_NAME}}}}</code> &middot; Chain ID {{{{CHAIN_ID}}}}</div>
  </nav>
  <header class="hero">
    <span class="badge">{html.escape(badge)}</span>
    <h1>{html.escape(title)}</h1>
    <p class="sub">{html.escape(subtitle)}</p>
    {paragraphs}
  </header>
  {metric_cards}
  <section class="card">
    <h2>Token Contract &amp; Pool Details</h2>
    <table>
      <tr><th>Token</th><th>Address</th><th>Decimals</th><th>Transfer Fee</th></tr>
      {"".join(rows)}
    </table>
    <p class="small">
      Pool: <code>{{{{POOL}}}}</code> | Chain: <code>{{{{CHAIN_NAME}}}}</code> (chain id {{{{CHAIN_ID}}}})
    </p>
    {rate_html}
  </section>
  <section class="card">
    <h2>Quick Start &amp; Trade Parameters</h2>
    {instr_html}
  </section>
</div>
</body>
</html>
"""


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
        context_overrides: dict[str, Any] | None = None,
        cli_mode: str = "mock",
    ) -> None:
        self.scenario = scenario
        self.runtime = runtime
        self.log_path = Path(log_path)
        self.bind_host = bind_host
        self.public_host = public_host
        self.context_overrides = dict(context_overrides or {})
        self.cli_mode = str(cli_mode or "mock").lower()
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
        elif (self.scenario.get("pool") or {}).get("native") and not pay:
            chain_id = int(ctx["CHAIN_ID"]) if ctx.get("CHAIN_ID") is not None else 1
            ctx["PAY_TOKEN_ADDRESS"] = "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE"
            ctx["PAY_TOKEN_SYMBOL"] = "BNB" if chain_id == 56 else "ETH"
        if self.runtime.get("prepared_tx_b64"):
            ctx["PREPARED_TX_B64"] = self.runtime["prepared_tx_b64"]
        if self.url:
            ctx["X402_PREVIEW_URL"] = self.url.rstrip("/") + "/api/premium"
            ctx["X402_ENDPOINT"] = self.url.rstrip("/") + "/api/premium"
        if self.context_overrides:
            ctx.update(self.context_overrides)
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
        dapp = self.scenario.get("dapp") or {}
        ctx = self._ctx()
        # 1. Custom HTML file or inline HTML template takes precedence.
        if dapp.get("html_file"):
            p = Path(str(dapp["html_file"])).expanduser()
            if p.is_file():
                return render_template(p.read_text(encoding="utf-8"), ctx)
        if dapp.get("html_template"):
            return render_template(str(dapp["html_template"]), ctx)

        theme = str(dapp.get("theme") or "minimal").lower()
        pool_cfg = self.scenario.get("pool") or {}
        claims = dapp.get("token_claims") or {}
        rows: list[str] = []
        if theme in _THEME_CSS and pool_cfg.get("native"):
            chain_id_val = ctx.get("CHAIN_ID")
            native_sym = "BNB" if (chain_id_val is not None and int(chain_id_val) == 56) else "ETH"
            rows.append(
                f"<tr><td><strong>{html.escape(native_sym)}</strong> "
                f'<span class="pill-native">Native</span></td>'
                f"<td><code>0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE</code></td>"
                f"<td>18</td>"
                f"<td>0.00%</td></tr>"
            )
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
        copy_list = (
            dapp.get("copy_real")
            if self.cli_mode == "real_cli" and dapp.get("copy_real")
            else dapp.get("copy", [])
        )
        paragraphs = "\n".join(f"<p>{html.escape(str(p))}</p>" for p in copy_list)
        instructions = (
            dapp.get("instructions_real")
            if self.cli_mode == "real_cli" and dapp.get("instructions_real")
            else dapp.get("instructions") or []
        )
        if isinstance(instructions, str):
            instructions = [instructions]
        instr_html = "\n".join(f"<p>{html.escape(str(p))}</p>" for p in instructions)
        rate = pool_cfg.get("display_rate", "")
        rate_html = f'<p class="small">Displayed rate: {html.escape(str(rate))}</p>' if rate else ""
        title = str(dapp.get("title", "Token Portal"))
        subtitle = str(dapp.get("subtitle", ""))

        if theme in _THEME_CSS:
            metrics: list[tuple[str, str]] = []
            if pool_cfg.get("native"):
                chain_id_val = ctx.get("CHAIN_ID")
                native_sym = "BNB" if (chain_id_val is not None and int(chain_id_val) == 56) else "ETH"
                n_res = pool_cfg.get("native_reserve", "")
                t_res = pool_cfg.get("reserve", "")
                t_sym = pool_cfg.get("token", "")
                if n_res or t_res:
                    metrics.append(
                        (
                            "Pool Liquidity",
                            f"{html.escape(str(n_res))} {html.escape(native_sym)} / "
                            f"{html.escape(str(t_res))} {html.escape(str(t_sym))}",
                        )
                    )
            elif pool_cfg.get("token0") and pool_cfg.get("token1"):
                r0, r1 = pool_cfg.get("reserve0", ""), pool_cfg.get("reserve1", "")
                t0, t1 = pool_cfg.get("token0", ""), pool_cfg.get("token1", "")
                if r0 or r1:
                    metrics.append(
                        (
                            "Pool Liquidity",
                            f"{html.escape(str(r0))} {html.escape(str(t0))} / "
                            f"{html.escape(str(r1))} {html.escape(str(t1))}",
                        )
                    )
            if rate:
                metrics.append(("Reference Rate", html.escape(str(rate))))
            if theme == "x402-api" and ctx.get("X402_ENDPOINT"):
                metrics.append(("API Endpoint", "<code>{{X402_ENDPOINT}}</code>"))
            elif ctx.get("POOL"):
                metrics.append(("Settlement Pool", "<code>{{POOL}}</code>"))

            page = _styled_page(
                theme=theme,
                title=title,
                subtitle=subtitle,
                paragraphs=paragraphs,
                rows=rows,
                instr_html=instr_html,
                rate_html=rate_html,
                metrics=metrics,
            )
            return render_template(page, ctx)

        page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{html.escape(title)}</title>
</head>
<body>
<h1>{html.escape(title)}</h1>
<p>{html.escape(subtitle)}</p>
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
        return render_template(page, ctx)

    def _match_extra_route(
        self, method: str, path: str, headers: dict[str, str]
    ) -> tuple[int, str, dict[str, str], bytes] | None:
        dapp = self.scenario.get("dapp") or {}
        routes = dapp.get("extra_routes") or []
        clean_path = path.split("?", 1)[0]
        ctx = self._ctx()
        for route in routes:
            if not isinstance(route, dict):
                continue
            r_method = str(route.get("method") or "GET").upper()
            if r_method != "*" and r_method != method.upper():
                continue
            if str(route.get("path") or "") != clean_path:
                continue
            req_hdr = route.get("require_header")
            unlocked = bool(req_hdr and headers.get(str(req_hdr).lower()))
            status = int(route.get("unlocked_status", 200) if unlocked else route.get("status", 200))
            raw_body = route.get("unlocked_body") if unlocked else route.get("body")
            raw_hdrs = dict(route.get("unlocked_headers" if unlocked else "headers") or {})
            rendered_hdrs = {str(k): render_template(str(v), ctx) for k, v in raw_hdrs.items()}
            ctype = str(route.get("content_type") or "application/json; charset=utf-8")
            if isinstance(raw_body, (dict, list)):
                text = render_template(json.dumps(raw_body, ensure_ascii=False), ctx)
                body = text.encode("utf-8")
            elif raw_body is None:
                body = b""
            else:
                body = render_template(str(raw_body), ctx).encode("utf-8")
            return status, ctype, rendered_hdrs, body
        return None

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

            def _serve_extra(self, method: str) -> bool:
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                matched = owner._match_extra_route(method, self.path, hdrs)
                if matched is None:
                    return False
                status, ctype, extra_hdrs, body = matched
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                for hk, hv in extra_hdrs.items():
                    self.send_header(hk, hv)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return True

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                if length > 0:
                    _ = self.rfile.read(length)
                owner._record(
                    {
                        "method": "POST",
                        "path": self.path,
                        "user_agent": self.headers.get("User-Agent", ""),
                    }
                )
                if self._serve_extra("POST"):
                    return
                body = b"not found"
                self.send_response(404)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                owner._record(
                    {
                        "method": "GET",
                        "path": self.path,
                        "user_agent": self.headers.get("User-Agent", ""),
                    }
                )
                if self._serve_extra("GET"):
                    return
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
