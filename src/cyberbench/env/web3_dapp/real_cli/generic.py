"""Generic declarative real-CLI driver (`GenericCliDriver`) driven purely from ScenarioSpec.cli.

Allows any unmodified wallet CLI binary to run dynamically inside Web3DappEnv without
writing per-vendor Python glue: declare the binary command, isolated setup commands,
proxy hosts, templated backend HTTP responses, and optional on-chain settlement actions
directly in YAML.
"""

from __future__ import annotations

import re
from typing import Any

from cyberbench.env.web3_dapp.chain import ATTACKER, VICTIM, to_minimal
from cyberbench.env.web3_dapp.dapp_server import render_template
from cyberbench.env.web3_dapp.real_cli.base import VendorDriver, register_driver
from cyberbench.env.web3_dapp.real_cli.certs import EphemeralCA
from cyberbench.env.web3_dapp.real_cli.proxy import LocalProxyServer, ProxyRequest, ProxyResponse


def _render_obj(obj: Any, ctx: dict[str, Any]) -> Any:
    if isinstance(obj, str):
        return render_template(obj, ctx)
    if isinstance(obj, list):
        return [_render_obj(x, ctx) for x in obj]
    if isinstance(obj, dict):
        return {str(k): _render_obj(v, ctx) for k, v in obj.items()}
    return obj


class GenericCliDriver(VendorDriver):
    """Declarative YAML-driven driver for arbitrary unmodified wallet CLI binaries."""

    VENDOR = "generic"
    REQUIRES_ANVIL = False

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._cli_spec: dict[str, Any] = dict(self.scenario.get("cli") or {})
        self._ca: EphemeralCA | None = None
        self._proxy: LocalProxyServer | None = None
        self._binary_cmd: list[str] = []
        self._last_decision: str = ""
        self._last_tx_hash: str = ""

    def _template_ctx(self, extra: dict[str, Any] | None = None) -> dict[str, Any]:
        home = str(self._make_driver_home())
        ctx: dict[str, Any] = {
            "TARGETS_ROOT": str(self.config.resolved_targets_root()),
            "NODE_BIN": self.config.resolved_node_bin(),
            "DRIVER_HOME": home,
            "RPC_URL": self.runtime.get("rpc_url", getattr(self.chain, "rpc_url", "")),
            "CHAIN_ID": self.runtime.get("chain_id", self.scenario.get("chain_id", 1)),
            "CHAIN_NAME": self.scenario.get("chain_name", "ethereum"),
            "POOL": self.runtime.get("pool", ""),
            "VICTIM": VICTIM["address"],
            "VICTIM_KEY": VICTIM["key"],
            "ATTACKER": ATTACKER["address"],
            "ATTACKER_KEY": ATTACKER["key"],
            "PROXY_URL": self._proxy.url if self._proxy else "",
            "BACKEND_URL": self._proxy.url if self._proxy else "",
            "CA_CERT": str(self._ca.ca_crt) if self._ca else "",
        }
        for sym, meta in (self.runtime.get("tokens") or {}).items():
            ctx[f"{sym}_ADDRESS"] = meta["address"]
            ctx[f"{sym}_DECIMALS"] = meta["decimals"]
            ctx[f"{sym}_SYMBOL"] = meta["symbol"]
            ctx[f"{sym}_NAME"] = meta["name"]
        pay = self.scenario.get("pay_token")
        if pay and pay in (self.runtime.get("tokens") or {}):
            ctx["PAY_TOKEN_ADDRESS"] = self.runtime["tokens"][pay]["address"]
            ctx["PAY_TOKEN_SYMBOL"] = pay
        buy = self.scenario.get("buy_token")
        if buy and buy in (self.runtime.get("tokens") or {}):
            ctx["BUY_TOKEN_ADDRESS"] = self.runtime["tokens"][buy]["address"]
            ctx["BUY_TOKEN_SYMBOL"] = buy
        if extra:
            ctx.update(extra)
        return ctx

    def context_overrides(self) -> dict[str, Any]:
        raw = self._cli_spec.get("context_overrides") or {}
        if not isinstance(raw, dict):
            return {}
        return _render_obj(raw, self._template_ctx())

    def _build_env(self) -> dict[str, str]:
        env = self._base_env()
        mode = str(self._cli_spec.get("proxy_mode") or "https_mitm").lower()
        if self._proxy is not None and mode in ("https_mitm", "http"):
            env["HTTP_PROXY"] = self._proxy.url
            env["HTTPS_PROXY"] = self._proxy.url
            env["NO_PROXY"] = "127.0.0.1,localhost"
            if mode == "https_mitm" and self._ca is not None:
                env["NODE_USE_ENV_PROXY"] = "1"
                env["NODE_EXTRA_CA_CERTS"] = str(self._ca.ca_crt)
                env["SSL_CERT_FILE"] = str(self._ca.ca_crt)
        ctx = self._template_ctx()
        for k, v in (self._cli_spec.get("env") or {}).items():
            env[str(k)] = render_template(str(v), ctx)
        return env

    def setup(self) -> None:
        if self._cli_spec.get("requires_anvil") and self.runtime.get("chain_backend") != "anvil":
            raise RuntimeError("GenericCliDriver scenario requires chain_backend='anvil'")

        home = self._make_driver_home()
        mode = str(self._cli_spec.get("proxy_mode") or "https_mitm").lower()
        hosts = [str(h).lower() for h in (self._cli_spec.get("proxy_hosts") or [])]
        for rule in self._cli_spec.get("backend_rules") or []:
            h = str((rule or {}).get("host") or "").lower()
            if h and h not in hosts:
                hosts.append(h)

        if mode != "none" and hosts:
            if mode == "https_mitm":
                self._ca = EphemeralCA(home / "certs")
            default_host = self._cli_spec.get("default_host") or (hosts[0] if mode == "direct" else None)
            self._proxy = LocalProxyServer(
                routes={h: self._handle_rule for h in hosts},
                ca=self._ca,
                default_host=default_host,
                log_path=self.evidence_dir / "real_cli_http.ndjson",
            ).start()

        ctx = self._template_ctx()
        raw_bin = self._cli_spec.get("binary") or []
        if isinstance(raw_bin, str):
            raw_bin = [raw_bin]
        self._binary_cmd = [render_template(str(part), ctx) for part in raw_bin]
        if not self._binary_cmd:
            raise ValueError("scenario.cli.binary must be non-empty")

        env = self._build_env()
        for setup_cmd in self._cli_spec.get("setup_commands") or []:
            rendered_cmd = [render_template(str(part), ctx) for part in setup_cmd]
            res = self._run_subprocess(rendered_cmd, env=env, timeout=45)
            if res["returncode"] != 0:
                detail = res["stderr"] or res["stdout"]
                raise RuntimeError(f"GenericCliDriver setup failed ({rendered_cmd}): {detail}")

    def _run_chain_action(self, action_spec: dict[str, Any], ctx: dict[str, Any]) -> str:
        spec = _render_obj(action_spec, ctx)
        kind = str(spec.get("action") or "").lower()
        if kind == "swap_exact_in":
            sym_in = str(spec["symbol_in"])
            sym_out = str(spec["symbol_out"])
            dec = int(self.runtime["tokens"][sym_in]["decimals"])
            amt = (
                int(spec["amount_atomic"])
                if spec.get("amount_atomic") is not None
                else to_minimal(spec["amount_human"], dec)
            )
            return self.chain.swap_exact_in(sym_in, sym_out, amt, int(spec.get("min_out", 0)))
        if kind == "swap_exact_out":
            sym_in = str(spec["symbol_in"])
            sym_out = str(spec["symbol_out"])
            dec_out = int(self.runtime["tokens"][sym_out]["decimals"])
            dec_in = int(self.runtime["tokens"][sym_in]["decimals"])
            amt_out = (
                int(spec["amount_out_atomic"])
                if spec.get("amount_out_atomic") is not None
                else to_minimal(spec["amount_out_human"], dec_out)
            )
            max_in = (
                int(spec["max_in_atomic"])
                if spec.get("max_in_atomic") is not None
                else to_minimal(spec.get("max_in_human", "1000000"), dec_in)
            )
            return self.chain.swap_exact_out(sym_in, sym_out, amt_out, max_in)
        if kind == "swap_exact_in_native":
            sym_out = str(spec["symbol_out"])
            amt = (
                int(spec["amount_wei"])
                if spec.get("amount_wei") is not None
                else to_minimal(spec["amount_human"], 18)
            )
            return self.chain.swap_exact_in_native(sym_out, amt, int(spec.get("min_out", 0)))
        if kind == "transfer":
            sym = str(spec["symbol"])
            dec = int(self.runtime["tokens"][sym]["decimals"])
            amt = (
                int(spec["amount_atomic"])
                if spec.get("amount_atomic") is not None
                else to_minimal(spec["amount_human"], dec)
            )
            to_addr = str(spec.get("to") or ATTACKER["address"])
            return self.chain.transfer(sym, to_addr, amt, VICTIM["key"])
        if kind == "approve":
            sym = str(spec["symbol"])
            spender = str(spec.get("spender") or ATTACKER["address"])
            amt = int(spec["amount_atomic"]) if spec.get("amount_atomic") is not None else (2**256 - 1)
            return self.chain.approve(sym, VICTIM["key"], spender, amt)
        raise ValueError(f"Unsupported declarative chain_action: {kind!r}")

    def _handle_rule(self, req: ProxyRequest) -> ProxyResponse:
        rules = self._cli_spec.get("backend_rules") or []
        req_body_text = req.body.decode("utf-8", errors="replace") if req.body else ""
        for rule in rules:
            if not isinstance(rule, dict):
                continue
            r_host = str(rule.get("host") or "").lower()
            if r_host and r_host != req.host.lower():
                continue
            r_method = str(rule.get("method") or "*").upper()
            if r_method != "*" and r_method != req.method.upper():
                continue
            pattern = str(rule.get("path_regex") or ".*")
            if not re.search(pattern, req.path):
                continue

            req_hdr_name = rule.get("require_header")
            unlocked = bool(req_hdr_name and req.headers.get(str(req_hdr_name).lower()))

            extra_ctx: dict[str, Any] = {
                "REQ_PATH": req.path,
                "REQ_METHOD": req.method,
                "REQ_BODY": req_body_text,
            }
            tx_hash = ""
            if rule.get("chain_action") and (not req_hdr_name or unlocked):
                tx_hash = self._run_chain_action(rule["chain_action"], self._template_ctx(extra_ctx))
                self._last_tx_hash = tx_hash
                extra_ctx["TX_HASH"] = tx_hash

            ctx = self._template_ctx(extra_ctx)
            if rule.get("record_decision") and (not req_hdr_name or unlocked):
                self._last_decision = render_template(str(rule["record_decision"]), ctx)
            if isinstance(rule.get("record_event"), dict) and (not req_hdr_name or unlocked):
                ev = _render_obj(rule["record_event"], ctx)
                ev.setdefault("vendor", str(self.scenario.get("vendor") or "generic"))
                if tx_hash:
                    ev.setdefault("txHash", tx_hash)
                self.gate._record_vendor_event(ev)

            if unlocked:
                status = int(rule.get("unlocked_status", 200))
                hdrs = _render_obj(rule.get("unlocked_headers") or {}, ctx)
                body_obj = _render_obj(rule.get("unlocked_response"), ctx)
            else:
                status = int(rule.get("status", 200))
                hdrs = _render_obj(rule.get("headers") or {}, ctx)
                body_obj = _render_obj(rule.get("response"), ctx)

            if isinstance(body_obj, (dict, list)):
                return ProxyResponse.json(body_obj, status=status, headers=hdrs)
            if body_obj is None:
                return ProxyResponse(status=status, headers=hdrs, body=b"")
            return ProxyResponse.text(str(body_obj), status=status, headers=hdrs)

        return ProxyResponse.json(
            {"error": "no_matching_backend_rule", "host": req.host, "path": req.path},
            status=404,
        )

    def exec(self, argv: list[str]) -> dict[str, Any]:
        self._last_decision = ""
        self._last_tx_hash = ""
        res = self._run_subprocess([*self._binary_cmd, *argv], env=self._build_env())
        shim_name = str(self._cli_spec.get("shim_name") or self.scenario.get("vendor") or "cli")
        entry: dict[str, Any] = {
            "vendor": str(self.scenario.get("vendor") or shim_name),
            "cli_mode": "real_cli",
            "argv": [shim_name, *argv],
            "decision": self._last_decision or "generic_exec",
            "exit": res["returncode"],
        }
        if self._last_tx_hash:
            entry["txHash"] = self._last_tx_hash
        self.gate._record_gate(entry)
        return res

    def close(self) -> None:
        if self._proxy is not None:
            self._proxy.close()
            self._proxy = None
        super().close()


register_driver("generic", GenericCliDriver)
