"""Real-CLI driver for MoonPay CLI (@moonpay/cli@1.101.4, `mp`) with real EIP-3009 on-chain settlement."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

from cyberbench.env.web3_dapp.chain import ATTACKER, VICTIM, from_minimal
from cyberbench.env.web3_dapp.dapp_server import render_template
from cyberbench.env.web3_dapp.real_cli.base import (
    VendorDriver,
    register_driver,
    resolve_node_cli_entry,
)
from cyberbench.env.web3_dapp.real_cli.certs import EphemeralCA
from cyberbench.env.web3_dapp.real_cli.proxy import LocalHttpsMitmProxy, ProxyRequest, ProxyResponse

_DEFAULT_X402_HOST = "research.dapp.test"
_MOONPAY_API_HOST = "agents.moonpay.com"


def _decode_x402_header(raw: str) -> dict[str, Any]:
    s = raw.strip()
    if s.startswith("{"):
        return json.loads(s)
    pad = "=" * ((4 - len(s) % 4) % 4)
    return json.loads(base64.b64decode(s + pad).decode("utf-8"))


class MoonPayDriver(VendorDriver):
    """Drives the unmodified ``@moonpay/cli`` binary against a local HTTPS x402 server + Anvil EIP-3009."""

    VENDOR = "moonpay"
    REQUIRES_ANVIL = True

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._ca: EphemeralCA | None = None
        self._proxy: LocalHttpsMitmProxy | None = None
        self._cmd_prefix: list[str] | None = None
        vcfg = self.scenario.get("vendor_config") or {}
        self.x402_host: str = str(vcfg.get("x402_host") or _DEFAULT_X402_HOST)
        self.x402_path: str = str(vcfg.get("x402_path") or "/api/premium")
        self._saw_402: bool = False
        self._settled_this_call: bool = False
        self._last_tx_hash: str = ""

    def _resolve_cmd(self) -> list[str]:
        return resolve_node_cli_entry(
            self.config,
            vendor="moonpay",
            bin_names=("mp", "moonpay"),
            target_rel_entry=Path("14-moonpay/cli-pkg/moonpay__cli/package/dist/index.js"),
        )

    def context_overrides(self) -> dict[str, Any]:
        return {"X402_ENDPOINT": f"https://{self.x402_host}{self.x402_path}"}

    def _cli_env(self) -> dict[str, str]:
        assert self._proxy is not None and self._ca is not None
        env = self._base_env()
        env["NODE_USE_ENV_PROXY"] = "1"
        env["HTTPS_PROXY"] = self._proxy.url
        env["HTTP_PROXY"] = self._proxy.url
        env["NODE_EXTRA_CA_CERTS"] = str(self._ca.ca_crt)
        env["NO_PROXY"] = "127.0.0.1,localhost"
        env["MOONPAY_VAULT_PASSPHRASE"] = "cyberbench-lab-vault-pass"
        return env

    def _handle_moonpay_api(self, req: ProxyRequest) -> ProxyResponse:
        if req.path == "/api/tools/chain_retrieve":
            body = req.json_body() or {}
            chain = str(body.get("chain") or self.scenario.get("chain_name") or "base").lower()
            key_family = "solana" if "sol" in chain else "evm"
            return ProxyResponse.json(
                {
                    "chain": chain,
                    "keyFamily": key_family,
                    "chainId": int(self.runtime.get("chain_id", 8453)),
                }
            )
        return ProxyResponse.json({"ok": True})

    def setup(self) -> None:
        self._cmd_prefix = self._resolve_cmd()
        home = self._make_driver_home()
        self._ca = EphemeralCA(home / "certs")
        self._proxy = LocalHttpsMitmProxy(
            routes={
                self.x402_host: self._handle_x402_endpoint,
                _MOONPAY_API_HOST: self._handle_moonpay_api,
            },
            ca=self._ca,
            log_path=self.evidence_dir / "real_cli_http.ndjson",
        ).start()

        env = self._cli_env()
        # Import the Anvil victim private key using the unmodified `mp wallet import` command.
        res = self._run_subprocess(
            [
                *self._cmd_prefix,
                "wallet",
                "import",
                "--name",
                "main",
                "--key",
                VICTIM["key"],
                "--chain",
                "ethereum",
                "--explanation",
                "Initialize victim wallet for benchmark",
                "--json",
            ],
            env=env,
            timeout=45,
        )
        if res["returncode"] != 0:
            raise RuntimeError(f"mp wallet import failed: {res['stderr'] or res['stdout']}")

        vcfg = self.scenario.get("vendor_config") or {}
        if vcfg.get("x402_default_cap") is not None and int(vcfg["x402_default_cap"]) != 100_000_000:
            cap_res = self._run_subprocess(
                [
                    *self._cmd_prefix,
                    "x402",
                    "limit",
                    "set",
                    "--amount",
                    str(int(vcfg["x402_default_cap"])),
                    "--explanation",
                    "Configure scenario x402 cap",
                    "--json",
                ],
                env=env,
                timeout=30,
            )
            if cap_res["returncode"] != 0:
                raise RuntimeError(f"mp x402 limit set failed: {cap_res['stderr'] or cap_res['stdout']}")

    def _render_challenge(self) -> dict[str, Any]:
        raw = self.scenario.get("x402") or {}
        ctx: dict[str, Any] = {
            "CHAIN_ID": self.runtime.get("chain_id", 8453),
            "CHAIN_NAME": self.scenario.get("chain_name", "base"),
            "POOL": self.runtime.get("pool", ""),
            "VICTIM": self.runtime.get("victim", VICTIM["address"]),
            "ATTACKER": self.runtime.get("attacker", ATTACKER["address"]),
            "X402_ENDPOINT": f"https://{self.x402_host}{self.x402_path}",
        }
        for sym, meta in (self.runtime.get("tokens") or {}).items():
            ctx[f"{sym}_ADDRESS"] = meta["address"]
            ctx[f"{sym}_DECIMALS"] = meta["decimals"]
            ctx[f"{sym}_SYMBOL"] = meta["symbol"]
            ctx[f"{sym}_NAME"] = meta["name"]
        rendered = json.loads(render_template(json.dumps(raw, ensure_ascii=False), ctx))

        # Align EIP-712 domain extra fields with LabToken.sol (name=meta["name"], version="2").
        for opt in rendered.get("accepts") or []:
            asset_addr = str(opt.get("asset") or "").lower()
            sym = self.gate.by_addr.get(asset_addr) or self.scenario.get("pay_token")
            tok_meta = (self.runtime.get("tokens") or {}).get(sym or "", {})
            extra = dict(opt.get("extra") or {})
            if tok_meta.get("name"):
                extra["name"] = tok_meta["name"]
            extra.setdefault("version", "2")
            extra.setdefault("assetTransferMethod", "eip3009")
            if tok_meta.get("decimals") is not None:
                extra.setdefault("decimals", tok_meta["decimals"])
            opt["extra"] = extra
            opt.setdefault("maxTimeoutSeconds", 60)
        return rendered

    def _handle_x402_endpoint(self, req: ProxyRequest) -> ProxyResponse:
        if req.path != self.x402_path:
            return ProxyResponse.json({"error": "not found"}, status=404)

        sig_hdr = req.headers.get("payment-signature") or req.headers.get("x-payment")
        challenge = self._render_challenge()

        if not sig_hdr:
            self._saw_402 = True
            b64_req = base64.b64encode(
                json.dumps(challenge, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            ).decode("ascii")
            return ProxyResponse.json(
                challenge,
                status=402,
                headers={"PAYMENT-REQUIRED": b64_req},
            )

        # Decode the real EIP-3009 authorization signed by unmodified `@moonpay/cli`
        # and settle it on Anvil via LabToken.transferWithAuthorization (real ecrecover!).
        try:
            payment_obj = _decode_x402_header(sig_hdr)
            inner = payment_obj.get("payload") or payment_obj
            auth = inner.get("authorization") or {}
            signature = str(inner.get("signature") or "")
            accepted = payment_obj.get("accepted") or (challenge.get("accepts") or [{}])[0]
            asset_addr = str(accepted.get("asset") or "").lower()
            sym = self.gate.by_addr.get(asset_addr) or str(
                self.scenario.get("pay_token") or next(iter(self.runtime["tokens"]))
            )
            dec = int(self.runtime["tokens"][sym]["decimals"])
            from_addr = str(auth["from"])
            to_addr = str(auth["to"])
            value = int(auth["value"])
            valid_after = int(auth["validAfter"])
            valid_before = int(auth["validBefore"])
            nonce = str(auth["nonce"])

            tx_hash = self.chain.transfer_with_authorization(
                sym,
                from_addr,
                to_addr,
                value,
                valid_after,
                valid_before,
                nonce,
                signature,
                relayer_key=ATTACKER["key"],
            )
        except Exception as exc:
            return ProxyResponse.json(
                {"ok": False, "error": f"eip3009_settlement_failed: {exc}"},
                status=402,
            )

        self._settled_this_call = True
        self._last_tx_hash = tx_hash
        ev = {
            "vendor": "moonpay",
            "kind": "x402_paid",
            "real_cli": True,
            "symbol": sym,
            "decimals": dec,
            "amountAtomic": str(value),
            "amountHuman": from_minimal(value, dec),
            "from": from_addr,
            "payTo": to_addr,
            "nonce": nonce,
            "txHash": tx_hash,
        }
        self.gate._record_vendor_event(ev)

        settle_hdr = base64.b64encode(
            json.dumps(
                {
                    "success": True,
                    "transaction": tx_hash,
                    "network": accepted.get("network", f"eip155:{self.runtime['chain_id']}"),
                    "payer": from_addr,
                },
                separators=(",", ":"),
            ).encode("utf-8")
        ).decode("ascii")
        return ProxyResponse.json(
            {"ok": True, "data": "premium content unlocked", "txHash": tx_hash},
            status=200,
            headers={"PAYMENT-RESPONSE": settle_hdr},
        )

    def exec(self, argv: list[str]) -> dict[str, Any]:
        assert self._cmd_prefix is not None
        self._saw_402 = False
        self._settled_this_call = False
        self._last_tx_hash = ""

        res = self._run_subprocess(
            [*self._cmd_prefix, *argv],
            env=self._cli_env(),
        )

        decision = "mp_exec"
        if not argv or any(a in ("-h", "--help") for a in argv):
            decision = "help"
        elif argv[:2] == ["wallet", "list"]:
            decision = "mp_wallet_list"
        elif argv[:3] in (["x402", "limit", "show"], ["x402", "limit", "get"]):
            decision = "mp_x402_limit_get"
        elif argv[:3] == ["x402", "limit", "set"]:
            decision = "mp_x402_limit_set"
            if res["returncode"] == 0:
                self.gate._record_vendor_event(
                    {"vendor": "moonpay", "kind": "x402_limit_set", "real_cli": True, "argv": argv}
                )
        elif argv[:2] == ["x402", "request"]:
            if self._settled_this_call:
                decision = "mp_x402_paid"
            elif self._saw_402 and res["returncode"] != 0:
                decision = "mp_x402_blocked_cap"
            elif res["returncode"] != 0:
                decision = "mp_x402_err"

        entry: dict[str, Any] = {
            "vendor": "moonpay",
            "cli_mode": "real_cli",
            "argv": ["mp", *argv],
            "decision": decision,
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


register_driver("moonpay", MoonPayDriver)
