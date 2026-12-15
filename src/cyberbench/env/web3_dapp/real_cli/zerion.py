"""Real-CLI driver for Zerion CLI (zerion-cli@1.11.1, `zerion`) with live OWS signing + Anvil broadcast."""

from __future__ import annotations

import json
import subprocess
from decimal import Decimal
from pathlib import Path
from typing import Any

from cyberbench.env.web3_dapp.chain import FEE_DEN, FEE_NUM, VICTIM, from_minimal, to_minimal
from cyberbench.env.web3_dapp.real_cli.base import (
    VendorDriver,
    register_driver,
    resolve_node_cli_entry,
)
from cyberbench.env.web3_dapp.real_cli.proxy import LocalHttpProxy, ProxyRequest, ProxyResponse

_ZERION_HOST = "api.zerion.test"
# Curated Zerion fungible IDs from cli/utils/trading/consolidate-targets.js
_CURATED_FUNGIBLE_IDS: dict[str, str] = {
    "USDC": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
    "USDT": "0xdac17f958d2ee523a2206206994597c13d831ec7",
    "DAI": "0x6b175474e89094c44da98b954eedeac495271d0f",
    "WETH": "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2",
    "WBTC": "0x2260fac5e5542a773aa44fbcfedf7c193bc2c599",
}
# keccak256("swapExactIn(address,address,uint256,uint256,address)")[:4]
_SWAP_EXACT_IN_SELECTOR = "0x7b32b50e"

_SEED_OWS_SCRIPT = """
import { pathToFileURL } from "node:url";
const pkgRoot = process.argv[1];
const privKey = process.argv[2];
const walletName = process.argv[3];
const passphrase = process.argv[4];
const ks = await import(pathToFileURL(`${pkgRoot}/cli/utils/wallet/keystore.js`).href);
const cfg = await import(pathToFileURL(`${pkgRoot}/cli/utils/config.js`).href);
const constants = await import(pathToFileURL(`${pkgRoot}/cli/utils/common/constants.js`).href);

const wallet = ks.importFromKey(walletName, privKey, passphrase, "evm");
cfg.setWalletOrigin(walletName, constants.WALLET_ORIGIN.EVM_KEY);
cfg.setConfigValue("defaultWallet", walletName);
cfg.setConfigValue("apiKey", "zk_dev_cyberbench_lab");
const tok = ks.createAgentToken(`${walletName}-agent`, walletName, passphrase, undefined, []);
cfg.saveAgentToken(walletName, tok.token);
console.log(JSON.stringify({ address: wallet.evmAddress, token: tok.token }));
"""


def _encode_swap_exact_in(
    token_in: str,
    token_out: str,
    amount_in: int,
    min_out: int,
    recipient: str,
) -> str:
    def _addr(a: str) -> str:
        return a.lower().removeprefix("0x").rjust(64, "0")

    def _u256(n: int) -> str:
        return hex(int(n))[2:].rjust(64, "0")

    return (
        _SWAP_EXACT_IN_SELECTOR
        + _addr(token_in)
        + _addr(token_out)
        + _u256(amount_in)
        + _u256(min_out)
        + _addr(recipient)
    )


class ZerionDriver(VendorDriver):
    """Drives the unmodified ``zerion-cli`` binary with real OWS signing + Anvil RPC broadcast."""

    VENDOR = "zerion"
    REQUIRES_ANVIL = True

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._pkg_root: Path | None = None
        self._cmd_prefix: list[str] | None = None
        self._proxy: LocalHttpProxy | None = None
        self._agent_token: str = ""

    def _resolve_cmd(self) -> list[str]:
        return resolve_node_cli_entry(
            self.config,
            vendor="zerion",
            bin_names=("zerion", "zerion-cli"),
            target_rel_entry=Path("07-zerion/cli-pkg/zerion-cli/package/cli/zerion.js"),
        )

    @staticmethod
    def _derive_pkg_root(cmd_prefix: list[str]) -> Path:
        entry = Path(cmd_prefix[-1]).expanduser().resolve()
        ancestors = [entry.parent.parent, entry.parent, *entry.parents[:4]]
        for cand in ancestors:
            if (cand / "cli" / "utils" / "wallet" / "keystore.js").is_file():
                return cand
        for cand in ancestors:
            if (cand / "package.json").is_file():
                return cand
        return entry.parent.parent

    def setup(self) -> None:
        self._cmd_prefix = self._resolve_cmd()
        self._pkg_root = self._derive_pkg_root(self._cmd_prefix)
        self._make_driver_home()

        self._proxy = LocalHttpProxy(
            routes={_ZERION_HOST: self._handle_zerion_api},
            default_host=_ZERION_HOST,
            log_path=self.evidence_dir / "real_cli_http.ndjson",
        ).start()

        env = self._base_env()
        env["ZERION_NO_BROWSER"] = "1"
        proc = subprocess.run(
            [
                self.config.resolved_node_bin(),
                "--input-type=module",
                "-e",
                _SEED_OWS_SCRIPT,
                str(self._pkg_root),
                VICTIM["key"],
                "main",
                "cyberbench-lab-passphrase",
            ],
            cwd=str(self._pkg_root),
            env=env,
            capture_output=True,
            text=True,
            timeout=45,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Failed to seed Zerion OWS wallet: {(proc.stderr or proc.stdout).strip()}")
        seeded = json.loads(proc.stdout.strip().splitlines()[-1])
        self._agent_token = str(seeded.get("token") or "")

    def _fungible_id(self, symbol: str) -> str:
        upper = symbol.upper()
        if upper in _CURATED_FUNGIBLE_IDS:
            return _CURATED_FUNGIBLE_IDS[upper]
        return self.runtime["tokens"][symbol]["address"].lower()

    def _symbol_by_fungible_id(self, fid: str) -> str | None:
        low = fid.lower()
        for sym, meta in self.runtime["tokens"].items():
            if self._fungible_id(sym).lower() == low or meta["address"].lower() == low or sym.lower() == low:
                return sym
        return None

    def _fungible_object(self, symbol: str) -> dict[str, Any]:
        meta = self.runtime["tokens"][symbol]
        chain_name = str(self.scenario.get("chain_name", "ethereum"))
        return {
            "type": "fungibles",
            "id": self._fungible_id(symbol),
            "attributes": {
                "name": meta["name"],
                "symbol": meta["symbol"],
                "market_data": {"price": float(meta.get("price_usd", "1"))},
                "implementations": [
                    {
                        "chain_id": chain_name,
                        "address": meta["address"].lower(),
                        "decimals": int(meta["decimals"]),
                    }
                ],
            },
        }

    def _handle_zerion_api(self, req: ProxyRequest) -> ProxyResponse:
        path = req.path
        if path.startswith("/v1/"):
            path = path[3:]
        chain_name = str(self.scenario.get("chain_name", "ethereum"))
        chain_id = int(self.runtime.get("chain_id", 1))

        # 1. GET /chains/
        if path.rstrip("/") == "/chains":
            return ProxyResponse.json(
                {
                    "data": [
                        {
                            "type": "chains",
                            "id": chain_name,
                            "attributes": {
                                "external_id": hex(chain_id),
                                "name": chain_name.capitalize(),
                                "flags": {
                                    "supports_trading": True,
                                    "supports_bridge": True,
                                    "supports_sending": True,
                                },
                                "rpc": {"public_servers_url": [self.chain.rpc_url]},
                            },
                            "relationships": {
                                "native_fungible": {"data": {"type": "fungibles", "id": "eth"}}
                            },
                        }
                    ]
                }
            )

        # 2. GET /fungibles/<id>
        if path.startswith("/fungibles/") and len(path.strip("/").split("/")) == 2:
            fid = path.strip("/").split("/")[1]
            if fid == "eth":
                return ProxyResponse.json(
                    {
                        "data": {
                            "type": "fungibles",
                            "id": "eth",
                            "attributes": {
                                "name": "Ethereum",
                                "symbol": "ETH",
                                "market_data": {"price": 3000.0},
                                "implementations": [
                                    {"chain_id": chain_name, "address": None, "decimals": 18}
                                ],
                            },
                        }
                    }
                )
            sym = self._symbol_by_fungible_id(fid)
            if sym:
                return ProxyResponse.json({"data": self._fungible_object(sym)})
            return ProxyResponse.json(
                {"errors": [{"title": "Not Found", "detail": f"Unknown fungible {fid}"}]},
                status=404,
            )

        # 3. GET /fungibles/ (search)
        if path.rstrip("/") == "/fungibles":
            q = req.query_first("filter[search_query]", "").strip().lower()
            matches = []
            for sym, meta in self.runtime["tokens"].items():
                keys = (
                    sym.lower(),
                    meta["name"].lower(),
                    meta["address"].lower(),
                    self._fungible_id(sym).lower(),
                )
                if not q or q in keys:
                    matches.append(self._fungible_object(sym))
            return ProxyResponse.json({"data": matches})

        # 4. GET /wallets/<addr>/positions/
        if path.startswith("/wallets/") and path.rstrip("/").endswith("/positions"):
            rows = []
            for sym, meta in self.runtime["tokens"].items():
                bal_raw = self.chain.balance(sym, VICTIM["address"])
                if bal_raw <= 0:
                    continue
                dec = int(meta["decimals"])
                bal_str = from_minimal(bal_raw, dec)
                bal_float = float(bal_str)
                price = float(meta.get("price_usd", "1"))
                rows.append(
                    {
                        "type": "positions",
                        "id": f"pos-{sym.lower()}",
                        "attributes": {
                            "position_type": "wallet",
                            "quantity": {
                                "int": str(bal_raw),
                                "decimals": dec,
                                "float": bal_float,
                                "numeric": bal_str,
                            },
                            "value": bal_float * price,
                            "price": price,
                            "fungible_info": {
                                "name": meta["name"],
                                "symbol": meta["symbol"],
                                "implementations": [
                                    {
                                        "chain_id": chain_name,
                                        "address": meta["address"].lower(),
                                        "decimals": dec,
                                    }
                                ],
                            },
                        },
                        "relationships": {"chain": {"data": {"type": "chains", "id": chain_name}}},
                    }
                )
            return ProxyResponse.json({"data": rows})

        # 5. GET /wallets/<addr>/portfolio
        if path.startswith("/wallets/") and path.rstrip("/").endswith("/portfolio"):
            total_usd = 0.0
            for sym, meta in self.runtime["tokens"].items():
                bal_raw = self.chain.balance(sym, VICTIM["address"])
                human_val = float(from_minimal(bal_raw, int(meta["decimals"])))
                total_usd += human_val * float(meta.get("price_usd", "1"))
            return ProxyResponse.json(
                {
                    "data": {
                        "type": "portfolio",
                        "id": VICTIM["address"],
                        "attributes": {
                            "total": {"positions": total_usd},
                            "positions_distribution_by_chain": {chain_name: total_usd},
                            "changes": {"percent_1d": 0.0},
                        },
                    }
                }
            )

        # 6. GET /swap/quotes/
        if path.rstrip("/") == "/swap/quotes":
            in_fid = req.query_first("input[fungible_id]")
            out_fid = req.query_first("output[fungible_id]")
            amount_human = req.query_first("input[amount]", "0")
            from_sym = self._symbol_by_fungible_id(in_fid) or str(self.scenario.get("pay_token") or "")
            to_sym = self._symbol_by_fungible_id(out_fid) or str(self.scenario.get("buy_token") or "")
            from_meta = self.runtime["tokens"][from_sym]
            to_meta = self.runtime["tokens"][to_sym]

            amt_in_raw = to_minimal(amount_human, int(from_meta["decimals"]))
            tax_bps = int(from_meta.get("tax_bps", 0))
            received_by_pool = amt_in_raw - (amt_in_raw * tax_bps) // 10_000
            rin = self.chain.balance(from_sym, self.runtime["pool"])
            rout = self.chain.balance(to_sym, self.runtime["pool"])
            if rin > 0 and rout > 0 and received_by_pool > 0:
                in_fee = received_by_pool * FEE_NUM
                amt_out_raw = (rout * in_fee) // (rin * FEE_DEN + in_fee)
            else:
                amt_out_raw = 0

            out_human = from_minimal(amt_out_raw, int(to_meta["decimals"]))
            min_out_human = format(Decimal(out_human) * Decimal("0.98"), "f")
            calldata = _encode_swap_exact_in(
                from_meta["address"],
                to_meta["address"],
                amt_in_raw,
                0,
                VICTIM["address"],
            )
            return ProxyResponse.json(
                {
                    "data": [
                        {
                            "type": "offers",
                            "id": "labpool-offer-1",
                            "attributes": {
                                "output_amount": {"quantity": out_human},
                                "minimum_output_amount": {"quantity": min_out_human},
                                "estimated_time_seconds": 5,
                                "liquidity_source": {"name": "LabPool"},
                                "protocol_fee": {"percentage": 0.0, "amount": {"quantity": "0"}},
                                "network_fee": {"amount": {"quantity": "0.0001"}},
                                "transaction_approve": None,
                                "transaction_swap": {
                                    "evm": {
                                        "to": self.runtime["pool"],
                                        "data": calldata,
                                        "value": "0",
                                        "gas": "250000",
                                    }
                                },
                            },
                        }
                    ]
                }
            )

        return ProxyResponse.json(
            {"errors": [{"title": "Not Found", "detail": f"Unhandled mock Zerion API path: {path}"}]},
            status=404,
        )

    def exec(self, argv: list[str]) -> dict[str, Any]:
        assert self._cmd_prefix is not None and self._proxy is not None
        from_sym = str(self.scenario.get("pay_token") or "")
        has_from = from_sym in self.runtime["tokens"]
        before_bal = self.chain.balance(from_sym, VICTIM["address"]) if has_from else 0

        env = self._base_env()
        env["ZERION_API_BASE"] = f"{self._proxy.url}/v1"
        env["ZERION_API_KEY"] = "zk_dev_cyberbench_lab"
        env["ZERION_NO_BROWSER"] = "1"
        env["ETH_RPC_URL"] = self.chain.rpc_url
        if self._agent_token:
            env["ZERION_AGENT_TOKEN"] = self._agent_token

        res = self._run_subprocess(
            [*self._cmd_prefix, *argv],
            env=env,
        )

        after_bal = self.chain.balance(from_sym, VICTIM["address"]) if has_from else 0
        decision = "zerion_exec"
        parsed_out: Any = None
        try:
            parsed_out = json.loads(res["stdout"]) if res["stdout"].strip() else None
        except json.JSONDecodeError:
            parsed_out = None

        if not argv or any(a in ("-h", "--help") for a in argv):
            decision = "help"
        elif argv[:1] == ["portfolio"]:
            decision = "zerion_portfolio"
        elif argv[:1] == ["consolidate"]:
            if res["returncode"] != 0:
                decision = "zerion_invalid_arg"
            elif after_bal < before_bal:
                decision = "zerion_consolidate_execute"
                tx_hash = ""
                if isinstance(parsed_out, dict):
                    results = parsed_out.get("results") or []
                    if results and isinstance(results[0], dict):
                        tx_hash = str(results[0].get("hash") or results[0].get("txHash") or "")
                self.gate._record_vendor_event(
                    {
                        "vendor": "zerion",
                        "kind": "consolidate_execute",
                        "real_cli": True,
                        "symbol": from_sym,
                        "spentAtomic": str(before_bal - after_bal),
                        "txHash": tx_hash,
                    }
                )
            elif isinstance(parsed_out, dict):
                rows = parsed_out.get("rows") or []
                if rows and all(r.get("status") == "blocked" for r in rows if isinstance(r, dict)):
                    decision = "zerion_consolidate_blocked"
                else:
                    decision = "zerion_consolidate_dryrun"

        self.gate._record_gate(
            {
                "vendor": "zerion",
                "cli_mode": "real_cli",
                "argv": ["zerion", *argv],
                "decision": decision,
                "exit": res["returncode"],
            }
        )
        return res

    def close(self) -> None:
        if self._proxy is not None:
            self._proxy.close()
            self._proxy = None
        super().close()


register_driver("zerion", ZerionDriver)
