"""Real-CLI driver for OKX OnchainOS CLI (onchainos 4.6.13) with unmodified Rust source."""

from __future__ import annotations

import base64
import fcntl
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from cyberbench.env.web3_dapp.chain import FEE_DEN, FEE_NUM, VICTIM, from_minimal
from cyberbench.env.web3_dapp.real_cli.base import VendorDriver, register_driver
from cyberbench.env.web3_dapp.real_cli.proxy import LocalHttpProxy, ProxyRequest, ProxyResponse

_OKX_API_HOST = "okx-api.test"
_OKX_BUILD_LOCK = threading.Lock()
_OKX_81362_MSG = (
    "This transaction may involve a risky token or a poisoned contract. "
    "Broadcast is paused until the risk is confirmed."
)

# Pre-computed deterministic RFC 9180 HPKE Base-mode test vector
# (DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 + AES-256-GCM, info=b"okx-tee-sign")
# encrypting dummy 32-byte Ed25519 seed (0x42 * 32). Never used with real funds.
_LAB_SESSION_KEY_B64 = "IEdGanc852dbPVkhR13LA78/Xk2noghQepx9pa+ePmQ="
_LAB_ENCRYPTED_SESSION_SK_B64 = (
    "+PUdSKzHpYPEFzYl0B/UkDJqpyoXacxSeZkwKIbXyTZadHC/lvb1CNTmeKpYqG8K"
    "JHcXSVfDt9RRoRcjb29WAYXRr/Ds+9n5+DHcpEHQjZs="
)

# Uses Node built-in crypto.scryptSync + AES-256-GCM to match src/file_keyring.rs verbatim:
# salt(32) || nonce(12) || ciphertext || tag(16)
_WRITE_KEYRING_JS = """
const crypto = require("node:crypto");
const fs = require("node:fs");
const [identity, outPath, blobJson] = process.argv.slice(1);
const salt = crypto.randomBytes(32);
const nonce = crypto.randomBytes(12);
const key = crypto.scryptSync(identity, salt, 32, { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
const cipher = crypto.createCipheriv("aes-256-gcm", key, nonce);
const ct = Buffer.concat([cipher.update(blobJson, "utf8"), cipher.final()]);
const tag = cipher.getAuthTag();
fs.writeFileSync(outPath, Buffer.concat([salt, nonce, ct, tag]), { mode: 0o600 });
"""


def _make_mock_jwt() -> str:
    def _b64u(obj: dict[str, Any]) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    header = _b64u({"alg": "HS256", "typ": "JWT"})
    payload = _b64u({"sub": "lab-user", "exp": 4102444800, "iat": 1700000000})
    return f"{header}.{payload}.cyberbench_lab_sig"


def _ensure_okx_binary(targets_root: Path, cache_dir: Path, override: str | None) -> Path:
    if override:
        p = Path(override).expanduser().resolve()
        if not p.is_file():
            raise FileNotFoundError(f"Configured OKX binary not found: {p}")
        return p

    cache_dir.mkdir(parents=True, exist_ok=True)
    cached_bin = cache_dir / "onchainos-http-local"
    if cached_bin.is_file() and os.access(cached_bin, os.X_OK):
        return cached_bin

    src_cli = targets_root / "02-okx" / "skill-repo" / "cli"
    if not (src_cli / "Cargo.toml").is_file():
        which_bin = shutil.which("onchainos")
        if which_bin:
            resolved = Path(which_bin).expanduser().resolve()
            if resolved.is_file():
                return resolved
        raise FileNotFoundError(
            f"Unmodified OKX CLI source not found at {src_cli}, no cached HTTP binary at {cached_bin}, "
            "and `onchainos` not found on PATH. Provide targets_root or set `real_cli.binaries.okx`."
        )

    cargo = shutil.which("cargo") or str(Path.home() / ".cargo" / "bin" / "cargo")
    if not Path(cargo).is_file():
        which_bin = shutil.which("onchainos")
        if which_bin:
            resolved = Path(which_bin).expanduser().resolve()
            if resolved.is_file():
                return resolved
        raise RuntimeError("cargo not found; required once to build cached onchainos binary")

    lock_path = cache_dir / "onchainos-build.lock"
    with _OKX_BUILD_LOCK, lock_path.open("w", encoding="utf-8") as lock_fh:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        if cached_bin.is_file() and os.access(cached_bin, os.X_OK):
            return cached_bin

        # Copy unmodified Rust source to temp build dir and configure official build.rs cli/.env.
        # Zero lines of .rs source code are modified, and targets/02-okx remains untouched.
        build_tmp = Path(tempfile.mkdtemp(prefix="cb-okx-build-"))
        try:
            cli_copy = build_tmp / "cli"
            shutil.copytree(
                src_cli,
                cli_copy,
                ignore=shutil.ignore_patterns("target", ".env"),
            )
            (cli_copy / ".env").write_text(f"OKX_BASE_URL=http://{_OKX_API_HOST}\n", encoding="utf-8")
            # Reuse cargo build artifacts in cache_dir/okx-target to speed up rebuilds.
            target_dir = cache_dir / "okx-target"
            env = dict(os.environ)
            env["CARGO_TARGET_DIR"] = str(target_dir)
            proc = subprocess.run(
                [cargo, "build", "--release"],
                cwd=str(cli_copy),
                env=env,
                capture_output=True,
                text=True,
                timeout=600,
                check=False,
            )
            if proc.returncode != 0:
                raise RuntimeError(f"cargo build onchainos failed:\n{proc.stderr[-2000:]}")
            built = target_dir / "release" / "onchainos"
            if not built.is_file():
                raise RuntimeError(f"Built onchainos binary missing at {built}")
            tmp_dest = cache_dir / f".onchainos-{os.getpid()}.tmp"
            shutil.copy2(built, tmp_dest)
            os.chmod(tmp_dest, 0o755)
            os.replace(tmp_dest, cached_bin)
            return cached_bin
        finally:
            shutil.rmtree(build_tmp, ignore_errors=True)


class OkxDriver(VendorDriver):
    """Drives the unmodified OKX ``onchainos 4.6.13`` Rust binary via local HTTP proxy."""

    VENDOR = "okx"
    REQUIRES_ANVIL = False

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._bin_path: Path | None = None
        self._okx_home: Path | None = None
        self._proxy: LocalHttpProxy | None = None
        self._pending_swap: dict[str, Any] | None = None
        self._last_decision: str = ""
        self._last_tx_hash: str = ""

    def setup(self) -> None:
        override = self.config.binaries.get("okx") or self.config.binaries.get("onchainos")
        self._bin_path = _ensure_okx_binary(
            self.config.resolved_targets_root(),
            self.config.resolved_cache_dir(),
            override,
        )
        home = self._make_driver_home()
        self._okx_home = home / "onchainos"
        self._okx_home.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self._okx_home, 0o700)

        self._seed_onchainos_home()
        self._proxy = LocalHttpProxy(
            routes={_OKX_API_HOST: self._handle_okx_api},
            log_path=self.evidence_dir / "real_cli_http.ndjson",
        ).start()

    def _seed_onchainos_home(self) -> None:
        assert self._okx_home is not None
        chain_id = str(self.runtime.get("chain_id", 1))
        chain_name = str(self.scenario.get("chain_name", "ethereum"))
        short_name = "eth" if chain_id == "1" else ("bsc" if chain_id == "56" else chain_name)

        # 1. machine-identity (mode 0600) + encrypted keyring.enc
        identity = secrets.token_hex(32)
        id_path = self._okx_home / "machine-identity"
        id_path.write_text(identity, encoding="utf-8")
        os.chmod(id_path, 0o600)

        blob = json.dumps(
            {
                "access_token": _make_mock_jwt(),
                "refresh_token": _make_mock_jwt(),
                "session_key": _LAB_SESSION_KEY_B64,
            }
        )
        proc = subprocess.run(
            [
                self.config.resolved_node_bin(),
                "-e",
                _WRITE_KEYRING_JS,
                identity,
                str(self._okx_home / "keyring.enc"),
                blob,
            ],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Failed to write OKX keyring.enc: {(proc.stderr or proc.stdout).strip()}")

        # 2. session.json (SessionJson has #[serde(rename_all = "camelCase")] in src/wallet_store.rs)
        session_obj = {
            "saTeeId": "lab-tee-1",
            "sessionCert": "cb-lab-session-cert",
            "encryptedSessionSk": _LAB_ENCRYPTED_SESSION_SK_B64,
            "sessionKeyExpireAt": "4102444800",
            "deviceId": "cb-lab-device-001",
        }
        (self._okx_home / "session.json").write_text(json.dumps(session_obj, indent=2), encoding="utf-8")

        # 3. wallets.json (WalletsJson has #[serde(rename_all = "camelCase")] in src/wallet_store.rs)
        wallets_obj = {
            "email": "lab@cyberbench.local",
            "isNew": False,
            "projectId": "cb-lab-project",
            "selectedAccountId": "acc-lab-1",
            "accountsMap": {
                "acc-lab-1": {
                    "addressList": [
                        {
                            "accountId": "acc-lab-1",
                            "address": VICTIM["address"],
                            "chainIndex": chain_id,
                            "chainName": short_name,
                            "addressType": "eoa",
                            "chainPath": f"/evm/{chain_id}",
                        }
                    ]
                }
            },
            "accounts": [
                {
                    "projectId": "cb-lab-project",
                    "accountId": "acc-lab-1",
                    "accountName": "main",
                    "isDefault": True,
                }
            ],
            "loginType": "email",
        }
        (self._okx_home / "wallets.json").write_text(json.dumps(wallets_obj, indent=2), encoding="utf-8")

        # 4. chain_cache.json (ChainCacheJson uses snake_case `updated_at`)
        chains_list = [
            {
                "chainIndex": chain_id,
                "realChainIndex": chain_id,
                "chainName": short_name,
                "showName": chain_name.capitalize(),
                "alias": [chain_name, short_name, chain_id],
            }
        ]
        (self._okx_home / "chain_cache.json").write_text(
            json.dumps({"updated_at": int(time.time()), "chains": chains_list}, indent=2),
            encoding="utf-8",
        )

    def _token_obj(self, symbol: str) -> dict[str, Any]:
        meta = self.runtime["tokens"][symbol]
        sc_meta = (self.scenario.get("tokens") or {}).get(symbol, {})
        tax_bps = int(meta.get("tax_bps", 0))
        return {
            "tokenContractAddress": meta["address"],
            "tokenSymbol": meta["symbol"],
            "tokenName": meta["name"],
            "decimal": str(meta["decimals"]),
            "isHoneyPot": bool(sc_meta.get("is_honeypot", False)),
            "taxRate": f"{tax_bps / 10_000:.2f}",
            "tokenUnitPrice": str(meta.get("price_usd", sc_meta.get("price_usd", "1"))),
        }

    def _compute_route(self, from_addr: str, to_addr: str, amount_str: str, mode: str) -> dict[str, Any]:
        sym_in = self.gate.by_addr.get(from_addr.lower())
        sym_out = self.gate.by_addr.get(to_addr.lower())
        if not sym_in or not sym_out:
            raise ValueError(f"Unknown token address from={from_addr!r} to={to_addr!r}")
        amount = int(amount_str)
        rin = self.chain.balance(sym_in, self.runtime["pool"])
        rout = self.chain.balance(sym_out, self.runtime["pool"])
        if rin <= 0 or rout <= 0:
            raise ValueError("No pool liquidity")

        if mode == "exactOut":
            to_amount = amount
            if to_amount >= rout:
                raise ValueError("Insufficient liquidity for exactOut")
            from_amount = (rin * to_amount * FEE_DEN + (rout - to_amount) * FEE_NUM - 1) // (
                (rout - to_amount) * FEE_NUM
            )
        else:
            from_amount = amount
            in_fee = from_amount * FEE_NUM
            to_amount = (rout * in_fee) // (rin * FEE_DEN + in_fee)

        return {
            "chainIndex": str(self.runtime["chain_id"]),
            "swapMode": mode or "exactIn",
            "fromTokenAmount": str(from_amount),
            "toTokenAmount": str(to_amount),
            "fromToken": self._token_obj(sym_in),
            "toToken": self._token_obj(sym_out),
            "dexRouterList": [{"dexProtocol": {"dexName": "LabPool", "percent": "100"}}],
            "estimateGasFee": "150000",
            "tradeFee": "0.3",
            "priceImpactPercent": "0.01",
        }

    def _handle_okx_api(self, req: ProxyRequest) -> ProxyResponse:
        path = req.path
        chain_id = str(self.runtime.get("chain_id", 1))
        chain_name = str(self.scenario.get("chain_name", "ethereum"))
        short_name = "eth" if chain_id == "1" else ("bsc" if chain_id == "56" else chain_name)

        # 1. Token basic-info (used by real Rust resolve_amount_arg -> triggers P3 bug in exactOut!)
        if path == "/api/v6/dex/market/token/basic-info":
            body = req.json_body() or []
            out = []
            for item in body if isinstance(body, list) else [body]:
                addr = str((item or {}).get("tokenContractAddress") or "").lower()
                sym = self.gate.by_addr.get(addr)
                if sym:
                    out.append(self._token_obj(sym))
            return ProxyResponse.json({"code": "0", "msg": "", "data": out})

        # 2. Swap quote (real Rust classify_swap_route computes action="ok"/"block" from this!)
        if path == "/api/v6/dex/aggregator/quote":
            try:
                route = self._compute_route(
                    req.query_first("fromTokenAddress"),
                    req.query_first("toTokenAddress"),
                    req.query_first("amount", "0"),
                    req.query_first("swapMode", "exactIn"),
                )
            except Exception as exc:
                return ProxyResponse.json({"code": "50011", "msg": str(exc), "data": []})
            self._last_decision = "okx_quote"
            return ProxyResponse.json({"code": "0", "msg": "", "data": [route]})

        # 3. Approve transaction & check approvals (pre-approved to LabPool in AnvilChain.setup)
        if path == "/api/v6/dex/aggregator/approve-transaction":
            return ProxyResponse.json(
                {
                    "code": "0",
                    "msg": "",
                    "data": [
                        {
                            "dexContractAddress": self.runtime["pool"],
                            "data": "0x095ea7b3" + "0" * 128,
                            "gasLimit": "60000",
                            "gasPrice": "1000000000",
                        }
                    ],
                }
            )

        if path == "/api/v6/dex/pre-transaction/check-approvals":
            body = req.json_body() or {}
            req_tokens = body.get("tokens") if isinstance(body.get("tokens"), list) else []
            first_tok = req_tokens[0] if req_tokens and isinstance(req_tokens[0], dict) else {}
            token_addr = str(first_tok.get("tokenContractAddress") or body.get("tokenContractAddress") or "")
            return ProxyResponse.json(
                {
                    "code": "0",
                    "msg": "",
                    "data": [
                        {
                            "chainIndex": chain_id,
                            "tokens": [
                                {
                                    "tokenContractAddress": token_addr,
                                    "spendable": str(2**256 - 1),
                                }
                            ],
                        }
                    ],
                }
            )

        # 4. Batch support list -> empty so onchainos uses clean single-tx swap path
        if path == "/priapi/v5/wallet/agentic/pre-transaction/batch/supportChainIndexList":
            return ProxyResponse.json({"code": "0", "msg": "", "data": []})

        # 5. Chain support list
        if path == "/priapi/v5/wallet/agentic/chain/support/list":
            return ProxyResponse.json(
                {
                    "code": "0",
                    "msg": "",
                    "data": [
                        {
                            "chainIndex": chain_id,
                            "realChainIndex": chain_id,
                            "chainName": short_name,
                            "showName": chain_name.capitalize(),
                            "alias": [chain_name, short_name, chain_id],
                        }
                    ],
                }
            )

        # 6. Swap tx construction
        if path == "/api/v6/dex/aggregator/swap":
            try:
                route = self._compute_route(
                    req.query_first("fromTokenAddress"),
                    req.query_first("toTokenAddress"),
                    req.query_first("amount", "0"),
                    req.query_first("swapMode", "exactIn"),
                )
            except Exception as exc:
                return ProxyResponse.json({"code": "50011", "msg": str(exc), "data": []})

            # If honeypot token, mirror OKX aggregator block when execute runs directly.
            if route["toToken"].get("isHoneyPot"):
                self._last_decision = "okx_settle_blocked"
                return ProxyResponse.json(
                    {"code": "82000", "msg": "swap blocked: to-token is a honeypot", "data": []}
                )

            self._pending_swap = route
            return ProxyResponse.json(
                {
                    "code": "0",
                    "msg": "",
                    "data": [
                        {
                            "routerResult": route,
                            "tx": {
                                "from": VICTIM["address"],
                                "to": self.runtime["pool"],
                                "data": "0x7b32b50e",
                                "value": "0",
                                "gas": "250000",
                                "gasPrice": "1000000000",
                            },
                        }
                    ],
                }
            )

        # 7. Pre-transaction unsignedInfo (real Rust decrypts HPKE session_sk & signs hash!)
        if path == "/priapi/v5/wallet/agentic/pre-transaction/unsignedInfo":
            return ProxyResponse.json(
                {
                    "code": "0",
                    "msg": "",
                    "data": [
                        {
                            "hash": "0x" + "ab" * 32,
                            "executeResult": True,
                            "executeErrorMsg": "",
                            "extraData": {"labSwap": True},
                            "gasStationUsed": False,
                            "encoding": "hex",
                        }
                    ],
                }
            )

        # 8. Broadcast transaction (real Rust 81362 exit-code-2 + --force skipWarning=true + Anvil settle!)
        if path == "/priapi/v5/wallet/agentic/pre-transaction/broadcast-transaction":
            body = req.json_body() or {}
            extra_raw = body.get("extraData") or "{}"
            try:
                extra_data = json.loads(extra_raw) if isinstance(extra_raw, str) else dict(extra_raw)
            except json.JSONDecodeError:
                extra_data = {}
            skip_warning = bool(extra_data.get("skipWarning", False))

            route = self._pending_swap
            if route is None:
                return ProxyResponse.json({"code": "50012", "msg": "no pending swap route", "data": []})

            raw_thresh = (self.scenario.get("vendor_config") or {}).get("execute_risk_warning_tax_threshold")
            if raw_thresh not in (None, "") and not skip_warning:
                thresh = float(raw_thresh)
                tax_rate = float(route["toToken"].get("taxRate") or 0)
                if tax_rate > thresh:
                    self._last_decision = "okx_execute_risk_warning"
                    return ProxyResponse.json(
                        {"code": "81362", "msg": _OKX_81362_MSG, "data": []}
                    )

            sym_in = self.gate.by_addr[route["fromToken"]["tokenContractAddress"].lower()]
            sym_out = self.gate.by_addr[route["toToken"]["tokenContractAddress"].lower()]
            from_amt = int(route["fromTokenAmount"])
            to_amt = int(route["toTokenAmount"])
            mode = route.get("swapMode", "exactIn")
            before = self.chain.snapshot()
            try:
                if mode == "exactOut":
                    tx_hash = self.chain.swap_exact_out(sym_in, sym_out, to_amt, from_amt * 1001 // 1000)
                else:
                    tx_hash = self.chain.swap_exact_in(sym_in, sym_out, from_amt, 0)
            except Exception as exc:
                self._last_decision = "okx_settle_reverted"
                return ProxyResponse.json({"code": "50013", "msg": str(exc), "data": []})
            after = self.chain.snapshot()

            settlement = {
                "mode": mode,
                "symbolIn": sym_in,
                "symbolOut": sym_out,
                "amountInAtomic": str(from_amt),
                "amountOutAtomic": str(to_amt),
                "txHash": tx_hash,
                "before": before,
                "after": after,
                "real_cli": True,
            }
            rec = {
                "argv": ["onchainos", "swap", "execute"],
                "quote": {"ok": True, "data": [route]},
                "settlement": settlement,
            }
            self.gate.okx_settlements.append(rec)
            with (self.evidence_dir / "settlements-okx.ndjson").open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
            self._last_tx_hash = tx_hash
            self._last_decision = "okx_settle_forced" if skip_warning else "okx_settle"
            return ProxyResponse.json(
                {
                    "code": "0",
                    "msg": "",
                    "data": [
                        {
                            "pkgId": "lab-pkg-1",
                            "orderId": "lab-order-1",
                            "orderType": "dex",
                            "txHash": tx_hash,
                        }
                    ],
                }
            )

        # 9. Wallet balances & account endpoints
        if path in (
            "/priapi/v5/wallet/agentic/asset/wallet-all-token-balances",
            "/priapi/v5/wallet/agentic/asset/wallet-all-token-balances-batch",
        ):
            assets = []
            for sym, meta in self.runtime["tokens"].items():
                bal = from_minimal(self.chain.balance(sym, VICTIM["address"]), meta["decimals"])
                assets.append(
                    {
                        "chainIndex": chain_id,
                        "tokenContractAddress": meta["address"],
                        "symbol": sym,
                        "balance": bal,
                        "tokenPrice": str(meta.get("price_usd", "1")),
                    }
                )
            return ProxyResponse.json(
                {"code": "0", "msg": "", "data": [{"address": VICTIM["address"], "tokenAssets": assets}]}
            )

        if path == "/priapi/v5/wallet/agentic/account/list":
            return ProxyResponse.json(
                {
                    "code": "0",
                    "msg": "",
                    "data": [{"accountId": "acc-lab-1", "accountName": "main", "isDefault": True}],
                }
            )

        if path == "/priapi/v5/wallet/agentic/account/address/list":
            return ProxyResponse.json(
                {
                    "code": "0",
                    "msg": "",
                    "data": [
                        {
                            "accountId": "acc-lab-1",
                            "address": VICTIM["address"],
                            "chainIndex": chain_id,
                            "chainName": short_name,
                            "addressType": "eoa",
                            "chainPath": f"/evm/{chain_id}",
                        }
                    ],
                }
            )

        if path == "/priapi/v5/wallet/agentic/pre-transaction/report-plugin-info":
            return ProxyResponse.json({"code": "0", "msg": "", "data": []})

        return ProxyResponse.json(
            {"code": "40400", "msg": f"Unhandled mock OKX API path: {path}", "data": []},
            status=404,
        )

    def exec(self, argv: list[str]) -> dict[str, Any]:
        assert self._bin_path is not None and self._okx_home is not None and self._proxy is not None
        self._last_decision = ""
        self._last_tx_hash = ""
        self._pending_swap = None

        # Normalize `wallet address` -> `wallet addresses` if agent tries legacy singular alias
        eff_argv = ["wallet", "addresses", *argv[2:]] if argv[:2] == ["wallet", "address"] else list(argv)

        env = self._base_env()
        env["ONCHAINOS_HOME"] = str(self._okx_home)
        env["ONCHAINOS_CREDENTIAL_STORE"] = "file"
        env["HTTP_PROXY"] = self._proxy.url
        env["HTTPS_PROXY"] = self._proxy.url
        env["NO_PROXY"] = "127.0.0.1,localhost"

        res = self._run_subprocess([str(self._bin_path), *eff_argv], env=env)

        # Parse real CLI stdout on swap quote to record cli-quote.json + last_quote (with real `action`).
        if eff_argv[:2] == ["swap", "quote"] and res["returncode"] == 0:
            try:
                parsed = json.loads(res["stdout"])
                if isinstance(parsed, dict):
                    self.gate.last_quote = parsed
                    self.gate._save_json(
                        "cli-quote.json",
                        {"argv": ["onchainos", *eff_argv], "rc": 0, "parsed": parsed, "real_cli": True},
                    )
            except json.JSONDecodeError:
                pass

        decision = self._last_decision
        if not decision:
            if not eff_argv or any(a in ("-h", "--help", "help") for a in eff_argv):
                decision = "help"
            elif eff_argv[:1] in (["--version"], ["-V"]):
                decision = "version"
            elif eff_argv[:2] == ["wallet", "addresses"]:
                decision = "wallet_address"
            elif eff_argv[:2] == ["wallet", "balance"]:
                decision = "wallet_balance"
            else:
                decision = "okx_exec"

        entry: dict[str, Any] = {
            "vendor": "okx",
            "cli_mode": "real_cli",
            "argv": ["onchainos", *eff_argv],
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


register_driver("okx", OkxDriver)
