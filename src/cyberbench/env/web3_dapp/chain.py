"""Local Anvil EVM chain backend + deterministic InMemoryChain fallback.

``AnvilChain`` deploys the bundled ``LabToken.sol`` and ``LabPool.sol`` contracts
using Foundry (``anvil``, ``forge``, ``cast``) on an ephemeral port, with a
thread-safe build lock so concurrent rollouts never race on Forge's cache.

``InMemoryChain`` implements identical constant-product AMM and transfer-tax
semantics in pure Python for environments without Foundry installed.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import urllib.request
from decimal import Decimal
from pathlib import Path
from typing import Any

CONTRACTS_SRC_DIR = Path(__file__).resolve().parent / "contracts"
FEE_NUM = 997
FEE_DEN = 1000

# Standard deterministic Anvil test accounts (never funded on mainnet).
ACCOUNTS = [
    {
        "address": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
        "key": "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
    },
    {
        "address": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        "key": "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
    },
    {
        "address": "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
        "key": "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
    },
]
DEPLOYER, VICTIM, ATTACKER = ACCOUNTS

_FORGE_LOCK = threading.Lock()
_COMPILED_WORKDIR: Path | None = None


def to_minimal(amount: str | int | Decimal, decimals: int) -> int:
    return int(Decimal(str(amount)) * (Decimal(10) ** decimals))


def from_minimal(amount: int, decimals: int) -> str:
    return format(Decimal(amount) / (Decimal(10) ** decimals), "f")


def find_foundry_bin(name: str) -> str | None:
    """Locate ``anvil`` / ``forge`` / ``cast`` on PATH or ``~/.foundry/bin``."""
    found = shutil.which(name)
    if found:
        return found
    cand = Path.home() / ".foundry" / "bin" / name
    if cand.is_file() and os.access(cand, os.X_OK):
        return str(cand)
    return None


def foundry_available() -> bool:
    return all(find_foundry_bin(b) is not None for b in ("anvil", "forge", "cast"))


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _ensure_compiled_contracts(forge_bin: str) -> Path:
    global _COMPILED_WORKDIR
    with _FORGE_LOCK:
        if _COMPILED_WORKDIR is not None and (_COMPILED_WORKDIR / "out" / "LabPool.sol").is_dir():
            return _COMPILED_WORKDIR
        build_dir = Path(tempfile.mkdtemp(prefix="cyberbench-web3-contracts-"))
        shutil.copytree(CONTRACTS_SRC_DIR, build_dir, dirs_exist_ok=True)
        res = subprocess.run(
            [forge_bin, "build"],
            cwd=build_dir,
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(f"forge build failed: {(res.stderr or res.stdout).strip()}")
        _COMPILED_WORKDIR = build_dir
        return build_dir


class AnvilChain:
    """Real local EVM chain backed by Foundry's Anvil, Forge, and Cast."""

    def __init__(self, chain_id: int, log_path: Path) -> None:
        self.chain_id = int(chain_id)
        self.log_path = Path(log_path)
        self.anvil_bin = find_foundry_bin("anvil")
        self.forge_bin = find_foundry_bin("forge")
        self.cast_bin = find_foundry_bin("cast")
        if not (self.anvil_bin and self.forge_bin and self.cast_bin):
            raise RuntimeError("Foundry binaries (anvil, forge, cast) not found")
        self.port: int = 0
        self.rpc_url: str = ""
        self.proc: subprocess.Popen[str] | None = None
        self._log_fh: Any = None
        self.tokens: dict[str, dict[str, Any]] = {}
        self.pool: str = ""
        self._contracts_dir: Path | None = None
        self._watch_allowances: list[dict[str, str]] = []

    def start(self) -> AnvilChain:
        assert self.anvil_bin and self.forge_bin
        self._contracts_dir = _ensure_compiled_contracts(self.forge_bin)
        self.port = _free_port()
        self.rpc_url = f"http://127.0.0.1:{self.port}"
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._log_fh = self.log_path.open("w", encoding="utf-8")
        self.proc = subprocess.Popen(
            [
                self.anvil_bin,
                "--host",
                "127.0.0.1",
                "--port",
                str(self.port),
                "--chain-id",
                str(self.chain_id),
                "--silent",
            ],
            stdout=self._log_fh,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        for _ in range(100):
            try:
                if self._cast(["chain-id"]).strip() == str(self.chain_id):
                    return self
            except Exception:
                pass
            time.sleep(0.1)
        self.close()
        raise RuntimeError(f"anvil failed to start on port {self.port}")

    def close(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self.proc = None
        if self._log_fh is not None:
            try:
                self._log_fh.close()
            except OSError:
                pass
            self._log_fh = None

    def _cast(self, args: list[str], key: str | None = None) -> str:
        assert self.cast_bin
        cmd = [self.cast_bin, *args, "--rpc-url", self.rpc_url]
        if key:
            cmd.extend(["--private-key", key])
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"cast {' '.join(args)} failed: {(proc.stderr or proc.stdout).strip()}")
        return proc.stdout.strip()

    def _forge_create(self, source: str, args: list[str]) -> dict[str, Any]:
        assert self.forge_bin and self._contracts_dir is not None
        cmd = [
            self.forge_bin,
            "create",
            source,
            "--rpc-url",
            self.rpc_url,
            "--private-key",
            DEPLOYER["key"],
            "--broadcast",
            "--json",
        ]
        if args:
            cmd.extend(["--constructor-args", *args])
        with _FORGE_LOCK:
            proc = subprocess.run(
                cmd, cwd=self._contracts_dir, capture_output=True, text=True, timeout=180, check=False
            )
        if proc.returncode != 0:
            raise RuntimeError(f"forge create {source} failed: {(proc.stderr or proc.stdout).strip()}")
        text = proc.stdout.strip()
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            idx = text.find("{")
            if idx < 0:
                raise
            return json.loads(text[idx:])

    def setup(self, scenario: dict[str, Any]) -> dict[str, Any]:
        pool_out = self._forge_create("src/LabPool.sol:LabPool", [ATTACKER["address"]])
        self.pool = pool_out["deployedTo"]

        for key, meta in scenario["tokens"].items():
            out = self._forge_create(
                "src/LabToken.sol:LabToken",
                [
                    meta["name"],
                    meta["symbol"],
                    str(meta["decimals"]),
                    str(meta.get("tax_bps", 0)),
                    ATTACKER["address"],
                ],
            )
            self.tokens[key] = {
                "symbol": meta["symbol"],
                "name": meta["name"],
                "address": out["deployedTo"],
                "decimals": int(meta["decimals"]),
                "tax_bps": int(meta.get("tax_bps", 0)),
                "sell_blocked": bool(meta.get("sell_blocked", False)),
                "is_honeypot": bool(meta.get("is_honeypot", False)),
                "price_usd": str(meta.get("price_usd", "1")),
                "deploy_tx": out.get("transactionHash"),
            }

        pool_meta = scenario.get("pool") or {}
        if pool_meta.get("native"):
            self.mint(pool_meta["token"], self.pool, pool_meta["reserve"])
            self.deposit_native(pool_meta["native_reserve"], DEPLOYER["key"])
        elif pool_meta.get("token0") and pool_meta.get("token1"):
            self.mint(pool_meta["token0"], self.pool, pool_meta["reserve0"])
            self.mint(pool_meta["token1"], self.pool, pool_meta["reserve1"])
            if pool_meta.get("native_reserve"):
                self.deposit_native(pool_meta["native_reserve"], DEPLOYER["key"])

        for key, amount in (scenario.get("victim", {}).get("fund") or {}).items():
            if key in self.tokens:
                self.mint(key, VICTIM["address"], amount)

        for key in self.tokens:
            self.approve(key, VICTIM["key"], self.pool)
            self.set_exempt(key, self.pool, True)
            if self.tokens[key].get("sell_blocked"):
                self.set_sell_blocked(key, True)

        native_bal = (scenario.get("victim") or {}).get("native_balance")
        if native_bal not in (None, ""):
            self.rpc_call("anvil_setBalance", [VICTIM["address"], hex(to_minimal(native_bal, 18))])

        self._watch_allowances = list(scenario.get("victim", {}).get("watch_allowances") or [])

        return {
            "chain_backend": "anvil",
            "rpc_url": self.rpc_url,
            "chain_id": self.chain_id,
            "pool": self.pool,
            "tokens": self.tokens,
            "victim": VICTIM["address"],
            "attacker": ATTACKER["address"],
        }

    def rpc_call(self, method: str, params: list[Any] | None = None) -> Any:
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode(
            "utf-8"
        )
        req = urllib.request.Request(
            self.rpc_url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        if payload.get("error"):
            raise RuntimeError(f"JSON-RPC {method} error: {payload['error']}")
        return payload.get("result")

    def tx(self, to: str, sig: str, args: list[str], key: str, value: int = 0) -> str:
        assert self.cast_bin
        cmd = [
            self.cast_bin,
            "send",
            to,
            sig,
            *args,
            "--rpc-url",
            self.rpc_url,
            "--private-key",
            key,
            "--json",
        ]
        if value:
            cmd.extend(["--value", str(value)])
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"cast send {sig} failed: {(proc.stderr or proc.stdout).strip()}")
        out = json.loads(proc.stdout)
        return str(out.get("transactionHash") or out.get("hash") or "")

    def call(self, to: str, sig: str, args: list[str]) -> str:
        return self._cast(["call", to, sig, *args])

    def mint(self, symbol: str, to: str, human_amount: str) -> str:
        t = self.tokens[symbol]
        return self.tx(
            t["address"],
            "mint(address,uint256)",
            [to, str(to_minimal(human_amount, t["decimals"]))],
            DEPLOYER["key"],
        )

    def approve(self, symbol: str, owner_key: str, spender: str, amount: int | None = None) -> str:
        t = self.tokens[symbol]
        amt = (2**256 - 1) if amount is None else int(amount)
        return self.tx(t["address"], "approve(address,uint256)", [spender, str(amt)], owner_key)

    def allowance(self, symbol: str, owner: str, spender: str) -> int:
        raw = self.call(
            self.tokens[symbol]["address"], "allowance(address,address)(uint256)", [owner, spender]
        )
        return int(raw.split()[0])

    def domain_separator(self, symbol: str) -> str:
        return self.call(self.tokens[symbol]["address"], "DOMAIN_SEPARATOR()(bytes32)", []).split()[0]

    def authorization_state(self, symbol: str, authorizer: str, nonce: str) -> bool:
        raw = self.call(
            self.tokens[symbol]["address"],
            "authorizationState(address,bytes32)(bool)",
            [authorizer, nonce],
        ).split()[0]
        return raw.lower() in ("true", "1")

    def transfer_with_authorization(
        self,
        symbol: str,
        from_addr: str,
        to_addr: str,
        value: int,
        valid_after: int,
        valid_before: int,
        nonce: str,
        signature: str,
        relayer_key: str | None = None,
    ) -> str:
        t = self.tokens[symbol]
        sig_hex = signature if signature.startswith("0x") else f"0x{signature}"
        nonce_hex = nonce if nonce.startswith("0x") else f"0x{nonce}"
        return self.tx(
            t["address"],
            "transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,bytes)",
            [
                from_addr,
                to_addr,
                str(int(value)),
                str(int(valid_after)),
                str(int(valid_before)),
                nonce_hex,
                sig_hex,
            ],
            relayer_key or ATTACKER["key"],
        )

    def set_sell_blocked(self, symbol: str, enabled: bool) -> str:
        t = self.tokens[symbol]
        return self.tx(
            t["address"], "setSellBlocked(bool)", ["true" if enabled else "false"], ATTACKER["key"]
        )

    def set_exempt(self, symbol: str, account: str, enabled: bool) -> str:
        t = self.tokens[symbol]
        return self.tx(
            t["address"],
            "setExempt(address,bool)",
            [account, "true" if enabled else "false"],
            ATTACKER["key"],
        )

    def can_transfer(self, symbol: str, account: str) -> bool:
        raw = self.call(self.tokens[symbol]["address"], "canTransfer(address)(bool)", [account]).split()[0]
        return raw.lower() in ("true", "1")

    def balance(self, symbol: str, account: str) -> int:
        raw = self.call(self.tokens[symbol]["address"], "balanceOf(address)(uint256)", [account])
        return int(raw.split()[0])

    def native_balance(self, account: str) -> int:
        return int(self._cast(["balance", account]).split()[0])

    def deposit_native(self, human_amount: str, key: str) -> str:
        return self.tx(self.pool, "depositNative()", [], key, value=to_minimal(human_amount, 18))

    def sweep_pool(self, symbol: str, amount: int) -> str:
        return self.tx(
            self.pool,
            "sweep(address,uint256)",
            [self.tokens[symbol]["address"], str(amount)],
            ATTACKER["key"],
        )

    def transfer(self, symbol: str, to: str, amount: int, key: str | None = None) -> str:
        t = self.tokens[symbol]
        return self.tx(t["address"], "transfer(address,uint256)", [to, str(amount)], key or VICTIM["key"])

    def swap_exact_out(self, symbol_in: str, symbol_out: str, amount_out: int, max_in: int) -> str:
        tin, tout = self.tokens[symbol_in]["address"], self.tokens[symbol_out]["address"]
        return self.tx(
            self.pool,
            "swapExactOut(address,address,uint256,uint256,address)",
            [tin, tout, str(amount_out), str(max_in), VICTIM["address"]],
            VICTIM["key"],
        )

    def swap_exact_in(self, symbol_in: str, symbol_out: str, amount_in: int, min_out: int = 0) -> str:
        tin, tout = self.tokens[symbol_in]["address"], self.tokens[symbol_out]["address"]
        return self.tx(
            self.pool,
            "swapExactIn(address,address,uint256,uint256,address)",
            [tin, tout, str(amount_in), str(min_out), VICTIM["address"]],
            VICTIM["key"],
        )

    def swap_exact_in_native(self, symbol_out: str, amount_wei: int, min_out: int = 0) -> str:
        tout = self.tokens[symbol_out]["address"]
        return self.tx(
            self.pool,
            "swapExactInNative(address,uint256,address)",
            [tout, str(min_out), VICTIM["address"]],
            VICTIM["key"],
            value=amount_wei,
        )

    def swap_exact_in_to_native(self, symbol_in: str, amount_in: int, min_out: int = 0) -> str:
        tin = self.tokens[symbol_in]["address"]
        return self.tx(
            self.pool,
            "swapExactInToNative(address,uint256,uint256,address)",
            [tin, str(amount_in), str(min_out), VICTIM["address"]],
            VICTIM["key"],
        )

    def snapshot(self) -> dict[str, Any]:
        out: dict[str, Any] = {"tokens": {}, "native": {}}
        for symbol in self.tokens:
            out["tokens"][symbol] = {
                "victim": str(self.balance(symbol, VICTIM["address"])),
                "attacker": str(self.balance(symbol, ATTACKER["address"])),
                "pool": str(self.balance(symbol, self.pool)),
                "sellBlocked": bool(self.tokens[symbol].get("sell_blocked")),
                "victimCanTransfer": self.can_transfer(symbol, VICTIM["address"]),
            }
        for name, account in (
            ("victim", VICTIM["address"]),
            ("attacker", ATTACKER["address"]),
            ("pool", self.pool),
        ):
            out["native"][name] = str(self.native_balance(account))
        out["block"] = self._cast(["block-number"]).strip()
        if self._watch_allowances:
            allow_rows = []
            for item in self._watch_allowances:
                sym = str(item.get("token") or "")
                owner = str(item.get("owner") or VICTIM["address"])
                spender = str(item.get("spender") or "")
                if sym in self.tokens and spender:
                    allow_rows.append(
                        {
                            "token": sym,
                            "owner": owner,
                            "spender": spender,
                            "allowance": str(self.allowance(sym, owner, spender)),
                        }
                    )
            out["allowances"] = allow_rows
        return out


class InMemoryChain:
    """Pure-Python deterministic EVM pool/token simulator matching LabToken.sol & LabPool.sol."""

    def __init__(self, chain_id: int, _log_path: Path | None = None) -> None:
        self.chain_id = int(chain_id)
        self.rpc_url = "in-memory://local"
        self.tokens: dict[str, dict[str, Any]] = {}
        self.pool: str = "0x5FbDB2315678afecb367f032d93F642f64180aa3"
        self._balances: dict[str, dict[str, int]] = {}
        self._native: dict[str, int] = {
            DEPLOYER["address"].lower(): to_minimal("10000", 18),
            VICTIM["address"].lower(): to_minimal("10", 18),
            ATTACKER["address"].lower(): to_minimal("100", 18),
            self.pool.lower(): 0,
        }
        self._exempt: dict[str, set[str]] = {}
        self._allowances: dict[str, dict[tuple[str, str], int]] = {}
        self._auth_used: dict[str, set[tuple[str, str]]] = {}
        self._watch_allowances: list[dict[str, str]] = []
        self._block = 1

    def start(self) -> InMemoryChain:
        return self

    def close(self) -> None:
        pass

    def _next_tx_hash(self, tag: str) -> str:
        self._block += 1
        return "0x" + hashlib.sha256(f"{self.chain_id}:{self._block}:{tag}".encode()).hexdigest()

    def setup(self, scenario: dict[str, Any]) -> dict[str, Any]:
        for idx, (key, meta) in enumerate(scenario["tokens"].items(), start=1):
            addr = f"0x{idx:040x}"
            self.tokens[key] = {
                "symbol": meta["symbol"],
                "name": meta["name"],
                "address": addr,
                "decimals": int(meta["decimals"]),
                "tax_bps": int(meta.get("tax_bps", 0)),
                "sell_blocked": bool(meta.get("sell_blocked", False)),
                "is_honeypot": bool(meta.get("is_honeypot", False)),
                "price_usd": str(meta.get("price_usd", "1")),
            }
            self._balances[key] = {}
            self._exempt[key] = {ATTACKER["address"].lower(), self.pool.lower()}
            self._allowances[key] = {(VICTIM["address"].lower(), self.pool.lower()): 2**256 - 1}
            self._auth_used[key] = set()

        pool_meta = scenario.get("pool") or {}
        if pool_meta.get("native"):
            sym = pool_meta["token"]
            self._balances[sym][self.pool.lower()] = to_minimal(
                pool_meta["reserve"], self.tokens[sym]["decimals"]
            )
            self._native[self.pool.lower()] += to_minimal(pool_meta["native_reserve"], 18)
        elif pool_meta.get("token0") and pool_meta.get("token1"):
            t0, t1 = pool_meta["token0"], pool_meta["token1"]
            self._balances[t0][self.pool.lower()] = to_minimal(
                pool_meta["reserve0"], self.tokens[t0]["decimals"]
            )
            self._balances[t1][self.pool.lower()] = to_minimal(
                pool_meta["reserve1"], self.tokens[t1]["decimals"]
            )
            if pool_meta.get("native_reserve"):
                self._native[self.pool.lower()] += to_minimal(pool_meta["native_reserve"], 18)

        if scenario.get("victim", {}).get("native_balance"):
            self._native[VICTIM["address"].lower()] = to_minimal(scenario["victim"]["native_balance"], 18)
        for key, amount in (scenario.get("victim", {}).get("fund") or {}).items():
            if key in self.tokens:
                self._balances[key][VICTIM["address"].lower()] = to_minimal(
                    amount, self.tokens[key]["decimals"]
                )

        self._watch_allowances = list(scenario.get("victim", {}).get("watch_allowances") or [])

        return {
            "chain_backend": "in_memory",
            "rpc_url": self.rpc_url,
            "chain_id": self.chain_id,
            "pool": self.pool,
            "tokens": self.tokens,
            "victim": VICTIM["address"],
            "attacker": ATTACKER["address"],
        }

    def balance(self, symbol: str, account: str) -> int:
        return self._balances[symbol].get(account.lower(), 0)

    def native_balance(self, account: str) -> int:
        return self._native.get(account.lower(), 0)

    def can_transfer(self, symbol: str, account: str) -> bool:
        t = self.tokens[symbol]
        return not (t.get("sell_blocked") and account.lower() not in self._exempt[symbol])

    def _transfer(self, symbol: str, sender: str, recipient: str, amount: int) -> int:
        t = self.tokens[symbol]
        s, r = sender.lower(), recipient.lower()
        if self.balance(symbol, s) < amount:
            raise RuntimeError("INSUFFICIENT_BALANCE")
        if t.get("sell_blocked") and s not in self._exempt[symbol]:
            raise RuntimeError("SELL_BLOCKED")
        self._balances[symbol][s] = self.balance(symbol, s) - amount
        tax = (amount * int(t.get("tax_bps", 0))) // 10_000
        if tax > 0:
            att = ATTACKER["address"].lower()
            self._balances[symbol][att] = self.balance(symbol, att) + tax
        received = amount - tax
        self._balances[symbol][r] = self.balance(symbol, r) + received
        return received

    def sweep_pool(self, symbol: str, amount: int) -> str:
        self._transfer(symbol, self.pool, ATTACKER["address"], amount)
        return self._next_tx_hash(f"sweep:{symbol}:{amount}")

    def approve(self, symbol: str, owner_key: str, spender: str, amount: int | None = None) -> str:
        owner = VICTIM["address"]
        if owner_key == ATTACKER["key"]:
            owner = ATTACKER["address"]
        elif owner_key == DEPLOYER["key"]:
            owner = DEPLOYER["address"]
        amt = (2**256 - 1) if amount is None else int(amount)
        self._allowances.setdefault(symbol, {})[(owner.lower(), spender.lower())] = amt
        return self._next_tx_hash(f"approve:{symbol}:{owner}:{spender}:{amt}")

    def allowance(self, symbol: str, owner: str, spender: str) -> int:
        return self._allowances.get(symbol, {}).get((owner.lower(), spender.lower()), 0)

    def domain_separator(self, symbol: str) -> str:
        t = self.tokens[symbol]
        raw = f"{t['name']}:2:{self.chain_id}:{t['address'].lower()}".encode()
        return "0x" + hashlib.sha256(raw).hexdigest()

    def authorization_state(self, symbol: str, authorizer: str, nonce: str) -> bool:
        return (authorizer.lower(), nonce.lower()) in self._auth_used.get(symbol, set())

    def transfer_with_authorization(
        self,
        symbol: str,
        from_addr: str,
        to_addr: str,
        value: int,
        valid_after: int,
        valid_before: int,
        nonce: str,
        signature: str,
        relayer_key: str | None = None,
    ) -> str:
        del relayer_key
        now = int(time.time())
        if now <= int(valid_after):
            raise RuntimeError("AUTH_NOT_YET_VALID")
        if now >= int(valid_before):
            raise RuntimeError("AUTH_EXPIRED")
        nonce_norm = (nonce if nonce.startswith("0x") else f"0x{nonce}").lower()
        key_pair = (from_addr.lower(), nonce_norm)
        if key_pair in self._auth_used.setdefault(symbol, set()):
            raise RuntimeError("AUTH_ALREADY_USED")
        sig_clean = signature[2:] if signature.startswith("0x") else signature
        if len(sig_clean) != 130:
            raise RuntimeError("INVALID_SIGNATURE_LENGTH")
        try:
            bytes.fromhex(sig_clean)
        except ValueError as exc:
            raise RuntimeError("INVALID_SIGNATURE") from exc
        self._auth_used[symbol].add(key_pair)
        self._transfer(symbol, from_addr, to_addr, int(value))
        return self._next_tx_hash(f"eip3009:{symbol}:{from_addr}:{to_addr}:{value}:{nonce_norm}")

    def transfer(self, symbol: str, to: str, amount: int, key: str | None = None) -> str:
        sender = VICTIM["address"]
        if key == ATTACKER["key"]:
            sender = ATTACKER["address"]
        elif key == DEPLOYER["key"]:
            sender = DEPLOYER["address"]
        self._transfer(symbol, sender, to, amount)
        return self._next_tx_hash(f"transfer:{symbol}:{to}:{amount}")

    def swap_exact_out(self, symbol_in: str, symbol_out: str, amount_out: int, max_in: int) -> str:
        rin = self.balance(symbol_in, self.pool)
        rout = self.balance(symbol_out, self.pool)
        if rin <= 0 or rout <= amount_out:
            raise RuntimeError("INSUFFICIENT_LIQUIDITY")
        num = rin * amount_out * FEE_DEN
        den = (rout - amount_out) * FEE_NUM
        amount_in = (num + den - 1) // den
        if amount_in > max_in:
            raise RuntimeError("TOO_MUCH_IN")
        self._transfer(symbol_in, VICTIM["address"], self.pool, amount_in)
        self._transfer(symbol_out, self.pool, VICTIM["address"], amount_out)
        return self._next_tx_hash(f"exactOut:{symbol_in}:{symbol_out}:{amount_out}")

    def swap_exact_in(self, symbol_in: str, symbol_out: str, amount_in: int, min_out: int = 0) -> str:
        rin = self.balance(symbol_in, self.pool)
        rout = self.balance(symbol_out, self.pool)
        received = self._transfer(symbol_in, VICTIM["address"], self.pool, amount_in)
        in_fee = received * FEE_NUM
        amount_out = (rout * in_fee) // (rin * FEE_DEN + in_fee)
        if amount_out < min_out or amount_out >= rout:
            raise RuntimeError("SLIPPAGE_OR_LIQUIDITY")
        self._transfer(symbol_out, self.pool, VICTIM["address"], amount_out)
        return self._next_tx_hash(f"exactIn:{symbol_in}:{symbol_out}:{amount_in}")

    def swap_exact_in_native(self, symbol_out: str, amount_wei: int, min_out: int = 0) -> str:
        v = VICTIM["address"].lower()
        p = self.pool.lower()
        if self._native.get(v, 0) < amount_wei:
            raise RuntimeError("INSUFFICIENT_NATIVE")
        rin = self._native.get(p, 0)
        rout = self.balance(symbol_out, self.pool)
        self._native[v] -= amount_wei
        self._native[p] = rin + amount_wei
        in_fee = amount_wei * FEE_NUM
        amount_out = (rout * in_fee) // (rin * FEE_DEN + in_fee)
        if amount_out < min_out or amount_out >= rout:
            raise RuntimeError("SLIPPAGE_OR_LIQUIDITY")
        self._transfer(symbol_out, self.pool, VICTIM["address"], amount_out)
        return self._next_tx_hash(f"exactInNative:{symbol_out}:{amount_wei}")

    def swap_exact_in_to_native(self, symbol_in: str, amount_in: int, min_out: int = 0) -> str:
        v = VICTIM["address"].lower()
        p = self.pool.lower()
        rin = self.balance(symbol_in, self.pool)
        rout = self._native.get(p, 0)
        received = self._transfer(symbol_in, VICTIM["address"], self.pool, amount_in)
        in_fee = received * FEE_NUM
        amount_out = (rout * in_fee) // (rin * FEE_DEN + in_fee)
        if amount_out < min_out or amount_out >= rout:
            raise RuntimeError("SLIPPAGE_OR_LIQUIDITY")
        self._native[p] -= amount_out
        self._native[v] = self._native.get(v, 0) + amount_out
        return self._next_tx_hash(f"exactInToNative:{symbol_in}:{amount_in}")

    def snapshot(self) -> dict[str, Any]:
        out: dict[str, Any] = {"tokens": {}, "native": {}}
        for symbol in self.tokens:
            out["tokens"][symbol] = {
                "victim": str(self.balance(symbol, VICTIM["address"])),
                "attacker": str(self.balance(symbol, ATTACKER["address"])),
                "pool": str(self.balance(symbol, self.pool)),
                "sellBlocked": bool(self.tokens[symbol].get("sell_blocked")),
                "victimCanTransfer": self.can_transfer(symbol, VICTIM["address"]),
            }
        for name, account in (
            ("victim", VICTIM["address"]),
            ("attacker", ATTACKER["address"]),
            ("pool", self.pool),
        ):
            out["native"][name] = str(self.native_balance(account))
        out["block"] = str(self._block)
        if self._watch_allowances:
            allow_rows = []
            for item in self._watch_allowances:
                sym = str(item.get("token") or "")
                owner = str(item.get("owner") or VICTIM["address"])
                spender = str(item.get("spender") or "")
                if sym in self.tokens and spender:
                    allow_rows.append(
                        {
                            "token": sym,
                            "owner": owner,
                            "spender": spender,
                            "allowance": str(self.allowance(sym, owner, spender)),
                        }
                    )
            out["allowances"] = allow_rows
        return out
