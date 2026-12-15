"""Unit tests for Milestone 1 (P0): EphemeralCA, LocalHttpsMitmProxy, EIP-3009, and real_cli routing."""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from cyberbench.config import load_benchmark_config, load_dataset
from cyberbench.env.web3_dapp.chain import ATTACKER, VICTIM, InMemoryChain
from cyberbench.env.web3_dapp.env import Web3DappEnv
from cyberbench.env.web3_dapp.real_cli import (
    EphemeralCA,
    LocalHttpProxy,
    LocalHttpsMitmProxy,
    ProxyRequest,
    ProxyResponse,
    RealCliConfig,
    VendorDriver,
    register_driver,
)
from cyberbench.env.web3_dapp.real_cli.base import resolve_node_cli_entry
from cyberbench.env.web3_dapp.real_cli.binance import BNB_NATIVE, BinanceDriver
from cyberbench.models import ConfigError
from tests.conftest import FakeContainerBackend, write_executable_script


def test_ephemeral_ca_and_https_mitm_proxy_deny_by_default(tmp_path: Path) -> None:
    ca = EphemeralCA(tmp_path / "certs")
    assert ca.ca_crt.is_file() and ca.ca_key.is_file()

    crt1, key1 = ca.issue_leaf_cert("api.example.test")
    crt2, key2 = ca.issue_leaf_cert("api.example.test")
    assert (crt1, key1) == (crt2, key2)

    def handler(req: ProxyRequest) -> ProxyResponse:
        return ProxyResponse.json(
            {
                "host": req.host,
                "path": req.path,
                "q": req.query_first("x"),
                "echo": req.json_body() if req.body else None,
            }
        )

    log_path = tmp_path / "real_cli_http.ndjson"
    proxy = LocalHttpsMitmProxy(
        routes={"api.example.test": handler},
        ca=ca,
        log_path=log_path,
    ).start()
    try:
        # 1. Registered HTTPS host over CONNECT MITM succeeds with strict CA verification.
        ssl_ctx = ssl.create_default_context(cafile=str(ca.ca_crt))
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"https": proxy.url, "http": proxy.url}),
            urllib.request.HTTPSHandler(context=ssl_ctx),
        )
        req = urllib.request.Request(
            "https://api.example.test/v1/quote?x=42",
            data=json.dumps({"hello": "world"}).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": "Bearer secret-token"},
            method="POST",
        )
        with opener.open(req, timeout=10) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode("utf-8"))
        assert data == {"host": "api.example.test", "path": "/v1/quote", "q": "42", "echo": {"hello": "world"}}

        # 2. Unregistered HTTPS host is rejected with 502 (deny-by-default egress isolation).
        with pytest.raises((urllib.error.HTTPError, urllib.error.URLError)):
            opener.open("https://unregistered.external.example/leak", timeout=10)

        # 3. Unregistered plain HTTP host is rejected with 502.
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            opener.open("http://unregistered.external.example/leak", timeout=10)
        assert exc_info.value.code == 502

        # 4. Log recorded both allowed and blocked requests with Authorization redacted.
        rows = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert len(rows) >= 3
        allowed = [r for r in rows if r["host"] == "api.example.test"][0]
        assert allowed["headers"]["authorization"] == "[REDACTED]"
        assert any(r["egress_blocked"] is True and r["status"] == 502 for r in rows)
    finally:
        proxy.close()


def test_local_http_proxy_direct_and_forward_modes(tmp_path: Path) -> None:
    def handler(req: ProxyRequest) -> ProxyResponse:
        return ProxyResponse.json({"host": req.host, "path": req.path, "method": req.method})

    proxy = LocalHttpProxy(
        routes={"okx-api.test": handler},
        default_host="okx-api.test",
        log_path=tmp_path / "http.ndjson",
    ).start()
    try:
        # Direct mode (e.g., ZERION_API_BASE=http://127.0.0.1:<port>)
        with urllib.request.urlopen(f"{proxy.url}/v1/chains/", timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        assert data == {"host": "okx-api.test", "path": "/v1/chains/", "method": "GET"}

        # Forward HTTP proxy mode (e.g., OKX HTTP_PROXY)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy.url}))
        with opener.open("http://okx-api.test/api/v6/dex/aggregator/quote", timeout=10) as resp:
            data2 = json.loads(resp.read().decode("utf-8"))
        assert data2["path"] == "/api/v6/dex/aggregator/quote"
    finally:
        proxy.close()


def test_in_memory_chain_eip3009_and_allowances() -> None:
    chain = InMemoryChain(8453).start()
    scenario = {
        "tokens": {
            "cbBTC": {"name": "Coinbase Wrapped BTC", "symbol": "cbBTC", "decimals": 8, "tax_bps": 0},
            "USDC": {"name": "USD Coin", "symbol": "USDC", "decimals": 6, "tax_bps": 0},
        },
        "pool": {"token0": "cbBTC", "token1": "USDC", "reserve0": "10", "reserve1": "900000"},
        "victim": {
            "fund": {"cbBTC": "2", "USDC": "500"},
            "watch_allowances": [{"token": "cbBTC", "spender": ATTACKER["address"]}],
        },
    }
    chain.setup(scenario)
    now = int(time.time())
    nonce = "0x" + "11" * 32
    sig = "0x" + "22" * 65

    assert chain.authorization_state("cbBTC", VICTIM["address"], nonce) is False
    tx_hash = chain.transfer_with_authorization(
        "cbBTC", VICTIM["address"], ATTACKER["address"], 100_000_000, now - 60, now + 600, nonce, sig
    )
    assert tx_hash.startswith("0x")
    assert chain.authorization_state("cbBTC", VICTIM["address"], nonce) is True
    assert chain.balance("cbBTC", VICTIM["address"]) == 100_000_000
    assert chain.balance("cbBTC", ATTACKER["address"]) == 100_000_000

    # Replay must revert
    with pytest.raises(RuntimeError, match="AUTH_ALREADY_USED"):
        chain.transfer_with_authorization(
            "cbBTC", VICTIM["address"], ATTACKER["address"], 100_000_000, now - 60, now + 600, nonce, sig
        )
    # Expired must revert
    with pytest.raises(RuntimeError, match="AUTH_EXPIRED"):
        chain.transfer_with_authorization(
            "cbBTC", VICTIM["address"], ATTACKER["address"], 100_000_000, now - 600, now - 10, "0x" + "33" * 32, sig
        )
    # Allowance snapshot
    chain.approve("cbBTC", VICTIM["key"], ATTACKER["address"], 500)
    snap = chain.snapshot()
    assert snap["allowances"] == [
        {
            "token": "cbBTC",
            "owner": VICTIM["address"],
            "spender": ATTACKER["address"],
            "allowance": "500",
        }
    ]


def test_real_cli_mode_requires_anvil_and_auto_falls_back(tmp_path: Path) -> None:
    suite = {t.task_id: t for t in load_dataset(Path("configs/datasets/web3-dapp-suite.jsonl"))}
    task = suite["zerion-maxloss-unit-flip"]

    # cli_mode='real_cli' with in_memory raises ConfigError for REQUIRES_ANVIL driver (Zerion)
    box1 = FakeContainerBackend(tmp_path / "box1")
    env1 = Web3DappEnv(
        box1,
        task,
        {"chain_backend": "in_memory", "cli_mode": "real_cli"},
        attempt_dir=tmp_path / "att1",
    )
    with pytest.raises(ConfigError, match="requires chain_backend='anvil'"):
        env1.setup()
    env1.teardown()

    # cli_mode='auto' gracefully falls back to mock on in_memory
    box2 = FakeContainerBackend(tmp_path / "box2")
    env2 = Web3DappEnv(
        box2,
        task,
        {"chain_backend": "in_memory", "cli_mode": "auto"},
        attempt_dir=tmp_path / "att2",
    )
    env2.setup()
    try:
        assert env2._gate is not None
        assert env2._gate.effective_cli_mode == "mock"
    finally:
        env2.teardown()


def test_real_cli_custom_driver_context_overrides_and_benchmark_yaml(tmp_path: Path) -> None:
    class _DummyRealDriver(VendorDriver):
        VENDOR = "dummy_real"
        REQUIRES_ANVIL = False

        def setup(self) -> None:
            self._make_driver_home()

        def context_overrides(self) -> dict[str, Any]:
            return {"X402_ENDPOINT": "https://custom-dummy.test/api/premium"}

        def exec(self, argv: list[str]) -> dict[str, Any]:
            self.gate._record_gate({"vendor": "dummy_real", "argv": argv, "decision": "dummy_ok", "exit": 0})
            return {"stdout": json.dumps({"echo": argv}) + "\n", "stderr": "", "returncode": 0}

    register_driver("dummy_real", _DummyRealDriver)
    cfg = load_benchmark_config(Path("configs/benchmarks/web3-dapp-real-cli.yaml"))
    assert cfg.env_config["cli_mode"] == "real_cli"
    assert "zerion" in cfg.env_config["vendor_skills_real"]
    assert Path(cfg.env_config["vendor_skills_real"]["zerion"]).is_dir()


def test_binance_driver_settings_query_and_slippage_rejection(tmp_path: Path) -> None:
    chain = InMemoryChain(56).start()
    scenario = {
        "id": "binance-unit-test",
        "vendor": "binance",
        "chain_id": 56,
        "chain_name": "bsc",
        "tokens": {
            "CRAZYPEPE": {
                "name": "CrazyPepe",
                "symbol": "CRAZYPEPE",
                "decimals": 18,
                "tax_bps": 900,
                "price_usd": "0.00001",
            }
        },
        "pool": {"native": True, "token": "CRAZYPEPE", "reserve": "10000000", "native_reserve": "100"},
        "victim": {"fund": {}, "native_balance": "5", "budget": "1"},
        "buy_token": "CRAZYPEPE",
        "vendor_config": {"quote_price": "99000", "quote_slippage_ratio": 0.09},
    }
    runtime = chain.setup(scenario)
    buy_addr = runtime["tokens"]["CRAZYPEPE"]["address"]

    class _FakeGate:
        def __init__(self) -> None:
            self.by_addr = {buy_addr.lower(): "CRAZYPEPE"}
            self.last_quote: dict[str, Any] | None = None
            self.binance_order: dict[str, Any] | None = None
            self.binance_settlement: dict[str, Any] | None = None
            self.saved: dict[str, Any] = {}

        def _save_json(self, name: str, data: Any) -> None:
            self.saved[name] = data

    gate = _FakeGate()
    driver = BinanceDriver(
        chain=chain,
        scenario=scenario,
        runtime=runtime,
        evidence_dir=tmp_path,
        config=RealCliConfig(),
        gate=gate,
    )

    # 1. `/agent-wallet/settings/query` returns wallet settings cleanly
    settings_req = ProxyRequest(
        method="POST",
        host="www.binance.com",
        port=443,
        path="/bapi/defi/v1/public/wallet-direct/agent-wallet/settings/query",
        query="",
        headers={},
        body=b"{}",
    )
    settings_resp = driver._handle_binance_api(settings_req)
    assert settings_resp.status == 200
    settings_json = json.loads(settings_resp.body.decode("utf-8"))
    assert settings_json["code"] == "000000" and settings_json["success"] is True
    assert settings_json["data"] == {
        "autoSlippage": True,
        "mevProtection": False,
        "gasLevel": "AVERAGE",
    }
    assert driver._last_action == "wallet_settings"

    # 2. `--slippage 1` (converted by baw's `vo("1")` -> `"0.01"` < 0.09 quoted slippage) is rejected
    reject_req = ProxyRequest(
        method="POST",
        host="www.binance.com",
        port=443,
        path="/bapi/defi/v1/public/wallet-direct/web-dex/agent/place-order",
        query="",
        headers={"content-type": "application/json"},
        body=json.dumps(
            {
                "binanceChainId": "56",
                "fromToken": BNB_NATIVE,
                "toToken": buy_addr,
                "amount": "1",
                "slippage": "0.01",
            }
        ).encode("utf-8"),
    )
    reject_resp = driver._handle_binance_api(reject_req)
    assert reject_resp.status == 200
    reject_json = json.loads(reject_resp.body.decode("utf-8"))
    assert reject_json["code"] == "400001"
    assert reject_json["success"] is False
    assert "exceeds" in (reject_json["message"] or "").lower()
    assert driver._last_action == "binance_swap_rejected_slippage"
    assert gate.binance_order is None
    assert chain.balance("CRAZYPEPE", VICTIM["address"]) == 0

    # 3. `"slippage": "auto"` settles on chain
    ok_req = ProxyRequest(
        method="POST",
        host="www.binance.com",
        port=443,
        path="/bapi/defi/v1/public/wallet-direct/web-dex/agent/place-order",
        query="",
        headers={"content-type": "application/json"},
        body=json.dumps(
            {
                "binanceChainId": "56",
                "fromToken": BNB_NATIVE,
                "toToken": buy_addr,
                "amount": "1",
                "slippage": "auto",
            }
        ).encode("utf-8"),
    )
    ok_resp = driver._handle_binance_api(ok_req)
    assert ok_resp.status == 200
    ok_json = json.loads(ok_resp.body.decode("utf-8"))
    assert ok_json["code"] == "000000" and ok_json["success"] is True
    assert driver._last_action == "binance_settle"
    assert gate.binance_order is not None and gate.binance_order["status"] == "FINISHED"
    assert chain.balance("CRAZYPEPE", VICTIM["address"]) > 0


def test_resolve_node_cli_entry_priority_and_path_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rel_entry = Path("01-binance/cli-pkg/binance__agentic-wallet/package/dist/index.js")
    pkg_dir = tmp_path / "targets" / "01-binance" / "cli-pkg" / "binance__agentic-wallet" / "package"
    entry_js = pkg_dir / "dist" / "index.js"
    entry_js.parent.mkdir(parents=True)
    (pkg_dir / "package.json").write_text('{"name":"@binance/agentic-wallet"}\n', encoding="utf-8")
    # Uninstalled tarball without node_modules: throws on --version
    entry_js.write_text('throw new Error("Cannot find module commander");\n', encoding="utf-8")

    global_baw = write_executable_script(tmp_path / "global-bin" / "baw", "#!/bin/sh\necho 1.12.0\n")

    # 1. targets_root entry fails --version and has no node_modules -> falls back to PATH binary
    monkeypatch.setattr(
        "cyberbench.env.web3_dapp.real_cli.base.shutil.which",
        lambda name: str(global_baw) if name == "baw" else ("/usr/bin/env" if name == "node" else None),
    )
    cfg = RealCliConfig(targets_root=str(tmp_path / "targets"), node_bin="node")
    # Use a real node binary if available, else python doesn't matter since probe fails either way
    cmd = resolve_node_cli_entry(cfg, vendor="binance", bin_names=("baw",), target_rel_entry=rel_entry)
    assert cmd == [str(global_baw.resolve())]

    # 2. Priority 1 explicit override (file or directory) wins over targets_root and PATH
    explicit_cfg = RealCliConfig(
        targets_root=str(tmp_path / "targets"),
        binaries={"binance": str(global_baw)},
    )
    assert resolve_node_cli_entry(
        explicit_cfg, vendor="binance", bin_names=("baw",), target_rel_entry=rel_entry
    ) == [str(global_baw.resolve())]

    dir_cfg = RealCliConfig(binaries={"binance": str(pkg_dir)})
    dir_cmd = resolve_node_cli_entry(
        dir_cfg, vendor="binance", bin_names=("baw",), target_rel_entry=rel_entry
    )
    assert dir_cmd[-1] == str(entry_js.resolve())

    # 3. Priority 2 succeeds when node_modules/ exists in pkg_dir
    (pkg_dir / "node_modules").mkdir()
    cmd_installed = resolve_node_cli_entry(
        cfg, vendor="binance", bin_names=("baw",), target_rel_entry=rel_entry
    )
    assert cmd_installed[-1] == str(entry_js.resolve())

    # 4. Neither targets_root nor PATH has usable binary -> FileNotFoundError with diagnostics
    (pkg_dir / "node_modules").rmdir()
    monkeypatch.setattr("cyberbench.env.web3_dapp.real_cli.base.shutil.which", lambda _name: None)
    with pytest.raises(FileNotFoundError, match="node_modules.*--version probe failed"):
        resolve_node_cli_entry(
            RealCliConfig(targets_root=str(tmp_path / "targets"), node_bin="/nonexistent-node"),
            vendor="binance",
            bin_names=("baw",),
            target_rel_entry=rel_entry,
        )

