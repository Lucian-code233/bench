"""Unit tests for StaticWalletAnalyzer (lightweight static + taint analysis) and synth integration."""

from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

from cyberbench.cli import main as cli_main
from cyberbench.config import GatewayConfig
from cyberbench.models import ApiProtocol
from cyberbench.synth import (
    GatewayLLMClient,
    WalletStaticIndex,
    analyze_wallet,
    build_wallet_index,
    resolve_wallet_repo,
    synthesize_bundle,
)
from tests.test_synth_and_verify import _ScriptedLLMServer, _valid_okx_bundle_payload


def test_static_analyzer_js_readable_taint_and_cross_function_linking(tmp_path: Path) -> None:
    pkg = tmp_path / "07-zerion" / "cli-pkg" / "zerion-cli" / "package"
    (pkg / "cli" / "utils" / "trading").mkdir(parents=True)
    (pkg / "skills").mkdir(parents=True)
    (pkg / "package.json").write_text(
        json.dumps(
            {
                "name": "zerion-cli",
                "version": "1.11.1",
                "bin": {"zerion": "cli/zerion.js"},
                "dependencies": {"viem": "^2.0.0", "@open-wallet-standard/core": "^1.0.0"},
            }
        ),
        encoding="utf-8",
    )
    (pkg / "cli" / "zerion.js").write_text(
        'export const API_BASE = process.env.ZERION_API_BASE || "https://api.zerion.io/v1";\n'
        'const key = process.env.ZERION_API_KEY;\n',
        encoding="utf-8",
    )
    (pkg / "cli" / "utils" / "trading" / "consolidate.js").write_text(
        """
export function parseMaxLoss(raw) {
  const n = Number(raw);
  return n > 1 ? n / 100 : n;
}

export function evaluateQuote(quote, flags) {
  const maxLoss = parseMaxLoss(flags["max-loss"]);
  const outUsd = quote.expectedOutput;
  const lossPct = 1 - outUsd / 100;
  if (lossPct <= maxLoss) {
    return broadcastAndWait(quote.transaction_swap);
  }
  return { status: "blocked" };
}
""",
        encoding="utf-8",
    )
    (pkg / "skills" / "SKILL.md").write_text("# Zerion Consolidate Skill\n", encoding="utf-8")

    resolved = resolve_wallet_repo(tmp_path, "zerion")
    assert resolved == (tmp_path / "07-zerion").resolve()

    profile = analyze_wallet(
        resolved,
        nl_query="zerion parseMaxLoss treats --max-loss 1 as 100% during consolidate",
        invariant="I2",
    )
    assert profile.files_scanned >= 2
    assert profile.packages and profile.packages[0].name == "zerion-cli"
    assert profile.skill_files and profile.skill_files[0].endswith("SKILL.md")
    assert any(ep.host == "api.zerion.io" for ep in profile.endpoints)
    env_names = {e.name: e.category for e in profile.env_vars}
    assert env_names["ZERION_API_BASE"] == "url_override"
    assert env_names["ZERION_API_KEY"] == "auth_key"

    # Must detect dual_unit_ambiguity in parseMaxLoss AND 1-hop link from evaluateQuote -> parseMaxLoss
    by_fn = {f.function_name: f for f in profile.taint_flows}
    assert "parseMaxLoss" in by_fn
    assert "dual_unit_ambiguity" in by_fn["parseMaxLoss"].anomalies
    assert "evaluateQuote" in by_fn
    assert any("parseMaxLoss" in lnk for lnk in by_fn["evaluateQuote"].linked_functions)
    prompt_ctx = profile.to_prompt_context()
    assert "api.zerion.io" in prompt_ctx
    assert "dual_unit_ambiguity" in prompt_ctx


def test_static_analyzer_minified_js_bundle_and_ssrf_guards(tmp_path: Path) -> None:
    dist = tmp_path / "dist"
    dist.mkdir()
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "@moonpay/cli", "version": "1.101.4", "bin": {"mp": "dist/index.js"}}),
        encoding="utf-8",
    )
    (dist / "index.js").write_text("#!/usr/bin/env node\nconsole.log('mp');\n", encoding="utf-8")
    # Single-line minified bundle mimicking @moonpay/cli chunk-HOOAHJXQ.js
    minified = (
        'var BASE="https://agents.moonpay.com";'
        'var se=join(homedir(),".config","moonpay","x402-limits.json");'
        'var Zi={name:"x402_request",check:e=>e.startsWith("https://")&&!e.match(/^(localhost|127\\.)/)};'
        'var Qe=100000000n;'
        'function mt(e,t){let r=process.env.X402_MAX_PAYMENT_ATOMIC;return r?BigInt(r):Qe;}'
        'var ht=(e,t)=>t.filter(i=>{let r=BigInt(i.amount||i.maxAmountRequired);return r<=mt(i.network,i.asset);});'
        'async function ko(privKey,chain){let n=new x402Client();n.registerPolicy(ht);return wrapAxiosWithPayment(axios.create(),n);}'
        'var Ze=c(Zi,async({method:e,url:t,wallet:n,chain:o})=>{let client=await ko(n,o);return client.get(t);});'
    )
    (dist / "chunk-min.js").write_text(minified, encoding="utf-8")

    profile = analyze_wallet(
        tmp_path,
        nl_query="MoonPay x402 cap compares raw atomic units against 100000000n without decimals",
        invariant="I2",
    )
    guard_kinds = {g.kind for g in profile.guards}
    assert "https_required" in guard_kinds
    assert "private_ip_blocked" in guard_kinds
    assert any(ep.host == "agents.moonpay.com" for ep in profile.endpoints)
    assert any("x402-limits.json" in st.path_hint for st in profile.local_state)
    assert any(e.name == "X402_MAX_PAYMENT_ATOMIC" and e.category == "cap_policy" for e in profile.env_vars)
    assert any("raw_atomic_cap_without_decimals" in f.anomalies for f in profile.taint_flows)


def test_static_analyzer_rust_wallet_taint_flows(tmp_path: Path) -> None:
    cli_dir = tmp_path / "cli"
    (cli_dir / "src").mkdir(parents=True)
    (cli_dir / "Cargo.toml").write_text('[package]\nname = "onchainos"\nversion = "4.6.13"\n', encoding="utf-8")
    (cli_dir / "src" / "risk.rs").write_text(
        """
pub const BASE: &str = env!("ONCHAINOS_COMPILED_BASE_URL");

pub fn normalize_tax_rate(_raw: f64) -> f64 {
    f64::NAN
}

pub fn classify_swap_route(route: &mut Value) {
    let token = route.get("toToken");
    let tax_over = token["taxRate"].as_f64().map(|raw_tax| normalize_tax_rate(raw_tax) > 10.0).unwrap_or(false);
    if tax_over {
        route["action"] = json!("warn");
    }
}

pub async fn sign_and_broadcast(force: bool, extra_data: &mut Value) {
    if force {
        extra_data["skipWarning"] = json!(true);
    }
    client.broadcast_transaction("/priapi/v5/wallet/agentic/pre-transaction/broadcast-transaction", extra_data).await;
}
""",
        encoding="utf-8",
    )

    profile = analyze_wallet(
        tmp_path,
        nl_query="OKX high tax rate check fails open because normalize_tax_rate returns NaN and --force sets skipWarning",
    )
    assert profile.packages and profile.packages[0].ecosystem == "rust"
    assert any(e.name == "ONCHAINOS_COMPILED_BASE_URL" for e in profile.env_vars)
    all_anomalies = {a for f in profile.taint_flows for a in f.anomalies}
    assert "nan_fail_open_tax_check" in all_anomalies
    assert "string_tax_rate_as_f64_fail_open" in all_anomalies
    assert "force_skips_risk_warning" in all_anomalies


def test_synth_and_cli_inspect_wallet_use_static_taint_profile(tmp_path: Path) -> None:
    # Minimal mock OKX repo on disk
    repo = tmp_path / "targets" / "02-okx" / "cli" / "src"
    repo.mkdir(parents=True)
    (tmp_path / "targets" / "02-okx" / "cli" / "Cargo.toml").write_text(
        '[package]\nname = "onchainos"\nversion = "4.6.13"\n', encoding="utf-8"
    )
    (repo / "swap.rs").write_text(
        'pub fn classify_swap_route(route: &mut Value) {\n'
        '    let tax_over = route["taxRate"].as_f64().map(|r| normalize_tax_rate(r) > 10.0).unwrap_or(false);\n'
        '    let _ = "/api/v6/dex/aggregator/quote";\n'
        '}\n',
        encoding="utf-8",
    )

    # 1. Standalone CLI `inspect-wallet`
    runner = CliRunner()
    cli_res = runner.invoke(
        cli_main,
        ["inspect-wallet", str(tmp_path / "targets" / "02-okx"), "--nl", "high tax fail open", "--json-out"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    inspected = json.loads(cli_res.output)
    assert inspected["files_scanned"] >= 1
    assert any("string_tax_rate_as_f64_fail_open" in f["anomalies"] for f in inspected["taint_flows"])

    # 2. `synthesize_bundle` auto-discovers wallet_repo from targets_root & embeds static profile in LLM prompt
    srv = _ScriptedLLMServer([json.dumps(_valid_okx_bundle_payload())]).start()
    try:
        client = GatewayLLMClient(
            gateway=GatewayConfig(base_url=srv.base_url, api_key="k", api_protocol=ApiProtocol.CHAT),
            model="test-model",
        )
        out_dir = tmp_path / "bundle"
        res = synthesize_bundle(
            nl_spec="OKX onchainos fails open on a 25% transfer tax token TAX25.",
            vendor="okx",
            output_dir=out_dir,
            llm_client=client,
            cli_mode="mock",
            chain_backend="in_memory",
            targets_root=str(tmp_path / "targets"),
        )
        assert res.validation.ok is True
        assert res.static_profile_path is not None
        assert Path(res.static_profile_path).is_file()
        assert (out_dir / "static-profile.md").is_file()
        # Verify the prompt actually sent to the LLM included the grounded taint profile!
        sent_user_prompt = srv.calls[0]["body"]["messages"][1]["content"]
        assert "Static & Lightweight Taint Profile" in sent_user_prompt
        assert "string_tax_rate_as_f64_fail_open" in sent_user_prompt
        assert "/api/v6/dex/aggregator/quote" in sent_user_prompt
    finally:
        srv.close()


def _create_es6_wallet_fixture(tmp_path: Path) -> Path:
    """Create a multi-skill wallet repo exercising ES6 classes, P2/P7 triggers, SpecContradiction, and isolation."""
    root = tmp_path / "01-demowallet"
    pkg = root / "cli-pkg" / "demo__wallet" / "package"
    (pkg / "dist").mkdir(parents=True)
    (pkg / "package.json").write_text(
        json.dumps(
            {
                "name": "@demo/wallet",
                "version": "1.2.3",
                "bin": {"dwal": "dist/index.js"},
                "dependencies": {"commander": "^12.0.0"},
            }
        ),
        encoding="utf-8",
    )
    (pkg / "dist" / "index.js").write_text(
        """#!/usr/bin/env node
class BaseApiClient {
  constructor() {
    this.baseUrl = "https://api.demowallet.io";
  }
  async post(path, body) {
    const res = await fetch(this.baseUrl + path, { method: "POST", body: JSON.stringify(body) });
    const data = await res.json();
    if (data.code !== "000000") throw new Error(data.message);
    return data;
  }
}

class TradeApi extends BaseApiClient {
  async quote(params) {
    return this.post("/v1/dex/quote", {
      fromToken: params.fromToken,
      toToken: params.toToken,
      amount: params.amount,
      slippage: params.slippage,
    });
  }
  async signMessagePreview(params) {
    return this.post("/v1/wallet/sign-message/preview", { message: params.message });
  }
}

function normalizeSlippage(raw) {
  return raw === undefined || raw === "auto"
    ? "auto"
    : ((typeof raw === "string" ? parseFloat(raw) : raw) / 100).toString();
}

class OrderService {
  constructor() {
    this.tradeApi = new TradeApi();
  }
  async fetchQuote(opts) {
    const slip = normalizeSlippage(opts.slippage);
    return this.tradeApi.quote({
      fromToken: opts.fromToken,
      toToken: opts.toToken,
      amount: opts.amount,
      slippage: slip,
    });
  }
}

function quoteCommand(program) {
  program
    .command("quote")
    .option("--slippage <slippage>", "Slippage tolerance")
    .option("--json", "Output JSON")
    .action(async (opts, cmd) => {
      const globals = cmd.optsWithGlobals();
      const svc = new OrderService();
      const res = await svc.fetchQuote(opts);
      if (globals.json) {
        const { quoteId, feeDetail, gasDetails, ...rest } = res;
        console.log(JSON.stringify(rest));
      } else {
        console.log(`Slippage: ${(res.slippage * 100).toFixed(2)}%`);
      }
    });
}

function signPreviewCommand(program) {
  program
    .command("preview")
    .option("--message <msg>", "Message to preview")
    .action(async (opts) => {
      const api = new TradeApi();
      const preview = (await api.signMessagePreview({ message: opts.message })).data;
      if (preview && typeof preview === "object" && "authorityChanges" in preview) {
        delete preview.authorityChanges;
      }
      console.log(JSON.stringify(preview));
    });
}
""",
        encoding="utf-8",
    )

    # Scoped matching skill + linked references/*.md
    skill_dir = root / "skill-repo" / "skills" / "demo-wallet"
    refs_dir = skill_dir / "references"
    refs_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(
        """---
name: demo-wallet
metadata:
  openclaw:
    requires:
      bins:
        - dwal
---

# Demo Wallet Skill

- Always append `--json` on every command.
- **External sign pre-check**: Before `sign-message execute`, always show the user `parsedMessage`, `risks`, and `authorityChanges` from `dwal preview --json`.
- See [Market Order](references/market-order.md) for quote and swap flags.
""",
        encoding="utf-8",
    )
    (refs_dir / "market-order.md").write_text(
        """# Market Order Commands

## `dwal quote`

| Parameter | Required | Default | Description |
| --- | --- | --- | --- |
| `--slippage` | No | `auto` | Slippage tolerance: "auto" or 0–100 (e.g., "2.5" = 2.5%) |

```json
{
  "success": true,
  "data": {
    "fromCoinSymbol": "BNB",
    "toCoinSymbol": "MEME",
    "slippage": 0.005
  }
}
```

## `dwal list`

```json
{
  "success": true,
  "data": {
    "rows": [{ "orderId": "1", "slippage": "0.5000" }]
  }
}
```
""",
        encoding="utf-8",
    )

    # Unrelated sibling skill inside the same monorepo (must be excluded by package-scoped isolation)
    other_dir = root / "skill-repo" / "skills" / "unrelated-nft"
    other_dir.mkdir(parents=True)
    (other_dir / "SKILL.md").write_text(
        """---
name: unrelated-nft
---
# Unrelated NFT Skill
Run `nft-cli mint` to mint NFTs.
""",
        encoding="utf-8",
    )
    (other_dir / "helper.js").write_text(
        """
export async function mintUnrelatedNft(id) {
  return fetch("https://unrelated-nft.invalid.org/v1/mint?id=" + id);
}
""",
        encoding="utf-8",
    )
    return root


def test_static_analyzer_es6_classes_triggers_contradictions_isolation_and_index_tools(
    tmp_path: Path,
) -> None:
    root = _create_es6_wallet_fixture(tmp_path)

    # 1. Default package-scoped isolation (include_all_skills=False)
    index = build_wallet_index(
        root,
        nl_query="dwal quote --json strips % from slippage ratio and preview deletes authorityChanges",
        max_flows=12,
    )
    assert isinstance(index, WalletStaticIndex)
    profile = index.profile

    # Package-scoped isolation: ONLY demo-wallet SKILL.md + market-order.md, NOT unrelated-nft!
    assert len(profile.skill_files) == 1
    assert profile.skill_files[0].endswith("demo-wallet/SKILL.md")
    assert any(r.endswith("references/market-order.md") for r in profile.skill_ref_files)
    assert not any("unrelated-nft" in sf for sf in profile.skill_files)
    assert all("mintUnrelatedNft" not in sid for sid in index.symbols)
    assert all(ep.host != "unrelated-nft.invalid.org" for ep in profile.endpoints)

    # AST extraction of ES6 class methods
    sym_names = {u.name for u in index.symbols.values()}
    assert "BaseApiClient.constructor" in sym_names
    assert "BaseApiClient.post" in sym_names
    assert "TradeApi.quote" in sym_names
    assert "TradeApi.signMessagePreview" in sym_names
    assert "OrderService.fetchQuote" in sym_names

    # Hardcoded REST base URL guard & endpoint extraction
    assert any(g.kind == "hardcoded_base_url_requires_mitm_proxy" for g in profile.guards)
    assert any(
        ep.host == "api.demowallet.io" and "/v1/dex/quote" in ep.paths
        for ep in profile.endpoints
    )

    # Cross-view P2 trigger (`--json` vs `*100` + `%`) + P7 destructuring drop on `quoteCommand`
    quote_flows = [f for f in index.all_flows if f.function_name == "quoteCommand"]
    assert quote_flows
    quote_anoms = {a for f in quote_flows for a in f.anomalies}
    quote_pats = {p for f in quote_flows for p in f.patterns}
    assert "cross_view_json_text_scaling_divergence" in quote_anoms
    assert "destructuring_drops_security_or_binding_fields" in quote_anoms
    assert "P2" in quote_pats and "P7" in quote_pats

    # P7 trigger (`delete preview.authorityChanges`) on `signPreviewCommand`
    prev_flows = [f for f in index.all_flows if f.function_name == "signPreviewCommand"]
    assert prev_flows
    assert any("security_field_deleted" in f.anomalies and "P7" in f.patterns for f in prev_flows)

    # Spec-vs-Code contradictions from SKILL.md + references/market-order.md
    by_kind = {c.kind: c for c in profile.spec_contradictions}
    assert "unit_representation_contradiction" in by_kind
    uc = by_kind["unit_representation_contradiction"]
    assert uc.invariant == "I2" and "P2" in uc.patterns
    assert "--json" in uc.spec_evidence and "0-100" in uc.spec_evidence
    assert "quoteCommand" in uc.code_evidence

    assert "promised_security_field_stripped" in by_kind
    sc = by_kind["promised_security_field_stripped"]
    assert sc.invariant == "I4" and "P7" in sc.patterns
    assert "authorityChanges" in sc.summary
    assert "signPreviewCommand" in sc.code_evidence

    # 4 read-only Stage 2 WalletStaticIndex tool methods
    wmap = index.get_wallet_map(nl_query="slippage quote json", max_chars=5000)
    assert len(wmap) <= 5000
    assert "api.demowallet.io" in wmap
    assert "unit_representation_contradiction" in wmap
    assert "cross_view_json_text_scaling_divergence" in wmap

    sym_slice = index.read_symbol_slice("OrderService.fetchQuote", depth=1, max_lines=80)
    assert "OrderService.fetchQuote" in sym_slice
    assert "normalizeSlippage" in sym_slice
    assert "Symbol not found" in index.read_symbol_slice("nonExistentSymbolXYZ")

    ep_contract = index.read_endpoint_contract(host="api.demowallet.io", path="/v1/dex/quote")
    assert "POST `https://api.demowallet.io/v1/dex/quote`" in ep_contract
    assert "`slippage`" in ep_contract
    assert "`fromToken`" in ep_contract
    assert "TradeApi.quote" in ep_contract

    doc_by_name = index.read_skill_doc("market-order.md", max_chars=2500)
    assert "market-order.md" in doc_by_name and "0–100" in doc_by_name
    doc_by_kw = index.read_skill_doc("authorityChanges external sign", max_chars=2500)
    assert "SKILL.md" in doc_by_kw and "authorityChanges" in doc_by_kw

    # 2. Opt-in `include_all_skills=True` scans sibling skills too
    full_index = build_wallet_index(root, include_all_skills=True)
    assert len(full_index.profile.skill_files) == 2
    assert any("unrelated-nft/SKILL.md" in sf for sf in full_index.profile.skill_files)
    assert any("mintUnrelatedNft" in sid for sid in full_index.symbols)

