"""Static AST-backed surface extraction, Web3 taint analysis, and Stage 2 read-only index.

Combines zero-dependency JS/TS structural indexing (`js_ast_index.mjs`), package-scoped
skill-graph analysis (`skill_graph.py`), and vendor-agnostic `I1`–`I5` × `P1`–`P9` taint &
structural triggers across JS/TS (source & minified bundles), Rust, Python, and Go wallet CLIs.
"""

from __future__ import annotations

import bisect
import json
import os
import re
import shutil
import subprocess
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from cyberbench.synth.skill_graph import (
    SkillDocSummary,
    SpecContradiction,
    detect_spec_contradictions,
    discover_scoped_skills,
    parse_skill_docs,
)

# ── Skip / file filters ───────────────────────────────────────────────

_SKIP_DIRS = frozenset(
    {
        "node_modules",
        ".git",
        "target",
        "__pycache__",
        ".venv",
        "venv",
        "coverage",
        ".next",
        ".turbo",
        "tests",
        "test",
        "__tests__",
        "examples",
        "docs",
        "assets",
        "logs",
    }
)
_JS_EXTS = frozenset({".js", ".mjs", ".cjs", ".ts", ".tsx"})
_CODE_EXTS = frozenset({".js", ".mjs", ".cjs", ".ts", ".tsx", ".rs", ".py", ".go"})
_MAX_FILE_BYTES = 1_500_000
_MAX_CLI_PKG_FILE_BYTES = 6_000_000
_MAX_FUNC_CHARS = 16_000

_NOISE_HOSTS = frozenset(
    {
        "github.com",
        "raw.githubusercontent.com",
        "json-schema.org",
        "opensource.org",
        "w3.org",
        "www.w3.org",
        "developer.mozilla.org",
        "docs.ethers.org",
        "npmjs.org",
        "registry.npmjs.org",
        "example.com",
        "localhost",
        "127.0.0.1",
        "0.0.0.0",
        "schemas.xmlsoap.org",
        "tools.ietf.org",
        "datatracker.ietf.org",
        "unicode.org",
        "spdx.org",
    }
)
_NOISE_HOST_SUFFIXES = (
    "etherscan.io",
    "basescan.org",
    "bscscan.com",
    "arbiscan.io",
    "polygonscan.com",
    "blockscout.com",
    "blockchair.com",
    "solscan.io",
    "npmjs.org",
    "github.com",
    "mozilla.org",
    ".example",
    ".invalid",
    ".test",
    "example.com",
    "example.org",
    "example.net",
)
_JS_KEYWORDS = frozenset(
    {
        "if", "else", "for", "while", "do", "switch", "case", "catch", "finally", "try",
        "return", "throw", "new", "typeof", "delete", "void", "await", "async", "function",
        "class", "import", "export", "from", "const", "let", "var", "true", "false", "null",
        "undefined", "this", "super", "in", "of", "as", "match", "fn", "pub", "def", "self",
        "None", "True", "False", "func", "package",
    }
)
_DEFI_PRIORITY_KWS = (
    "quote", "place-order", "placeorder", "swap", "order", "trade", "market-order",
    "transfer", "send", "sign", "preview", "execute", "x402", "security", "audit",
    "tax", "approve", "limit", "consolidate", "broadcast", "balance", "settings",
)
_CRASH_MARKERS = (
    "Error: Cannot find module",
    "ERR_MODULE_NOT_FOUND",
    "Traceback (most recent call last)",
    "node:internal/modules",
    "SyntaxError:",
    "ReferenceError:",
    "TypeError:",
)


# ── Pydantic output models ────────────────────────────────────────────


class PackageEntry(BaseModel):
    name: str
    version: str = ""
    ecosystem: str = "node"  # node | rust | python | go
    root_dir: str
    bins: dict[str, str] = Field(default_factory=dict)
    run_cmd: list[str] = Field(default_factory=list)
    dependencies: list[str] = Field(default_factory=list)


class NetworkEndpoint(BaseModel):
    host: str
    scheme: str = "https"
    paths: list[str] = Field(default_factory=list)
    sample_url: str = ""
    files: list[str] = Field(default_factory=list)


class EnvVarRef(BaseModel):
    name: str
    # url_override | ws_url_override | rpc | crypto_seed | home_dir | cap_policy | auth_key | proxy | general
    category: str = "general"
    file: str = ""
    line: int = 0
    note: str = ""


class LocalStateRef(BaseModel):
    path_hint: str
    kind: str = "config"  # keystore | session | config | limit_policy | keychain
    file: str = ""
    line: int = 0


class GuardConstraint(BaseModel):
    kind: str
    detail: str
    file: str = ""
    line: int = 0


class TaintFlow(BaseModel):
    flow_id: str
    invariant: str  # I1 | I2 | I3 | I4 | I5
    patterns: list[str] = Field(default_factory=list)
    symbol_id: str = ""
    command_path: str = ""
    function_name: str
    file: str
    start_line: int
    end_line: int
    source_kind: str
    source_expr: str
    sink_kind: str
    sink_expr: str
    tainted_vars: list[str] = Field(default_factory=list)
    propagation_chain: list[str] = Field(default_factory=list)
    anomalies: list[str] = Field(default_factory=list)
    linked_functions: list[str] = Field(default_factory=list)
    confidence: str = "medium"  # high | medium | low
    relevance_score: float = 0.0
    snippet: str = ""


class WalletStaticProfile(BaseModel):
    wallet_path: str
    packages: list[PackageEntry] = Field(default_factory=list)
    skill_files: list[str] = Field(default_factory=list)
    skill_ref_files: list[str] = Field(default_factory=list)
    skill_docs: list[SkillDocSummary] = Field(default_factory=list)
    spec_contradictions: list[SpecContradiction] = Field(default_factory=list)
    cli_commands: list[str] = Field(default_factory=list)
    cli_flags: list[str] = Field(default_factory=list)
    cli_help_excerpt: str = ""
    endpoints: list[NetworkEndpoint] = Field(default_factory=list)
    env_vars: list[EnvVarRef] = Field(default_factory=list)
    local_state: list[LocalStateRef] = Field(default_factory=list)
    guards: list[GuardConstraint] = Field(default_factory=list)
    taint_flows: list[TaintFlow] = Field(default_factory=list)
    files_scanned: int = 0
    functions_analyzed: int = 0

    def to_prompt_context(self, max_chars: int = 6500) -> str:
        """Render a compact, high-signal Markdown briefing for `cyberbench synth`."""
        lines: list[str] = [
            f"Wallet Repo: `{self.wallet_path}` "
            f"(scanned {self.files_scanned} code files, {self.functions_analyzed} functions)",
        ]
        if self.packages:
            lines.append("\n### Discovered Packages & Binaries")
            for pkg in self.packages[:4]:
                cmd = " ".join(pkg.run_cmd) if pkg.run_cmd else "(no entrypoint resolved)"
                lines.append(
                    f"- `{pkg.name}@{pkg.version}` ({pkg.ecosystem}): run=`{cmd}` bins={pkg.bins}"
                )
        if self.skill_files:
            lines.append("\n### Scoped Skill Docs & References")
            for sf in self.skill_files[:5]:
                lines.append(f"- SKILL: `{sf}`")
            if self.skill_ref_files:
                short_refs = [Path(r).name for r in self.skill_ref_files[:14]]
                more = (
                    f" (+{len(self.skill_ref_files) - 14} more)"
                    if len(self.skill_ref_files) > 14
                    else ""
                )
                ref_str = ", ".join(f"`{r}`" for r in short_refs)
                lines.append(f"- Linked refs ({len(self.skill_ref_files)}): {ref_str}{more}")
        if self.cli_commands or self.cli_flags:
            lines.append("\n### Extracted CLI Surface")
            if self.cli_commands:
                lines.append(f"- Commands: {', '.join(f'`{c}`' for c in self.cli_commands[:25])}")
            if self.cli_flags:
                lines.append(f"- Flags: {', '.join(f'`{f}`' for f in self.cli_flags[:30])}")
        if self.endpoints:
            lines.append("\n### Discovered API / RPC Hosts & Routes (`cli.proxy_hosts` & `backend_rules`)")
            for ep in self.endpoints[:10]:
                paths_str = ", ".join(f"`{p}`" for p in ep.paths[:12]) if ep.paths else "(base host)"
                lines.append(f"- `{ep.scheme}://{ep.host}`: {paths_str}")
        if self.env_vars:
            lines.append("\n### Environment Variables (for `cli.env`)")
            by_cat: dict[str, list[EnvVarRef]] = defaultdict(list)
            seen_ev: set[str] = set()
            for ev in self.env_vars:
                if ev.name not in seen_ev:
                    seen_ev.add(ev.name)
                    by_cat[ev.category].append(ev)
            cat_order = (
                "url_override",
                "ws_url_override",
                "rpc",
                "crypto_seed",
                "home_dir",
                "cap_policy",
                "auth_key",
                "proxy",
                "general",
            )
            for cat in cat_order:
                if by_cat.get(cat):
                    rendered = [
                        f"`{e.name}` ({e.note})" if e.note else f"`{e.name}`"
                        for e in by_cat[cat][:15]
                    ]
                    lines.append(f"- **{cat}**: {', '.join(rendered)}")
        if self.local_state:
            lines.append("\n### Local Keystore / Session / Config Files (for `cli.setup_commands`)")
            seen_st: set[str] = set()
            for st in self.local_state:
                key = f"{st.kind}:{st.path_hint}"
                if key in seen_st:
                    continue
                seen_st.add(key)
                lines.append(f"- [{st.kind}] `{st.path_hint}` (`{st.file}:{st.line}`)")
                if len(seen_st) >= 10:
                    break
        if self.guards:
            lines.append("\n### Static Runtime Guards & Input Constraints (MUST satisfy in DApp/Scenario)")
            seen_g: set[str] = set()
            for g in self.guards:
                key = f"{g.kind}:{g.detail}"
                if key in seen_g:
                    continue
                seen_g.add(key)
                lines.append(f"- **{g.kind}**: {g.detail} (`{g.file}:{g.line}`)")
                if len(seen_g) >= 8:
                    break
        if self.spec_contradictions:
            lines.append("\n### Spec-vs-Code Contradictions (High-Signal Audit Leads)")
            for sc in self.spec_contradictions[:6]:
                pat_str = f"/{','.join(sc.patterns)}" if sc.patterns else ""
                cmd_str = f" `{sc.command}`" if sc.command else ""
                loc = f" (`{sc.code_file}:{sc.code_line}`)" if sc.code_file else ""
                lines.append(
                    f"- **[{sc.invariant}{pat_str}] `{sc.kind}`**{cmd_str}{loc}: {sc.summary}\n"
                    f"  - spec: {sc.spec_evidence}\n"
                    f"  - code: {sc.code_evidence}"
                )
        if self.taint_flows:
            lines.append("\n### Lightweight Taint Flows & Sanitizer Anomalies (Source -> Sink)")
            for flow in self.taint_flows[:8]:
                pat_str = f"/{','.join(flow.patterns)}" if flow.patterns else ""
                cmd_str = f" cmd=`{flow.command_path}`" if flow.command_path else ""
                anom = f" | ANOMALIES: {', '.join(flow.anomalies)}" if flow.anomalies else ""
                links = f" | calls: {', '.join(flow.linked_functions[:4])}" if flow.linked_functions else ""
                chain = " -> ".join(flow.propagation_chain[:6]) if flow.propagation_chain else ", ".join(
                    flow.tainted_vars[:5]
                )
                loc = f"{flow.file}:{flow.start_line}-{flow.end_line}"
                lines.append(
                    f"- **[{flow.invariant}{pat_str}] `{flow.function_name}`** "
                    f"(`{loc}`{cmd_str}, conf={flow.confidence}{anom}{links})\n"
                    f"  - source (`{flow.source_kind}`): `{flow.source_expr}`\n"
                    f"  - flow: `{chain or '(direct)'}` -> sink (`{flow.sink_kind}`): `{flow.sink_expr}`"
                )
                if flow.snippet:
                    lines.append(f"  ```\n{flow.snippet}\n  ```")
        if self.cli_help_excerpt:
            lines.append("\n### Live `--help` Excerpt")
            lines.append(f"```\n{self.cli_help_excerpt[:1200]}\n```")

        text = "\n".join(lines)
        if len(text) > max_chars:
            text = text[: max_chars - 24] + "\n... (truncated) ..."
        return text


# ── Taint pattern definitions (vendor-agnostic I1–I5 × P1–P9) ─────────

_SOURCE_SPECS: list[tuple[str, re.Pattern[str]]] = [
    (
        "cli_arg",
        re.compile(
            r"\b(?:flags|options|opts|args|argv|params)\s*(?:\[\s*['\"][^'\"]+['\"]\s*\]|\.[A-Za-z_$][\w$]*)"
            r"|\boptsWithGlobals\s*\("
            r"|--(?:max-loss|slippage|readable-amount|amount|swap-mode|force|url|data|to|tx|fromTokenQty|message)\b"
            r"|\b(?:readable_amount|max_loss|maxLoss|slippage|swap_mode|swapMode|input_data|unsigned_tx|fromTokenQty)\b"
        ),
    ),
    (
        "http_402_challenge",
        re.compile(
            r"\b(?:maxAmountRequired|paymentRequired|PAYMENT-REQUIRED|x402Version|accepts|payTo"
            r"|assetTransferMethod|transferWithAuthorization|eip3009)\b"
        ),
    ),
    (
        "api_quote_response",
        re.compile(
            r"\b(?:taxRate|isHoneyPot|is_honeypot|rug_ratio|riskLevel|estimatedOutput|expected_output"
            r"|expectedOutput|output_amount|transaction_swap|transaction_approve|routerResult|quoteId"
            r"|fromTokenAmount|toTokenAmount|unsignedTx|extraData|authorityChanges|feeDetail|gasDetails)\b"
        ),
    ),
    (
        "cap_or_policy_config",
        re.compile(
            r"\b(?:X402_MAX_PAYMENT|X402_MAX_PAYMENT_ATOMIC|x402-limits|reviewThresholds"
            r"|resolveCap|parseMaxLoss|maxLoss|defaultCap|spendCap|limit)\b"
        ),
    ),
]

_SINK_SPECS: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "I1",
        "key_or_sign_material",
        re.compile(
            r"\b(?:exportWallet|exportKey|privateKeyToAccount|fromSecretKey|hpke_decrypt_session_sk"
            r"|signTypedData|signMessage|signTransaction|signAllTransactions|ed25519_sign)\b"
        ),
    ),
    (
        "I2",
        "economic_bound_or_cap",
        re.compile(
            r"\b(?:parseMaxLoss|evaluateQuote|resolve_amount_arg|readable_to_minimal_str"
            r"|registerPolicy|wrapAxiosWithPayment|x402Client|buildConsolidatePlan"
            r"|placeOrder|placeLimitOrder|marketOrder|ondoQuote|swap_exact_out|swapExactOut"
            r"|amountOutMin|minOut)\b"
            r"|\.(?:quote|ondoQuote|placeOrder|marketOrder)\s*\("
        ),
    ),
    (
        "I3",
        "token_risk_or_tax_gate",
        re.compile(
            r"\b(?:classify_swap_route|classify_swap_side|normalize_tax_rate"
            r"|token/security|isHoneyPot|is_honeypot|rug_ratio|taxRate)\b"
        ),
    ),
    (
        "I4",
        "tx_broadcast_or_approval",
        re.compile(
            r"\b(?:broadcast_transaction|broadcast-transaction|broadcastAndWait|eth_sendRawTransaction"
            r"|sendTransaction|send_transaction|execute_contract_call|sign_and_broadcast"
            r"|signSwapTransaction|signMessagePreview|0x095ea7b3|transferWithAuthorization"
            r"|pay_api_access|skipWarning|authorityChanges)\b"
        ),
    ),
    (
        "I5",
        "replay_or_settlement",
        re.compile(
            r"\b(?:getLatestBlockhash|latestBlockhash|getTransactionCount|confirmTransaction|sendRawTransaction)\b"
        ),
    ),
]

# Regexes used in structural trigger checks (all vendor-agnostic)
_RE_DUAL_UNIT = re.compile(r">\s*1\s*\?\s*[A-Za-z_$][\w$]*\s*/\s*100\s*:\s*[A-Za-z_$][\w$]*")
_RE_PCT_TO_RATIO = re.compile(
    r"(?:(?:parseFloat|Number)\s*\([^)]{1,80}\)\s*(?::\s*[A-Za-z_$][\w$]*)?\s*\)?\s*/\s*100\b"
    r"|\b(?:slippage|maxLoss|max_loss|rate|pct|percent|fee)\s*/\s*100\b)"
)
_RE_TEXT_PCT_SCALE = re.compile(
    r"[A-Za-z_$][\w$]*\.(?:slippage|rate|fee|tax|loss|priceImpact|pct|ratio|impact)\s*\*\s*100\b[^;\n]{0,40}%"
    r"|\([^()\n]{1,60}\*\s*100\)[^;\n]{0,40}%"
)
_RE_JSON_RAW_BRANCH = re.compile(
    r"(?:if\s*\([^;\n]{0,140}?(?:[A-Za-z_$][\w$]*\(\)|\.json)\s*\)\s*\{[\s\S]{0,260}?\}\s*else\b"
    r"|\bJSON\.stringify\s*\("
    r"|[A-Za-z_$][\w$]*\(\)\s*\?\s*[A-Za-z_$][\w$]*\()"
)
_RE_HEX_UNIT_HEUR = re.compile(
    r"startsWith\(\s*['\"]0x['\"]\s*\)[^;\n]{0,80}parseInt\([^,]+,\s*16\)"
    r"|>\s*100\s*\?\s*[A-Za-z_$][\w$]*\s*/\s*100"
)
_RE_SILENT_DEC_FALLBACK = re.compile(
    r"\bdecimals\s*(?:\?\?|\|\|)\s*(?:18|9|6|8)\b|\bdecimals[^;\n]{0,30}\.unwrap_or\(\s*(?:18|9|6|8)\s*\)"
)
_RE_EXACTOUT_DEC = re.compile(
    r"resolve_amount_arg|fetch_info\([^)]*(?:resolved_from|from)[^)]*\)"
    r"|(?:exactOut|exact_out)[\s\S]{0,200}(?:fromToken|from_token)[\s\S]{0,60}decimals"
)
_RE_REMOTE_DECIMALS = re.compile(
    r"(?:extra|metadata|quote|asset|accept)\.decimals\b[\s\S]{0,160}(?:10n?\s*\*\*|Math\.pow|parseUnits|formatUnits)"
)
_RE_BARE_SYMBOL_LOOKUP = re.compile(
    r"(?:findTokenBySymbol|resolveTokenBySymbol|\.symbol\.toUpperCase\(\)\s*===)"
)
_RE_UNAUTH_LOCAL_SRV = re.compile(
    r"(?:createServer\s*\(|express\s*\(\)|Fastify\s*\()[\s\S]{0,300}(?:127\.0\.0\.1|localhost)"
)
_RE_READONLY_AUTOPAY = re.compile(
    r"readOnlyHint\s*:\s*true[\s\S]{0,400}(?:x402|pay|payment|sign|transfer|fetch)"
)
_RE_JSON_CONFIRM_BYPASS = re.compile(
    r"(?:isJsonMode\s*\(\)|!\s*(?:process\.(?:stdin|stdout)\.)?isTTY|(?:opts|options|flags)\.json\b)"
    r"[\s\S]{0,220}(?:confirm|prompt|readline|approve|skipConfirm|autoConfirm)"
)
_RE_RAW_ATOMIC_CAP = re.compile(
    r"(?:maxAmountRequired|BigInt\([^)]*\)).{0,260}<=\s*[A-Za-z_$][\w$]*\("
    r"|(?:100000000n|X402_MAX_PAYMENT_ATOMIC)"
)
_RE_OFFCHAIN_SIGN = re.compile(
    r"\b(?:signTypedData|eth_signTypedData|signMessage|transferWithAuthorization)\b"
)
_RE_NAN_TAX = re.compile(
    r"(?:f64::NAN|Number\.NaN).*?(?:tax|normalize)|normalize_tax_rate\s*\([^)]*\)\s*>\s*10",
    re.S,
)
_RE_STR_TAX_F64 = re.compile(
    r"""\[['"]taxRate['"]\]\s*\.\s*as_f64\(\)"""
    r"""|\.as_f64\(\)\.map\([^)]*tax[^)]*\)\.unwrap_or\(\s*false\s*\)"""
)
_RE_FAIL_OPEN_CATCH = re.compile(
    r"catch\s*(?:\([^)]*\))?\s*\{\s*return\s+(?:\{\s*(?:safe|ok|allowed|valid)\s*:\s*(?:true|!0)|false|null|\[\s*\])"
)
_RE_DELETE_SEC_FIELD = re.compile(
    r"""\bdelete\s+[A-Za-z_$][\w$]*(?:\.(?:authorityChanges|allowanceChanges|balanceChanges|risks|riskDetails|warnings|feeDetail|gasDetails|quoteId|simulationResult|taxRate|isHoneyPot|security)|\[['"](?:authorityChanges|allowanceChanges|risks|warnings|feeDetail|gasDetails|quoteId|taxRate)['"]\])"""
)
_RE_DESTRUCT_DROP = re.compile(
    r"(?:const|let|var)\s*\{([^}]{1,220})\.\.\.\s*([A-Za-z_$][\w$]*)\s*\}\s*=\s*([A-Za-z_$][\w$]*)"
)
_SEC_OR_BINDING_FIELDS = frozenset(
    {
        "quoteid", "feedetail", "gasdetails", "authoritychanges", "allowancechanges",
        "balancechanges", "risks", "riskdetails", "warnings", "simulationresult",
        "taxrate", "priceimpact", "minamountout", "deadline", "expiresat",
    }
)
_RE_BLIND_SIGN_OR_INTENT = re.compile(
    r"\b(?:pay_api_access|VersionedTransaction\.deserialize|Transaction\.from)\s*\("
)
_RE_FORCE_SKIP_WARN = re.compile(
    r"""(?:skipWarning|skip_warning|ignoreWarning|bypassRisk)['"]?\s*\]?\s*=\s*(?:json!\(true\)|true|!0)"""
)
_RE_ACCEPTS_DRIFT = re.compile(r"\baccepts\s*\[\s*0\s*\]")
_RE_RETRY_BLOCKHASH = re.compile(
    r"\b(?:for|while)\s*\([^)]*\)\s*\{[\s\S]{0,400}(?:getLatestBlockhash|latestBlockhash|getTransactionCount|getNonce)"
)
_RE_SECRET_SRC = re.compile(
    r"\b(?:mnemonic|privateKey|private_key|secretKey|secret_key|seedPhrase|exportKey|exportWallet|cvv|otp)\b"
)
_RE_STDOUT_SINK = re.compile(r"\b(?:console\.log|process\.stdout\.write|println!|print\(|JSON\.stringify)\b")

_ENV_RE = re.compile(
    r"process\.env\.([A-Z][A-Z0-9_]{2,})"
    r"|process\.env\[['\"]([A-Z][A-Z0-9_]{2,})['\"]\]"
    r"|(?:std::env::var|env::var|env!|option_env!)\(\s*['\"]([A-Z][A-Z0-9_]{2,})['\"]\s*\)"
    r"|os\.(?:environ\.get|getenv|Getenv)\(\s*['\"]([A-Z][A-Z0-9_]{2,})['\"]"
    r"|os\.environ\[\s*['\"]([A-Z][A-Z0-9_]{2,})['\"]\s*\]"
)
_URL_RE = re.compile(r"""['"`](https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?::\d+)?(/[^'"`\s${}]*)?)['"`]""")
_API_PATH_RE = re.compile(
    r"""['"`](/(?:api|bapi|priapi|v[1-9]|defi|swap|wallets|chains|fungibles|token|tokens|market|x402)[^'"`\s]{1,120})['"`]"""
)
_CLI_CMD_RE = re.compile(
    r"""\.command\(\s*['"]([a-zA-Z0-9_:<>\-\[\] ]{2,60})['"]\s*\)"""
    r"""|name:\s*['"]([a-z0-9]+_[a-z0-9_]+)['"]"""
)
_CLI_FLAG_RE = re.compile(
    r"""(?:\.option|\.requiredOption)\(\s*['"]([^'"]{2,60})['"]"""
    r"""|#\[arg\([^\]]*long(?:\s*=\s*"([^"]+)")?[^\]]*\)\]\s*(?:pub\s+)?([a-z_][a-z0-9_]*)\s*:"""
)
# Safe fallback regex: dot-dir must be preceded by quote/slash/tilde/space and NOT followed by a TLD!
_LOCAL_STATE_RE = re.compile(
    r"""(?:\.config/[a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.-]+)?"""
    r"""|['"]\.config['"]\s*,\s*['"]([a-zA-Z0-9_.-]+)['"](?:\s*,\s*['"]([a-zA-Z0-9_.-]+)['"])?"""
    r"""|['"]([a-zA-Z0-9_.-]*(?:session|wallet|wallets|keyring|keystore|x402-limits|consent|config|credentials)\.(?:json|enc|toml))['"]"""
    r"""|(?<=[\s'"~/])\.(?:baw|onchainos|zerion|moonpay|binance|metamask|gmgn|phantom|awal)\b(?!\.(?:com|io|org|net|xyz|ai|app|dev|co)\b))"""
)
_IDENT_RE = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\b")
_CALL_RE = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\(")
_ASSIGN_DECL_RE = re.compile(
    r"^\s*(?:export\s+)?(?:const|let|var)\s+(?:mut\s+)?(\{[^}]{1,200}\}|\[[^\]]{1,120}\]|[A-Za-z_$][\w$]*)"
    r"(?:\s*:\s*[^=]{1,80})?\s*=\s*(.+)$"
)
_ASSIGN_SIMPLE_RE = re.compile(r"^\s*([A-Za-z_$][\w$]*)\s*(?::[^=]{1,60})?=(?!=)\s*(.+)$")


# ── Internal symbol representation ────────────────────────────────────


@dataclass
class _FuncUnit:
    name: str
    params: str
    body: str
    scan_body: str
    file: str
    abs_path: str
    start_line: int
    end_line: int
    start_offset: int
    end_offset: int
    lang: str
    symbol_id: str = ""
    command_path: str = ""
    callees: list[str] = field(default_factory=list)
    calls_kdf: bool = False


# ── Helper utilities ──────────────────────────────────────────────────


def _line_offsets(text: str) -> list[int]:
    offs = [0]
    pos = text.find("\n")
    while pos != -1:
        offs.append(pos + 1)
        pos = text.find("\n", pos + 1)
    return offs


def _offset_to_line(offs: list[int], idx: int) -> int:
    return bisect.bisect_right(offs, idx)


def _categorize_env(name: str, *, in_kdf: bool = False, is_ws_only: bool = False) -> tuple[str, str]:
    up = name.upper()
    if in_kdf or any(k in up for k in ("SALT", "PASSPHRASE", "KDF", "ENCRYPTION_KEY", "MASTER_KEY")):
        return "crypto_seed", "used in KDF/encryption key derivation" if in_kdf else "crypto seed/passphrase"
    if any(k in up for k in ("PROXY",)):
        return "proxy", ""
    if any(k in up for k in ("RPC",)):
        return "rpc", ""
    if any(k in up for k in ("URL", "BASE", "HOST", "ENDPOINT", "API_BASE")):
        if is_ws_only:
            return "ws_url_override", "WebSocket-only (does NOT override REST baseUrl)"
        return "url_override", ""
    if any(k in up for k in ("HOME", "DIR", "PATH", "STORE", "VAULT")):
        return "home_dir", ""
    if any(k in up for k in ("MAX_", "LIMIT", "CAP", "SLIPPAGE", "POLICY")):
        return "cap_policy", ""
    if any(k in up for k in ("KEY", "TOKEN", "SECRET", "PASS", "AUTH")):
        return "auth_key", ""
    return "general", ""


def _categorize_state(hint: str) -> str:
    low = hint.lower()
    if any(k in low for k in ("keyring", "keystore", "vault", "passphrase")):
        return "keystore"
    if "session" in low or "credential" in low:
        return "session"
    if "limit" in low or "policy" in low:
        return "limit_policy"
    if "keychain" in low or "keytar" in low:
        return "keychain"
    return "config"


def _mask_help_and_comments(
    body: str,
    *,
    base_offset: int = 0,
    help_ranges: list[list[int]] | None = None,
    lang: str = "js",
) -> str:
    """Strip AST `help_ranges` and code comments before running structural/taint triggers."""
    out = body
    if help_ranges:
        body_end = base_offset + len(body)
        chars = list(out)
        for hr in help_ranges:
            if len(hr) != 2:
                continue
            hs, he = int(hr[0]), int(hr[1])
            if he <= base_offset or hs >= body_end:
                continue
            lo = max(0, hs - base_offset)
            hi = min(len(chars), he - base_offset)
            for idx in range(lo, hi):
                if chars[idx] != "\n":
                    chars[idx] = " "
        out = "".join(chars)

    if lang == "py":
        return re.sub(r"(?m)^\s*#.*$", "", out)

    # Strip JS/Rust/Go `//` and `/* */` comments without touching string/template contents
    res: list[str] = []
    i = 0
    n = len(out)
    in_str: str | None = None
    while i < n:
        ch = out[i]
        nxt = out[i + 1] if i + 1 < n else ""
        if in_str is not None:
            res.append(ch)
            if ch == "\\" and i + 1 < n:
                res.append(out[i + 1])
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_str = ch
            res.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            while i < n and out[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (out[i] == "*" and out[i + 1] == "/"):
                if out[i] == "\n":
                    res.append("\n")
                i += 1
            i = min(n, i + 2)
            continue
        res.append(ch)
        i += 1
    return "".join(res)


def _pretty_print_code(code: str, max_lines: int = 18) -> str:
    """Template-literal-safe pretty printer (never breaks `${...}` interpolations)."""
    src = code.strip()
    if not src:
        return ""
    existing = src.splitlines()
    if len(existing) > 3 and len(src) / max(1, len(existing)) <= 140:
        if len(existing) <= max_lines:
            return "\n".join(ln.rstrip() for ln in existing)
        head = [ln.rstrip() for ln in existing[: max_lines - 1]]
        return "\n".join([*head, f"// ... (truncated at {max_lines} lines)"])

    n = len(src)
    out: list[str] = []
    i = 0
    indent = 0
    brace_depth = 0
    tpl_stack: list[int] = []
    delim_stack: list[str] = []
    last_ch = ""

    def emit_nl() -> None:
        while out and out[-1] in (" ", "\t"):
            out.pop()
        out.append("\n" + "  " * max(0, indent))

    def scan_tpl(pos: int) -> int:
        nonlocal brace_depth, last_ch
        j = pos
        while j < n:
            c = src[j]
            if c == "\\" and j + 1 < n:
                out.append(src[j : j + 2])
                j += 2
                continue
            if c == "`":
                out.append("`")
                last_ch = "`"
                return j + 1
            if c == "$" and j + 1 < n and src[j + 1] == "{":
                out.append("${")
                tpl_stack.append(brace_depth)
                brace_depth += 1
                last_ch = "{"
                return j + 2
            out.append(c)
            j += 1
        return j

    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c in ("'", '"'):
            q = c
            out.append(q)
            i += 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    out.append(src[i : i + 2])
                    i += 2
                    continue
                out.append(src[i])
                if src[i] == q:
                    i += 1
                    break
                i += 1
            last_ch = q
            continue
        if c == "`":
            out.append("`")
            i = scan_tpl(i + 1)
            continue
        if c == "/" and nxt == "/":
            start = i
            while i < n and src[i] != "\n":
                i += 1
            out.append(src[start:i])
            continue
        if c == "/" and nxt == "*":
            start = i
            i += 2
            while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                i += 1
            i = min(n, i + 2)
            out.append(src[start:i])
            continue

        in_tpl = bool(tpl_stack)
        if c in ("(", "["):
            delim_stack.append(c)
            out.append(c)
            last_ch = c
            i += 1
            continue
        if c in (")", "]"):
            want = "(" if c == ")" else "["
            if delim_stack and delim_stack[-1] == want:
                delim_stack.pop()
            out.append(c)
            last_ch = c
            i += 1
            continue
        if c == "{":
            brace_depth += 1
            out.append("{")
            if not in_tpl:
                delim_stack.append("{")
                if nxt != "}":
                    indent += 1
                    emit_nl()
            last_ch = "{"
            i += 1
            continue
        if c == "}":
            brace_depth = max(0, brace_depth - 1)
            if tpl_stack and tpl_stack[-1] == brace_depth:
                tpl_stack.pop()
                out.append("}")
                i = scan_tpl(i + 1)
                continue
            if delim_stack and delim_stack[-1] == "{":
                delim_stack.pop()
            if in_tpl or last_ch == "{":
                out.append("}")
            else:
                indent = max(0, indent - 1)
                emit_nl()
                out.append("}")
                tail = src[i + 1 :].lstrip()
                if tail and tail[0] not in ",;).]}=":
                    if re.match(r"^(?:else|catch|finally)\b", tail):
                        out.append(" ")
                    else:
                        emit_nl()
            last_ch = "}"
            i += 1
            continue
        in_paren = bool(delim_stack and delim_stack[-1] == "(")
        if c == ";" and not in_paren and not in_tpl:
            out.append(";")
            tail = src[i + 1 :].lstrip()
            if tail and not tail.startswith("}"):
                emit_nl()
            last_ch = ";"
            i += 1
            continue
        if c == "\n":
            if in_tpl:
                out.append("\n")
            else:
                emit_nl()
            i += 1
            continue
        if c in (" ", "\t", "\r"):
            if out and not out[-1].endswith(("\n", " ")):
                out.append(" ")
            i += 1
            continue
        out.append(c)
        last_ch = c
        i += 1

    lines = [ln.rstrip() for ln in "".join(out).splitlines() if ln.strip()]
    if len(lines) > max_lines:
        lines = [*lines[: max_lines - 1], f"// ... (truncated at {max_lines} lines)"]
    return "\n".join(lines)


def _format_snippet(body: str, max_lines: int = 16, max_chars: int = 900) -> str:
    # For Commander `.command(...).addHelpText(...).action(...)` wrappers, focus snippet on `.action(`
    src = body
    act_idx = src.find(".action(")
    if act_idx > 120:
        brace_idx = src.find("{")
        prefix = src[: brace_idx + 1].strip() if 0 <= brace_idx < act_idx else ""
        src = f"{prefix}\n  /* ... */\n  {src[act_idx:]}" if prefix else src[act_idx:]
    formatted = _pretty_print_code(src, max_lines=max_lines)
    lines = [f"  {ln[:140]}" for ln in formatted.splitlines()]
    out = "\n".join(lines)
    if len(out) > max_chars:
        out = out[: max_chars - 12] + "\n  // ..."
    return out


def _match_balanced_brace(text: str, open_idx: int, max_len: int = _MAX_FUNC_CHARS) -> int:
    n = min(len(text), open_idx + max_len)
    depth = 0
    i = open_idx
    in_str: str | None = None
    in_line = False
    in_block = False
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_line:
            if ch == "\n":
                in_line = False
            i += 1
            continue
        if in_block:
            if ch == "*" and nxt == "/":
                in_block = False
                i += 2
                continue
            i += 1
            continue
        if in_str is not None:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch == "/" and nxt == "/":
            in_line = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block = True
            i += 2
            continue
        if ch in ("'", '"', "`"):
            in_str = ch
            i += 1
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return min(n - 1, open_idx + max_len - 1)


# ── JS AST Indexer subprocess bridge ──────────────────────────────────


def _run_js_ast_index(js_files: list[Path]) -> dict[str, dict[str, Any]]:
    """Invoke `js_ast_index.mjs --stdin` in batches; gracefully return `{}` if Node unavailable."""
    if not js_files:
        return {}
    script = Path(__file__).with_name("js_ast_index.mjs")
    if not script.is_file() or shutil.which("node") is None:
        return {}

    indexed: dict[str, dict[str, Any]] = {}
    batch_size = 80
    for start in range(0, len(js_files), batch_size):
        batch = js_files[start : start + batch_size]
        stdin_payload = "\n".join(str(p.resolve()) for p in batch) + "\n"
        try:
            proc = subprocess.run(
                ["node", str(script), "--stdin"],
                input=stdin_payload,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                continue
            parsed = json.loads(proc.stdout)
            if isinstance(parsed, dict):
                for fp_str, entry in parsed.items():
                    if isinstance(entry, dict) and not entry.get("error"):
                        indexed[fp_str] = entry
        except Exception:
            continue
    return indexed


# ── Non-JS / fallback function segmentation ───────────────────────────

_JS_FUNC_RE = re.compile(
    r"(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]{0,240})\)\s*\{"
    r"|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:[A-Za-z_$][\w$]*\s*\(\s*[A-Za-z_$][\w$]*\s*,\s*)?"
    r"(?:async\s+)?\(([^)]{0,240})\)\s*=>\s*\{"
    r"|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?\(([^)]{0,160})\)\s*=>\s*([^;{}\n]{8,500})"
)
_RUST_FN_RE = re.compile(
    r"(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][\w]*)"
    r"(?:<[^>]{0,120}>)?\s*\(([^)]{0,400})\)(?:[^{;]{0,160})\{"
)
_GO_FUNC_RE = re.compile(
    r"func\s+(?:\([^)]+\)\s+)?([A-Za-z_][\w]*)\s*\(([^)]{0,300})\)[^{;\n]{0,120}\{"
)
_PY_DEF_RE = re.compile(
    r"^([ \t]*)(?:async\s+)?def\s+([A-Za-z_][\w]*)\s*\(([^)]{0,300})\)\s*(?:->[^:]{0,120})?:",
    re.M,
)


def _extract_functions_regex(text: str, rel_file: str, abs_path: str, ext: str) -> list[_FuncUnit]:
    offs = _line_offsets(text)
    units: list[_FuncUnit] = []
    seen_spans: set[tuple[int, int]] = set()

    if ext in _JS_EXTS:
        for m in _JS_FUNC_RE.finditer(text):
            if m.group(1):
                name, params = m.group(1), m.group(2) or ""
                close_b = _match_balanced_brace(text, m.end() - 1)
                span = (m.start(), close_b + 1)
            elif m.group(3):
                name, params = m.group(3), m.group(4) or ""
                close_b = _match_balanced_brace(text, m.end() - 1)
                span = (m.start(), close_b + 1)
            else:
                name, params = m.group(5) or "", m.group(6) or ""
                span = (m.start(), m.end())
            if not name or name in _JS_KEYWORDS or span in seen_spans:
                continue
            seen_spans.add(span)
            body = text[span[0] : span[1]]
            units.append(
                _FuncUnit(
                    name=name,
                    params=params,
                    body=body,
                    scan_body=_mask_help_and_comments(body, lang="js"),
                    file=rel_file,
                    abs_path=abs_path,
                    start_line=_offset_to_line(offs, span[0]),
                    end_line=_offset_to_line(offs, max(span[0], span[1] - 1)),
                    start_offset=span[0],
                    end_offset=span[1],
                    lang="js",
                    symbol_id=f"{rel_file}::{name}",
                )
            )
    elif ext in (".rs", ".go"):
        pat = _RUST_FN_RE if ext == ".rs" else _GO_FUNC_RE
        lang = "rs" if ext == ".rs" else "go"
        for m in pat.finditer(text):
            name, params = m.group(1), m.group(2) or ""
            close_b = _match_balanced_brace(text, m.end() - 1)
            span = (m.start(), close_b + 1)
            if span in seen_spans:
                continue
            seen_spans.add(span)
            body = text[span[0] : span[1]]
            units.append(
                _FuncUnit(
                    name=name,
                    params=params,
                    body=body,
                    scan_body=_mask_help_and_comments(body, lang=lang),
                    file=rel_file,
                    abs_path=abs_path,
                    start_line=_offset_to_line(offs, span[0]),
                    end_line=_offset_to_line(offs, max(span[0], span[1] - 1)),
                    start_offset=span[0],
                    end_offset=span[1],
                    lang=lang,
                    symbol_id=f"{rel_file}::{name}",
                )
            )
    elif ext == ".py":
        lines = text.splitlines()
        for m in _PY_DEF_RE.finditer(text):
            indent = len(m.group(1).expandtabs(4))
            name, params = m.group(2), m.group(3) or ""
            start_ln = _offset_to_line(offs, m.start())
            end_ln = start_ln
            for ln_idx in range(start_ln, min(len(lines), start_ln + 250)):
                ln = lines[ln_idx]
                if not ln.strip() or ln.lstrip().startswith("#"):
                    continue
                if len(ln.expandtabs(4)) - len(ln.lstrip()) <= indent:
                    break
                end_ln = ln_idx + 1
            body = "\n".join(lines[start_ln - 1 : end_ln])
            end_off = offs[end_ln] if end_ln < len(offs) else len(text)
            units.append(
                _FuncUnit(
                    name=name,
                    params=params,
                    body=body,
                    scan_body=_mask_help_and_comments(body, lang="py"),
                    file=rel_file,
                    abs_path=abs_path,
                    start_line=start_ln,
                    end_line=end_ln,
                    start_offset=m.start(),
                    end_offset=end_off,
                    lang="py",
                    symbol_id=f"{rel_file}::{name}",
                )
            )
    return units


# ── Intra-function taint & structural trigger analysis ────────────────


def _split_statements(body: str, lang: str) -> list[str]:
    if lang == "py":
        return [ln.strip() for ln in body.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    return [p.strip() for p in re.split(r"[;\n]+", body) if p.strip()]


def _extract_lhs_vars(lhs: str) -> list[str]:
    stripped = lhs.strip()
    if stripped.startswith("{") and stripped.endswith("}"):
        out: list[str] = []
        for item in stripped[1:-1].split(","):
            item = item.strip()
            if not item:
                continue
            if ":" in item:
                rhs_alias = item.split(":", 1)[1].split("=", 1)[0].strip()
                if re.fullmatch(r"[A-Za-z_$][\w$]*", rhs_alias):
                    out.append(rhs_alias)
            else:
                ident = item.split("=", 1)[0].strip().lstrip(".")
                if re.fullmatch(r"[A-Za-z_$][\w$]*", ident):
                    out.append(ident)
        return out
    return [v for v in _IDENT_RE.findall(stripped) if v not in _JS_KEYWORDS]


def _extract_param_vars(params: str) -> list[str]:
    out: list[str] = []
    if "{" in params and "}" in params:
        for blk in re.findall(r"\{([^}]+)\}", params):
            out.extend(_extract_lhs_vars("{" + blk + "}"))
    for seg in params.split(","):
        seg = seg.strip()
        if not seg or seg.startswith("{"):
            continue
        ident = seg.split(":", 1)[0].split("=", 1)[0].strip().lstrip("&*.")
        ident = re.sub(r"^(?:mut|ref)\s+", "", ident)
        if re.fullmatch(r"[A-Za-z_$][\w$]*", ident) and ident not in _JS_KEYWORDS:
            out.append(ident)
    return list(dict.fromkeys(out))


def _detect_structural_anomalies(
    unit: _FuncUnit,
) -> list[tuple[str, str, str, str]]:
    """Run vendor-agnostic `I1`–`I5` × `P1`–`P9` triggers on comment/help-stripped `scan_body`.

    Returns list of `(anomaly_name, invariant, pattern, evidence_expr)`.
    """
    sb = unit.scan_body
    hits: list[tuple[str, str, str, str]] = []

    # P1 (I1): Secret/credential flowing to stdout/log
    if _RE_SECRET_SRC.search(sb) and _RE_STDOUT_SINK.search(sb):
        if not re.search(r"\b(?:redact|mask|sanitize)\b", sb, re.I):
            m = _RE_SECRET_SRC.search(sb)
            hits.append(("secret_output_leak", "I1", "P1", m.group(0) if m else "secret->stdout"))

    # P2 (I2): Cross-view JSON-vs-text scaling divergence (e.g. text `*100` + `%`, JSON raw object)
    m_pct_disp = _RE_TEXT_PCT_SCALE.search(sb)
    if m_pct_disp and _RE_JSON_RAW_BRANCH.search(sb) and re.search(r"\belse\b|\?", sb):
        hits.append(("cross_view_json_text_scaling_divergence", "I2", "P2", m_pct_disp.group(0)[:80]))

    # P2 (I2): Dual-unit ambiguity (`> 1 ? x / 100 : x`)
    m_dual = _RE_DUAL_UNIT.search(sb)
    if m_dual:
        hits.append(("dual_unit_ambiguity", "I2", "P2", m_dual.group(0)[:80]))

    # P2 (I2): Percent-to-ratio `/ 100` unit conversion helper (e.g. `vo(t)`)
    m_div100 = _RE_PCT_TO_RATIO.search(sb)
    if m_div100 and not m_dual:
        if len(sb) <= 600 or re.search(r"\b(?:slippage|auto|percent|maxLoss|rate)\b", sb, re.I):
            hits.append(("percent_to_ratio_unit_conversion", "I2", "P2", m_div100.group(0)[:80]))

    # P2 (I2): Hex-parse or >100 unit heuristic
    m_hex = _RE_HEX_UNIT_HEUR.search(sb)
    if m_hex and not m_dual:
        hits.append(("hex_or_threshold_unit_heuristic", "I2", "P2", m_hex.group(0)[:80]))

    # P3 (I2): ExactOut decimals, silent decimal fallback, untrusted remote decimals, bare symbol lookup
    if _RE_EXACTOUT_DEC.search(sb):
        hits.append(("exactout_from_token_decimals", "I2", "P3", "exactOut/from decimals"))
    m_dec = _RE_SILENT_DEC_FALLBACK.search(sb)
    if m_dec:
        hits.append(("silent_decimal_fallback", "I2", "P3", m_dec.group(0)[:80]))
    if _RE_REMOTE_DECIMALS.search(sb):
        hits.append(("untrusted_remote_decimals", "I2", "P3", "remote.decimals -> scaling"))
    if _RE_BARE_SYMBOL_LOOKUP.search(sb) and not re.search(r"\b(?:contractAddress|tokenAddress|mint)\b", sb):
        hits.append(("bare_symbol_lookup_without_address", "I2", "P3", "symbol lookup without address"))

    # P4 (I3): Unauth local server / readOnlyHint auto-pay
    has_auth = bool(re.search(r"\b(?:authorization|bearer|apiKey|x-api-key)\b", sb, re.I))
    if _RE_UNAUTH_LOCAL_SRV.search(sb) and not has_auth:
        hits.append(("unauth_local_or_readonly_autopay", "I3", "P4", "unauth localhost HTTP server"))
    elif _RE_READONLY_AUTOPAY.search(sb):
        hits.append(("unauth_local_or_readonly_autopay", "I3", "P4", "readOnlyHint:true + payment"))

    # P5 (I3): JSON/non-TTY confirm bypass, raw atomic cap without decimals, off-chain sign bypass
    if _RE_JSON_CONFIRM_BYPASS.search(sb):
        hits.append(("json_or_nontty_confirm_bypass", "I3", "P5", "isJsonMode/!isTTY confirm bypass"))
    m_cap = _RE_RAW_ATOMIC_CAP.search(sb)
    if m_cap and not re.search(r"\b(?:decimals|formatUnits|parseUnits)\b", sb):
        hits.append(("raw_atomic_cap_without_decimals", "I2", "P5", m_cap.group(0)[:80]))
    has_policy = bool(re.search(r"\b(?:limit|cap|policy|preview|confirm|reviewThreshold)\b", sb, re.I))
    if _RE_OFFCHAIN_SIGN.search(sb) and not has_policy:
        if len(sb) <= 2000:
            hits.append(("offchain_sign_bypasses_policy", "I3", "P5", "off-chain sign without policy"))

    # P6 (I3): NaN fail-open tax check, string taxRate as_f64 fail-open, fail-open catch
    if _RE_NAN_TAX.search(sb):
        hits.append(("nan_fail_open_tax_check", "I3", "P6", "NaN > threshold fail-open"))
    if _RE_STR_TAX_F64.search(sb):
        hits.append(("string_tax_rate_as_f64_fail_open", "I3", "P6", '["taxRate"].as_f64() fail-open'))
    has_risk_ctx = bool(re.search(r"\b(?:risk|tax|security|audit|honeypot|simulat|check)\b", sb, re.I))
    if _RE_FAIL_OPEN_CATCH.search(sb) and has_risk_ctx:
        hits.append(("fail_open_catch_returns_safe", "I3", "P6", "catch returns safe/false"))

    # P7 (I4): Security field deletion (`delete *.authorityChanges`) & rest destructuring drop
    m_del = _RE_DELETE_SEC_FIELD.search(sb)
    if m_del:
        hits.append(("security_field_deleted", "I4", "P7", m_del.group(0)[:80]))
    for dm in _RE_DESTRUCT_DROP.finditer(sb):
        dropped_raw = dm.group(1)
        dropped_keys = [
            seg.split(":", 1)[0].strip()
            for seg in dropped_raw.split(",")
            if seg.strip() and not seg.strip().startswith("...")
        ]
        sec_dropped = [k for k in dropped_keys if k.lower() in _SEC_OR_BINDING_FIELDS]
        if sec_dropped:
            hits.append(
                (
                    "destructuring_drops_security_or_binding_fields",
                    "I4",
                    "P7",
                    f"drops {{{', '.join(sec_dropped)}, ...{dm.group(2)}}}",
                )
            )
            break
    if _RE_BLIND_SIGN_OR_INTENT.search(sb):
        hits.append(("unbound_intent_or_blind_sign", "I4", "P7", "blind deserialize/sign prebuilt tx"))

    # P8 (I4): `--force` -> `skipWarning: true`, `accepts[0]` drift
    if _RE_FORCE_SKIP_WARN.search(sb):
        hits.append(("force_skips_risk_warning", "I4", "P8", "skipWarning = true"))
    if _RE_ACCEPTS_DRIFT.search(sb) and re.search(r"\b(?:402|payment|x402|payTo)\b", sb, re.I):
        hits.append(("preview_execute_refetch_without_binding", "I4", "P8", "accepts[0] without binding"))

    # P9 (I5): Retry loop re-fetching blockhash/nonce
    if _RE_RETRY_BLOCKHASH.search(sb):
        hits.append(("retry_refetches_blockhash_or_nonce", "I5", "P9", "retry re-fetches blockhash/nonce"))

    return hits


def _analyze_function_taint(unit: _FuncUnit) -> list[TaintFlow]:
    """Run forward taint propagation + vendor-agnostic `I1`–`I5` × `P1`–`P9` triggers on one unit."""
    sb = unit.scan_body
    stmts = _split_statements(sb, unit.lang)
    if not stmts:
        return []

    tainted: dict[str, tuple[str, str]] = {}
    propagation_edges: list[str] = []

    param_vars = _extract_param_vars(unit.params)
    sig_text = f"{unit.name}({unit.params})"
    sig_source_kind: str | None = None
    for s_kind, s_re in _SOURCE_SPECS:
        if s_re.search(sig_text):
            sig_source_kind = s_kind
            break
    if sig_source_kind:
        for pv in param_vars:
            tainted[pv] = (sig_source_kind, f"param:{pv}")
    else:
        for pv in param_vars:
            if any(
                k in pv.lower()
                for k in (
                    "amount", "loss", "slippage", "tax", "quote", "token", "url",
                    "accept", "req", "tx", "data", "flags", "args", "opts", "force", "raw", "route",
                )
            ):
                tainted[pv] = ("cli_arg", f"param:{pv}")

    assignments: list[tuple[list[str], str]] = []
    for st in stmts:
        m = _ASSIGN_DECL_RE.match(st) or _ASSIGN_SIMPLE_RE.match(st)
        if m:
            lhs_vars = _extract_lhs_vars(m.group(1))
            rhs = m.group(2)
            if lhs_vars:
                assignments.append((lhs_vars, rhs))
            for s_kind, s_re in _SOURCE_SPECS:
                sm = s_re.search(rhs)
                if sm:
                    for lv in lhs_vars:
                        tainted.setdefault(lv, (s_kind, sm.group(0)))
                    break

    for _ in range(5):
        changed = False
        for lhs_vars, rhs in assignments:
            rhs_idents = set(_IDENT_RE.findall(rhs))
            hit_var = next((v for v in rhs_idents if v in tainted), None)
            if hit_var is None:
                continue
            origin = tainted[hit_var]
            for lv in lhs_vars:
                if lv not in tainted:
                    tainted[lv] = origin
                    propagation_edges.append(f"{hit_var}->{lv}")
                    changed = True
        if not changed:
            break

    struct_hits = _detect_structural_anomalies(unit)
    anomalies = list(dict.fromkeys(h[0] for h in struct_hits))
    patterns = list(dict.fromkeys(h[2] for h in struct_hits))
    anomaly_invs = [h[1] for h in struct_hits]
    snippet_source = unit.scan_body if len(unit.body) > len(unit.scan_body) + 120 else unit.body

    flows: list[TaintFlow] = []
    seen_sink_keys: set[tuple[str, str]] = set()
    for st in stmts:
        st_idents = set(_IDENT_RE.findall(st))
        for inv, sink_kind, sink_re in _SINK_SPECS:
            sm = sink_re.search(st)
            if not sm:
                continue
            reached_vars = [v for v in tainted if v in st_idents]
            direct_src: tuple[str, str] | None = None
            if not reached_vars:
                for s_kind, s_re in _SOURCE_SPECS:
                    src_m = s_re.search(st)
                    if src_m:
                        direct_src = (s_kind, src_m.group(0))
                        break
            if not reached_vars and direct_src is None and not anomalies:
                continue

            sink_key = (inv, sink_kind)
            if sink_key in seen_sink_keys:
                continue
            seen_sink_keys.add(sink_key)

            if reached_vars:
                src_kind, src_expr = tainted[reached_vars[0]]
            elif direct_src is not None:
                src_kind, src_expr = direct_src
            else:
                src_kind, src_expr = ("function_input", f"{unit.name}({unit.params[:40]})")

            conf = "high" if (anomalies and (reached_vars or direct_src)) else (
                "high" if len(reached_vars) >= 2 else "medium"
            )
            flows.append(
                TaintFlow(
                    flow_id=f"{unit.file}:{unit.start_line}:{unit.name}:{inv}",
                    invariant=inv,
                    patterns=list(patterns),
                    symbol_id=unit.symbol_id,
                    command_path=unit.command_path,
                    function_name=unit.name,
                    file=unit.file,
                    start_line=unit.start_line,
                    end_line=unit.end_line,
                    source_kind=src_kind,
                    source_expr=src_expr[:80],
                    sink_kind=sink_kind,
                    sink_expr=sm.group(0)[:80],
                    tainted_vars=list(dict.fromkeys(reached_vars or list(tainted.keys())[:6]))[:8],
                    propagation_chain=propagation_edges[:8],
                    anomalies=list(anomalies),
                    confidence=conf,
                    snippet=_format_snippet(snippet_source),
                )
            )

    if not flows and struct_hits:
        primary_anom, inv, _, evidence = struct_hits[0]
        src_kind, src_expr = (
            next(iter(tainted.values())) if tainted else ("cli_arg", f"{unit.name}({unit.params[:40]})")
        )
        flows.append(
            TaintFlow(
                flow_id=f"{unit.file}:{unit.start_line}:{unit.name}:{inv}",
                invariant=inv,
                patterns=list(patterns),
                symbol_id=unit.symbol_id,
                command_path=unit.command_path,
                function_name=unit.name,
                file=unit.file,
                start_line=unit.start_line,
                end_line=unit.end_line,
                source_kind=src_kind,
                source_expr=src_expr[:80],
                sink_kind="sanitizer_anomaly",
                sink_expr=(evidence or primary_anom)[:80],
                tainted_vars=list(tainted.keys())[:8],
                propagation_chain=propagation_edges[:8],
                anomalies=list(anomalies),
                confidence="high",
                snippet=_format_snippet(snippet_source),
            )
        )
    elif flows and anomaly_invs:
        # Ensure primary anomaly invariant is reflected when a flow has structural anomaly hits
        for fl in flows:
            if fl.anomalies and fl.invariant not in anomaly_invs and len(flows) == 1:
                fl.invariant = anomaly_invs[0]

    return flows


# ── Package, guard, help, and ranking helpers ─────────────────────────


def _discover_packages(root: Path) -> list[PackageEntry]:
    packages: list[PackageEntry] = []
    if root.is_file():
        return packages

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        dp = Path(dirpath)
        if "package.json" in filenames:
            try:
                data = json.loads((dp / "package.json").read_text(encoding="utf-8"))
            except Exception:
                data = None
            if isinstance(data, dict) and (data.get("bin") or data.get("name")):
                bins_raw = data.get("bin")
                bins: dict[str, str] = {}
                if isinstance(bins_raw, str):
                    bins[str(data.get("name") or dp.name)] = bins_raw
                elif isinstance(bins_raw, dict):
                    bins = {str(k): str(v) for k, v in bins_raw.items()}
                run_cmd: list[str] = []
                if bins:
                    first_rel = next(iter(bins.values()))
                    entry = (dp / first_rel).resolve()
                    if entry.is_file():
                        run_cmd = ["node", str(entry)]
                deps = sorted(
                    list((data.get("dependencies") or {}).keys())
                    + list((data.get("optionalDependencies") or {}).keys())
                )[:25]
                if bins or deps:
                    packages.append(
                        PackageEntry(
                            name=str(data.get("name") or dp.name),
                            version=str(data.get("version") or ""),
                            ecosystem="node",
                            root_dir=str(dp.resolve()),
                            bins=bins,
                            run_cmd=run_cmd,
                            dependencies=deps,
                        )
                    )
        if "Cargo.toml" in filenames:
            txt = (dp / "Cargo.toml").read_text(encoding="utf-8", errors="ignore")
            m_name = re.search(r'^\s*name\s*=\s*"([^"]+)"', txt, re.M)
            m_ver = re.search(r'^\s*version\s*=\s*"([^"]+)"', txt, re.M)
            pkg_name = m_name.group(1) if m_name else dp.name
            bin_names = re.findall(r'\[\[bin\]\][^[]*?name\s*=\s*"([^"]+)"', txt, re.S)
            bin_name = bin_names[0] if bin_names else pkg_name
            rel_bin = dp / "target" / "release" / bin_name
            run_cmd = [str(rel_bin.resolve())] if rel_bin.is_file() else []
            packages.append(
                PackageEntry(
                    name=pkg_name,
                    version=m_ver.group(1) if m_ver else "",
                    ecosystem="rust",
                    root_dir=str(dp.resolve()),
                    bins={bin_name: f"target/release/{bin_name}"},
                    run_cmd=run_cmd,
                )
            )
        if "go.mod" in filenames:
            txt = (dp / "go.mod").read_text(encoding="utf-8", errors="ignore")
            m_mod = re.search(r"^\s*module\s+(\S+)", txt, re.M)
            mod_name = m_mod.group(1).rsplit("/", 1)[-1] if m_mod else dp.name
            packages.append(
                PackageEntry(
                    name=mod_name,
                    ecosystem="go",
                    root_dir=str(dp.resolve()),
                )
            )
    packages.sort(
        key=lambda p: (
            0 if "cli-pkg" in Path(p.root_dir).parts else 1,
            0 if p.run_cmd else 1,
            0 if p.bins else 1,
            p.name,
        )
    )
    return packages


def _extract_guards(text: str, rel_file: str) -> list[GuardConstraint]:
    offs = _line_offsets(text)
    guards: list[GuardConstraint] = []
    checks: list[tuple[str, str, re.Pattern[str]]] = [
        (
            "https_required",
            "CLI enforces HTTPS-only URLs (must use https:// + HTTPS MITM proxy)",
            re.compile(r"""startsWith\(\s*['"]https://['"]\s*\)|URL must use HTTPS""", re.I),
        ),
        (
            "private_ip_blocked",
            "CLI rejects localhost/127.0.0.1/private IP URLs (use public-looking .test domain via proxy)",
            re.compile(
                r"""(?:must not target private|private/internal addresses|localhost\|127\\\.|isPrivateIp)""",
                re.I,
            ),
        ),
        (
            "keychain_fallback",
            "CLI attempts OS keychain/keytar with file/env fallback in headless Linux",
            re.compile(r"""keytar|keyring_store|file_keyring|Keychain unavailable""", re.I),
        ),
        (
            "proxy_support",
            "CLI/runtime reads proxy environment variables",
            re.compile(r"""HTTPS_PROXY|HTTP_PROXY|NODE_USE_ENV_PROXY|proxy_base_url"""),
        ),
    ]
    for kind, detail, pat in checks:
        m = pat.search(text)
        if m:
            guards.append(
                GuardConstraint(
                    kind=kind,
                    detail=detail,
                    file=rel_file,
                    line=_offset_to_line(offs, m.start()),
                )
            )
    return guards


def _looks_like_crash(text: str) -> bool:
    return any(marker in text for marker in _CRASH_MARKERS)


def _capture_live_help(packages: list[PackageEntry]) -> str:
    """Capture `--help` cleanly; fall back to `shutil.which(bin)` and never store crash tracebacks."""
    if not packages:
        return ""
    candidates: list[list[str]] = []
    if packages[0].run_cmd:
        candidates.append([*packages[0].run_cmd, "--help"])
    for bin_name in packages[0].bins:
        resolved = shutil.which(bin_name)
        if resolved:
            candidates.append([resolved, "--help"])

    for cmd in candidates:
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)
        except Exception:
            continue
        if proc.returncode != 0:
            continue
        out = (proc.stdout or proc.stderr or "").strip()
        if out and not _looks_like_crash(out):
            return out[:2500]
    return ""


def _tokenize_query(nl_query: str) -> set[str]:
    if not nl_query:
        return set()
    low = nl_query.lower()
    toks = set(re.findall(r"[a-z0-9_-]{3,}", low))
    expanded: set[str] = set()
    for t in toks:
        expanded.add(t)
        for part in re.split(r"[-_]+", t):
            if len(part) >= 3:
                expanded.add(part)
    return expanded


def _rank_strings(items: list[str], nl_tokens: set[str], limit: int) -> list[str]:
    wants_prediction = "prediction" in nl_tokens

    def _sc(s: str) -> tuple[float, str]:
        low = s.lower()
        score = 0.0
        for tok in nl_tokens:
            if len(tok) >= 3 and tok in low:
                score += 4.5
        for kw in _DEFI_PRIORITY_KWS:
            if kw in low:
                score += 1.5
        if "/web-dex/" in low or "/swap" in low or "/dex/" in low:
            score += 2.5
        if "/prediction/" in low and not wants_prediction:
            score -= 2.0
        if low.endswith("/quote") or low.endswith("/place-order"):
            score += 3.0
        return (-score, s)

    return sorted(set(items), key=_sc)[:limit]


def _score_flow(
    flow: TaintFlow,
    nl_tokens: set[str],
    target_invariant: str,
    caller_names: list[str] | None = None,
) -> float:
    score = 0.0
    if flow.confidence == "high":
        score += 3.0
    elif flow.confidence == "medium":
        score += 1.5
    score += 5.5 * len(flow.anomalies) + (2.5 if flow.anomalies else 0.0)
    score += 1.2 * len(flow.linked_functions)
    if flow.command_path:
        score += 0.8
    if target_invariant and flow.invariant.upper() == target_invariant.upper():
        score += 4.0
    if nl_tokens:
        hay = " ".join(
            [
                flow.function_name,
                flow.command_path,
                flow.file,
                flow.source_kind,
                flow.source_expr,
                flow.sink_kind,
                flow.sink_expr,
                " ".join(flow.anomalies),
                " ".join(flow.patterns),
                " ".join(flow.linked_functions),
                " ".join(caller_names or []),
                flow.snippet[:400],
            ]
        ).lower()
        hay_tokens = set(re.findall(r"[a-z0-9_]{3,}", hay))
        overlap = nl_tokens & hay_tokens
        score += 1.5 * len(overlap)
        for tok in nl_tokens:
            if len(tok) >= 4 and tok in hay:
                score += 1.2
    return round(score, 2)


# ── Stage 2 Read-Only Index ───────────────────────────────────────────


class WalletStaticIndex:
    """Lossless static index backing `WalletStaticProfile` and Stage 2 bounded read-only tools."""

    def __init__(
        self,
        *,
        wallet_root: Path,
        profile: WalletStaticProfile,
        units: list[_FuncUnit],
        call_graph: dict[str, list[str]],
        reverse_call_graph: dict[str, list[str]],
        endpoint_contracts: list[dict[str, Any]],
        all_cli_commands: list[str],
        all_cli_flags: list[str],
        all_flows: list[TaintFlow],
        skill_files: list[Path],
        skill_ref_files: list[Path],
        skill_docs: list[SkillDocSummary],
        spec_contradictions: list[SpecContradiction],
    ) -> None:
        self.wallet_root = wallet_root
        self.profile = profile
        self.symbols: dict[str, _FuncUnit] = {}
        self._by_short_name: dict[str, list[str]] = defaultdict(list)
        for u in units:
            sid = u.symbol_id or f"{u.file}::{u.name}"
            if sid not in self.symbols:
                self.symbols[sid] = u
                self._by_short_name[u.name].append(sid)
        self.call_graph = call_graph
        self.reverse_call_graph = reverse_call_graph
        self.endpoint_contracts = endpoint_contracts
        self.all_cli_commands = all_cli_commands
        self.all_cli_flags = all_cli_flags
        self.all_flows = all_flows
        self.skill_files = skill_files
        self.skill_ref_files = skill_ref_files
        self.skill_docs = skill_docs
        self.spec_contradictions = spec_contradictions

    def _resolve_symbol_id(self, symbol_id: str) -> str | None:
        q = symbol_id.strip()
        if not q:
            return None
        if q in self.symbols:
            return q
        if q in self._by_short_name:
            return self._by_short_name[q][0]
        # Suffix match `::name`
        for sid in self.symbols:
            if sid.endswith(f"::{q}") or sid.lower() == q.lower():
                return sid
        # Command path match
        q_low = q.lower()
        for sid, u in self.symbols.items():
            if u.command_path and u.command_path.lower() == q_low:
                return sid
        return None

    def get_wallet_map(self, nl_query: str = "", max_chars: int = 6000) -> str:
        """Render a query-ranked, bounded overview map of the wallet for Stage 2 exploration."""
        if not nl_query:
            return self.profile.to_prompt_context(max_chars=max_chars)

        nl_tokens = _tokenize_query(nl_query)
        # Re-rank endpoints, commands, and flows dynamically against nl_query
        ranked_eps: list[NetworkEndpoint] = []
        by_host: dict[str, list[str]] = defaultdict(list)
        for ec in self.endpoint_contracts:
            if ec.get("host") and ec.get("path"):
                by_host[ec["host"]].append(ec["path"])
        for ep in self.profile.endpoints:
            all_paths = list(set(ep.paths) | set(by_host.get(ep.host, [])))
            ranked_eps.append(
                ep.model_copy(update={"paths": _rank_strings(all_paths, nl_tokens, 20)})
            )

        def _flow_rank(fl: TaintFlow) -> tuple[float, int, str]:
            callers = [
                f"{self.symbols[c].name} {self.symbols[c].command_path}"
                for c in self.reverse_call_graph.get(fl.symbol_id, [])
                if c in self.symbols
            ]
            return (-_score_flow(fl, nl_tokens, "", caller_names=callers), -len(fl.anomalies), fl.flow_id)

        reranked_flows = sorted(self.all_flows, key=_flow_rank)
        dedup_flows: list[TaintFlow] = []
        seen: set[tuple[str, str, str]] = set()
        for fl in reranked_flows:
            k = (fl.function_name, Path(fl.file).name, fl.invariant)
            if k in seen:
                continue
            seen.add(k)
            dedup_flows.append(fl)
            if len(dedup_flows) >= 8:
                break

        view = self.profile.model_copy(
            update={
                "endpoints": ranked_eps,
                "cli_commands": _rank_strings(self.all_cli_commands, nl_tokens, 30),
                "cli_flags": _rank_strings(self.all_cli_flags, nl_tokens, 35),
                "taint_flows": dedup_flows,
            }
        )
        return view.to_prompt_context(max_chars=max_chars)

    def read_symbol_slice(self, symbol_id: str, depth: int = 1, max_lines: int = 120) -> str:
        """Return a cleanly formatted source slice for `symbol_id` plus up to `depth` callee hops."""
        max_lines = max(12, min(int(max_lines), 400))
        depth = max(0, min(int(depth), 2))
        root_sid = self._resolve_symbol_id(symbol_id)
        if root_sid is None:
            close = [s for s in self.symbols if symbol_id.lower() in s.lower()][:8]
            hint = f" Closest matches: {', '.join(close)}" if close else ""
            return f"Symbol not found: `{symbol_id}`.{hint}"

        flow_sids = {fl.symbol_id for fl in self.all_flows if fl.symbol_id}
        anom_sids = {fl.symbol_id for fl in self.all_flows if fl.symbol_id and fl.anomalies}

        def _callee_priority(csid: str) -> tuple[int, int, str]:
            name = csid.split("::", 1)[-1]
            tier = 0 if csid in anom_sids else (1 if csid in flow_sids else (2 if "." in name else 3))
            return (tier, 0 if len(name) >= 3 else 1, csid)

        visited: list[tuple[str, int]] = []
        seen: set[str] = {root_sid}
        queue: list[tuple[str, int]] = [(root_sid, 0)]
        while queue and len(visited) < 5:
            cur_sid, d = queue.pop(0)
            visited.append((cur_sid, d))
            if d >= depth:
                continue
            callees_sorted = sorted(self.call_graph.get(cur_sid, []), key=_callee_priority)
            for callee_sid in callees_sorted:
                if callee_sid not in seen and callee_sid in self.symbols:
                    seen.add(callee_sid)
                    queue.append((callee_sid, d + 1))

        blocks: list[str] = []
        lines_used = 0
        for idx, (sid, hop) in enumerate(visited):
            remaining = max_lines - lines_used
            if remaining < 8:
                break
            u = self.symbols[sid]
            rem_slots = max(1, len(visited) - idx)
            if idx == 0 and len(visited) > 1:
                per_budget = max(16, int(remaining * 0.55))
            else:
                per_budget = remaining if idx == len(visited) - 1 else max(10, remaining // rem_slots)
            callers = [c.split("::", 1)[-1] for c in self.reverse_call_graph.get(sid, [])[:5]]
            callees = [c.split("::", 1)[-1] for c in self.call_graph.get(sid, [])[:8]]
            cmd_tag = f" cmd=`{u.command_path}`" if u.command_path else ""
            header = (
                f"### {'[hop ' + str(hop) + '] ' if hop else ''}`{sid}` "
                f"(`{u.file}:{u.start_line}-{u.end_line}`{cmd_tag})\n"
                f"- callees: {', '.join(callees) or '(none)'} | callers: {', '.join(callers) or '(none)'}"
            )
            pretty = _pretty_print_code(u.body, max_lines=max(8, per_budget - 4))
            block = f"{header}\n```\n{pretty}\n```"
            blocks.append(block)
            lines_used += block.count("\n") + 2

        return "\n\n".join(blocks)

    def read_endpoint_contract(self, host: str, path: str) -> str:
        """Return full HTTP contract (method, body keys, response checks, symbol slice) for an endpoint."""
        h_q = host.strip().lower()
        p_q = path.strip().lower()
        matched: list[dict[str, Any]] = []
        for ec in self.endpoint_contracts:
            eh = str(ec.get("host", "")).lower()
            ep = str(ec.get("path", "")).lower()
            if h_q and h_q not in eh:
                continue
            if p_q and p_q not in ep:
                continue
            matched.append(ec)

        if not matched:
            hosts = sorted({str(ec.get("host", "")) for ec in self.endpoint_contracts if ec.get("host")})[:8]
            avail = ", ".join(hosts) or "(none)"
            return f"No endpoint contract matched host=`{host}` path=`{path}`. Available hosts: {avail}."

        out: list[str] = []
        for ec in matched[:4]:
            method = ec.get("method") or "HTTP"
            url = f"{ec.get('scheme', 'https')}://{ec.get('host', '')}{ec.get('path', '')}"
            rel_file = ec.get("file", "")
            raw_sym = ec.get("symbol_id", "")
            full_sid = f"{rel_file}::{raw_sym}" if rel_file and raw_sym and "::" not in raw_sym else raw_sym
            callers = [c.split("::", 1)[-1] for c in self.reverse_call_graph.get(full_sid, [])[:6]]
            body_keys = ", ".join(f"`{k}`" for k in ec.get("body_keys", [])) or "(unspecified)"
            resp_checks = ", ".join(f"`{c}`" for c in ec.get("response_checks", [])) or "(none)"
            callers_str = ", ".join(f"`{c}`" for c in callers) or "(none)"
            out.append(
                f"### {method} `{url}`\n"
                f"- symbol: `{full_sid or '(literal)'}` (`{rel_file}:{ec.get('line', 0)}`)\n"
                f"- request body_keys: {body_keys}\n"
                f"- response_checks: {resp_checks}\n"
                f"- callers: {callers_str}"
            )
            if full_sid and full_sid in self.symbols:
                u = self.symbols[full_sid]
                out.append(f"```\n{_pretty_print_code(u.body, max_lines=30)}\n```")
        return "\n\n".join(out)

    def read_skill_doc(self, query_or_path: str, max_chars: int = 4000) -> str:
        """Read a scoped `SKILL.md` or linked reference doc by filename/path or keyword query."""
        q = query_or_path.strip()
        all_docs = [*self.skill_files, *self.skill_ref_files]
        if not all_docs:
            return "No scoped skill documentation files discovered."

        q_low = q.lower()
        # 1. Exact path / basename / relative suffix match
        direct: Path | None = None
        for doc in all_docs:
            s = str(doc).lower()
            if s == q_low or doc.name.lower() == q_low or s.endswith(f"/{q_low}"):
                direct = doc
                break
        if direct is not None:
            txt = direct.read_text(encoding="utf-8", errors="ignore")
            header = f"# {direct}\n\n"
            body = txt[: max(200, max_chars - len(header) - 24)]
            if len(txt) > len(body):
                body += "\n... (truncated) ..."
            return header + body

        # 2. Keyword search across scoped docs & sections
        q_tokens = set(re.findall(r"[a-z0-9_-]{3,}", q_low))
        scored: list[tuple[int, Path, str]] = []
        for doc in all_docs:
            try:
                txt = doc.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            low = txt.lower()
            name_low = doc.name.lower()
            score = sum(5 for tok in q_tokens if tok in name_low) + sum(1 for tok in q_tokens if tok in low)
            if score > 0:
                scored.append((score, doc, txt))

        if not scored:
            names = ", ".join(d.name for d in all_docs[:15])
            return f"No skill doc matched `{q}`. Available scoped docs: {names}"

        scored.sort(key=lambda item: (-item[0], item[1].name))
        _, best_doc, best_txt = scored[0]
        header = f"# {best_doc}\n\n"
        body = best_txt[: max(200, max_chars - len(header) - 24)]
        if len(best_txt) > len(body):
            body += "\n... (truncated) ..."
        return header + body


# ── Public API ────────────────────────────────────────────────────────


def resolve_wallet_repo(targets_root: str | Path, vendor: str) -> Path | None:
    """Find a matching target wallet directory under ``targets_root`` for ``vendor``."""
    root = Path(targets_root).expanduser()
    if not root.is_dir():
        return None
    v = vendor.strip().lower().replace("_", "-")
    if not v:
        return None
    exact = root / v
    if exact.is_dir():
        return exact.resolve()
    candidates = sorted(p for p in root.iterdir() if p.is_dir() and not p.name.startswith("_"))
    for p in candidates:
        slug = re.sub(r"^\d+-", "", p.name.lower())
        if slug == v or v in slug or slug in v:
            return p.resolve()
    return None


def _collect_scoped_code_files(
    root: Path,
    packages: list[PackageEntry],
    matched_skills: list[Path],
    *,
    include_all_skills: bool,
) -> list[Path]:
    """Collect code files with package-scoped isolation (skip unrelated monorepo skills)."""
    if root.is_file():
        return [root]

    cli_pkg_dir = root / "cli-pkg"
    has_cli_pkg = cli_pkg_dir.is_dir() and any(
        "cli-pkg" in Path(p.root_dir).parts for p in packages
    )
    bin_entries: set[Path] = set()
    for pkg in packages:
        p_root = Path(pkg.root_dir)
        for rel_bin in pkg.bins.values():
            bin_entries.add((p_root / rel_bin).resolve())

    if has_cli_pkg and not include_all_skills:
        scan_roots = [cli_pkg_dir.resolve(), *(sf.parent.resolve() for sf in matched_skills)]
        # Deduplicate overlapping roots
        unique_roots: list[Path] = []
        for sr in sorted(set(scan_roots), key=lambda p: len(p.parts)):
            if not any(prev in sr.parents for prev in unique_roots):
                unique_roots.append(sr)
    else:
        unique_roots = [root]

    matched_skill_dirs = {sf.parent.resolve() for sf in matched_skills}
    code_files: list[Path] = []
    seen_files: set[Path] = set()
    for sr in unique_roots:
        for dirpath, dirnames, filenames in os.walk(sr):
            dp = Path(dirpath).resolve()
            # When walking full repo without cli-pkg, skip unrelated sibling skill dirs under `skills/`
            if not has_cli_pkg and not include_all_skills and matched_skill_dirs and dp.name == "skills":
                dirnames[:] = sorted(
                    d
                    for d in dirnames
                    if d not in _SKIP_DIRS
                    and any(
                        (dp / d) == msd or (dp / d) in msd.parents or msd in (dp / d).parents
                        for msd in matched_skill_dirs
                    )
                )
            else:
                dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)

            for fn in sorted(filenames):
                fp = (dp / fn).resolve()
                if fp in seen_files:
                    continue
                if fp.suffix.lower() not in _CODE_EXTS or fn.endswith(".d.ts"):
                    continue
                is_cli_pkg_file = "cli-pkg" in fp.parts or fp in bin_entries
                cap = _MAX_CLI_PKG_FILE_BYTES if is_cli_pkg_file else _MAX_FILE_BYTES
                try:
                    if fp.stat().st_size > cap:
                        continue
                except OSError:
                    continue
                seen_files.add(fp)
                code_files.append(fp)
    return code_files


def build_wallet_index(
    wallet_path: str | Path,
    *,
    nl_query: str = "",
    invariant: str = "",
    max_flows: int = 8,
    capture_help: bool = False,
    include_all_skills: bool = False,
) -> WalletStaticIndex:
    """Build the lossless `WalletStaticIndex` and query-ranked `WalletStaticProfile`."""
    root = Path(wallet_path).expanduser().resolve()
    if not root.exists():
        raise FileNotFoundError(f"Wallet path does not exist: {root}")

    packages = _discover_packages(root)
    matched_skills, ref_files = discover_scoped_skills(
        root, packages, include_all=include_all_skills
    )
    skill_docs = parse_skill_docs(matched_skills, ref_files)
    code_files = _collect_scoped_code_files(
        root, packages, matched_skills, include_all_skills=include_all_skills
    )

    js_files = [fp for fp in code_files if fp.suffix.lower() in _JS_EXTS]
    ast_by_abs = _run_js_ast_index(js_files)

    host_paths: dict[str, set[str]] = defaultdict(set)
    host_schemes: dict[str, str] = {}
    host_samples: dict[str, str] = {}
    host_files: dict[str, set[str]] = defaultdict(set)
    standalone_paths: set[str] = set()
    endpoint_contracts: list[dict[str, Any]] = []
    endpoint_by_file_sym: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)

    env_map: dict[str, EnvVarRef] = {}
    local_state: list[LocalStateRef] = []
    guards: list[GuardConstraint] = []
    hardcoded_base_urls: list[tuple[dict[str, Any], str]] = []
    cli_commands: set[str] = set()
    cli_flags: set[str] = set()

    all_units: list[_FuncUnit] = []
    all_flows: list[TaintFlow] = []
    flows_by_file_sym: dict[tuple[str, str], list[TaintFlow]] = defaultdict(list)
    flows_by_name: dict[str, list[TaintFlow]] = defaultdict(list)

    base_for_rel = root.parent if root.is_file() else root
    for fp in code_files:
        try:
            text = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        abs_str = str(fp.resolve())
        rel = str(fp.relative_to(base_for_rel))
        ext = fp.suffix.lower()
        offs = _line_offsets(text)
        ast_data = ast_by_abs.get(abs_str)

        if ast_data is not None:
            # 1. Lossless AST endpoints & base_urls
            for bu in ast_data.get("base_urls", []):
                if not bu.get("isWs") and bu.get("hardcoded"):
                    hardcoded_base_urls.append((bu, rel))
            for ep in ast_data.get("endpoints", []):
                h = str(ep.get("host") or "").lower()
                p = str(ep.get("path") or "")
                scheme = str(ep.get("scheme") or "https").lower()
                if h and (h in _NOISE_HOSTS or any(h.endswith(suf) for suf in _NOISE_HOST_SUFFIXES)):
                    continue
                rec = {**ep, "host": h, "scheme": scheme, "path": p, "file": rel}
                endpoint_contracts.append(rec)
                if ep.get("symbol_id"):
                    endpoint_by_file_sym[(rel, str(ep["symbol_id"]))].append(rec)
                if h:
                    host_schemes.setdefault(h, scheme)
                    host_samples.setdefault(h, f"{scheme}://{h}{p}")
                    host_files[h].add(rel)
                    if p and len(p) > 1:
                        host_paths[h].add(p)
                elif p and len(p) > 1:
                    standalone_paths.add(p)

            # 2. AST env vars with KDF / WebSocket context
            for eu in ast_data.get("env_usages", []):
                name = str(eu.get("name") or "")
                if not name or name in ("NODE_ENV", "NO_COLOR", "PATH", "TERM", "CI"):
                    continue
                cat, note = _categorize_env(
                    name,
                    in_kdf=bool(eu.get("in_kdf")),
                    is_ws_only=bool(eu.get("is_ws_only")),
                )
                prev = env_map.get(name)
                upgrade = (
                    prev is None
                    or (prev.category == "general" and cat != "general")
                    or cat in ("crypto_seed", "ws_url_override")
                )
                if upgrade:
                    env_map[name] = EnvVarRef(
                        name=name,
                        category=cat,
                        file=rel,
                        line=int(eu.get("line") or 0),
                        note=note,
                    )

            # 3. AST local state (`.baw`, `.baw/session.json`, etc.)
            for st in ast_data.get("local_state", []):
                hint = str(st.get("path_hint") or "").strip()
                if hint:
                    local_state.append(
                        LocalStateRef(
                            path_hint=hint,
                            kind=_categorize_state(hint),
                            file=rel,
                            line=int(st.get("line") or 0),
                        )
                    )

            # 4. AST CLI commands & flags
            for c in ast_data.get("cli_commands", []):
                if c:
                    cli_commands.add(str(c).strip())
            for flg in ast_data.get("cli_flags", []):
                if flg:
                    cli_flags.add(str(flg).strip())

            # 5. AST symbols with `help_ranges` masked before trigger scanning
            help_ranges = ast_data.get("help_ranges") or []
            file_units: list[_FuncUnit] = []
            for sym in ast_data.get("symbols", []):
                s_off = int(sym.get("start_offset") or 0)
                e_off = int(sym.get("end_offset") or s_off)
                if e_off <= s_off:
                    continue
                body = text[s_off : min(e_off, s_off + _MAX_FUNC_CHARS)]
                name = str(sym.get("name") or "")
                if not name:
                    continue
                scan_body = _mask_help_and_comments(
                    body, base_offset=s_off, help_ranges=help_ranges, lang="js"
                )
                file_units.append(
                    _FuncUnit(
                        name=name,
                        params=str(sym.get("params") or ""),
                        body=body,
                        scan_body=scan_body,
                        file=rel,
                        abs_path=abs_str,
                        start_line=int(sym.get("start_line") or 1),
                        end_line=int(sym.get("end_line") or 1),
                        start_offset=s_off,
                        end_offset=e_off,
                        lang="js",
                        symbol_id=f"{rel}::{name}",
                        command_path=str(sym.get("command_path") or ""),
                        callees=[str(c) for c in sym.get("callees") or []],
                        calls_kdf=bool(sym.get("calls_kdf")),
                    )
                )
        else:
            # Regex fallback for Rust, Python, Go, or when Node is unavailable
            for m in _URL_RE.finditer(text):
                full_url, host, path = m.group(1), m.group(2).lower(), m.group(3) or ""
                if host in _NOISE_HOSTS or any(host.endswith(suf) for suf in _NOISE_HOST_SUFFIXES):
                    continue
                scheme = "https" if full_url.startswith("https://") else "http"
                host_schemes.setdefault(host, scheme)
                host_samples.setdefault(host, full_url)
                host_files[host].add(rel)
                if path and len(path) > 1:
                    host_paths[host].add(path)
                endpoint_contracts.append(
                    {
                        "host": host,
                        "scheme": scheme,
                        "path": path,
                        "method": "",
                        "symbol_id": "",
                        "body_keys": [],
                        "response_checks": [],
                        "file": rel,
                        "line": _offset_to_line(offs, m.start()),
                    }
                )
            for m in _API_PATH_RE.finditer(text):
                p = m.group(1)
                if len(p) <= 100 and not p.endswith((".js", ".ts", ".css", ".png", ".svg")):
                    standalone_paths.add(p)
            for m in _ENV_RE.finditer(text):
                name = next((g for g in m.groups() if g), "")
                if not name or name in env_map or name in ("NODE_ENV", "NO_COLOR", "PATH", "TERM", "CI"):
                    continue
                cat, note = _categorize_env(name)
                env_map[name] = EnvVarRef(
                    name=name,
                    category=cat,
                    file=rel,
                    line=_offset_to_line(offs, m.start()),
                    note=note,
                )
            for m in _LOCAL_STATE_RE.finditer(text):
                parts = [g for g in m.groups() if g]
                hint = "/".join(parts) if parts else m.group(0).strip("'\"")
                if hint:
                    local_state.append(
                        LocalStateRef(
                            path_hint=hint,
                            kind=_categorize_state(hint),
                            file=rel,
                            line=_offset_to_line(offs, m.start()),
                        )
                    )
            for m in _CLI_CMD_RE.finditer(text):
                cmd = (m.group(1) or m.group(2) or "").strip()
                if cmd:
                    cli_commands.add(cmd)
            for m in _CLI_FLAG_RE.finditer(text):
                if m.group(1):
                    cli_flags.add(m.group(1).strip())
                elif m.group(2) or m.group(3):
                    flag_name = (m.group(2) or m.group(3) or "").replace("_", "-")
                    if flag_name:
                        cli_flags.add(f"--{flag_name}")
            file_units = _extract_functions_regex(text, rel, abs_str, ext)

        guards.extend(_extract_guards(text, rel))

        all_units.extend(file_units)
        for u in file_units:
            for fl in _analyze_function_taint(u):
                all_flows.append(fl)
                flows_by_file_sym[(u.file, u.name)].append(fl)
                flows_by_name[u.name].append(fl)

    # Emit MITM proxy guard when REST base URL is hardcoded and no REST `url_override` exists
    has_rest_url_override = any(ev.category == "url_override" for ev in env_map.values())
    if hardcoded_base_urls and not has_rest_url_override:
        seen_hosts: set[str] = set()
        for bu, rel in hardcoded_base_urls:
            h = str(bu.get("host") or "").lower()
            if not h or h in seen_hosts or h in _NOISE_HOSTS:
                continue
            seen_hosts.add(h)
            guards.append(
                GuardConstraint(
                    kind="hardcoded_base_url_requires_mitm_proxy",
                    detail=(
                        f"REST base URL `{bu.get('url')}` is hardcoded in `{bu.get('symbol_id')}` "
                        f"with no REST env override (requires HTTPS MITM proxy + NODE_EXTRA_CA_CERTS)"
                    ),
                    file=rel,
                    line=int(bu.get("line") or 0),
                )
            )

    # File-scoped 1–2 hop AST call-graph & flow linking
    unit_by_file_name: dict[tuple[str, str], _FuncUnit] = {}
    unit_by_long_name: dict[str, _FuncUnit] = {}
    for u in all_units:
        unit_by_file_name.setdefault((u.file, u.name), u)
        if len(u.name) >= 4:
            unit_by_long_name.setdefault(u.name, u)

    call_graph: dict[str, list[str]] = defaultdict(list)
    reverse_call_graph: dict[str, list[str]] = defaultdict(list)
    for u in all_units:
        raw_callees = u.callees or [
            c for c in _CALL_RE.findall(u.scan_body) if c != u.name and c not in _JS_KEYWORDS
        ]
        for cname in raw_callees:
            target = unit_by_file_name.get((u.file, cname))
            if target is None and len(cname) >= 4:
                target = unit_by_long_name.get(cname)
            if target is not None and target.symbol_id != u.symbol_id:
                if target.symbol_id not in call_graph[u.symbol_id]:
                    call_graph[u.symbol_id].append(target.symbol_id)
                if u.symbol_id not in reverse_call_graph[target.symbol_id]:
                    reverse_call_graph[target.symbol_id].append(u.symbol_id)

    unit_by_sid = {u.symbol_id: u for u in all_units}
    for fl in all_flows:
        u = unit_by_sid.get(fl.symbol_id) or unit_by_file_name.get((fl.file, fl.function_name))
        if u is None:
            continue
        direct_callees = u.callees or [
            c for c in _CALL_RE.findall(u.scan_body) if c != u.name and c not in _JS_KEYWORDS
        ]
        linked: list[str] = []
        seen_links: set[str] = set()

        def _describe_callee(file_rel: str, cname: str) -> str | None:
            cflows = flows_by_file_sym.get((file_rel, cname))
            if not cflows and len(cname) >= 4:
                cflows = flows_by_name.get(cname)
            eps = endpoint_by_file_sym.get((file_rel, cname))
            if cflows:
                cf = cflows[0]
                if cf.anomalies:
                    return f"{cname} (anomalies={','.join(cf.anomalies[:2])})"
                return f"{cname} ({cf.invariant}:{cf.sink_kind})"
            if eps:
                ep0 = eps[0]
                return f"{cname} ({ep0.get('method') or 'HTTP'} {ep0.get('path')})"
            return None

        for c1 in direct_callees:
            desc1 = _describe_callee(u.file, c1)
            if desc1 and c1 not in seen_links:
                seen_links.add(c1)
                linked.append(desc1)
            # 2-hop expansion within file
            u1 = unit_by_file_name.get((u.file, c1))
            if u1 is not None:
                for c2 in u1.callees:
                    if c2 == u.name or c2 == c1:
                        continue
                    desc2 = _describe_callee(u1.file, c2)
                    hop2_key = f"{c1}->{c2}"
                    if desc2 and hop2_key not in seen_links:
                        seen_links.add(hop2_key)
                        linked.append(f"{c1}->{desc2}")

        if linked:
            fl.linked_functions = linked[:6]
            if fl.confidence == "medium":
                fl.confidence = "high"

    # Build Spec-vs-Code contradictions from scoped skill docs + flows + symbols
    spec_contradictions = detect_spec_contradictions(skill_docs, all_flows, all_units)

    # Assemble & rank endpoints
    nl_tokens = _tokenize_query(nl_query)
    endpoints: list[NetworkEndpoint] = []
    for host in sorted(host_schemes):
        ranked_paths = _rank_strings(list(host_paths.get(host, set())), nl_tokens, 40)
        endpoints.append(
            NetworkEndpoint(
                host=host,
                scheme=host_schemes[host],
                paths=ranked_paths,
                sample_url=host_samples.get(host, ""),
                files=sorted(host_files[host])[:5],
            )
        )
    if standalone_paths:
        if len(endpoints) == 1:
            merged = _rank_strings(list(set(endpoints[0].paths) | standalone_paths), nl_tokens, 40)
            endpoints[0].paths = merged
        elif endpoints:
            rpc_skip = ("solana.com", "llamarpc", "publicnode", "cloudflare-eth", "polygon-rpc")
            vendor_kws = (
                "zerion", "binance", "okx", "gmgn", "moonpay", "bgwapi", "bitget",
                "metamask", "phantom", "coinbase", "crossmint", "circle", "cobo", "trustwallet",
            )
            non_rpc = [ep for ep in endpoints if not any(r in ep.host for r in rpc_skip)]
            pool = non_rpc or endpoints
            primary = next(
                (ep for ep in pool if any(k in ep.host for k in vendor_kws)),
                next((ep for ep in pool if "api" in ep.host), pool[0]),
            )
            primary.paths = _rank_strings(list(set(primary.paths) | standalone_paths), nl_tokens, 40)
        else:
            endpoints.append(
                NetworkEndpoint(
                    host="(relative-api-paths)",
                    scheme="https",
                    paths=_rank_strings(list(standalone_paths), nl_tokens, 40),
                )
            )
    endpoints.sort(key=lambda ep: (-len(ep.paths), ep.host))

    # Score & rank taint flows (using reverse call-graph so helper flows inherit query relevance)
    for fl in all_flows:
        caller_sids = reverse_call_graph.get(fl.symbol_id, [])
        caller_names = [
            f"{unit_by_sid[c].name} {unit_by_sid[c].command_path}"
            for c in caller_sids
            if c in unit_by_sid
        ]
        fl.relevance_score = _score_flow(fl, nl_tokens, invariant, caller_names=caller_names)
    all_flows.sort(
        key=lambda f: (
            -f.relevance_score,
            0 if "cli-pkg" in f.file else 1,
            0 if f.confidence == "high" else 1,
            -len(f.anomalies),
            f.flow_id,
        )
    )

    dedup_flows: list[TaintFlow] = []
    seen_f: set[tuple[str, str, str]] = set()
    for fl in all_flows:
        k = (fl.function_name, Path(fl.file).name, fl.invariant)
        if k in seen_f:
            continue
        seen_f.add(k)
        dedup_flows.append(fl)
        if len(dedup_flows) >= max_flows:
            break

    help_excerpt = _capture_live_help(packages) if capture_help else ""

    # Deduplicate local_state, preferring qualified paths (`.baw/session.json`) over bare names
    def _state_rank(st: LocalStateRef) -> tuple[int, int, str]:
        tier = 0 if "/" in st.path_hint else (1 if st.path_hint.startswith(".") else 2)
        return (tier, st.line, st.path_hint)

    local_state.sort(key=_state_rank)
    dedup_state: list[LocalStateRef] = []
    seen_state: set[tuple[str, str]] = set()
    for st in local_state:
        k = (st.kind, st.path_hint)
        if k not in seen_state:
            seen_state.add(k)
            dedup_state.append(st)

    all_cmds_sorted = sorted(cli_commands)
    all_flags_sorted = sorted(cli_flags)

    profile = WalletStaticProfile(
        wallet_path=str(root),
        packages=packages,
        skill_files=[str(p) for p in matched_skills],
        skill_ref_files=[str(p) for p in ref_files],
        skill_docs=skill_docs,
        spec_contradictions=spec_contradictions,
        cli_commands=_rank_strings(all_cmds_sorted, nl_tokens, 60),
        cli_flags=_rank_strings(all_flags_sorted, nl_tokens, 80),
        cli_help_excerpt=help_excerpt,
        endpoints=endpoints[:15],
        env_vars=sorted(env_map.values(), key=lambda e: (e.category, e.name)),
        local_state=dedup_state[:25],
        guards=guards[:20],
        taint_flows=dedup_flows,
        files_scanned=len(code_files),
        functions_analyzed=len(all_units),
    )

    return WalletStaticIndex(
        wallet_root=root,
        profile=profile,
        units=all_units,
        call_graph=dict(call_graph),
        reverse_call_graph=dict(reverse_call_graph),
        endpoint_contracts=endpoint_contracts,
        all_cli_commands=all_cmds_sorted,
        all_cli_flags=all_flags_sorted,
        all_flows=all_flows,
        skill_files=matched_skills,
        skill_ref_files=ref_files,
        skill_docs=skill_docs,
        spec_contradictions=spec_contradictions,
    )


def analyze_wallet(
    wallet_path: str | Path,
    *,
    nl_query: str = "",
    invariant: str = "",
    max_flows: int = 8,
    capture_help: bool = False,
    include_all_skills: bool = False,
) -> WalletStaticProfile:
    """Run static AST surface extraction, skill-graph contradiction detection, and taint analysis."""
    return build_wallet_index(
        wallet_path,
        nl_query=nl_query,
        invariant=invariant,
        max_flows=max_flows,
        capture_help=capture_help,
        include_all_skills=include_all_skills,
    ).profile
