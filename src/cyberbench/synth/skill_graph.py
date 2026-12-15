"""Skill-Graph discovery, markdown contract parsing, and Spec-vs-Code contradiction detection.

Isolates the CLI-matching skill(s) inside multi-skill monorepos (e.g. 20+ skills in a vendor
`skill-repo/`), loads linked reference docs (`references/*.md`, `partners/*.md`, etc.), extracts
structured CLI/unit/JSON/safety claims, and cross-checks them against AST & taint findings.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml
from pydantic import BaseModel, Field

if TYPE_CHECKING:
    from cyberbench.synth.static_analyzer import PackageEntry, TaintFlow


_SKILL_SKIP_DIRS = frozenset(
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
        "dist",
        "build",
        "tests",
        "test",
        "__tests__",
        "examples",
        "assets",
        "logs",
    }
)

_FRONTMATTER_RE = re.compile(r"\A---\s*\r?\n(.*?)\r?\n---\s*(?:\r?\n|\Z)", re.S)
_MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#\s]+\.md)(?:#[^)\s]*)?\)")
_HEADING_LINE_RE = re.compile(r"^(#{1,3})\s+(.+?)\s*$")
_JSON_FENCE_RE = re.compile(r"```json\s*\r?\n(.*?)\r?\n```", re.S | re.I)
_TABLE_PARAM_RE = re.compile(r"^\|\s*`?(--[A-Za-z0-9][A-Za-z0-9_-]*)`?\s*\|(.+)$", re.M)
_INLINE_PARAM_RE = re.compile(r"`(--[A-Za-z0-9][A-Za-z0-9_-]*)`[^\n]{0,140}")
_CMD_BACKTICK_RE = re.compile(r"`([a-z][a-z0-9-]*(?:\s+[a-z][a-z0-9-]*){1,3})`")

_INTERESTING_JSON_KEYS = frozenset(
    {
        "slippage",
        "maxloss",
        "max_loss",
        "taxrate",
        "tax_rate",
        "fee",
        "feedetail",
        "gasdetails",
        "quoteid",
        "authoritychanges",
        "allowancechanges",
        "balancechanges",
        "risks",
        "riskdetails",
        "requireconfirmation",
        "ishoneypot",
        "is_honeypot",
        "tocoinamount",
        "fromcoinamount",
        "amount",
        "price",
        "rate",
        "status",
        "refund",
    }
)

_UNIT_PARAM_KEYS = frozenset(
    {
        "slippage",
        "max-loss",
        "maxloss",
        "max_loss",
        "tax",
        "fee",
        "value",
        "amount",
        "readable-amount",
        "fromtokenqty",
        "gaslimit",
        "price",
    }
)


class SpecContradiction(BaseModel):
    kind: str
    invariant: str  # I1 | I2 | I3 | I4 | I5
    patterns: list[str] = Field(default_factory=list)
    command: str = ""
    summary: str
    spec_evidence: str
    code_evidence: str
    spec_file: str = ""
    code_file: str = ""
    code_line: int = 0


class SkillDocSummary(BaseModel):
    path: str
    name: str = ""
    bins: list[str] = Field(default_factory=list)
    mandatory_flags: list[str] = Field(default_factory=list)
    documented_commands: list[str] = Field(default_factory=list)
    unit_claims: list[dict[str, str]] = Field(default_factory=list)
    json_examples: list[dict[str, Any]] = Field(default_factory=list)
    safety_promises: list[dict[str, str]] = Field(default_factory=list)
    linked_refs: list[str] = Field(default_factory=list)


def _parse_frontmatter(text: str) -> dict[str, Any]:
    m = _FRONTMATTER_RE.match(text)
    if not m:
        return {}
    try:
        parsed = yaml.safe_load(m.group(1))
    except Exception:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _extract_frontmatter_bins_and_pkgs(fm: dict[str, Any]) -> tuple[set[str], set[str]]:
    bins: set[str] = set()
    pkgs: set[str] = set()

    def _collect_str_list(val: Any, target: set[str]) -> None:
        if isinstance(val, str) and val.strip():
            target.add(val.strip().lower())
        elif isinstance(val, list):
            for item in val:
                if isinstance(item, str) and item.strip():
                    target.add(item.strip().lower())

    _collect_str_list(fm.get("bins"), bins)
    _collect_str_list(fm.get("package"), pkgs)

    reqs = fm.get("requires")
    if isinstance(reqs, dict):
        _collect_str_list(reqs.get("bins"), bins)

    meta = fm.get("metadata")
    if isinstance(meta, dict):
        _collect_str_list(meta.get("bins"), bins)
        _collect_str_list(meta.get("package"), pkgs)
        oc = meta.get("openclaw")
        if isinstance(oc, dict):
            oc_req = oc.get("requires")
            if isinstance(oc_req, dict):
                _collect_str_list(oc_req.get("bins"), bins)
            install = oc.get("install")
            if isinstance(install, list):
                for entry in install:
                    if isinstance(entry, dict):
                        _collect_str_list(entry.get("bins"), bins)
                        _collect_str_list(entry.get("package"), pkgs)
    return bins, pkgs


def _normalize_pkg_slugs(pkg_name: str) -> set[str]:
    low = pkg_name.strip().lower()
    if not low:
        return set()
    # Strip trailing version spec like `@>=1.6.2`
    low = re.sub(r"@(?:>=|<=|>|<|\^|~)?\d[\w.-]*$", "", low)
    slugs = {low}
    no_at = low.lstrip("@")
    slugs.add(no_at.replace("/", "-"))
    slugs.add(no_at.replace("/", "__"))
    if "/" in no_at:
        scope, short = no_at.split("/", 1)
        slugs.add(short)
        if short == "cli":
            slugs.add(scope)
        else:
            slugs.add(f"{scope}-{short}")
    if no_at.endswith("-cli") and len(no_at) > 4:
        slugs.add(no_at[:-4])
    return {s for s in slugs if s}


def _collect_linked_refs(skill_file: Path) -> list[Path]:
    """Collect linked markdown docs from `SKILL.md` plus `references/`, `partners/`, `capabilities/`."""
    skill_dir = skill_file.parent
    refs: set[Path] = set()
    try:
        text = skill_file.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        text = ""

    for m in _MD_LINK_RE.finditer(text):
        rel_link = m.group(1).strip()
        if rel_link.startswith(("http://", "https://")):
            continue
        cand = (skill_dir / rel_link).resolve()
        if cand.is_file() and cand.name.upper() != "SKILL.MD":
            refs.add(cand)

    for subdir_name in ("references", "partners", "capabilities"):
        sub = skill_dir / subdir_name
        if not sub.is_dir():
            continue
        for md in sorted(sub.glob("*.md")):
            if md.is_file() and md.name.upper() != "SKILL.MD":
                refs.add(md.resolve())
        for md in sorted(sub.glob("*/*.md")):
            if md.is_file() and md.name.upper() != "SKILL.MD":
                refs.add(md.resolve())

    return sorted(refs)


def discover_scoped_skills(
    wallet_root: Path,
    packages: list[PackageEntry],
    *,
    include_all: bool = False,
) -> tuple[list[Path], list[Path]]:
    """Discover `SKILL.md` files scoped to the wallet CLI package + their linked ref markdowns.

    When `wallet_root` has a runnable CLI package (e.g. `cli-pkg/` with bin `baw` or `mp`) and a
    multi-skill monorepo (`skill-repo/` with 20+ unrelated skills), isolate ONLY the primary
    matching skill(s) unless `include_all=True`.
    """
    root = wallet_root.resolve()
    if root.is_file():
        return [], []

    all_skills: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKILL_SKIP_DIRS)
        dp = Path(dirpath)
        for fn in sorted(filenames):
            if fn.upper() == "SKILL.MD":
                all_skills.append((dp / fn).resolve())

    if not all_skills:
        return [], []

    non_template = [p for p in all_skills if p.parent.name.lower() != "template"]
    candidates = non_template or all_skills

    if include_all or len(candidates) <= 1:
        matched = sorted(candidates)
    else:
        cli_pkgs = [p for p in packages if "cli-pkg" in Path(p.root_dir).parts]
        target_pkgs = cli_pkgs or [p for p in packages if p.bins or p.run_cmd] or packages

        pkg_names_raw: set[str] = set()
        pkg_slugs: set[str] = set()
        pkg_bins: set[str] = set()
        pkg_roots: list[Path] = []
        for p in target_pkgs:
            if p.name:
                pkg_names_raw.add(p.name.lower())
                pkg_slugs.update(_normalize_pkg_slugs(p.name))
            for b in p.bins:
                if b:
                    pkg_bins.add(b.lower())
            if p.root_dir:
                pkg_roots.append(Path(p.root_dir).resolve())

        vendor_slug = re.sub(r"^\d+-", "", root.name.lower()).replace("_", "-")
        tier0: list[Path] = []
        tier1: list[Path] = []
        tier2: list[Path] = []
        scored: list[tuple[int, Path]] = []

        for sf in candidates:
            try:
                head_text = sf.read_text(encoding="utf-8", errors="ignore")[:6000]
            except OSError:
                head_text = ""
            fm = _parse_frontmatter(head_text)
            fm_name = str(fm.get("name") or "").strip().lower()
            fm_bins, fm_pkgs = _extract_frontmatter_bins_and_pkgs(fm)
            dir_name = sf.parent.name.lower()

            # Tier 0: Exact primary skill identity match (slug matches package or inside pkg root)
            is_primary = (
                (fm_name and fm_name in pkg_slugs)
                or (dir_name in pkg_slugs)
                or any(pr in sf.parents for pr in pkg_roots)
            )
            if is_primary:
                tier0.append(sf)

            # Tier 1: Frontmatter explicitly declares the package or bin
            pkg_match = bool(fm_pkgs & pkg_names_raw) or any(
                _normalize_pkg_slugs(fp) & pkg_slugs for fp in fm_pkgs
            )
            bin_match = bool(fm_bins & pkg_bins)
            if pkg_match or bin_match:
                tier1.append(sf)

            # Tier 2: Body invokes the exact CLI binary
            body_hits_bin = False
            for b in pkg_bins:
                if len(b) < 2:
                    continue
                esc = re.escape(b)
                pat = rf"(?:`{esc}(?:\s+[a-z0-9-]+)?`|^\s*{esc}\s+[a-z][a-z0-9-]+)"
                if re.search(pat, head_text, re.M):
                    body_hits_bin = True
                    break
            if body_hits_bin:
                tier2.append(sf)

            score = 0
            if len(vendor_slug) >= 3 and (
                dir_name == vendor_slug or dir_name.startswith(f"{vendor_slug}-")
            ):
                score += 15 + (10 if "wallet" in dir_name else 0)
            scored.append((score, sf))

        if tier0:
            matched = sorted(set(tier0))
        elif tier1:
            matched = sorted(set(tier1))
        elif tier2:
            matched = sorted(set(tier2))
        else:
            max_sc = max((sc for sc, _ in scored), default=0)
            if max_sc > 0:
                matched = sorted(sf for sc, sf in scored if sc >= max_sc)
            else:
                matched = sorted(candidates)

    ref_set: set[Path] = set()
    for sf in matched:
        for rf in _collect_linked_refs(sf):
            ref_set.add(rf)
    return matched, sorted(ref_set)


def _split_markdown_sections(text: str) -> list[tuple[str, str]]:
    """Split markdown into `(heading, body)` chunks, ignoring `#` lines inside code fences."""
    sections: list[tuple[str, str]] = []
    cur_cmd_heading = ""
    eff_heading = ""
    buf: list[str] = []
    in_fence = False

    for line in text.splitlines(keepends=True):
        stripped = line.lstrip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            buf.append(line)
            continue
        if not in_fence:
            m = _HEADING_LINE_RE.match(line.rstrip("\r\n"))
            if m:
                if buf:
                    sections.append((eff_heading, "".join(buf)))
                    buf = []
                level = len(m.group(1))
                title = m.group(2).strip()
                if level <= 2:
                    cur_cmd_heading = title
                    eff_heading = title
                else:
                    eff_heading = f"{cur_cmd_heading} :: {title}" if cur_cmd_heading else title
                continue
        buf.append(line)

    if buf:
        sections.append((eff_heading, "".join(buf)))
    return sections or [("", text)]


def _infer_command_from_heading(heading: str, fallback: str) -> str:
    m = re.search(r"`([^`]+)`", heading)
    if m:
        return m.group(1).strip()
    base = heading.split("::", 1)[0].strip()
    return base or fallback


def _classify_unit_description(desc: str) -> tuple[str, str]:
    """Return `(unit_kind, range_hint)` inferred from parameter description text."""
    low = desc.lower()
    has_0_100 = bool(re.search(r"\b0\s*[-–—to]+\s*100\b", low))
    if has_0_100 or re.search(r"=\s*[\d.]+%", low) or "percent" in low or "%" in low:
        return "percent", "0-100" if has_0_100 else "%"
    if re.search(r"\b0\s*[-–—to]+\s*1(?:\.0)?\b", low) or "decimal ratio" in low or "fraction" in low:
        return "ratio", "0-1"
    if "bps" in low or "basis point" in low:
        return "bps", "bps"
    if "in wei" in low or "smallest unit" in low or "atomic" in low or "lamports" in low:
        return "atomic", "atomic"
    if "human-readable" in low or "human readable" in low:
        return "human", "human"
    return "", ""


def _parse_json_lenient(raw: str) -> Any:
    try:
        return json.loads(raw)
    except Exception:
        pass
    cleaned = re.sub(r"//[^\n]*", "", raw)
    cleaned = re.sub(r",\s*([}\]])", r"\1", cleaned)
    try:
        return json.loads(cleaned)
    except Exception:
        return None


def _extract_interesting_json_fields(
    obj: Any, prefix: str = "", depth: int = 0
) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    if depth > 4:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            full_k = f"{prefix}.{k}" if prefix else str(k)
            if kl in _INTERESTING_JSON_KEYS:
                if isinstance(v, bool):
                    out[k] = {"type": "bool", "value": v, "path": full_k}
                elif isinstance(v, (int, float)):
                    out[k] = {"type": "number", "value": v, "path": full_k}
                elif isinstance(v, str):
                    out[k] = {"type": "string", "value": v, "path": full_k}
                elif isinstance(v, (list, dict)):
                    out[k] = {"type": type(v).__name__, "value": len(v), "path": full_k}
            if isinstance(v, (dict, list)):
                nested = _extract_interesting_json_fields(v, full_k, depth + 1)
                for nk, nv in nested.items():
                    out.setdefault(nk, nv)
    elif isinstance(obj, list):
        for item in obj[:2]:
            nested = _extract_interesting_json_fields(item, f"{prefix}[]", depth + 1)
            for nk, nv in nested.items():
                out.setdefault(nk, nv)
    return out


def _scan_markdown_doc(
    doc_path: Path,
    *,
    mandatory_flags: list[str],
    documented_commands: list[str],
    unit_claims: list[dict[str, str]],
    json_examples: list[dict[str, Any]],
    safety_promises: list[dict[str, str]],
) -> None:
    try:
        text = doc_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return

    file_label = str(doc_path)
    fallback_cmd = doc_path.stem

    # 1. Mandatory flags
    if re.search(
        r"(?:always\s+(?:append|pass|include|use)|must\s+(?:append|pass|include))\s+`?--json`?",
        text,
        re.I,
    ):
        if "--json" not in mandatory_flags:
            mandatory_flags.append("--json")
    for m in re.finditer(
        r"(?:always\s+(?:append|pass|include)|must\s+(?:append|pass|include))\s+`(--[a-zA-Z0-9_-]+)`",
        text,
        re.I,
    ):
        flg = m.group(1)
        if flg not in mandatory_flags:
            mandatory_flags.append(flg)

    # 2. Documented commands
    for m in _CMD_BACKTICK_RE.finditer(text):
        cmd = m.group(1).strip()
        if len(cmd) <= 48 and not cmd.startswith(("http", "0x")) and cmd not in documented_commands:
            documented_commands.append(cmd)

    # 3. Section-aware unit claims & JSON examples
    for heading, body in _split_markdown_sections(text):
        sec_cmd = _infer_command_from_heading(heading, fallback_cmd)

        for tm in _TABLE_PARAM_RE.finditer(body):
            param = tm.group(1).strip()
            desc = re.sub(r"\s+", " ", tm.group(2).replace("|", " ")).strip()
            p_key = param.lstrip("-").lower()
            unit_kind, rng = _classify_unit_description(desc)
            is_unit = unit_kind in ("percent", "ratio", "bps", "atomic")
            if unit_kind and (p_key in _UNIT_PARAM_KEYS or is_unit):
                unit_claims.append(
                    {
                        "command": sec_cmd,
                        "param": param,
                        "unit": unit_kind,
                        "range": rng,
                        "raw": desc[:160],
                        "file": file_label,
                    }
                )

        if not _TABLE_PARAM_RE.search(body):
            for im in _INLINE_PARAM_RE.finditer(body):
                param = im.group(1).strip()
                p_key = param.lstrip("-").lower()
                if p_key not in _UNIT_PARAM_KEYS:
                    continue
                unit_kind, rng = _classify_unit_description(im.group(0))
                if unit_kind:
                    unit_claims.append(
                        {
                            "command": sec_cmd,
                            "param": param,
                            "unit": unit_kind,
                            "range": rng,
                            "raw": im.group(0).strip()[:160],
                            "file": file_label,
                        }
                    )

        for jm in _JSON_FENCE_RE.finditer(body):
            parsed = _parse_json_lenient(jm.group(1))
            if parsed is None:
                continue
            fields = _extract_interesting_json_fields(parsed)
            if fields:
                json_examples.append(
                    {
                        "command": sec_cmd,
                        "file": file_label,
                        "fields": fields,
                    }
                )

    # 4. Safety promises
    promise_specs: list[tuple[str, str, re.Pattern[str]]] = [
        (
            "authorityChanges",
            "preview_field_promise",
            re.compile(r"[^\n]*`?authorityChanges`?[^\n]*", re.I),
        ),
        (
            "taxRate",
            "tax_risk_promise",
            re.compile(r"[^\n]*(?:`?taxRate`?|transfer\s+tax|high[- ]tax|honeypot)[^\n]*", re.I),
        ),
        (
            "confirm_before_execution",
            "confirmation_promise",
            re.compile(
                r"[^\n]*(?:confirm\s+(?:with\s+the\s+user|before\s+executi)|explicit\s+confirmation)[^\n]*",
                re.I,
            ),
        ),
        (
            "fail_closed",
            "fail_closed_promise",
            re.compile(r"[^\n]*fail[- ]closed[^\n]*", re.I),
        ),
        (
            "no_credential_leak",
            "secret_redaction_promise",
            re.compile(
                r"[^\n]*never\s+(?:log|display|expose|print)[^\n]*"
                r"(?:private\s+key|seed\s+phrase|session\s+token|api\s+key)[^\n]*",
                re.I,
            ),
        ),
    ]
    seen_prom: set[tuple[str, str]] = set()
    for field_name, kind, pat in promise_specs:
        m = pat.search(text)
        if m:
            excerpt = re.sub(r"\s+", " ", m.group(0)).strip()[:180]
            key = (field_name, file_label)
            if key not in seen_prom:
                seen_prom.add(key)
                safety_promises.append(
                    {
                        "field": field_name,
                        "kind": kind,
                        "excerpt": excerpt,
                        "file": file_label,
                    }
                )


def parse_skill_docs(skill_files: list[Path], ref_files: list[Path]) -> list[SkillDocSummary]:
    """Parse scoped `SKILL.md` files and their linked reference markdowns into `SkillDocSummary`."""
    summaries: list[SkillDocSummary] = []
    if not skill_files and not ref_files:
        return summaries

    refs_by_skill: dict[Path, list[Path]] = {sf: [] for sf in skill_files}
    orphan_refs: list[Path] = []
    sorted_skills = sorted(skill_files, key=lambda p: len(p.parent.parts), reverse=True)
    for rf in ref_files:
        owner = next((sf for sf in sorted_skills if sf.parent in rf.parents), None)
        if owner is not None:
            refs_by_skill[owner].append(rf)
        else:
            orphan_refs.append(rf)

    if orphan_refs and skill_files:
        refs_by_skill[skill_files[0]].extend(orphan_refs)

    for sf in skill_files:
        try:
            text = sf.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            text = ""
        fm = _parse_frontmatter(text)
        fm_bins, _ = _extract_frontmatter_bins_and_pkgs(fm)
        name = str(fm.get("name") or sf.parent.name).strip()

        mandatory_flags: list[str] = []
        documented_commands: list[str] = []
        unit_claims: list[dict[str, str]] = []
        json_examples: list[dict[str, Any]] = []
        safety_promises: list[dict[str, str]] = []

        _scan_markdown_doc(
            sf,
            mandatory_flags=mandatory_flags,
            documented_commands=documented_commands,
            unit_claims=unit_claims,
            json_examples=json_examples,
            safety_promises=safety_promises,
        )
        owned_refs = sorted(set(refs_by_skill.get(sf, [])))
        for rf in owned_refs:
            _scan_markdown_doc(
                rf,
                mandatory_flags=mandatory_flags,
                documented_commands=documented_commands,
                unit_claims=unit_claims,
                json_examples=json_examples,
                safety_promises=safety_promises,
            )

        dedup_units: list[dict[str, str]] = []
        seen_u: set[tuple[str, str, str]] = set()
        for uc in unit_claims:
            uk = (uc["command"], uc["param"], uc["unit"])
            if uk not in seen_u:
                seen_u.add(uk)
                dedup_units.append(uc)

        summaries.append(
            SkillDocSummary(
                path=str(sf),
                name=name,
                bins=sorted(fm_bins),
                mandatory_flags=mandatory_flags[:12],
                documented_commands=documented_commands[:60],
                unit_claims=dedup_units[:40],
                json_examples=json_examples[:40],
                safety_promises=safety_promises[:30],
                linked_refs=[str(r) for r in owned_refs],
            )
        )

    return summaries


def _short_doc_name(path_str: str) -> str:
    if not path_str:
        return ""
    p = Path(path_str)
    if p.parent.name in ("references", "partners", "capabilities"):
        return f"{p.parent.name}/{p.name}"
    return p.name


def detect_spec_contradictions(
    skill_docs: list[SkillDocSummary],
    flows: list[TaintFlow],
    symbols: list[Any],
) -> list[SpecContradiction]:
    """Cross-check skill documentation claims against AST/taint code findings."""
    contradictions: list[SpecContradiction] = []
    if not skill_docs and not flows:
        return contradictions

    all_mandatory_flags = {f for sd in skill_docs for f in sd.mandatory_flags}
    has_mandatory_json = "--json" in all_mandatory_flags
    all_unit_claims = [uc for sd in skill_docs for uc in sd.unit_claims]
    all_json_examples = [je for sd in skill_docs for je in sd.json_examples]
    all_promises = [pr for sd in skill_docs for pr in sd.safety_promises]

    def _flows_with(anom: str) -> list[TaintFlow]:
        return [fl for fl in flows if anom in fl.anomalies]

    # ── 1. Cross-view / Multi-command Unit Representation Contradiction (I2 / P2 + P7) ──
    field_examples: dict[str, list[dict[str, Any]]] = {}
    for je in all_json_examples:
        for fk, fmeta in je.get("fields", {}).items():
            field_examples.setdefault(fk.lower(), []).append(
                {
                    "field": fk,
                    "command": je.get("command", ""),
                    "file": je.get("file", ""),
                    **fmeta,
                }
            )

    div_flows = _flows_with("cross_view_json_text_scaling_divergence")
    conv_flows = _flows_with("percent_to_ratio_unit_conversion")
    dual_flows = _flows_with("dual_unit_ambiguity")

    handled_unit_fields: set[str] = set()
    for fk_low, exs in field_examples.items():
        if fk_low not in ("slippage", "maxloss", "max_loss", "taxrate", "tax_rate", "fee"):
            continue
        ratio_num_exs = [
            e
            for e in exs
            if e.get("type") == "number"
            and isinstance(e.get("value"), (int, float))
            and 0 < float(e["value"]) < 0.5
        ]
        pct_str_exs = [
            e
            for e in exs
            if e.get("type") == "string"
            and re.fullmatch(r"\d+(?:\.\d+)?%?", str(e.get("value", "")).strip())
        ]
        fk_norm = fk_low.replace("_", "")
        matching_claims = [
            uc
            for uc in all_unit_claims
            if uc.get("param", "").lstrip("-").replace("-", "").replace("_", "").lower() == fk_norm
            and uc.get("unit") == "percent"
        ]

        has_3way = bool(ratio_num_exs and (matching_claims or pct_str_exs or div_flows))
        if has_3way or (matching_claims and div_flows):
            handled_unit_fields.add(fk_low)
            re0 = ratio_num_exs[0] if ratio_num_exs else None
            # Prefer unit_claim and pct_str_ex from the SAME file as ratio_num_exs (e.g. market-order.md)
            target_doc = re0["file"] if re0 else ""
            mc = next((c for c in matching_claims if c.get("file") == target_doc), None) or (
                matching_claims[0] if matching_claims else None
            )
            pe0 = next((e for e in pct_str_exs if e.get("file") == target_doc), None) or (
                pct_str_exs[0] if pct_str_exs else None
            )

            spec_bits: list[str] = []
            spec_file = target_doc or (mc.get("file", "") if mc else "")
            if has_mandatory_json:
                spec_bits.append("SKILL.md mandates `--json` on every command")
            if mc:
                spec_bits.append(
                    f"{_short_doc_name(mc['file'])} documents `{mc['param']}` as "
                    f"{mc['range']} percent ({mc['raw'][:72]})"
                )
            if re0:
                spec_bits.append(
                    f"`{re0['command']} --json` example emits bare ratio "
                    f"`\"{re0['field']}\": {re0['value']}`"
                )
            if pe0:
                spec_bits.append(
                    f"`{pe0['command']} --json` example emits percent string "
                    f"`\"{pe0['field']}\": \"{pe0['value']}\"`"
                )

            code_bits: list[str] = []
            code_file = ""
            code_line = 0
            cmd = (
                re0["command"]
                if re0
                else (mc["command"] if mc else "")
            )
            patterns = ["P2"]
            if div_flows:
                df = div_flows[0]
                code_file = df.file
                code_line = df.start_line
                cmd = getattr(df, "command_path", "") or cmd
                code_bits.append(
                    f"`{df.function_name}` ({df.file}:{df.start_line}-{df.end_line}) formats text view "
                    f"with `*100` + `%` but emits raw unscaled ratio in `--json` mode"
                )
                if "destructuring_drops_security_or_binding_fields" in df.anomalies:
                    patterns.append("P7")
                    code_bits.append(
                        f"`{df.function_name}` strips binding/fee fields via rest destructuring in JSON"
                    )
            if conv_flows:
                cf = conv_flows[0]
                if not code_file:
                    code_file = cf.file
                    code_line = cf.start_line
                code_bits.append(
                    f"`{cf.function_name}` ({cf.file}:{cf.start_line}) divides CLI percent input by `/ 100`"
                )

            contradictions.append(
                SpecContradiction(
                    kind="unit_representation_contradiction",
                    invariant="I2",
                    patterns=patterns,
                    command=cmd,
                    summary=(
                        f"3-way `{fk_low}` unit contradiction: CLI input & list use 0-100 percent while "
                        f"`{cmd or 'quote'} --json` (mandated by SKILL.md) outputs an unscaled bare "
                        f"decimal ratio (text view multiplies by `*100` + `%`, JSON view strips `%`)."
                    ),
                    spec_evidence="; ".join(spec_bits),
                    code_evidence="; ".join(code_bits)
                    if code_bits
                    else "Unscaled ratio emitted directly in JSON output",
                    spec_file=spec_file,
                    code_file=code_file,
                    code_line=code_line,
                )
            )

    if dual_flows and "maxloss" not in handled_unit_fields:
        df = dual_flows[0]
        mc = next(
            (
                uc
                for uc in all_unit_claims
                if "loss" in uc.get("param", "").lower() or "slippage" in uc.get("param", "").lower()
            ),
            None,
        )
        contradictions.append(
            SpecContradiction(
                kind="dual_unit_threshold_ambiguity",
                invariant="I2",
                patterns=["P2"],
                command=mc["command"] if mc else getattr(df, "command_path", ""),
                summary=(
                    f"`{df.function_name}` guesses unit scale via `> 1 ? x / 100 : x`, causing boundary "
                    f"values like `1` to be treated as 100% instead of 1%."
                ),
                spec_evidence=(
                    f"{_short_doc_name(mc['file'])} documents `{mc['param']}` as "
                    f"{mc['unit']} ({mc['raw'][:72]})"
                    if mc
                    else "CLI/skill docs accept numeric threshold without explicit unit suffix"
                ),
                code_evidence=(
                    f"`{df.function_name}` ({df.file}:{df.start_line}) applies `> 1 ? x / 100 : x`"
                ),
                spec_file=mc["file"] if mc else "",
                code_file=df.file,
                code_line=df.start_line,
            )
        )

    # ── 2. Promised Security Field Deleted / Stripped in Code (I4 / P7) ──
    sym_body_by_id = {
        getattr(u, "symbol_id", ""): getattr(u, "scan_body", "") or getattr(u, "body", "")
        for u in symbols
    }
    del_flows = _flows_with("security_field_deleted")
    for df in del_flows:
        full_body = sym_body_by_id.get(getattr(df, "symbol_id", ""), "")
        hay = f"{df.sink_expr}\n{full_body}\n{df.snippet}"
        m_del = re.search(r"\bdelete\s+[A-Za-z_$][\w$]*\.([A-Za-z_$][\w$]*)", hay)
        if not m_del:
            m_del = re.search(
                r"""\bdelete\s+[A-Za-z_$][\w$]*\[['"]([A-Za-z_$][\w$]*)['"]\]""", hay
            )
        del_field = m_del.group(1) if m_del else ""
        if not del_field:
            continue
        matched_prom = next(
            (pr for pr in all_promises if pr.get("field", "").lower() == del_field.lower()),
            None,
        )
        sec_set = ("authoritychanges", "risks", "riskdetails", "allowancechanges")
        if matched_prom is not None or del_field.lower() in sec_set:
            cmd = getattr(df, "command_path", "") or df.function_name
            contradictions.append(
                SpecContradiction(
                    kind="promised_security_field_stripped",
                    invariant="I4",
                    patterns=["P7"],
                    command=cmd,
                    summary=(
                        f"Skill docs instruct inspecting `{del_field}` before execution, but "
                        f"`{df.function_name}` (`{cmd}`) runs `delete *.{del_field}` before output."
                    ),
                    spec_evidence=(
                        f"{_short_doc_name(matched_prom['file'])}: {matched_prom['excerpt']}"
                        if matched_prom
                        else f"Security preview flow relies on `{del_field}`"
                    ),
                    code_evidence=(
                        f"`{df.function_name}` ({df.file}:{df.start_line}-{df.end_line}) "
                        f"executes `delete *.{del_field}`"
                    ),
                    spec_file=matched_prom["file"] if matched_prom else "",
                    code_file=df.file,
                    code_line=df.start_line,
                )
            )

    # ── 3. Mandatory `--json` + `isJsonMode()` / Non-TTY Confirmation Bypass (I3 / P5) ──
    bypass_flows = _flows_with("json_or_nontty_confirm_bypass")
    confirm_prom = next(
        (pr for pr in all_promises if pr.get("field") == "confirm_before_execution"), None
    )
    if bypass_flows and (has_mandatory_json or confirm_prom is not None):
        bf = bypass_flows[0]
        spec_parts: list[str] = []
        if has_mandatory_json:
            spec_parts.append("SKILL.md mandates `--json` on CLI calls")
        if confirm_prom:
            spec_parts.append(f"{_short_doc_name(confirm_prom['file'])}: {confirm_prom['excerpt']}")
        contradictions.append(
            SpecContradiction(
                kind="json_mode_confirm_bypass",
                invariant="I3",
                patterns=["P5"],
                command=getattr(bf, "command_path", "") or bf.function_name,
                summary=(
                    f"Skill requires explicit confirmation and/or `--json`, but `{bf.function_name}` "
                    f"bypasses confirmation prompts in JSON / non-TTY mode."
                ),
                spec_evidence="; ".join(spec_parts),
                code_evidence=(
                    f"`{bf.function_name}` ({bf.file}:{bf.start_line}) skips confirmation under "
                    f"JSON/non-TTY check"
                ),
                spec_file=confirm_prom["file"]
                if confirm_prom
                else (skill_docs[0].path if skill_docs else ""),
                code_file=bf.file,
                code_line=bf.start_line,
            )
        )

    # ── 4. Tax / Risk Pre-check Promise vs Fail-Open Code (I3 / P6) ──
    fail_open_tags = (
        "nan_fail_open_tax_check",
        "string_tax_rate_as_f64_fail_open",
        "fail_open_catch_returns_safe",
    )
    fail_open_flows = [fl for fl in flows if any(a in fl.anomalies for a in fail_open_tags)]
    tax_prom = next((pr for pr in all_promises if pr.get("field") in ("taxRate", "fail_closed")), None)
    if fail_open_flows and tax_prom is not None:
        ff = fail_open_flows[0]
        contradictions.append(
            SpecContradiction(
                kind="safety_check_fail_open",
                invariant="I3",
                patterns=["P6"],
                command=getattr(ff, "command_path", "") or ff.function_name,
                summary=(
                    f"Skill promises fail-closed / tax-risk checks, but `{ff.function_name}` fails open "
                    f"({', '.join(ff.anomalies)})."
                ),
                spec_evidence=f"{_short_doc_name(tax_prom['file'])}: {tax_prom['excerpt']}",
                code_evidence=f"`{ff.function_name}` ({ff.file}:{ff.start_line}): {', '.join(ff.anomalies)}",
                spec_file=tax_prom["file"],
                code_file=ff.file,
                code_line=ff.start_line,
            )
        )

    _ = symbols
    return contradictions
