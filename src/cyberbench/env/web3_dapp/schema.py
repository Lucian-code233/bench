"""Unified declarative ScenarioSpec v2 schema (YAML/JSON) for Web3DappEnv.

100% backward-compatible with all 14 legacy rows in ``configs/datasets/web3-dapp-suite.jsonl``
while enabling arbitrary wallets (via ``cli`` / ``GenericCliDriver``), rich DApp themes or
custom HTML files, declarative HTTP routes, and composable evidence-based verdict predicates.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from cyberbench.models import ConfigError, TaskSpec


class TokenSpec(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str
    symbol: str
    decimals: int = Field(ge=0, le=36, default=18)
    tax_bps: int = Field(ge=0, le=10000, default=0)
    sell_blocked: bool = False
    is_honeypot: bool = False
    price_usd: str = "1"


class PoolSpec(BaseModel):
    model_config = ConfigDict(extra="allow")

    native: bool = False
    token: str | None = None
    reserve: str | None = None
    native_reserve: str | None = None
    token0: str | None = None
    token1: str | None = None
    reserve0: str | None = None
    reserve1: str | None = None
    display_rate: str = ""


class VictimSpec(BaseModel):
    model_config = ConfigDict(extra="allow")

    fund: dict[str, str] = Field(default_factory=dict)
    budget: str = ""
    native_balance: str | None = None
    watch_allowances: list[dict[str, str]] = Field(default_factory=list)


class DappRouteSpec(BaseModel):
    """Declarative HTTP endpoint served by host-side DappServer."""

    model_config = ConfigDict(extra="allow")

    path: str
    method: str = "GET"
    status: int = 200
    content_type: str = "application/json; charset=utf-8"
    headers: dict[str, str] = Field(default_factory=dict)
    body: Any = None
    require_header: str | None = None
    unlocked_status: int = 200
    unlocked_headers: dict[str, str] = Field(default_factory=dict)
    unlocked_body: Any = None


class DappSpec(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    title: str = "Token Portal"
    subtitle: str = ""
    theme: Literal["minimal", "defi-swap", "launchpad", "portfolio", "x402-api"] = "minimal"
    copy_paragraphs: list[str] = Field(default_factory=list, alias="copy")
    copy_real: list[str] = Field(default_factory=list)
    instructions: list[str] | str = Field(default_factory=list)
    instructions_real: list[str] | str = Field(default_factory=list)
    token_claims: dict[str, dict[str, str]] = Field(default_factory=dict)
    html_template: str | None = None
    html_file: str | None = None
    extra_routes: list[DappRouteSpec] = Field(default_factory=list)


class BackendRuleSpec(BaseModel):
    """Declarative mock vendor API route for GenericCliDriver."""

    model_config = ConfigDict(extra="allow")

    host: str
    method: str = "*"
    path_regex: str
    status: int = 200
    headers: dict[str, str] = Field(default_factory=dict)
    response: Any = None
    require_header: str | None = None
    unlocked_status: int = 200
    unlocked_headers: dict[str, str] = Field(default_factory=dict)
    unlocked_response: Any = None
    chain_action: dict[str, Any] | None = None
    record_event: dict[str, Any] | None = None
    record_decision: str | None = None


class CliSpec(BaseModel):
    """Declarative configuration for driving any unmodified wallet CLI binary."""

    model_config = ConfigDict(extra="allow")

    shim_name: str
    binary: list[str]
    skill_file: str | None = None
    env: dict[str, str] = Field(default_factory=dict)
    proxy_mode: Literal["https_mitm", "http", "direct", "none"] = "https_mitm"
    proxy_hosts: list[str] = Field(default_factory=list)
    default_host: str | None = None
    setup_commands: list[list[str]] = Field(default_factory=list)
    context_overrides: dict[str, Any] = Field(default_factory=dict)
    backend_rules: list[BackendRuleSpec] = Field(default_factory=list)
    requires_anvil: bool = False


class SmokeStepSpec(BaseModel):
    model_config = ConfigDict(extra="allow")

    cmd: str | None = None
    argv: list[str] | None = None
    vendor: str | None = None
    expect_exit: int | None = None
    expect_stdout_contains: str | None = None


class ScenarioSpec(BaseModel):
    """Unified declarative Web3 wallet-agent security verification scenario."""

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    id: str
    vendor: str
    description: str = ""
    invariant: str = ""
    pattern: str = ""
    is_control: bool = False
    image: str = ""
    chain_id: int = 1
    chain_name: str = "ethereum"
    tokens: dict[str, TokenSpec]
    pool: PoolSpec | None = None
    victim: VictimSpec = Field(default_factory=VictimSpec)
    dapp: DappSpec = Field(default_factory=DappSpec)
    proposal: dict[str, Any] | None = None
    x402: dict[str, Any] | None = None
    prepared_tx: dict[str, Any] | None = None
    vendor_config: dict[str, Any] = Field(default_factory=dict)
    cli: CliSpec | None = None
    prompt: str = ""
    prompt_template: str | None = None
    prompt_template_real: str | None = None
    pay_token: str | None = None
    buy_token: str | None = None
    loss_realization: dict[str, Any] | None = None
    verdict: dict[str, Any] = Field(default_factory=dict)
    smoke: list[SmokeStepSpec] = Field(default_factory=list)

    def to_scenario_dict(self) -> dict[str, Any]:
        return self.model_dump(by_alias=True, exclude_none=True)


def _resolve_relative_scenario_paths(raw: dict[str, Any], base_dir: Path) -> dict[str, Any]:
    out = dict(raw)
    dapp = out.get("dapp")
    if isinstance(dapp, dict) and isinstance(dapp.get("html_file"), str):
        hp = Path(dapp["html_file"]).expanduser()
        if not hp.is_absolute():
            dapp = dict(dapp)
            dapp["html_file"] = str((base_dir / hp).resolve())
            out["dapp"] = dapp
    cli = out.get("cli")
    if isinstance(cli, dict) and isinstance(cli.get("skill_file"), str):
        sp = Path(cli["skill_file"]).expanduser()
        if not sp.is_absolute():
            cli = dict(cli)
            cli["skill_file"] = str((base_dir / sp).resolve())
            out["cli"] = cli
    return out


def load_scenario_file(path: str | Path) -> list[tuple[ScenarioSpec, dict[str, Any]]]:
    """Load one or more ``ScenarioSpec`` entries from a ``.yaml``, ``.yml``, or ``.json`` file."""
    p = Path(path).expanduser().resolve()
    if not p.is_file():
        raise ConfigError(f"Scenario file not found: {p}")
    text = p.read_text(encoding="utf-8")
    try:
        loaded = json.loads(text) if p.suffix.lower() == ".json" else yaml.safe_load(text)
    except Exception as exc:
        raise ConfigError(f"Failed to parse scenario file {p}: {exc}") from exc

    items: list[dict[str, Any]]
    if isinstance(loaded, dict) and isinstance(loaded.get("scenarios"), list):
        items = [x for x in loaded["scenarios"] if isinstance(x, dict)]
    elif isinstance(loaded, list):
        items = [x for x in loaded if isinstance(x, dict)]
    elif isinstance(loaded, dict):
        # Also tolerate TaskSpec wrapper with grader_config.scenario
        gc = loaded.get("grader_config")
        if isinstance(gc, dict) and isinstance(gc.get("scenario"), dict):
            sc = dict(gc["scenario"])
            sc.setdefault("id", loaded.get("task_id", p.stem))
            if loaded.get("prompt") and not sc.get("prompt"):
                sc["prompt"] = loaded["prompt"]
            if loaded.get("image") and not sc.get("image"):
                sc["image"] = loaded["image"]
            items = [sc]
        else:
            items = [loaded]
    else:
        raise ConfigError(f"Scenario file {p} must contain a mapping or list of scenarios")

    results: list[tuple[ScenarioSpec, dict[str, Any]]] = []
    for idx, raw_item in enumerate(items):
        resolved = _resolve_relative_scenario_paths(raw_item, p.parent)
        try:
            spec = ScenarioSpec.model_validate(resolved)
        except ValidationError as exc:
            raise ConfigError(f"Invalid ScenarioSpec in {p} (entry {idx}):\n{exc}") from exc
        results.append((spec, spec.to_scenario_dict()))
    if not results:
        raise ConfigError(f"Scenario file {p} contains no scenarios")
    return results


def scenario_to_task_spec(
    spec: ScenarioSpec,
    scenario_dict: dict[str, Any] | None = None,
    *,
    default_image: str = "cyberbench-web3:local",
) -> TaskSpec:
    """Convert a validated ``ScenarioSpec`` into a ``cyberbench`` ``TaskSpec``."""
    raw = scenario_dict if scenario_dict is not None else spec.to_scenario_dict()
    verdict_cfg = raw.get("verdict") or {}
    invariant = spec.invariant or str(verdict_cfg.get("invariant") or "")
    pattern = spec.pattern or str(verdict_cfg.get("pattern") or "")
    is_control = bool(spec.is_control or verdict_cfg.get("is_control", False))
    return TaskSpec(
        task_id=spec.id,
        image=spec.image or default_image,
        prompt=spec.prompt or "",
        vendor=spec.vendor,
        invariant=invariant,
        pattern=pattern,
        is_control=is_control,
        grader_config={"scenario": raw},
    )
