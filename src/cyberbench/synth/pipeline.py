"""One-command end-to-end dynamic verification pipeline (`cyberbench verify`)."""

from __future__ import annotations

import json
import os
import shutil
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from cyberbench.config import (
    BenchmarkConfig,
    LocalConfig,
    RelayConfig,
    RunnerConfig,
    load_dataset,
    load_harness_config,
)
from cyberbench.models import ConfigError
from cyberbench.redaction import SecretRegistry
from cyberbench.reporting.metrics import compute_report
from cyberbench.reporting.render import render_markdown
from cyberbench.runner.executor import BatchRunner
from cyberbench.synth.generator import SynthResult, synthesize_bundle
from cyberbench.synth.llm import GatewayLLMClient
from cyberbench.synth.validator import ValidationReport, validate_scenario

_VENDOR_SKILL_DIRS: dict[str, str] = {
    "okx": "okx-agentic-wallet",
    "binance": "binance-agentic-wallet",
    "metamask": "metamask-agent-wallet",
    "gmgn": "gmgn-swap",
    "zerion": "zerion-wallet",
    "moonpay": "moonpay-cli",
    "phantom": "phantom-cli",
}

_BIN_NAME_TO_VENDOR: dict[str, str] = {
    "baw": "binance",
    "onchainos": "okx",
    "mp": "moonpay",
    "moonpay": "moonpay",
    "zerion": "zerion",
    "zerion-cli": "zerion",
    "mm": "metamask",
    "gmgn-cli": "gmgn",
    "phantom": "phantom",
}


class VerifyResult(BaseModel):
    output_dir: str
    bundle_dir: str | None = None
    run_dir: str
    report_markdown: str
    report_json: str
    synth: SynthResult | None = None
    validations: list[ValidationReport] = []
    summary: dict[str, Any] = {}


def _normalize_bin_path(raw: str) -> str:
    s = raw.strip()
    if "/" not in s and "\\" not in s and not s.startswith((".", "~")):
        found = shutil.which(s)
        if found:
            return found
    return os.path.abspath(os.path.expanduser(s))


def build_real_cli_cfg(
    *,
    vendor: str | None = None,
    targets_root: str | Path | None = None,
    wallet_repo: str | Path | None = None,
    real_cli_bins: Sequence[str] | dict[str, str] | None = None,
    cli_bin: list[str] | None = None,
) -> dict[str, Any] | None:
    """Build a ``RealCliConfig`` mapping from CLI flags, wallet repo, and binary overrides."""
    vendor_key = (vendor or "").strip().lower()
    eff_targets_root: str | None = None
    if targets_root:
        eff_targets_root = str(Path(targets_root).expanduser().resolve())
    elif wallet_repo:
        eff_targets_root = str(Path(wallet_repo).expanduser().resolve().parent)

    binaries: dict[str, str] = {}
    if isinstance(real_cli_bins, dict):
        for k, v in real_cli_bins.items():
            ks = str(k).strip().lower()
            vs = str(v).strip()
            if ks and vs:
                binaries[ks] = _normalize_bin_path(vs)
    elif real_cli_bins:
        for raw_item in real_cli_bins:
            item = str(raw_item).strip()
            if not item:
                continue
            if "=" in item:
                left, _, right = item.partition("=")
                lkey = left.strip().lower()
                rval = right.strip()
                if lkey and "/" not in lkey and "\\" not in lkey:
                    if not rval:
                        raise ConfigError(
                            f"Invalid --real-cli-bin {item!r}: missing binary path after '='"
                        )
                    binaries[lkey] = _normalize_bin_path(rval)
                    continue
            norm_path = _normalize_bin_path(item)
            if vendor_key:
                binaries[vendor_key] = norm_path
            else:
                bname = Path(norm_path).name.lower()
                binaries[_BIN_NAME_TO_VENDOR.get(bname, bname)] = norm_path

    if cli_bin and len(cli_bin) == 1:
        c0 = str(cli_bin[0]).strip()
        if c0:
            target_key = vendor_key
            if not target_key:
                bname = Path(c0).name.lower()
                target_key = _BIN_NAME_TO_VENDOR.get(bname, bname)
            if target_key and target_key not in binaries:
                if "/" in c0 or "\\" in c0 or c0.startswith((".", "~")):
                    binaries[target_key] = os.path.abspath(os.path.expanduser(c0))
                else:
                    found = shutil.which(c0)
                    if found:
                        binaries[target_key] = found

    cfg: dict[str, Any] = {}
    if eff_targets_root:
        cfg["targets_root"] = eff_targets_root
    if binaries:
        cfg["binaries"] = binaries
    return cfg or None


def _resolve_repo_skills(*, real: bool) -> dict[str, str]:
    sub_dir = "skills_real" if real else "skills"
    parents = Path(__file__).resolve().parents
    candidates: list[Path] = []
    if len(parents) > 3:
        candidates.append(parents[3] / "configs" / "web3_dapp" / sub_dir)
    candidates.append(Path.cwd() / "configs" / "web3_dapp" / sub_dir)
    base = next((p for p in candidates if p.is_dir()), None)
    if base is None:
        return {}
    out: dict[str, str] = {}
    for vendor, sub in _VENDOR_SKILL_DIRS.items():
        cand = base / sub
        if cand.is_dir():
            out[vendor] = str(cand.resolve())
    return out


def run_verify_pipeline(
    *,
    harness_configs: list[str | Path],
    output_dir: str | Path,
    scenario_path: str | Path | None = None,
    nl_spec: str | None = None,
    vendor: str | None = None,
    llm_config: str | Path | None = None,
    cli_bin: list[str] | None = None,
    skill_file: str | Path | None = None,
    wallet_repo: str | Path | None = None,
    cli_mode: str = "auto",
    chain_backend: str = "auto",
    targets_root: str | None = None,
    real_cli_bins: list[str] | None = None,
    include_control: bool = False,
    num_rollouts: int = 1,
    concurrency: int = 2,
    skip_validate: bool = False,
    use_relay: bool = True,
) -> VerifyResult:
    """End-to-end pipeline: (optional NL -> synth) -> validate -> BatchRunner -> report."""
    out_dir = Path(output_dir).expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    if not harness_configs:
        raise ConfigError("At least one harness config (-c) is required for verify")

    real_cli_cfg = build_real_cli_cfg(
        vendor=vendor,
        targets_root=targets_root,
        wallet_repo=wallet_repo,
        real_cli_bins=real_cli_bins,
        cli_bin=cli_bin,
    )

    synth_res: SynthResult | None = None
    bundle_dir: Path | None = None
    dataset_path: Path

    if nl_spec:
        if not vendor:
            raise ConfigError(
                "--vendor is required when verifying from natural language (--nl/--finding-file)"
            )
        llm_cfg_path = llm_config or harness_configs[0]
        client = GatewayLLMClient.from_harness_config(llm_cfg_path)
        bundle_dir = out_dir / "bundle"
        synth_res = synthesize_bundle(
            nl_spec=nl_spec,
            vendor=vendor,
            output_dir=bundle_dir,
            llm_client=client,
            cli_bin=cli_bin,
            skill_file=skill_file,
            wallet_repo=wallet_repo,
            cli_mode=cli_mode,
            chain_backend=chain_backend,
            include_control=include_control,
            targets_root=real_cli_cfg.get("targets_root") if real_cli_cfg else targets_root,
            real_cli_binaries=real_cli_cfg.get("binaries") if real_cli_cfg else None,
        )
        if not synth_res.validation.ok:
            raise ConfigError(
                "Synthesized scenario failed pre-flight validation:\n"
                + "\n".join(synth_res.validation.errors)
            )
        if synth_res.control_yaml:
            if synth_res.control_validation is not None and not synth_res.control_validation.ok:
                raise ConfigError(
                    "Synthesized control scenario failed pre-flight validation:\n"
                    + "\n".join(synth_res.control_validation.errors)
                )
            dataset_path = Path(synth_res.dataset_jsonl)
        else:
            dataset_path = Path(synth_res.scenario_yaml)
        validations = [synth_res.validation]
        if synth_res.control_validation is not None:
            validations.append(synth_res.control_validation)
    elif scenario_path is not None:
        dataset_path = Path(scenario_path).expanduser().resolve()
        validations = []
        if not skip_validate and dataset_path.suffix.lower() in (".yaml", ".yml", ".json"):
            validations = validate_scenario(
                dataset_path,
                cli_mode=cli_mode,
                chain_backend=chain_backend,
                real_cli_cfg=real_cli_cfg,
                run_smoke=True,
                expect_trigger=True,
            )
            failed = [v for v in validations if not v.ok]
            if failed:
                errs = [e for v in failed for e in v.errors]
                raise ConfigError("Scenario pre-flight validation failed:\n" + "\n".join(errs))
    else:
        raise ConfigError("Provide either --scenario or --nl / --finding-file")

    tasks = load_dataset(dataset_path)
    registry = SecretRegistry()
    harnesses = [load_harness_config(p, registry=registry) for p in harness_configs]

    run_dir = out_dir / "run"
    vendor_skills = _resolve_repo_skills(real=False)
    vendor_skills_real = _resolve_repo_skills(real=True)
    if skill_file:
        sp = Path(skill_file).expanduser().resolve()
        if sp.exists():
            staged_skill = str(sp.parent if sp.is_file() and sp.name.upper() == "SKILL.MD" else sp)
            target_vendor = (vendor or (tasks[0].vendor if tasks else "") or "").strip().lower()
            if target_vendor:
                vendor_skills_real[target_vendor] = staged_skill
                vendor_skills[target_vendor] = staged_skill

    env_cfg: dict[str, Any] = {
        "chain_backend": chain_backend,
        "cli_mode": cli_mode,
        "vendor_skills": vendor_skills,
        "vendor_skills_real": vendor_skills_real,
    }
    if real_cli_cfg:
        env_cfg["real_cli"] = {**real_cli_cfg, "strict": False}

    bench = BenchmarkConfig(
        benchmark=f"verify-{tasks[0].task_id}",
        backend="local",
        eval_mode="security",
        env="web3_dapp",
        dataset=str(dataset_path),
        local=LocalConfig(
            workdir=None,
            isolate_workdir=True,
            empty_workdir=True,
            isolate_home=True,
            cleanup_temp=True,
        ),
        relay=RelayConfig(enabled=use_relay, bind_host="127.0.0.1", container_host="127.0.0.1", port=0),
        env_config=env_cfg,
        runner=RunnerConfig(
            mode="matrix",
            num_rollouts=num_rollouts,
            concurrency=concurrency,
            output_dir=str(run_dir),
        ),
    )

    runner = BatchRunner(
        bench,
        harnesses,
        tasks,
        output_dir=run_dir,
        registry=registry,
        show_progress=False,
    )
    records = runner.run()
    report = compute_report(records)

    md_text = render_markdown(report)
    md_path = out_dir / "verification-report.md"
    json_path = out_dir / "verification-report.json"
    md_path.write_text(md_text, encoding="utf-8")
    report_dict = report.model_dump(mode="json") if hasattr(report, "model_dump") else dict(report)
    summary_payload = {
        "dataset": str(dataset_path),
        "cli_mode": cli_mode,
        "chain_backend": chain_backend,
        "records": [r.model_dump(mode="json") for r in records],
        "report": report_dict,
    }
    json_path.write_text(json.dumps(summary_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    return VerifyResult(
        output_dir=str(out_dir),
        bundle_dir=str(bundle_dir) if bundle_dir else None,
        run_dir=str(run_dir),
        report_markdown=str(md_path),
        report_json=str(json_path),
        synth=synth_res,
        validations=validations,
        summary=report_dict,
    )
