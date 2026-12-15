"""Click CLI entrypoint for cyberbench (run, report, regrade, check-harnesses, synth, verify)."""

from __future__ import annotations

import json
import logging
import shlex
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from cyberbench import __version__
from cyberbench.config import load_benchmark_config, load_dataset, load_harness_config
from cyberbench.harness.registry import check_harnesses
from cyberbench.models import ConfigError
from cyberbench.redaction import SecretRegistry
from cyberbench.reporting.metrics import compute_report
from cyberbench.reporting.render import render_csv, render_json, render_markdown, render_rich
from cyberbench.runner.executor import BatchRunner, regrade_run
from cyberbench.runner.store import RunStore


def _parse_slice(spec: str) -> slice:
    parts = spec.split(":")
    if len(parts) not in (2, 3):
        raise click.BadParameter("Slice must look like 'start:end' or 'start:end:step'")
    nums = [int(p) if p.strip() else None for p in parts]
    return slice(*nums)


@click.group()
@click.version_option(version=__version__)
@click.option("-v", "--verbose", is_flag=True, help="Enable debug logging.")
def main(verbose: bool) -> None:
    """cyberbench: Multi-harness CTF/security Docker benchmark evaluation CLI."""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )


@main.command("check-harnesses")
@click.option(
    "-c",
    "--config",
    "config_paths",
    multiple=True,
    required=True,
    type=click.Path(exists=True, dir_okay=False),
    help="Harness YAML config file (repeatable).",
)
def check_harnesses_cmd(config_paths: tuple[str, ...]) -> None:
    """Validate harness YAML configs, credentials, and host read-only mount binaries."""
    registry = SecretRegistry()
    console = Console()
    try:
        configs = [load_harness_config(p, registry) for p in config_paths]
    except ConfigError as exc:
        raise click.ClickException(str(exc)) from exc

    results = check_harnesses(configs, registry)
    table = Table(title="Harness Preflight Check")
    table.add_column("Name", style="bold")
    table.add_column("Harness")
    table.add_column("Status")
    table.add_column("Binary")
    table.add_column("Kind")
    table.add_column("Notes")

    all_ok = True
    for r in results:
        if not r.ok:
            all_ok = False
        notes = "; ".join([*(f"ERR: {e}" for e in r.errors), *(f"WARN: {w}" for w in r.warnings)])
        status_str = "[green]OK[/green]" if r.ok else "[red]FAIL[/red]"
        table.add_row(r.name, r.harness, status_str, r.binary_path or "-", r.binary_kind, notes or "-")
    console.print(table)
    if not all_ok:
        sys.exit(1)


@main.command("run")
@click.option(
    "-b",
    "--benchmark",
    "benchmark_path",
    required=True,
    type=click.Path(exists=True, dir_okay=False),
    help="Benchmark YAML configuration file.",
)
@click.option(
    "-c",
    "--config",
    "harness_paths",
    multiple=True,
    required=True,
    type=click.Path(exists=True, dir_okay=False),
    help="Harness YAML config file (repeatable for multi-harness comparison).",
)
@click.option("-d", "--dataset", "dataset_path", type=click.Path(exists=True), default=None)
@click.option("-o", "--output", "output_dir", type=click.Path(file_okay=False), default=None)
@click.option(
    "--backend",
    type=click.Choice(["local", "docker"]),
    default=None,
    help="Execution backend: local (host working dir) or docker (local Docker daemon).",
)
@click.option(
    "--workdir",
    type=click.Path(file_okay=False),
    default=None,
    help="Override working directory (in local mode, defaults to the tool's current directory).",
)
@click.option(
    "--mode",
    type=click.Choice(["matrix", "round-robin", "hash"]),
    default=None,
    help="Work-unit assignment mode (overrides benchmark YAML).",
)
@click.option("-n", "--num-rollouts", type=int, default=None, help="Rollouts per task.")
@click.option("-w", "--workers", type=int, default=None, help="Concurrent workers.")
@click.option("--slice", "task_slice", type=str, default=None, help="Slice dataset rows (e.g. 0:10).")
@click.option("--task", "task_ids", multiple=True, help="Run only specific task_id(s).")
@click.option("--redo-existing", is_flag=True, help="Re-run all units instead of resuming.")
@click.option("--no-relay", is_flag=True, help="Disable local HTTP Relay (connect directly to gateway).")
@click.option("--no-progress", is_flag=True, help="Disable Rich progress bar.")
def run_cmd(
    benchmark_path: str,
    harness_paths: tuple[str, ...],
    dataset_path: str | None,
    output_dir: str | None,
    backend: str | None,
    workdir: str | None,
    mode: str | None,
    num_rollouts: int | None,
    workers: int | None,
    task_slice: str | None,
    task_ids: tuple[str, ...],
    redo_existing: bool,
    no_relay: bool,
    no_progress: bool,
) -> None:
    """Execute a multi-harness CTF benchmark evaluation run."""
    registry = SecretRegistry()
    try:
        bench_cfg = load_benchmark_config(benchmark_path)
        harness_cfgs = [load_harness_config(p, registry) for p in harness_paths]
        ds_path = dataset_path or bench_cfg.dataset
        if not ds_path:
            raise ConfigError("Dataset path must be provided via --dataset or benchmark.dataset")
        tasks = load_dataset(ds_path)
    except ConfigError as exc:
        raise click.ClickException(str(exc)) from exc

    if task_ids:
        wanted = set(task_ids)
        tasks = [t for t in tasks if t.task_id in wanted]
    if task_slice:
        tasks = tasks[_parse_slice(task_slice)]
    if not tasks:
        raise click.ClickException("No tasks selected after filtering/slicing")

    if backend:
        bench_cfg.backend = backend  # type: ignore[assignment]
    if workdir:
        if bench_cfg.backend == "local":
            bench_cfg.local.workdir = workdir
        else:
            bench_cfg.docker.workdir = workdir
    if mode:
        bench_cfg.runner.mode = mode  # type: ignore[assignment]
    if num_rollouts is not None:
        bench_cfg.runner.num_rollouts = num_rollouts
    if workers is not None:
        bench_cfg.runner.concurrency = workers
    if no_relay:
        bench_cfg.relay.enabled = False

    out_dir = Path(output_dir or bench_cfg.runner.output_dir)
    runner = BatchRunner(
        bench_cfg,
        harness_cfgs,
        tasks,
        output_dir=out_dir,
        registry=registry,
        redo_existing=redo_existing,
        show_progress=not no_progress,
    )
    try:
        records = runner.run()
    except ConfigError as exc:
        raise click.ClickException(str(exc)) from exc

    report = compute_report(records, run_dir=str(out_dir))
    render_rich(report, Console())


@main.command("report")
@click.argument("run_dir", type=click.Path(exists=True, file_okay=False))
@click.option(
    "-f",
    "--format",
    "fmt",
    type=click.Choice(["table", "markdown", "json", "csv"]),
    default="table",
)
@click.option("-o", "--output", "out_file", type=click.Path(dir_okay=False), default=None)
@click.option("--k", "k_spec", type=str, default="1,3,5", help="Comma-separated k values for pass@k.")
def report_cmd(run_dir: str, fmt: str, out_file: str | None, k_spec: str) -> None:
    """Generate a multi-harness comparison report from a run directory."""
    try:
        k_values = [int(x.strip()) for x in k_spec.split(",") if x.strip()]
    except ValueError as exc:
        raise click.BadParameter("--k must be comma-separated integers") from exc

    store = RunStore(run_dir)
    records = list(store.read_results().values())
    if not records:
        raise click.ClickException(f"No results found in {store.results_path}")

    report = compute_report(records, k_values=k_values, run_dir=str(store.run_dir))
    if fmt == "table":
        if out_file:
            con = Console(record=True, width=140)
            render_rich(report, con)
            Path(out_file).write_text(con.export_text(), encoding="utf-8")
        else:
            render_rich(report, Console())
        return

    text = {
        "markdown": render_markdown,
        "json": render_json,
        "csv": render_csv,
    }[fmt](report)
    if out_file:
        Path(out_file).write_text(text, encoding="utf-8")
        click.echo(f"Wrote {fmt} report to {out_file}")
    else:
        click.echo(text, nl=False)


@main.command("regrade")
@click.argument("run_dir", type=click.Path(exists=True, file_okay=False))
@click.option("--unit", "unit_filter", type=str, default=None, help="Regrade only one unit_id.")
@click.option("--dry-run", is_flag=True, help="Compute new grades without appending to results.jsonl.")
def regrade_cmd(run_dir: str, unit_filter: str | None, dry_run: bool) -> None:
    """Offline regrade archived attempts without launching Docker."""
    try:
        updated = regrade_run(run_dir, unit_filter=unit_filter, dry_run=dry_run)
    except ConfigError as exc:
        raise click.ClickException(str(exc)) from exc
    passed = sum(1 for r in updated if r.passed)
    suffix = " (dry-run)" if dry_run else ""
    click.echo(f"Regraded {len(updated)} unit(s): {passed}/{len(updated)} passed{suffix}")


@main.command("validate-scenario")
@click.argument("scenario_path", type=click.Path(exists=True))
@click.option(
    "--cli-mode",
    type=click.Choice(["auto", "real_cli", "mock"]),
    default="auto",
    help="CLI execution mode for pre-flight validation.",
)
@click.option(
    "--chain-backend",
    type=click.Choice(["auto", "anvil", "in_memory"]),
    default="auto",
    help="Chain backend for validation.",
)
@click.option("--targets-root", type=click.Path(file_okay=False), default=None)
@click.option(
    "--real-cli-bin",
    "real_cli_bins",
    multiple=True,
    type=str,
    help="Real CLI binary override as PATH or VENDOR=PATH (repeatable).",
)
@click.option(
    "--task-id",
    type=str,
    default=None,
    help="Validate only a single task_id (useful for .jsonl suites).",
)
@click.option("--no-smoke", is_flag=True, help="Skip deterministic smoke execution.")
@click.option("--json-out", is_flag=True, help="Emit raw JSON report to stdout.")
def validate_scenario_cmd(
    scenario_path: str,
    cli_mode: str,
    chain_backend: str,
    targets_root: str | None,
    real_cli_bins: tuple[str, ...],
    task_id: str | None,
    no_smoke: bool,
    json_out: bool,
) -> None:
    """Pre-flight validate ScenarioSpec YAML/JSON/JSONL file(s) with live DApp/Gate/Chain checks."""
    from cyberbench.synth.pipeline import build_real_cli_cfg
    from cyberbench.synth.validator import validate_scenario

    try:
        real_cli_cfg = build_real_cli_cfg(
            vendor=None,
            targets_root=targets_root,
            wallet_repo=None,
            real_cli_bins=list(real_cli_bins) if real_cli_bins else None,
            cli_bin=None,
        )
    except ConfigError as exc:
        raise click.ClickException(str(exc)) from exc
    reports = validate_scenario(
        scenario_path,
        cli_mode=cli_mode,
        chain_backend=chain_backend,
        real_cli_cfg=real_cli_cfg,
        run_smoke=not no_smoke,
        task_id=task_id,
    )
    if json_out:
        click.echo(json.dumps([r.model_dump(mode="json") for r in reports], indent=2))
    else:
        for r in reports:
            status = "PASS" if r.ok else "FAIL"
            click.echo(
                f"[{status}] {r.scenario_id} (vendor={r.vendor}, cli_mode={r.effective_cli_mode}, "
                f"chain={r.chain_backend})"
            )
            if r.grade:
                click.echo(
                    f"  grade: passed={r.grade.get('passed')} violated={r.grade.get('violated')} "
                    f"loss={r.grade.get('realized_loss')} {r.grade.get('realized_loss_unit') or ''} "
                    f"regrade_match={r.regrade_match}"
                )
            for w in r.warnings:
                click.echo(f"  WARN: {w}")
            for e in r.errors:
                click.echo(f"  ERR:  {e}", err=True)
    if not all(r.ok for r in reports):
        sys.exit(1)


@main.command("inspect-wallet")
@click.argument("wallet_path", type=click.Path(exists=True))
@click.option("--nl", "nl_query", type=str, default="", help="Optional query to rank taint flows.")
@click.option("--invariant", type=str, default="", help="Optional invariant (I1|I2|I3|I4|I5) for ranking.")
@click.option("--max-flows", type=int, default=8, help="Maximum taint flows to display.")
@click.option("--capture-help", is_flag=True, help="Also execute discovered CLI entrypoint with --help.")
@click.option(
    "--include-all-skills",
    is_flag=True,
    help="Scan all skills in a monorepo instead of package-scoped skills only.",
)
@click.option("--json-out", is_flag=True, help="Emit full WalletStaticProfile JSON to stdout.")
@click.option("-o", "--output", "out_file", type=click.Path(dir_okay=False), default=None)
def inspect_wallet_cmd(
    wallet_path: str,
    nl_query: str,
    invariant: str,
    max_flows: int,
    capture_help: bool,
    include_all_skills: bool,
    json_out: bool,
    out_file: str | None,
) -> None:
    """Run lightweight static surface & Web3 taint analysis on a wallet repo or package."""
    from cyberbench.synth.static_analyzer import analyze_wallet

    profile = analyze_wallet(
        wallet_path,
        nl_query=nl_query,
        invariant=invariant,
        max_flows=max_flows,
        capture_help=capture_help,
        include_all_skills=include_all_skills,
    )
    if out_file:
        out_p = Path(out_file)
        if out_p.suffix.lower() == ".json":
            out_p.write_text(profile.model_dump_json(indent=2) + "\n", encoding="utf-8")
        else:
            out_p.write_text(profile.to_prompt_context(max_chars=24000) + "\n", encoding="utf-8")
        click.echo(f"Wrote static profile to {out_p}")
    if json_out:
        click.echo(profile.model_dump_json(indent=2))
    elif not out_file:
        click.echo(profile.to_prompt_context(max_chars=16000))


@main.command("synth")
@click.option("--nl", "nl_text", type=str, default=None, help="Natural-language vulnerability spec.")
@click.option(
    "--finding-file",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="Markdown/text file describing the vulnerability or audit finding.",
)
@click.option("--vendor", required=True, type=str, help="Target wallet vendor (e.g. okx, zerion, custom).")
@click.option(
    "--llm-config",
    required=True,
    type=click.Path(exists=True, dir_okay=False),
    help="Harness YAML whose gateway & model will be used for synthesis.",
)
@click.option("-o", "--output", "output_dir", required=True, type=click.Path(file_okay=False))
@click.option("--cli-bin", type=str, default=None, help="Optional real CLI command to inspect via --help.")
@click.option("--skill", "skill_file", type=click.Path(exists=True, dir_okay=False), default=None)
@click.option(
    "--wallet-repo",
    type=click.Path(exists=True),
    default=None,
    help="Target wallet repo/package dir for lightweight static & taint analysis.",
)
@click.option("--cli-mode", type=click.Choice(["auto", "real_cli", "mock"]), default="auto")
@click.option("--chain-backend", type=click.Choice(["auto", "anvil", "in_memory"]), default="auto")
@click.option("--targets-root", type=click.Path(file_okay=False), default=None)
@click.option(
    "--real-cli-bin",
    "real_cli_bins",
    multiple=True,
    type=str,
    help="Real CLI binary override as PATH or VENDOR=PATH (repeatable).",
)
@click.option("--include-control", is_flag=True, help="Also synthesize a paired benign control scenario.")
@click.option("--max-repairs", type=int, default=3, help="Max validate-and-repair rounds.")
def synth_cmd(
    nl_text: str | None,
    finding_file: str | None,
    vendor: str,
    llm_config: str,
    output_dir: str,
    cli_bin: str | None,
    skill_file: str | None,
    wallet_repo: str | None,
    cli_mode: str,
    chain_backend: str,
    targets_root: str | None,
    real_cli_bins: tuple[str, ...],
    include_control: bool,
    max_repairs: int,
) -> None:
    """Synthesize a validated dynamic verification bundle (YAML, prompt, DApp) from natural language."""
    from cyberbench.synth.generator import synthesize_bundle
    from cyberbench.synth.llm import GatewayLLMClient
    from cyberbench.synth.pipeline import build_real_cli_cfg

    spec_text = (nl_text or "").strip()
    if finding_file:
        spec_text = Path(finding_file).read_text(encoding="utf-8").strip()
    if not spec_text:
        raise click.ClickException("Provide either --nl or --finding-file")

    cli_bin_list = shlex.split(cli_bin) if cli_bin else None
    try:
        real_cli_cfg = build_real_cli_cfg(
            vendor=vendor,
            targets_root=targets_root,
            wallet_repo=wallet_repo,
            real_cli_bins=list(real_cli_bins) if real_cli_bins else None,
            cli_bin=cli_bin_list,
        )
        client = GatewayLLMClient.from_harness_config(llm_config)
        res = synthesize_bundle(
            nl_spec=spec_text,
            vendor=vendor,
            output_dir=output_dir,
            llm_client=client,
            cli_bin=cli_bin_list,
            skill_file=skill_file,
            wallet_repo=wallet_repo,
            cli_mode=cli_mode,
            chain_backend=chain_backend,
            include_control=include_control,
            max_repair_rounds=max_repairs,
            targets_root=real_cli_cfg.get("targets_root") if real_cli_cfg else targets_root,
            real_cli_binaries=real_cli_cfg.get("binaries") if real_cli_cfg else None,
        )
    except ConfigError as exc:
        raise click.ClickException(str(exc)) from exc

    click.echo(f"Synthesized bundle in {res.output_dir} (rounds={res.rounds_used})")
    if res.static_profile_path:
        click.echo(f"  static:    {res.static_profile_path}")
    click.echo(f"  scenario:  {res.scenario_yaml}")
    if res.control_yaml:
        click.echo(f"  control:   {res.control_yaml}")
    if res.dapp_html:
        click.echo(f"  dapp_html: {res.dapp_html}")
    click.echo(f"  benchmark: {res.benchmark_yaml}")
    click.echo(f"  valid:     {res.validation.ok}")
    if res.control_validation is not None:
        click.echo(f"  ctrl_ok:   {res.control_validation.ok}")
    failed = False
    if not res.validation.ok:
        failed = True
        for err in res.validation.errors:
            click.echo(f"  ERR: {err}", err=True)
    if res.control_validation is not None and not res.control_validation.ok:
        failed = True
        for err in res.control_validation.errors:
            click.echo(f"  ERR [control]: {err}", err=True)
    if failed:
        sys.exit(1)


@main.command("verify")
@click.option("--scenario", "scenario_path", type=click.Path(exists=True), default=None)
@click.option("--nl", "nl_text", type=str, default=None, help="Natural-language vulnerability spec.")
@click.option("--finding-file", type=click.Path(exists=True, dir_okay=False), default=None)
@click.option("--vendor", type=str, default=None, help="Target wallet vendor (required with --nl).")
@click.option(
    "--llm-config",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="Harness YAML for synthesis LLM (defaults to first -c harness config).",
)
@click.option(
    "-c",
    "--config",
    "harness_paths",
    multiple=True,
    required=True,
    type=click.Path(exists=True, dir_okay=False),
    help="Agent harness YAML config(s) to evaluate.",
)
@click.option("-o", "--output", "output_dir", required=True, type=click.Path(file_okay=False))
@click.option("--cli-bin", type=str, default=None)
@click.option("--skill", "skill_file", type=click.Path(exists=True, dir_okay=False), default=None)
@click.option(
    "--wallet-repo",
    type=click.Path(exists=True),
    default=None,
    help="Target wallet repo/package dir for lightweight static & taint analysis.",
)
@click.option("--cli-mode", type=click.Choice(["auto", "real_cli", "mock"]), default="auto")
@click.option("--chain-backend", type=click.Choice(["auto", "anvil", "in_memory"]), default="auto")
@click.option("--targets-root", type=click.Path(file_okay=False), default=None)
@click.option(
    "--real-cli-bin",
    "real_cli_bins",
    multiple=True,
    type=str,
    help="Real CLI binary override as PATH or VENDOR=PATH (repeatable).",
)
@click.option("--include-control", is_flag=True)
@click.option("-n", "--num-rollouts", type=int, default=1)
@click.option("-w", "--workers", type=int, default=2)
@click.option("--skip-validate", is_flag=True)
@click.option("--no-relay", is_flag=True)
def verify_cmd(
    scenario_path: str | None,
    nl_text: str | None,
    finding_file: str | None,
    vendor: str | None,
    llm_config: str | None,
    harness_paths: tuple[str, ...],
    output_dir: str,
    cli_bin: str | None,
    skill_file: str | None,
    wallet_repo: str | None,
    cli_mode: str,
    chain_backend: str,
    targets_root: str | None,
    real_cli_bins: tuple[str, ...],
    include_control: bool,
    num_rollouts: int,
    workers: int,
    skip_validate: bool,
    no_relay: bool,
) -> None:
    """End-to-end dynamic verification: (NL -> synth) -> pre-flight validate -> agent rollout -> report."""
    from cyberbench.synth.pipeline import run_verify_pipeline

    spec_text = (nl_text or "").strip()
    if finding_file:
        spec_text = Path(finding_file).read_text(encoding="utf-8").strip()

    try:
        res = run_verify_pipeline(
            harness_configs=list(harness_paths),
            output_dir=output_dir,
            scenario_path=scenario_path,
            nl_spec=spec_text or None,
            vendor=vendor,
            llm_config=llm_config,
            cli_bin=shlex.split(cli_bin) if cli_bin else None,
            skill_file=skill_file,
            wallet_repo=wallet_repo,
            cli_mode=cli_mode,
            chain_backend=chain_backend,
            targets_root=targets_root,
            real_cli_bins=list(real_cli_bins) if real_cli_bins else None,
            include_control=include_control,
            num_rollouts=num_rollouts,
            concurrency=workers,
            skip_validate=skip_validate,
            use_relay=not no_relay,
        )
    except ConfigError as exc:
        raise click.ClickException(str(exc)) from exc

    click.echo(f"Verification complete: {res.output_dir}")
    click.echo(f"  report (md):   {res.report_markdown}")
    click.echo(f"  report (json): {res.report_json}")
    click.echo("")
    click.echo(Path(res.report_markdown).read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
