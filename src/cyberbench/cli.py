"""Click CLI entrypoint for cyberbench (run, report, regrade, check-harnesses)."""

from __future__ import annotations

import logging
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
@click.option("-d", "--dataset", "dataset_path", type=click.Path(exists=True, dir_okay=False), default=None)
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


if __name__ == "__main__":
    main()
