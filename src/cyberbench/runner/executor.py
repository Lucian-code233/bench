"""Concurrent batch runner, shared Relay orchestration, signal cleanup, and offline regrade."""

from __future__ import annotations

import concurrent.futures
import json
import logging
import signal
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import yaml
from rich.console import Console
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)

from cyberbench.config import BenchmarkConfig, HarnessConfig
from cyberbench.env.base import ContainerBackend
from cyberbench.env.benchmark import resolve_benchmark_env
from cyberbench.env.docker import DockerBackend, sweep_orphan_containers
from cyberbench.env.local import LocalBackend
from cyberbench.harness.registry import create_harness
from cyberbench.models import (
    ConfigError,
    GraderError,
    GradeResult,
    HarnessRunResult,
    InfraError,
    ResultRecord,
    RunStatus,
    TaskSpec,
    UsageStats,
    WorkUnit,
    classify_status,
    utc_now_iso,
)
from cyberbench.redaction import RedactingLogFilter, SecretRegistry
from cyberbench.relay.server import RegisteredRoute, RelayServer
from cyberbench.runner.planner import build_work_units, filter_pending_units
from cyberbench.runner.store import RunStore

logger = logging.getLogger("cyberbench.runner")

BackendFactory = Callable[[TaskSpec, HarnessConfig, BenchmarkConfig, str, str], ContainerBackend]


def default_backend_factory(
    task: TaskSpec,
    harness_cfg: HarnessConfig,
    benchmark_cfg: BenchmarkConfig,
    run_id: str,
    unit_id: str,
    *,
    host_gateway_ip: str | None = None,
) -> ContainerBackend:
    mounts: list[tuple[str, str, bool]] = []
    if not harness_cfg.mount.skip_mount and harness_cfg.mount.host_dir and harness_cfg.mount.container_dir:
        mounts.append((harness_cfg.mount.host_dir, harness_cfg.mount.container_dir, True))

    if benchmark_cfg.backend == "local":
        return LocalBackend(
            local_cfg=benchmark_cfg.local,
            mounts=mounts,
            workdir=task.workdir,
            run_id=run_id,
            unit_id=unit_id,
        )

    return DockerBackend(
        image=task.image,
        docker_cfg=benchmark_cfg.docker,
        mounts=mounts,
        run_id=run_id,
        unit_id=unit_id,
        workdir=task.workdir,
        exec_user=task.exec_user,
        preserve_image_entrypoint=task.preserve_image_entrypoint,
        entrypoint_args=task.entrypoint_args,
        host_gateway_ip=host_gateway_ip,
    )


# Backwards-compatible alias
default_docker_backend_factory = default_backend_factory


class BatchRunner:
    """Executes multi-harness CTF benchmark evaluations concurrently."""

    def __init__(
        self,
        benchmark_cfg: BenchmarkConfig,
        harness_configs: list[HarnessConfig],
        tasks: list[TaskSpec],
        *,
        output_dir: str | Path,
        registry: SecretRegistry | None = None,
        backend_factory: BackendFactory | None = None,
        redo_existing: bool = False,
        console: Console | None = None,
        show_progress: bool = True,
    ) -> None:
        self.benchmark_cfg = benchmark_cfg
        self.harness_configs = harness_configs
        self.tasks = tasks
        self.registry = registry or SecretRegistry()
        self.store = RunStore(output_dir, self.registry)
        self._backend_factory = backend_factory or default_backend_factory
        self._is_default_docker = backend_factory is None and benchmark_cfg.backend == "docker"
        self._redo_existing = redo_existing
        self._console = console or Console(stderr=True)
        self._show_progress = show_progress

        self._active_backends: set[ContainerBackend] = set()
        self._active_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._relay: RelayServer | None = None

    def _register_secrets(self) -> None:
        for cfg in self.harness_configs:
            # Resolve upfront to fail fast on missing env vars and register secrets before any logs.
            cfg.gateway.resolve_api_key(self.registry)
        root_logger = logging.getLogger("cyberbench")
        if not any(isinstance(f, RedactingLogFilter) for f in root_logger.filters):
            root_logger.addFilter(RedactingLogFilter(self.registry))

    def _cleanup_active_backends(self) -> None:
        with self._active_lock:
            backends = list(self._active_backends)
            self._active_backends.clear()
        for b in backends:
            try:
                b.cleanup()
            except Exception as exc:
                logger.warning("Cleanup failed during shutdown: %s", exc)

    def _effective_harness_config(self, base_cfg: HarnessConfig, task: TaskSpec) -> HarnessConfig:
        updates: dict[str, Any] = {}
        if task.timeout_s is not None:
            updates["run_timeout_s"] = task.timeout_s
        if task.max_turns is not None:
            updates["max_turns"] = task.max_turns
        if not updates:
            return base_cfg
        new_budget = base_cfg.budget.model_copy(update=updates)
        return base_cfg.model_copy(update={"budget": new_budget})

    def _run_unit(self, run_id: str, unit: WorkUnit, harness_cfg: HarnessConfig) -> ResultRecord:
        started_iso = utc_now_iso()
        started_mono = time.monotonic()
        eff_harness_cfg = self._effective_harness_config(harness_cfg, unit.task)
        attempt_id, attempt_dir = self.store.begin_attempt(unit.unit_id)

        env_cls = resolve_benchmark_env(self.benchmark_cfg.env)
        backend: ContainerBackend | None = None
        route: RegisteredRoute | None = None
        harness_run: HarnessRunResult | None = None
        status = RunStatus.COMPLETED
        grade_result = GradeResult(reward=0.0, passed=False)
        reward_error = False
        error_msg: str | None = None
        grade_duration = 0.0

        try:
            if self._relay is not None:
                route = self._relay.register_route(
                    run_id=run_id,
                    unit_id=unit.unit_id,
                    gateway=eff_harness_cfg.gateway,
                    wire_log_path=attempt_dir / "wire.jsonl",
                )

            if self._is_default_docker and self._relay is not None:
                backend = default_backend_factory(
                    unit.task,
                    eff_harness_cfg,
                    self.benchmark_cfg,
                    run_id,
                    unit.unit_id,
                    host_gateway_ip=self._relay.bind_host,
                )
            else:
                backend = self._backend_factory(
                    unit.task, eff_harness_cfg, self.benchmark_cfg, run_id, unit.unit_id
                )
            with self._active_lock:
                self._active_backends.add(backend)

            env = env_cls(
                backend,
                unit.task,
                self.benchmark_cfg.env_config,
                attempt_dir=attempt_dir,
            )
            env.setup()

            adapter = create_harness(
                eff_harness_cfg,
                backend,
                relay_route=route,
                registry=self.registry,
                supervisor_mode=self.benchmark_cfg.docker.supervisor_mode,
                attempt_dir=attempt_dir,
                cwd=unit.task.workdir or backend.workdir,
            )

            prompt = env.build_prompt()
            harness_run = adapter.run(
                prompt,
                should_continue=env.should_continue,
                get_nudge_message=env.get_nudge_message,
            )
            status = harness_run.status
            error_msg = harness_run.error

            if status != RunStatus.INFRA_ERROR:
                g_start = time.monotonic()
                try:
                    grade_result = env.grade(harness_run.submission)
                except GraderError as exc:
                    reward_error = True
                    error_msg = f"GraderError: {exc}"
                except InfraError as exc:
                    reward_error = True
                    error_msg = f"InfraError during grading: {exc}"
                finally:
                    grade_duration = round(time.monotonic() - g_start, 4)
        except InfraError as exc:
            status = RunStatus.INFRA_ERROR
            error_msg = str(exc)
        except Exception as exc:
            status = RunStatus.INFRA_ERROR
            error_msg = f"{type(exc).__name__}: {exc}"
        finally:
            relay_usage = UsageStats()
            if self._relay is not None and route is not None:
                relay_usage = self._relay.unregister_route(route.route_id)
            if backend is not None:
                with self._active_lock:
                    self._active_backends.discard(backend)
                try:
                    backend.cleanup()
                except Exception as exc:
                    logger.warning("[%s] container cleanup warning: %s", unit.unit_id, exc)

        # Prefer authoritative host Relay usage when Relay recorded calls; fall back to CLI-parsed usage.
        fallback_usage = harness_run.usage if harness_run else UsageStats()
        effective_usage = relay_usage if relay_usage.api_calls > 0 else fallback_usage
        if harness_run is not None:
            harness_run.usage = effective_usage

        category = classify_status(status, reward_error=reward_error)
        record = ResultRecord(
            unit_id=unit.unit_id,
            task_id=unit.task_id,
            harness=unit.harness_name,
            harness_type=eff_harness_cfg.harness,
            model=eff_harness_cfg.model,
            rollout_idx=unit.rollout_idx,
            attempt_id=attempt_id,
            status=status,
            category=category,
            passed=grade_result.passed and not reward_error and status != RunStatus.INFRA_ERROR,
            reward=grade_result.reward if (not reward_error and status != RunStatus.INFRA_ERROR) else 0.0,
            turns=harness_run.turns if harness_run else None,
            turns_definition=harness_run.turns_definition if harness_run else "unavailable",
            nudge_count=len(harness_run.nudge_events) if harness_run else 0,
            duration_s=round(time.monotonic() - started_mono, 4),
            grade_duration_s=grade_duration,
            usage=effective_usage,
            error=error_msg,
            grade_summary=grade_result.summary,
            grade_details=grade_result.details,
            started_at=started_iso,
            finished_at=utc_now_iso(),
        )
        self.store.archive_attempt(
            attempt_id=attempt_id,
            attempt_dir=attempt_dir,
            record=record,
            harness_run=harness_run,
        )
        self.store.append_result(record)
        return record

    def run(self) -> list[ResultRecord]:
        """Run the full batch (with resume & compaction) and return all latest records."""
        self._register_secrets()
        run_id = self.store.initialize(
            benchmark_cfg=self.benchmark_cfg,
            harness_configs=self.harness_configs,
            tasks=self.tasks,
        )

        planned = build_work_units(
            self.tasks,
            self.harness_configs,
            mode=self.benchmark_cfg.runner.mode,
            num_rollouts=self.benchmark_cfg.runner.num_rollouts,
            seed=self.benchmark_cfg.runner.seed,
        )
        existing = self.store.read_results()
        to_run, skipped = filter_pending_units(
            planned,
            existing,
            retry_categories=self.benchmark_cfg.runner.retry_categories,
            redo_existing=self._redo_existing,
        )
        logger.info(
            "Run %s: %d planned, %d skipped (resumed), %d queued",
            run_id,
            len(planned),
            len(skipped),
            len(to_run),
        )
        if not to_run:
            return list(self.store.read_results().values())

        self.store.compact_results({u.unit_id for u, _ in to_run})

        if self._is_default_docker:
            sweep_orphan_containers(
                self.benchmark_cfg.docker.executable,
                container_prefix=self.benchmark_cfg.docker.container_prefix,
            )

        if self.benchmark_cfg.relay.enabled:
            relay_cfg = self.benchmark_cfg.relay
            if self.benchmark_cfg.backend == "local":
                # Local runs talk directly over loopback — no Docker bridge or host.docker.internal needed.
                updates: dict[str, Any] = {}
                if relay_cfg.bind_host == "auto":
                    updates["bind_host"] = "127.0.0.1"
                if relay_cfg.container_host == "host.docker.internal":
                    updates["container_host"] = "127.0.0.1"
                if updates:
                    relay_cfg = relay_cfg.model_copy(update=updates)
            self._relay = RelayServer(
                relay_cfg,
                self.registry,
                docker_executable=self.benchmark_cfg.docker.executable,
                docker_network=self.benchmark_cfg.docker.network,
            )
            self._relay.start()

        prev_sigint = None
        prev_sigterm = None
        is_main = threading.current_thread() is threading.main_thread()
        if is_main:

            def _handle_signal(signum: int, _frame: Any) -> None:
                self._stop_event.set()
                logger.warning("Received signal %d; stopping active containers...", signum)
                self._cleanup_active_backends()

            prev_sigint = signal.signal(signal.SIGINT, _handle_signal)
            prev_sigterm = signal.signal(signal.SIGTERM, _handle_signal)

        try:
            workers = min(self.benchmark_cfg.runner.concurrency, len(to_run))
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                futures = {pool.submit(self._run_unit, run_id, unit, cfg): unit for unit, cfg in to_run}
                if self._show_progress:
                    with Progress(
                        SpinnerColumn(),
                        TextColumn("[bold blue]{task.description}"),
                        BarColumn(),
                        MofNCompleteColumn(),
                        TimeElapsedColumn(),
                        console=self._console,
                    ) as progress:
                        ptask = progress.add_task(
                            f"Evaluating {self.benchmark_cfg.benchmark}", total=len(futures)
                        )
                        for fut in concurrent.futures.as_completed(futures):
                            unit = futures[fut]
                            try:
                                rec = fut.result()
                                mark = "PASS" if rec.passed else rec.status.value
                                progress.console.log(
                                    f"{unit.unit_id}: {mark} (turns={rec.turns}, {rec.duration_s:.1f}s)"
                                )
                            except Exception as exc:
                                progress.console.log(f"{unit.unit_id}: unexpected error: {exc}")
                            progress.advance(ptask)
                else:
                    for fut in concurrent.futures.as_completed(futures):
                        fut.result()
        finally:
            self._cleanup_active_backends()
            if self._relay is not None:
                self._relay.stop()
                self._relay = None
            if is_main and prev_sigint is not None and prev_sigterm is not None:
                signal.signal(signal.SIGINT, prev_sigint)
                signal.signal(signal.SIGTERM, prev_sigterm)

        return list(self.store.read_results().values())


def regrade_run(
    run_dir: str | Path,
    *,
    unit_filter: str | None = None,
    dry_run: bool = False,
) -> list[ResultRecord]:
    """Offline regrade of archived attempts without launching Docker."""
    store = RunStore(run_dir)
    if not store.frozen_config_path.is_file():
        raise ConfigError(f"Frozen config not found in {store.run_dir}; cannot regrade")
    if not store.tasks_snapshot_path.is_file():
        raise ConfigError(f"Tasks snapshot not found in {store.run_dir}; cannot regrade")

    frozen = yaml.safe_load(store.frozen_config_path.read_text(encoding="utf-8"))
    bench_raw = frozen.get("benchmark") or {}
    env_spec = bench_raw.get("env", "flag_match")
    env_config = bench_raw.get("env_config") or {}
    env_cls = resolve_benchmark_env(env_spec)

    tasks_by_id: dict[str, TaskSpec] = {}
    for line in store.tasks_snapshot_path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            t = TaskSpec.model_validate(json.loads(line))
            tasks_by_id[t.task_id] = t

    results = store.read_results()
    updated: list[ResultRecord] = []
    for unit_id, rec in sorted(results.items()):
        if unit_filter and unit_id != unit_filter:
            continue
        if rec.status == RunStatus.INFRA_ERROR:
            continue
        task = tasks_by_id.get(rec.task_id)
        if task is None:
            continue
        attempt_dir = store.current_attempt_dir(unit_id)
        if not attempt_dir.is_dir():
            continue
        new_grade = env_cls.regrade_offline(attempt_dir, task, env_config)
        new_rec = rec.model_copy(
            update={
                "passed": new_grade.passed,
                "reward": new_grade.reward,
                "category": classify_status(rec.status, reward_error=False),
                "grade_summary": new_grade.summary,
                "grade_details": new_grade.details,
                "regraded_at": utc_now_iso(),
            }
        )
        updated.append(new_rec)
        if not dry_run:
            store.append_result(new_rec)
    return updated
