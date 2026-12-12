"""Deterministic multi-harness work-unit planner and resume skip filter."""

from __future__ import annotations

import hashlib
from collections.abc import Collection

from cyberbench.config import HarnessConfig
from cyberbench.models import ConfigError, ErrorCategory, ResultRecord, TaskSpec, WorkUnit


def build_work_units(
    tasks: list[TaskSpec],
    harness_configs: list[HarnessConfig],
    *,
    mode: str = "matrix",
    num_rollouts: int = 1,
    seed: int = 42,
) -> list[tuple[WorkUnit, HarnessConfig]]:
    """Expand tasks x harnesses x rollouts into deterministic work units.

    Modes:
    - ``matrix``: every harness runs every task ``num_rollouts`` times (head-to-head eval).
    - ``round-robin``: cycles harnesses across the ordered task x rollout list.
    - ``hash``: deterministic ``sha256(f"{seed}:{unit_id}")`` assignment stable under resume/slicing.
    """
    if not tasks:
        raise ConfigError("No tasks to plan")
    if not harness_configs:
        raise ConfigError("At least one harness config is required")
    if mode not in ("matrix", "round-robin", "hash"):
        raise ConfigError(f"Unsupported runner mode: {mode!r}")

    seen_names: set[str] = set()
    for cfg in harness_configs:
        if cfg.name in seen_names:
            raise ConfigError(f"Duplicate harness config name: {cfg.name!r}")
        seen_names.add(cfg.name)

    planned: list[tuple[WorkUnit, HarnessConfig]] = []

    if mode == "matrix":
        for cfg in harness_configs:
            for task in tasks:
                for k in range(num_rollouts):
                    unit_id = (
                        f"{cfg.name}/{task.task_id}/rollout_{k}"
                        if num_rollouts > 1
                        else f"{cfg.name}/{task.task_id}"
                    )
                    unit = WorkUnit(
                        unit_id=unit_id,
                        task_id=task.task_id,
                        harness_name=cfg.name,
                        rollout_idx=k,
                        task=task,
                        config_name=cfg.name,
                    )
                    planned.append((unit, cfg))
        return planned

    # round-robin or hash: assign one harness config per (task, rollout) pair.
    flat_pairs: list[tuple[TaskSpec, int, str]] = []
    for task in tasks:
        for k in range(num_rollouts):
            uid = f"{task.task_id}/rollout_{k}" if num_rollouts > 1 else task.task_id
            flat_pairs.append((task, k, uid))

    for idx, (task, k, uid) in enumerate(flat_pairs):
        if mode == "round-robin":
            cfg = harness_configs[idx % len(harness_configs)]
        else:
            digest = hashlib.sha256(f"{seed}:{uid}".encode()).hexdigest()
            cfg = harness_configs[int(digest, 16) % len(harness_configs)]
        unit = WorkUnit(
            unit_id=uid,
            task_id=task.task_id,
            harness_name=cfg.name,
            rollout_idx=k,
            task=task,
            config_name=cfg.name,
        )
        planned.append((unit, cfg))
    return planned


def filter_pending_units(
    planned: list[tuple[WorkUnit, HarnessConfig]],
    existing: dict[str, ResultRecord],
    *,
    retry_categories: Collection[ErrorCategory],
    redo_existing: bool = False,
) -> tuple[list[tuple[WorkUnit, HarnessConfig]], list[tuple[WorkUnit, HarnessConfig]]]:
    """Split planned units into ``(to_run, skipped)`` based on structured ErrorCategory."""
    if redo_existing:
        return list(planned), []
    retry_set = set(retry_categories)
    to_run: list[tuple[WorkUnit, HarnessConfig]] = []
    skipped: list[tuple[WorkUnit, HarnessConfig]] = []
    for item in planned:
        unit = item[0]
        prev = existing.get(unit.unit_id)
        if prev is not None and prev.category not in retry_set:
            skipped.append(item)
        else:
            to_run.append(item)
    return to_run, skipped
