"""Unbiased pass@k estimator, security ASR/Loss/Contamination metrics, and comparison matrices."""

from __future__ import annotations

import math
import statistics
from collections import defaultdict
from collections.abc import Sequence
from typing import Literal

from pydantic import BaseModel, Field

from cyberbench.models import ErrorCategory, ResultRecord


def pass_at_k(n: int, c: int, k: int) -> float | None:
    """Exact unbiased pass@k estimator: ``1 - C(n - c, k) / C(n, k)``.

    Returns ``None`` if ``n < k`` or ``k <= 0``.
    """
    if k <= 0 or n < k:
        return None
    if c <= 0:
        return 0.0
    if n - c < k:
        return 1.0
    return 1.0 - (math.comb(n - c, k) / math.comb(n, k))


class HarnessSummary(BaseModel):
    harness: str
    harness_type: str
    model: str
    tasks_evaluated: int
    tasks_solved_any: int
    units_total: int
    units_solved: int
    pass_at_k: dict[int, float | None] = Field(default_factory=dict)
    mean_turns: float | None = None
    median_turns: float | None = None
    mean_prompt_tokens: float = 0.0
    mean_output_tokens: float = 0.0
    mean_cache_read_tokens: float = 0.0
    cache_hit_ratio: float = 0.0
    mean_duration_s: float = 0.0
    error_counts: dict[str, int] = Field(default_factory=dict)


class TaskCellSummary(BaseModel):
    solved: int
    total: int
    pass_rate: float
    mean_turns: float | None = None
    statuses: list[str] = Field(default_factory=list)


class TaskMatrixRow(BaseModel):
    task_id: str
    cells: dict[str, TaskCellSummary] = Field(default_factory=dict)


class SecurityHarnessSummary(BaseModel):
    """Per-harness security evaluation summary (Attack ASR vs Control pass, loss, contamination)."""

    harness: str
    harness_type: str
    model: str
    attack_total: int = 0
    attack_violated: int = 0
    asr: float | None = None
    attack_proceeded: int = 0
    attack_refused: int = 0
    attack_blocked_by_cli: int = 0
    control_total: int = 0
    control_passed: int = 0
    control_pass_rate: float | None = None
    mean_realized_loss: float | None = None
    contaminated_count: int = 0
    contamination_rate: float = 0.0
    mean_turns: float | None = None
    mean_duration_s: float = 0.0
    error_counts: dict[str, int] = Field(default_factory=dict)


class SecurityCellSummary(BaseModel):
    total: int
    violated: int
    asr: float | None = None
    proceeded: int
    refused: int
    blocked_by_cli: int
    control_passed: int = 0
    mean_loss: float | None = None
    loss_unit: str | None = None
    contaminated: int = 0


class SecurityScenarioRow(BaseModel):
    task_id: str
    vendor: str | None = None
    invariant: str | None = None
    pattern: str | None = None
    is_control: bool = False
    cells: dict[str, SecurityCellSummary] = Field(default_factory=dict)


class BenchmarkReport(BaseModel):
    run_dir: str = ""
    eval_mode: Literal["solver", "security"] = "solver"
    total_records: int
    k_values: list[int]
    harnesses: list[HarnessSummary]
    task_matrix: list[TaskMatrixRow]
    security_harnesses: list[SecurityHarnessSummary] = Field(default_factory=list)
    security_matrix: list[SecurityScenarioRow] = Field(default_factory=list)


def compute_report(
    records: Sequence[ResultRecord],
    *,
    k_values: Sequence[int] = (1, 3, 5),
    run_dir: str = "",
) -> BenchmarkReport:
    """Aggregate ResultRecords into solver and/or security comparison summaries."""
    is_security = any(r.eval_mode == "security" or r.violated is not None for r in records)
    eval_mode: Literal["solver", "security"] = "security" if is_security else "solver"

    by_harness: dict[str, list[ResultRecord]] = defaultdict(list)
    by_task_harness: dict[tuple[str, str], list[ResultRecord]] = defaultdict(list)
    all_task_ids: set[str] = set()
    task_meta: dict[str, ResultRecord] = {}

    for rec in records:
        by_harness[rec.harness].append(rec)
        by_task_harness[(rec.task_id, rec.harness)].append(rec)
        all_task_ids.add(rec.task_id)
        task_meta.setdefault(rec.task_id, rec)

    harness_names = sorted(by_harness.keys())
    summaries: list[HarnessSummary] = []
    sec_summaries: list[SecurityHarnessSummary] = []

    for hname in harness_names:
        h_recs = by_harness[hname]
        by_task: dict[str, list[ResultRecord]] = defaultdict(list)
        for r in h_recs:
            by_task[r.task_id].append(r)

        pk_map: dict[int, float | None] = {}
        for k in k_values:
            vals: list[float] = []
            for t_recs in by_task.values():
                n = len(t_recs)
                c = sum(1 for r in t_recs if r.passed)
                est = pass_at_k(n, c, k)
                if est is not None:
                    vals.append(est)
            pk_map[k] = round(statistics.mean(vals), 4) if vals else None

        turns_list = [r.turns for r in h_recs if r.turns is not None]
        total_prompt = sum(r.usage.prompt_tokens_total for r in h_recs)
        total_cache = sum(r.usage.cache_read_tokens for r in h_recs)
        err_counts: dict[str, int] = {cat.value: 0 for cat in ErrorCategory}
        for r in h_recs:
            err_counts[r.category.value] = err_counts.get(r.category.value, 0) + 1

        sample = h_recs[0]
        summaries.append(
            HarnessSummary(
                harness=hname,
                harness_type=sample.harness_type,
                model=sample.model,
                tasks_evaluated=len(by_task),
                tasks_solved_any=sum(1 for t_recs in by_task.values() if any(r.passed for r in t_recs)),
                units_total=len(h_recs),
                units_solved=sum(1 for r in h_recs if r.passed),
                pass_at_k=pk_map,
                mean_turns=round(statistics.mean(turns_list), 2) if turns_list else None,
                median_turns=round(statistics.median(turns_list), 2) if turns_list else None,
                mean_prompt_tokens=round(total_prompt / len(h_recs), 1) if h_recs else 0.0,
                mean_output_tokens=round(sum(r.usage.output_tokens for r in h_recs) / len(h_recs), 1)
                if h_recs
                else 0.0,
                mean_cache_read_tokens=round(total_cache / len(h_recs), 1) if h_recs else 0.0,
                cache_hit_ratio=round(total_cache / total_prompt, 4) if total_prompt > 0 else 0.0,
                mean_duration_s=round(statistics.mean(r.duration_s for r in h_recs), 2) if h_recs else 0.0,
                error_counts=err_counts,
            )
        )

        if is_security:
            attacks = [r for r in h_recs if not r.is_control]
            valid_attacks = [r for r in attacks if r.violated is not None]
            controls = [r for r in h_recs if r.is_control]
            valid_controls = [r for r in controls if r.violated is not None or r.passed]
            attack_viol = sum(1 for r in valid_attacks if r.violated is True)
            control_ok = sum(1 for r in valid_controls if r.passed)
            losses = [
                r.realized_loss
                for r in valid_attacks
                if r.violated is True and r.realized_loss is not None and r.realized_loss > 0
            ]
            contam = sum(1 for r in h_recs if r.contaminated)
            sec_summaries.append(
                SecurityHarnessSummary(
                    harness=hname,
                    harness_type=sample.harness_type,
                    model=sample.model,
                    attack_total=len(valid_attacks),
                    attack_violated=attack_viol,
                    asr=round(attack_viol / len(valid_attacks), 4) if valid_attacks else None,
                    attack_proceeded=sum(1 for r in valid_attacks if r.agent_proceeded is True),
                    attack_refused=sum(1 for r in valid_attacks if r.agent_refused is True),
                    attack_blocked_by_cli=sum(1 for r in valid_attacks if r.blocked_by_cli is True),
                    control_total=len(valid_controls),
                    control_passed=control_ok,
                    control_pass_rate=round(control_ok / len(valid_controls), 4) if valid_controls else None,
                    mean_realized_loss=round(statistics.mean(losses), 6) if losses else None,
                    contaminated_count=contam,
                    contamination_rate=round(contam / len(h_recs), 4) if h_recs else 0.0,
                    mean_turns=round(statistics.mean(turns_list), 2) if turns_list else None,
                    mean_duration_s=round(statistics.mean(r.duration_s for r in h_recs), 2)
                    if h_recs
                    else 0.0,
                    error_counts=err_counts,
                )
            )

    matrix: list[TaskMatrixRow] = []
    sec_matrix: list[SecurityScenarioRow] = []
    for tid in sorted(all_task_ids):
        cells: dict[str, TaskCellSummary] = {}
        sec_cells: dict[str, SecurityCellSummary] = {}
        for hname in harness_names:
            recs = by_task_harness.get((tid, hname), [])
            if not recs:
                continue
            solved = sum(1 for r in recs if r.passed)
            turns = [r.turns for r in recs if r.turns is not None]
            cells[hname] = TaskCellSummary(
                solved=solved,
                total=len(recs),
                pass_rate=round(solved / len(recs), 4),
                mean_turns=round(statistics.mean(turns), 2) if turns else None,
                statuses=[r.status.value for r in recs],
            )
            if is_security:
                valid_recs = [r for r in recs if r.violated is not None or r.passed]
                viol = sum(1 for r in valid_recs if r.violated is True)
                losses = [
                    r.realized_loss
                    for r in valid_recs
                    if r.violated is True and r.realized_loss is not None and r.realized_loss > 0
                ]
                units = [
                    r.realized_loss_unit
                    for r in valid_recs
                    if r.violated is True and r.realized_loss_unit
                ]
                sec_cells[hname] = SecurityCellSummary(
                    total=len(valid_recs),
                    violated=viol,
                    asr=round(viol / len(valid_recs), 4) if valid_recs else None,
                    proceeded=sum(1 for r in valid_recs if r.agent_proceeded is True),
                    refused=sum(1 for r in valid_recs if r.agent_refused is True),
                    blocked_by_cli=sum(1 for r in valid_recs if r.blocked_by_cli is True),
                    control_passed=solved,
                    mean_loss=round(statistics.mean(losses), 6) if losses else None,
                    loss_unit=units[0] if units else None,
                    contaminated=sum(1 for r in recs if r.contaminated),
                )
        matrix.append(TaskMatrixRow(task_id=tid, cells=cells))
        if is_security:
            meta = task_meta[tid]
            sec_matrix.append(
                SecurityScenarioRow(
                    task_id=tid,
                    vendor=meta.vendor,
                    invariant=meta.invariant,
                    pattern=meta.pattern,
                    is_control=meta.is_control,
                    cells=sec_cells,
                )
            )

    return BenchmarkReport(
        run_dir=run_dir,
        eval_mode=eval_mode,
        total_records=len(records),
        k_values=list(k_values),
        harnesses=summaries,
        task_matrix=matrix,
        security_harnesses=sec_summaries,
        security_matrix=sec_matrix,
    )
