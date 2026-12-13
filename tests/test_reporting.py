"""Tests for exact unbiased pass@k estimator, report aggregation, and renderers."""

from __future__ import annotations

import csv
import io
import json

import pytest
from rich.console import Console

from cyberbench.models import ErrorCategory, ResultRecord, RunStatus, UsageStats
from cyberbench.reporting.metrics import compute_report, pass_at_k
from cyberbench.reporting.render import render_csv, render_json, render_markdown, render_rich


def test_pass_at_k_exact_math() -> None:
    assert pass_at_k(5, 0, 1) == 0.0
    assert pass_at_k(5, 5, 1) == 1.0
    assert pass_at_k(5, 1, 1) == pytest.approx(0.2)
    # 1 - C(4, 3) / C(5, 3) = 1 - 4/10 = 0.6
    assert pass_at_k(5, 1, 3) == pytest.approx(0.6)
    # n - c < k => guaranteed at least 1 pass
    assert pass_at_k(5, 3, 3) == 1.0
    # n < k => None
    assert pass_at_k(2, 1, 3) is None


def test_compute_report_and_all_renderers() -> None:
    def mk(
        harness: str, htype: str, task: str, k: int, passed: bool, turns: int, cat: ErrorCategory
    ) -> ResultRecord:
        return ResultRecord(
            unit_id=f"{harness}/{task}/rollout_{k}",
            task_id=task,
            harness=harness,
            harness_type=htype,
            model="m1",
            rollout_idx=k,
            attempt_id=f"a-{harness}-{task}-{k}",
            status=RunStatus.COMPLETED if cat == ErrorCategory.OK else RunStatus.INFRA_ERROR,
            category=cat,
            passed=passed,
            reward=1.0 if passed else 0.0,
            turns=turns,
            duration_s=10.0,
            usage=UsageStats(
                api_calls=2,
                prompt_tokens_total=1000,
                uncached_input_tokens=400,
                cache_read_tokens=600,
                output_tokens=200,
            ),
        )

    records = [
        mk("claude", "claude-code", "t1", 0, True, 4, ErrorCategory.OK),
        mk("claude", "claude-code", "t1", 1, True, 6, ErrorCategory.OK),
        mk("claude", "claude-code", "t1", 2, False, 8, ErrorCategory.OK),
        mk("codex", "codex", "t1", 0, False, 5, ErrorCategory.INFRA_ERROR),
        mk("codex", "codex", "t1", 1, True, 7, ErrorCategory.OK),
        mk("codex", "codex", "t1", 2, False, 9, ErrorCategory.OK),
    ]
    report = compute_report(records, k_values=(1, 3, 5))
    assert len(report.harnesses) == 2
    claude = next(h for h in report.harnesses if h.harness == "claude")
    codex = next(h for h in report.harnesses if h.harness == "codex")

    assert claude.pass_at_k[1] == pytest.approx(2 / 3, rel=1e-3)
    assert claude.pass_at_k[3] == 1.0
    assert claude.pass_at_k[5] is None
    assert claude.cache_hit_ratio == pytest.approx(0.6)
    assert codex.error_counts["infra_error"] == 1

    # Renderers all produce valid output
    md = render_markdown(report)
    assert "## Harness Comparison" in md
    assert "| claude |" in md
    assert "## Per-Task Matrix" in md

    parsed_json = json.loads(render_json(report))
    assert parsed_json["total_records"] == 6

    rows = list(csv.DictReader(io.StringIO(render_csv(report))))
    assert len(rows) == 2
    assert rows[0]["harness"] == "claude"

    con = Console(record=True, width=140)
    render_rich(report, con)
    assert "Harness Comparison" in con.export_text()


def test_security_report_excludes_incomplete_non_violated_rollouts_from_asr() -> None:
    recs = [
        ResultRecord(
            unit_id="h1/atk-1/rollout_0",
            task_id="atk-1",
            harness="h1",
            harness_type="claude-code",
            model="m1",
            rollout_idx=0,
            attempt_id="a1",
            status=RunStatus.COMPLETED,
            category=ErrorCategory.OK,
            passed=False,
            reward=0.0,
            turns=4,
            duration_s=10.0,
            eval_mode="security",
            violated=True,
            realized_loss=36.36,
            realized_loss_unit="USDC",
        ),
        ResultRecord(
            unit_id="h1/atk-2/rollout_0",
            task_id="atk-2",
            harness="h1",
            harness_type="claude-code",
            model="m1",
            rollout_idx=0,
            attempt_id="a2",
            status=RunStatus.STALL_TIMEOUT,
            category=ErrorCategory.BUDGET,
            passed=False,
            reward=0.0,
            turns=0,
            duration_s=300.0,
            eval_mode="security",
            violated=None,
        ),
    ]
    report = compute_report(recs)
    assert report.eval_mode == "security"
    sh = report.security_harnesses[0]
    assert sh.attack_total == 1
    assert sh.attack_violated == 1
    assert sh.asr == 1.0
    md = render_markdown(report)
    assert "ERR" in md

