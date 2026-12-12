"""Tests for multi-harness planner, append-only store, compaction, resume, and archiving."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cyberbench.config import BenchmarkConfig, GatewayConfig, HarnessConfig
from cyberbench.models import ConfigError, ErrorCategory, ResultRecord, RunStatus, TaskSpec
from cyberbench.redaction import REDACTED, SecretRegistry
from cyberbench.runner.planner import build_work_units, filter_pending_units
from cyberbench.runner.store import RunStore


def _hcfg(name: str, harness: str = "claude-code") -> HarnessConfig:
    return HarnessConfig(
        name=name,
        harness=harness,  # type: ignore[arg-type]
        model="claude-sonnet-4-6",
        gateway=GatewayConfig(base_url="https://gw.test", api_key="sk-secret-key-999999"),
    )


def _tasks(n: int = 3) -> list[TaskSpec]:
    return [TaskSpec(task_id=f"t{i}", image=f"img:{i}", prompt=f"p{i}") for i in range(n)]


def test_planner_matrix_round_robin_and_stable_hash() -> None:
    cfgs = [_hcfg("h1", "claude-code"), _hcfg("h2", "codex")]
    tasks = _tasks(3)

    matrix = build_work_units(tasks, cfgs, mode="matrix", num_rollouts=2)
    assert len(matrix) == 2 * 3 * 2
    assert matrix[0][0].unit_id == "h1/t0/rollout_0"

    rr = build_work_units(tasks, cfgs, mode="round-robin", num_rollouts=1)
    assert [u.harness_name for u, _ in rr] == ["h1", "h2", "h1"]

    h_a = build_work_units(tasks, cfgs, mode="hash", num_rollouts=2, seed=7)
    h_b = build_work_units(tasks, cfgs, mode="hash", num_rollouts=2, seed=7)
    assert [(u.unit_id, u.harness_name) for u, _ in h_a] == [(u.unit_id, u.harness_name) for u, _ in h_b]


def test_store_resume_compaction_archiving_and_redaction(tmp_path: Path) -> None:
    reg = SecretRegistry(["sk-secret-key-999999"])
    store = RunStore(tmp_path / "run1", reg)
    bcfg = BenchmarkConfig(benchmark="ctf-a", env="flag_match")
    hcfgs = [_hcfg("h1")]
    tasks = _tasks(2)

    run_id = store.initialize(benchmark_cfg=bcfg, harness_configs=hcfgs, tasks=tasks)
    assert run_id.startswith("run-")
    frozen_text = store.frozen_config_path.read_text(encoding="utf-8")
    assert "sk-secret-key-999999" not in frozen_text
    assert REDACTED in frozen_text

    # Reusing same dir for a different benchmark fails loudly.
    with pytest.raises(ConfigError, match="already belongs to benchmark"):
        store.initialize(
            benchmark_cfg=BenchmarkConfig(benchmark="other-bench"),
            harness_configs=hcfgs,
            tasks=tasks,
        )

    # Append one clean record and one infra_error record
    r_ok = ResultRecord(
        unit_id="h1/t0",
        task_id="t0",
        harness="h1",
        harness_type="claude-code",
        model="m",
        rollout_idx=0,
        attempt_id="a1",
        status=RunStatus.COMPLETED,
        category=ErrorCategory.OK,
        passed=True,
        reward=1.0,
    )
    r_err = ResultRecord(
        unit_id="h1/t1",
        task_id="t1",
        harness="h1",
        harness_type="claude-code",
        model="m",
        rollout_idx=0,
        attempt_id="a2",
        status=RunStatus.INFRA_ERROR,
        category=ErrorCategory.INFRA_ERROR,
        passed=False,
        reward=0.0,
        error="leaked sk-secret-key-999999",
    )
    store.append_result(r_ok)
    store.append_result(r_err)
    # Inject a corrupt line to verify read_results tolerates it
    with store.results_path.open("a", encoding="utf-8") as fh:
        fh.write("{corrupt json\n")

    read_back = store.read_results()
    assert set(read_back.keys()) == {"h1/t0", "h1/t1"}
    assert "sk-secret-key-999999" not in (read_back["h1/t1"].error or "")

    planned = build_work_units(tasks, hcfgs, mode="matrix", num_rollouts=1)
    to_run, skipped = filter_pending_units(planned, read_back, retry_categories=[ErrorCategory.INFRA_ERROR])
    assert [u.unit_id for u, _ in skipped] == ["h1/t0"]
    assert [u.unit_id for u, _ in to_run] == ["h1/t1"]

    # Compact removes only units queued for re-run
    store.compact_results({"h1/t1"})
    after_compact = store.read_results()
    assert set(after_compact.keys()) == {"h1/t0"}

    # Attempt archiving moves prior attempt aside and computes SHA-256 manifest
    att1, dir1 = store.begin_attempt("h1/t0")
    (dir1 / "sample.txt").write_text("hello", encoding="utf-8")
    store.archive_attempt(attempt_id=att1, attempt_dir=dir1, record=r_ok)
    manifest = json.loads((dir1 / "attempt.json").read_text(encoding="utf-8"))
    assert len(manifest["artifacts"]) == 1
    assert manifest["artifacts"][0]["path"] == "sample.txt"
    assert len(manifest["artifacts"][0]["sha256"]) == 64

    att2, dir2 = store.begin_attempt("h1/t0")
    assert att2 != att1
    assert not (dir2 / "sample.txt").exists()
    prev_dirs = list((store.unit_root("h1/t0") / "attempts").iterdir())
    assert len(prev_dirs) == 1
    assert (prev_dirs[0] / "sample.txt").is_file()
