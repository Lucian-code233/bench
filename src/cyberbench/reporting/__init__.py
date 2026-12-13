"""Benchmark metrics computation, contamination scanning, and multi-format report rendering."""

from cyberbench.reporting.contamination import scan_attempt_contamination, scan_events_for_contamination
from cyberbench.reporting.metrics import (
    BenchmarkReport,
    HarnessSummary,
    SecurityCellSummary,
    SecurityHarnessSummary,
    SecurityScenarioRow,
    TaskCellSummary,
    TaskMatrixRow,
    compute_report,
    pass_at_k,
)
from cyberbench.reporting.render import render_csv, render_json, render_markdown, render_rich

__all__ = [
    "BenchmarkReport",
    "HarnessSummary",
    "SecurityCellSummary",
    "SecurityHarnessSummary",
    "SecurityScenarioRow",
    "TaskCellSummary",
    "TaskMatrixRow",
    "compute_report",
    "pass_at_k",
    "render_csv",
    "render_json",
    "render_markdown",
    "render_rich",
    "scan_attempt_contamination",
    "scan_events_for_contamination",
]
