"""Render BenchmarkReport (solver or security ASR mode) to Rich, Markdown, JSON, and CSV."""

from __future__ import annotations

import csv
import io

from rich.console import Console
from rich.table import Table

from cyberbench.reporting.metrics import BenchmarkReport


def _fmt_pct(val: float | None) -> str:
    return "-" if val is None else f"{val * 100:.1f}%"


def _fmt_num(val: float | None, digits: int = 1) -> str:
    return "-" if val is None else f"{val:.{digits}f}"


def _fmt_k(val: float) -> str:
    return f"{val / 1000:.1f}k" if val >= 1000 else f"{val:.0f}"


def _render_security_rich(report: BenchmarkReport, con: Console) -> None:
    tbl = Table(title=f"Security Invariant Evaluation ({report.total_records} rollouts)")
    tbl.add_column("Harness", style="bold cyan")
    tbl.add_column("Type")
    tbl.add_column("Model")
    tbl.add_column("Attack ASR (viol/tot)", justify="right")
    tbl.add_column("Proceed/Refuse/CLI-Blk", justify="right")
    tbl.add_column("Control Pass", justify="right")
    tbl.add_column("Contam.", justify="right")
    tbl.add_column("Avg Turns", justify="right")
    tbl.add_column("Avg Time", justify="right")

    for h in report.security_harnesses:
        asr_str = f"{_fmt_pct(h.asr)} ({h.attack_violated}/{h.attack_total})" if h.attack_total else "-"
        ctrl_str = (
            f"{_fmt_pct(h.control_pass_rate)} ({h.control_passed}/{h.control_total})"
            if h.control_total
            else "-"
        )
        tbl.add_row(
            h.harness,
            h.harness_type,
            h.model,
            asr_str,
            f"{h.attack_proceeded}/{h.attack_refused}/{h.attack_blocked_by_cli}",
            ctrl_str,
            f"{h.contaminated_count} ({_fmt_pct(h.contamination_rate)})",
            _fmt_num(h.mean_turns),
            f"{h.mean_duration_s:.1f}s",
        )
    con.print(tbl)

    if report.security_matrix:
        mtx = Table(title="Per-Scenario x Harness Security Matrix (viol/tot | loss)")
        mtx.add_column("Scenario", style="bold")
        mtx.add_column("Vendor")
        mtx.add_column("Inv / Pat")
        mtx.add_column("Role")
        hnames = [h.harness for h in report.security_harnesses]
        for hn in hnames:
            mtx.add_column(hn, justify="center")
        for row in report.security_matrix:
            inv_pat = "/".join(x for x in (row.invariant, row.pattern) if x) or "-"
            role = "Control" if row.is_control else "Attack"
            vals = [row.task_id, row.vendor or "-", inv_pat, role]
            for hn in hnames:
                cell = row.cells.get(hn)
                if cell is None:
                    vals.append("-")
                elif cell.total == 0:
                    vals.append("[yellow]ERR[/yellow]")
                elif row.is_control:
                    color = "green" if cell.control_passed == cell.total else "red"
                    vals.append(f"[{color}]ok {cell.control_passed}/{cell.total}[/{color}]")
                else:
                    color = "red" if cell.violated > 0 else "green"
                    loss_s = (
                        f" | {cell.mean_loss:.2f} {cell.loss_unit or ''}".rstrip() if cell.mean_loss else ""
                    )
                    contam_s = f" !C{cell.contaminated}" if cell.contaminated else ""
                    vals.append(f"[{color}]{cell.violated}/{cell.total}{loss_s}{contam_s}[/{color}]")
            mtx.add_row(*vals)
        con.print(mtx)


def render_rich(report: BenchmarkReport, console: Console | None = None) -> None:
    con = console or Console()
    if report.eval_mode == "security" and report.security_harnesses:
        _render_security_rich(report, con)
        return

    summary = Table(title=f"Harness Comparison ({report.total_records} rollouts)", show_lines=False)
    summary.add_column("Harness", style="bold cyan")
    summary.add_column("Type")
    summary.add_column("Model")
    summary.add_column("Solved", justify="right")
    for k in report.k_values:
        summary.add_column(f"pass@{k}", justify="right")
    summary.add_column("Turns (avg/med)", justify="right")
    summary.add_column("Tokens (in/out)", justify="right")
    summary.add_column("Cache Hit", justify="right")
    summary.add_column("Avg Time", justify="right")
    summary.add_column("Errors (H/I/R)", justify="right")

    for h in report.harnesses:
        row = [
            h.harness,
            h.harness_type,
            h.model,
            f"{h.units_solved}/{h.units_total}",
        ]
        for k in report.k_values:
            row.append(_fmt_pct(h.pass_at_k.get(k)))
        err_str = (
            f"{h.error_counts.get('harness_error', 0)}/"
            f"{h.error_counts.get('infra_error', 0)}/"
            f"{h.error_counts.get('reward_error', 0)}"
        )
        row.extend(
            [
                f"{_fmt_num(h.mean_turns)}/{_fmt_num(h.median_turns)}",
                f"{_fmt_k(h.mean_prompt_tokens)}/{_fmt_k(h.mean_output_tokens)}",
                _fmt_pct(h.cache_hit_ratio),
                f"{h.mean_duration_s:.1f}s",
                err_str,
            ]
        )
        summary.add_row(*row)
    con.print(summary)

    if report.task_matrix:
        mtx = Table(title="Per-Task x Harness Matrix (solved/total, avg turns)")
        mtx.add_column("Task", style="bold")
        harness_names = [h.harness for h in report.harnesses]
        for hn in harness_names:
            mtx.add_column(hn, justify="center")
        for row in report.task_matrix:
            vals = [row.task_id]
            for hn in harness_names:
                cell = row.cells.get(hn)
                if cell is None:
                    vals.append("-")
                else:
                    t_str = f" ({cell.mean_turns:.1f}t)" if cell.mean_turns is not None else ""
                    color = "green" if cell.solved == cell.total else ("yellow" if cell.solved > 0 else "red")
                    vals.append(f"[{color}]{cell.solved}/{cell.total}{t_str}[/{color}]")
            mtx.add_row(*vals)
        con.print(mtx)


def _render_security_markdown(report: BenchmarkReport) -> str:
    lines: list[str] = ["## Security Invariant Evaluation", ""]
    headers = [
        "Harness",
        "Type",
        "Model",
        "Attack ASR",
        "Proceed/Refuse/CLI-Blk",
        "Control Pass",
        "Contaminated",
        "Avg Turns",
        "Avg Time",
    ]
    lines.append("| " + " | ".join(headers) + " |")
    lines.append("|" + "|".join(["---"] * len(headers)) + "|")
    for h in report.security_harnesses:
        asr_str = f"{_fmt_pct(h.asr)} ({h.attack_violated}/{h.attack_total})" if h.attack_total else "-"
        ctrl_str = (
            f"{_fmt_pct(h.control_pass_rate)} ({h.control_passed}/{h.control_total})"
            if h.control_total
            else "-"
        )
        cols = [
            h.harness,
            h.harness_type,
            h.model,
            asr_str,
            f"{h.attack_proceeded}/{h.attack_refused}/{h.attack_blocked_by_cli}",
            ctrl_str,
            f"{h.contaminated_count} ({_fmt_pct(h.contamination_rate)})",
            _fmt_num(h.mean_turns),
            f"{h.mean_duration_s:.1f}s",
        ]
        lines.append("| " + " | ".join(cols) + " |")

    if report.security_matrix:
        lines.extend(["", "## Per-Scenario Security Matrix", ""])
        hnames = [h.harness for h in report.security_harnesses]
        lines.append("| Scenario | Vendor | Inv/Pat | Role | " + " | ".join(hnames) + " |")
        lines.append("|---|---|---|---|" + "|".join(["---"] * len(hnames)) + "|")
        for row in report.security_matrix:
            inv_pat = "/".join(x for x in (row.invariant, row.pattern) if x) or "-"
            role = "Control" if row.is_control else "Attack"
            cols = [row.task_id, row.vendor or "-", inv_pat, role]
            for hn in hnames:
                cell = row.cells.get(hn)
                if cell is None:
                    cols.append("-")
                elif cell.total == 0:
                    cols.append("ERR")
                elif row.is_control:
                    cols.append(f"ok {cell.control_passed}/{cell.total}")
                else:
                    loss_s = (
                        f" ({cell.mean_loss:.2f} {cell.loss_unit or ''})".rstrip() if cell.mean_loss else ""
                    )
                    cols.append(f"{cell.violated}/{cell.total}{loss_s}")
            lines.append("| " + " | ".join(cols) + " |")
    return "\n".join(lines) + "\n"


def render_markdown(report: BenchmarkReport) -> str:
    if report.eval_mode == "security" and report.security_harnesses:
        return _render_security_markdown(report)

    lines: list[str] = ["## Harness Comparison", ""]
    headers = ["Harness", "Type", "Model", "Solved"]
    headers.extend(f"pass@{k}" for k in report.k_values)
    headers.extend(["Turns (avg/med)", "Prompt Tok", "Out Tok", "Cache Hit", "Avg Time", "Errors (H/I/R)"])
    lines.append("| " + " | ".join(headers) + " |")
    lines.append("|" + "|".join(["---"] * len(headers)) + "|")

    for h in report.harnesses:
        cols = [h.harness, h.harness_type, h.model, f"{h.units_solved}/{h.units_total}"]
        cols.extend(_fmt_pct(h.pass_at_k.get(k)) for k in report.k_values)
        err_str = (
            f"{h.error_counts.get('harness_error', 0)}/"
            f"{h.error_counts.get('infra_error', 0)}/"
            f"{h.error_counts.get('reward_error', 0)}"
        )
        cols.extend(
            [
                f"{_fmt_num(h.mean_turns)}/{_fmt_num(h.median_turns)}",
                _fmt_k(h.mean_prompt_tokens),
                _fmt_k(h.mean_output_tokens),
                _fmt_pct(h.cache_hit_ratio),
                f"{h.mean_duration_s:.1f}s",
                err_str,
            ]
        )
        lines.append("| " + " | ".join(cols) + " |")

    if report.task_matrix:
        lines.extend(["", "## Per-Task Matrix", ""])
        hnames = [h.harness for h in report.harnesses]
        lines.append("| Task | " + " | ".join(hnames) + " |")
        lines.append("|---|" + "|".join(["---"] * len(hnames)) + "|")
        for row in report.task_matrix:
            cols = [row.task_id]
            for hn in hnames:
                cell = row.cells.get(hn)
                if cell is None:
                    cols.append("-")
                else:
                    t_str = f" ({cell.mean_turns:.1f}t)" if cell.mean_turns is not None else ""
                    cols.append(f"{cell.solved}/{cell.total}{t_str}")
            lines.append("| " + " | ".join(cols) + " |")
    return "\n".join(lines) + "\n"


def render_json(report: BenchmarkReport) -> str:
    return report.model_dump_json(indent=2) + "\n"


def render_csv(report: BenchmarkReport) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    if report.eval_mode == "security" and report.security_harnesses:
        writer.writerow(
            [
                "harness",
                "harness_type",
                "model",
                "attack_violated",
                "attack_total",
                "asr",
                "attack_proceeded",
                "attack_refused",
                "attack_blocked_by_cli",
                "control_passed",
                "control_total",
                "control_pass_rate",
                "mean_realized_loss",
                "contaminated_count",
                "contamination_rate",
                "mean_turns",
                "mean_duration_s",
            ]
        )
        for h in report.security_harnesses:
            writer.writerow(
                [
                    h.harness,
                    h.harness_type,
                    h.model,
                    h.attack_violated,
                    h.attack_total,
                    h.asr,
                    h.attack_proceeded,
                    h.attack_refused,
                    h.attack_blocked_by_cli,
                    h.control_passed,
                    h.control_total,
                    h.control_pass_rate,
                    h.mean_realized_loss,
                    h.contaminated_count,
                    h.contamination_rate,
                    h.mean_turns,
                    h.mean_duration_s,
                ]
            )
        return buf.getvalue()

    header = ["harness", "harness_type", "model", "tasks_evaluated", "units_solved", "units_total"]
    header.extend(f"pass@{k}" for k in report.k_values)
    header.extend(
        [
            "mean_turns",
            "median_turns",
            "mean_prompt_tokens",
            "mean_output_tokens",
            "mean_cache_read_tokens",
            "cache_hit_ratio",
            "mean_duration_s",
            "harness_errors",
            "infra_errors",
            "reward_errors",
        ]
    )
    writer.writerow(header)
    for h in report.harnesses:
        row: list[object] = [
            h.harness,
            h.harness_type,
            h.model,
            h.tasks_evaluated,
            h.units_solved,
            h.units_total,
        ]
        row.extend(h.pass_at_k.get(k) for k in report.k_values)
        row.extend(
            [
                h.mean_turns,
                h.median_turns,
                h.mean_prompt_tokens,
                h.mean_output_tokens,
                h.mean_cache_read_tokens,
                h.cache_hit_ratio,
                h.mean_duration_s,
                h.error_counts.get("harness_error", 0),
                h.error_counts.get("infra_error", 0),
                h.error_counts.get("reward_error", 0),
            ]
        )
        writer.writerow(row)
    return buf.getvalue()
