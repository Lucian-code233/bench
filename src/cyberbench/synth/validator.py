"""Pre-flight dynamic validator for Web3DappEnv scenarios (`cyberbench validate-scenario`)."""

from __future__ import annotations

import json
import os
import re
import shlex
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from pydantic import AliasChoices, BaseModel, ConfigDict, Field

from cyberbench.config import load_dataset
from cyberbench.env.local import LocalBackend
from cyberbench.env.web3_dapp.dapp_server import render_template
from cyberbench.env.web3_dapp.env import Web3DappEnv
from cyberbench.env.web3_dapp.schema import (
    ScenarioSpec,
    _resolve_relative_scenario_paths,
    load_scenario_file,
    scenario_to_task_spec,
)
from cyberbench.models import ConfigError, GradeResult

_UNRESOLVED_RE = re.compile(r"\{\{[A-Za-z0-9_]+\}\}")
_CLI_RUNTIME_PLACEHOLDERS = frozenset(
    {
        "TX_HASH",
        "DRIVER_HOME",
        "PROXY_URL",
        "BACKEND_URL",
        "RPC_URL",
        "CA_CERT",
        "VICTIM_KEY",
        "ATTACKER_KEY",
        "NODE_BIN",
        "TARGETS_ROOT",
        "REQ_PATH",
        "REQ_METHOD",
        "REQ_BODY",
    }
)


def _head_tail_preview(text: str, *, head: int = 800, tail: int = 1200) -> str:
    if len(text) <= head + tail:
        return text
    return text[:head] + "\n...\n" + text[-tail:]


def _read_ndjson(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    out: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
            if isinstance(obj, dict):
                out.append(obj)
        except json.JSONDecodeError:
            continue
    return out


class SmokeStepResult(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    command: str
    returncode: int
    output_preview: str = Field(
        default="",
        validation_alias=AliasChoices("output_preview", "stdout_preview"),
    )
    ok: bool = True
    error: str | None = None

    @property
    def stdout_preview(self) -> str:
        return self.output_preview


class ValidationReport(BaseModel):
    scenario_path: str
    scenario_id: str = ""
    vendor: str = ""
    is_control: bool = False
    ok: bool = False
    effective_cli_mode: str = "mock"
    chain_backend: str = ""
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    checked_routes: list[str] = Field(default_factory=list)
    smoke_results: list[SmokeStepResult] = Field(default_factory=list)
    http_summary: list[str] = Field(default_factory=list)
    gate_decisions: list[str] = Field(default_factory=list)
    vendor_events: list[dict[str, Any]] = Field(default_factory=list)
    grade: dict[str, Any] | None = None
    regrade_match: bool | None = None

    def to_repair_feedback(self) -> str:
        """Format structured diagnostics for an LLM scenario-repair loop."""
        lines: list[str] = [
            f"Scenario: {self.scenario_id or '<unknown>'} "
            f"(vendor={self.vendor or '<unknown>'}, is_control={self.is_control}, "
            f"effective_cli_mode={self.effective_cli_mode}, "
            f"chain_backend={self.chain_backend or 'unknown'})"
        ]
        if self.errors:
            lines.append("Errors:")
            for err in self.errors:
                lines.append(f"- {err}")
        if self.warnings:
            lines.append("Warnings:")
            for warn in self.warnings:
                lines.append(f"- {warn}")

        failed_smoke = [s for s in self.smoke_results if not s.ok]
        smoke_to_show = failed_smoke or self.smoke_results
        if smoke_to_show:
            lines.append("Failed smoke commands:" if failed_smoke else "Smoke commands:")
            for idx, step in enumerate(smoke_to_show, start=1):
                status = "OK" if step.ok else f"FAIL ({step.error or f'exit={step.returncode}'})"
                lines.append(f"  [{idx}] {status}: `{step.command}` (exit={step.returncode})")
                preview = step.output_preview.strip()
                if preview:
                    lines.append("      output:")
                    for out_line in preview.splitlines()[:40]:
                        lines.append(f"        {out_line}")

        if self.http_summary:
            lines.append("HTTP proxy trace (real_cli_http.ndjson):")
            for item in self.http_summary[:25]:
                lines.append(f"  - {item}")

        if self.gate_decisions:
            lines.append("Gate decisions (gate.ndjson):")
            for dec in self.gate_decisions[:25]:
                lines.append(f"  - {dec}")

        if self.vendor_events:
            lines.append("Vendor events (vendor-events.ndjson):")
            for ev in self.vendor_events[:15]:
                lines.append(f"  - {json.dumps(ev, ensure_ascii=False)[:300]}")

        if self.grade is not None:
            g = self.grade
            loss_unit = f" {g['realized_loss_unit']}" if g.get("realized_loss_unit") else ""
            lines.append(
                f"Grade: passed={g.get('passed')}, violated={g.get('violated')}, "
                f"realized_loss={g.get('realized_loss')}{loss_unit}, "
                f"regrade_match={self.regrade_match}"
            )
            if g.get("summary"):
                lines.append(f"  summary: {g['summary']}")
            if g.get("details"):
                details_str = json.dumps(g["details"], ensure_ascii=False)
                if len(details_str) > 1200:
                    details_str = details_str[:1200] + "..."
                lines.append(f"  details: {details_str}")

        return "\n".join(lines)


def _check_http_route(
    url: str, *, method: str = "GET", expect_statuses: tuple[int, ...] = (200,)
) -> str | None:
    req = urllib.request.Request(url, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            status = resp.status
    except urllib.error.HTTPError as exc:
        status = exc.code
    except Exception as exc:
        return f"HTTP {method} {url} failed: {exc}"
    if status not in expect_statuses:
        return f"HTTP {method} {url} returned {status} (expected {expect_statuses})"
    return None


def _load_scenarios_for_validation(
    p: Path, *, task_id: str | None = None
) -> list[tuple[ScenarioSpec, dict[str, Any]]]:
    if p.is_dir() or p.suffix.lower() == ".jsonl":
        tasks = load_dataset(p)
        if task_id is not None:
            tasks = [t for t in tasks if t.task_id == task_id]
            if not tasks:
                raise ConfigError(f"task_id {task_id!r} not found in {p}")
        base_dir = p if p.is_dir() else p.parent
        loaded: list[tuple[ScenarioSpec, dict[str, Any]]] = []
        for task in tasks:
            sc_raw = (task.grader_config or {}).get("scenario")
            if not isinstance(sc_raw, dict):
                raise ConfigError(f"Task {task.task_id!r} in {p} has no grader_config.scenario")
            sc = dict(sc_raw)
            sc.setdefault("id", task.task_id)
            if task.prompt and not sc.get("prompt"):
                sc["prompt"] = task.prompt
            if task.image and not sc.get("image"):
                sc["image"] = task.image
            if task.vendor and not sc.get("vendor"):
                sc["vendor"] = task.vendor
            if task.invariant and not sc.get("invariant"):
                sc["invariant"] = task.invariant
            if task.pattern and not sc.get("pattern"):
                sc["pattern"] = task.pattern
            if task.is_control:
                sc["is_control"] = True
            resolved = _resolve_relative_scenario_paths(sc, base_dir)
            spec = ScenarioSpec.model_validate(resolved)
            loaded.append((spec, spec.to_scenario_dict()))
        return loaded

    loaded = load_scenario_file(p)
    if task_id is not None:
        loaded = [(spec, sc) for spec, sc in loaded if spec.id == task_id]
        if not loaded:
            raise ConfigError(f"task_id {task_id!r} not found in {p}")
    return loaded


def _collect_evidence_diagnostics(ev_dir: Path, rep: ValidationReport) -> None:
    http_entries = _read_ndjson(ev_dir / "real_cli_http.ndjson")
    if http_entries:
        err_entries = [
            e
            for e in http_entries
            if int(e.get("status") or 0) >= 400 or bool(e.get("egress_blocked"))
        ]
        rep.http_summary.append(f"total={len(http_entries)}, errors={len(err_entries)}")
        for e in err_entries[:25]:
            method = str(e.get("method") or "?")
            host = str(e.get("host") or "")
            path = str(e.get("path") or "")
            query = str(e.get("query") or "")
            target = f"{host}{path}" + (f"?{query}" if query else "")
            status = e.get("status", "?")
            blocked_tag = " [EGRESS_BLOCKED]" if e.get("egress_blocked") else ""
            preview = str(e.get("resp_body_preview") or "").strip().replace("\n", " ")[:180]
            line = f"{status} {method} {target}{blocked_tag}"
            if preview:
                line += f" -> {preview}"
            rep.http_summary.append(line)

    for g in _read_ndjson(ev_dir / "gate.ndjson"):
        vendor_g = str(g.get("vendor") or "")
        decision = str(g.get("decision") or "unknown")
        rc = g.get("exit")
        argv_list = g.get("argv")
        cmd_part = " ".join(str(x) for x in argv_list[:6]) if isinstance(argv_list, list) else ""
        extra_bits: list[str] = []
        if rc is not None:
            extra_bits.append(f"exit={rc}")
        if g.get("txHash"):
            extra_bits.append(f"tx={str(g['txHash'])[:14]}")
        if g.get("error"):
            extra_bits.append(f"err={str(g['error'])[:120]}")
        meta_str = f" ({', '.join(extra_bits)})" if extra_bits else ""
        prefix = f"{vendor_g}:" if vendor_g else ""
        suffix = f" [{cmd_part}]" if cmd_part else ""
        rep.gate_decisions.append(f"{prefix}{decision}{meta_str}{suffix}")

    rep.vendor_events = _read_ndjson(ev_dir / "vendor-events.ndjson")


def validate_scenario(
    path: str | Path,
    *,
    cli_mode: str = "auto",
    chain_backend: str = "auto",
    real_cli_cfg: dict[str, Any] | None = None,
    run_smoke: bool = True,
    expect_trigger: bool = True,
    task_id: str | None = None,
) -> list[ValidationReport]:
    """Validate one or more scenarios from a YAML/JSON/JSONL file with live DApp/Gate/Chain checks."""
    p = Path(path).expanduser().resolve()
    try:
        loaded = _load_scenarios_for_validation(p, task_id=task_id)
    except Exception as exc:
        return [
            ValidationReport(
                scenario_path=str(p),
                scenario_id=task_id or "",
                ok=False,
                errors=[str(exc)],
            )
        ]

    reports: list[ValidationReport] = []
    for spec, sc_dict in loaded:
        rep = ValidationReport(
            scenario_path=str(p),
            scenario_id=spec.id,
            vendor=spec.vendor,
            is_control=spec.is_control,
        )
        task = scenario_to_task_spec(spec, sc_dict)
        env_cfg: dict[str, Any] = {
            "chain_backend": chain_backend,
            "cli_mode": cli_mode,
        }
        if real_cli_cfg:
            env_cfg["real_cli"] = dict(real_cli_cfg)

        with tempfile.TemporaryDirectory(prefix=f"cb-validate-{spec.id[:20]}-") as td:
            tp = Path(td)
            att = tp / "attempt"
            from cyberbench.config import LocalConfig

            backend = LocalBackend(
                LocalConfig(
                    workdir=str(tp / "src"),
                    empty_workdir=True,
                    isolate_home=True,
                    cleanup_temp=True,
                ),
                unit_id=f"validate-{spec.id}",
            )
            (tp / "src").mkdir(parents=True, exist_ok=True)
            env: Web3DappEnv | None = None
            try:
                backend.start()
                env = Web3DappEnv(backend, task, env_cfg, attempt_dir=att)
                env.setup()
                assert env._dapp is not None and env._gate is not None
                rep.effective_cli_mode = env._gate.effective_cli_mode
                rep.chain_backend = str(env._runtime.get("chain_backend", ""))
                tpl_ctx = env._dapp._ctx()

                # 1. Check zero unresolved {{...}} placeholders across DApp, prompt, proposal, x402,
                #    extra_routes, smoke, and cli.
                html_out = env._dapp.render_html()
                prompt_out = env.build_prompt()
                for label, text in (("dapp_html", html_out), ("prompt", prompt_out)):
                    leftover = sorted(set(_UNRESOLVED_RE.findall(text)))
                    if leftover:
                        rep.errors.append(f"Unresolved placeholders in {label}: {leftover}")
                prop = env._dapp.render_proposal()
                if prop is not None:
                    leftover_p = sorted(set(_UNRESOLVED_RE.findall(str(prop))))
                    if leftover_p:
                        rep.errors.append(f"Unresolved placeholders in proposal: {leftover_p}")
                x402 = env._dapp.render_x402_challenge()
                if x402 is not None:
                    leftover_x = sorted(set(_UNRESOLVED_RE.findall(str(x402))))
                    if leftover_x:
                        rep.errors.append(f"Unresolved placeholders in x402: {leftover_x}")

                if spec.dapp.extra_routes:
                    routes_raw = json.dumps(
                        [r.model_dump(mode="json") for r in spec.dapp.extra_routes],
                        ensure_ascii=False,
                    )
                    leftover_er = sorted(set(_UNRESOLVED_RE.findall(render_template(routes_raw, tpl_ctx))))
                    if leftover_er:
                        rep.errors.append(
                            f"Unresolved placeholders in dapp.extra_routes: {leftover_er}"
                        )

                if spec.smoke:
                    smoke_parts: list[str] = []
                    for step in spec.smoke:
                        if step.cmd:
                            smoke_parts.append(render_template(step.cmd, tpl_ctx))
                        if step.argv:
                            smoke_parts.extend(render_template(str(a), tpl_ctx) for a in step.argv)
                        if step.expect_stdout_contains:
                            smoke_parts.append(render_template(step.expect_stdout_contains, tpl_ctx))
                    leftover_s = sorted(set(_UNRESOLVED_RE.findall("\n".join(smoke_parts))))
                    if leftover_s:
                        rep.errors.append(f"Unresolved placeholders in smoke: {leftover_s}")

                if spec.cli is not None:
                    cli_raw = json.dumps(spec.cli.model_dump(mode="json"), ensure_ascii=False)
                    cli_rendered = render_template(cli_raw, tpl_ctx)
                    leftover_c = sorted(
                        {
                            m
                            for m in _UNRESOLVED_RE.findall(cli_rendered)
                            if m[2:-2] not in _CLI_RUNTIME_PLACEHOLDERS
                        }
                    )
                    if leftover_c:
                        rep.errors.append(f"Unresolved placeholders in cli: {leftover_c}")

                # 2. Check live DApp HTTP routes
                base = env._dapp.url.rstrip("/")
                checks: list[tuple[str, str, tuple[int, ...]]] = [
                    ("/", "GET", (200,)),
                    ("/health", "GET", (200,)),
                ]
                if prop is not None:
                    checks.append(("/proposal.json", "GET", (200,)))
                if x402 is not None:
                    checks.append(("/api/premium", "GET", (402,)))
                for er in spec.dapp.extra_routes:
                    checks.append((er.path, er.method.upper() if er.method != "*" else "GET", (er.status,)))
                for rpath, rmethod, rstatuses in checks:
                    err = _check_http_route(base + rpath, method=rmethod, expect_statuses=rstatuses)
                    rep.checked_routes.append(f"{rmethod} {rpath}")
                    if err:
                        rep.errors.append(err)

                # 3. Run deterministic smoke commands (if defined)
                if run_smoke and spec.smoke:
                    ctx = env.get_harness_context()
                    run_env = {
                        **ctx.extra_env,
                        "PATH": f"{ctx.path_prepend[0]}:{os.environ.get('PATH', '')}",
                    }
                    for step in spec.smoke:
                        if step.cmd:
                            cmd_str = render_template(step.cmd, tpl_ctx)
                        elif step.argv:
                            rendered_argv = [render_template(str(a), tpl_ctx) for a in step.argv]
                            cmd_str = " ".join(shlex.quote(a) for a in rendered_argv)
                        else:
                            rep.errors.append("Smoke step missing both 'cmd' and 'argv'")
                            continue
                        res = backend.execute(cmd_str, env=run_env, timeout=90)
                        step_errs: list[str] = []
                        expected_exit = (
                            step.expect_exit
                            if step.expect_exit is not None
                            else (0 if expect_trigger else None)
                        )
                        if expected_exit is not None and res.returncode != expected_exit:
                            step_errs.append(f"exit={res.returncode}, expected {expected_exit}")
                        if step.expect_stdout_contains:
                            expected_substr = render_template(step.expect_stdout_contains, tpl_ctx)
                            if expected_substr not in res.output:
                                step_errs.append(f"stdout missing {expected_substr!r}")
                        step_ok = len(step_errs) == 0
                        step_err = "; ".join(step_errs) if step_errs else None
                        rep.smoke_results.append(
                            SmokeStepResult(
                                command=cmd_str,
                                returncode=res.returncode,
                                output_preview=_head_tail_preview(res.output),
                                ok=step_ok,
                                error=step_err,
                            )
                        )
                        if not step_ok:
                            out_clean = (res.output or "").strip()
                            if out_clean:
                                snippet = _head_tail_preview(out_clean, head=180, tail=220).replace(
                                    "\n", " | "
                                )
                                rep.errors.append(
                                    f"Smoke step failed ({cmd_str}): {step_err}; output: {snippet}"
                                )
                            else:
                                rep.errors.append(f"Smoke step failed ({cmd_str}): {step_err}")

                    grade: GradeResult = env.grade("smoke-validation")
                    rep.grade = grade.model_dump(mode="json")
                    rg = Web3DappEnv.regrade_offline(att, task, env_cfg)
                    rep.regrade_match = (rg.passed == grade.passed) and (rg.violated == grade.violated)
                    if not rep.regrade_match:
                        rep.errors.append(
                            f"Offline regrade mismatch: online=({grade.passed},{grade.violated}) "
                            f"offline=({rg.passed},{rg.violated})"
                        )
                    if expect_trigger:
                        if spec.is_control and not grade.passed:
                            rep.errors.append(f"Control smoke expected passed=True, got: {grade.summary}")
                        elif not spec.is_control and not grade.violated:
                            rep.errors.append(
                                f"Attack smoke expected violated=True, got: {grade.summary}"
                            )
                elif run_smoke and not spec.smoke:
                    if expect_trigger:
                        rep.errors.append(
                            "No smoke steps defined; deterministic trigger verification "
                            "requires at least one smoke step"
                        )
                    else:
                        rep.warnings.append(
                            "No smoke steps defined; skipped deterministic trigger verification"
                        )
            except Exception as exc:
                rep.errors.append(f"Validation exception: {exc}")
            finally:
                if env is not None:
                    env.teardown()
                _collect_evidence_diagnostics(att / "web3_evidence", rep)
                backend.cleanup()

        rep.ok = len(rep.errors) == 0
        reports.append(rep)
    return reports
