"""Thread-safe append-only results.jsonl store, compaction, and attempt archiving."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import threading
import uuid
from pathlib import Path
from typing import Any

from cyberbench.config import BenchmarkConfig, HarnessConfig, dump_redacted_yaml
from cyberbench.models import ConfigError, HarnessRunResult, ResultRecord, TaskSpec, utc_now_iso
from cyberbench.redaction import SecretRegistry


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class RunStore:
    """Manages on-disk state for a benchmark run directory."""

    def __init__(self, run_dir: str | Path, registry: SecretRegistry | None = None) -> None:
        self.run_dir = Path(run_dir).expanduser().resolve()
        self.registry = registry or SecretRegistry()
        self._lock = threading.Lock()

    @property
    def results_path(self) -> Path:
        return self.run_dir / "results.jsonl"

    @property
    def run_meta_path(self) -> Path:
        return self.run_dir / "run_meta.json"

    @property
    def frozen_config_path(self) -> Path:
        return self.run_dir / "config.frozen.yaml"

    @property
    def tasks_snapshot_path(self) -> Path:
        return self.run_dir / "tasks.snapshot.jsonl"

    def unit_root(self, unit_id: str) -> Path:
        return self.run_dir / "rollouts" / unit_id

    def current_attempt_dir(self, unit_id: str) -> Path:
        return self.unit_root(unit_id) / "current"

    def initialize(
        self,
        *,
        benchmark_cfg: BenchmarkConfig,
        harness_configs: list[HarnessConfig],
        tasks: list[TaskSpec],
    ) -> str:
        """Initialize or resume a run directory; returns stable ``run_id``."""
        self.run_dir.mkdir(parents=True, exist_ok=True)
        task_ids_hash = hashlib.sha256(
            json.dumps([t.task_id for t in tasks], ensure_ascii=False).encode("utf-8")
        ).hexdigest()[:16]

        if self.run_meta_path.is_file():
            existing_meta = json.loads(self.run_meta_path.read_text(encoding="utf-8"))
            prev_bench = existing_meta.get("benchmark")
            if prev_bench and prev_bench != benchmark_cfg.benchmark:
                raise ConfigError(
                    f"Output directory {self.run_dir} already belongs to benchmark {prev_bench!r}, "
                    f"refusing to reuse for {benchmark_cfg.benchmark!r}"
                )
            run_id = str(existing_meta.get("run_id") or f"run-{uuid.uuid4().hex[:10]}")
            existing_meta["resumed_at"] = utc_now_iso()
            existing_meta["task_count"] = len(tasks)
            self._write_atomic_text(
                self.run_meta_path, json.dumps(existing_meta, indent=2, ensure_ascii=False) + "\n"
            )
        else:
            run_id = f"run-{uuid.uuid4().hex[:10]}"
            meta = {
                "schema_version": 1,
                "run_id": run_id,
                "benchmark": benchmark_cfg.benchmark,
                "env": benchmark_cfg.env,
                "harnesses": [c.name for c in harness_configs],
                "task_count": len(tasks),
                "task_ids_hash": task_ids_hash,
                "created_at": utc_now_iso(),
            }
            self._write_atomic_text(self.run_meta_path, json.dumps(meta, indent=2, ensure_ascii=False) + "\n")

        frozen = {
            "benchmark": benchmark_cfg.model_dump(mode="json"),
            "harnesses": [c.model_dump(mode="json") for c in harness_configs],
        }
        self._write_atomic_text(self.frozen_config_path, dump_redacted_yaml(frozen, self.registry))

        snapshot_lines = [json.dumps(t.model_dump(mode="json"), ensure_ascii=False) for t in tasks]
        self._write_atomic_text(self.tasks_snapshot_path, "\n".join(snapshot_lines) + "\n")
        return run_id

    def read_results(self) -> dict[str, ResultRecord]:
        """Read ``results.jsonl`` with last-wins semantics; corrupt lines are skipped."""
        if not self.results_path.is_file():
            return {}
        out: dict[str, ResultRecord] = {}
        for raw_line in self.results_path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                rec = ResultRecord.model_validate(obj)
            except Exception:
                continue
            out[rec.unit_id] = rec
        return out

    def append_result(self, record: ResultRecord) -> None:
        scrubbed = self.registry.scrub_obj(record.model_dump(mode="json"))
        line = json.dumps(scrubbed, ensure_ascii=False) + "\n"
        with self._lock:
            self.run_dir.mkdir(parents=True, exist_ok=True)
            with self.results_path.open("a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()

    def compact_results(self, drop_unit_ids: set[str]) -> None:
        """Remove existing records for units queued to re-run before dispatch."""
        if not drop_unit_ids or not self.results_path.is_file():
            return
        with self._lock:
            kept: list[str] = []
            for raw_line in self.results_path.read_text(encoding="utf-8", errors="replace").splitlines():
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict) and obj.get("unit_id") in drop_unit_ids:
                    continue
                kept.append(line)
            content = ("\n".join(kept) + "\n") if kept else ""
            self._write_atomic_text(self.results_path, content)

    def begin_attempt(self, unit_id: str) -> tuple[str, Path]:
        """Move any previous ``current/`` attempt aside and prepare a clean attempt directory."""
        attempt_id = f"att-{uuid.uuid4().hex[:10]}"
        root = self.unit_root(unit_id)
        current = root / "current"
        if current.exists():
            archive_dir = root / "attempts" / f"prev-{uuid.uuid4().hex[:8]}"
            archive_dir.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(current), str(archive_dir))
        current.mkdir(parents=True, exist_ok=True)
        return attempt_id, current

    def archive_attempt(
        self,
        *,
        attempt_id: str,
        attempt_dir: Path,
        record: ResultRecord,
        harness_run: HarnessRunResult | None = None,
    ) -> Path:
        """Write an atomic, redacted ``attempt.json`` with SHA-256 artifact manifest."""
        artifacts: list[dict[str, Any]] = []
        if attempt_dir.is_dir():
            for path in sorted(attempt_dir.rglob("*")):
                if not path.is_file() or path.name == "attempt.json":
                    continue
                rel = str(path.relative_to(attempt_dir))
                try:
                    artifacts.append(
                        {
                            "path": rel,
                            "bytes": path.stat().st_size,
                            "sha256": _sha256_file(path),
                        }
                    )
                except OSError:
                    continue

        payload: dict[str, Any] = {
            "schema_version": 1,
            "attempt_id": attempt_id,
            "record": record.model_dump(mode="json"),
            "runtime": harness_run.model_dump(mode="json") if harness_run else None,
            "artifacts": artifacts,
            "archived_at": utc_now_iso(),
        }
        scrubbed = self.registry.scrub_obj(payload)
        dest = attempt_dir / "attempt.json"
        self._write_atomic_text(dest, json.dumps(scrubbed, indent=2, ensure_ascii=False) + "\n")
        return dest

    @staticmethod
    def _write_atomic_text(path: Path, text: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.parent / f".{path.name}.{uuid.uuid4().hex[:8]}.tmp"
        try:
            tmp.write_text(text, encoding="utf-8")
            os.replace(tmp, path)
        finally:
            if tmp.exists():
                tmp.unlink(missing_ok=True)
