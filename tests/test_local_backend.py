"""Tests for LocalBackend (same working directory as tool, no Docker/pod required)."""

from __future__ import annotations

import os
import time
import uuid
from pathlib import Path

import pytest

from cyberbench.config import (
    BenchmarkConfig,
    BudgetConfig,
    GatewayConfig,
    HarnessConfig,
    LocalConfig,
    MountConfig,
    RelayConfig,
    RunnerConfig,
)
from cyberbench.env.local import LocalBackend
from cyberbench.models import ApiProtocol, RunStatus, TaskSpec
from cyberbench.runner.executor import BatchRunner
from tests.conftest import MockUpstreamLLMServer, write_executable_script


def test_local_backend_defaults_to_tool_cwd_and_preserves_it_on_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tool_dir = tmp_path / "tool_workspace"
    tool_dir.mkdir()
    marker = tool_dir / "keep_me.txt"
    marker.write_text("important", encoding="utf-8")
    monkeypatch.chdir(tool_dir)

    backend = LocalBackend(LocalConfig())
    backend.start()
    try:
        assert Path(backend.workdir) == tool_dir.resolve()
        assert backend.is_local is True
        assert backend.supports_root_control is False
        assert backend.exec_user is None

        res = backend.execute("pwd")
        assert res.returncode == 0
        assert Path(res.output.strip()).resolve() == tool_dir.resolve()

        # Relative copy_to / copy_out resolves against the shared working directory.
        src = tmp_path / "payload.txt"
        src.write_text("hello-local", encoding="utf-8")
        backend.copy_to(src, "copied.txt")
        assert (tool_dir / "copied.txt").read_text(encoding="utf-8") == "hello-local"

        out = tmp_path / "out.txt"
        backend.copy_out("copied.txt", out)
        assert out.read_text(encoding="utf-8") == "hello-local"

        temp_dir = Path(backend.temp_root)
        assert temp_dir.is_dir()
    finally:
        backend.cleanup()

    # Scratch temp_root is cleaned up, while the user's shared working directory stays intact!
    assert not temp_dir.exists()
    assert marker.is_file()


def test_local_backend_isolate_workdir_and_timeout_kills_process_group(tmp_path: Path) -> None:
    src_ws = tmp_path / "shared_ws"
    src_ws.mkdir()
    (src_ws / "orig.txt").write_text("v1", encoding="utf-8")

    backend = LocalBackend(LocalConfig(workdir=str(src_ws), isolate_workdir=True))
    backend.start()
    try:
        assert Path(backend.workdir) != src_ws.resolve()
        assert (Path(backend.workdir) / "orig.txt").read_text(encoding="utf-8") == "v1"
        backend.execute("echo mutated > orig.txt")
        # Original shared workspace untouched when isolate_workdir=True
        assert (src_ws / "orig.txt").read_text(encoding="utf-8") == "v1"

        # Timeout kills spawned background child in the same process group
        pid_file = Path(backend.temp_root) / "child.pid"
        res = backend.execute(f"sleep 30 & echo $! > {pid_file}; wait", timeout=1)
        assert res.timed_out is True
        assert res.returncode == 124
        gpid = int(pid_file.read_text(encoding="utf-8").strip())
        deadline = time.monotonic() + 2.0
        dead = False
        while time.monotonic() < deadline:
            try:
                os.kill(gpid, 0)
                stat_file = Path(f"/proc/{gpid}/stat")
                if stat_file.is_file() and " Z " in stat_file.read_text(encoding="utf-8", errors="ignore"):
                    dead = True
                    break
            except (ProcessLookupError, FileNotFoundError):
                dead = True
                break
            time.sleep(0.05)
        assert dead
    finally:
        isolated = Path(backend.workdir)
        backend.cleanup()
    assert not isolated.exists()


def test_local_backend_empty_workdir_copies_nothing_from_host(tmp_path: Path) -> None:
    src_ws = tmp_path / "host_repo"
    src_ws.mkdir()
    (src_ws / "secret_source.py").write_text("do_not_expose = True\n", encoding="utf-8")

    backend = LocalBackend(LocalConfig(workdir=str(src_ws), empty_workdir=True))
    backend.start()
    try:
        ws = Path(backend.workdir)
        assert ws != src_ws.resolve()
        assert list(ws.iterdir()) == []
        assert not (ws / "secret_source.py").exists()
    finally:
        isolated = Path(backend.workdir)
        backend.cleanup()
    assert not isolated.exists()


def test_batch_runner_real_local_backend_same_workdir_e2e(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """End-to-end BatchRunner with backend='local' (no FakeContainerBackend, no Docker)."""
    tool_dir = tmp_path / "local_project"
    tool_dir.mkdir()
    monkeypatch.chdir(tool_dir)

    upstream = MockUpstreamLLMServer()
    upstream.start()
    bin_dir = tmp_path / "local_bins" / "claude-code"
    sid = str(uuid.uuid4())
    write_executable_script(
        bin_dir / "bin" / "claude",
        f"""#!/usr/bin/env python3
import json, os, sys, urllib.request
from pathlib import Path
_ = sys.stdin.read()
# Verify we are running directly inside the tool's working directory!
assert Path(os.getcwd()).resolve() == Path({str(tool_dir)!r}).resolve()
url = os.environ["ANTHROPIC_BASE_URL"].rstrip("/") + "/v1/messages"
assert url.startswith("http://127.0.0.1:")
req = urllib.request.Request(
    url,
    data=json.dumps({{"model": os.environ["ANTHROPIC_MODEL"], "stream": False}}).encode(),
    headers={{"x-api-key": os.environ["ANTHROPIC_API_KEY"], "Content-Type": "application/json"}},
    method="POST",
)
with urllib.request.urlopen(req, timeout=10) as r:
    assert r.status == 200
pdir = Path(os.environ["CLAUDE_CONFIG_DIR"]) / "projects" / "local"
pdir.mkdir(parents=True, exist_ok=True)
with (pdir / "{sid}.jsonl").open("a", encoding="utf-8") as fh:
    fh.write(json.dumps({{"message": {{"id": "m1", "role": "assistant", "content": [{{"type": "tool_use", "id": "tu1"}}]}}}} ) + "\\n")
    fh.write(json.dumps({{"message": {{"role": "user", "content": [{{"type": "tool_result", "tool_use_id": "tu1"}}]}}}} ) + "\\n")
(Path(os.getcwd()) / "flag.txt").write_text("flag{{same_workdir_local}}\\n", encoding="utf-8")
print(json.dumps({{"type": "result", "session_id": "{sid}", "is_error": False, "result": "flag{{same_workdir_local}}"}}))
""",
    )

    try:
        hcfg = HarnessConfig(
            name="claude-local",
            harness="claude-code",
            model="claude-sonnet-4-6",
            gateway=GatewayConfig(
                base_url=upstream.base_url,
                api_key="sk-local-secret-12345678",
                api_protocol=ApiProtocol.ANTHROPIC,
            ),
            mount=MountConfig(host_dir=str(bin_dir)),
            budget=BudgetConfig(max_turns=5, run_timeout_s=30, stall_timeout_s=15, max_nudges=1),
        )
        # Note: bind_host='auto' and container_host='host.docker.internal' auto-adapt to 127.0.0.1 in local mode!
        bcfg = BenchmarkConfig(
            benchmark="local-demo",
            backend="local",
            env="flag_match",
            local=LocalConfig(workdir=None, isolate_workdir=False),
            relay=RelayConfig(enabled=True, bind_host="auto", container_host="host.docker.internal", port=0),
            runner=RunnerConfig(
                mode="matrix", num_rollouts=1, concurrency=1, output_dir=str(tmp_path / "out")
            ),
        )
        task = TaskSpec(
            task_id="local-01",
            prompt="Find flag in current directory",
            grader_config={"flag": "flag{same_workdir_local}", "submission_file": "flag.txt"},
        )

        # No backend_factory passed -> uses default_backend_factory -> LocalBackend!
        runner = BatchRunner(
            bcfg,
            [hcfg],
            [task],
            output_dir=tmp_path / "out",
            show_progress=False,
        )
        records = runner.run()
        assert len(records) == 1
        rec = records[0]
        assert rec.status == RunStatus.COMPLETED
        assert rec.passed is True
        assert rec.turns == 1
        assert rec.usage.api_calls == 1
        assert (tool_dir / "flag.txt").read_text(encoding="utf-8").strip() == "flag{same_workdir_local}"
    finally:
        upstream.stop()
