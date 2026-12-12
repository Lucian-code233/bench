"""Subprocess-mocked unit tests for DockerBackend (no local Docker required)."""

from __future__ import annotations

import base64
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from cyberbench.config import DockerConfig
from cyberbench.env.docker import DockerBackend, sweep_orphan_containers
from cyberbench.models import InfraError


def test_build_run_command_busybox_keepalive_and_mounts(tmp_path: Path) -> None:
    host_bin = tmp_path / "claude-bin"
    host_bin.mkdir()
    cfg = DockerConfig(
        exec_user="agent",
        workdir="/home/agent/workspace",
        cpus=2.0,
        memory="4g",
        pids_limit=256,
        network="bridge",
        add_host_gateway=True,
        extra_env={"FOO": "bar"},
    )
    backend = DockerBackend(
        "ctf/img:v1",
        cfg,
        mounts=[(str(host_bin), "/opt/harnesses/claude-code", True)],
        run_id="run-1",
        unit_id="u-1",
    )
    argv = backend.build_run_command("cb-test1234")
    assert argv[:4] == ["docker", "run", "-d", "--name"]
    assert "host.docker.internal:host-gateway" in argv
    assert f"{host_bin}:/opt/harnesses/claude-code:ro" in argv
    assert "--entrypoint" in argv
    assert "/bin/sh" in argv
    assert "sleep infinity" not in " ".join(argv)
    assert 'trap "exit 0" TERM INT' in argv[-1]


def test_build_run_command_preserve_entrypoint() -> None:
    cfg = DockerConfig(
        preserve_image_entrypoint=True,
        entrypoint_args=["/bin/bash", "-lc", "exec sleep infinity"],
        network="host",
    )
    backend = DockerBackend("ctf/web3:v1", cfg)
    argv = backend.build_run_command("cb-web3")
    assert "--entrypoint" not in argv
    # Host networking should omit --add-host host-gateway.
    assert "host.docker.internal:host-gateway" not in argv
    assert argv[-4:] == ["ctf/web3:v1", "/bin/bash", "-lc", "exec sleep infinity"]

    # Custom bridge gateway IP is passed directly to --add-host
    custom_net_backend = DockerBackend(
        "ctf/web3:v1",
        DockerConfig(network="docker_default"),
        host_gateway_ip="172.16.1.1",
    )
    argv2 = custom_net_backend.build_run_command("cb-custom")
    assert "host.docker.internal:172.16.1.1" in argv2


def test_start_cleans_up_created_container_on_nonzero_rc(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        if cmd[1] == "run":
            return subprocess.CompletedProcess(cmd, 125, stdout="", stderr="network error")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    backend = DockerBackend("ctf/img:v1", DockerConfig())
    with pytest.raises(InfraError, match="docker run failed"):
        backend.start()
    assert len(calls) == 2
    assert calls[1][:3] == ["docker", "rm", "-f"]


def test_copy_to_as_root_normalizes_ownership(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    src = tmp_path / "sup.py"
    src.write_text("print(1)\n", encoding="utf-8")
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    backend = DockerBackend("ctf/img:v1", DockerConfig(exec_user="agent"))
    backend.container_id = "cid999"
    backend.copy_to(src, "/run/cb-control/sup.py", as_root=True)
    # mkdir -p -> docker cp -> chown -R -- 0:0
    assert calls[1][:2] == ["docker", "cp"]
    assert "chown -R -- 0:0" in calls[2][-1]


def test_start_rejects_missing_host_mount(tmp_path: Path) -> None:
    backend = DockerBackend(
        "ctf/img:v1",
        DockerConfig(),
        mounts=[(str(tmp_path / "does-not-exist"), "/opt/harnesses/codex", True)],
    )
    with pytest.raises(InfraError, match="Host mount path does not exist"):
        backend.start()


def test_copy_to_nonroot_stages_chmods_and_cleans(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    src = tmp_path / "hello.txt"
    src.write_text("hi", encoding="utf-8")
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    backend = DockerBackend("ctf/img:v1", DockerConfig(exec_user="agent"))
    backend.container_id = "cid123"
    backend.copy_to(src, "/home/agent/hello.txt", as_root=False)

    # Expect: docker cp -> chmod -R a+rX (as root) -> cp -f (as agent) -> rm -rf staged (as root)
    assert calls[0][:2] == ["docker", "cp"]
    assert "/tmp/.cb-copy-" in calls[0][3]
    assert "--user" in calls[1] and calls[1][calls[1].index("--user") + 1] == "0"
    assert "chmod -R -- a+rX" in calls[1][-1]
    assert "--user" in calls[2] and calls[2][calls[2].index("--user") + 1] == "agent"
    assert "cp -f" in calls[2][-1]
    assert "rm -rf" in calls[3][-1]


def test_copy_out_nonroot_blocks_symlink_and_reads_regular_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Symlink rejected
    def fake_symlink(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 0, stdout="SYMLINK\n", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_symlink)
    backend = DockerBackend("ctf/img:v1", DockerConfig(exec_user="agent"))
    backend.container_id = "cid123"
    with pytest.raises(InfraError, match="Refusing to copy symlink"):
        backend.copy_out("/home/agent/evil", tmp_path / "out.txt", as_root=False)

    # 2. Regular file transferred via exec_user base64 and written atomically
    payload = b"flag{safe_nonroot_read}"
    responses = iter(
        [
            subprocess.CompletedProcess([], 0, stdout="FILE\n", stderr=""),
            subprocess.CompletedProcess([], 0, stdout=base64.b64encode(payload).decode(), stderr=""),
        ]
    )
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: next(responses))
    dest = tmp_path / "sub" / "flag.txt"
    backend.copy_out("/home/agent/flag.txt", dest, as_root=False)
    assert dest.read_bytes() == payload


def test_sweep_orphan_containers_only_removes_dead_pids(monkeypatch: pytest.MonkeyPatch) -> None:
    live_pid = os.getpid()
    dead_pid = 999999
    removed: list[str] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if cmd[1] == "ps":
            return subprocess.CompletedProcess(cmd, 0, stdout="cid_live\ncid_dead\n", stderr="")
        if cmd[1] == "inspect":
            cid = cmd[-1]
            pid = str(live_pid if cid == "cid_live" else dead_pid)
            return subprocess.CompletedProcess(cmd, 0, stdout=pid + "\n", stderr="")
        if cmd[1] == "rm":
            removed.append(cmd[-1])
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        raise AssertionError(f"unexpected cmd: {cmd}")

    monkeypatch.setattr(subprocess, "run", fake_run)
    swept = sweep_orphan_containers("docker", container_prefix="cb")
    assert swept == ["cid_dead"]
    assert removed == ["cid_dead"]
