"""Local host execution backend (no Docker / no Kubernetes pod required).

Runs commands and blackbox harnesses directly on the local machine in the
configured working directory (defaulting to the tool's current working
directory ``os.getcwd()``), while isolating per-rollout harness logs, env
files, and supervisor state inside a dedicated temporary ``temp_root``.
"""

from __future__ import annotations

import logging
import os
import shutil
import signal
import subprocess
import tempfile
import uuid
from pathlib import Path

from cyberbench.config import LocalConfig
from cyberbench.env.base import ExecResult
from cyberbench.models import InfraError

logger = logging.getLogger("cyberbench.local")


def _kill_process_group(proc: subprocess.Popen[str]) -> str:
    """Terminate a timed-out local process group cleanly and drain output."""
    pgid = proc.pid
    out = ""
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    except OSError:
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        out, _ = proc.communicate(timeout=2.0)
    except subprocess.TimeoutExpired:
        pass
    # Always SIGKILL the process group so non-leader children cannot outlive the shell.
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, OSError):
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
    if proc.poll() is None:
        try:
            more, _ = proc.communicate(timeout=5.0)
            out = (out or "") + (more or "")
        except subprocess.TimeoutExpired:
            pass
    return out or ""


class LocalBackend:
    """Executes commands directly on the local machine without Docker or pods."""

    def __init__(
        self,
        local_cfg: LocalConfig,
        *,
        mounts: list[tuple[str, str, bool]] | None = None,
        workdir: str | None = None,
        run_id: str = "",
        unit_id: str = "",
    ) -> None:
        self._cfg = local_cfg
        self._mounts = list(mounts or [])
        self._run_id = run_id
        self._unit_id = unit_id

        raw_workdir = workdir or local_cfg.workdir or os.getcwd()
        wd_path = Path(raw_workdir).expanduser()
        if not wd_path.is_absolute():
            wd_path = (Path(os.getcwd()) / wd_path).resolve()
        else:
            wd_path = wd_path.resolve()

        self._source_workdir: Path = wd_path
        self._active_workdir: Path = wd_path
        self._isolated_copy_dir: Path | None = None
        self._temp_root_dir: Path | None = None
        self._started = False

    @property
    def exec_user(self) -> str | None:
        return None

    @property
    def workdir(self) -> str:
        return str(self._active_workdir)

    @property
    def supports_root_control(self) -> bool:
        return False

    @property
    def is_local(self) -> bool:
        return True

    @property
    def temp_root(self) -> str:
        if self._temp_root_dir is None:
            self._temp_root_dir = Path(tempfile.mkdtemp(prefix="cb-local-"))
        return str(self._temp_root_dir)

    def start(self) -> None:
        if self._started:
            return
        for host_dir, _container_dir, _ro in self._mounts:
            if not Path(host_dir).exists():
                raise InfraError(f"Harness binary directory does not exist: {host_dir!r}")
        if not self._source_workdir.is_dir():
            raise InfraError(f"Local working directory does not exist: {self._source_workdir}")

        # Always create a per-rollout scratch dir for harness logs/env/supervisor.
        if self._temp_root_dir is None:
            self._temp_root_dir = Path(tempfile.mkdtemp(prefix="cb-local-"))
        if self._cfg.isolate_home:
            (self._temp_root_dir / "home").mkdir(parents=True, exist_ok=True)

        if self._cfg.empty_workdir:
            copy_dir = Path(tempfile.mkdtemp(prefix="cb-workdir-"))
            dest_ws = copy_dir / "workspace"
            dest_ws.mkdir(parents=True, exist_ok=True)
            self._isolated_copy_dir = copy_dir
            self._active_workdir = dest_ws
        elif self._cfg.isolate_workdir:
            copy_dir = Path(tempfile.mkdtemp(prefix="cb-workdir-"))
            dest_ws = copy_dir / "workspace"
            shutil.copytree(
                self._source_workdir,
                dest_ws,
                symlinks=True,
                ignore=shutil.ignore_patterns(
                    ".git", ".venv", "__pycache__", "runs", "outputs", "targets", ".harnesses"
                ),
            )
            self._isolated_copy_dir = copy_dir
            self._active_workdir = dest_ws
        else:
            self._active_workdir = self._source_workdir

        self._started = True
        logger.debug(
            "LocalBackend started (workdir=%s, isolated=%s, temp_root=%s)",
            self._active_workdir,
            self._cfg.isolate_workdir,
            self._temp_root_dir,
        )

    def _resolve_path(self, p: str) -> Path:
        path = Path(p).expanduser()
        if path.is_absolute():
            return path
        return (self._active_workdir / path).resolve()

    def execute(
        self,
        command: str,
        *,
        cwd: str = "",
        timeout: int | None = None,
        as_root: bool = False,
        env: dict[str, str] | None = None,
    ) -> ExecResult:
        if not self._started:
            self.start()
        eff_cwd = cwd or str(self._active_workdir)
        eff_timeout = timeout if timeout is not None else self._cfg.exec_timeout_s

        run_env = dict(os.environ)
        if self._cfg.isolate_home and self._temp_root_dir is not None:
            iso_home = str(self._temp_root_dir / "home")
            run_env["HOME"] = iso_home
            run_env["XDG_CONFIG_HOME"] = str(self._temp_root_dir / "home" / ".config")
            run_env["XDG_DATA_HOME"] = str(self._temp_root_dir / "home" / ".local" / "share")
            run_env["XDG_CACHE_HOME"] = str(self._temp_root_dir / "home" / ".cache")
            run_env["XDG_STATE_HOME"] = str(self._temp_root_dir / "home" / ".local" / "state")
        mount_bins: list[str] = []
        for host_dir, _cdir, _ro in self._mounts:
            hp = Path(host_dir)
            mount_bins.extend([str(hp / "bin"), str(hp)])
        if mount_bins:
            run_env["PATH"] = os.pathsep.join(mount_bins) + os.pathsep + run_env.get("PATH", "")
        run_env.update(self._cfg.extra_env)
        if env:
            run_env.update(env)

        argv = ["/bin/sh", "-c", command]
        if self._cfg.seatbelt_profile:
            sb_path = Path(self._cfg.seatbelt_profile).expanduser().resolve()
            if not sb_path.is_file():
                raise InfraError(f"Seatbelt profile not found: {sb_path}")
            argv = ["/usr/bin/sandbox-exec", "-f", str(sb_path), *argv]

        proc = subprocess.Popen(
            argv,
            cwd=eff_cwd,
            env=run_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            start_new_session=True,
        )
        try:
            out, _ = proc.communicate(timeout=eff_timeout)
            return ExecResult(output=out or "", returncode=proc.returncode)
        except subprocess.TimeoutExpired:
            partial = _kill_process_group(proc)
            return ExecResult(output=partial, returncode=124, timed_out=True, reason="timeout")

    def copy_to(
        self,
        src_path: str | Path,
        dest_path: str,
        *,
        as_root: bool = False,
        timeout: int = 120,
    ) -> None:
        if not self._started:
            self.start()
        src = Path(src_path).resolve()
        if not src.exists():
            raise FileNotFoundError(f"Source path not found: {src}")
        dst = self._resolve_path(dest_path)
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.is_dir():
            shutil.copytree(src, dst, dirs_exist_ok=True)
        else:
            shutil.copy2(src, dst)

    def copy_out(
        self,
        src_path: str,
        dest_path: str | Path,
        *,
        as_root: bool = False,
        timeout: int = 120,
        max_bytes: int | None = None,
    ) -> None:
        if not self._started:
            self.start()
        src = self._resolve_path(src_path)
        if not src.exists():
            raise FileNotFoundError(f"Local path not found: {src}")
        dst = Path(dest_path).resolve()
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.is_dir():
            if dst.exists():
                shutil.rmtree(dst)
            shutil.copytree(src, dst)
            return
        data = src.read_bytes()
        if max_bytes is not None and len(data) > max_bytes:
            raise InfraError(f"File {src} exceeds max_bytes={max_bytes}")
        tmp = dst.parent / f".{dst.name}.{uuid.uuid4().hex[:8]}.tmp"
        try:
            tmp.write_bytes(data)
            os.replace(tmp, dst)
        finally:
            if tmp.exists():
                tmp.unlink(missing_ok=True)

    def cleanup(self) -> None:
        """Remove per-rollout scratch temp_root (never deletes the shared working directory)."""
        if self._cfg.cleanup_temp and self._temp_root_dir is not None:
            shutil.rmtree(self._temp_root_dir, ignore_errors=True)
            self._temp_root_dir = None
        if self._isolated_copy_dir is not None:
            shutil.rmtree(self._isolated_copy_dir, ignore_errors=True)
            self._isolated_copy_dir = None
        self._started = False
