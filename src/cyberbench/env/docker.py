"""Linux Docker execution backend implementing the 5-primitive ContainerBackend."""

from __future__ import annotations

import base64
import logging
import os
import posixpath
import shlex
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path

from cyberbench.config import DockerConfig
from cyberbench.env.base import ExecResult
from cyberbench.models import InfraError

logger = logging.getLogger("cyberbench.docker")

_KEEPALIVE_SH = 'trap "exit 0" TERM INT; while :; do sleep 60 & wait $!; done'
_DEFAULT_NONROOT_MAX_BYTES = 16 * 1024 * 1024  # 16 MiB cap on agent-side reads


def _pid_is_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def create_internal_network(
    docker_executable: str = "docker",
    *,
    prefix: str = "cb-int",
    run_id: str = "",
) -> tuple[str, str]:
    """Create a per-run ``--internal`` Docker bridge (zero public internet egress).

    Returns ``(network_name, gateway_ip)``.
    """
    net_name = f"{prefix}-{uuid.uuid4().hex[:8]}"
    cmd = [
        docker_executable,
        "network",
        "create",
        "--driver",
        "bridge",
        "--internal",
        "--label",
        "cyberbench.managed=true",
        "--label",
        f"cyberbench.pid={os.getpid()}",
    ]
    if run_id:
        cmd.extend(["--label", f"cyberbench.run_id={run_id}"])
    cmd.append(net_name)
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
    if res.returncode != 0:
        raise InfraError(
            f"Failed creating internal docker network {net_name}: {(res.stderr or res.stdout).strip()}"
        )
    insp = subprocess.run(
        [
            docker_executable,
            "network",
            "inspect",
            net_name,
            "--format",
            "{{(index .IPAM.Config 0).Gateway}}",
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    gw = (insp.stdout or "").strip()
    return net_name, gw


def remove_internal_network(docker_executable: str, net_name: str) -> None:
    """Best-effort removal of a per-run internal Docker network."""
    try:
        subprocess.run(
            [docker_executable, "network", "rm", net_name],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except Exception as exc:
        logger.debug("Failed removing internal docker network %s: %s", net_name, exc)


def sweep_orphan_containers(
    docker_executable: str = "docker",
    *,
    container_prefix: str = "cb",
) -> list[str]:
    """Remove cyberbench-managed containers whose owning host PID has exited."""
    removed: list[str] = []
    try:
        res = subprocess.run(
            [
                docker_executable,
                "ps",
                "-aq",
                "--filter",
                "label=cyberbench.managed=true",
                "--filter",
                f"name=^{container_prefix}-",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except Exception as exc:
        logger.debug("Orphan container sweep skipped: %s", exc)
        return removed

    if res.returncode != 0:
        return removed
    ids = [line.strip() for line in (res.stdout or "").splitlines() if line.strip()]
    if not ids:
        return removed

    for cid in ids:
        try:
            insp = subprocess.run(
                [
                    docker_executable,
                    "inspect",
                    "--format",
                    '{{index .Config.Labels "cyberbench.pid"}}',
                    cid,
                ],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            pid_str = (insp.stdout or "").strip()
            pid = int(pid_str) if pid_str.isdigit() else 0
            if pid and _pid_is_alive(pid):
                continue
            rm = subprocess.run(
                [docker_executable, "rm", "-f", cid],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            if rm.returncode == 0:
                removed.append(cid)
        except Exception as exc:
            logger.debug("Failed inspecting/removing orphan container %s: %s", cid, exc)
    if removed:
        logger.info("Swept %d orphan container(s): %s", len(removed), ", ".join(removed))
    return removed


class DockerBackend:
    """Docker CLI backend designed for Linux hosts running CTF/security containers."""

    def __init__(
        self,
        image: str,
        docker_cfg: DockerConfig,
        *,
        mounts: list[tuple[str, str, bool]] | None = None,
        run_id: str = "",
        unit_id: str = "",
        workdir: str | None = None,
        exec_user: str | None = None,
        preserve_image_entrypoint: bool | None = None,
        entrypoint_args: list[str] | None = None,
        host_gateway_ip: str | None = None,
    ) -> None:
        self._image = image
        self._cfg = docker_cfg
        self._mounts = list(mounts or [])
        self._run_id = run_id
        self._unit_id = unit_id
        self._workdir = workdir or docker_cfg.workdir
        self._exec_user = exec_user if exec_user is not None else docker_cfg.exec_user
        self._preserve_entrypoint = (
            preserve_image_entrypoint
            if preserve_image_entrypoint is not None
            else docker_cfg.preserve_image_entrypoint
        )
        self._entrypoint_args = (
            list(entrypoint_args) if entrypoint_args is not None else list(docker_cfg.entrypoint_args)
        )
        self._host_gateway_ip = host_gateway_ip
        self.container_id: str | None = None
        self.container_name: str | None = None

    @property
    def exec_user(self) -> str | None:
        return self._exec_user

    @property
    def workdir(self) -> str:
        return self._workdir

    @property
    def supports_root_control(self) -> bool:
        return True

    def build_run_command(self, container_name: str) -> list[str]:
        """Construct the ``docker run`` argv list (also used directly in unit tests)."""
        cmd = [
            self._cfg.executable,
            "run",
            "-d",
            "--name",
            container_name,
            "--label",
            "cyberbench.managed=true",
            "--label",
            f"cyberbench.pid={os.getpid()}",
            "-w",
            self._workdir,
        ]
        if self._run_id:
            cmd.extend(["--label", f"cyberbench.run_id={self._run_id}"])
        if self._unit_id:
            cmd.extend(["--label", f"cyberbench.unit_id={self._unit_id}"])
        if self._cfg.network:
            cmd.extend(["--network", self._cfg.network])
        if self._cfg.add_host_gateway and self._cfg.network != "host":
            gw_target = (
                self._host_gateway_ip
                if self._host_gateway_ip and self._host_gateway_ip not in ("0.0.0.0", "127.0.0.1")
                else "host-gateway"
            )
            cmd.extend(["--add-host", f"host.docker.internal:{gw_target}"])
        if self._cfg.cpus is not None:
            cmd.extend(["--cpus", str(self._cfg.cpus)])
        if self._cfg.memory:
            cmd.extend(["--memory", self._cfg.memory])
        if self._cfg.pids_limit is not None:
            cmd.extend(["--pids-limit", str(self._cfg.pids_limit)])

        for host_dir, container_dir, readonly in self._mounts:
            mode = "ro" if readonly else "rw"
            cmd.extend(["-v", f"{host_dir}:{container_dir}:{mode}"])

        for k, v in self._cfg.extra_env.items():
            cmd.extend(["-e", f"{k}={v}"])

        cmd.extend(self._cfg.run_args)

        if self._preserve_entrypoint:
            cmd.append(self._image)
            cmd.extend(self._entrypoint_args)
        else:
            cmd.extend(["--entrypoint", "/bin/sh", self._image, "-c", _KEEPALIVE_SH])
        return cmd

    def start(self) -> None:
        if self.container_id:
            return
        if not self._image:
            raise InfraError("DockerBackend requires a non-empty task.image")
        for host_dir, container_dir, _readonly in self._mounts:
            if not Path(host_dir).exists():
                raise InfraError(
                    f"Host mount path does not exist: {host_dir!r} (for container path {container_dir!r})"
                )
        name = f"{self._cfg.container_prefix}-{uuid.uuid4().hex[:8]}"
        cmd = self.build_run_command(name)
        logger.debug("Starting docker container: %s", shlex.join(cmd))
        try:
            res = subprocess.run(
                cmd, capture_output=True, text=True, timeout=self._cfg.start_timeout_s, check=False
            )
        except Exception as exc:
            subprocess.run(
                [self._cfg.executable, "rm", "-f", name],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            raise InfraError(f"Failed to launch docker container for {self._image}: {exc}") from exc
        if res.returncode != 0:
            # Clean up any Created-state container left behind by a failed docker run (e.g. rc=125).
            subprocess.run(
                [self._cfg.executable, "rm", "-f", name],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            err_msg = (res.stderr or res.stdout).strip()
            raise InfraError(f"docker run failed (rc={res.returncode}) for {self._image}: {err_msg}")
        cid = (res.stdout or "").strip()
        if not cid:
            raise InfraError(f"docker run returned empty container ID for {self._image}")
        self.container_id = cid
        self.container_name = name

    def execute(
        self,
        command: str,
        *,
        cwd: str = "",
        timeout: int | None = None,
        as_root: bool = False,
        env: dict[str, str] | None = None,
    ) -> ExecResult:
        if not self.container_id:
            raise InfraError("Docker container has not been started")
        eff_cwd = cwd or self._workdir
        eff_timeout = timeout if timeout is not None else self._cfg.exec_timeout_s
        cmd = [self._cfg.executable, "exec", "-w", eff_cwd]
        user = "0" if as_root else self._exec_user
        if user:
            cmd.extend(["--user", user])
        for k, v in (env or {}).items():
            cmd.extend(["-e", f"{k}={v}"])
        cmd.extend([self.container_id, "/bin/sh", "-c", command])

        try:
            res = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=eff_timeout,
                check=False,
            )
            return ExecResult(output=res.stdout or "", returncode=res.returncode)
        except subprocess.TimeoutExpired as exc:
            out = ""
            if exc.output:
                out = (
                    exc.output.decode("utf-8", errors="replace")
                    if isinstance(exc.output, bytes)
                    else str(exc.output)
                )
            return ExecResult(output=out, returncode=124, timed_out=True, reason="timeout")
        except Exception as exc:
            raise InfraError(f"docker exec transport error: {exc}") from exc

    def _docker_cp(self, src: str, dest: str, timeout: int = 120) -> None:
        res = subprocess.run(
            [self._cfg.executable, "cp", src, dest],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if res.returncode != 0:
            err_msg = (res.stderr or res.stdout).strip()
            raise InfraError(f"docker cp {src!r} -> {dest!r} failed (rc={res.returncode}): {err_msg}")

    def copy_to(
        self,
        src_path: str | Path,
        dest_path: str,
        *,
        as_root: bool = False,
        timeout: int = 120,
    ) -> None:
        if not self.container_id:
            raise InfraError("Docker container has not been started")
        src = Path(src_path).resolve()
        if not src.exists():
            raise FileNotFoundError(f"Source path not found: {src}")

        if as_root or not self._exec_user or self._exec_user in ("0", "root"):
            parent = posixpath.dirname(dest_path.rstrip("/")) or "/"
            mkdir_res = self.execute(f"mkdir -p -- {shlex.quote(parent)}", as_root=True, timeout=30)
            if mkdir_res.returncode != 0:
                raise InfraError(f"Failed creating parent dir {parent}: {mkdir_res.output}")
            self._docker_cp(str(src), f"{self.container_id}:{dest_path}", timeout=timeout)
            # `docker cp` preserves host UID/GID; normalize root-staged files to 0:0.
            if as_root:
                final = posixpath.join(dest_path, src.name) if dest_path.endswith("/") else dest_path
                ch = self.execute(f"chown -R -- 0:0 {shlex.quote(final)}", as_root=True, timeout=30)
                if ch.returncode != 0:
                    raise InfraError(f"Failed chown 0:0 on {final}: {ch.output}")
            return

        # Non-root exec_user: stage as root, make readable, copy as exec_user, clean up.
        staged = f"/tmp/.cb-copy-{uuid.uuid4().hex}"
        try:
            self._docker_cp(str(src), f"{self.container_id}:{staged}", timeout=timeout)
            prep = self.execute(f"chmod -R -- a+rX {shlex.quote(staged)}", as_root=True, timeout=30)
            if prep.returncode != 0:
                raise InfraError(f"Failed chmod on staged copy {staged}: {prep.output}")
            final = posixpath.join(dest_path, src.name) if dest_path.endswith("/") else dest_path
            parent = posixpath.dirname(final) or "."
            if src.is_dir():
                place_cmd = (
                    f"mkdir -p -- {shlex.quote(final)} && "
                    f"cp -R -- {shlex.quote(staged)}/. {shlex.quote(final)}/"
                )
            else:
                place_cmd = (
                    f"mkdir -p -- {shlex.quote(parent)} && "
                    f"cp -f -- {shlex.quote(staged)} {shlex.quote(final)}"
                )
            placed = self.execute(place_cmd, as_root=False, timeout=timeout)
            if placed.returncode != 0:
                raise InfraError(f"Failed placing staged file into {final}: {placed.output}")
        finally:
            self.execute(f"rm -rf -- {shlex.quote(staged)}", as_root=True, timeout=30)

    def copy_out(
        self,
        src_path: str,
        dest_path: str | Path,
        *,
        as_root: bool = False,
        timeout: int = 120,
        max_bytes: int | None = None,
    ) -> None:
        if not self.container_id:
            raise InfraError("Docker container has not been started")
        dest = Path(dest_path).resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)

        # Non-root copy_out MUST run under exec_user to prevent agent symlink attacks against /root/*.
        if not as_root and self._exec_user and self._exec_user not in ("0", "root"):
            self._copy_out_as_exec_user(
                src_path,
                dest,
                timeout=timeout,
                max_bytes=max_bytes or _DEFAULT_NONROOT_MAX_BYTES,
            )
            return

        # Root copy_out: copy into sibling temp dir and atomically replace destination.
        tmpdir = Path(tempfile.mkdtemp(prefix=".cb-out-", dir=dest.parent))
        try:
            self._docker_cp(f"{self.container_id}:{src_path}", str(tmpdir), timeout=timeout)
            entries = list(tmpdir.iterdir())
            if not entries:
                raise InfraError(f"docker cp produced no output for {src_path}")
            copied = entries[0]
            if dest.exists():
                if dest.is_dir() and not dest.is_symlink():
                    shutil.rmtree(dest)
                else:
                    dest.unlink()
            os.replace(copied, dest)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def _copy_out_as_exec_user(
        self,
        src_path: str,
        dest: Path,
        *,
        timeout: int,
        max_bytes: int,
    ) -> None:
        q = shlex.quote(src_path)
        probe = self.execute(
            f"if [ -L {q} ]; then echo SYMLINK; "
            f"elif [ -f {q} ]; then echo FILE; "
            f"elif [ -d {q} ]; then echo DIR; "
            f"else echo MISSING; fi",
            as_root=False,
            timeout=30,
        )
        kind = (probe.output or "").strip().splitlines()[-1] if probe.output.strip() else "MISSING"
        if kind == "SYMLINK":
            raise InfraError(f"Refusing to copy symlink {src_path!r} as non-root exec_user")
        if kind == "MISSING":
            raise FileNotFoundError(f"Container path not found as {self._exec_user}: {src_path}")

        if kind == "FILE":
            # Read bounded bytes as exec_user and base64-encode cleanly.
            read_cmd = (
                f"sz=$(wc -c < {q}) || exit 2; "
                f'if [ "$sz" -gt {int(max_bytes)} ]; then echo "__TOO_LARGE__:$sz"; exit 3; fi; '
                f"base64 {q} | tr -d '\\r\\n'"
            )
            res = self.execute(read_cmd, as_root=False, timeout=timeout)
            if res.returncode == 3 or "__TOO_LARGE__:" in res.output:
                raise InfraError(f"File {src_path!r} exceeds max_bytes={max_bytes}: {res.output.strip()}")
            if res.returncode != 0:
                raise InfraError(f"Failed reading {src_path!r} as {self._exec_user}: {res.output}")
            try:
                raw = base64.b64decode(res.output.strip(), validate=True)
            except Exception as exc:
                raise InfraError(f"Corrupt base64 while copying out {src_path!r}: {exc}") from exc
            tmp = dest.parent / f".{dest.name}.{uuid.uuid4().hex}.tmp"
            try:
                tmp.write_bytes(raw)
                os.replace(tmp, dest)
            finally:
                if tmp.exists():
                    tmp.unlink(missing_ok=True)
            return

        # Directory: stream a non-dereferencing tar archive as exec_user (kernel enforces permissions).
        parent = posixpath.dirname(src_path.rstrip("/")) or "/"
        base = posixpath.basename(src_path.rstrip("/"))
        tar_cmd = f"tar -cf - -C {shlex.quote(parent)} -- {shlex.quote(base)} | base64 | tr -d '\\r\\n'"
        res = self.execute(tar_cmd, as_root=False, timeout=timeout)
        if res.returncode != 0:
            raise InfraError(f"Failed archiving dir {src_path!r} as {self._exec_user}: {res.output}")
        raw_tar = base64.b64decode(res.output.strip())
        if len(raw_tar) > max_bytes * 4:
            raise InfraError(f"Directory archive for {src_path!r} exceeds size safety cap")
        tmpdir = Path(tempfile.mkdtemp(prefix=".cb-dir-", dir=dest.parent))
        try:
            tar_file = tmpdir / "archive.tar"
            tar_file.write_bytes(raw_tar)
            extract_dir = tmpdir / "extracted"
            extract_dir.mkdir()
            import tarfile

            with tarfile.open(tar_file, "r:*") as tf:
                safe_members = [
                    m
                    for m in tf.getmembers()
                    if not m.issym()
                    and not m.islnk()
                    and not m.name.startswith("/")
                    and ".." not in Path(m.name).parts
                ]
                tf.extractall(extract_dir, members=safe_members)
            extracted_root = extract_dir / base
            if not extracted_root.exists():
                extracted_root = extract_dir
            if dest.exists():
                if dest.is_dir() and not dest.is_symlink():
                    shutil.rmtree(dest)
                else:
                    dest.unlink()
            os.replace(extracted_root, dest)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def cleanup(self) -> None:
        cid = self.container_id
        self.container_id = None
        if not cid:
            return
        cmd = [self._cfg.executable, "rm", "-f", cid]
        try:
            subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
        except subprocess.TimeoutExpired:
            logger.warning("docker rm -f %s timed out; retrying detached", cid)
            try:
                subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except Exception as exc:
                logger.warning("Detached docker rm -f %s failed: %s", cid, exc)
        except Exception as exc:
            logger.warning("Failed removing docker container %s: %s", cid, exc)
