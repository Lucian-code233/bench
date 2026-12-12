"""Container execution backend protocol and shared file-transfer helpers."""

from __future__ import annotations

import os
import shlex
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, runtime_checkable

from cyberbench.models import InfraError


@dataclass
class ExecResult:
    """Result of executing one command inside a container backend."""

    output: str
    returncode: int
    timed_out: bool = False
    reason: str = "ok"


@runtime_checkable
class ContainerBackend(Protocol):
    """Thin 5-primitive container boundary mirrored from cyber-mimoagent-base."""

    @property
    def exec_user(self) -> str | None: ...

    @property
    def workdir(self) -> str: ...

    @property
    def supports_root_control(self) -> bool: ...

    def start(self) -> None: ...

    def execute(
        self,
        command: str,
        *,
        cwd: str = "",
        timeout: int | None = None,
        as_root: bool = False,
        env: dict[str, str] | None = None,
    ) -> ExecResult: ...

    def copy_to(
        self,
        src_path: str | Path,
        dest_path: str,
        *,
        as_root: bool = False,
        timeout: int = 120,
    ) -> None: ...

    def copy_out(
        self,
        src_path: str,
        dest_path: str | Path,
        *,
        as_root: bool = False,
        timeout: int = 120,
        max_bytes: int | None = None,
    ) -> None: ...

    def cleanup(self) -> None: ...


def copy_text_to(
    backend: ContainerBackend,
    text: str,
    dest_path: str,
    *,
    as_root: bool = False,
    mode: int | None = None,
    timeout: int = 120,
) -> None:
    """Write UTF-8 text into a container file without shell heredocs."""
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", delete=False) as tmp:
        tmp.write(text)
        tmp_path = Path(tmp.name)
    try:
        backend.copy_to(tmp_path, dest_path, as_root=as_root, timeout=timeout)
        if mode is not None:
            res = backend.execute(
                f"chmod -- {oct(mode)[2:]} {shlex.quote(dest_path)}",
                as_root=as_root,
                timeout=30,
            )
            if res.returncode != 0:
                raise InfraError(f"chmod failed for {dest_path}: {res.output}")
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


def read_text_from(
    backend: ContainerBackend,
    src_path: str,
    *,
    as_root: bool = False,
    max_bytes: int = 4 * 1024 * 1024,
    timeout: int = 60,
) -> str:
    """Copy a file out of a container into a temp file and return its UTF-8 text."""
    with tempfile.TemporaryDirectory() as tmpdir:
        dest = Path(tmpdir) / "file.bin"
        backend.copy_out(src_path, dest, as_root=as_root, timeout=timeout, max_bytes=max_bytes)
        return dest.read_text(encoding="utf-8", errors="replace")
