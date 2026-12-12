"""Shared test fixtures: FakeContainerBackend, MockUpstreamLLMServer, and mock harness scripts."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import stat
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

from aiohttp import web

from cyberbench.env.base import ExecResult
from cyberbench.models import InfraError


class FakeContainerBackend:
    """In-process local container backend for offline tests on macOS/Linux without Docker.

    Executes real shell commands (including ``supervisor.py`` and mock harness scripts)
    inside an isolated host temporary directory.
    """

    def __init__(
        self,
        root_dir: Path,
        *,
        exec_user: str | None = "agent",
        supports_root_control: bool = False,
        mounts: list[tuple[str, str, bool]] | None = None,
    ) -> None:
        self.root_dir = root_dir.resolve()
        self.root_dir.mkdir(parents=True, exist_ok=True)
        self._workdir = str(self.root_dir / "workspace")
        (self.root_dir / "workspace").mkdir(parents=True, exist_ok=True)
        self.temp_root = str(self.root_dir / "tmp")
        (self.root_dir / "tmp").mkdir(parents=True, exist_ok=True)
        self._exec_user = exec_user
        self._supports_root_control = supports_root_control
        self._mounts = list(mounts or [])
        self.started = False
        self.cleaned_up = False
        self.executed_commands: list[tuple[str, bool]] = []

    @property
    def exec_user(self) -> str | None:
        return self._exec_user

    @property
    def workdir(self) -> str:
        return self._workdir

    @property
    def supports_root_control(self) -> bool:
        return self._supports_root_control

    def start(self) -> None:
        for host_dir, _container_dir, _ro in self._mounts:
            if not Path(host_dir).exists():
                raise InfraError(f"Host mount path does not exist: {host_dir}")
        self.started = True

    def _resolve_path(self, p: str) -> Path:
        path = Path(p)
        if not path.is_absolute():
            return (Path(self._workdir) / path).resolve()
        # If path already lies inside root_dir or is one of the mounted host_dirs, keep it.
        if str(path).startswith(str(self.root_dir)):
            return path
        for host_dir, container_dir, _ro in self._mounts:
            cdir = container_dir.rstrip("/")
            if p == cdir or p.startswith(cdir + "/"):
                rel = p[len(cdir) :].lstrip("/")
                return Path(host_dir) / rel
        return self.root_dir / p.lstrip("/")

    def execute(
        self,
        command: str,
        *,
        cwd: str = "",
        timeout: int | None = None,
        as_root: bool = False,
        env: dict[str, str] | None = None,
    ) -> ExecResult:
        self.executed_commands.append((command, as_root))
        eff_cwd = cwd or self._workdir
        Path(eff_cwd).mkdir(parents=True, exist_ok=True)
        run_env = dict(os.environ)
        # Expose mounted host bin dirs directly on PATH for realistic mock harness execution.
        mount_bins: list[str] = []
        for host_dir, _cdir, _ro in self._mounts:
            mount_bins.extend([str(Path(host_dir) / "bin"), str(host_dir)])
        if mount_bins:
            run_env["PATH"] = os.pathsep.join(mount_bins) + os.pathsep + run_env.get("PATH", "")
        if env:
            run_env.update(env)
        try:
            res = subprocess.run(
                ["/bin/sh", "-c", command],
                cwd=eff_cwd,
                env=run_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout or 60,
                check=False,
            )
            return ExecResult(output=res.stdout or "", returncode=res.returncode)
        except subprocess.TimeoutExpired as exc:
            out = (
                exc.output.decode("utf-8", errors="replace")
                if isinstance(exc.output, bytes)
                else (exc.output or "")
            )
            return ExecResult(output=out, returncode=124, timed_out=True, reason="timeout")

    def copy_to(
        self,
        src_path: str | Path,
        dest_path: str,
        *,
        as_root: bool = False,
        timeout: int = 120,
    ) -> None:
        src = Path(src_path).resolve()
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
        src = self._resolve_path(src_path)
        if not as_root and src.is_symlink():
            raise InfraError(f"Refusing to copy symlink {src_path} as non-root")
        if not src.exists():
            raise FileNotFoundError(src_path)
        dst = Path(dest_path).resolve()
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.is_dir():
            if dst.exists():
                shutil.rmtree(dst)
            shutil.copytree(src, dst)
        else:
            data = src.read_bytes()
            if max_bytes is not None and len(data) > max_bytes:
                raise InfraError(f"File {src_path} exceeds max_bytes={max_bytes}")
            dst.write_bytes(data)

    def cleanup(self) -> None:
        self.cleaned_up = True


class MockUpstreamLLMServer:
    """Real local aiohttp server simulating custom Anthropic/OpenAI gateways (JSON + SSE)."""

    def __init__(self) -> None:
        self.received: list[dict[str, Any]] = []
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._runner: web.AppRunner | None = None
        self._ready = threading.Event()
        self.port: int = 0
        self.force_status: int | None = None

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        self._ready.wait(timeout=10.0)
        assert self.port > 0

    def stop(self) -> None:
        if self._loop and self._loop.is_running():
            fut = asyncio.run_coroutine_threadsafe(self._shutdown(), self._loop)
            fut.result(timeout=5.0)
            self._loop.call_soon_threadsafe(self._loop.stop)
        if self._thread:
            self._thread.join(timeout=5.0)

    def _run(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        loop.run_until_complete(self._startup())
        self._ready.set()
        loop.run_forever()
        loop.close()

    async def _startup(self) -> None:
        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", self._handle)
        self._runner = web.AppRunner(app, access_log=None)
        await self._runner.setup()
        site = web.TCPSite(self._runner, "127.0.0.1", 0)
        await site.start()
        assert site._server and site._server.sockets
        self.port = int(site._server.sockets[0].getsockname()[1])

    async def _shutdown(self) -> None:
        if self._runner:
            await self._runner.cleanup()

    async def _handle(self, request: web.Request) -> web.StreamResponse:
        raw = await request.read()
        try:
            body = json.loads(raw.decode("utf-8")) if raw else {}
        except json.JSONDecodeError:
            body = {}
        self.received.append(
            {
                "method": request.method,
                "path": request.path,
                "query": request.query_string,
                "headers": dict(request.headers),
                "body": body,
            }
        )
        if self.force_status is not None:
            return web.json_response({"error": "forced"}, status=self.force_status)

        stream = bool(isinstance(body, dict) and body.get("stream"))
        path = request.path

        if path.endswith("/messages"):
            if stream:
                sse = (
                    "event: message_start\n"
                    'data: {"type":"message_start","message":{"id":"msg_1","usage":{"input_tokens":100,"cache_read_input_tokens":400,"cache_creation_input_tokens":50,"output_tokens":5}}}\n\n'
                    "event: keepalive\n"
                    'data: {"ts":123}\n\n'
                    "event: content_block_delta\n"
                    'data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"hello"}}\n\n'
                    "event: message_delta\n"
                    'data: {"type":"message_delta","usage":{"output_tokens":42}}\n\n'
                    "event: message_stop\n"
                    'data: {"type":"message_stop"}\n\n'
                )
                return web.Response(text=sse, content_type="text/event-stream")
            return web.json_response(
                {
                    "id": "msg_1",
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "text", "text": "ok"}],
                    "usage": {
                        "input_tokens": 120,
                        "cache_read_input_tokens": 300,
                        "cache_creation_input_tokens": 20,
                        "output_tokens": 55,
                    },
                }
            )

        if path.endswith("/responses"):
            if stream:
                sse = (
                    "event: response.metadata\n"
                    'data: {"type":"response.metadata","internal":"strip-me"}\n\n'
                    "event: response.completed\n"
                    'data: {"type":"response.completed","response":{"id":"resp_1","usage":{"input_tokens":500,"input_tokens_details":{"cached_tokens":350},"output_tokens":80,"output_tokens_details":{"reasoning_tokens":30}}}}\n\n'
                )
                return web.Response(text=sse, content_type="text/event-stream")
            return web.json_response(
                {
                    "id": "resp_1",
                    "usage": {
                        "input_tokens": 500,
                        "input_tokens_details": {"cached_tokens": 200},
                        "output_tokens": 90,
                        "output_tokens_details": {"reasoning_tokens": 40},
                    },
                }
            )

        # Default: OpenAI Chat Completions
        if stream:
            sse = (
                'data: {"id":"chat_1","choices":[{"delta":{"content":"hi"}}]}\n\n'
                'data: {"id":"chat_1","choices":[],"usage":{"prompt_tokens":200,"prompt_tokens_details":{"cached_tokens":80},"completion_tokens":30,"completion_tokens_details":{"reasoning_tokens":10}}}\n\n'
                "data: [DONE]\n\n"
            )
            return web.Response(text=sse, content_type="text/event-stream")
        return web.json_response(
            {
                "id": "chat_1",
                "choices": [{"message": {"role": "assistant", "content": "hi"}}],
                "usage": {
                    "prompt_tokens": 200,
                    "prompt_tokens_details": {"cached_tokens": 50},
                    "completion_tokens": 25,
                    "completion_tokens_details": {"reasoning_tokens": 5},
                },
            }
        )


def write_executable_script(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    # Use the active Python interpreter so scripts work in any uv/venv environment.
    content = body.replace("#!/usr/bin/env python3", f"#!{sys.executable}")
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path
