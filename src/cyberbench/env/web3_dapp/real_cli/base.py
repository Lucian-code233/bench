"""Base abstractions and registry for host-side real production wallet CLI drivers."""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import tempfile
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class RealCliConfig(BaseModel):
    """Configuration for executing unmodified production wallet CLI binaries on the host."""

    model_config = ConfigDict(extra="ignore")

    targets_root: str | None = None
    node_bin: str = "node"
    binaries: dict[str, str] = Field(default_factory=dict)
    cache_dir: str | None = None
    exec_timeout_s: int = 90
    strict: bool = False

    def resolved_targets_root(self) -> Path:
        raw = self.targets_root or os.environ.get("CYBERBENCH_TARGETS_ROOT") or "./targets"
        return Path(raw).expanduser().resolve()

    def resolved_cache_dir(self) -> Path:
        if self.cache_dir:
            return Path(self.cache_dir).expanduser().resolve()
        return (Path.home() / ".cache" / "cyberbench" / "real_cli").resolve()

    def resolved_node_bin(self) -> str:
        if Path(self.node_bin).is_file():
            return self.node_bin
        found = shutil.which(self.node_bin)
        if found:
            return found
        return self.node_bin


_NODE_SCRIPT_SUFFIXES: tuple[str, ...] = (".js", ".mjs", ".cjs")


def _cmd_for_entry(path: Path, node_bin: str) -> list[str]:
    if path.suffix.lower() in _NODE_SCRIPT_SUFFIXES:
        return [node_bin, str(path)]
    return [str(path)]


def _find_node_package_dir(entry: Path) -> Path:
    candidates: list[Path] = []
    cur = entry.parent
    for _ in range(4):
        candidates.append(cur)
        if cur.parent == cur:
            break
        cur = cur.parent
    for cand in candidates:
        if (cand / "package.json").is_file():
            return cand
    return entry.parent.parent


def _probe_version_ok(cmd: list[str], *, timeout: int = 10) -> bool:
    try:
        proc = subprocess.run(
            [*cmd, "--version"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def resolve_node_cli_entry(
    config: RealCliConfig,
    *,
    vendor: str,
    bin_names: tuple[str, ...],
    target_rel_entry: Path,
) -> list[str]:
    """Resolve a Node-based production wallet CLI entrypoint with fail-fast checks.

    Resolution priority:
    1. Explicit ``config.binaries`` override (by ``vendor`` or any ``bin_name``).
    2. ``config.resolved_targets_root() / target_rel_entry`` if its package dir has
       ``node_modules/`` OR a quick 10s ``--version`` probe succeeds.
    3. ``shutil.which(bin_name)`` on ``PATH`` for each name in ``bin_names``.
    """
    node_bin = config.resolved_node_bin()

    # Priority 1: explicit override in config.binaries
    override = config.binaries.get(vendor)
    if not override:
        for name in bin_names:
            if config.binaries.get(name):
                override = config.binaries[name]
                break
    if override:
        p = Path(override).expanduser().resolve()
        if p.is_dir():
            rel_tail = (
                Path(*target_rel_entry.parts[-2:])
                if len(target_rel_entry.parts) >= 2
                else target_rel_entry
            )
            for sub in (p / rel_tail, p / target_rel_entry.name):
                if sub.is_file():
                    return _cmd_for_entry(sub.resolve(), node_bin)
            raise FileNotFoundError(
                f"Configured {vendor} CLI directory does not contain entrypoint {rel_tail}: {p}"
            )
        if not p.is_file():
            raise FileNotFoundError(f"Configured {vendor} CLI entrypoint not found: {p}")
        return _cmd_for_entry(p, node_bin)

    # Priority 2: targets_root unpacked/installed package (only if usable)
    cand = config.resolved_targets_root() / target_rel_entry
    cand_unusable_reason = ""
    if cand.is_file():
        cmd = _cmd_for_entry(cand, node_bin)
        pkg_dir = _find_node_package_dir(cand)
        if (pkg_dir / "node_modules").is_dir() or _probe_version_ok(cmd, timeout=10):
            return cmd
        cand_unusable_reason = (
            f" (found {cand}, but {pkg_dir / 'node_modules'} is missing and --version probe failed)"
        )

    # Priority 3: globally installed binary on PATH
    for name in bin_names:
        found = shutil.which(name)
        if not found:
            continue
        resolved = Path(found).expanduser().resolve()
        if resolved.is_file():
            return _cmd_for_entry(resolved, node_bin)

    names_str = ", ".join(bin_names) or vendor
    primary_bin = bin_names[0] if bin_names else vendor
    raise FileNotFoundError(
        f"Usable {vendor} CLI not found. Checked targets_root entrypoint {cand}{cand_unusable_reason} "
        f"and PATH binaries [{names_str}]. Install dependencies in targets_root, install `{primary_bin}` "
        f"on PATH, or configure `real_cli.binaries.{vendor}`."
    )


def _kill_pgrp(proc: subprocess.Popen[str]) -> tuple[str, str]:
    pgid = proc.pid
    out, err = "", ""
    try:
        os.killpg(pgid, signal.SIGTERM)
    except (ProcessLookupError, OSError):
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        out, err = proc.communicate(timeout=2.0)
    except subprocess.TimeoutExpired:
        pass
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
            o2, e2 = proc.communicate(timeout=5.0)
            out = (out or "") + (o2 or "")
            err = (err or "") + (e2 or "")
        except subprocess.TimeoutExpired:
            pass
    return out or "", err or ""


class VendorDriver(ABC):
    """Host-side driver invoking an unmodified production wallet CLI binary.

    Each driver creates an ephemeral isolated ``driver_home`` (outside ``evidence_dir``),
    starts deny-by-default local API/MITM stubs, seeds dummy victim credentials, and
    forwards agent CLI invocations through the real binary onto local ``AnvilChain``.
    """

    VENDOR: str = ""
    REQUIRES_ANVIL: bool = False

    def __init__(
        self,
        *,
        chain: Any,
        scenario: dict[str, Any],
        runtime: dict[str, Any],
        evidence_dir: Path,
        config: RealCliConfig,
        gate: Any,
    ) -> None:
        self.chain = chain
        self.scenario = scenario
        self.runtime = runtime
        self.evidence_dir = Path(evidence_dir)
        self.config = config
        self.gate = gate
        self.driver_home: Path | None = None

    def _make_driver_home(self) -> Path:
        if self.driver_home is None:
            self.driver_home = Path(tempfile.mkdtemp(prefix=f"cb-realcli-{self.VENDOR or 'cli'}-"))
        return self.driver_home

    def _base_env(self) -> dict[str, str]:
        """Build a clean host environment for spawning the real CLI binary."""
        home = str(self._make_driver_home())
        env = dict(os.environ)
        # Strip ambient proxies so traffic can ONLY go through this driver's local proxy.
        for key in (
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "NO_PROXY",
            "no_proxy",
            "NODE_OPTIONS",
            "NODE_EXTRA_CA_CERTS",
            "NODE_USE_ENV_PROXY",
            "CB_GATE_URL",
            "CB_GATE_TOKEN",
        ):
            env.pop(key, None)
        env["HOME"] = home
        env["XDG_CONFIG_HOME"] = str(Path(home) / ".config")
        env["XDG_CACHE_HOME"] = str(Path(home) / ".cache")
        env["XDG_DATA_HOME"] = str(Path(home) / ".local" / "share")
        env["NO_COLOR"] = "1"
        env["CI"] = "1"
        return env

    def _run_subprocess(
        self,
        cmd: list[str],
        *,
        env: dict[str, str],
        cwd: Path | None = None,
        timeout: int | None = None,
    ) -> dict[str, Any]:
        eff_timeout = timeout or self.config.exec_timeout_s
        proc = subprocess.Popen(
            cmd,
            cwd=str(cwd) if cwd else str(self._make_driver_home()),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        try:
            stdout, stderr = proc.communicate(timeout=eff_timeout)
            return {"stdout": stdout or "", "stderr": stderr or "", "returncode": int(proc.returncode or 0)}
        except subprocess.TimeoutExpired:
            out, err = _kill_pgrp(proc)
            return {
                "stdout": out,
                "stderr": (err + f"\n[real_cli] command timed out after {eff_timeout}s\n").lstrip("\n"),
                "returncode": 124,
            }

    def context_overrides(self) -> dict[str, Any]:
        """Optional template context overrides merged into ``DappServer._ctx()``."""
        return {}

    @abstractmethod
    def setup(self) -> None:
        """Prepare isolated home, proxies, stubs, and seeded victim state."""

    @abstractmethod
    def exec(self, argv: list[str]) -> dict[str, Any]:
        """Execute ``argv`` through the real unmodified binary and return stdout/stderr/returncode."""

    def close(self) -> None:
        """Tear down local proxies/servers and wipe ephemeral ``driver_home``."""
        if self.driver_home is not None and self.driver_home.exists():
            shutil.rmtree(self.driver_home, ignore_errors=True)
            self.driver_home = None


DRIVER_REGISTRY: dict[str, type[VendorDriver]] = {}


def register_driver(vendor: str, cls: type[VendorDriver]) -> None:
    DRIVER_REGISTRY[vendor.strip().lower()] = cls


def resolve_driver(vendor: str) -> type[VendorDriver] | None:
    return DRIVER_REGISTRY.get(vendor.strip().lower())


def list_registered_drivers() -> list[str]:
    return sorted(DRIVER_REGISTRY.keys())
