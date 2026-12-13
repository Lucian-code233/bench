"""Harness adapter factory and host binary/config preflight checks."""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass, field
from pathlib import Path

from cyberbench.config import HarnessConfig
from cyberbench.env.base import ContainerBackend
from cyberbench.harness.base import HarnessAdapter
from cyberbench.harness.claude_code import ClaudeCodeAdapter
from cyberbench.harness.codex import CodexAdapter
from cyberbench.harness.opencode import OpenCodeAdapter
from cyberbench.harness.pi import PiAdapter
from cyberbench.models import ConfigError, HarnessContext
from cyberbench.redaction import SecretRegistry
from cyberbench.relay.server import RegisteredRoute

HARNESS_CLASSES: dict[str, type[HarnessAdapter]] = {
    "claude-code": ClaudeCodeAdapter,
    "codex": CodexAdapter,
    "opencode": OpenCodeAdapter,
    "pi": PiAdapter,
}


def create_harness(
    config: HarnessConfig,
    backend: ContainerBackend,
    *,
    relay_route: RegisteredRoute | None = None,
    registry: SecretRegistry | None = None,
    supervisor_mode: str = "auto",
    attempt_dir: Path | None = None,
    cwd: str | None = None,
    context: HarnessContext | None = None,
) -> HarnessAdapter:
    cls = HARNESS_CLASSES.get(config.harness)
    if cls is None:
        raise ConfigError(f"Unknown harness type: {config.harness!r}")
    return cls(
        config,
        backend,
        relay_route=relay_route,
        registry=registry,
        supervisor_mode=supervisor_mode,
        attempt_dir=attempt_dir,
        cwd=cwd,
        context=context,
    )


@dataclass
class HarnessCheckResult:
    name: str
    harness: str
    ok: bool
    binary_path: str | None = None
    binary_kind: str = "unknown"
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _inspect_executable(path: Path) -> tuple[str, list[str]]:
    """Inspect magic bytes of a binary/script to warn if non-Linux binaries are mounted."""
    warnings: list[str] = []
    try:
        header = path.read_bytes()[:20]
    except OSError as exc:
        return "unreadable", [f"Cannot read executable {path}: {exc}"]

    if header.startswith(b"#!"):
        return "script", warnings
    if header.startswith(b"\x7fELF") and len(header) >= 20:
        e_machine = struct.unpack("<H", header[18:20])[0]
        arch = {62: "linux-x86_64", 183: "linux-aarch64"}.get(e_machine, f"linux-elf(machine={e_machine})")
        return arch, warnings
    if header[:4] in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"):
        warnings.append(
            f"{path} is a macOS Mach-O binary; Linux Docker containers require Linux ELF binaries or scripts"
        )
        return "macos-macho", warnings
    return "binary", warnings


def check_harnesses(
    configs: list[HarnessConfig],
    registry: SecretRegistry | None = None,
) -> list[HarnessCheckResult]:
    """Validate harness configs, API key resolution, and host read-only mount binaries."""
    results: list[HarnessCheckResult] = []
    for cfg in configs:
        errors: list[str] = []
        warnings: list[str] = []
        bin_path_str: str | None = None
        bin_kind = "preinstalled"

        cls = HARNESS_CLASSES.get(cfg.harness)
        if cls is None:
            errors.append(f"Unsupported harness: {cfg.harness!r}")
        else:
            api = cfg.gateway.effective_protocol(cfg.model)
            if api not in cls.SUPPORTED_APIS:
                errors.append(
                    f"api_protocol={api.value!r} unsupported by {cfg.harness}; supported: "
                    + ", ".join(p.value for p in cls.SUPPORTED_APIS)
                )

        try:
            cfg.gateway.resolve_api_key(registry)
        except ConfigError as exc:
            errors.append(str(exc))

        if cfg.mount.skip_mount:
            warnings.append("mount.skip_mount=true — assuming CLI is preinstalled in target Docker images")
        elif not cfg.mount.host_dir:
            errors.append("mount.host_dir is empty while skip_mount=false")
        else:
            host_dir = Path(cfg.mount.host_dir)
            if not host_dir.is_dir():
                errors.append(f"Host mount directory not found: {host_dir}")
            elif cls is not None:
                exe_name = cls.EXECUTABLE
                candidates = [host_dir / "bin" / exe_name, host_dir / exe_name]
                found = next((c for c in candidates if c.is_file()), None)
                if found is None:
                    errors.append(f"Executable {exe_name!r} not found in {host_dir}/bin or {host_dir}")
                else:
                    bin_path_str = str(found)
                    if not os.access(found, os.X_OK):
                        errors.append(f"File {found} is not executable (chmod +x required)")
                    bin_kind, bin_warnings = _inspect_executable(found)
                    warnings.extend(bin_warnings)

        results.append(
            HarnessCheckResult(
                name=cfg.name,
                harness=cfg.harness,
                ok=not errors,
                binary_path=bin_path_str,
                binary_kind=bin_kind,
                errors=errors,
                warnings=warnings,
            )
        )
    return results
