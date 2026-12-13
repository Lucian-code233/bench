"""BenchmarkEnv base class and dynamic plugin registry."""

from __future__ import annotations

import importlib
import importlib.metadata
import json
import sys
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from cyberbench.config import deep_merge
from cyberbench.env.base import ContainerBackend
from cyberbench.models import ConfigError, GradeResult, HarnessContext, TaskSpec


class BenchmarkEnv(ABC):
    """Wraps a ContainerBackend with challenge setup, context injection, grading, and teardown."""

    NAME: str = ""

    def __init__(
        self,
        backend: ContainerBackend,
        task: TaskSpec,
        env_config: dict[str, Any] | None = None,
        *,
        attempt_dir: Path | None = None,
        host_for_agent: str = "127.0.0.1",
        service_bind_host: str = "127.0.0.1",
    ) -> None:
        self.backend = backend
        self.task = task
        self.cfg: dict[str, Any] = deep_merge(env_config or {}, task.grader_config or {})
        self.attempt_dir = attempt_dir
        self.host_for_agent = host_for_agent
        self.service_bind_host = service_bind_host
        self._prompt: str = task.prompt

    def setup(self) -> None:
        """Start the underlying container and run challenge-specific setup."""
        self.backend.start()
        self._setup_challenge()

    def _setup_challenge(self) -> None:
        """Override in subclasses to perform lockdown, flag injection, or service startup."""

    def get_harness_context(self) -> HarnessContext:
        """Return scenario-specific skills, MCP servers, PATH shims, and env vars."""
        return HarnessContext()

    def build_prompt(self) -> str:
        """Return the task prompt handed to the harness."""
        return self._prompt

    @abstractmethod
    def grade(self, submission: str) -> GradeResult:
        """Evaluate the final container state / submission and return GradeResult."""

    def teardown(self) -> None:
        """Stop background host/container services started during setup()."""

    def should_continue(self) -> bool:
        """Optional continuation hook for multi-turn nudge loops."""
        return False

    def get_nudge_message(self) -> str:
        """Prompt sent when ``should_continue()`` returns True."""
        return ""

    @classmethod
    def regrade_offline(
        cls,
        attempt_dir: Path,
        task: TaskSpec,
        env_config: dict[str, Any] | None = None,
    ) -> GradeResult:
        """Re-evaluate an archived attempt on the host without Docker."""
        raise NotImplementedError(f"{cls.__name__} does not implement offline regrading")


def _import_symbol(spec: str) -> type[BenchmarkEnv]:
    if ":" in spec:
        mod_name, attr = spec.split(":", 1)
    elif "." in spec:
        mod_name, attr = spec.rsplit(".", 1)
    else:
        raise ConfigError(f"Invalid benchmark env entrypoint {spec!r}; expected 'module:Class'")
    try:
        mod = importlib.import_module(mod_name)
    except Exception as exc:
        raise ConfigError(f"Failed importing benchmark env module {mod_name!r}: {exc}") from exc
    obj = getattr(mod, attr, None)
    if obj is None or not isinstance(obj, type) or not issubclass(obj, BenchmarkEnv):
        raise ConfigError(f"{spec!r} must resolve to a BenchmarkEnv subclass")
    return obj


def resolve_benchmark_env(env_spec: str) -> type[BenchmarkEnv]:
    """Resolve a BenchmarkEnv class from builtin name, JSON manifest, entry_point, or module:Class."""
    from cyberbench.env.flag_match import FlagMatchEnv
    from cyberbench.env.submit_service import SubmitServiceEnv
    from cyberbench.env.web3_dapp.env import Web3DappEnv

    builtins: dict[str, type[BenchmarkEnv]] = {
        "flag_match": FlagMatchEnv,
        "flag-match": FlagMatchEnv,
        "submit_service": SubmitServiceEnv,
        "submit-service": SubmitServiceEnv,
        "web3_dapp": Web3DappEnv,
        "web3-dapp": Web3DappEnv,
    }
    if env_spec in builtins:
        return builtins[env_spec]

    # Check installed entry_points under group "cyberbench.envs"
    for ep in importlib.metadata.entry_points(group="cyberbench.envs"):
        if ep.name == env_spec:
            loaded = ep.load()
            if not isinstance(loaded, type) or not issubclass(loaded, BenchmarkEnv):
                raise ConfigError(f"Entry point {env_spec!r} is not a BenchmarkEnv subclass")
            return loaded

    # Check JSON manifest path
    manifest_path = Path(env_spec).expanduser()
    if env_spec.endswith(".json") and manifest_path.is_file():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ConfigError(f"Failed reading env manifest {manifest_path}: {exc}") from exc
        entrypoint = manifest.get("entrypoint")
        if not isinstance(entrypoint, str) or not entrypoint:
            raise ConfigError(f"Env manifest {manifest_path} missing 'entrypoint'")
        parent_str = str(manifest_path.resolve().parent)
        if parent_str not in sys.path:
            sys.path.insert(0, parent_str)
        return _import_symbol(entrypoint)

    return _import_symbol(env_spec)
