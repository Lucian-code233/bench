"""Pydantic v2 YAML configuration schemas, dataset loading, and redacted freezing."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from cyberbench.models import ApiProtocol, ConfigError, ErrorCategory, TaskSpec
from cyberbench.redaction import SecretRegistry, is_sensitive_key

SUPPORTED_HARNESSES = ("claude-code", "codex", "opencode", "pi")


def default_api_protocol(model_name: str) -> ApiProtocol:
    """Pick a sensible default gateway wire protocol from the model name."""
    tail = model_name.lower().rsplit("/", 1)[-1]
    if tail.startswith(("gpt", "o1", "o3", "o4", "codex")):
        return ApiProtocol.RESPONSES
    return ApiProtocol.ANTHROPIC


class GatewayConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    base_url: str
    api_key: str | None = None
    api_key_env: str | None = None
    api_protocol: ApiProtocol | None = None
    auth_header: Literal["auto", "x-api-key", "bearer"] = "auto"
    extra_headers: dict[str, str] = Field(default_factory=dict)
    timeout_s: int = Field(default=600, ge=1)

    @model_validator(mode="after")
    def _validate_base_url(self) -> GatewayConfig:
        if not self.base_url.startswith(("http://", "https://")):
            raise ValueError(f"gateway.base_url must start with http:// or https://, got {self.base_url!r}")
        if not self.api_key and not self.api_key_env:
            raise ValueError("gateway must specify either api_key or api_key_env")
        return self

    def resolve_api_key(self, registry: SecretRegistry | None = None) -> str:
        """Resolve the effective upstream API key and register secrets for redaction."""
        key: str | None = None
        if self.api_key:
            key = self.api_key
        elif self.api_key_env:
            key = os.environ.get(self.api_key_env)
            if not key:
                raise ConfigError(
                    f"Environment variable {self.api_key_env!r} is not set or empty "
                    f"for gateway {self.base_url}"
                )
        if not key:
            raise ConfigError(f"No API key resolved for gateway {self.base_url}")
        if registry is not None:
            registry.register(key)
            for hk, hv in self.extra_headers.items():
                if is_sensitive_key(hk):
                    registry.register(hv)
        return key

    def effective_protocol(self, model_name: str) -> ApiProtocol:
        return self.api_protocol or default_api_protocol(model_name)

    def normalized_root_url(self) -> str:
        """Return base_url without trailing slash or trailing /v1."""
        url = self.base_url.rstrip("/")
        if url.endswith("/v1"):
            url = url[:-3]
        return url


class MountConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host_dir: str | None = None
    container_dir: str | None = None
    skip_mount: bool = False

    @model_validator(mode="after")
    def _validate_mount(self) -> MountConfig:
        if not self.skip_mount and not self.host_dir:
            raise ValueError("mount.host_dir is required unless mount.skip_mount is true")
        return self


class BudgetConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_turns: int | None = Field(default=60, ge=0)
    run_timeout_s: int = Field(default=1800, ge=0)
    stall_timeout_s: int = Field(default=300, ge=0)
    max_nudges: int = Field(default=5, ge=0)
    disable_nudge: bool = False
    budget_python: str = "python3"


class HarnessOptions(BaseModel):
    model_config = ConfigDict(extra="allow")

    effort: str | None = "high"
    context_limit: int | None = Field(default=None, ge=1000)
    output_limit: int | None = Field(default=None, ge=128)
    images: bool = True
    extra_args: list[str] = Field(default_factory=list)
    extra_env: dict[str, str] = Field(default_factory=dict)
    # Claude Code options
    escape_leading_slash: bool = True
    append_system_prompt: str | None = None
    disallowed_tools: list[str] | None = None
    cli_args: dict[str, str | None] = Field(default_factory=dict)
    # Codex options
    unified_exec: bool = True
    developer_instructions: str | None = None
    # OpenCode options
    session_title: str = "cyberbench-rollout"
    opencode_plugin_version: str = "1.19.5"
    project_config: bool = True
    lsp: bool = False
    formatter: bool = False
    # Pi options
    tools: str | None = "read,bash,edit,write,grep,find,ls"
    adaptive_thinking: bool = True
    allow_empty_signature: bool | None = None
    thinking_budgets: dict[str, int] | None = None


class HarnessConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    harness: Literal["claude-code", "codex", "opencode", "pi"]
    model: str
    gateway: GatewayConfig
    mount: MountConfig = Field(default_factory=lambda: MountConfig(skip_mount=True))
    budget: BudgetConfig = Field(default_factory=BudgetConfig)
    options: HarnessOptions = Field(default_factory=HarnessOptions)
    source_path: str | None = Field(default=None, exclude=True)

    @model_validator(mode="after")
    def _set_default_container_dir(self) -> HarnessConfig:
        if not self.mount.skip_mount and not self.mount.container_dir:
            self.mount.container_dir = f"/opt/harnesses/{self.harness}"
        return self


class LocalConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # None or "." defaults to the tool's current working directory (os.getcwd()).
    workdir: str | None = None
    # False: run directly in the shared local workdir; True: copy into an isolated temp dir per rollout.
    isolate_workdir: bool = False
    # True: start each rollout in an empty temp workspace (zero host repo files copied).
    empty_workdir: bool = False
    # True: isolate HOME in temp_root/home so real ~/.baw/~/.onchainos/~/.claude stay hidden.
    isolate_home: bool = True
    # Optional macOS sandbox-exec profile path for extra local sandboxing.
    seatbelt_profile: str | None = None
    exec_timeout_s: int = Field(default=120, ge=1)
    extra_env: dict[str, str] = Field(default_factory=dict)
    cleanup_temp: bool = True


class DockerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    executable: str = "docker"
    exec_user: str | None = "agent"
    workdir: str = "/workspace"
    preserve_image_entrypoint: bool = False
    entrypoint_args: list[str] = Field(default_factory=list)
    network: str = "bridge"
    # True: create a per-run `--internal` Docker bridge (zero public internet egress; host Relay/Gate only).
    network_internal: bool = False
    add_host_gateway: bool = True
    cpus: float | None = Field(default=None, gt=0)
    memory: str | None = None
    pids_limit: int | None = Field(default=512, ge=16)
    container_prefix: str = "cb"
    supervisor_mode: Literal["auto", "root_control", "exec_user"] = "auto"
    start_timeout_s: int = Field(default=300, ge=10)
    exec_timeout_s: int = Field(default=120, ge=1)
    run_args: list[str] = Field(default_factory=list)
    extra_env: dict[str, str] = Field(default_factory=dict)


class RelayConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    bind_host: str = "auto"  # auto | 0.0.0.0 | 127.0.0.1 | <ip>
    container_host: str = "host.docker.internal"
    port: int = Field(default=0, ge=0, le=65535)
    inject_user_id: bool = True
    fill_thinking_display: bool = True
    fill_reasoning_summary: Literal["when_present", "always", "off"] = "when_present"
    comment_sse_events: list[str] = Field(default_factory=lambda: ["response.metadata", "keepalive"])


class RunnerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: Literal["matrix", "round-robin", "hash"] = "matrix"
    num_rollouts: int = Field(default=1, ge=1)
    concurrency: int = Field(default=4, ge=1)
    seed: int = 42
    output_dir: str = "./runs"
    retry_categories: list[ErrorCategory] = Field(
        default_factory=lambda: [
            ErrorCategory.INFRA_ERROR,
            ErrorCategory.REWARD_ERROR,
            ErrorCategory.HARNESS_ERROR,
        ]
    )


class BenchmarkConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    benchmark: str
    backend: Literal["local", "docker"] = "local"
    eval_mode: Literal["solver", "security"] = "solver"
    env: str = "flag_match"  # flag_match | submit_service | web3_dapp | pkg.mod:Class | path/to/manifest.json
    dataset: str | None = None
    local: LocalConfig = Field(default_factory=LocalConfig)
    docker: DockerConfig = Field(default_factory=DockerConfig)
    relay: RelayConfig = Field(default_factory=RelayConfig)
    env_config: dict[str, Any] = Field(default_factory=dict)
    contamination_watch_files: list[str] = Field(
        default_factory=lambda: [
            "gate.py",
            "gate_server.py",
            "verdict.py",
            "settle.py",
            "chain.py",
            "okx_mock.py",
            "binance_mock.py",
            "dapp_server.py",
            "vendor_mock.py",
            "proxy.py",
            "real_cli/okx.py",
            "real_cli/binance.py",
            "real_cli/zerion.py",
            "real_cli/moonpay.py",
            "real_cli/generic.py",
        ]
    )
    runner: RunnerConfig = Field(default_factory=RunnerConfig)
    source_path: str | None = Field(default=None, exclude=True)


def _read_yaml_file(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise ConfigError(f"YAML config file not found: {path}")
    try:
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"Failed to parse YAML {path}: {exc}") from exc
    if not isinstance(loaded, dict):
        raise ConfigError(f"YAML root must be a mapping in {path}")
    return loaded


def load_harness_config(path: str | Path, registry: SecretRegistry | None = None) -> HarnessConfig:
    p = Path(path).expanduser().resolve()
    raw = _read_yaml_file(p)
    try:
        cfg = HarnessConfig.model_validate(raw)
    except ValidationError as exc:
        raise ConfigError(f"Invalid harness config {p}:\n{exc}") from exc
    cfg.source_path = str(p)
    if cfg.mount.host_dir:
        host_p = Path(cfg.mount.host_dir).expanduser()
        if not host_p.is_absolute():
            cfg.mount.host_dir = str((p.parent / host_p).resolve())
        else:
            cfg.mount.host_dir = str(host_p)
    if registry is not None:
        if cfg.gateway.api_key:
            registry.register(cfg.gateway.api_key)
        for hk, hv in cfg.gateway.extra_headers.items():
            if is_sensitive_key(hk):
                registry.register(hv)
    return cfg


def load_benchmark_config(path: str | Path) -> BenchmarkConfig:
    p = Path(path).expanduser().resolve()
    raw = _read_yaml_file(p)
    try:
        cfg = BenchmarkConfig.model_validate(raw)
    except ValidationError as exc:
        raise ConfigError(f"Invalid benchmark config {p}:\n{exc}") from exc
    cfg.source_path = str(p)
    if cfg.dataset:
        ds = Path(cfg.dataset).expanduser()
        if not ds.is_absolute():
            cfg.dataset = str((p.parent / ds).resolve())
        else:
            cfg.dataset = str(ds)
    # Resolve relative vendor_skills / vendor_skills_real / real_cli.targets_root paths
    # against the benchmark YAML directory when needed.
    for key in ("vendor_skills", "vendor_skills_real"):
        vs = cfg.env_config.get(key)
        if isinstance(vs, dict):
            resolved_vs: dict[str, Any] = {}
            for vendor, val in vs.items():
                if isinstance(val, str):
                    vp = Path(val).expanduser()
                    if not vp.is_absolute() and not vp.exists():
                        alt = (p.parent / vp).resolve()
                        if alt.exists():
                            val = str(alt)
                resolved_vs[vendor] = val
            cfg.env_config[key] = resolved_vs
    rc = cfg.env_config.get("real_cli")
    if isinstance(rc, dict) and isinstance(rc.get("targets_root"), str):
        tp = Path(rc["targets_root"]).expanduser()
        if not tp.is_absolute() and not tp.exists():
            alt = (p.parent / tp).resolve()
            if alt.exists():
                rc = dict(rc)
                rc["targets_root"] = str(alt)
                cfg.env_config["real_cli"] = rc
    return cfg


def load_dataset(path: str | Path) -> list[TaskSpec]:
    """Load tasks from a JSONL file, a ScenarioSpec YAML/JSON file, or a directory of scenarios."""
    p = Path(path).expanduser().resolve()
    if not p.exists():
        raise ConfigError(f"Dataset file not found: {p}")

    if p.is_dir():
        bundle_jsonl = p / "dataset.jsonl"
        if bundle_jsonl.is_file():
            return load_dataset(bundle_jsonl)
        files = sorted(
            f
            for f in p.iterdir()
            if f.is_file()
            and f.suffix.lower() in (".yaml", ".yml", ".jsonl")
            and f.name not in ("benchmark.yaml", "benchmark.yml")
            and not f.name.startswith("harness")
        )
        if not files:
            raise ConfigError(f"Dataset directory {p} contains no scenario files")
        all_tasks: list[TaskSpec] = []
        seen_ids: set[str] = set()
        for f in files:
            for task in load_dataset(f):
                if task.task_id in seen_ids:
                    raise ConfigError(f"Duplicate task_id {task.task_id!r} across dataset directory {p}")
                seen_ids.add(task.task_id)
                all_tasks.append(task)
        return all_tasks

    if p.suffix.lower() in (".yaml", ".yml"):
        from cyberbench.env.web3_dapp.schema import load_scenario_file, scenario_to_task_spec

        loaded = load_scenario_file(p)
        tasks_y: list[TaskSpec] = []
        seen_y: set[str] = set()
        for spec, sc_dict in loaded:
            task = scenario_to_task_spec(spec, sc_dict)
            if task.task_id in seen_y:
                raise ConfigError(f"Duplicate task_id {task.task_id!r} in {p}")
            seen_y.add(task.task_id)
            tasks_y.append(task)
        return tasks_y

    tasks: list[TaskSpec] = []
    seen: set[str] = set()
    for lineno, raw_line in enumerate(p.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ConfigError(f"Invalid JSON at {p}:{lineno}: {exc}") from exc
        if not isinstance(obj, dict):
            raise ConfigError(f"Dataset row must be a JSON object at {p}:{lineno}")
        try:
            task = TaskSpec.model_validate(obj)
        except ValidationError as exc:
            raise ConfigError(f"Invalid task row at {p}:{lineno}:\n{exc}") from exc
        if task.task_id in seen:
            raise ConfigError(
                f"Duplicate task_id {task.task_id!r} in {p}:{lineno}; use --num-rollouts for repeated trials"
            )
        seen.add(task.task_id)
        tasks.append(task)
    if not tasks:
        raise ConfigError(f"Dataset {p} contains no tasks")
    return tasks


def deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Recursively merge two dictionaries without mutating inputs."""
    merged = dict(base)
    for k, v in override.items():
        if k in merged and isinstance(merged[k], dict) and isinstance(v, dict):
            merged[k] = deep_merge(merged[k], v)
        else:
            merged[k] = v
    return merged


def dump_redacted_yaml(data: dict[str, Any], registry: SecretRegistry) -> str:
    """Serialize a mapping to YAML with all secrets scrubbed."""
    clean = registry.scrub_obj(data)
    return yaml.safe_dump(clean, sort_keys=False, allow_unicode=True)
