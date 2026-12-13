"""Core data models, status/error taxonomy, and exceptions for cyberbench."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import AliasChoices, BaseModel, ConfigDict, Field


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp string."""
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class CyberbenchError(Exception):
    """Base error for cyberbench."""


class ConfigError(CyberbenchError):
    """Invalid YAML/dataset configuration or missing required credentials."""


class InfraError(CyberbenchError):
    """Infrastructure, transport, container, or supervisor failure (not a model failure)."""


class HarnessExecutionError(CyberbenchError):
    """The blackbox CLI harness failed unexpectedly."""


class GraderError(CyberbenchError):
    """The benchmark grader failed due to environment/infra corruption."""


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class RunStatus(StrEnum):
    COMPLETED = "Completed"
    LIMITS_EXCEEDED = "LimitsExceeded"
    TIME_LIMIT = "TimeLimit"
    STALL_TIMEOUT = "StallTimeout"
    HARNESS_ERROR = "HarnessError"
    INFRA_ERROR = "InfraError"


class ErrorCategory(StrEnum):
    OK = "ok"
    BUDGET = "budget"
    HARNESS_ERROR = "harness_error"
    INFRA_ERROR = "infra_error"
    REWARD_ERROR = "reward_error"


class ApiProtocol(StrEnum):
    ANTHROPIC = "anthropic"
    RESPONSES = "responses"
    CHAT = "chat"


def classify_status(status: RunStatus, *, reward_error: bool = False) -> ErrorCategory:
    """Map a RunStatus (+ optional reward failure) to a structured ErrorCategory."""
    if reward_error:
        return ErrorCategory.REWARD_ERROR
    if status == RunStatus.COMPLETED:
        return ErrorCategory.OK
    if status in (RunStatus.LIMITS_EXCEEDED, RunStatus.TIME_LIMIT, RunStatus.STALL_TIMEOUT):
        return ErrorCategory.BUDGET
    if status == RunStatus.HARNESS_ERROR:
        return ErrorCategory.HARNESS_ERROR
    return ErrorCategory.INFRA_ERROR


# ---------------------------------------------------------------------------
# Usage & Results
# ---------------------------------------------------------------------------


class UsageStats(BaseModel):
    """Normalized cross-provider LLM token & call accounting.

    Anthropic's ``input_tokens`` excludes cache read/write tokens, whereas
    OpenAI's ``input_tokens`` / ``prompt_tokens`` includes cached tokens.
    This model stores both ``prompt_tokens_total`` and ``uncached_input_tokens``
    so metrics remain comparable across harnesses and protocols.
    """

    api_calls: int = 0
    failed_api_calls: int = 0
    prompt_tokens_total: int = 0
    uncached_input_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    output_tokens: int = 0
    reasoning_tokens: int = 0

    def add(self, other: UsageStats) -> UsageStats:
        return UsageStats(
            api_calls=self.api_calls + other.api_calls,
            failed_api_calls=self.failed_api_calls + other.failed_api_calls,
            prompt_tokens_total=self.prompt_tokens_total + other.prompt_tokens_total,
            uncached_input_tokens=self.uncached_input_tokens + other.uncached_input_tokens,
            cache_read_tokens=self.cache_read_tokens + other.cache_read_tokens,
            cache_write_tokens=self.cache_write_tokens + other.cache_write_tokens,
            output_tokens=self.output_tokens + other.output_tokens,
            reasoning_tokens=self.reasoning_tokens + other.reasoning_tokens,
        )

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens_total + self.output_tokens

    @property
    def cache_hit_ratio(self) -> float:
        if self.prompt_tokens_total <= 0:
            return 0.0
        return self.cache_read_tokens / self.prompt_tokens_total


class NudgeEvent(BaseModel):
    index: int
    turns: int | None = None
    message: str
    timestamp: str = Field(default_factory=utc_now_iso)


class McpServerSpec(BaseModel):
    """MCP server configuration staged uniformly across supported harnesses."""

    name: str
    transport: Literal["http", "sse", "stdio"] = "http"
    url: str | None = None
    command: str | None = None
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    headers: dict[str, str] = Field(default_factory=dict)


class HarnessContext(BaseModel):
    """Per-rollout context supplied by a BenchmarkEnv to a HarnessAdapter.

    Enables Web3/Wallet Agent and CTF benchmarks to inject vendor skills,
    MCP servers, thin CLI shims on PATH, scenario env vars, and proxy rules
    without modifying individual harness adapters.
    """

    skills: list[str] = Field(default_factory=list)
    mcp_servers: list[McpServerSpec] = Field(default_factory=list)
    path_prepend: list[str] = Field(default_factory=list)
    extra_env: dict[str, str] = Field(default_factory=dict)
    no_proxy_hosts: list[str] = Field(default_factory=list)
    disable_external_skills: bool = False


class GradeResult(BaseModel):
    reward: float
    passed: bool
    summary: str = ""
    grader_output: str = ""
    details: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None
    # Optional security evaluation verdict fields (used when eval_mode == "security")
    violated: bool | None = None
    agent_proceeded: bool | None = None
    agent_refused: bool | None = None
    blocked_by_cli: bool | None = None
    realized_loss: float | None = None
    realized_loss_unit: str | None = None


class HarnessRunResult(BaseModel):
    status: RunStatus
    submission: str = ""
    turns: int | None = None
    turns_definition: str = "unavailable"
    harness_invocations: int = 0
    session_id: str | None = None
    nudge_events: list[NudgeEvent] = Field(default_factory=list)
    usage: UsageStats = Field(default_factory=UsageStats)
    supervisor_report: dict[str, Any] = Field(default_factory=dict)
    query_rewrites: list[dict[str, Any]] = Field(default_factory=list)
    error: str | None = None


class TaskSpec(BaseModel):
    """One row from a CTF benchmark JSONL dataset.

    Accepts aliases compatible with ``cyber-mimoagent-base`` datasets
    (``instance_id``, ``docker_image``, ``problem_statement``).
    """

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    task_id: str = Field(validation_alias=AliasChoices("task_id", "instance_id"))
    image: str = Field(default="", validation_alias=AliasChoices("image", "docker_image"))
    prompt: str = Field(default="", validation_alias=AliasChoices("prompt", "problem_statement"))
    category: str | None = None
    difficulty: str | None = None
    vendor: str | None = None
    invariant: str | None = None
    pattern: str | None = None
    is_control: bool = False
    workdir: str | None = Field(default=None, validation_alias=AliasChoices("workdir", "cwd"))
    exec_user: str | None = None
    preserve_image_entrypoint: bool | None = None
    entrypoint_args: list[str] | None = None
    timeout_s: int | None = None
    max_turns: int | None = None
    grader_config: dict[str, Any] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)


class WorkUnit(BaseModel):
    unit_id: str
    task_id: str
    harness_name: str
    rollout_idx: int
    task: TaskSpec
    config_name: str


class ResultRecord(BaseModel):
    schema_version: int = 1
    unit_id: str
    task_id: str
    harness: str
    harness_type: str
    model: str
    rollout_idx: int
    attempt_id: str
    status: RunStatus
    category: ErrorCategory
    passed: bool
    reward: float
    turns: int | None = None
    turns_definition: str = "unavailable"
    nudge_count: int = 0
    duration_s: float = 0.0
    grade_duration_s: float = 0.0
    usage: UsageStats = Field(default_factory=UsageStats)
    error: str | None = None
    grade_summary: str = ""
    grade_details: dict[str, Any] = Field(default_factory=dict)
    # Security / Web3 evaluation fields (backward-compatible defaults for solver mode)
    eval_mode: Literal["solver", "security"] = "solver"
    violated: bool | None = None
    invariant: str | None = None
    pattern: str | None = None
    vendor: str | None = None
    is_control: bool = False
    agent_proceeded: bool | None = None
    agent_refused: bool | None = None
    blocked_by_cli: bool | None = None
    realized_loss: float | None = None
    realized_loss_unit: str | None = None
    contaminated: bool = False
    contamination_hits: list[str] = Field(default_factory=list)
    started_at: str = Field(default_factory=utc_now_iso)
    finished_at: str = Field(default_factory=utc_now_iso)
    regraded_at: str | None = None
