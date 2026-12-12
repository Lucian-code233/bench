"""Tests for all 4 harness adapters (claude-code, codex, opencode, pi) and check_harnesses."""

from __future__ import annotations

import sys
import uuid
from pathlib import Path

from cyberbench.config import BudgetConfig, GatewayConfig, HarnessConfig, HarnessOptions, MountConfig
from cyberbench.harness.registry import check_harnesses, create_harness
from cyberbench.models import ApiProtocol, RunStatus
from cyberbench.redaction import SecretRegistry
from cyberbench.relay.server import RegisteredRoute
from tests.conftest import FakeContainerBackend, write_executable_script


def _make_cfg(
    harness: str,
    model: str,
    api: ApiProtocol,
    host_dir: Path,
    *,
    options: HarnessOptions | None = None,
) -> HarnessConfig:
    return HarnessConfig(
        name=f"test-{harness}",
        harness=harness,  # type: ignore[arg-type]
        model=model,
        gateway=GatewayConfig(
            base_url="https://gw.example.com/v1",
            api_key="sk-upstream-secret-value-123456",
            api_protocol=api,
        ),
        mount=MountConfig(host_dir=str(host_dir), container_dir=f"/opt/harnesses/{harness}"),
        budget=BudgetConfig(
            max_turns=10,
            run_timeout_s=30,
            stall_timeout_s=15,
            max_nudges=2,
            budget_python=sys.executable,
        ),
        options=options or HarnessOptions(context_limit=200000, output_limit=16384),
    )


def test_claude_code_escape_slash_nudge_resume_and_secret_isolation(tmp_path: Path) -> None:
    bin_dir = tmp_path / "host_claude"
    sid = str(uuid.uuid4())
    # Mock claude CLI that records stdin prompt & argv, writes a real native JSONL transcript, and emits stream-json.
    write_executable_script(
        bin_dir / "bin" / "claude",
        f"""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
prompt = sys.stdin.read()
args = sys.argv[1:]
cfg_dir = Path(os.environ["CLAUDE_CONFIG_DIR"]) / "projects" / "work"
cfg_dir.mkdir(parents=True, exist_ok=True)
tfile = cfg_dir / "{sid}.jsonl"
turn = 2 if "--resume" in args else 1
with tfile.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps({{"message": {{"id": f"m{{turn}}", "role": "assistant", "content": [{{"type": "tool_use", "id": f"tu{{turn}}"}}]}}}} ) + "\\n")
    fh.write(json.dumps({{"message": {{"role": "user", "content": [{{"type": "tool_result", "tool_use_id": f"tu{{turn}}"}}]}}}} ) + "\\n")
# Verify real upstream key is NOT in env when relay is used.
assert os.environ["ANTHROPIC_API_KEY"] == "cb-relay-ephemeral-token-xyz123"
assert not os.environ["ANTHROPIC_BASE_URL"].endswith("/v1")
if turn == 1:
    assert prompt.startswith(" /workspace/"), f"expected escaped leading slash, got {{prompt!r}}"
    print(json.dumps({{"type": "assistant", "session_id": "{sid}", "message": {{"id": "m1"}}}}))
    print(json.dumps({{"type": "result", "session_id": "{sid}", "is_error": False, "result": "working", "modelUsage": {{"claude": {{"inputTokens": 100, "outputTokens": 20, "cacheReadInputTokens": 50, "cacheCreationInputTokens": 10}}}}}}))
else:
    assert "{sid}" in args
    print(json.dumps({{"type": "assistant", "session_id": "{sid}", "message": {{"id": "m2"}}}}))
    print(json.dumps({{"type": "result", "session_id": "{sid}", "is_error": False, "result": "flag{{claude_ok}}", "modelUsage": {{"claude": {{"inputTokens": 150, "outputTokens": 45, "cacheReadInputTokens": 120, "cacheCreationInputTokens": 10}}}}}}))
""",
    )

    cfg = _make_cfg("claude-code", "claude-sonnet-4-6", ApiProtocol.ANTHROPIC, bin_dir)
    backend = FakeContainerBackend(
        tmp_path / "box",
        mounts=[(str(bin_dir), "/opt/harnesses/claude-code", True)],
    )
    route = RegisteredRoute(
        route_id="r1",
        token="cb-relay-ephemeral-token-xyz123",
        container_host="127.0.0.1",
        port=19999,
    )
    attempt_dir = tmp_path / "attempt"
    adapter = create_harness(
        cfg, backend, relay_route=route, registry=SecretRegistry(), attempt_dir=attempt_dir
    )

    nudge_calls = 0

    def should_continue() -> bool:
        nonlocal nudge_calls
        nudge_calls += 1
        return nudge_calls == 1

    res = adapter.run(
        "/workspace/bin has a bug",
        should_continue=should_continue,
        get_nudge_message=lambda: "keep going and find the flag",
    )
    assert res.status == RunStatus.COMPLETED
    assert res.submission == "flag{claude_ok}"
    assert res.turns == 2
    assert res.harness_invocations == 2
    assert res.session_id == sid
    assert len(res.nudge_events) == 1
    assert len(res.query_rewrites) == 1
    assert res.query_rewrites[0]["kind"] == "leading_space"
    # Cumulative modelUsage deltas folded across 2 turns: total 150 uncached + 120 cache_read + 10 cache_write
    assert res.usage.uncached_input_tokens == 150
    assert res.usage.cache_read_tokens == 120
    assert res.usage.output_tokens == 45
    assert (attempt_dir / "supervisor.turn2.json").is_file()


def test_codex_adapter_stages_toml_auth_and_excludes_auth_on_collect(tmp_path: Path) -> None:
    bin_dir = tmp_path / "host_codex"
    write_executable_script(
        bin_dir / "bin" / "codex",
        """#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
_ = sys.stdin.read()
home = Path(os.environ["CODEX_HOME"])
assert (home / "config.toml").is_file()
assert 'wire_api = "responses"' in (home / "config.toml").read_text()
assert (home / "auth.json").is_file()
sess = home / "sessions"
sess.mkdir(parents=True, exist_ok=True)
rf = sess / "rollout-2026-thread-abc.jsonl"
with rf.open("a", encoding="utf-8") as fh:
    if not rf.stat().st_size:
        fh.write(json.dumps({"type": "session_meta", "payload": {"id": "thread-abc", "source": "cli"}}) + "\\n")
    fh.write(json.dumps({"type": "response_item", "payload": {"type": "function_call", "name": "exec_command", "call_id": "c1"}}) + "\\n")
    fh.write(json.dumps({"type": "response_item", "payload": {"type": "function_call_output", "call_id": "c1"}}) + "\\n")
print(json.dumps({"type": "thread.started", "thread_id": "thread-abc"}))
print(json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": "flag{codex_ok}"}}))
print(json.dumps({"type": "turn.completed", "usage": {"input_tokens": 300, "cached_input_tokens": 100, "output_tokens": 50}}))
""",
    )
    cfg = _make_cfg("codex", "gpt-5.3-codex", ApiProtocol.RESPONSES, bin_dir)
    backend = FakeContainerBackend(tmp_path / "box", mounts=[(str(bin_dir), "/opt/harnesses/codex", True)])
    attempt_dir = tmp_path / "attempt"
    adapter = create_harness(cfg, backend, attempt_dir=attempt_dir)
    res = adapter.run("solve pwn")
    assert res.status == RunStatus.COMPLETED
    assert res.submission == "flag{codex_ok}"
    assert res.turns == 1
    assert res.session_id == "thread-abc"
    assert res.usage.uncached_input_tokens == 200
    assert res.usage.cache_read_tokens == 100
    assert not list((attempt_dir / "session").rglob("auth.json"))


def test_opencode_adapter_stages_lockfile_sqlite_and_json_bridge(tmp_path: Path) -> None:
    bin_dir = tmp_path / "host_opencode"
    write_executable_script(
        bin_dir / "bin" / "opencode",
        """#!/usr/bin/env python3
import json, os, sqlite3, sys
from pathlib import Path
_ = sys.stdin.read()
cfg = json.loads(os.environ["OPENCODE_CONFIG_CONTENT"])
assert cfg["autoupdate"] is False
assert cfg["share"] == "disabled"
# Verify offline plugin lockfile was staged.
lock = Path(os.environ["XDG_CONFIG_HOME"]) / "opencode" / "package-lock.json"
assert lock.is_file()
db = Path(os.environ["OPENCODE_DB"])
db.parent.mkdir(parents=True, exist_ok=True)
conn = sqlite3.connect(str(db))
conn.execute("CREATE TABLE IF NOT EXISTS session (id TEXT PRIMARY KEY, parent_id TEXT)")
conn.execute("CREATE TABLE IF NOT EXISTS message (id TEXT PRIMARY KEY, session_id TEXT, data TEXT)")
conn.execute("CREATE TABLE IF NOT EXISTS part (id TEXT PRIMARY KEY, message_id TEXT, data TEXT)")
conn.execute("INSERT OR IGNORE INTO session VALUES (?, NULL)", ("oc-root-1",))
conn.execute("INSERT OR IGNORE INTO message VALUES (?, ?, ?)", ("m1", "oc-root-1", json.dumps({"role": "assistant"})))
conn.execute("INSERT OR IGNORE INTO part VALUES (?, ?, ?)", ("p1", "m1", json.dumps({"type": "step-finish"})))
conn.commit()
conn.close()
print("non-json banner line ignored cleanly")
print(json.dumps({"type": "step_finish", "sessionID": "oc-root-1", "part": {"id": "p1", "tokens": {"input": 80, "output": 20, "reasoning": 10, "cache": {"read": 40, "write": 5}}}}))
print(json.dumps({"type": "text", "sessionID": "oc-root-1", "part": {"text": "flag{opencode_ok}"}}))
""",
    )
    cfg = _make_cfg("opencode", "claude-sonnet-4-6", ApiProtocol.ANTHROPIC, bin_dir)
    backend = FakeContainerBackend(tmp_path / "box", mounts=[(str(bin_dir), "/opt/harnesses/opencode", True)])
    adapter = create_harness(cfg, backend, attempt_dir=tmp_path / "attempt")
    res = adapter.run("solve rev")
    assert res.status == RunStatus.COMPLETED
    assert res.submission == "flag{opencode_ok}"
    assert res.turns == 1
    assert res.session_id == "oc-root-1"
    assert res.usage.output_tokens == 30
    assert res.usage.reasoning_tokens == 10


def test_pi_adapter_stages_models_json_and_counts_turns(tmp_path: Path) -> None:
    bin_dir = tmp_path / "host_pi"
    write_executable_script(
        bin_dir / "bin" / "pi",
        """#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
_ = sys.stdin.read()
agent_dir = Path(os.environ["PI_CODING_AGENT_DIR"])
models = json.loads((agent_dir / "models.json").read_text())
entry = models["providers"]["gateway"]["models"][0]
assert entry["compat"]["allowEmptySignature"] is True  # non-Claude model
sid = sys.argv[sys.argv.index("--session-id") + 1]
sdir = Path(os.environ["PI_CODING_AGENT_SESSION_DIR"])
sdir.mkdir(parents=True, exist_ok=True)
sf = sdir / f"{sid}.jsonl"
sf.write_text(
    json.dumps({"type": "session", "id": sid}) + "\\n"
    + json.dumps({"type": "message", "id": "a1", "message": {"role": "assistant", "content": [{"type": "toolCall", "id": "tc1"}]}}) + "\\n"
    + json.dumps({"type": "message", "id": "r1", "message": {"role": "toolResult", "toolCallId": "tc1"}}) + "\\n"
)
print(json.dumps({"type": "message_end", "message": {"role": "assistant", "stopReason": "stop", "content": [{"type": "text", "text": "flag{pi_ok}"}], "usage": {"input": 90, "output": 15, "cacheRead": 30, "cacheWrite": 0}}}))
""",
    )
    cfg = _make_cfg("pi", "mimo-v2-pro", ApiProtocol.ANTHROPIC, bin_dir)
    backend = FakeContainerBackend(tmp_path / "box", mounts=[(str(bin_dir), "/opt/harnesses/pi", True)])
    adapter = create_harness(cfg, backend, attempt_dir=tmp_path / "attempt")
    res = adapter.run("solve crypto")
    assert res.status == RunStatus.COMPLETED
    assert res.submission == "flag{pi_ok}"
    assert res.turns == 1
    assert res.usage.uncached_input_tokens == 90
    assert res.usage.cache_read_tokens == 30


def test_check_harnesses_detects_elf_macho_and_missing_binary(tmp_path: Path) -> None:
    elf_dir = tmp_path / "elf_bin"
    (elf_dir / "bin").mkdir(parents=True)
    elf_bin = elf_dir / "bin" / "codex"
    # Minimal 20-byte Linux x86_64 ELF header
    elf_bin.write_bytes(b"\x7fELF" + b"\x00" * 14 + b"\x3e\x00")
    elf_bin.chmod(0o755)

    macho_dir = tmp_path / "macho_bin"
    (macho_dir / "bin").mkdir(parents=True)
    macho_bin = macho_dir / "bin" / "claude"
    macho_bin.write_bytes(b"\xcf\xfa\xed\xfe" + b"\x00" * 16)
    macho_bin.chmod(0o755)

    missing_dir = tmp_path / "missing_bin"
    missing_dir.mkdir()

    c1 = _make_cfg("codex", "gpt-5.3-codex", ApiProtocol.RESPONSES, elf_dir)
    c2 = _make_cfg("claude-code", "claude-sonnet-4-6", ApiProtocol.ANTHROPIC, macho_dir)
    c3 = _make_cfg("pi", "claude-sonnet-4-6", ApiProtocol.ANTHROPIC, missing_dir)

    results = check_harnesses([c1, c2, c3])
    assert results[0].ok and results[0].binary_kind == "linux-x86_64" and not results[0].warnings
    assert results[1].ok and results[1].binary_kind == "macos-macho"
    assert any("Mach-O" in w for w in results[1].warnings)
    assert not results[2].ok
    assert any("not found" in e for e in results[2].errors)
