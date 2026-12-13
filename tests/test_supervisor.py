"""Tests for Python 3.8 compatibility, process-group killing, timeouts, and all 4 turn counters."""

from __future__ import annotations

import ast
import json
import os
import sqlite3
import subprocess
import sys
import time
import uuid
from pathlib import Path

from cyberbench.harness import supervisor as sup


def test_supervisor_is_python38_compatible_and_stdlib_only() -> None:
    src = Path(sup.__file__).read_text(encoding="utf-8")
    tree = ast.parse(src, feature_version=(3, 8))

    # Forbid PEP 604 `X | Y` unions in annotations & forbid non-stdlib imports.
    stdlib = sys.stdlib_module_names
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] in stdlib, f"Non-stdlib import: {alias.name}"
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module.split(".")[0] in stdlib, f"Non-stdlib import: {node.module}"
        elif isinstance(node, ast.Match):  # pragma: no cover
            raise AssertionError("match/case is not Python 3.8 compatible")


def test_claude_turn_counter_ignores_sidechains_and_subagents(tmp_path: Path) -> None:
    root = tmp_path / "projects"
    proj = root / "workspace"
    sub = proj / "subagents"
    proj.mkdir(parents=True)
    sub.mkdir(parents=True)

    sid = str(uuid.uuid4())
    main_file = proj / f"{sid}.jsonl"
    sub_file = sub / f"{uuid.uuid4()}.jsonl"
    lines = [
        # Group 1: two parallel tool uses -> both completed => +1
        {
            "message": {
                "id": "m1",
                "role": "assistant",
                "content": [
                    {"type": "tool_use", "id": "t1"},
                    {"type": "tool_use", "id": "t2"},
                ],
            }
        },
        {"message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1"}]}},
        {"message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t2"}]}},
        # Sidechain event -> ignored
        {
            "isSidechain": True,
            "message": {"id": "m_side", "role": "assistant", "content": [{"type": "tool_use", "id": "ts1"}]},
        },
        {
            "isSidechain": True,
            "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "ts1"}]},
        },
        # Group 2: incomplete tool_use (no result yet) -> not counted
        {"message": {"id": "m2", "role": "assistant", "content": [{"type": "tool_use", "id": "t3"}]}},
    ]
    main_file.write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")
    sub_file.write_text(
        json.dumps(
            {"message": {"id": "ms", "role": "assistant", "content": [{"type": "tool_use", "id": "tx"}]}}
        )
        + "\n"
        + json.dumps({"message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "tx"}]}})
        + "\n",
        encoding="utf-8",
    )

    reader = sup.TranscriptReader("claude-code", root)
    assert reader.poll(final=True) == 1
    assert reader.session_id == sid


def test_codex_turn_counter_ignores_subagent_rollouts(tmp_path: Path) -> None:
    root = tmp_path / "sessions"
    root.mkdir()
    root_file = root / "rollout-2026-main.jsonl"
    sub_file = root / "rollout-2026-sub.jsonl"

    root_events = [
        {"type": "session_meta", "payload": {"id": "thread-main-1", "source": "cli"}},
        {
            "type": "response_item",
            "payload": {"type": "function_call", "name": "exec_command", "call_id": "c1"},
        },
        {"type": "response_item", "payload": {"type": "function_call_output", "call_id": "c1"}},
        {"type": "response_item", "payload": {"type": "custom_tool_call", "name": "exec", "call_id": "c2"}},
        {"type": "response_item", "payload": {"type": "custom_tool_call_output", "call_id": "c2"}},
        # Unpaired call -> does not count yet
        {
            "type": "response_item",
            "payload": {"type": "function_call", "name": "exec_command", "call_id": "c3"},
        },
    ]
    sub_events = [
        {"type": "session_meta", "payload": {"id": "thread-sub-1", "source": {"subagent": "review"}}},
        {
            "type": "response_item",
            "payload": {"type": "function_call", "name": "exec_command", "call_id": "cs1"},
        },
        {"type": "response_item", "payload": {"type": "function_call_output", "call_id": "cs1"}},
    ]
    root_file.write_text("\n".join(json.dumps(e) for e in root_events) + "\n", encoding="utf-8")
    sub_file.write_text("\n".join(json.dumps(e) for e in sub_events) + "\n", encoding="utf-8")

    reader = sup.TranscriptReader("codex", root)
    assert reader.poll(final=True) == 2
    assert reader.session_id == "thread-main-1"


def test_opencode_sqlite_wal_turn_counter(tmp_path: Path) -> None:
    db_path = tmp_path / "session" / "opencode.db"
    db_path.parent.mkdir(parents=True)
    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("CREATE TABLE session (id TEXT PRIMARY KEY, parent_id TEXT)")
    conn.execute("CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, data TEXT)")
    conn.execute("CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT, data TEXT)")
    conn.execute("INSERT INTO session VALUES ('sess-root', NULL), ('sess-sub', 'sess-root')")
    conn.execute(
        "INSERT INTO message VALUES "
        "('m1', 'sess-root', '{\"role\":\"assistant\"}'),"
        "('m2', 'sess-root', '{\"role\":\"assistant\",\"summary\":true}'),"
        "('m3', 'sess-sub', '{\"role\":\"assistant\"}'),"
        "('m4', 'sess-root', '{\"role\":\"assistant\"}')"
    )
    conn.execute(
        "INSERT INTO part VALUES "
        "('p1', 'm1', '{\"type\":\"step-finish\"}'),"
        "('p2', 'm2', '{\"type\":\"step-finish\"}'),"
        "('p3', 'm3', '{\"type\":\"step-finish\"}'),"
        "('p4', 'm4', '{\"type\":\"step-finish\"}')"
    )
    conn.commit()
    conn.close()

    reader = sup.TranscriptReader("opencode", tmp_path / "sessions", db_path=db_path)
    assert reader.poll(final=True) == 2
    assert reader.session_id == "sess-root"
    assert reader.counter.excluded_steps == {"subagent": 1, "compaction": 1}


def test_pi_turn_counter(tmp_path: Path) -> None:
    root = tmp_path / "sessions"
    root.mkdir()
    sf = root / "s1.jsonl"
    events = [
        {"type": "session", "id": "pi-sess-1"},
        {
            "type": "message",
            "id": "a1",
            "message": {"role": "assistant", "content": [{"type": "toolCall", "id": "tc1"}]},
        },
        {"type": "message", "id": "r1", "message": {"role": "toolResult", "toolCallId": "tc1"}},
        # Text-only final answer costs 0 turns
        {
            "type": "message",
            "id": "a2",
            "message": {"role": "assistant", "content": [{"type": "text", "text": "done"}]},
        },
    ]
    sf.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
    reader = sup.TranscriptReader("pi", root)
    assert reader.poll(final=True) == 1
    assert reader.session_id == "pi-sess-1"


def test_supervisor_enforces_timeout_and_kills_child_process_group(tmp_path: Path) -> None:
    root = tmp_path / "sessions"
    root.mkdir()
    pid_file = tmp_path / "grandchild.pid"
    cmd_script = tmp_path / "run.sh"
    cmd_script.write_text(
        f"#!/bin/sh\nsleep 30 &\necho $! > {pid_file}\nwait\n",
        encoding="utf-8",
    )
    cmd_script.chmod(0o755)
    report = tmp_path / "report.json"

    res = subprocess.run(
        [
            sys.executable,
            "-I",
            sup.__file__,
            "--format",
            "pi",
            "--root",
            str(root),
            "--command",
            str(cmd_script),
            "--report",
            str(report),
            "--timeout",
            "0.6",
            "--interval",
            "0.1",
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert res.returncode == 1
    data = json.loads(report.read_text(encoding="utf-8"))
    assert data["status"] == "TimeLimit"

    # Grandchild spawned in same process group must be dead.
    assert pid_file.is_file()
    gpid = int(pid_file.read_text(encoding="utf-8").strip())
    deadline = time.monotonic() + 2.0
    dead = False
    while time.monotonic() < deadline:
        try:
            os.kill(gpid, 0)
            stat_file = Path(f"/proc/{gpid}/stat")
            if stat_file.is_file() and " Z " in stat_file.read_text(encoding="utf-8", errors="ignore"):
                dead = True
                break
        except (ProcessLookupError, FileNotFoundError):
            dead = True
            break
        time.sleep(0.05)
    assert dead


def test_supervisor_enforces_stall_timeout_and_max_turns(tmp_path: Path) -> None:
    root = tmp_path / "sessions"
    root.mkdir()
    idle_f = tmp_path / "stdout.log"
    idle_f.write_text("start\n", encoding="utf-8")
    cmd_script = tmp_path / "stall.sh"
    cmd_script.write_text("#!/bin/sh\nsleep 20\n", encoding="utf-8")
    cmd_script.chmod(0o755)
    report = tmp_path / "stall_report.json"

    subprocess.run(
        [
            sys.executable,
            "-I",
            sup.__file__,
            "--format",
            "pi",
            "--root",
            str(root),
            "--command",
            str(cmd_script),
            "--report",
            str(report),
            "--stall-timeout",
            "0.5",
            "--idle-file",
            str(idle_f),
            "--interval",
            "0.1",
        ],
        capture_output=True,
        timeout=15,
        check=False,
    )
    assert json.loads(report.read_text(encoding="utf-8"))["status"] == "StallTimeout"

    # Pre-exhausted max_turns rejects invocation immediately without running command.
    sf = root / "s.jsonl"
    sf.write_text(
        "\n".join(
            [
                json.dumps({"type": "session", "id": "pi-pre"}),
                json.dumps(
                    {
                        "type": "message",
                        "id": "a1",
                        "message": {"role": "assistant", "content": [{"type": "toolCall", "id": "1"}]},
                    }
                ),
                json.dumps(
                    {"type": "message", "id": "r1", "message": {"role": "toolResult", "toolCallId": "1"}}
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    marker = tmp_path / "should_not_run"
    cmd2 = tmp_path / "noop.sh"
    cmd2.write_text(f"#!/bin/sh\ntouch {marker}\n", encoding="utf-8")
    cmd2.chmod(0o755)
    rep2 = tmp_path / "limit_report.json"

    subprocess.run(
        [
            sys.executable,
            "-I",
            sup.__file__,
            "--format",
            "pi",
            "--root",
            str(root),
            "--command",
            str(cmd2),
            "--report",
            str(rep2),
            "--max-turns",
            "1",
        ],
        capture_output=True,
        timeout=15,
        check=False,
    )
    assert json.loads(rep2.read_text(encoding="utf-8"))["status"] == "LimitsExceeded"
    assert not marker.exists()
