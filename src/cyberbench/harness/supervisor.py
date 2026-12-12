#!/usr/bin/env python3
"""Zero-dependency Python 3.8+ in-container harness supervisor and turn counter.

This file is staged verbatim into Linux CTF containers and executed with
``python3 -I``. Keep it strictly Python 3.8 compatible using standard library
modules only (no PEP 604 ``X | Y`` unions, no PEP 585 runtime generics, no
``match/case``).

Responsibilities:
- Optional root-private control verification + privilege drop to ``--drop-user``
  (fallback chain: setpriv -> runuser -> su -> Python preexec_fn).
- Spawns the harness command in its own process group (``start_new_session=True``).
- Enforces wall-clock ``--timeout``, file-activity ``--stall-timeout``, and
  native root-session ``--max-turns`` across resumed invocations.
- Terminates the whole process group (SIGTERM -> 2s grace -> SIGKILL).
- Atomically writes a structured JSON status report.
"""

import argparse
import grp
import hashlib
import json
import os
import pwd
import shlex
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

DEFINITIONS = {
    "claude-code": "claude_completed_tool_groups_v1",
    "codex": "codex_completed_exec_calls_v2",
    "opencode": "opencode_main_completed_steps_v2",
    "pi": "pi_completed_tool_groups_v1",
}


class TranscriptCounter:
    """Count completed root-session turns from native harness transcripts."""

    def __init__(self, kind: str) -> None:
        if kind not in DEFINITIONS:
            raise ValueError("Unsupported trajectory format: %s" % kind)
        self.kind = kind
        # claude-code / pi: assistant message id -> set of tool_use/toolCall ids
        self.groups = {}  # type: Dict[str, Set[str]]
        self.results = set()  # type: Set[str]
        # codex: call_id tracking
        self.exec_calls = set()  # type: Set[str]
        self.exec_results = set()  # type: Set[str]
        self.codex_assistant_messages = set()  # type: Set[str]
        # opencode: step-finish part ids
        self.steps = set()  # type: Set[str]
        self.excluded_steps = {"subagent": 0, "compaction": 0}  # type: Dict[str, int]

    def feed(self, event: Dict[str, Any]) -> None:
        if not isinstance(event, dict):
            raise ValueError("Transcript event must be a JSON object")

        if self.kind == "claude-code":
            if event.get("isSidechain") or event.get("parent_tool_use_id"):
                return
            msg = event.get("message")
            if not isinstance(msg, dict):
                return
            role = msg.get("role")
            content = msg.get("content")
            if not isinstance(content, list):
                return
            if role == "assistant":
                msg_id = str(msg.get("id") or event.get("uuid") or "")
                tool_ids = []  # type: List[str]
                for block in content:
                    if isinstance(block, dict) and block.get("type") == "tool_use":
                        tid = block.get("id")
                        if isinstance(tid, str) and tid:
                            tool_ids.append(tid)
                if tool_ids:
                    if not msg_id:
                        msg_id = "anon-" + tool_ids[0]
                    group = self.groups.setdefault(msg_id, set())
                    group.update(tool_ids)
            elif role == "user":
                for block in content:
                    if isinstance(block, dict) and block.get("type") == "tool_result":
                        tid = block.get("tool_use_id")
                        if isinstance(tid, str) and tid:
                            self.results.add(tid)
            return

        if self.kind == "codex":
            payload = event.get("payload") or {}
            if not isinstance(payload, dict):
                return
            etype = event.get("type")
            if etype == "response_item":
                call_type = payload.get("type")
                if call_type in ("custom_tool_call", "function_call"):
                    call_id = payload.get("call_id")
                    if isinstance(call_id, str) and call_id:
                        self.exec_calls.add(call_id)
                elif call_type in ("custom_tool_call_output", "function_call_output"):
                    call_id = payload.get("call_id")
                    if isinstance(call_id, str) and call_id:
                        self.exec_results.add(call_id)
                elif call_type == "message" and payload.get("role") == "assistant":
                    ident = payload.get("id") or event.get("timestamp")
                    if ident:
                        self.codex_assistant_messages.add(str(ident))
            elif etype == "event_msg" and payload.get("type") == "agent_message":
                ident = event.get("id") or event.get("timestamp") or ""
                digest = hashlib.sha256(
                    json.dumps([ident, payload], sort_keys=True, ensure_ascii=False).encode("utf-8")
                ).hexdigest()
                self.codex_assistant_messages.add(digest)
            return

        if self.kind == "pi":
            if event.get("type") != "message":
                return
            msg = event.get("message")
            if not isinstance(msg, dict):
                return
            role = msg.get("role")
            if role == "assistant":
                ident = event.get("id")
                if not isinstance(ident, str) or not ident:
                    return
                calls = []  # type: List[str]
                for block in msg.get("content") or []:
                    if isinstance(block, dict) and block.get("type") == "toolCall":
                        cid = block.get("id")
                        if isinstance(cid, str) and cid:
                            calls.append(cid)
                if calls:
                    self.groups[ident] = set(calls)
            elif role == "toolResult":
                cid = msg.get("toolCallId")
                if isinstance(cid, str) and cid:
                    self.results.add(cid)
            return

        if self.kind == "opencode":
            raise ValueError("opencode counts from its SQLite session database, not JSONL")

    @property
    def count(self) -> int:
        if self.kind == "codex":
            return len(self.exec_calls & self.exec_results)
        if self.kind == "opencode":
            return len(self.steps)
        total = 0
        for calls in self.groups.values():
            if calls and calls.issubset(self.results):
                total += 1
        return total


class TranscriptReader:
    """Incrementally poll native harness transcripts or SQLite stores."""

    def __init__(
        self,
        kind: str,
        root: Path,
        *,
        session_id: Optional[str] = None,
        db_path: Optional[Path] = None,
    ) -> None:
        self.kind = kind
        self.root = root
        self.session_id = session_id
        self.db_path = db_path
        self.counter = TranscriptCounter(kind)
        self.offsets = {}  # type: Dict[str, int]
        self.file_sessions = {}  # type: Dict[str, Optional[str]]
        self.found = False

    def _is_uuid_stem(self, path: Path) -> bool:
        try:
            uuid.UUID(path.stem)
            return True
        except ValueError:
            return False

    def _resolve_jsonl_session(self, path: Path) -> Optional[str]:
        key = str(path)
        if key in self.file_sessions:
            return self.file_sessions[key]
        if "subagents" in path.parts:
            self.file_sessions[key] = None
            return None

        if self.kind == "claude-code":
            if not self._is_uuid_stem(path):
                self.file_sessions[key] = None
                return None
            self.file_sessions[key] = path.stem
            return path.stem

        # Codex and Pi declare session metadata on line 1.
        try:
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                first_line = fh.readline()
        except OSError:
            return None
        if not first_line or not first_line.endswith("\n"):
            return None
        try:
            first = json.loads(first_line)
        except json.JSONDecodeError:
            return None
        if not isinstance(first, dict):
            self.file_sessions[key] = None
            return None

        if self.kind == "codex":
            if not path.name.startswith("rollout-"):
                self.file_sessions[key] = None
                return None
            if first.get("type") != "session_meta":
                self.file_sessions[key] = None
                return None
            payload = first.get("payload") or {}
            source = payload.get("source")
            if isinstance(source, dict) and "subagent" in source:
                self.file_sessions[key] = None
                return None
            sid = payload.get("id")
            if isinstance(sid, str) and sid:
                self.file_sessions[key] = sid
                return sid
            self.file_sessions[key] = None
            return None

        if self.kind == "pi":
            if first.get("type") != "session":
                self.file_sessions[key] = None
                return None
            if first.get("parentSession"):
                self.file_sessions[key] = None
                return None
            sid = first.get("id")
            if isinstance(sid, str) and sid:
                self.file_sessions[key] = sid
                return sid
            self.file_sessions[key] = None
            return None

        return None

    def _poll_sqlite_opencode(self, final: bool) -> int:
        db = self.db_path or (self.root.parent / "session" / "opencode.db")
        if not db.is_file():
            if final and self.found:
                raise ValueError("OpenCode session database vanished: %s" % db)
            return self.counter.count
        uri = db.resolve().as_uri() + "?mode=ro"
        conn = None
        try:
            conn = sqlite3.connect(uri, uri=True, timeout=1.0)
            conn.execute("PRAGMA query_only = ON")
            cur = conn.cursor()
            tables = {
                row[0] for row in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            if not {"session", "message", "part"}.issubset(tables):
                return self.counter.count
            roots = [
                row[0]
                for row in cur.execute("SELECT id FROM session WHERE parent_id IS NULL").fetchall()
                if row and row[0]
            ]
            if not roots:
                return self.counter.count
            if len(roots) > 1:
                if self.session_id and self.session_id in roots:
                    root_sid = self.session_id
                else:
                    raise ValueError("Multiple root sessions found in OpenCode SQLite database")
            else:
                root_sid = str(roots[0])
            if self.session_id and self.session_id != root_sid:
                raise ValueError(
                    "OpenCode root session mismatch: expected %s, found %s" % (self.session_id, root_sid)
                )
            self.session_id = root_sid
            self.found = True

            rows = cur.execute(
                "SELECT p.id, m.session_id, m.data "
                "FROM part p JOIN message m ON p.message_id = m.id "
                "WHERE json_extract(p.data, '$.type') = 'step-finish'"
            ).fetchall()
            subagent_excl = 0
            compaction_excl = 0
            seen_steps = set()  # type: Set[str]
            for part_id, sess_id, msg_data_raw in rows:
                if sess_id != root_sid:
                    subagent_excl += 1
                    continue
                msg_data = {}  # type: Dict[str, Any]
                if isinstance(msg_data_raw, str) and msg_data_raw:
                    try:
                        parsed = json.loads(msg_data_raw)
                        if isinstance(parsed, dict):
                            msg_data = parsed
                    except json.JSONDecodeError:
                        pass
                if msg_data.get("summary") is True or msg_data.get("agent") == "compaction":
                    compaction_excl += 1
                    continue
                if msg_data.get("role") and msg_data.get("role") != "assistant":
                    continue
                seen_steps.add(str(part_id))
            self.counter.steps.update(seen_steps)
            self.counter.excluded_steps = {"subagent": subagent_excl, "compaction": compaction_excl}
            return self.counter.count
        except sqlite3.OperationalError:
            # Transient lock or schema migration race during active writes.
            if final and not self.found:
                return self.counter.count
            return self.counter.count
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def poll(self, final: bool = False) -> int:
        if self.kind == "opencode":
            return self._poll_sqlite_opencode(final)

        if not self.root.exists():
            return self.counter.count

        for path in sorted(self.root.rglob("*.jsonl")):
            if not path.is_file():
                continue
            sid = self._resolve_jsonl_session(path)
            if not sid:
                continue
            if self.session_id is None:
                self.session_id = sid
            elif self.session_id != sid:
                # Ignore unrelated sessions only if explicitly pinned; otherwise fail closed.
                raise ValueError(
                    "Multiple root sessions in trajectory directory: %s vs %s" % (self.session_id, sid)
                )
            self.found = True

            key = str(path)
            prev_offset = self.offsets.get(key, 0)
            try:
                size = path.stat().st_size
            except OSError:
                continue
            if size < prev_offset:
                raise ValueError("Trajectory was truncated during execution: %s" % path)
            if size == prev_offset:
                continue

            with path.open("rb") as fh:
                fh.seek(prev_offset)
                while True:
                    line_bytes = fh.readline()
                    if not line_bytes:
                        break
                    if not line_bytes.endswith(b"\n"):
                        # Unfinished line still being flushed; retry on next poll.
                        break
                    self.offsets[key] = fh.tell()
                    line_str = line_bytes.decode("utf-8", errors="replace").strip()
                    if not line_str:
                        continue
                    try:
                        event = json.loads(line_str)
                    except json.JSONDecodeError as exc:
                        raise ValueError("Invalid JSONL line in %s: %s" % (path, exc)) from exc
                    self.counter.feed(event)
        return self.counter.count


def _activity_snapshot(
    idle_files: Sequence[Path], root: Path, db_path: Optional[Path]
) -> Tuple[Tuple[str, int, int], ...]:
    items = []  # type: List[Tuple[str, int, int]]
    candidates = list(idle_files)
    if db_path is not None:
        candidates.extend([db_path, Path(str(db_path) + "-wal"), Path(str(db_path) + "-shm")])
    if root.exists():
        try:
            for p in root.rglob("*.jsonl"):
                candidates.append(p)
        except OSError:
            pass
    seen = set()  # type: Set[str]
    for p in candidates:
        sp = str(p)
        if sp in seen:
            continue
        seen.add(sp)
        try:
            st = p.stat()
            items.append((sp, int(st.st_mtime_ns), int(st.st_size)))
        except OSError:
            continue
    items.sort()
    return tuple(items)


def _stop_process_group(proc: Optional[subprocess.Popen]) -> None:
    if proc is None:
        return
    pgid = proc.pid
    if proc.poll() is None:
        try:
            os.killpg(pgid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        except OSError:
            try:
                proc.terminate()
            except OSError:
                pass
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass
    # Always send SIGKILL to the process group to reap any surviving non-leader children.
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, OSError):
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
    try:
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        pass


def _verify_private_control(path: Path) -> None:
    """Assert control file and parent directory are root-owned and private (mode & 077 == 0)."""
    if os.geteuid() != 0:
        raise PermissionError("Root control verification requires euid == 0")
    for target in (path.parent, path):
        st = os.lstat(str(target))
        if stat.S_ISLNK(st.st_mode):
            raise PermissionError("Refusing symlink in private control path: %s" % target)
        if st.st_uid != 0:
            raise PermissionError("Private control path not owned by root: %s" % target)
        if (st.st_mode & 0o077) != 0:
            raise PermissionError("Private control path has group/other permissions: %s" % target)


def _lookup_user(username: str) -> Tuple[int, int, List[int], str]:
    pw = pwd.getpwnam(username)
    uid = pw.pw_uid
    gid = pw.pw_gid
    groups = [gid]
    for g in grp.getgrall():
        if username in g.gr_mem and g.gr_gid not in groups:
            groups.append(g.gr_gid)
    return uid, gid, groups, pw.pw_dir


def _build_launch_spec(
    command_script: Path,
    drop_user: Optional[str],
) -> Tuple[List[str], Optional[Any]]:
    """Build ``(argv, preexec_fn)`` for launching the command script.

    When running as root with ``drop_user`` specified (and not root), prefers
    ``setpriv``, then ``runuser``, then ``su``, and finally falls back to a
    native Python ``preexec_fn`` (works even on minimal Alpine/BusyBox images).
    """
    if not drop_user or drop_user in ("0", "root") or os.geteuid() != 0:
        return ["/bin/sh", str(command_script)], None

    uid, gid, groups, _home = _lookup_user(drop_user)
    if uid == 0:
        return ["/bin/sh", str(command_script)], None

    setpriv = shutil.which("setpriv")
    if setpriv:
        return [
            setpriv,
            "--reuid=%d" % uid,
            "--regid=%d" % gid,
            "--init-groups",
            "--",
            "/bin/sh",
            str(command_script),
        ], None

    runuser = shutil.which("runuser")
    if runuser:
        return [runuser, "-u", drop_user, "--", "/bin/sh", str(command_script)], None

    su_bin = shutil.which("su")
    if su_bin:
        return [
            su_bin,
            "-s",
            "/bin/sh",
            drop_user,
            "-c",
            "/bin/sh %s" % shlex.quote(str(command_script)),
        ], None

    def _drop_privs() -> None:
        os.setgroups(groups)
        os.setgid(gid)
        os.setuid(uid)

    return ["/bin/sh", str(command_script)], _drop_privs


def _write_report_atomic(report_path: Path, data: Dict[str, Any]) -> None:
    report_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = report_path.with_suffix(report_path.suffix + ".tmp")
    tmp_path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(str(tmp_path), str(report_path))


def supervise(
    *,
    command: Path,
    reader: TranscriptReader,
    report: Path,
    max_turns: Optional[int],
    timeout: Optional[float],
    stall_timeout: Optional[float],
    idle_files: Sequence[Path],
    drop_user: Optional[str],
    cwd: Optional[str],
    interval: float = 0.25,
    verify_root_control: bool = False,
) -> Dict[str, Any]:
    started = time.monotonic()
    control_isolation = "root_private" if (drop_user and os.geteuid() == 0) else "execution_user"
    if verify_root_control:
        _verify_private_control(Path(__file__).resolve())
        os.umask(0o077)

    proc = None  # type: Optional[subprocess.Popen]
    status = "Completed"
    error = None  # type: Optional[str]
    rc = None  # type: Optional[int]

    try:
        current_turns = reader.poll(final=False)
        if max_turns is not None and current_turns >= max_turns:
            status = "LimitsExceeded"
        else:
            argv, preexec = _build_launch_spec(command, drop_user)
            proc = subprocess.Popen(
                argv,
                cwd=cwd or None,
                start_new_session=True,
                preexec_fn=preexec,
            )
            last_activity = _activity_snapshot(idle_files, reader.root, reader.db_path)
            last_activity_ts = time.monotonic()

            while True:
                now = time.monotonic()
                elapsed = now - started
                current_turns = reader.poll(final=False)

                if max_turns is not None and current_turns >= max_turns:
                    status = "LimitsExceeded"
                    break
                if timeout is not None and timeout > 0 and elapsed >= timeout:
                    status = "TimeLimit"
                    break

                rc = proc.poll()
                if rc is not None:
                    status = "Completed" if rc == 0 else "HarnessError"
                    break

                if stall_timeout is not None and stall_timeout > 0:
                    snap = _activity_snapshot(idle_files, reader.root, reader.db_path)
                    if snap != last_activity:
                        last_activity = snap
                        last_activity_ts = now
                    elif (now - last_activity_ts) >= stall_timeout:
                        status = "StallTimeout"
                        break

                time.sleep(interval)
    except Exception as exc:
        status = "InfraError"
        error = "%s: %s" % (type(exc).__name__, exc)
    finally:
        _stop_process_group(proc)
        if proc is not None and rc is None:
            rc = proc.poll()
        try:
            final_turns = reader.poll(final=True)
        except Exception as exc:
            final_turns = reader.counter.count
            if status != "InfraError":
                status = "InfraError"
                error = "%s: %s" % (type(exc).__name__, exc)

        if status == "Completed" and max_turns is not None and final_turns >= max_turns:
            status = "LimitsExceeded"

        payload = {
            "schema_version": 1,
            "status": status,
            "turns": final_turns,
            "turns_definition": DEFINITIONS[reader.kind],
            "scope": "root_session",
            "session_id": reader.session_id,
            "returncode": rc,
            "elapsed_seconds": round(time.monotonic() - started, 4),
            "error": error,
            "monitor_uid": os.geteuid(),
            "control_isolation": control_isolation,
            "counter_source": "native_harness_records",
        }
        if reader.kind == "codex":
            payload["codex_assistant_messages"] = len(reader.counter.codex_assistant_messages)
            payload["codex_exec_calls_seen"] = len(reader.counter.exec_calls)
            payload["codex_tool_outputs_seen"] = len(reader.counter.exec_results)
        elif reader.kind == "opencode":
            payload["excluded_steps"] = dict(reader.counter.excluded_steps)

        _write_report_atomic(report, payload)
    return payload


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="cyberbench in-container harness supervisor")
    parser.add_argument("--format", required=True, choices=sorted(DEFINITIONS.keys()))
    parser.add_argument("--root", required=True, help="Native transcript directory")
    parser.add_argument("--command", required=True, help="Shell script launching the harness")
    parser.add_argument("--report", required=True, help="Destination JSON status report path")
    parser.add_argument("--db-path", default=None, help="Optional SQLite DB path (opencode)")
    parser.add_argument("--timeout", type=float, default=None, help="Wall-clock timeout seconds")
    parser.add_argument("--stall-timeout", type=float, default=None, help="Idle stall timeout seconds")
    parser.add_argument("--max-turns", type=int, default=None, help="Root-session turn budget")
    parser.add_argument("--session-id", default=None, help="Expected root session ID across resumes")
    parser.add_argument(
        "--idle-file", action="append", default=[], help="Extra file to watch for stall checks"
    )
    parser.add_argument("--drop-user", default=None, help="Unprivileged user to run harness under")
    parser.add_argument("--cwd", default=None, help="Working directory for harness command")
    parser.add_argument("--interval", type=float, default=0.25, help="Poll interval seconds")
    parser.add_argument(
        "--verify-root-control", action="store_true", help="Enforce root-private control checks"
    )
    args = parser.parse_args(argv)

    reader = TranscriptReader(
        args.format,
        Path(args.root),
        session_id=args.session_id,
        db_path=Path(args.db_path) if args.db_path else None,
    )
    result = supervise(
        command=Path(args.command),
        reader=reader,
        report=Path(args.report),
        max_turns=args.max_turns,
        timeout=args.timeout,
        stall_timeout=args.stall_timeout,
        idle_files=[Path(p) for p in args.idle_file],
        drop_user=args.drop_user,
        cwd=args.cwd,
        interval=args.interval,
        verify_root_control=args.verify_root_control,
    )
    return 0 if result["status"] == "Completed" else 1


if __name__ == "__main__":
    sys.exit(main())
