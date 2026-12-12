"""Tests for Pydantic v2 YAML config schemas, dataset loading, and secret redaction."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

from cyberbench.config import (
    dump_redacted_yaml,
    load_benchmark_config,
    load_dataset,
    load_harness_config,
)
from cyberbench.models import ApiProtocol, ConfigError
from cyberbench.redaction import REDACTED, RedactingLogFilter, SecretRegistry


def test_harness_config_inline_key_and_redaction(tmp_path: Path) -> None:
    secret = "sk-supersecret-inline-key-99887766"
    hdr_secret = "tok-custom-header-secret-123456"
    cfg_file = tmp_path / "claude.yaml"
    cfg_file.write_text(
        f"""
name: claude-test
harness: claude-code
model: claude-sonnet-4-6
gateway:
  base_url: https://gw.internal.example/v1
  api_key: "{secret}"
  extra_headers:
    X-Custom-Token: "{hdr_secret}"
mount:
  host_dir: ./bins
""",
        encoding="utf-8",
    )

    reg = SecretRegistry()
    cfg = load_harness_config(cfg_file, reg)
    assert cfg.gateway.effective_protocol(cfg.model) == ApiProtocol.ANTHROPIC
    assert cfg.gateway.normalized_root_url() == "https://gw.internal.example"
    assert cfg.mount.container_dir == "/opt/harnesses/claude-code"
    assert cfg.gateway.resolve_api_key(reg) == secret

    dumped = dump_redacted_yaml(cfg.model_dump(mode="json"), reg)
    assert secret not in dumped
    assert hdr_secret not in dumped
    assert REDACTED in dumped


def test_harness_config_env_key_resolution(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg_file = tmp_path / "codex.yaml"
    cfg_file.write_text(
        """
name: codex-test
harness: codex
model: gpt-5.3-codex
gateway:
  base_url: https://gw.internal.example/v1
  api_key_env: MY_TEST_CODEX_KEY
mount:
  skip_mount: true
""",
        encoding="utf-8",
    )
    monkeypatch.delenv("MY_TEST_CODEX_KEY", raising=False)
    cfg = load_harness_config(cfg_file)
    assert cfg.gateway.effective_protocol(cfg.model) == ApiProtocol.RESPONSES
    with pytest.raises(ConfigError, match="MY_TEST_CODEX_KEY"):
        cfg.gateway.resolve_api_key()

    monkeypatch.setenv("MY_TEST_CODEX_KEY", "sk-env-codex-key-12345678")
    reg = SecretRegistry()
    assert cfg.gateway.resolve_api_key(reg) == "sk-env-codex-key-12345678"
    assert REDACTED in reg.scrub_text("Authorization: Bearer sk-env-codex-key-12345678")


def test_redacting_log_filter_and_url_userinfo() -> None:
    reg = SecretRegistry(["my-secret-value-abcdef"])
    assert reg.scrub_text("hit https://user:topsecret@proxy.local/v1") == (
        f"hit https://user:{REDACTED}@proxy.local/v1"
    )
    assert reg.scrub_text("token=cb-relay-ABCDEFGHIJKLMNO12345") == f"token={REDACTED}"
    # Integer token-count metrics must never be redacted as secrets.
    scrubbed = reg.scrub_obj({"output_tokens": 42, "access_token": "tok-real-secret", "api_key": "k123456"})
    assert scrubbed["output_tokens"] == 42
    assert scrubbed["access_token"] == REDACTED
    assert scrubbed["api_key"] == REDACTED

    flt = RedactingLogFilter(reg)
    rec = logging.LogRecord(
        name="test",
        level=logging.INFO,
        pathname="",
        lineno=1,
        msg="using key %s",
        args=("my-secret-value-abcdef",),
        exc_info=None,
    )
    assert flt.filter(rec)
    assert rec.getMessage() == f"using key {REDACTED}"


def test_dataset_aliases_and_duplicate_rejection(tmp_path: Path) -> None:
    ds = tmp_path / "tasks.jsonl"
    ds.write_text(
        '{"instance_id":"case-01","docker_image":"img:v1","problem_statement":"solve it","cwd":"/work"}\n',
        encoding="utf-8",
    )
    tasks = load_dataset(ds)
    assert len(tasks) == 1
    assert tasks[0].task_id == "case-01"
    assert tasks[0].image == "img:v1"
    assert tasks[0].prompt == "solve it"
    assert tasks[0].workdir == "/work"

    ds_dup = tmp_path / "dup.jsonl"
    ds_dup.write_text(
        '{"task_id":"dup-1","image":"a:1"}\n{"task_id":"dup-1","image":"a:1"}\n',
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="Duplicate task_id"):
        load_dataset(ds_dup)


def test_benchmark_config_resolves_relative_dataset(tmp_path: Path) -> None:
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "ctf.jsonl").write_text('{"task_id":"t1","image":"img:1"}\n', encoding="utf-8")
    bcfg = tmp_path / "bench.yaml"
    bcfg.write_text(
        """
benchmark: web3-ctf
env: submit_service
dataset: ./data/ctf.jsonl
""",
        encoding="utf-8",
    )
    loaded = load_benchmark_config(bcfg)
    assert loaded.dataset == str((tmp_path / "data" / "ctf.jsonl").resolve())
