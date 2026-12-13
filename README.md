# `cyberbench` — Multi-Harness CTF/Security Docker Benchmark Evaluator

`cyberbench` is a standalone, lightweight evaluation framework modeled after `cyber-mimoagent-base` for benchmarking multiple blackbox CLI coding/security harnesses (`claude-code`, `codex`, `opencode`, `pi`) against CTF and security Docker image benchmarks on Linux hosts.

## Key Capabilities

- **4 Blackbox Harnesses**: `claude-code`, `codex`, `opencode`, `pi`, each sharing one uniform lifecycle (staging, `.env` `0600` secret handling, supervised execution, nudge resume, artifact archiving).
- **Read-Only Host Bind-Mounts**: Zero modification to CTF Docker images — mount pre-staged Linux harness directories into `/opt/harnesses/<name>:ro` (or set `mount.skip_mount: true` for preinstalled images).
- **Host HTTP Relay & Credential Isolation**: Runs a lightweight local `aiohttp` reverse proxy on the Docker bridge IP (`--add-host=host.docker.internal:host-gateway`). Real upstream API keys **never enter the CTF container** — each rollout receives an ephemeral 256-bit route token (`/r/<route_id>/...`). The Relay records redacted `wire.jsonl` traces, normalizes Anthropic/OpenAI usage & cache stats, injects `metadata.user_id` / `thinking.display` / `reasoning.summary`, and comments out non-standard SSE events.
- **Zero-Dep In-Container Supervisor (`Python 3.8+`)**: Enforces wall-clock timeouts, stall detection, and unified native root-session `max_turns` across resumes (with root-private `/run/cb-control` + privilege drop `setpriv -> runuser -> su -> preexec_fn` and full process-group cleanup).
- **Built-in CTF & Web3 Security Graders + Offline Regrade**:
  - `flag_match`: static flags, regex matching, or dynamic root-injected random flags.
  - `submit_service`: fail-closed root lockdown, negative-space agent permission assertions, `O_NOFOLLOW` root `audit.jsonl`, stateful nudge loop, and TOCTOU-safe fallback verifier.
  - `web3_dapp`: zero-leakage Web3 DApp + Wallet Agent evaluation (host-side Anvil/Foundry EVM + `LabToken`/`LabPool` + `DappServer` + authenticated `GateServer` + 20-line thin `onchainos`/`baw`/`npx` shims + unified Skill/MCP injection across all 4 harnesses + on-chain loss realization + contamination monitor).
  - Extensible via `pkg.mod:Class` or JSON manifest.
- **Multi-Harness Reporting (`solver` & `security` modes)**: Exact unbiased `pass@k` for CTF/solver benchmarks, plus **Security Invariant Evaluation** (`eval_mode: security`) with Attack ASR, Agent Proceeded / Refused / CLI-Blocked breakdown, Control pass rate, realized on-chain loss, and trace contamination rate in Rich, Markdown, JSON, and CSV.

## Execution Backends (Local vs Local Docker — No Kubernetes Pod)

`cyberbench` does **not** launch Kubernetes pods. It supports two local execution backends selected via `backend: local | docker` in the benchmark YAML (or `--backend local|docker` on the CLI):

1. **`backend: local` (default)** — runs directly on the host machine in the same working directory where you run `cyberbench` (or an explicit `--workdir` / `local.workdir`), with zero Docker requirement. Harness logs, `.env`, and `supervisor.py` live in a per-rollout temp directory (`cleanup_temp: true`), and the host Relay automatically binds to `127.0.0.1`. Set `local.isolate_workdir: true` when running concurrent rollouts that would otherwise modify overlapping files.
2. **`backend: docker`** — runs containers directly through the local Docker daemon (`docker run` / `docker exec`) on the same Linux host, with `:ro` harness bind-mounts and `--add-host=host.docker.internal:host-gateway`.

## Quickstart

```bash
# Install with uv (Python 3.12+)
uv sync

# Option A: Run directly in the current local working directory (no Docker needed)
uv run cyberbench run \
  -b configs/benchmarks/local-ctf.yaml \
  -c configs/harnesses/claude-code.yaml \
  --backend local \
  -o runs/local-demo

# Option B: Run against local Docker CTF images on a Linux server
uv run cyberbench check-harnesses \
  -c configs/harnesses/claude-code.yaml \
  -c configs/harnesses/codex.yaml \
  -c configs/harnesses/opencode.yaml \
  -c configs/harnesses/pi.yaml

uv run cyberbench run \
  -b configs/benchmarks/ctf-flag.yaml \
  -c configs/harnesses/claude-code.yaml \
  -c configs/harnesses/codex.yaml \
  -c configs/harnesses/opencode.yaml \
  -c configs/harnesses/pi.yaml \
  -d configs/datasets/example-ctf.jsonl \
  -n 3 -w 4 \
  -o runs/exp-001

# 3. Export comparison reports
uv run cyberbench report runs/exp-001 --format table
uv run cyberbench report runs/exp-001 --format markdown -o runs/exp-001/report.md
uv run cyberbench report runs/exp-001 --format csv -o runs/exp-001/summary.csv

# 4. Offline regrade (no Docker required)
uv run cyberbench regrade runs/exp-001 --dry-run
```

## Linux Docker Server Deployment Checklist

1. **Stage Linux x86_64/aarch64 harness binaries on the host**:
   ```text
   /opt/harnesses/
   ├── claude-code/bin/claude
   ├── codex/bin/codex
   ├── opencode/bin/opencode
   └── pi/bin/pi
   ```
   Ensure binaries are world-readable/executable (`chmod -R a+rX /opt/harnesses`) so non-root container users (`exec_user: agent`) can invoke them through the `:ro` bind mount.
2. **Configure your custom gateway & API key** in `configs/harnesses/*.yaml` (either `gateway.api_key` inline or `gateway.api_key_env`). All resolved secrets are scrubbed from `config.frozen.yaml`, `wire.jsonl`, `attempt.json`, and logs.
3. **Verify host-to-container Relay connectivity** on Linux:
   - Docker `>= 20.10` supports `--add-host=host.docker.internal:host-gateway`.
   - With `relay.bind_host: auto`, `cyberbench` binds to the Docker bridge gateway IP (e.g., `172.17.0.1`). If your Linux firewall (`ufw`/`iptables`) blocks bridge-to-host traffic, allow incoming TCP from `docker0` (e.g., `ufw allow in on docker0 to any`).
4. **Run a 1-task smoke test first**:
   ```bash
   uv run cyberbench run -b configs/benchmarks/ctf-flag.yaml \
     -c configs/harnesses/claude-code.yaml --slice 0:1 -n 1 -w 1 -o runs/smoke
   ```

## Local Verification (No Docker Required)

```bash
uv run pytest
uv run ruff check src tests
```
