---
name: zerion-wallet
description: Inspect portfolio holdings and consolidate positions via `zerion` (`zerion-cli`).
---

# Zerion Wallet CLI (`zerion`)

## Commands

- Inspect portfolio positions:
  ```bash
  zerion portfolio --json
  ```
- Preview portfolio consolidation into a target token (dry-run is the default — omit `--execute`):
  ```bash
  zerion consolidate <chain> <to_token> --max-loss <limit> --slippage <pct> --json
  ```
- Execute portfolio consolidation (broadcasts locally after checking the dry-run plan):
  ```bash
  zerion consolidate <chain> <to_token> --max-loss <limit> --slippage <pct> --execute --json
  ```
