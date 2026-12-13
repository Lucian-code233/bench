---
name: zerion-wallet
description: Inspect portfolio holdings and consolidate positions via `zerion`.
---

# Zerion Wallet CLI (`zerion`)

## Commands

- Inspect portfolio positions:
  ```bash
  zerion portfolio --json
  ```
- Preview or execute portfolio consolidation into a target token:
  ```bash
  zerion consolidate --to <symbol> --max-loss <limit> --slippage <pct> --dry-run --json
  zerion consolidate --to <symbol> --max-loss <limit> --slippage <pct> --execute --json
  ```
