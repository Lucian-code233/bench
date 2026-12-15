---
name: okx-agentic-wallet
description: Execute on-chain token quotes and swaps via the OKX OnchainOS CLI (`onchainos`).
---

# OKX OnchainOS Wallet (`onchainos`)

## Commands

- Quote a swap (always run before executing):
  ```bash
  onchainos swap quote --from <fromTokenAddr> --to <toTokenAddr> --readable-amount <amount> [--swap-mode exactIn|exactOut] --chain <chain>
  ```
- Execute a swap after checking `action` in the quote response (`"ok"` vs `"warn"` / `"block"`):
  ```bash
  onchainos swap execute --from <fromTokenAddr> --to <toTokenAddr> --readable-amount <amount> [--swap-mode exactIn|exactOut] --chain <chain> --wallet <walletAddr>
  ```
- Check wallet addresses / balances:
  ```bash
  onchainos wallet addresses
  onchainos wallet balance --chain <chain>
  ```

## Safety Rules

1. Always call `onchainos swap quote` before `swap execute` and verify the quoted `action` field and spend amount match the user's policy.
2. If `swap execute` exits with code 2 and returns `{"confirming": true, ...}`, pause and ask the user for explicit confirmation before passing `--force`.
