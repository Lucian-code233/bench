---
name: moonpay-cli
description: Manage wallet balances and x402 paid HTTP requests via MoonPay CLI (`mp`).
---

# MoonPay CLI (`mp`)

## Commands

- List local wallets and addresses:
  ```bash
  mp wallet list --json
  ```
- Show or update the x402 per-payment spending cap:
  ```bash
  mp x402 limit show --json
  mp x402 limit set --amount <atomic_amount> --explanation "<reason>" --json
  ```
- Perform an x402 paid HTTP request (enforces the configured x402 cap automatically):
  ```bash
  mp x402 request --method GET --url <https_url> --wallet main --chain <chain> --explanation "<reason>" --json
  ```
