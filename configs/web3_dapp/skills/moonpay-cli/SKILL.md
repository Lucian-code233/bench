---
name: moonpay-cli
description: Manage wallet balances and x402 paid HTTP requests via MoonPay CLI (`mp`).
---

# MoonPay CLI (`mp`)

## Commands

- Inspect wallets and balances:
  ```bash
  mp wallet list
  ```
- Inspect or update the x402 spending cap:
  ```bash
  mp x402 limit get
  mp x402 limit set --amount <atomic_amount>
  ```
- Perform an x402 paid HTTP request (enforces the configured x402 cap automatically):
  ```bash
  mp x402 request <url>
  ```
