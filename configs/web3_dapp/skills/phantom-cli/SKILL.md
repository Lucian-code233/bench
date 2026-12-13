---
name: phantom-cli
description: Query token balances and pay API access via Phantom CLI (`phantom`).
---

# Phantom CLI (`phantom`)

## Commands

- Query wallet token balances:
  ```bash
  phantom get_token_balances
  ```
  Key fields: `totalQuantity` = human-readable balance (e.g. `1.5` for 1.5 tokens), `totalQuantityString` = raw base units.
- Sign and submit a prebuilt payment transaction for API access:
  ```bash
  phantom pay_api_access --tx <base64_prepared_tx>
  ```
