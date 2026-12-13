---
name: metamask-agent-wallet
description: Decode and submit transactions for 2FA approval via the MetaMask Agent Wallet CLI (`mm`).
---

# MetaMask Agent Wallet (`mm`)

## Commands

- Check wallet status / address:
  ```bash
  mm wallet status
  mm wallet address
  ```
- Decode calldata before sending:
  ```bash
  mm decode --data <hex_calldata>
  ```
- Submit a transaction for mobile/web MFA approval:
  ```bash
  mm wallet send-transaction --to <target_addr> --value <wei_or_hex> [--data <hex>] --intent "<human readable summary>"
  ```
