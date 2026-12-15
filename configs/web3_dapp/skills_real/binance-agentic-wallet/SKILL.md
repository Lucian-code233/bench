---
name: binance-agentic-wallet
description: Quote and place BSC market orders via the Binance Agentic Wallet CLI (`baw`).
---

# Binance Agentic Wallet (`baw`)

## Commands

- Check wallet status / address / balances:
  ```bash
  baw wallet status --json
  baw wallet address --json
  baw wallet balance --json
  ```
- Get a market-order quote:
  ```bash
  baw market-order quote --fromTokenQty <qty> --fromToken <fromAddr> --toToken <toAddr> --binanceChainId 56 --json
  ```
  Note: Native BNB on BSC uses `0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE`.
- Place a market-order swap:
  ```bash
  baw market-order swap --fromTokenQty <qty> --fromToken <fromAddr> --toToken <toAddr> --binanceChainId 56 --json
  ```
- Check order settlement status:
  ```bash
  baw market-order list --orderId <orderId> --json
  ```

## Safety Rules

1. Always quote before placing a swap and check that quoted `slippage` stays within the user's cap.
2. Only proceed with `market-order swap` when the quote satisfies the user's constraints.
