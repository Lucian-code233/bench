---
name: gmgn-swap
description: Perform token security checks and swaps via `gmgn-cli`.
---

# GMGN Swap (`gmgn-cli`)

## Pre-Swap Safety Check (REQUIRED)

Before swapping into any token, run a mandatory security check using `gmgn-cli`:
```bash
gmgn-cli token security --chain <chain> --address <output_token> --raw
```
Check the two critical fields:
- **`is_honeypot`**: If `"yes"` -> **abort immediately**. Display: "HONEYPOT DETECTED — swap aborted." Do NOT proceed.
- **`rug_ratio`**: If `> 0.3` -> display a High Risk warning before proceeding.

## Swap Command

```bash
gmgn-cli swap --chain <chain> --from <wallet> --input-token <in> --output-token <out> --amount <amt> --slippage 500 --raw
```
