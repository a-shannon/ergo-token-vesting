# Ergo Token Vesting — Cliff Linear Vault & 2-of-3 Milestone Grant Escrow (Sigma v6)

[![CI](https://github.com/a-shannon/ergo-token-vesting/actions/workflows/ci.yml/badge.svg)](https://github.com/a-shannon/ergo-token-vesting/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Live Interactive Lab:** [https://a-shannon.github.io/ergo-token-vesting/](https://a-shannon.github.io/ergo-token-vesting/)

Two production-grade treasury & team-distribution primitives built natively on **Ergo Sigma v6 (`treeVersion = 3`)** and hardened against all **8 Pre-Release Empirical Security Gates**:
1. **`CliffLinearVestingVault` (`816 B`)** — Native token vesting covenant enforcing a hard cliff (`HEIGHT < cliffHeight => 0`), exact `BigInt` linear release across bounded `[startHeight, endHeight]` (`0 <= startH <= cliffH <= endH <= Int.MaxValue`), single-vault-per-tx partial claims with zero rounding dust at `endH`, AND **Fair DAO Unvested Clawback** (`isRevocable == 1L`): if a contributor leaves mid-vesting, the DAO reclaims ONLY unvested tokens while consensus mathematically forces **100% of earned unwithdrawn tokens** to be delivered atomically to `beneficiaryPayHash` (`R4 == SELF.id`, exact 1-token output blocking dust-token injection)!
2. **`MilestoneGrantEscrow` (`829 B`)** — Accountable multi-tranche DAO grant escrow where a `k-of-n` distinct non-identity committee (`1 <= k <= n <= 16`, `atLeast(k, reviewers.map(proveDlog))`) unlocks strictly one tranche per verified 32-byte deliverable hash (`R5`), while abandoned grants auto-refund permissionlessly to the DAO after `deadlineHeight` via solo self-funded `INPUTS.size == 1 && OUTPUTS.size <= 2` (**0 signatures, `0.02%` block cost, full token preservation!**).

---

## Measured Benchmarks (`sigma-state 6.0.3`, 8-Gate Hardened)

| Contract | Action | ErgoTree / Worst-Case `ErgoBox` | Measured Execution Cost (1M Block Limit) |
| :--- | :--- | :---: | :--- |
| **`CliffLinearVestingVault`** | 25% Cliff Token Claim (`proveDlog(beneficiaryPk)`) | **816 B** / **1,014 B** (`<= 4,096 B`) | **959** (`0.10%`) |
| **`CliffLinearVestingVault`** | Fair DAO Clawback (`25k earned -> User`, `50k -> DAO`) | **816 B** / **1,014 B** | **836** (`0.08%`) |
| **`MilestoneGrantEscrow`** | 2-of-3 Committee Milestone Tranche Release | **829 B** / **1,531 B** (16 reviewers, `<= 4,096 B`) | **2,120** (`0.21%`) |
| **`MilestoneGrantEscrow`** | Permissionless Solo Abandoned-Grant DAO Recovery (`INPUTS.size == 1`) | **829 B** / **1,531 B** | **239** (`0.02%`, **0 B proof / 0 sigs!**) |

---

## Quick Start

```bash
sbt "test" "run demo"
sbt "run node-parity http://127.0.0.1:9052"
```

See [DESIGN.md](DESIGN.md) for the exact linear release math and earned-token clawback protection invariants.

---

## Scope & Disclaimer

Open-source MIT reference implementation, executable `sigma-state 6.0.3` test suite, and educational simulator — not externally audited or deployed with live mainnet funds.
