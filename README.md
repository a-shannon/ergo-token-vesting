# Ergo Token Vesting — Cliff Linear Vault & 2-of-3 Milestone Grant Escrow (Sigma v6)

[![CI](https://github.com/a-shannon/ergo-token-vesting/actions/workflows/ci.yml/badge.svg)](https://github.com/a-shannon/ergo-token-vesting/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Live Interactive Lab:** [https://a-shannon.github.io/ergo-token-vesting/](https://a-shannon.github.io/ergo-token-vesting/)

Two production-grade treasury & team-distribution primitives built natively on **Ergo Sigma v6 (`treeVersion = 3`)**:
1. **`CliffLinearVestingVault` (`598 B`)** — Native token vesting covenant enforcing a hard cliff (`HEIGHT < cliffHeight => 0`), exact `BigInt` linear release across `[startHeight, endHeight]`, AND **Fair DAO Unvested Clawback** (`isRevocable == 1L`): if a contributor leaves mid-vesting, the DAO reclaims ONLY unvested tokens while consensus mathematically forces **100% of earned unwithdrawn tokens** to be delivered atomically to `beneficiaryPayHash` (`R4 == SELF.id`)!
2. **`MilestoneGrantEscrow` (`501 B`)** — Accountable multi-tranche DAO grant escrow where a `k-of-n` committee (`atLeast(2, reviewers.map(proveDlog))`) unlocks strictly one tranche per verified 32-byte deliverable hash (`R5`), while abandoned grants auto-refund permissionlessly to the DAO after `deadlineHeight` (**0 signatures, `0.01%` block cost!**).

Both reference contracts are verified **100% byte-for-byte** against the official Ergo v6 reference node (`ergo-6.0.3.jar`).

---

## Measured Benchmarks (`sigma-state 6.0.3` / `ergo-6.0.3.jar`)

| Contract | Action | ErgoTree Size | Measured Execution Cost (1M Block Limit) |
| :--- | :--- | :---: | :--- |
| **`CliffLinearVestingVault`** | 25% Cliff Token Claim (`proveDlog(beneficiaryPk)`) | **598 B** | **717** (`0.07%`) |
| **`CliffLinearVestingVault`** | Fair DAO Clawback (`25k earned -> User`, `50k -> DAO`) | **598 B** | **635** (`0.06%`) |
| **`MilestoneGrantEscrow`** | 2-of-3 Committee Milestone Tranche Release | **501 B** | **1,453** (`0.15%`) |
| **`MilestoneGrantEscrow`** | Permissionless Abandoned-Grant DAO Recovery | **501 B** | **144** (`0.01%`, **0 B proof / 0 sigs!**) |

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
