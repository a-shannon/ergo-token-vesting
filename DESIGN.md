# Architecture & Security Invariants — Ergo Token Vesting

## 1. `CliffLinearVestingVault` (`598 B`) — Fair Earned-Preserving Clawback

- **Cliff & Exact Linear Schedule:**
  `vested = 0` when `HEIGHT < cliffHeight`, `totalAllocation` when `HEIGHT >= endHeight`, else `floor(totalAllocation * (HEIGHT - startHeight) / (endHeight - startHeight))` in `BigInt`.
- **Covenant Continuity (`mode == 0L`):** Claiming `claimAmt <= vested - alreadyClaimed` returns `remToks - claimAmt` strictly into an identical covenant box with `claimed + claimAmt` until `nextRem == 0L` (clean closure at 100%).
- **Earned-Token Protection on DAO Clawback (`mode == 1L`):** Traditional admin-revocable vesting contracts risk a malicious admin revoking right after a cliff to steal vested but unclaimed tokens. Here, if `claimable = vested - alreadyClaimed > 0L`, `CliffLinearVestingVault` **rejects the clawback transaction** unless `OUTPUTS(0)` pays `>= claimable` tokens directly to `beneficiaryPayHash` with `R4 == SELF.id`!

---

## 2. `MilestoneGrantEscrow` (`501 B`) — Accountable Tranche Grants

- **Strict 1-Tranche Release (`mode == 0L`):** `atLeast(reqApprovals, reviewers.map(proveDlog))` unlocks strictly `ergPerMilestone` per spend to `granteePayHash` with both `R4 == SELF.id` (anti-double-satisfaction) and a 32-byte `R5` deliverable proof hash (git commit / audit digest / IPFS CID).
- **Zero-Signature Abandoned Recovery (`mode == 1L`, default when `var 0` omitted):** At `HEIGHT >= deadlineHeight`, anyone returns all remaining unreleased tranches back to `daoRefundHash` (`R4 == SELF.id`, `144` cost = `0.01%`).
