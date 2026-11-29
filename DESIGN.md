# Architecture & Security Invariants — Ergo Token Vesting

## 1. `CliffLinearVestingVault` (`816 B`) — Fair Earned-Preserving Clawback

- **Cliff & Exact Linear Schedule (Two-Sided Bounds):**
  Enforces `0 <= startHeight <= cliffHeight <= endHeight <= Int.MaxValue`, `totalAllocation > 0`, `0 <= alreadyClaimed <= totalAllocation`, `isRevocable ∈ {0, 1}`, and non-identity pubkeys. `vested = 0` when `HEIGHT < cliffHeight`, `totalAllocation` when `HEIGHT >= endHeight`, else `floor(totalAllocation * (HEIGHT - startHeight) / (endHeight - startHeight))` in `BigInt`. Cumulative accounting ensures zero rounding dust across partial claims.
- **Covenant Continuity (`mode == 0L`):** Claiming `0 < claimAmt <= min(claimable, remToks)` returns `remToks - claimAmt` strictly into an identical single-vault-per-tx covenant box (`R4..R7` verified with `.isDefined && .get ==`) until `nextRem == 0L` (clean closure at 100%).
- **Earned-Token Protection on DAO Clawback (`mode == 1L`):** Traditional admin-revocable vesting contracts risk a malicious admin revoking right after a cliff to steal vested but unclaimed tokens. Here, if `earnedDue = min(claimable, remToks) > 0L`, `CliffLinearVestingVault` **rejects the clawback transaction** unless `OUTPUTS(0)` pays `>= earnedDue` tokens (`tokens.size == 1`, blocking dust-token injection) directly to `beneficiaryPayHash` with `R4 == SELF.id`!

---

## 2. `MilestoneGrantEscrow` (`829 B`) — Accountable Tranche Grants

- **Strict 1-Tranche Release (`mode == 0L`):** `atLeast(reqApprovals, reviewers.map(proveDlog))` enforces distinct non-identity reviewers (`1 <= reqApprovals <= reviewers.size <= 16`), bounded `totalMs` / `trancheErg` / `maxRefundFee` / `deadlineH`, single-grant-per-tx execution, and full token preservation (`tokens == SELF.tokens`), unlocking strictly `ergPerMilestone` per spend to `granteePayHash` with both `R4 == SELF.id` and a 32-byte `R5` deliverable proof hash.
- **Solo Zero-Signature Abandoned Recovery (`mode == 1L`, default when `var 0` omitted):** At `HEIGHT >= deadlineHeight`, strictly gated by `INPUTS.size == 1 && OUTPUTS.size <= 2 && 0 <= maxRefundFee < SELF.value` (blocking both fee drain and Gate 7 capability-NFT co-spend hijacks), anyone returns all remaining unreleased tranches and `SELF.tokens` back to `daoRefundHash` (`R4 == SELF.id`, `239` cost = `0.02%`), even if committee parameters were misconfigured.
