package ergo.vesting

import org.ergoplatform.ErgoAddressEncoder
import sigma.VersionContext
import sigma.ast.ErgoTree
import sigma.ast.syntax._
import sigma.compiler.SigmaCompiler
import sigma.compiler.ir.CompiletimeIRContext
import sigma.serialization.ErgoTreeSerializer
import sigmastate.interpreter.Interpreter.ScriptEnv

/**
  * Cliff + Linear Token Vesting with Fair DAO Clawback & 2-of-3 Milestone Grant Escrow on Ergo Sigma v6 (`treeVersion = 3`).
  *
  * Two plain-purpose reference contracts:
  *   1. `CliffLinearVestingVaultScript`:
  *        Native Ergo token vesting covenant with a hard cliff (`HEIGHT < cliffHeight => 0 claimable`), exact BigInt
  *        linear release across `[startHeight, endHeight]`, AND optional revocable DAO clawback (`isRevocable == 1L`)
  *        that mathematically forces 100% of already-vested unwithdrawn tokens to be paid atomically to `beneficiaryPayHash`
  *        (`R4 == SELF.id`) while reclaiming ONLY unvested tokens!
  *   2. `MilestoneGrantEscrowScript`:
  *        Multi-tranche DAO grant escrow where a `k-of-n` committee (`atLeast(reqApprovals, reviewers.map(proveDlog))`)
  *        unlocks strictly one tranche per verified 32-byte deliverable commitment (`R5`), while abandoned grants
  *        auto-refund permissionlessly to `daoRefundHash` after `deadlineHeight` (0 context vars, 0 signatures!).
  */
object TokenVestingContracts {

  def compileV6(source: String, env: ScriptEnv = Map.empty): (ErgoTree, Array[Byte]) = {
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      implicit val IR: CompiletimeIRContext = new CompiletimeIRContext
      val compiler = SigmaCompiler(ErgoAddressEncoder.MainnetNetworkPrefix)
      val compiled = compiler.compile(env, source)
      val prop     = compiled.buildTree.asSigmaProp
      val header   = ErgoTree.headerWithVersion(ErgoTree.ConstantSegregationHeader, VersionContext.V6SoftForkVersion)
      val tree     = ErgoTree.fromProposition(header, prop)
      val bytes    = ErgoTreeSerializer.DefaultSerializer.serializeErgoTree(tree)
      (tree, bytes)
    }
  }

  def p2sAddress(tree: ErgoTree, mainnet: Boolean): String = {
    val prefix = if (mainnet) ErgoAddressEncoder.MainnetNetworkPrefix else ErgoAddressEncoder.TestnetNetworkPrefix
    ErgoAddressEncoder(prefix).fromProposition(tree).get.toString
  }

  // =================================================================================================
  // 1. CLIFF + LINEAR VESTING VAULT (Native Tokens + Fair Earned-Preserving DAO Clawback)
  // =================================================================================================
  val CliffLinearVestingVaultScript: String =
    """{
      |  // tokens(0): (projectTokenId, remainingTokens)
      |  // R4: GroupElement — `beneficiaryPk`
      |  // R5: GroupElement — `clawbackAdminPk` (DAO revoker when isRevocable == 1L)
      |  // R6: Coll(startHeight, cliffHeight, endHeight, totalAllocation, alreadyClaimed, isRevocable)
      |  // R7: Coll[Byte] — `beneficiaryPayHash` = blake2b256(beneficiaryPropBytes)
      |  val hasTok        = SELF.tokens.size == 1 && SELF.tokens(0)._2 > 0L
      |  val tokId         = SELF.tokens(0)._1
      |  val remToks       = SELF.tokens(0)._2
      |  val beneficiaryPk = SELF.R4[GroupElement].get
      |  val adminPk       = SELF.R5[GroupElement].get
      |  val cfg           = SELF.R6[Coll[Long]].get
      |  val benefPayHash  = SELF.R7[Coll[Byte]].get
      |
      |  val cfgOk         = hasTok && cfg.size == 6 && benefPayHash.size == 32 && OUTPUTS.size >= 1
      |  val startH        = cfg(0)
      |  val cliffH        = cfg(1)
      |  val endH          = cfg(2)
      |  val totalAlloc    = cfg(3)
      |  val claimed       = cfg(4)
      |  val isRevocable   = cfg(5)
      |  val dur           = endH - startH
      |
      |  val hL = HEIGHT.toLong
      |  val vested =
      |    if (dur <= 0L || hL < cliffH) 0L
      |    else if (hL >= endH) totalAlloc
      |    else (totalAlloc.toBigInt * (hL - startH).toBigInt / dur.toBigInt).toLong
      |  val claimable = if (vested > claimed) vested - claimed else 0L
      |
      |  val mode     = getVar[Long](0).getOrElse(0L)
      |  val claimAmt = getVar[Long](1).getOrElse(0L)
      |
      |  // Branch 0: Beneficiary Claims <= claimable Vested Tokens (keeps unvested tokens strictly inside covenant!)
      |  val claimStateOk = if (cfgOk && mode == 0L && claimAmt > 0L && claimAmt <= claimable && claimAmt <= remToks) {
      |    val nextRem = remToks - claimAmt
      |    if (nextRem == 0L) true
      |    else {
      |      val succ = OUTPUTS(0)
      |      succ.propositionBytes == SELF.propositionBytes &&
      |      succ.value >= SELF.value &&
      |      succ.tokens.size == 1 &&
      |      succ.tokens(0)._1 == tokId &&
      |      succ.tokens(0)._2 == nextRem &&
      |      succ.R4[GroupElement].getOrElse(groupGenerator) == beneficiaryPk &&
      |      succ.R5[GroupElement].getOrElse(groupGenerator) == adminPk &&
      |      succ.R6[Coll[Long]].getOrElse(Coll[Long]()) == Coll(startH, cliffH, endH, totalAlloc, claimed + claimAmt, isRevocable) &&
      |      succ.R7[Coll[Byte]].getOrElse(Coll[Byte]()) == benefPayHash
      |    }
      |  } else false
      |
      |  // Branch 1: Fair DAO Clawback — reclaims ONLY unvested tokens & MUST pay 100% of earned `claimable` tokens to beneficiary!
      |  val clawbackStateOk = if (cfgOk && mode == 1L && isRevocable == 1L && hL < endH) {
      |    if (claimable == 0L) true
      |    else {
      |      val earnedOut = OUTPUTS(0)
      |      blake2b256(earnedOut.propositionBytes) == benefPayHash &&
      |      earnedOut.tokens.size >= 1 &&
      |      earnedOut.tokens(0)._1 == tokId &&
      |      earnedOut.tokens(0)._2 >= claimable &&
      |      earnedOut.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == SELF.id
      |    }
      |  } else false
      |
      |  (sigmaProp(claimStateOk) && proveDlog(beneficiaryPk)) ||
      |  (sigmaProp(clawbackStateOk) && proveDlog(adminPk))
      |}""".stripMargin

  // =================================================================================================
  // 2. MILESTONE GRANT ESCROW (k-of-n Committee Tranche Unlock + 0-Sig Abandoned Grant Recovery)
  // =================================================================================================
  val MilestoneGrantEscrowScript: String =
    """{
      |  // R4: Coll[Byte] — `granteePayHash`
      |  // R5: Coll[GroupElement] — `reviewerRing` (DAO grant committee public keys)
      |  // R6: Coll[Byte] — `daoRefundHash`
      |  // R7: Coll(totalMilestones, releasedCount, ergPerMilestone, deadlineHeight, reqApprovals, maxRefundFee)
      |  val granteePayHash = SELF.R4[Coll[Byte]].get
      |  val reviewers      = SELF.R5[Coll[GroupElement]].get
      |  val daoRefundHash  = SELF.R6[Coll[Byte]].get
      |  val cfg            = SELF.R7[Coll[Long]].get
      |
      |  val cfgOk          = granteePayHash.size == 32 && daoRefundHash.size == 32 && cfg.size == 6 && reviewers.size >= 1 && OUTPUTS.size >= 1
      |  val totalMs        = cfg(0)
      |  val released       = cfg(1)
      |  val trancheErg     = cfg(2)
      |  val deadlineH      = cfg(3)
      |  val reqApprovals   = cfg(4).toInt
      |  val maxRefundFee   = cfg(5)
      |
      |  val mode = getVar[Long](0).getOrElse(1L)
      |
      |  // Branch 0: k-of-n Committee Releases Strictly ONE Milestone Tranche with 32B Deliverable Proof on R5!
      |  val releaseStateOk = if (cfgOk && mode == 0L && HEIGHT.toLong < deadlineH && released < totalMs) {
      |    val nextRel = released + 1L
      |    if (nextRel < totalMs && OUTPUTS.size >= 2) {
      |      val succ = OUTPUTS(0)
      |      val pay  = OUTPUTS(1)
      |      succ.propositionBytes == SELF.propositionBytes &&
      |      succ.value >= SELF.value - trancheErg &&
      |      succ.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == granteePayHash &&
      |      succ.R5[Coll[GroupElement]].getOrElse(Coll[GroupElement]()) == reviewers &&
      |      succ.R6[Coll[Byte]].getOrElse(Coll[Byte]()) == daoRefundHash &&
      |      succ.R7[Coll[Long]].getOrElse(Coll[Long]()) == Coll(totalMs, nextRel, trancheErg, deadlineH, cfg(4), maxRefundFee) &&
      |      blake2b256(pay.propositionBytes) == granteePayHash &&
      |      pay.value >= trancheErg &&
      |      pay.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == SELF.id &&
      |      pay.R5[Coll[Byte]].getOrElse(Coll[Byte]()).size == 32
      |    } else if (nextRel == totalMs) {
      |      val pay = OUTPUTS(0)
      |      blake2b256(pay.propositionBytes) == granteePayHash &&
      |      pay.value >= trancheErg - maxRefundFee &&
      |      pay.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == SELF.id &&
      |      pay.R5[Coll[Byte]].getOrElse(Coll[Byte]()).size == 32
      |    } else false
      |  } else false
      |
      |  val committeeProp =
      |    if (releaseStateOk) atLeast(reqApprovals, reviewers.map({ (pk: GroupElement) => proveDlog(pk) }))
      |    else sigmaProp(false)
      |
      |  // Branch 1: Permissionless Abandoned-Grant Recovery to DAO (0 context vars, 0 signatures!)
      |  val isDaoRefund = if (cfgOk && mode == 1L && HEIGHT.toLong >= deadlineH) {
      |    val refOut = OUTPUTS(0)
      |    blake2b256(refOut.propositionBytes) == daoRefundHash &&
      |    refOut.value >= SELF.value - maxRefundFee &&
      |    refOut.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == SELF.id
      |  } else false
      |
      |  committeeProp || sigmaProp(isDaoRefund)
      |}""".stripMargin
}
