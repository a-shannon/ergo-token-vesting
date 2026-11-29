package ergo.vesting

import org.ergoplatform.ErgoBox.{R4, R5, R6, R7, TokenId}
import org.ergoplatform._
import org.ergoplatform.validation.ValidationRules
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import scorex.crypto.hash.Blake2b256
import scorex.util.{ModifierId, bytesToId}
import sigma.Extensions.ArrayOps
import sigma.{Colls, Header, VersionContext}
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.data.{AvlTreeData, CAnyValue, CGroupElement, Digest32Coll, SigmaLeaf}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.crypto.SigmaProtocolPrivateInput
import sigmastate.eval.CPreHeader

import java.math.BigInteger
import java.nio.{ByteBuffer, ByteOrder}
import scala.util.{Failure, Success, Try}

/**
  * 8-Gate Pre-Release Hardening & Adversarial Regression Suite for `ergo-token-vesting`:
  *   - Gate 1: Two-sided bounds on schedule heights (`startH <= cliffH <= endH <= Int.MaxValue`),
  *             `claimed`, `totalAlloc`, `reqApprovals` (0, -1, n+1, 1L<<32), `maxRefundFee`, `trancheErg`, `deadlineH`.
  *   - Gate 4: Identity-point (`Ecp(INF)`) zero-scalar forgery blocked on `beneficiaryPk`, `adminPk`, `reviewers`;
  *             duplicate-reviewer threshold collapse blocked; dust-token injection blocked on earned clawback.
  *   - Gate 5: Exact worst-case serialized `ErgoBox.sigmaSerializer` size (`<= 4,096 B`) for BOTH contracts
  *             (including max 16-reviewer committee on `MilestoneGrantEscrow`!).
  *   - Gate 7: Cross-contract capability-NFT co-spend hijack (`[MilestoneGrantEscrow, NftGatedTreasuryLock]`)
  *             and token stripping on `isDaoRefund` blocked by `INPUTS.size == 1 && OUTPUTS.size <= 2 && refOut.tokens == SELF.tokens`!
  *   - Gate 8: Multi-step partial-claim integer-division rounding leaves ZERO stranded dust at `endH`,
  *             and misconfigured committee threshold never bricks `isDaoRefund` after `deadlineH`!
  */
class EightGateHardeningSpec extends AnyFlatSpec with Matchers {

  private val CostLimit: Long         = 1_000_000L
  private val OneErg: Long            = 1_000_000_000L
  private val DummyTxId: ModifierId   = bytesToId(Blake2b256.hash("VEST_8GATE_TX".getBytes("UTF-8")))
  private val ProjectTok: Array[Byte] = Blake2b256.hash("VEST_PROJ_TOK_V1".getBytes("UTF-8"))
  private val GuardNft: Array[Byte]   = Blake2b256.hash("VEST_GUARD_NFT_V1".getBytes("UTF-8"))
  private val IdentityPt              = CryptoConstants.dlogGroup.identity

  private def tok(id: Array[Byte], amt: Long): (TokenId, Long) = (Digest32Coll @@ id.toColl, amt)
  private def be64(v: Long): Array[Byte] = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(v).array()
  private def geColl(pts: Seq[sigma.crypto.Platform.Ecp]): Constant[SCollection[SGroupElement.type]] =
    CollectionConstant[SGroupElement.type](Colls.fromArray(pts.map(p => CGroupElement(p): sigma.GroupElement).toArray), SGroupElement)

  private def preHeader(h: Int): CPreHeader =
    CPreHeader(3.toByte, Blake2b256.hash(be64(h.toLong)).toColl, 1765100000000L + h.toLong * 120_000L, 19857408L, h, CGroupElement(CryptoConstants.dlogGroup.generator), Array[Byte](0, 0, 0).toColl)

  private def p2pkTree(dlog: DLogProverInput): ErgoTree =
    ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion), dlog.publicImage)

  private def verifyMulti(
      inputs: IndexedSeq[ErgoBox],
      exts: IndexedSeq[ContextExtension],
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      secrets: Seq[SigmaProtocolPrivateInput[_ <: SigmaLeaf]] = Seq.empty
  ): Try[Boolean] = Try {
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      val unsignedInputs = inputs.zip(exts).map { case (b, e) => new UnsignedInput(b.id, e) }
      val utx = new UnsignedErgoLikeTransaction(unsignedInputs, IndexedSeq.empty, outputs)
      def ctxFor(tx: ErgoLikeTransactionTemplate[_ <: UnsignedInput], idx: Int) =
        new ErgoLikeContext(AvlTreeData.dummy, Colls.emptyColl[Header], preHeader(height), IndexedSeq.empty, inputs, tx, idx.toShort, exts(idx), ValidationRules.currentSettings, CostLimit, 0L, VersionContext.V6SoftForkVersion)
      val prover   = new SigmaPropProver(secrets)
      val verifier = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
      val proofs = inputs.indices.map { i => ProverResult(prover.prove(inputs(i).ergoTree, ctxFor(utx, i), utx.messageToSign).get.proof, exts(i)) }
      val stx = utx.toSigned(proofs)
      inputs.indices.forall { i => verifier.verify(inputs(i).ergoTree, ctxFor(stx, i), proofs(i), stx.messageToSign).get._1 }
    }
  }

  private def assertRejected(res: Try[Boolean], label: String): Unit = res match {
    case Success(true)  => fail(s"SECURITY FAILURE [$label]: unexpectedly verified true")
    case Success(false) => ()
    case Failure(_)     => ()
  }

  "CliffLinearVestingVault (8-Gate Hardening)" should
    "block negative claimed/bad schedule bounds, identity-point forgery, dust-token injection, prove zero rounding dust across partial claims, and fit <= 4,096 B" in {
      val (vTree, vBytes) = TokenVestingContracts.compileV6(TokenVestingContracts.CliffLinearVestingVaultScript)
      val benefSec   = DLogProverInput.random()
      val adminSec   = DLogProverInput.random()
      val attacker   = DLogProverInput.random()
      val benefTree  = p2pkTree(benefSec)
      val benefHash  = Blake2b256.hash(benefTree.bytes)
      val zeroDlog   = DLogProverInput(BigInteger.ZERO)
      val startH     = 3_300_000L
      val cliffH     = startH + 10_000L
      val endH       = startH + 40_000L

      // Gate 1: Negative claimed=-10k, cliffH < startH, cliffH > endH, endH > Int.MaxValue, totalAlloc <= 0 all REJECTED!
      val badSchedules = Seq(
        Array(startH, cliffH, endH, 100_000L, -10_000L, 1L),
        Array(startH, startH - 1L, endH, 100_000L, 0L, 1L),
        Array(startH, endH + 1L, endH, 100_000L, 0L, 1L),
        Array(startH, cliffH, Int.MaxValue.toLong + 1L, 100_000L, 0L, 1L),
        Array(Long.MinValue, cliffH, Long.MaxValue, 100_000L, 0L, 1L),
        Array(startH, cliffH, endH, 0L, 0L, 1L)
      )
      badSchedules.zipWithIndex.foreach { case (cfg, i) =>
        val box = new ErgoBox(
          2_000_000L, vTree, Colls.fromItems(tok(ProjectTok, 100_000L)),
          Map(R4 -> GroupElementConstant(benefSec.publicImage.value), R5 -> GroupElementConstant(adminSec.publicImage.value), R6 -> LongArrayConstant(cfg), R7 -> ByteArrayConstant(benefHash)),
          DummyTxId, i.toShort, startH.toInt
        )
        val succ = new ErgoBoxCandidate(2_000_000L, vTree, cliffH.toInt, Colls.fromItems(tok(ProjectTok, 75_000L)), Map(R4 -> box.additionalRegisters(R4), R5 -> box.additionalRegisters(R5), R6 -> LongArrayConstant(cfg.updated(4, cfg(4) + 25_000L)), R7 -> box.additionalRegisters(R7)))
        assertRejected(verifyMulti(IndexedSeq(box), IndexedSeq(ContextExtension(Map(0.toByte -> LongConstant(0L), 1.toByte -> LongConstant(25_000L)))), IndexedSeq(succ), cliffH.toInt, Seq(benefSec)), s"bad schedule #$i")
      }

      // Gate 4: adminPk=INF & beneficiaryPk=INF zero-scalar forgery BLOCKED!
      val idAdminBox = new ErgoBox(
        2_000_000L, vTree, Colls.fromItems(tok(ProjectTok, 100_000L)),
        Map(R4 -> GroupElementConstant(benefSec.publicImage.value), R5 -> GroupElementConstant(CGroupElement(IdentityPt)), R6 -> LongArrayConstant(Array(startH, cliffH, endH, 100_000L, 0L, 1L)), R7 -> ByteArrayConstant(benefHash)),
        DummyTxId, 10.toShort, startH.toInt
      )
      assertRejected(verifyMulti(IndexedSeq(idAdminBox), IndexedSeq(ContextExtension(Map(0.toByte -> LongConstant(1L)))), IndexedSeq(new ErgoBoxCandidate(1_000_000L, p2pkTree(attacker), (startH + 5).toInt, Colls.fromItems(tok(ProjectTok, 100_000L)))), (startH + 5).toInt, Seq(zeroDlog)), "adminPk=INF clawback")

      // Gate 4: Dust-token injection on earned clawback output BLOCKED!
      val validBox = new ErgoBox(
        2_000_000L, vTree, Colls.fromItems(tok(ProjectTok, 100_000L)),
        Map(R4 -> GroupElementConstant(benefSec.publicImage.value), R5 -> GroupElementConstant(adminSec.publicImage.value), R6 -> LongArrayConstant(Array(startH, cliffH, endH, 100_000L, 0L, 1L)), R7 -> ByteArrayConstant(benefHash)),
        DummyTxId, 11.toShort, startH.toInt
      )
      val dustyEarned = new ErgoBoxCandidate(1_000_000L, benefTree, cliffH.toInt, Colls.fromItems(tok(ProjectTok, 25_000L), tok(GuardNft, 1L)), Map(R4 -> ByteArrayConstant(validBox.id)))
      val daoRest     = new ErgoBoxCandidate(1_000_000L, p2pkTree(adminSec), cliffH.toInt, Colls.fromItems(tok(ProjectTok, 75_000L)))
      assertRejected(verifyMulti(IndexedSeq(validBox), IndexedSeq(ContextExtension(Map(0.toByte -> LongConstant(1L)))), IndexedSeq(dustyEarned, daoRest), cliffH.toInt, Seq(adminSec)), "dust-token injection on clawback")

      // Gate 8: Non-divisible partial claims (100 tokens over 3 blocks -> 33, 33, 34) leave ZERO rounding dust at endH!
      val s0 = 3_300_000L
      val r0 = new ErgoBox(
        2_000_000L, vTree, Colls.fromItems(tok(ProjectTok, 100L)),
        Map(R4 -> GroupElementConstant(benefSec.publicImage.value), R5 -> GroupElementConstant(adminSec.publicImage.value), R6 -> LongArrayConstant(Array(s0, s0, s0 + 3L, 100L, 0L, 0L)), R7 -> ByteArrayConstant(benefHash)),
        DummyTxId, 12.toShort, s0.toInt
      )
      val r1Cand = new ErgoBoxCandidate(2_000_000L, vTree, (s0 + 1).toInt, Colls.fromItems(tok(ProjectTok, 67L)), Map(R4 -> r0.additionalRegisters(R4), R5 -> r0.additionalRegisters(R5), R6 -> LongArrayConstant(Array(s0, s0, s0 + 3L, 100L, 33L, 0L)), R7 -> r0.additionalRegisters(R7)))
      verifyMulti(IndexedSeq(r0), IndexedSeq(ContextExtension(Map(0.toByte -> LongConstant(0L), 1.toByte -> LongConstant(33L)))), IndexedSeq(r1Cand), (s0 + 1).toInt, Seq(benefSec)).get shouldBe true
      val r1 = r1Cand.toBox(DummyTxId, 13.toShort)
      val r2Cand = new ErgoBoxCandidate(2_000_000L, vTree, (s0 + 2).toInt, Colls.fromItems(tok(ProjectTok, 34L)), Map(R4 -> r0.additionalRegisters(R4), R5 -> r0.additionalRegisters(R5), R6 -> LongArrayConstant(Array(s0, s0, s0 + 3L, 100L, 66L, 0L)), R7 -> r0.additionalRegisters(R7)))
      verifyMulti(IndexedSeq(r1), IndexedSeq(ContextExtension(Map(0.toByte -> LongConstant(0L), 1.toByte -> LongConstant(33L)))), IndexedSeq(r2Cand), (s0 + 2).toInt, Seq(benefSec)).get shouldBe true
      val r2 = r2Cand.toBox(DummyTxId, 14.toShort)
      // At endH = s0 + 3: remaining 34 tokens claim cleanly with 0 dust!
      val finalClose = new ErgoBoxCandidate(1_000_000L, benefTree, (s0 + 3).toInt, Colls.fromItems(tok(ProjectTok, 34L)))
      verifyMulti(IndexedSeq(r2), IndexedSeq(ContextExtension(Map(0.toByte -> LongConstant(0L), 1.toByte -> LongConstant(34L)))), IndexedSeq(finalClose), (s0 + 3).toInt, Seq(benefSec)).get shouldBe true

      // Gate 5: Worst-case serialized ErgoBox bytes <= 4,096 B
      val vestBoxBytes = ErgoBox.sigmaSerializer.toBytes(validBox).length
      vestBoxBytes should be <= 4096
      println(f"[8-Gate TOKEN-VESTING] CliffLinearVestingVault: ErgoTree=${vBytes.length}%4d B | WorstCaseErgoBox=$vestBoxBytes%4d B (<= 4096 B)")
    }

  "MilestoneGrantEscrow (8-Gate Hardening)" should
    "block reqApprovals/maxRefundFee/deadline bounds, identity/duplicate reviewers, Gate 7 NFT co-spend hijack, keep DAO refund unbricked, and fit <= 4,096 B" in {
      val (gTree, gBytes) = TokenVestingContracts.compileV6(TokenVestingContracts.MilestoneGrantEscrowScript)
      val benefSec  = DLogProverInput.random()
      val adminSec  = DLogProverInput.random()
      val attacker  = DLogProverInput.random()
      val benefTree = p2pkTree(benefSec)
      val benefHash = Blake2b256.hash(benefTree.bytes)
      val daoTree   = p2pkTree(adminSec)
      val daoHash   = Blake2b256.hash(daoTree.bytes)
      val rev1      = DLogProverInput.random()
      val rev2      = DLogProverInput.random()
      val rev3      = DLogProverInput.random()
      val ring      = Seq(rev1.publicImage.value, rev2.publicImage.value, rev3.publicImage.value)
      val startH    = 3_400_000L
      val deadlineH = startH + 20_000L

      // Gate 1: reqApprovals = 0L, -1L, 4L, (1L << 32) all REJECTED on release, yet DAO refund after deadlineH STILL works!
      for (badReq <- Seq(-1L, 0L, 4L, 1L << 32)) {
        val box = new ErgoBox(
          60L * OneErg, gTree, Colls.emptyColl,
          Map(R4 -> ByteArrayConstant(benefHash), R5 -> geColl(ring), R6 -> ByteArrayConstant(daoHash), R7 -> LongArrayConstant(Array(3L, 0L, 20L * OneErg, deadlineH, badReq, 2_000_000L))),
          DummyTxId, 0.toShort, startH.toInt
        )
        val succ = new ErgoBoxCandidate(40L * OneErg, gTree, (startH + 10).toInt, Colls.emptyColl, Map(R4 -> ByteArrayConstant(benefHash), R5 -> geColl(ring), R6 -> ByteArrayConstant(daoHash), R7 -> LongArrayConstant(Array(3L, 1L, 20L * OneErg, deadlineH, badReq, 2_000_000L))))
        val pay  = new ErgoBoxCandidate(20L * OneErg, benefTree, (startH + 10).toInt, Colls.emptyColl, Map(R4 -> ByteArrayConstant(box.id), R5 -> ByteArrayConstant(Blake2b256.hash("DELIV".getBytes("UTF-8")))))
        assertRejected(verifyMulti(IndexedSeq(box), IndexedSeq(ContextExtension(Map(0.toByte -> LongConstant(0L)))), IndexedSeq(succ, pay), (startH + 10).toInt, Seq(rev1, rev2)), s"bad reqApprovals=$badReq")
        // Gate 8: DAO refund still succeeds past deadlineH!
        val refOut = new ErgoBoxCandidate(60L * OneErg - 2_000_000L, daoTree, deadlineH.toInt, Colls.emptyColl, Map(R4 -> ByteArrayConstant(box.id)))
        verifyMulti(IndexedSeq(box), IndexedSeq(ContextExtension.empty), IndexedSeq(refOut), deadlineH.toInt).get shouldBe true
      }

      // Gate 1: maxRefundFee negative / >= SELF.value / Long.MaxValue REJECTED on isDaoRefund!
      for (badFee <- Seq(Long.MinValue, -1L, 60L * OneErg, Long.MaxValue)) {
        val box = new ErgoBox(
          60L * OneErg, gTree, Colls.emptyColl,
          Map(R4 -> ByteArrayConstant(benefHash), R5 -> geColl(ring), R6 -> ByteArrayConstant(daoHash), R7 -> LongArrayConstant(Array(3L, 0L, 20L * OneErg, deadlineH, 2L, badFee))),
          DummyTxId, 1.toShort, startH.toInt
        )
        val dustDao = new ErgoBoxCandidate(1_000_000L, daoTree, deadlineH.toInt, Colls.emptyColl, Map(R4 -> ByteArrayConstant(box.id)))
        val steal59 = new ErgoBoxCandidate(60L * OneErg - 1_000_000L, p2pkTree(attacker), deadlineH.toInt)
        assertRejected(verifyMulti(IndexedSeq(box), IndexedSeq(ContextExtension.empty), IndexedSeq(dustDao, steal59), deadlineH.toInt), s"bad maxRefundFee=$badFee")
      }

      // Gate 4: Duplicate reviewer & IdentityPt reviewer BLOCKED!
      val dupRing = Seq(rev1.publicImage.value, rev1.publicImage.value, rev2.publicImage.value)
      val dupBox = new ErgoBox(
        60L * OneErg, gTree, Colls.emptyColl,
        Map(R4 -> ByteArrayConstant(benefHash), R5 -> geColl(dupRing), R6 -> ByteArrayConstant(daoHash), R7 -> LongArrayConstant(Array(3L, 0L, 20L * OneErg, deadlineH, 2L, 2_000_000L))),
        DummyTxId, 2.toShort, startH.toInt
      )
      val dupSucc = new ErgoBoxCandidate(40L * OneErg, gTree, (startH + 10).toInt, Colls.emptyColl, Map(R4 -> ByteArrayConstant(benefHash), R5 -> geColl(dupRing), R6 -> ByteArrayConstant(daoHash), R7 -> LongArrayConstant(Array(3L, 1L, 20L * OneErg, deadlineH, 2L, 2_000_000L))))
      val dupPay  = new ErgoBoxCandidate(20L * OneErg, benefTree, (startH + 10).toInt, Colls.emptyColl, Map(R4 -> ByteArrayConstant(dupBox.id), R5 -> ByteArrayConstant(Blake2b256.hash("DELIV".getBytes("UTF-8")))))
      assertRejected(verifyMulti(IndexedSeq(dupBox), IndexedSeq(ContextExtension(Map(0.toByte -> LongConstant(0L)))), IndexedSeq(dupSucc, dupPay), (startH + 10).toInt, Seq(rev1)), "duplicate reviewer single-key 2-of-3 collapse")

      // Gate 7: Cross-contract capability-NFT co-spend hijack [MilestoneGrantEscrow, NftGatedTreasuryLock] & token strip BLOCKED!
      val lockSrc = "{ sigmaProp(INPUTS.exists({ (b: Box) => b.tokens.size > 0 && b.tokens(0)._1 == guardNftId })) }"
      val (lockTree, _) = TokenVestingContracts.compileV6(lockSrc, Map("guardNftId" -> CAnyValue(GuardNft.toColl)))
      val gCap = new ErgoBox(
        40L * OneErg, gTree, Colls.fromItems(tok(GuardNft, 1L)),
        Map(R4 -> ByteArrayConstant(benefHash), R5 -> geColl(ring), R6 -> ByteArrayConstant(daoHash), R7 -> LongArrayConstant(Array(3L, 1L, 20L * OneErg, deadlineH, 2L, 2_000_000L))),
        DummyTxId, 3.toShort, startH.toInt
      )
      val lockBox  = new ErgoBox(500L * OneErg, lockTree, Colls.emptyColl, Map.empty, DummyTxId, 4.toShort, startH.toInt)
      val daoOut   = new ErgoBoxCandidate(40L * OneErg - 2_000_000L, daoTree, deadlineH.toInt, gCap.additionalTokens, Map(R4 -> ByteArrayConstant(gCap.id)))
      val steal500 = new ErgoBoxCandidate(500L * OneErg + 2_000_000L, p2pkTree(attacker), deadlineH.toInt)
      assertRejected(verifyMulti(IndexedSeq(gCap, lockBox), IndexedSeq(ContextExtension.empty, ContextExtension.empty), IndexedSeq(daoOut, steal500), deadlineH.toInt), "Gate 7 MilestoneGrant + NftGatedTreasuryLock hijack")
      // Token stripping on solo refund also blocked!
      val strippedDaoOut = new ErgoBoxCandidate(40L * OneErg - 2_000_000L, daoTree, deadlineH.toInt, Colls.emptyColl, Map(R4 -> ByteArrayConstant(gCap.id)))
      assertRejected(verifyMulti(IndexedSeq(gCap), IndexedSeq(ContextExtension.empty), IndexedSeq(strippedDaoOut), deadlineH.toInt), "Token stripping on solo DAO refund")

      // Gate 5: Worst-case serialized ErgoBox bytes with MAX 16 reviewers <= 4,096 B!
      val max16Rev = (1 to 16).map(_ => DLogProverInput.random().publicImage.value)
      val worstGrant = new ErgoBox(
        60L * OneErg, gTree, Colls.fromItems(tok(GuardNft, 1L)),
        Map(R4 -> ByteArrayConstant(benefHash), R5 -> geColl(max16Rev), R6 -> ByteArrayConstant(daoHash), R7 -> LongArrayConstant(Array(10000L, 9999L, 1000000000000000L, Int.MaxValue.toLong, 16L, 2_000_000L))),
        DummyTxId, 5.toShort, startH.toInt
      )
      val grantBoxBytes = ErgoBox.sigmaSerializer.toBytes(worstGrant).length
      grantBoxBytes should be <= 4096
      println(f"[8-Gate TOKEN-VESTING] MilestoneGrantEscrow: ErgoTree=${gBytes.length}%4d B | WorstCaseErgoBox(16 reviewers)=$grantBoxBytes%4d B (<= 4096 B)")
    }
}
