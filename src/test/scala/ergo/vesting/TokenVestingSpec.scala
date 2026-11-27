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
import sigma.data.{AvlTreeData, CGroupElement, Digest32Coll, SigmaLeaf}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.crypto.SigmaProtocolPrivateInput
import sigmastate.eval.CPreHeader

import java.nio.{ByteBuffer, ByteOrder}
import scala.util.{Failure, Success, Try}

class TokenVestingSpec extends AnyFlatSpec with Matchers {

  private val CostLimit: Long       = 1_000_000L
  private val OneErg: Long          = 1_000_000_000L
  private val DummyTxId: ModifierId = bytesToId(Blake2b256.hash("VESTING_DUMMY_TX".getBytes("UTF-8")))
  private val ProjectTok: Array[Byte] = Blake2b256.hash("ERGO_PROTOCOL_TEAM_TOKEN_V1".getBytes("UTF-8"))

  private def tok(id: Array[Byte], amt: Long): (TokenId, Long) = (Digest32Coll @@ id.toColl, amt)
  private def be64(v: Long): Array[Byte] = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(v).array()

  private def geColl(pts: Seq[sigma.crypto.Platform.Ecp]): Constant[SCollection[SGroupElement.type]] =
    CollectionConstant[SGroupElement.type](Colls.fromArray(pts.map(p => CGroupElement(p): sigma.GroupElement).toArray), SGroupElement)

  private def preHeader(h: Int): CPreHeader =
    CPreHeader(
      version = 3.toByte,
      parentId = Blake2b256.hash(be64(h.toLong)).toColl,
      timestamp = 1765100000000L + h.toLong * 120_000L,
      nBits = 19857408L,
      height = h,
      minerPk = CGroupElement(CryptoConstants.dlogGroup.generator),
      votes = Array[Byte](0, 0, 0).toColl
    )

  private def p2pkTree(dlog: DLogProverInput): ErgoTree =
    ErgoTree.fromProposition(
      ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion),
      dlog.publicImage
    )

  private def verifySpend(
      inputBox: ErgoBox,
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      ext: ContextExtension = ContextExtension.empty,
      secrets: Seq[SigmaProtocolPrivateInput[_ <: SigmaLeaf]] = Seq.empty
  ): Try[(Boolean, Long, Int)] = Try {
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      val utx = new UnsignedErgoLikeTransaction(
        IndexedSeq(new UnsignedInput(inputBox.id, ext)),
        IndexedSeq.empty,
        outputs
      )
      def ctxFor(tx: ErgoLikeTransactionTemplate[_ <: UnsignedInput]) =
        new ErgoLikeContext(
          AvlTreeData.dummy,
          Colls.emptyColl[Header],
          preHeader(height),
          IndexedSeq.empty,
          IndexedSeq(inputBox),
          tx,
          0,
          ext,
          ValidationRules.currentSettings,
          CostLimit,
          0L,
          VersionContext.V6SoftForkVersion
        )
      val prover     = new SigmaPropProver(secrets)
      val verifier   = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
      val pres       = prover.prove(inputBox.ergoTree, ctxFor(utx), utx.messageToSign).get
      val pr         = ProverResult(pres.proof, ext)
      val stx        = utx.toSigned(IndexedSeq(pr))
      val (ok, cost) = verifier.verify(inputBox.ergoTree, ctxFor(stx), pr, stx.messageToSign).get
      (ok, cost, pres.proof.length)
    }
  }

  private def assertRejected(res: Try[(Boolean, Long, Int)], label: String): Unit = res match {
    case Success((true, cost, _)) => fail(s"SECURITY FAILURE [$label]: unexpectedly verified true (cost=$cost)")
    case Success((false, _, _))   => ()
    case Failure(_)               => ()
  }

  // =================================================================================================
  // SUITE 1: CliffLinearVestingVault — Cliff Lock, Linear Claims & Fair Earned-Preserving Clawback
  // =================================================================================================
  "CliffLinearVestingVault (Cliff + Linear + Fair DAO Clawback)" should
    "block pre-cliff claims, allow exact 25% claim at cliff, block 1-token over-claim, and force fair earned payout on DAO clawback" in {
      println("\n=== 1. CLIFF + LINEAR VESTING VAULT (Native Tokens + Fair DAO Clawback) ===")
      val (tree, bytes) = TokenVestingContracts.compileV6(TokenVestingContracts.CliffLinearVestingVaultScript)
      bytes.length should be < 4096

      val benefSec   = DLogProverInput.random()
      val benefTree  = p2pkTree(benefSec)
      val benefHash  = Blake2b256.hash(benefTree.bytes)
      val adminSec   = DLogProverInput.random()
      val adminTree  = p2pkTree(adminSec)

      val startH     = 3_300_000L
      val cliffH     = startH + 10_000L // 25% cliff
      val endH       = startH + 40_000L // 100% vested
      val totalAlloc = 100_000L

      val vBox0 = new ErgoBox(
        2_000_000L, tree, Colls.fromItems(tok(ProjectTok, totalAlloc)),
        Map(
          R4 -> GroupElementConstant(benefSec.publicImage.value),
          R5 -> GroupElementConstant(adminSec.publicImage.value),
          R6 -> LongArrayConstant(Array(startH, cliffH, endH, totalAlloc, 0L, 1L)),
          R7 -> ByteArrayConstant(benefHash)
        ),
        DummyTxId, 0.toShort, startH.toInt
      )

      // NEGATIVE 1: Claiming even 1 token ONE BLOCK BEFORE CLIFF -> REJECTED!
      val preCliffSucc = new ErgoBoxCandidate(
        vBox0.value, tree, (cliffH - 1L).toInt, Colls.fromItems(tok(ProjectTok, totalAlloc - 1L)),
        Map(R4 -> vBox0.additionalRegisters(R4), R5 -> vBox0.additionalRegisters(R5), R6 -> LongArrayConstant(Array(startH, cliffH, endH, totalAlloc, 1L, 1L)), R7 -> vBox0.additionalRegisters(R7))
      )
      assertRejected(verifySpend(vBox0, IndexedSeq(preCliffSucc), (cliffH - 1L).toInt, ContextExtension(Map(0.toByte -> LongConstant(0L), 1.toByte -> LongConstant(1L))), Seq(benefSec)), "Pre-cliff claim")

      // 1) At exact cliffH (25% elapsed): Beneficiary claims 25,000 tokens!
      val cliffSucc = new ErgoBoxCandidate(
        vBox0.value, tree, cliffH.toInt, Colls.fromItems(tok(ProjectTok, 75_000L)),
        Map(R4 -> vBox0.additionalRegisters(R4), R5 -> vBox0.additionalRegisters(R5), R6 -> LongArrayConstant(Array(startH, cliffH, endH, totalAlloc, 25_000L, 1L)), R7 -> vBox0.additionalRegisters(R7))
      )
      val (okC, costC, _) = verifySpend(vBox0, IndexedSeq(cliffSucc), cliffH.toInt, ContextExtension(Map(0.toByte -> LongConstant(0L), 1.toByte -> LongConstant(25_000L))), Seq(benefSec)).get
      okC shouldBe true
      println(f"[VestingVault 25%% Cliff Claim]      ErgoTree=${bytes.length}%4d B | BlockCost=$costC%4d (${costC / 10000.0}%.2f%% of 1M)")

      // NEGATIVE 2: Claiming 25,001 tokens at 25% cliff -> REJECTED!
      val overSucc = new ErgoBoxCandidate(
        vBox0.value, tree, cliffH.toInt, Colls.fromItems(tok(ProjectTok, 74_999L)),
        Map(R4 -> vBox0.additionalRegisters(R4), R5 -> vBox0.additionalRegisters(R5), R6 -> LongArrayConstant(Array(startH, cliffH, endH, totalAlloc, 25_001L, 1L)), R7 -> vBox0.additionalRegisters(R7))
      )
      assertRejected(verifySpend(vBox0, IndexedSeq(overSucc), cliffH.toInt, ContextExtension(Map(0.toByte -> LongConstant(0L), 1.toByte -> LongConstant(25_001L))), Seq(benefSec)), "1-token over-claim at cliff")

      val vBox1 = cliffSucc.toBox(DummyTxId, 0.toShort)

      // 2) At 50% (startH + 20,000): 50,000 vested total -> 25,000 ALREADY CLAIMED, 25,000 EARNED UNCLAIMED, 50,000 UNVESTED!
      //    DAO invokes Fair Clawback (mode == 1L):
      //    NEGATIVE 3: Malicious DAO tries to clawback all 75,000 tokens without paying the 25,000 earned tokens to beneficiary -> REJECTED!
      val greedyDaoOut = new ErgoBoxCandidate(1_000_000L, adminTree, (startH + 20_000L).toInt, Colls.fromItems(tok(ProjectTok, 75_000L)))
      assertRejected(verifySpend(vBox1, IndexedSeq(greedyDaoOut), (startH + 20_000L).toInt, ContextExtension(Map(0.toByte -> LongConstant(1L))), Seq(adminSec)), "DAO stealing earned tokens during clawback")

      //    FAIR CLAWBACK: Pays exact 25,000 earned tokens to beneficiary (OUTPUTS(0), R4 == SELF.id) & reclaims 50,000 unvested!
      val benefEarnedOut = new ErgoBoxCandidate(1_000_000L, benefTree, (startH + 20_000L).toInt, Colls.fromItems(tok(ProjectTok, 25_000L)), Map(R4 -> ByteArrayConstant(vBox1.id)))
      val daoUnvestedOut = new ErgoBoxCandidate(1_000_000L, adminTree, (startH + 20_000L).toInt, Colls.fromItems(tok(ProjectTok, 50_000L)))
      val (okClaw, costClaw, _) = verifySpend(vBox1, IndexedSeq(benefEarnedOut, daoUnvestedOut), (startH + 20_000L).toInt, ContextExtension(Map(0.toByte -> LongConstant(1L))), Seq(adminSec)).get
      okClaw shouldBe true
      println(f"[VestingVault Fair DAO Clawback]    Earned=25k->User | Unvested=50k->DAO | BlockCost=$costClaw%4d (${costClaw / 10000.0}%.2f%% of 1M)")
    }

  // =================================================================================================
  // SUITE 2: MilestoneGrantEscrow — 2-of-3 Committee Tranche Unlock + 0-Sig Abandoned Recovery
  // =================================================================================================
  "MilestoneGrantEscrow (2-of-3 Committee Tranche Grants)" should
    "release Milestone #1 on 2-of-3 approval + 32B deliverable hash, block 1-of-3 approval, and allow 0-sig DAO recovery after deadline" in {
      println("\n=== 2. MILESTONE GRANT ESCROW (2-of-3 Committee + 0-Sig Abandoned Recovery) ===")
      val (tree, bytes) = TokenVestingContracts.compileV6(TokenVestingContracts.MilestoneGrantEscrowScript)
      bytes.length should be < 4096

      val rev1       = DLogProverInput.random()
      val rev2       = DLogProverInput.random()
      val rev3       = DLogProverInput.random()
      val ring       = Seq(rev1.publicImage.value, rev2.publicImage.value, rev3.publicImage.value)
      val granteeTr  = p2pkTree(DLogProverInput.random())
      val granteeH   = Blake2b256.hash(granteeTr.bytes)
      val daoTr      = p2pkTree(DLogProverInput.random())
      val daoH       = Blake2b256.hash(daoTr.bytes)

      val h0         = 3_400_000
      val deadlineH  = h0 + 20_000L
      val trancheErg = 20L * OneErg
      val maxRefFee  = 2_000_000L

      val gBox0 = new ErgoBox(
        60L * OneErg, tree, Colls.emptyColl,
        Map(
          R4 -> ByteArrayConstant(granteeH),
          R5 -> geColl(ring),
          R6 -> ByteArrayConstant(daoH),
          R7 -> LongArrayConstant(Array(3L, 0L, trancheErg, deadlineH, 2L, maxRefFee))
        ),
        DummyTxId, 0.toShort, h0
      )

      // 1) 2-of-3 Committee approves Milestone #1 with 32B deliverable hash -> 20 ERG to grantee!
      val delivHash = Blake2b256.hash("MILESTONE_1_PR_MERGED_COMMIT_SHA256".getBytes("UTF-8"))
      val gSucc1 = new ErgoBoxCandidate(
        40L * OneErg, tree, h0 + 100, Colls.emptyColl,
        Map(R4 -> ByteArrayConstant(granteeH), R5 -> geColl(ring), R6 -> ByteArrayConstant(daoH), R7 -> LongArrayConstant(Array(3L, 1L, trancheErg, deadlineH, 2L, maxRefFee)))
      )
      val gPay1 = new ErgoBoxCandidate(
        trancheErg, granteeTr, h0 + 100, Colls.emptyColl,
        Map(R4 -> ByteArrayConstant(gBox0.id), R5 -> ByteArrayConstant(delivHash))
      )
      val extRel = ContextExtension(Map(0.toByte -> LongConstant(0L)))
      val (okRel, costRel, _) = verifySpend(gBox0, IndexedSeq(gSucc1, gPay1), h0 + 100, extRel, Seq(rev1, rev3)).get
      okRel shouldBe true
      println(f"[MilestoneGrant 2-of-3 Release #1]  ErgoTree=${bytes.length}%4d B | BlockCost=$costRel%4d (${costRel / 10000.0}%.2f%% of 1M)")

      // NEGATIVE 1: Only 1-of-3 reviewer attempts release -> REJECTED!
      assertRejected(verifySpend(gBox0, IndexedSeq(gSucc1, gPay1), h0 + 100, extRel, Seq(rev1)), "Only 1-of-3 reviewer approval")

      // 2) After deadlineH, permissionless 0-sig DAO recovery reclaims remaining 40 ERG!
      val gBox1 = gSucc1.toBox(DummyTxId, 0.toShort)
      val daoRefOut = new ErgoBoxCandidate(40L * OneErg - maxRefFee, daoTr, deadlineH.toInt, Colls.emptyColl, Map(R4 -> ByteArrayConstant(gBox1.id)))
      val (okRef, costRef, pfRef) = verifySpend(gBox1, IndexedSeq(daoRefOut), deadlineH.toInt).get
      okRef shouldBe true
      pfRef shouldBe 0
      println(f"[MilestoneGrant 0-Sig DAO Recovery] Proof=${pfRef}%2d B | BlockCost=$costRef%4d (${costRef / 10000.0}%.2f%% of 1M)")
    }
}
