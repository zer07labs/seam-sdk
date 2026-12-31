package com.zer07labs.seam

import com.google.gson.Gson
import com.google.gson.Strictness
import com.google.gson.stream.JsonReader
import com.google.gson.stream.JsonToken
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.StringReader
import java.nio.charset.CharacterCodingException
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Arrays
import java.util.Base64
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer

/**
 * Client-side crypto for the Seam Kotlin SDK — stock primitives (Ed25519 via Bouncy Castle + SHA-256),
 * no AITP binding. Mirrors the Python/Go/Java/TS reference byte-for-byte; pinned by
 * `conformance/vectors.json`. The admission proof-of-possession is Ed25519 over SHA-256 of a documented,
 * domain-separated canonical byte layout; the seed never leaves the client.
 */
data class Descriptor(val type: String, val subject: String, val proof: String, val publicKey: String)

data class Presentation(
    val senderAid: String,
    val descriptor: Descriptor,
    val messageId: String,
    val timestamp: Long,
    val popNonce: String,
)

/**
 * A sealed voter verification record (seam-runtime #1687, `voter-verification.v1.md`): the voter's own
 * proof of possession plus where it was cast and when the runtime accepted it. [method] is `pop` or
 * `cp_signed` (never the proto enum name); [contentDigest] is the 32 raw bytes of
 * `seam-vote-content-v1`; [signerCertificate] is empty for `pop`.
 */
data class VoterVerification(
    val method: String,
    val principal: String,
    val contentDigest: ByteArray,
    val issuedAtMs: ULong,
    val expiresAtMs: ULong,
    val signature: ByteArray,
    val signerCertificate: ByteArray = ByteArray(0),
    val tenant: String,
    val namespace: String,
    val sessionId: String,
    val openedAtMillis: ULong,
    val issuer: String,
    val audience: String,
    val acceptedAtMs: ULong,
)

/**
 * One entry of a commitment's sealed explanation, framed by [SeamCrypto.explanationDigest]. [kind] is
 * the lowercase word `vote`, `evaluation`, `objection` or `ballot` (exactly; never the proto enum
 * name). [confidence] and [rationaleRef] are `null` when absent — an absent confidence and a stated
 * `0.0` are different bytes, which is the point of the digest. [voterVerification] is `null` when
 * absent (evaluations); the runtime seals one on every vote, ballot and objection (#1687).
 */
data class ExplanationEntry(
    val kind: String,
    val participant: String,
    val proposalId: String,
    val value: String,
    val reason: String,
    val confidence: Double? = null,
    val rationaleRef: String? = null,
    val voterVerification: VoterVerification? = null,
)

/**
 * The commitment fields `seam-commitment-digest:v5` binds. [committer] is the verified AID that
 * committed (empty when absent). [selectionDigest] (field 9) and [certificateDigest] (field 10) are
 * `null` when absent — every record runtime 0.88.0 seals — and exactly 32 bytes when present.
 * [governingDocSha256] (field 11, #1711) is the SHA-256 of the tenant governing document the decision
 * was sealed under (`Commitment.governing_doc_sha256` on the wire): `null` for an ungoverned decision,
 * else exactly 32 bytes.
 * [supersedes] is `null` when ABSENT, which v5 frames as `0x00` — a
 * different digest from a present empty string (`0x01 ‖ F("")`). Field 8 (the explanation digest) is resolved from [explanation] and
 * [explanationDigest] (32 raw bytes) — see [SeamCrypto.verifyTct].
 * [selection] is the sealed option-selection block (`Commitment.selection`, runtime 0.90.0), `null`
 * when the commitment carries none (the default, and today's behaviour). Given, field 9 is framed from
 * this verifier's own [SeamCrypto.selectionDigest] over it (a [selectionDigest] given beside it must
 * agree), and [SeamCrypto.verifyTct] additionally recomputes the winner (selection-rule.v1 §5 steps 6-9).
 * [trailers] (Flows W2) is the raw `0x05` (Gate block) and `0x06` (governing document) trailer bytes the
 * sealed commitment appends, in order and nothing else; `null` when not given. [SeamCrypto.verifyTct]
 * derives fields 10-12 from them under the version the TCT's statement selects
 * ([SeamCrypto.decodeCommitmentTrailers]); with `null` a v5 verification is exactly what it was before.
 */
data class Commitment(
    val id: String,
    val action: String,
    val authority: String,
    val supersedes: String?,
    val authMethod: String,
    val trustBasis: String,
    val committer: String = "",
    val explanation: List<ExplanationEntry>? = null,
    val explanationDigest: ByteArray? = null,
    val selectionDigest: ByteArray? = null,
    val certificateDigest: ByteArray? = null,
    val governingDocSha256: ByteArray? = null,
    val selection: SelectionBlock? = null,
    val trailers: ByteArray? = null,
    /**
     * The served projection (#420): `seam.api.v1.Commitment` carries no raw trailers, only `gate = 13`
     * (`GateRecord.body`, the exact `0x05` body) beside [governingDocSha256] and `env = 14`. With
     * `trailers == null`, [SeamCrypto.verifyTct] under v6 rebuilds the trailer run from [gateBody],
     * [governingDocSha256] and [env] ([SeamCrypto.servedCommitmentTrailers]) and decodes it under every
     * v6 rule; v5 refuses either. Setting either beside [trailers] is refused.
     */
    val gateBody: ByteArray? = null,
    val env: String? = null,
    /**
     * `gate_v2 = 15` of a served v7 record: the exact Gate body v2 or v3 bytes. v7 needs it and [env] both,
     * and refuses [gateBody] and [trailers]; v5 and v6 refuse it. A v8 record may have none.
     */
    val gateV2: ByteArray? = null,
    /** `items` of a served v8 record; `null` says the record has none. Every older version refuses it. */
    val items: SealedItems.Field? = null,
    /** `requester` of a served v8 record; `null` says the record names none. Every older version refuses it. */
    val requester: SealedRequester.Field? = null,
)

/** One weight override of a [SelectionBlock]. */
data class SelectionWeight(val participant: String, val weight: UInt)

/** One sealed context pair of a [SelectionBlock]; [contentHash] is `""` when the binding carries none. */
data class SelectionContext(val ctxRef: String, val contentHash: String)

/**
 * The sealed `seam.selection.weighted_plurality` block (runtime 0.90.0, seam-runtime
 * `docs/specs/selection-rule.v1.md` §4.2), field for field in `body` order; the generated
 * `SelectionRecord` (`Commitment.selection = 12`) maps onto it one to one. [weights] are strictly
 * ascending by participant UTF-8 bytes, [rulesDigest] is the 32-byte bound `policy_rules_digest`, and
 * [winnerProposalId] is never empty. Field 9 of `seam-commitment-digest:v5` is
 * `SeamCrypto.selectionDigest(block)`: pass it as [Commitment.selectionDigest].
 *
 * [statementDigest] makes it a block of layout 2: the 32-byte [SeamCrypto.voteStatementDigest] of the case
 * and the unit that the votes were given for. `null` is layout 1; there with another length, empty too, is
 * refused.
 */
data class SelectionBlock(
    val rule: String,
    val ruleVersion: UInt,
    val defaultWeight: UInt,
    val weights: List<SelectionWeight>,
    val tie: String,
    val abstention: String,
    val minBallots: UInt,
    val policyVersion: String,
    val rulesDigest: ByteArray,
    val participants: List<String>,
    val onBehalfOf: List<String>,
    val context: List<SelectionContext>,
    val winnerProposalId: String,
    val statementDigest: ByteArray? = null,
)

/** One proposal's score in a [SelectionDecision], in sealed proposal order. */
data class SelectionScore(val proposalId: String, val score: Long)

/**
 * The outcome of [SeamCrypto.decide]: [result] is `winner` (with [winnerProposalId] and [option]),
 * `no_winner` (with [reason]: `below_min_ballots`, `no_positive_score` or `tie`) or `malformed` (with
 * [reason] and [at], the entry index, `null` for a record-level check). [scores] list every proposal
 * in sealed order and [ballots] counts distinct voters; both are empty / 0 for `malformed`.
 */
data class SelectionDecision(
    val result: String,
    val winnerProposalId: String? = null,
    val option: String? = null,
    val reason: String? = null,
    val at: Int? = null,
    val scores: List<SelectionScore> = emptyList(),
    val ballots: Int = 0,
)

/**
 * The outcome of [SeamCrypto.verifySelection]. [result] is `verified` or one of the spec's verifier
 * result names (`selection_malformed`, `selection_no_winner_sealed`, `selection_winner_mismatch`,
 * `selection_action_mismatch`, `selection_vote_unverified`, `selection_content_link_mismatch`,
 * `selection_principal_not_one_to_one`). [at] is the entry index where the check failed, when the
 * spec names one; [reason] is [SeamCrypto.decide]'s reason for a malformed or no-winner record;
 * [recomputed] is the winner this verifier computed when it disagrees with the sealed one.
 */
data class SelectionResult(
    val result: String,
    val winnerProposalId: String? = null,
    val votesLinked: Int = 0,
    val at: Int? = null,
    val reason: String? = null,
    val recomputed: String? = null,
) {
    val ok: Boolean get() = result == "verified"
}

/**
 * `AuthorizeRequest.decision` as call_sig v4 signs it. [outcome] is signed as its UTF-8 bytes; [data]
 * never is, only its raw 32-byte SHA-256. Validity (outcome 1–64 bytes of `[a-z0-9_.-]`, data at most
 * 65536 bytes) is the runtime's ingress check, not the framing's.
 */
class CallSigDecision(val outcome: String, val data: ByteArray = ByteArray(0))

/**
 * The inputs [SeamCrypto.callSigV4Payload] frames. Every string is signed as its UTF-8 bytes; an
 * absent optional field is the empty string (the default), signed verbatim rather than skipped.
 * [ticket] is the admission ticket's RAW bytes. [subjects] are signed in the order given — never
 * deduped, never sorted. [features] are (key, value) pairs in any order; they are signed sorted by
 * (key bytes, value bytes). [decision] is PRESENT when non-null, whatever its outcome: never infer
 * presence from an empty outcome.
 *
 * The core fields carry no defaults on purpose, as in Python: a forgotten `toolName`/`agentId` should
 * fail to compile, not produce a signature the runtime rejects.
 */
data class CallSigV4Fields(
    val ticket: ByteArray,
    val toolInputDigest: String,
    val toolName: String,
    val agentId: String,
    val subjects: List<String> = emptyList(),
    val clientRequestId: String = "",
    val sessionId: String = "",
    val features: List<Pair<String, String>> = emptyList(),
    val decision: CallSigDecision? = null,
)

object SeamCrypto {
    /**
     * Domain tag of the `Authorize` per-call proof-of-possession, v4 (#2076, runtime R5a). v4 replaces
     * v3 outright, with no v3 path kept (owner rule, 2026-11-28: no compatibility): it is the v3 body
     * under its own tag WITHOUT v3's retired `subject` slot, followed by two frames binding the recorded
     * decision. The distinct tag means a v3 signature can NEVER verify as v4 and the reverse. Spec:
     * seam-runtime `docs/specs/authorize.v1.md`, "call_sig v4"; reference builder
     * `seam_api::call_sig::call_sig_payload_v4`. Bump it only in lockstep with the runtime.
     */
    const val CALL_SIG_V4_CONTEXT = "seam-authorize-call-v4"

    private val PROOF_DOMAIN = "aitp-pinned-key-v1".toByteArray(Charsets.UTF_8) + byteArrayOf(0)
    private val gson = Gson()

    internal fun b64urlNoPad(b: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(b)

    private fun b64urlDecode(s: String): ByteArray {
        val pad = (4 - s.length % 4) % 4
        return Base64.getUrlDecoder().decode(s + "=".repeat(pad))
    }

    internal fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)

    private fun ed25519Pub(seed: ByteArray): ByteArray =
        Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().encoded

    private fun ed25519Sign(seed: ByteArray, msg: ByteArray): ByteArray {
        val signer = Ed25519Signer()
        signer.init(true, Ed25519PrivateKeyParameters(seed, 0))
        signer.update(msg, 0, msg.size)
        return signer.generateSignature()
    }

    /** The agent's `aid:pubkey:ed25519:` identity for a 32-byte Ed25519 public key. */
    fun aidFromPubkey(pub: ByteArray): String = "aid:pubkey:ed25519:" + b64urlNoPad(pub)

    private fun aidToPubkey(aid: String): ByteArray {
        for (p in listOf("aid:pubkey:ed25519:", "aid:pubkey:")) {
            if (aid.startsWith(p)) return b64urlDecode(aid.substring(p.length))
        }
        throw IllegalArgumentException("unsupported AID form: $aid")
    }

    /** Domain tag of the PoP admission `message_id`: `derivedUuid(tag, nonce_ascii)`. */
    const val POP_MESSAGE_ID_TAG = "seam-pop-mid-v1"

    /**
     * Deterministic, v4-shaped UUID: the first 16 bytes of `SHA-256(tag ‖ 0x00 ‖ input)` with the
     * version nibble set to 4 and the variant bits to `10`, lowercase and hyphenated. The `0x00`
     * separates tag from input, so no (tag, input) pair collides with another by shifting bytes
     * across the boundary. Pinned by `derived_uuid` in `conformance/vectors.json`.
     */
    fun derivedUuid(tag: String, input: ByteArray): String {
        val h = sha256(tag.toByteArray(Charsets.UTF_8) + byteArrayOf(0) + input)
        h[6] = ((h[6].toInt() and 0x0f) or 0x40).toByte()
        h[8] = ((h[8].toInt() and 0x3f) or 0x80).toByte()
        val sb = StringBuilder(36)
        for (i in 0 until 16) {
            if (i == 4 || i == 6 || i == 8 || i == 10) sb.append('-')
            sb.append("%02x".format(h[i].toInt() and 0xff))
        }
        return sb.toString()
    }

    /** Domain tag of the commitment TCT `jti` derivation (AITP registry `seam-tct-jti-v1`). */
    const val TCT_JTI_TAG = "seam-tct-jti-v1"

    /**
     * The TCT `jti` the seal path mints (seam-runtime `deterministic_jti`):
     * `derivedUuid("seam-tct-jti-v1", be32(len decisionId) ‖ decisionId ‖ be64(sealedAtMs))`. [decisionId] is
     * the sealed record's id (`DecisionRecord.decision_id`, UTF-8), never `Commitment.id`; [sealedAtMs] its
     * `sealed_at` in ms. Pinned by `conformance/tct_sealed_at_vector.json` (`jti_kat`).
     */
    fun tctJti(decisionId: String, sealedAtMs: Long): String {
        val id = decisionId.toByteArray(Charsets.UTF_8)
        val b = java.nio.ByteBuffer.allocate(4 + id.size + 8)
        b.putInt(id.size).put(id).putLong(sealedAtMs)
        return derivedUuid(TCT_JTI_TAG, b.array())
    }

    /** The admission `message_id`: `derivedUuid("seam-pop-mid-v1", nonce_ascii)`. */
    fun popMessageId(popNonce: String): String =
        derivedUuid(POP_MESSAGE_ID_TAG, popNonce.toByteArray(Charsets.US_ASCII))

    /** Build the pinned-key admission presentation the Seam server verifies. */
    fun buildPresentation(agentSeed: ByteArray, receiverAid: String, popNonce: String, nowMs: Long): Presentation {
        val pub = ed25519Pub(agentSeed)
        val senderAid = aidFromPubkey(pub)
        val mid = popMessageId(popNonce)
        val timestamp = nowMs / 1000

        val buf = ByteArrayOutputStream()
        buf.writeBytes(PROOF_DOMAIN)
        buf.writeBytes(senderAid.toByteArray(Charsets.UTF_8)); buf.write(0)
        buf.writeBytes(receiverAid.toByteArray(Charsets.UTF_8)); buf.write(0)
        buf.writeBytes(mid.toByteArray(Charsets.UTF_8)); buf.write(0)
        buf.writeBytes(timestamp.toString().toByteArray(Charsets.US_ASCII)); buf.write(0)
        buf.writeBytes(b64urlDecode(popNonce))

        val proof = ed25519Sign(agentSeed, sha256(buf.toByteArray()))
        return Presentation(
            senderAid,
            Descriptor("pinned_key", senderAid, b64urlNoPad(proof), b64urlNoPad(pub)),
            mid,
            timestamp,
            popNonce,
        )
    }

    /**
     * The `kind` words the explanation digest frames — lowercase ASCII, exactly; never the proto enum name.
     * `"proposal"` (runtime 0.90.0, option selection) is one accepted option of a selection session; it
     * never carries a voter record. `"person_decision"` (person-decision.v1, `ExplanationKind` 6) always does.
     */
    val EXPLANATION_KINDS: List<String> =
        listOf("vote", "evaluation", "objection", "ballot", "proposal", PersonDecision.KIND)

    /** Domain tag of the option-selection block digest v5 field 9 binds. */
    const val SELECTION_DIGEST_DOMAIN = "seam-selection-digest:v1"

    /** The same for a block of layout 2, which also carries the statement digest of its votes. */
    const val SELECTION_DIGEST_V2_DOMAIN = "seam-selection-digest:v2"

    /**
     * The canonical selection block `body` (selection-rule.v1 §4.2), framed only with `F(x) =
     * be64(len) ‖ x` and `U(n) = be64(n)`. The winner is recomputed by [decide] and checked by
     * [verifySelection] (selection-rule.v1 §3, §5 steps 6-9), which [verifyTct] runs whenever the
     * commitment carries a [Commitment.selection] block.
     *
     * @throws IllegalArgumentException for a block the runtime could not have sealed: weights not
     *   strictly ascending by participant UTF-8 bytes (duplicates included), a rules digest that is not
     *   32 bytes, or an empty winner — refused rather than hashed.
     */
    fun selectionBody(b: SelectionBlock): ByteArray {
        val keys = b.weights.map { it.participant.toByteArray(Charsets.UTF_8) }
        for (i in 1 until keys.size) {
            require(Arrays.compareUnsigned(keys[i - 1], keys[i]) < 0) {
                "selection weights are not strictly ascending by participant (weights_not_canonical)"
            }
        }
        require(b.rulesDigest.size == 32) { "selection rules_digest must be 32 bytes, got ${b.rulesDigest.size}" }
        require(b.winnerProposalId.isNotEmpty()) { "selection winner_proposal_id is empty (empty_winner)" }
        fun utf8(s: String) = s.toByteArray(Charsets.UTF_8)
        val out = ByteArrayOutputStream()
        out.frame(utf8(b.rule))
        out.writeBytes(be64(b.ruleVersion.toLong()))
        out.writeBytes(be64(b.defaultWeight.toLong()))
        out.writeBytes(be64(b.weights.size.toLong()))
        b.weights.forEachIndexed { i, w ->
            out.frame(keys[i])
            out.writeBytes(be64(w.weight.toLong()))
        }
        out.frame(utf8(b.tie))
        out.frame(utf8(b.abstention))
        out.writeBytes(be64(b.minBallots.toLong()))
        out.frame(utf8(b.policyVersion))
        out.frame(b.rulesDigest)
        out.writeBytes(be64(b.participants.size.toLong()))
        b.participants.forEach { out.frame(utf8(it)) }
        out.writeBytes(be64(b.onBehalfOf.size.toLong()))
        b.onBehalfOf.forEach { out.frame(utf8(it)) }
        out.writeBytes(be64(b.context.size.toLong()))
        b.context.forEach {
            out.frame(utf8(it.ctxRef))
            out.frame(utf8(it.contentHash))
        }
        out.frame(utf8(b.winnerProposalId))
        return out.toByteArray()
    }

    /** The one rule word v1 knows (selection-rule.v1 §2). */
    const val SELECTION_RULE = "seam.selection.weighted_plurality"
    const val SELECTION_RULE_VERSION: UInt = 1u
    const val SELECTION_TIE = "no_winner"
    const val SELECTION_ABSTENTION = "excluded_counts_for_quorum"

    /** The `mode` a selection vote's content digest frames. */
    const val SELECTION_MODE = "macp.mode.decision.v1"

    /** The vote values a selection `vote` entry may carry. */
    val VOTE_VALUES: List<String> = listOf("APPROVE", "REJECT", "ABSTAIN")

    private fun recordMalformed(b: SelectionBlock): String? {
        if (b.rule != SELECTION_RULE) return "unknown_rule"
        if (b.ruleVersion != SELECTION_RULE_VERSION) return "unknown_rule_version"
        if (b.tie != SELECTION_TIE) return "unknown_tie"
        if (b.abstention != SELECTION_ABSTENTION) return "unknown_abstention"
        val keys = b.weights.map { it.participant.toByteArray(Charsets.UTF_8) }
        for (i in 1 until keys.size) {
            if (Arrays.compareUnsigned(keys[i - 1], keys[i]) >= 0) return "weights_not_canonical"
        }
        if (b.defaultWeight == 0u && b.weights.all { it.weight == 0u }) return "zero_electorate"
        if (b.minBallots == 0u) return "min_ballots_zero"
        if (b.participants.isEmpty()) return "no_participants"
        if (b.participants.toSet().size != b.participants.size) return "duplicate_participant"
        return null
    }

    private fun utf8Key(s: String): ByteBuffer = ByteBuffer.wrap(s.toByteArray(Charsets.UTF_8))

    /**
     * `decide(record, entries)` (selection-rule.v1 §3): a pure function of the selection block (its
     * [SelectionBlock.winnerProposalId] is ignored) and the sealed explanation entries, in sealed order.
     * [SelectionDecision.at] is the entry index of a malformed entry, `null` for a record-level check.
     * Options compare by UTF-8 bytes, never normalised. Twin of Python `decide`.
     */
    fun decide(block: SelectionBlock, entries: List<ExplanationEntry>): SelectionDecision {
        recordMalformed(block)?.let { return SelectionDecision("malformed", reason = it) }
        val weights = block.weights.associate { it.participant to it.weight }
        val participants = block.participants.toSet()
        val proposals = LinkedHashMap<String, String>()
        val options = HashSet<ByteBuffer>()
        val voted = HashSet<Pair<String, String>>()
        val approvers = HashSet<String>()
        val voters = LinkedHashSet<String>()
        val approvals = ArrayList<Pair<String, String>>()
        var seenVote = false
        entries.forEachIndexed { i, e ->
            fun mal(reason: String) = SelectionDecision("malformed", reason = reason, at = i)
            when (e.kind) {
                "proposal" -> {
                    if (seenVote) return mal("proposal_after_vote")
                    if (e.voterVerification != null) return mal("proposal_has_voter_record")
                    if (e.reason != "" || e.confidence != null || e.rationaleRef != null) {
                        return mal("proposal_has_extra_fields")
                    }
                    if (e.proposalId == "") return mal("empty_proposal_id")
                    if (e.value == "") return mal("empty_option")
                    if (e.proposalId in proposals) return mal("duplicate_proposal_id")
                    if (!options.add(utf8Key(e.value))) return mal("duplicate_option")
                    proposals[e.proposalId] = e.value
                }
                "vote" -> {
                    seenVote = true
                    val who = e.participant
                    val pid = e.proposalId
                    if (pid !in proposals) return mal("vote_unknown_proposal")
                    if (e.value !in VOTE_VALUES) return mal("vote_bad_value")
                    if (who !in participants) return mal("vote_not_participant")
                    if ((who to pid) in voted) return mal("duplicate_vote")
                    if (e.value == "APPROVE") {
                        if (!approvers.add(who)) return mal("double_approve")
                        approvals.add(who to pid)
                    }
                    voted.add(who to pid)
                    voters.add(who)
                }
                "evaluation", "objection" -> Unit // sealed, never scored (v1 admits no objection veto)
                "ballot" -> return mal("ballot_in_selection")
                else -> return mal("unknown_kind")
            }
        }
        if (proposals.isEmpty()) return SelectionDecision("malformed", reason = "no_proposals")
        val scores = LinkedHashMap<String, Long>()
        proposals.keys.forEach { scores[it] = 0L }
        for ((who, pid) in approvals) scores[pid] = scores.getValue(pid) + (weights[who] ?: block.defaultWeight).toLong()
        val tally = scores.map { (p, sc) -> SelectionScore(p, sc) }
        val ballots = voters.size
        val top = scores.values.max()
        val leaders = scores.filterValues { it == top }.keys.toList()
        if (ballots.toLong() < block.minBallots.toLong()) {
            return SelectionDecision("no_winner", reason = "below_min_ballots", scores = tally, ballots = ballots)
        }
        if (top == 0L) return SelectionDecision("no_winner", reason = "no_positive_score", scores = tally, ballots = ballots)
        if (leaders.size > 1) return SelectionDecision("no_winner", reason = "tie", scores = tally, ballots = ballots)
        return SelectionDecision(
            "winner",
            winnerProposalId = leaders[0],
            option = proposals.getValue(leaders[0]),
            scores = tally,
            ballots = ballots,
        )
    }

    /**
     * selection-rule.v1 §5 steps 6-9 over a selection block, the sealed entries and `Commitment.action`.
     * Step 6 recomputes the winner ([decide]) and checks it is the sealed one; step 7 checks the
     * winner's sealed option is [action] byte for byte; step 8 re-derives every vote's
     * content digest ([SELECTION_MODE]) from sealed inputs alone and checks it is the one the voter signed
     * (the record's `contentDigest`): version 2 over the block's `statementDigest` when it has one, else
     * version 1, and never the other; step 9 checks participant ↔ principal is
     * one-to-one across the votes. It does not re-check signatures or the TCT: signatures are
     * [verifyCommitmentVoters]'s, the TCT [verifyTct]'s (which calls this when the commitment carries a
     * block). Never throws for a malformed block or entries: they are a non-`verified` result. Twin of
     * Python `verify_selection`.
     */
    fun verifySelection(block: SelectionBlock, entries: List<ExplanationEntry>, action: String): SelectionResult {
        val d = decide(block, entries)
        if (d.result == "malformed") return SelectionResult("selection_malformed", reason = d.reason, at = d.at)
        if (d.result == "no_winner") return SelectionResult("selection_no_winner_sealed", reason = d.reason)
        if (d.winnerProposalId != block.winnerProposalId) {
            return SelectionResult("selection_winner_mismatch", recomputed = d.winnerProposalId)
        }
        if (!d.option!!.toByteArray(Charsets.UTF_8).contentEquals(action.toByteArray(Charsets.UTF_8))) {
            return SelectionResult("selection_action_mismatch")
        }
        val proposals = entries.filter { it.kind == "proposal" }.associate { it.proposalId to it.value }
        // A sealed block always carries a 32-byte rules digest (selectionBody refuses any other).
        if (block.rulesDigest.size != 32) return SelectionResult("selection_malformed", reason = "rules_digest_not_32")
        statementMalformed(block.statementDigest)?.let { return SelectionResult("selection_malformed", reason = it) }
        val policy = VotePolicyRef(block.policyVersion, block.rulesDigest)
        val context = block.context.map { VoteContext(it.ctxRef, it.contentHash) }
        var linked = 0
        entries.forEachIndexed { i, e ->
            if (e.kind != "vote") return@forEachIndexed
            val vv = e.voterVerification ?: return SelectionResult("selection_vote_unverified", at = i)
            val want = voteContent(
                SELECTION_MODE,
                e.proposalId,
                proposals.getValue(e.proposalId),
                block.participants,
                block.onBehalfOf,
                context,
                emptyList(),
                policy,
                block.statementDigest,
            )
            if (!vv.contentDigest.contentEquals(want)) return SelectionResult("selection_content_link_mismatch", at = i)
            linked++
        }
        val byParticipant = HashMap<String, String>()
        val byKey = HashMap<String, String>()
        entries.forEachIndexed { i, e ->
            if (e.kind != "vote") return@forEachIndexed
            val p = e.participant
            val a = e.voterVerification!!.principal
            if (byParticipant.getOrPut(p) { a } != a || byKey.getOrPut(canonicalAid(a)) { p } != p) {
                return SelectionResult("selection_principal_not_one_to_one", at = i)
            }
        }
        return SelectionResult("verified", winnerProposalId = d.winnerProposalId, votesLinked = linked)
    }

    /**
     * `SHA-256(F("seam-selection-digest:v1") ‖ body)`: the 32 bytes v5 field 9 binds for a block of layout 1.
     * The overload takes a block of either layout.
     */
    fun selectionDigest(body: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.frame(SELECTION_DIGEST_DOMAIN.toByteArray(Charsets.UTF_8))
        out.writeBytes(body)
        return sha256(out.toByteArray())
    }

    /**
     * The 32 bytes v5 field 9 binds for a selection block. Without a `statementDigest` it has layout 1; with
     * one it has layout 2: `SHA-256(F("seam-selection-digest:v2") ‖ body ‖ F(statementDigest))`.
     *
     * @throws IllegalArgumentException for a block [selectionBody] refuses, a statement digest that is not 32
     *   bytes, and the one over "no case, no unit": such a session has layout 1.
     */
    fun selectionDigest(b: SelectionBlock): ByteArray {
        val body = selectionBody(b)
        val statement = b.statementDigest ?: return selectionDigest(body)
        val bad = statementMalformed(statement)
        require(bad == null) { "selection statement_digest cannot be sealed ($bad)" }
        val out = ByteArrayOutputStream()
        out.frame(SELECTION_DIGEST_V2_DOMAIN.toByteArray(Charsets.UTF_8))
        out.writeBytes(body)
        out.frame(statement)
        return sha256(out.toByteArray())
    }

    /** `null` for no statement digest or a good one, else the reason word. */
    private fun statementMalformed(statement: ByteArray?): String? {
        if (statement == null) return null
        if (statement.size != 32) return "statement_digest_not_32"
        val nothing = ByteArrayOutputStream()
        nothing.frameLE(VOTE_STATEMENT_V1_DOMAIN.toByteArray(Charsets.UTF_8))
        nothing.writeBytes(ByteArray(2))
        return if (statement.contentEquals(sha256(nothing.toByteArray()))) "statement_of_nothing" else null
    }

    private fun be64(n: Long): ByteArray = ByteBuffer.allocate(8).putLong(n).array()

    /** `F(x) = be64(len(x)) ‖ x`. */
    private fun ByteArrayOutputStream.frame(b: ByteArray) {
        writeBytes(be64(b.size.toLong()))
        writeBytes(b)
    }

    /** The voter-verification `method` words the explanation digest frames — lowercase, exactly. */
    val VOTER_VERIFICATION_METHODS: List<String> = listOf("pop", "cp_signed")

    /** Domain tag of the explanation digest. */
    const val EXPLANATION_DIGEST_DOMAIN = "seam-explanation-digest:v2"

    /**
     * `seam-explanation-digest:v2` over a sealed explanation, in sealed order (32 raw bytes):
     * `SHA-256(F("seam-explanation-digest:v2") ‖ be64(count) ‖ Σ ENTRY)`, with
     * `ENTRY = F(kind) ‖ F(participant) ‖ F(proposal_id) ‖ F(value) ‖ F(reason) ‖ CONF ‖ REF ‖ VV`,
     * `CONF = 0x00 | 0x01 ‖ be64(IEEE-754 bits)`, `REF = 0x00 | 0x01 ‖ F(rationale_ref)`,
     * `VV = 0x00 | 0x01 ‖ F(method) ‖ F(principal) ‖ F(content_digest) ‖ be64(issued_at_ms) ‖
     * be64(expires_at_ms) ‖ F(signature) ‖ F(signer_certificate) ‖ F(tenant) ‖ F(namespace) ‖
     * F(session_id) ‖ be64(opened_at_millis) ‖ F(issuer) ‖ F(audience) ‖ be64(accepted_at_ms)`. Never
     * sorts, never de-duplicates.
     *
     * Throws [IllegalArgumentException] on an unknown kind, a non-canonical confidence (NaN, ±inf,
     * outside `[0.0, 1.0]`, or `-0.0`), an unknown voter-verification method, or a content digest that
     * is not 32 bytes, rather than hashing it. Normative:
     * `seam-runtime/docs/specs/seam-commitment-digest.v4.md`.
     */
    fun explanationDigest(entries: List<ExplanationEntry>): ByteArray {
        val out = ByteArrayOutputStream()
        out.frame(EXPLANATION_DIGEST_DOMAIN.toByteArray(Charsets.UTF_8))
        out.writeBytes(be64(entries.size.toLong()))
        for (e in entries) {
            require(e.kind in EXPLANATION_KINDS) { "unknown explanation kind ${e.kind}" }
            out.frame(e.kind.toByteArray(Charsets.UTF_8))
            out.frame(e.participant.toByteArray(Charsets.UTF_8))
            out.frame(e.proposalId.toByteArray(Charsets.UTF_8))
            out.frame(e.value.toByteArray(Charsets.UTF_8))
            out.frame(e.reason.toByteArray(Charsets.UTF_8))
            val conf = e.confidence
            if (conf == null) {
                out.write(0)
            } else {
                val bits = java.lang.Double.doubleToRawLongBits(conf)
                // `bits < 0` is the sign bit: refuses -0.0 (and any negative), which `conf >= 0.0` admits.
                require(conf.isFinite() && conf >= 0.0 && conf <= 1.0 && bits >= 0L) {
                    "non-canonical confidence $conf"
                }
                out.write(1)
                out.writeBytes(be64(bits))
            }
            val ref = e.rationaleRef
            if (ref == null) {
                out.write(0)
            } else {
                out.write(1)
                out.frame(ref.toByteArray(Charsets.UTF_8))
            }
            val v = e.voterVerification
            if (v == null) {
                out.write(0)
            } else {
                require(v.method in VOTER_VERIFICATION_METHODS) {
                    "unknown voter verification method ${v.method}"
                }
                require(v.contentDigest.size == 32) { "voter verification content_digest must be 32 bytes" }
                out.write(1)
                out.frame(v.method.toByteArray(Charsets.UTF_8))
                out.frame(v.principal.toByteArray(Charsets.UTF_8))
                out.frame(v.contentDigest)
                out.writeBytes(be64(v.issuedAtMs.toLong()))
                out.writeBytes(be64(v.expiresAtMs.toLong()))
                out.frame(v.signature)
                out.frame(v.signerCertificate)
                out.frame(v.tenant.toByteArray(Charsets.UTF_8))
                out.frame(v.namespace.toByteArray(Charsets.UTF_8))
                out.frame(v.sessionId.toByteArray(Charsets.UTF_8))
                out.writeBytes(be64(v.openedAtMillis.toLong()))
                out.frame(v.issuer.toByteArray(Charsets.UTF_8))
                out.frame(v.audience.toByteArray(Charsets.UTF_8))
                out.writeBytes(be64(v.acceptedAtMs.toLong()))
            }
        }
        return sha256(out.toByteArray())
    }

    /**
     * The explanation digest a commitment binds as field 8, checked when the entries are present
     * (spec §Verification step 1). With [Commitment.explanation]: recomputed from the entries, and if
     * [Commitment.explanationDigest] is ALSO given the two must agree — otherwise
     * [IllegalArgumentException]. With only the published digest: used as published (verifies *who*
     * and *what*, not *why*). With neither: the digest of the empty explanation.
     */
    internal fun commitmentExplanationDigest(c: Commitment): ByteArray {
        val published = c.explanationDigest
        val entries = c.explanation ?: return published ?: explanationDigest(emptyList())
        val computed = explanationDigest(entries)
        require(published == null || MessageDigest.isEqual(published, computed)) {
            "explanation_digest does not match the explanation entries"
        }
        return computed
    }

    /** Domain tag of the commitment digest. */
    const val COMMITMENT_DIGEST_DOMAIN = "seam-commitment-digest:v5"

    /** The one grant a commitment self-attestation carries. */
    const val ATTESTATION_GRANT = "aitp.attestation"

    /** The `ext` namespace the commitment statement rides under. */
    const val COMMITMENT_EXT_NAMESPACE = "com.zer07labs.seam"

    /** The statement `type` inside [COMMITMENT_EXT_NAMESPACE]. */
    const val COMMITMENT_STATEMENT = "seam:commitment"

    /**
     * `seam-commitment-digest:v5` (hex): SHA-256 over a **length-prefixed** framing of a domain tag
     * plus the commitment fields — each field preceded by its 8-byte big-endian length. Mirrors the
     * runtime byte-for-byte, and mirrors the Go/Java/Python/TypeScript shims. v1-v4 are deleted, not
     * dual-verified. Normative: `seam-runtime/docs/specs/seam-commitment-digest.v5.md`. `supersedes`
     * carries a presence byte — `0x00` when absent (`null`), `0x01 ‖ F(s)` when present. v4 (#1687)
     * binds the v2 explanation digest as field 8 and appends two always-framed slots: field 9 (selection
     * digest) and field 10 (Gate certificate digest), each `0x00` when absent or `0x01 ‖ be64(32) ‖ 32
     * raw bytes`. v5 (#1711) appends field 11, the governing document digest, in the same slot
     * encoding. A present slot that is not 32 bytes throws [IllegalArgumentException].
     *
     * **The length prefixes are not decoration and must never be "simplified" to a separator.** The
     * fields are arbitrary text that may itself contain NUL — UTF-8 permits U+0000, and it survives
     * the JSON/prost decision path — so with a `\u0000` separator the tuples `("a\u0000b","c")` and
     * `("a","b\u0000c")` produce IDENTICAL preimages, and therefore identical digests. That would
     * let one Commitment verify under another's TCT: an attacker who controls a field boundary could
     * shift bytes across it and reuse a signature that was never issued for their artifact.
     * Length-prefixing makes the digest injective over the field tuple regardless of content.
     *
     * The same rationale is recorded in the runtime's `seam-trust-aitp/src/lib.rs`. It is written out
     * here because this comment is the only thing standing between a future maintainer and a
     * "cleanup" that silently breaks artifact binding.
     *
     * Field order is also load-bearing and must match the runtime exactly: domain, id, action,
     * authority, supersedes, auth_method, trust_basis, committer, explanation_digest (the 32 RAW
     * bytes, not hex — see [commitmentExplanationDigest]). Binding `authMethod`/`trustBasis`/
     * `committer` is what makes the artifact attest *who* committed it and *how* they authed, and the
     * explanation digest binds *why*. `ConformanceTest` asserts every one of these is bound.
     */
    internal fun seamCommitmentDigest(c: Commitment): String {
        require(c.selectionDigest == null || c.selectionDigest.size == 32) {
            "selection_digest must be 32 bytes when present"
        }
        require(c.certificateDigest == null || c.certificateDigest.size == 32) {
            "certificate_digest must be 32 bytes when present"
        }
        require(c.governingDocSha256 == null || c.governingDocSha256.size == 32) {
            "governing_doc_sha256 must be 32 bytes when present"
        }
        return hashSlots(
            digestRow(CommitmentVersion.V5),
            DigestInput(
                c,
                commitmentExplanationDigest(c),
                CommitmentDigestFields(selectionOf(c), c.certificateDigest, c.governingDocSha256),
            ),
        )
    }

    // ── The seal key (seam-runtime #2031, deep-cleanup S-4, runtime 0.123.0) ──────────────────
    //
    // Normative: seam-runtime docs/specs/seam-commitment-digest.v6.md §Seal key. The pinned issuer no
    // longer signs commitment TCTs: it certifies a short-lived in-memory seal key, and the TCT is a
    // self-attestation by that key carrying the certificate in a second ext member. Pinned by
    // conformance/seal_key_cert_vector.json. No backward compatibility: an issuer-signed TCT is refused.

    /** The TCT `ext` member that carries the seal-key certificate. */
    const val SEAL_KEY_CERT_EXT_KEY = "com.zer07labs.seam.seal-key-cert"

    /** Domain tag, the certificate's first frame. */
    const val SEAL_KEY_CERT_DOMAIN = "seam.seal-key-cert.v1"

    /** The widest certificate window accepted, `not_after - not_before`: 1 h plus 30 s skew. */
    const val SEAL_KEY_MAX_WINDOW_MS = 3_630_000L

    private const val SEAL_KEY_ISSUER_AID_MAX = 62

    /** A parsed seal-key certificate. [notBeforeMs]/[notAfterMs] are within [0, Long.MAX_VALUE]. */
    class SealKeyCert(val sealPk: ByteArray, val notBeforeMs: Long, val notAfterMs: Long, val issuerAid: String) {
        /** The seal key's untagged `aid:pubkey:` AID: the commitment TCT's `iss == sub == aud`. */
        val sealAid: String get() = "aid:pubkey:" + b64urlNoPad(sealPk)

        /** `notBeforeMs <= iat*1000 <= notAfterMs`, no grace; an overflowing `iat` is outside. */
        fun covers(iatSecs: Long): Boolean {
            val t = try {
                Math.multiplyExact(iatSecs, 1000L)
            } catch (e: ArithmeticException) {
                return false
            }
            return notBeforeMs <= t && t <= notAfterMs
        }
    }

    /** `framed(x)`: `u32le(len) ‖ x` — the runtime's chain framing primitive. */
    private fun framedPut(out: ByteArrayOutputStream, b: ByteArray) {
        out.write(ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(b.size).array())
        out.write(b)
    }

    /**
     * `framed("seam.seal-key-cert.v1") ‖ framed(seal_pk) ‖ le64(not_before_ms) ‖ le64(not_after_ms) ‖
     * framed(issuer_aid)` — the bytes the issuer signs SHA-256 of.
     */
    fun sealKeyCertPreimage(sealPk: ByteArray, notBeforeMs: Long, notAfterMs: Long, issuerAid: String): ByteArray {
        val out = ByteArrayOutputStream()
        framedPut(out, SEAL_KEY_CERT_DOMAIN.toByteArray(Charsets.US_ASCII))
        framedPut(out, sealPk)
        out.write(ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN).putLong(notBeforeMs).putLong(notAfterMs).array())
        framedPut(out, issuerAid.toByteArray(Charsets.UTF_8))
        return out.toByteArray()
    }

    private fun framedGet(b: ByteArray, pos: IntArray): ByteArray? {
        if (b.size - pos[0] < 4) return null
        val len = Integer.toUnsignedLong(ByteBuffer.wrap(b, pos[0], 4).order(ByteOrder.LITTLE_ENDIAN).int)
        if (len > (b.size - pos[0] - 4).toLong()) return null
        val out = b.copyOfRange(pos[0] + 4, pos[0] + 4 + len.toInt())
        pos[0] += 4 + len.toInt()
        return out
    }

    /**
     * Parse a certificate; `null` on a wrong tag, a key that is not 32 bytes, a short read, trailing
     * bytes, an inverted window, a time beyond `Long.MAX_VALUE` ms, a window wider than
     * [SEAL_KEY_MAX_WINDOW_MS], or an issuer AID that is longer than 62 bytes or not UTF-8.
     */
    fun parseSealKeyCert(b: ByteArray): SealKeyCert? {
        val pos = intArrayOf(0)
        val tag = framedGet(b, pos) ?: return null
        if (!tag.contentEquals(SEAL_KEY_CERT_DOMAIN.toByteArray(Charsets.US_ASCII))) return null
        val pk = framedGet(b, pos) ?: return null
        if (pk.size != 32) return null
        if (b.size - pos[0] < 16) return null
        val le = ByteBuffer.wrap(b, pos[0], 16).order(ByteOrder.LITTLE_ENDIAN)
        val nb = le.long
        val na = le.long
        pos[0] += 16
        val aid = framedGet(b, pos) ?: return null
        if (pos[0] != b.size || aid.size > SEAL_KEY_ISSUER_AID_MAX) return null
        // Unsigned u64 in a signed Long: a negative value is > i64::MAX, refused.
        if (nb < 0 || na < 0 || nb > na || na - nb > SEAL_KEY_MAX_WINDOW_MS) return null
        val issuer = try {
            Charsets.UTF_8.newDecoder()
                .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(aid))
                .toString()
        } catch (e: java.nio.charset.CharacterCodingException) {
            return null
        }
        return SealKeyCert(pk, nb, na, issuer)
    }

    /**
     * Verify a certificate under the PINNED issuer AID: it must name exactly that AID, and the issuer's
     * strict Ed25519 signature over `sha256(cert)` must hold. `null` on any failure.
     */
    fun verifySealKeyCert(pinnedIssuerAid: String, cert: ByteArray, sig: ByteArray): SealKeyCert? =
        try {
            val f = parseSealKeyCert(cert)
            if (f == null || pinnedIssuerAid != f.issuerAid) {
                null
            } else {
                val pub = aidToPubkey(pinnedIssuerAid)
                if (pub.size != 32 || sig.size != 64 || !ed25519VerifyStrict(pub, sha256(cert), sig)) null else f
            }
        } catch (e: RuntimeException) {
            null
        }

    /**
     * The 32-byte encodings that decode to an Ed25519 point of small order (the 8-torsion), canonical
     * and not. ed25519-dalek's `verify_strict` refuses a small-order public key and a small-order `R`;
     * Bouncy Castle checks neither, so this list closes the gap. Every other strictness (canonical `S`,
     * `R` compared by encoding) is Bouncy Castle's own.
     */
    private val SMALL_ORDER_ENCODINGS = setOf(
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    )

    private fun smallOrder(enc32: ByteArray): Boolean =
        enc32.joinToString("") { "%02x".format(it.toInt() and 0xff) } in SMALL_ORDER_ENCODINGS

    /**
     * The one Ed25519 verify of this SDK: dalek `verify_strict`'s rules, so a small-order key or R is refused.
     * `scripts/check_strict_ed25519.py` fails on a verify outside it.
     */
    internal fun ed25519VerifyStrict(pub: ByteArray, msg: ByteArray, sig: ByteArray): Boolean {
        if (pub.size != 32 || sig.size != 64) return false
        if (smallOrder(pub) || smallOrder(sig.copyOfRange(0, 32))) return false
        return try {
            val verifier = Ed25519Signer()
            verifier.init(false, Ed25519PublicKeyParameters(pub, 0))
            verifier.update(msg, 0, msg.size)
            verifier.verifySignature(sig)
        } catch (e: RuntimeException) {
            false
        }
    }

    /**
     * Strict unpadded base64url: alphabet `[A-Za-z0-9_-]` only, no `=`, a length that is not 1 mod 4,
     * and canonical trailing bits (re-encoding the bytes gives the input back). `null` when refused.
     */
    internal fun b64urlDecodeStrict(s: String): ByteArray? {
        if (s.length % 4 == 1) return null
        if (!s.all { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_' }) return null
        val b = try {
            b64urlDecode(s)
        } catch (e: IllegalArgumentException) {
            return null
        }
        return if (b64urlNoPad(b) == s) b else null
    }

    /** RFC 7638 thumbprint of an Ed25519 key: the AITP `cnf.jkt`. */
    internal fun ed25519Jkt(pk: ByteArray): String {
        val jwk = "{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"" + b64urlNoPad(pk) + "\"}"
        return b64urlNoPad(sha256(jwk.toByteArray(Charsets.US_ASCII)))
    }

    private val JSON_INTEGER = Regex("-?(0|[1-9][0-9]*)")

    /**
     * A top-level JSON integer member, or `null` if absent, beyond a `Long` or not a plain integer literal:
     * no fraction, no exponent (serde refuses 1.0 and 1e3 as an i64). `-0` is a float there too.
     */
    private fun topLevelInteger(json: String, name: String): Long? =
        try {
            JsonReader(StringReader(json)).use { r ->
                r.strictness = Strictness.STRICT
                r.beginObject()
                var out: Long? = null
                while (r.hasNext()) {
                    if (r.nextName() != name) {
                        r.skipValue()
                        continue
                    }
                    if (r.peek() == JsonToken.NUMBER) {
                        out = r.nextString().takeIf { it != "-0" && JSON_INTEGER.matches(it) }?.toLongOrNull()
                    }
                    break
                }
                out
            }
        } catch (e: IOException) {
            null
        } catch (e: RuntimeException) {
            null
        }

    /**
     * Independently verify a sealed commitment's rooted TCT — zero server trust, stock crypto only.
     *
     * **Seal key (seam-runtime #2031, S-4; runtime 0.123.0+).** The TCT is signed by a seal key the
     * pinned issuer certifies, never by the issuer itself: (1) `ext["com.zer07labs.seam.seal-key-cert"]`
     * is exactly `{cert, sig}`, strict base64url; (2) the certificate parses ([parseSealKeyCert]), names
     * exactly `issuerAid`, and the issuer's strict Ed25519 signature over `sha256(cert)` holds; (3) the
     * JWS verifies under the seal key, `iss == sub == aud ==` the seal AID and `cnf.jkt` is its
     * thumbprint; (4) `not_before <= iat*1000 <= not_after`, no grace. An issuer-signed TCT (every TCT
     * before S-4) is refused: no backward compatibility. The checks below are otherwise unchanged:
     * `ver` is `aitp/0.3`; `iat` and `exp` are JSON integers with `iat <= nowS + 30` and `exp >= nowS - 30`,
     * the runtime's own clock allowance; that `grants` is exactly
     * `["aitp.attestation"]`; and that `ext` is exactly
     * `{"com.zer07labs.seam":{"type":"seam:commitment","commitment_digest":<hex>}}` with the hex equal
     * to the recomputed `seam-commitment-digest:v5` of this exact commitment (the decided content, the
     * committer, and the sealed explanation). Since Flows W2 the statement may instead carry
     * `"commitment_digest_domain"` naming `seam-commitment-digest:v6` or `:v7`: the exact member set and that
     * domain select the version ([selectCommitmentVersion]), that version's rules apply to the commitment,
     * and the digest is recomputed under it alone (v6 spec §Verifiers). A v5 statement with no trailers verifies
     * exactly as before. A header or payload whose JSON repeats an object key at
     * any depth is refused: Gson would keep one of the two, and another parser might keep the other. Any malformed/forged input fails closed (returns false),
     * never throws — including explanation entries that disagree with the published
     * `explanationDigest`, an unknown kind, or a non-canonical confidence, and an explanation carrying a
     * `person_decision` entry under v5 or v6 (a person's decision exists only in a v7 record). When the entries
     * are given, every vote, ballot and objection must carry a voter record that verifies for [issuerAid]
     * ([commitmentVotersFailure]); with only the published digest there are no entries to check.
     *
     * **A v7 record** ([Commitment.gateV2] and [Commitment.env] are both required) is additionally checked for
     * its voter records, its seal kind and, for a `person_decided` record, the person route
     * ([PersonDecision.checkPersonRoute]). That route is about one decision id, which this call does not have:
     * a `person_decided` record is refused here, use [verifyTctSealedAt]. An explanation left out is read as
     * the empty one, so a record whose entries were removed is refused.
     *
     * **A v8 record** says yes only when its content is complete: items without their body, or with a held
     * item (`0x8001`) among the critical types, are content not shown and return false, as the runtime's
     * reader says no ([CommitmentProof] reports them as `not_shown`). A requester shown by its hash alone
     * leaves the content complete.
     */
    fun verifyTct(issuerAid: String, tctJws: String, commitment: Commitment, nowS: Long): Boolean =
        verifyTctAt(issuerAid, tctJws, commitment, nowS, null)

    /**
     * [verifyTct] **bound to the chained record it seals** — the evidence-grade check
     * (seam-commitment-digest.v6 §Seal key steps 6 and 7, evidence-bundle.v1 §Verifying step 4):
     * additionally `sealedAtMs >= 0`, the TCT's `iat == floor(sealedAtMs / 1000)` and its
     * `jti == tctJti(decisionId, sealedAtMs)` exactly.
     *
     * `iat` is self-asserted, so [verifyTct] alone proves a certified seal key signed the statement, not
     * when: a leaked seal key can backdate a token anywhere in its certificate window. [sealedAtMs] must be
     * the `sealed_at` of the record's **chained** `DECISION_SEALED` link (record-digest bound), never a
     * value from the token and never a served `DecisionRecordView.sealed_at`. A `Long` is the runtime's
     * i64 bound exactly, so a negative value (an unsigned `uint64` beyond it) is refused. [decisionId] is
     * the `decision_id` of that same chained link, never `Commitment.id`: the `jti` rule (seam-runtime
     * 0.127.0 P4) refuses a genuine seal replayed onto another record, or with its seal time shifted
     * inside its second (same `iat`). Same rule as seam-verify `verify_tct_sealed_at` and the runtime's
     * `check_commitment_sealed_for`; pinned by `conformance/tct_sealed_at_vector.json`.
     */
    fun verifyTctSealedAt(
        issuerAid: String,
        tctJws: String,
        commitment: Commitment,
        nowS: Long,
        decisionId: String,
        sealedAtMs: Long,
    ): Boolean = verifyTctAt(issuerAid, tctJws, commitment, nowS, SealedFor(decisionId, sealedAtMs))

    /** The chained record a sealed-at verification binds the token to. */
    private data class SealedFor(val decisionId: String, val sealedAtMs: Long)

    private fun verifyTctAt(
        issuerAid: String,
        tctJws: String,
        commitment: Commitment,
        nowS: Long,
        sealed: SealedFor?,
    ): Boolean {
        return try {
            val tct = tctEnvelope(issuerAid, tctJws, nowS)
            // Evidence grade (S-4 + P4): iat is the chained seal second and jti names the chained record.
            if (sealed != null) {
                if (sealed.sealedAtMs < 0 || tct.iat != sealed.sealedAtMs / 1000) return false
                if (tct.jti != tctJti(sealed.decisionId, sealed.sealedAtMs)) return false
            }
            if (readsGateV2(tct.version)) {
                // Entries left out are the empty explanation: the published digest is never trusted alone,
                // so removing a person_decision entry cannot hide it.
                val c = commitment.copy(explanation = commitment.explanation.orEmpty())
                requireEntriesUtf8(c.explanation.orEmpty())
                requireFieldsUtf8(c)
                if (sealed != null) PersonDecision.utf8(sealed.decisionId)
                if (tct.digest != recomputeCommitmentDigest(tct.version, c, personReader = true)) return false
                checkContent(tct.version, c, issuerAid, sealed?.decisionId)
                // A yes is a verified record whose content is complete (v8 SPEC.md, "Content states"): one
                // that holds content the caller was not shown is a no here, and verifyCommitmentProof names it
                // not_shown. A requester shown by its hash alone leaves the content complete.
                return (c.items?.contentState ?: ContentState.COMPLETE) == ContentState.COMPLETE
            }
            // Each vote, ballot and objection carries its voter's signed record. A person's decision exists
            // only in a v7 record, so an entry of that kind is refused here too.
            if (commitment.explanation?.let { commitmentVotersFailure(it, issuerAid) } != null) return false
            if (tct.digest != recomputeCommitmentDigest(tct.version, commitment)) return false
            // Option selection (selection-rule.v1 §5 steps 6-9). No block means "not a selection
            // decision" and nothing more. A block without the entries cannot be checked, so it fails
            // closed rather than passing as if the winner had been recomputed.
            val blk = commitment.selection ?: return true
            val entries = commitment.explanation ?: return false
            verifySelection(blk, entries, commitment.action).ok
        } catch (e: RuntimeException) {
            false
        } catch (e: StackOverflowError) {
            false // JSON nested too deep to read
        }
    }

    /** What a verified commitment token states: its seal second, `jti`, digest version and signed digest. */
    internal class TctEnvelope(val iat: Long, val jti: Any?, val version: CommitmentVersion, val digest: String)

    /**
     * Every check on a commitment token that needs no commitment: the seal-key certificate under the pinned
     * issuer, the signature, the header, the claims and the exact `ext` member set (see [verifyTct]). Throws
     * [CommitmentRefusal] naming the first rule that fails, `tct_unverified` for anything unreadable.
     */
    internal fun tctEnvelope(issuerAid: String, tctJws: String, nowS: Long): TctEnvelope =
        try {
            readTctEnvelope(issuerAid, tctJws, nowS)
        } catch (e: CommitmentRefusal) {
            throw e
        } catch (e: RuntimeException) {
            throw CommitmentRefusal("tct_unverified")
        } catch (e: StackOverflowError) {
            throw CommitmentRefusal("tct_unverified")
        }

    /** The one token version read. */
    private const val TCT_VER = "aitp/0.3"

    /** Seconds of clock difference allowed on a token's `iat` and `exp`, as the runtime. */
    private const val TCT_CLOCK_SKEW_S = 30L

    /** The one protected header a v8 statement is signed under, byte for byte, as the runtime emits it. */
    private val TCT_HEADER_V8 = """{"alg":"EdDSA","typ":"aitp-tct+jwt"}""".toByteArray(Charsets.UTF_8)

    /** Whether [ext] selects v8; a statement that selects nothing is refused later, at its own rule. */
    private fun isV8Statement(ext: Map<*, *>): Boolean =
        try {
            selectFromExtObject(ext) == CommitmentVersion.V8
        } catch (_: RuntimeException) {
            false
        }

    private fun readTctEnvelope(issuerAid: String, tctJws: String, nowS: Long): TctEnvelope {
        fun check(ok: Boolean, rule: String) {
            if (!ok) throw CommitmentRefusal(rule)
        }
        val parts = tctJws.split(".")
        check(parts.size == 3 && parts.none { it.isEmpty() }, "tct_not_compact_jws")
        val (headerRaw, payloadRaw, sig) =
            parts.map { b64urlDecodeStrict(it) ?: throw CommitmentRefusal("tct_segment_not_base64url") }
        val payloadJson = tokenJson(payloadRaw, "tct_payload_shape")
        val payload = gson.fromJson(payloadJson, Any::class.java) as? Map<*, *>
        val ext = payload?.get("ext") as? Map<*, *>
        if (payload == null || ext == null) throw CommitmentRefusal("tct_payload_shape")
        // S-4 (1) + (2): read the certificate member from the not-yet-verified payload and verify it
        // under the PINNED issuer; it names the seal key that must have signed the token.
        val member = ext[SEAL_KEY_CERT_EXT_KEY] as? Map<*, *>
        val certBytes = (member?.get("cert") as? String)?.let { b64urlDecodeStrict(it) }
        val certSig = (member?.get("sig") as? String)?.let { b64urlDecodeStrict(it) }
        if (member?.size != 2 || certBytes == null || certSig == null) throw CommitmentRefusal("tct_unverified")
        val cert = verifySealKeyCert(issuerAid, certBytes, certSig)
            ?: throw CommitmentRefusal("seal_key_cert_unverified")
        // (3) the token is a self-attestation by the certified seal key.
        val signed = "${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII)
        check(ed25519VerifyStrict(cert.sealPk, signed, sig), "tct_unverified")
        val header = gson.fromJson(tokenJson(headerRaw, "tct_header"), Any::class.java) as? Map<*, *>
        check(header?.get("alg") == "EdDSA" && header["typ"] == "aitp-tct+jwt", "tct_header")
        // A v8 statement's header is exactly the runtime's bytes: no reordering, no extra member (`crit`).
        check(!isV8Statement(ext) || headerRaw.contentEquals(TCT_HEADER_V8), "tct_header")
        check(payload["ver"] == TCT_VER, "tct_ver")
        check(listOf("iss", "sub", "aud").all { payload[it] == cert.sealAid }, "tct_subject")
        check((payload["cnf"] as? Map<*, *>)?.get("jkt") == ed25519Jkt(cert.sealPk), "tct_cnf")
        // (4) iat is a JSON integer inside the certificate window, no grace.
        val iat = topLevelInteger(payloadJson, "iat")
        if (iat == null || iat > Long.MAX_VALUE / 1000 || iat < Long.MIN_VALUE / 1000) {
            throw CommitmentRefusal("tct_iat")
        }
        check(cert.covers(iat), "tct_iat_outside_cert_window")
        // exp is a JSON integer too: a float is refused, never rounded.
        val exp = topLevelInteger(payloadJson, "exp") ?: throw CommitmentRefusal("tct_exp")
        // The runtime's own clock allowance, at both ends. The bounds stop at the end of a Long.
        val latest = if (nowS > Long.MAX_VALUE - TCT_CLOCK_SKEW_S) Long.MAX_VALUE else nowS + TCT_CLOCK_SKEW_S
        val earliest = if (nowS < Long.MIN_VALUE + TCT_CLOCK_SKEW_S) Long.MIN_VALUE else nowS - TCT_CLOCK_SKEW_S
        check(iat <= latest, "tct_not_yet_valid")
        check(exp >= earliest, "tct_expired")
        check(payload["grants"] == listOf(ATTESTATION_GRANT), "tct_grants")
        // ext is exactly the statement and the certificate member, nothing else.
        check(ext.keys == setOf(COMMITMENT_EXT_NAMESPACE, SEAL_KEY_CERT_EXT_KEY), "tct_ext_members")
        // The statement's exact member set and domain select the version (the duplicate-member guard ran
        // over the raw payload above, so it covers every depth of ext). The digest is recomputed under
        // that version only: never two, never a fallback.
        val version = selectFromExtObject(ext)
        val digest = (ext[COMMITMENT_EXT_NAMESPACE] as Map<*, *>)["commitment_digest"] as String
        return TctEnvelope(iat, payload["jti"], version, digest)
    }

    /** One JSON part of a token: strict UTF-8 and strict JSON, else refused as [rule]. */
    private fun tokenJson(raw: ByteArray, rule: String): String {
        val json = try {
            Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(raw)).toString()
        } catch (e: CharacterCodingException) {
            throw CommitmentRefusal(rule)
        }
        if (!isStrictJson(json)) throw CommitmentRefusal(rule)
        return json
    }

    /** Refuses a lone surrogate in any text of [entries]: it has no UTF-8 form and would be hashed as `?`. */
    internal fun requireEntriesUtf8(entries: List<ExplanationEntry>) {
        for (e in entries) {
            val v = e.voterVerification
            listOfNotNull(
                e.kind, e.participant, e.proposalId, e.value, e.reason, e.rationaleRef,
                v?.method, v?.principal, v?.tenant, v?.namespace, v?.sessionId, v?.issuer, v?.audience,
            ).forEach { PersonDecision.utf8(it) }
        }
    }

    /** [requireEntriesUtf8] for the other texts of a commitment, its selection block included. */
    internal fun requireFieldsUtf8(c: Commitment) {
        listOfNotNull(c.id, c.action, c.authority, c.supersedes, c.authMethod, c.trustBasis, c.committer, c.env)
            .forEach { PersonDecision.utf8(it) }
        val b = c.selection ?: return
        val texts = listOf(b.rule, b.tie, b.abstention, b.policyVersion, b.winnerProposalId) +
            b.participants + b.onBehalfOf + b.weights.map { it.participant } +
            b.context.flatMap { listOf(it.ctxRef, it.contentHash) }
        texts.forEach { PersonDecision.utf8(it) }
    }

    /** What [checkContent] read: the decoded v7 Gate body (`null` under v5/v6) and the person route. */
    internal class Content(val gate: GateSealBody?, val route: String?)

    /**
     * What is checked on a commitment once its signed digest matches: the voter records, the seal kind against
     * its Gate block, the person-decision reader rule and the selection. [bound] is a decision id the signed
     * token names; [decision] is the session a caller asked for, which must be [bound]'s own
     * (`WrongDecision`). Throws [CommitmentRefusal].
     */
    internal fun checkContent(
        version: CommitmentVersion,
        c: Commitment,
        issuer: String,
        bound: String?,
        decision: VoterDecisionRef? = null,
        namespace: String? = null,
    ): Content {
        val parsed = try {
            bound?.let { SeamIds.parseDecisionId(it) }
        } catch (e: SeamIds.InvalidDecisionIdException) {
            null
        }
        var session = parsed?.takeIf { it.form == 2 }?.let { VoterDecisionRef(it.tenant, it.sessionId) }
        if (decision != null) {
            if (session != null && session != decision) throw CommitmentRefusal("WrongDecision")
            session = decision
        }
        // The record does not get to say its env: the decision id's placement names it.
        if (bound != null && readsGateV2(version) && parsed?.takeIf { it.form == 2 }?.env != c.env) {
            throw CommitmentRefusal("env_not_the_placements")
        }
        val entries = c.explanation.orEmpty()
        // A person_decision record's session is the reader rule's to check (content_mismatch), below.
        commitmentVotersFailure(entries, issuer, session, personReader = true, bindPersonToDecision = false)
            ?.let { throw CommitmentRefusal(it) }
        // v7 needs the block and refused a record without it when the digest was recomputed; v8 does not.
        val gate = if (readsGateV2(version)) c.gateV2?.let(GateBlockV3::decodeGateSealBody) else null
        // A person's kinds are cross-checked inside the reader rule; the other kinds here, when the block reads.
        val kind = gate?.sealKind
        if (gate != null && kind != null && !gate.personSealed) {
            GateBlockV3.answerFactsOf(gate)?.let { GateBlockV3.checkSealKind(kind, bound, gate.unitRef, c.action, it) }
        }
        val route = PersonDecision.checkPersonRoute(gate, c, bound, namespace)
        // From v8 the authority alone tells an exploration; the rule above only sees an `explore` part. A
        // decision in an outage has no answer that could be one.
        if (version == CommitmentVersion.V8 && route == "person_decided" && gate != null &&
            GateBlockV3.answerFactsOf(gate)?.byExploration != false
        ) {
            throw CommitmentRefusal("seal_person_decided_with_explore")
        }
        // The runtime computes field 9 from the block, so a digest given alone hides the block.
        if (readsGateV2(version) && c.selection == null && c.selectionDigest != null) {
            throw CommitmentRefusal("selection_without_its_block")
        }
        c.selection?.let { blk ->
            val r = verifySelection(blk, entries, c.action)
            if (!r.ok) throw CommitmentRefusal(r.result)
        }
        return Content(gate, route)
    }

    /** The deepest nesting of arrays and objects read, as the runtime's parser. */
    private const val MAX_JSON_DEPTH = 127

    /**
     * True when [json] is one JSON value that every parser reads the same way: no repeated member name at any
     * depth, no leniency of Gson's (single quotes, `NaN`, text after the value), no lone surrogate, no number
     * past a double, and at most 127 levels.
     */
    internal fun isStrictJson(json: String): Boolean =
        try {
            !scanStrict(json)
        } catch (e: IOException) {
            false
        } catch (e: RuntimeException) {
            false
        }

    /** True when a member name repeats. Throws when the text is not strict JSON for another reason. */
    internal fun scanStrict(json: String): Boolean {
        // Gson skips a byte order mark, which is not JSON.
        if (json.startsWith('\uFEFF')) throw IOException("byte order mark")
        return JsonReader(StringReader(json)).use { r ->
            r.strictness = Strictness.STRICT
            val repeated = scanValue(r, 0)
            if (!repeated && r.peek() != JsonToken.END_DOCUMENT) throw IOException("text after the value")
            repeated
        }
    }

    private fun scanValue(r: JsonReader, depth: Int): Boolean {
        val token = r.peek()
        if (depth == MAX_JSON_DEPTH && (token == JsonToken.BEGIN_OBJECT || token == JsonToken.BEGIN_ARRAY)) {
            throw IOException("nested too deeply")
        }
        when (token) {
            JsonToken.BEGIN_OBJECT -> {
                r.beginObject()
                val seen = HashSet<String>()
                while (r.hasNext()) {
                    val name = r.nextName()
                    PersonDecision.utf8(name)
                    if (!seen.add(name) || scanValue(r, depth + 1)) return true
                }
                r.endObject()
            }
            JsonToken.BEGIN_ARRAY -> {
                r.beginArray()
                while (r.hasNext()) {
                    if (scanValue(r, depth + 1)) return true
                }
                r.endArray()
            }
            JsonToken.STRING -> PersonDecision.utf8(r.nextString())
            JsonToken.NUMBER -> if (r.nextString().toDouble().isInfinite()) throw IOException("a number past a double")
            else -> r.skipValue()
        }
        return false
    }

    // ── seam-commitment-digest:v6 + the Gate block v1 (Flows W2, readers only) ──────────────────
    //
    // Normative: seam-runtime docs/specs/seam-commitment-digest.v6.md and seam-gate-block.v1.md.
    // Pinned by conformance/commitment_digest_v6_vector.json, commitment_digest_v6_signed_vector.json
    // and gate_block_vector.json. Every be64 is read as a ULong, never a signed Long.

    /** Domain tag of the v6 commitment digest. v5 ([COMMITMENT_DIGEST_DOMAIN]) is unchanged. */
    const val COMMITMENT_DIGEST_DOMAIN_V6 = "seam-commitment-digest:v6"

    /** Domain tag of the v7 commitment digest. */
    const val COMMITMENT_DIGEST_DOMAIN_V7 = "seam-commitment-digest:v7"

    /** Domain tag of the v8 commitment digest. */
    const val COMMITMENT_DIGEST_DOMAIN_V8 = "seam-commitment-digest:v8"

    /** Domain tag of the Gate digest v6 field 10 frames: SHA-256(F(tag) ‖ gate_body). */
    const val GATE_DIGEST_DOMAIN = "seam-gate-digest:v1"

    /** The `ext` statement member that names a version after v5. */
    const val COMMITMENT_DIGEST_DOMAIN_MEMBER = "commitment_digest_domain"

    private const val GATE_TRAILER = 0x05
    private const val GOVERNING_TRAILER = 0x06
    private val ENV_SANDBOX = "sandbox".toByteArray(Charsets.US_ASCII)
    private val ENV_LIVE = "live".toByteArray(Charsets.US_ASCII)
    private val V5_MEMBERS = setOf("type", "commitment_digest")
    private val DOMAIN_MEMBERS = setOf("type", "commitment_digest", COMMITMENT_DIGEST_DOMAIN_MEMBER)

    /** A strict reader over one body; every overrun refuses with [truncated]. */
    internal class Reader(private val b: ByteArray, private var p: Int, private val truncated: String) {
        /** [n] is unsigned: a be64 length of 2^64-1 refuses as truncated, never wraps. */
        fun take(n: ULong): ByteArray {
            if (n > (b.size - p).toULong()) throw CommitmentRefusal(truncated)
            val out = b.copyOfRange(p, p + n.toInt())
            p += n.toInt()
            return out
        }

        fun u8(): Int = take(1u)[0].toInt() and 0xff

        /** An unsigned big-endian number of [n] bytes, at most 4. */
        fun be(n: Int): Long = take(n.toULong()).fold(0L) { v, byte -> (v shl 8) or (byte.toLong() and 0xff) }

        fun be64(): ULong = ByteBuffer.wrap(take(8u)).long.toULong()

        fun framed(): ByteArray = take(be64())

        fun rest(): ByteArray = take((b.size - p).toULong())

        val atEnd: Boolean get() = p == b.size

        fun done(rule: String) {
            if (!atEnd) throw CommitmentRefusal(rule)
        }
    }

    internal fun strictUtf8(raw: ByteArray, rule: String): String =
        try {
            Charsets.UTF_8.newDecoder()
                .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(raw))
                .toString()
        } catch (e: java.nio.charset.CharacterCodingException) {
            throw CommitmentRefusal(rule)
        }

    /** A Gate text field: valid UTF-8 and non-empty. */
    private fun gateText(r: Reader): String {
        val out = strictUtf8(r.framed(), "gate_text_not_utf8")
        if (out.isEmpty()) throw CommitmentRefusal("gate_text_empty")
        return out
    }

    /** The env rule on raw bytes: exactly `sandbox` or `live`, compared byte for byte. */
    private fun envOf(raw: ByteArray): String = when {
        raw.contentEquals(ENV_SANDBOX) -> "sandbox"
        raw.contentEquals(ENV_LIVE) -> "live"
        else -> throw CommitmentRefusal("env_not_sandbox_or_live")
    }

    /**
     * Decode a Gate block v1 (`0x05` body, after `marker ‖ u32le(len)`) strictly: every `gate_*` rule of
     * `seam-gate-block.v1.md`. The receipt, key id, signature and certificate are framed bytes and are
     * never parsed. Throws [CommitmentRefusal] on any refusal.
     */
    fun decodeGateBody(body: ByteArray): GateBlock {
        if (body.isEmpty()) throw CommitmentRefusal("gate_body_empty")
        val r = Reader(body, 0, "gate_body_truncated")
        if (r.u8() != 0x01) throw CommitmentRefusal("gate_body_unknown_version")
        val status = r.u8()
        if (status != 1 && status != 2) throw CommitmentRefusal("gate_status_invalid")
        val attemptId = gateText(r)
        val domain = gateText(r)
        val flowId = gateText(r)
        val env = envOf(r.framed())
        val timeoutMs = r.be64()
        val onOutage = r.u8()
        if (onOutage != 1 && onOutage != 2) throw CommitmentRefusal("gate_on_outage_invalid")
        val requestedAtMs = r.be64()
        val outage = if (onOutage == 1) "refuse_seal" else "seal_gate_unavailable"
        val out = if (status == 1) {
            val receipt = gateText(r)
            val keyId = gateText(r)
            val sig = r.framed()
            if (sig.size != 64) throw CommitmentRefusal("gate_signature_length")
            val cert = r.framed()
            GateBlock(
                status = "answered", attemptId = attemptId, domain = domain, flowId = flowId, env = env,
                timeoutMs = timeoutMs, onOutage = outage, requestedAtMs = requestedAtMs,
                receiptJcs = receipt, keyId = keyId, signature = sig,
                certificateJcs = if (cert.isEmpty()) null else strictUtf8(cert, "gate_text_not_utf8"),
            )
        } else {
            if (onOutage == 1) throw CommitmentRefusal("gate_unavailable_under_refuse_seal")
            val reason = when (r.u8()) {
                1 -> "timeout"
                2 -> "connect"
                3 -> "http_5xx"
                4 -> throw CommitmentRefusal("gate_reason_reserved")
                5 -> "circuit_open"
                6 -> "token_mint"
                else -> throw CommitmentRefusal("gate_reason_invalid")
            }
            GateBlock(
                status = "unavailable", attemptId = attemptId, domain = domain, flowId = flowId, env = env,
                timeoutMs = timeoutMs, onOutage = outage, requestedAtMs = requestedAtMs,
                reason = reason, givenUpAtMs = r.be64(),
            )
        }
        r.done("gate_body_trailing_bytes")
        return out
    }

    /**
     * `seam-gate-digest:v1`: SHA-256(`be64(19) ‖ "seam-gate-digest:v1" ‖ gate_body`), the body hashed
     * whole, version byte included. The body is decoded strictly first ([decodeGateBody]), so a body the
     * decoder refuses never yields a digest.
     */
    fun gateDigest(body: ByteArray): ByteArray {
        decodeGateBody(body)
        val h = ByteArrayOutputStream()
        h.frame(GATE_DIGEST_DOMAIN.toByteArray(Charsets.US_ASCII))
        h.writeBytes(body)
        return sha256(h.toByteArray())
    }

    /** `0x00`, or `0x01 ‖ F(d)`. */
    private fun slotBytes(d: ByteArray?): ByteArray {
        val h = ByteArrayOutputStream()
        if (d == null) {
            h.write(0x00)
        } else {
            h.write(0x01)
            h.frame(d)
        }
        return h.toByteArray()
    }

    private fun envSlotBytes(env: String?): ByteArray = slotBytes(env?.toByteArray(Charsets.US_ASCII))

    /**
     * The raw v6 `0x05` / `0x06` trailer run a served `seam.api.v1.Commitment` projects (#420): `gate = 13`
     * (`GateRecord.body`, the exact `0x05` body), `governing_doc_sha256 = 11` and `env = 14`. The
     * projection is lossless under v6 (the `0x06` body v2 is exactly `0x02 ‖ doc ‖ env slot`), so this
     * rebuilds the run (empty when the record has neither trailer) for [decodeCommitmentTrailers] to read
     * under every v6 rule: field 10 is still the reader's own Gate digest over the body (VG1), and a Gate
     * block must match the governing env. Nothing served is trusted: each value is hashed into the digest
     * the TCT signs. v6 only. Throws [CommitmentRefusal]: an env without a doc
     * (`env_without_governing_doc`), an env other than `sandbox`/`live`, a doc that is not 32 bytes
     * (`slot_length_not_32`).
     */
    fun servedCommitmentTrailers(gateBody: ByteArray?, governingDocSha256: ByteArray?, env: String?): ByteArray {
        val out = ByteArrayOutputStream()
        fun run(marker: Int, body: ByteArray) {
            out.write(marker)
            val n = body.size
            for (shift in 0 until 32 step 8) out.write((n ushr shift) and 0xff)
            out.write(body)
        }
        if (gateBody != null) run(GATE_TRAILER, gateBody)
        if (env != null) envOf(env.toByteArray(Charsets.UTF_8))
        if (governingDocSha256 == null) {
            if (env != null) throw CommitmentRefusal("env_without_governing_doc")
            return out.toByteArray()
        }
        if (governingDocSha256.size != 32) throw CommitmentRefusal("slot_length_not_32")
        run(GOVERNING_TRAILER, byteArrayOf(0x02) + governingDocSha256 + envSlotBytes(env))
        return out.toByteArray()
    }

    /**
     * Decode the `0x05` / `0x06` trailers a sealed commitment appends into digest fields 10-12. [scheme]
     * is [CommitmentVersion.V5], [CommitmentVersion.V6], or `null` for the scheme-free decode (both `0x06`
     * body versions accepted, the version reported; the caller applies the scheme rules). A v7 record is not
     * read from its trailers (`v7_trailers_not_read`), but from [Commitment.gateV2] and [Commitment.env].
     *
     * Markers strictly increase, an unknown marker refuses, nothing may follow the last trailer. `0x05` is
     * decoded by [decodeGateBody], and field 10 frames this decoder's own [gateDigest] over it (VG1); a
     * `0x05` needs a `0x06` body v2 whose env equals the Gate env (`gate_env_binding`). Under v5 a `0x05`
     * or a body v2 refuses; under v6 a body v1 refuses. [trailers] carries only these two trailers: any
     * other commitment trailer marker (`0x01`-`0x04`, `0x07`) is refused as not a digest input; field 9
     * comes from [Commitment.selectionDigest] or [Commitment.selection], as for v5.
     *
     * Throws [CommitmentRefusal] (or [IllegalArgumentException]) on any refusal.
     */
    fun decodeCommitmentTrailers(trailers: ByteArray, scheme: CommitmentVersion?): CommitmentTrailers {
        if (scheme != null && readsGateV2(scheme)) throw CommitmentRefusal("v7_trailers_not_read")
        var pos = 0
        var last = 0
        var gateBody: ByteArray? = null
        var gate: GateBlock? = null
        var doc: ByteArray? = null
        var env: String? = null
        var version: Int? = null
        while (pos < trailers.size) {
            val marker = trailers[pos].toInt() and 0xff
            if (marker < 0x01 || marker > 0x07) throw CommitmentRefusal("unknown_marker")
            if (marker <= last) throw CommitmentRefusal("marker_order")
            last = marker
            val truncated = when (marker) {
                GATE_TRAILER -> {
                    if (scheme == CommitmentVersion.V5) throw CommitmentRefusal("v5_refuses_gate_block")
                    "gate_trailer_truncated"
                }
                GOVERNING_TRAILER -> "governing_trailer_truncated"
                else -> throw IllegalArgumentException(
                    "trailer marker 0x%02x is not a commitment-digest input: pass only the 0x05/0x06 trailers"
                        .format(marker),
                )
            }
            if (trailers.size - pos < 5) throw CommitmentRefusal(truncated)
            val n = ByteBuffer.wrap(trailers, pos + 1, 4).order(ByteOrder.LITTLE_ENDIAN).int.toUInt().toLong()
            if (n > trailers.size - pos - 5) throw CommitmentRefusal(truncated)
            val body = trailers.copyOfRange(pos + 5, pos + 5 + n.toInt())
            pos += 5 + n.toInt()
            if (marker == GATE_TRAILER) {
                gate = decodeGateBody(body)
                gateBody = body
                continue
            }
            if (body.isEmpty()) throw CommitmentRefusal("governing_body_empty")
            val v = body[0].toInt() and 0xff
            if (v != 0x01 && v != 0x02) throw CommitmentRefusal("governing_body_unknown_version")
            if (scheme == CommitmentVersion.V5 && v == 0x02) throw CommitmentRefusal("v5_refuses_governing_body_v2")
            if (scheme == CommitmentVersion.V6 && v == 0x01) throw CommitmentRefusal("v6_refuses_governing_body_v1")
            version = v
            if (v == 0x01) {
                if (body.size != 33) throw CommitmentRefusal("governing_body_length")
                doc = body.copyOfRange(1, 33)
            } else {
                val r = Reader(body, 1, "governing_body_truncated")
                doc = r.take(32u)
                if (r.atEnd) throw CommitmentRefusal("env_presence_missing")
                when (r.u8()) {
                    0x01 -> env = envOf(r.framed())
                    0x00 -> {}
                    else -> throw CommitmentRefusal("env_presence_invalid")
                }
                r.done("governing_body_trailing_bytes")
            }
        }
        if (gate != null && (doc == null || env == null || env != gate.env)) {
            throw CommitmentRefusal("gate_env_binding")
        }
        val gd = gateBody?.let { gateDigest(it) }
        val hasField12 = scheme == CommitmentVersion.V6 || (scheme == null && version == 2)
        return CommitmentTrailers(
            field10 = slotBytes(gd),
            field11 = slotBytes(doc),
            field12 = if (hasField12) envSlotBytes(env) else null,
            governingBodyVersion = version,
            gateDigest = gd,
            gate = gate,
            governingDocSha256 = doc,
            env = env,
        )
    }

    // ── One table for every commitment digest version ───────────────────────────────────────────
    //
    // A version is one row of DIGEST_ROWS: its domain, its fields from 1 in order, and how it reads a served
    // commitment. A new version is a new row that keeps the encoders it does not change.

    /** What a field encoder reads: the commitment, its explanation digest and the fields from 9. */
    private class DigestInput(val c: Commitment, val explanation: ByteArray, val f: CommitmentDigestFields)

    private class DigestRow(
        val domain: String,
        /** False for v5, whose statement carries no domain member. */
        val namedInStatement: Boolean,
        /** The record is read from [Commitment.gateV2] and [Commitment.env], never from raw trailers. */
        val readsGateV2: Boolean,
        /** This version seals the items and the requester. */
        val sealsItems: Boolean = false,
        /** Rule an env refuses with whatever its value, or `null` when this version has field 12. */
        val refusesEnv: String?,
        val envNeedsGoverningDoc: Boolean,
        /** Fields 1 onwards (field 0 is the domain), in order. */
        val fields: List<(DigestInput) -> ByteArray>,
        /** The fields from 9 of a commitment as served; the flag says the caller runs the person-decision rule. */
        val project: (Commitment, Boolean) -> CommitmentDigestFields,
    )

    private fun framed(b: ByteArray): ByteArray = ByteArrayOutputStream().also { it.frame(b) }.toByteArray()

    private fun framed(s: String): ByteArray = framed(s.toByteArray(Charsets.UTF_8))

    private val V5_FIELDS: List<(DigestInput) -> ByteArray> = listOf(
        { framed(it.c.id) },
        { framed(it.c.action) },
        { framed(it.c.authority) },
        { slotBytes(it.c.supersedes?.toByteArray(Charsets.UTF_8)) },
        { framed(it.c.authMethod) },
        { framed(it.c.trustBasis) },
        { framed(it.c.committer) },
        { framed(it.explanation) },
        { slotBytes(it.f.selectionDigest) },
        { slotBytes(it.f.gateDigest) },
        { slotBytes(it.f.governingDocSha256) },
    )

    private val V6_FIELDS: List<(DigestInput) -> ByteArray> = V5_FIELDS + { i: DigestInput -> envSlotBytes(i.f.env) }

    private val V7_FIELDS: List<(DigestInput) -> ByteArray> = V6_FIELDS.toMutableList().also { fields ->
        fields[3] = { supersedesFieldV7(it.c.supersedes) }
        fields[5] = { trustBasisFieldV7(it.c.committer, it.c.trustBasis) }
    }

    private val V8_FIELDS: List<(DigestInput) -> ByteArray> = V7_FIELDS + listOf<(DigestInput) -> ByteArray>(
        { framed(it.f.itemsHash!!) },
        { criticalTypesField(it.f.criticalTypes) },
        { framed(it.f.requesterHash!!) },
    )

    private val DIGEST_ROWS: Map<CommitmentVersion, DigestRow> = mapOf(
        CommitmentVersion.V5 to DigestRow(
            domain = COMMITMENT_DIGEST_DOMAIN,
            namedInStatement = false,
            readsGateV2 = false,
            refusesEnv = "v5_refuses_env",
            envNeedsGoverningDoc = true,
            fields = V5_FIELDS,
            project = { c, _ -> projectV5(c) },
        ),
        CommitmentVersion.V6 to DigestRow(
            domain = COMMITMENT_DIGEST_DOMAIN_V6,
            namedInStatement = true,
            readsGateV2 = false,
            refusesEnv = null,
            envNeedsGoverningDoc = true,
            fields = V6_FIELDS,
            project = { c, _ -> projectV6(c) },
        ),
        CommitmentVersion.V7 to DigestRow(
            domain = COMMITMENT_DIGEST_DOMAIN_V7,
            namedInStatement = true,
            readsGateV2 = true,
            refusesEnv = null,
            envNeedsGoverningDoc = false,
            fields = V7_FIELDS,
            project = ::projectV7,
        ),
        CommitmentVersion.V8 to DigestRow(
            domain = COMMITMENT_DIGEST_DOMAIN_V8,
            namedInStatement = true,
            readsGateV2 = true,
            sealsItems = true,
            refusesEnv = null,
            envNeedsGoverningDoc = false,
            fields = V8_FIELDS,
            project = ::projectV8,
        ),
    )

    private fun digestRow(version: CommitmentVersion): DigestRow = DIGEST_ROWS.getValue(version)

    /** Whether a record of [version] carries `gate_v2` and its own `env`. */
    internal fun readsGateV2(version: CommitmentVersion): Boolean = digestRow(version).readsGateV2

    /** v8 field 14: the critical item types as framed be16 numbers. */
    internal fun criticalTypesField(types: List<Long>): ByteArray =
        framed(types.flatMap { listOf((it shr 8).toByte(), it.toByte()) }.toByteArray())

    /**
     * v7 field 4: `0x00`, or `0x01 ‖ F(session) ‖ digest[32]` of `{session}/sha256:<64 lowercase hex>`, split at
     * the last `/sha256:`. Any other text refuses (`v7_supersedes_not_binary`).
     */
    internal fun supersedesFieldV7(s: String?): ByteArray {
        if (s == null) return byteArrayOf(0x00)
        val at = s.lastIndexOf("/sha256:")
        val hex = if (at < 0) "" else s.substring(at + "/sha256:".length)
        if (hex.length != 64 || !hex.all { it in '0'..'9' || it in 'a'..'f' }) {
            throw CommitmentRefusal("v7_supersedes_not_binary")
        }
        val digest = ByteArray(32) { hex.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
        return byteArrayOf(0x01) + framed(s.substring(0, at)) + digest
    }

    /**
     * v7 field 6: `0x00 ‖ F(level)` when [trustBasis] is `{committer}:{level}` with a non-empty committer, else
     * `0x01 ‖ F(trust_basis)`.
     */
    internal fun trustBasisFieldV7(committer: String, trustBasis: String): ByteArray =
        if (committer.isNotEmpty() && trustBasis.startsWith("$committer:")) {
            byteArrayOf(0x00) + framed(trustBasis.substring(committer.length + 1))
        } else {
            byteArrayOf(0x01) + framed(trustBasis)
        }

    /** The field-9 digest: of the selection block when there is one (a digest beside it must agree). */
    private fun selectionOf(c: Commitment): ByteArray? {
        val blk = c.selection ?: return c.selectionDigest
        val d = selectionDigest(blk)
        require(c.selectionDigest == null || c.selectionDigest.contentEquals(d)) {
            "selection_digest does not match the selection block"
        }
        return d
    }

    /** `seam-gate-digest:v2` over a strictly decoded Gate body v2 or v3; a body v1 is not one. */
    private fun gateV2Digest(version: CommitmentVersion, body: ByteArray): ByteArray {
        // A v4 body never has 1 or 2 as its second byte: that is an older body with a new number in front.
        val renumbered = body.size > 1 && body[0].toInt() == GateBlockV4.GATE_BODY_V4 && body[1].toInt() in 1..2
        if (version == CommitmentVersion.V8 && (body.isEmpty() || body[0].toInt() !in 2..4 || renumbered)) {
            throw CommitmentRefusal("gate_body_version")
        }
        if (body.isNotEmpty() && body[0] == 0x01.toByte()) throw CommitmentRefusal("v7_refuses_gate_body_v1")
        return GateBlockV3.gateSealDigest(body)
    }

    /** What [row]'s digest does not cover would look sealed when it is not. */
    private fun refuseOutside(row: DigestRow, c: Commitment) {
        if (c.gateV2 != null && !row.readsGateV2) throw CommitmentRefusal("gate_body_v2_outside_v7")
        if ((c.items != null || c.requester != null) && !row.sealsItems) {
            throw CommitmentRefusal("public_field_needs_v8")
        }
    }

    private fun requireAgree(name: String, beside: ByteArray?, field: ByteArray?) {
        require(beside == null || beside.contentEquals(field)) {
            "$name given on the commitment disagrees with the field"
        }
    }

    /**
     * The commitment digest (hex) under [version]: fields 0-8 from [c], the fields from 9 from [f] (the
     * digest-only path; a field-9/10/11 slot also set on [c], or the digest of its [Commitment.selection],
     * must equal [f]'s). Every refusal is checked before anything is hashed: a present slot that is not 32
     * bytes (`slot_length_not_32`), an env that is not exactly `sandbox`/`live`
     * (`env_not_sandbox_or_live`), an env without the governing doc (`env_without_governing_doc`, not under
     * v7), any env under v5 (`v5_refuses_env`), and a [Commitment.gateV2] under v5 or v6
     * (`gate_body_v2_outside_v7`). A [Commitment.env] must be the one [f] names. [CommitmentVersion.V5] with no env is byte-for-byte
     * `seam-commitment-digest:v5`; [CommitmentVersion.V6] is `seam-commitment-digest:v6` (v5's framing plus
     * field 12, `0x00` or `0x01 ‖ F(env)`); [CommitmentVersion.V7] is `seam-commitment-digest:v7`, whose
     * field 4 is the binary supersedes, field 6 the trust basis without the committer it repeats, and field
     * 10 the `seam-gate-digest:v2`, which must be [Commitment.gateV2]'s when that is set.
     * [CommitmentVersion.V8] is `seam-commitment-digest:v8`: v7's fields, then the items hash, the critical item
     * types and the requester hash. It needs both hashes; a record without items or requester has the hash of
     * nothing there. The older versions refuse all three (`public_field_needs_v8`).
     *
     * Throws [IllegalArgumentException] ([CommitmentRefusal] for a spec rule) on any refusal.
     */
    fun commitmentDigest(version: CommitmentVersion, c: Commitment, f: CommitmentDigestFields): String {
        val row = digestRow(version)
        refuseOutside(row, c)
        checkItemFields(row, f)
        if (listOf(f.selectionDigest, f.gateDigest, f.governingDocSha256).any { it != null && it.size != 32 }) {
            throw CommitmentRefusal("slot_length_not_32")
        }
        if (f.env != null) {
            if (row.refusesEnv != null) throw CommitmentRefusal(row.refusesEnv)
            if (f.env != "sandbox" && f.env != "live") throw CommitmentRefusal("env_not_sandbox_or_live")
            if (row.envNeedsGoverningDoc && f.governingDocSha256 == null) {
                throw CommitmentRefusal("env_without_governing_doc")
            }
        }
        // An env on the commitment that this version does not hash would look sealed when it is not.
        if (c.env != null && c.env != f.env) {
            if (row.refusesEnv != null) throw CommitmentRefusal(row.refusesEnv)
            throw IllegalArgumentException("env given on the commitment disagrees with the field")
        }
        requireAgree("selection_digest", selectionOf(c), f.selectionDigest)
        requireAgree("certificate_digest", c.certificateDigest, f.gateDigest)
        requireAgree("governing_doc_sha256", c.governingDocSha256, f.governingDocSha256)
        requireAgree("gate_v2", c.gateV2?.let { gateV2Digest(version, it) }, f.gateDigest)
        c.items?.let {
            requireAgree("items", it.digest, f.itemsHash)
            require(it.criticalTypes == f.criticalTypes) { "critical_types given on the commitment disagree" }
        }
        requireAgree("requester", c.requester?.digest, f.requesterHash)
        return hashSlots(row, DigestInput(c, commitmentExplanationDigest(c), f))
    }

    /** Every field of [row] as it is hashed, after the framed domain. */
    private fun slots(row: DigestRow, input: DigestInput): List<ByteArray> =
        listOf(framed(row.domain)) + row.fields.map { it(input) }

    /** The one digest: SHA-256 (hex) over [slots]. */
    private fun hashSlots(row: DigestRow, input: DigestInput): String {
        val h = ByteArrayOutputStream()
        slots(row, input).forEach(h::writeBytes)
        return sha256(h.toByteArray()).joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }

    /** [slots] of valid fields, for the conformance tests: they tell which field is wrong. */
    internal fun digestSlots(version: CommitmentVersion, c: Commitment, f: CommitmentDigestFields): List<ByteArray> =
        slots(digestRow(version), DigestInput(c, commitmentExplanationDigest(c), f))

    private fun checkItemFields(row: DigestRow, f: CommitmentDigestFields) {
        if (!row.sealsItems) {
            if (f.itemsHash != null || f.criticalTypes.isNotEmpty() || f.requesterHash != null) {
                throw CommitmentRefusal("public_field_needs_v8")
            }
            return
        }
        if (f.itemsHash == null || f.itemsHash.isEmpty()) throw CommitmentRefusal("items_hash_missing")
        if (f.requesterHash == null || f.requesterHash.isEmpty()) throw CommitmentRefusal("requester_hash_missing")
        if (f.itemsHash.size != 32 || f.requesterHash.size != 32) throw CommitmentRefusal("digest_length")
        SealedItems.requireCriticalTypes(f.criticalTypes)
    }

    /**
     * The digest [verifyTct] compares, under the selected version only: the fields from 9 are that version's reading
     * of the commitment. v5 with no trailers is exactly [seamCommitmentDigest]. v5 and v6 read fields 10-12
     * from [Commitment.trailers] (v6 field 10 never from a value carried beside it), and a slot also set on
     * the commitment must agree. v7 and v8 read [Commitment.gateV2] and [Commitment.env]; their `person_decided` body
     * is refused unless [personReader] says the caller goes on to run the person-decision reader rule.
     */
    internal fun recomputeCommitmentDigest(
        version: CommitmentVersion,
        c: Commitment,
        personReader: Boolean = false,
    ): String {
        val row = digestRow(version)
        refuseOutside(row, c)
        return commitmentDigest(version, c, row.project(c, personReader))
    }

    private fun projectV5(c: Commitment): CommitmentDigestFields {
        val selection = selectionOf(c)
        if (c.gateBody != null) throw CommitmentRefusal("v5_refuses_gate_block")
        if (c.env != null) throw CommitmentRefusal("v5_refuses_env")
        val doc = if (c.trailers == null) {
            c.governingDocSha256
        } else {
            decodeCommitmentTrailers(c.trailers, CommitmentVersion.V5).governingDocSha256
        }
        return CommitmentDigestFields(selection, c.certificateDigest, doc, null)
    }

    private fun projectV6(c: Commitment): CommitmentDigestFields {
        val selection = selectionOf(c)
        // Fields 10-12 come from the trailers only. No raw trailers is a served commitment: its projection
        // is rebuilt into the trailer run (#420), which is then the only source.
        val raw = if (c.trailers == null) {
            servedCommitmentTrailers(c.gateBody, c.governingDocSha256, c.env)
        } else {
            if (c.gateBody != null || c.env != null) throw CommitmentRefusal("served_projection_beside_trailers")
            c.trailers
        }
        val t = decodeCommitmentTrailers(raw, CommitmentVersion.V6)
        return CommitmentDigestFields(selection, t.gateDigest, t.governingDocSha256, t.env)
    }

    /** The served v7 record: the Gate body v2/v3 and the env are both required, and nothing stands in for them. */
    private fun projectV7(c: Commitment, personReader: Boolean): CommitmentDigestFields {
        if (c.trailers != null) throw CommitmentRefusal("v7_trailers_not_read")
        if (c.gateBody != null) {
            throw CommitmentRefusal(if (c.gateV2 != null) "gate_v1_and_v2" else "v7_refuses_gate_body_v1")
        }
        val body = c.gateV2 ?: throw CommitmentRefusal("v7_gate_v2_missing")
        // A v4 body is sealed under v8 only.
        if (body.isNotEmpty() && body[0].toInt() == GateBlockV4.GATE_BODY_V4) {
            throw CommitmentRefusal("gate_seal_body_unknown_version")
        }
        val digest = GateBlockV3.gateSealDigest(body)
        if (!personReader && GateBlockV3.decodeGateSealBody(body).personSealed) {
            throw CommitmentRefusal("seal_person_decided_unchecked")
        }
        val env = c.env ?: throw CommitmentRefusal("v7_env_missing")
        if (env != "sandbox" && env != "live") throw CommitmentRefusal("env_not_sandbox_or_live")
        return CommitmentDigestFields(selectionOf(c), digest, c.governingDocSha256, env)
    }

    /** The served v8 record: v7's, with the Gate body optional, and the items and the requester. */
    private fun projectV8(c: Commitment, personReader: Boolean): CommitmentDigestFields {
        if (c.trailers != null) throw CommitmentRefusal("v7_trailers_not_read")
        if (c.gateBody != null) throw CommitmentRefusal("public_gate_v1")
        val env = c.env ?: throw CommitmentRefusal("public_env_missing")
        if (env != "sandbox" && env != "live") throw CommitmentRefusal("env_not_sandbox_or_live")
        val gate = c.gateV2?.let { gateV2Digest(CommitmentVersion.V8, it) }
        if (c.gateV2 == null) {
            if (c.explanation.orEmpty().any { it.kind == PersonDecision.KIND }) {
                throw CommitmentRefusal("person_decision_without_gate")
            }
        } else if (!personReader && GateBlockV3.decodeGateSealBody(c.gateV2).personSealed) {
            throw CommitmentRefusal("seal_person_decided_unchecked")
        }
        c.items?.check()
        c.requester?.check()
        SealedItems.requireKnown(c.items?.criticalTypes.orEmpty())
        return CommitmentDigestFields(
            selectionOf(c), gate, c.governingDocSha256, env,
            itemsHash = c.items?.digest ?: SealedItems.NONE_HASH,
            criticalTypes = c.items?.criticalTypes.orEmpty(),
            requesterHash = c.requester?.digest ?: SealedRequester.NONE_HASH,
        )
    }

    /**
     * Statement selection (v6 spec §Verifiers) over the raw `ext` JSON text of a commitment TCT. A
     * duplicate member name at ANY depth of `ext` refuses, found on the raw text with names compared after
     * JSON unescaping (`"type"` and `"type"` are one name). The `com.zer07labs.seam` member must
     * exist; members exactly `{type, commitment_digest}` select v5, exactly
     * `{type, commitment_digest, commitment_digest_domain}` select the version whose domain is named,
     * `seam-commitment-digest:v6`, `:v7` or `:v8`; any other set, domain, `type`, or a `commitment_digest` that
     * is not 64 lowercase hex refuses. Member order is not significant. Throws [CommitmentRefusal].
     */
    fun selectCommitmentVersion(extRaw: String): CommitmentVersion {
        val ext = parseStatementJson(extRaw) as? Map<*, *> ?: throw CommitmentRefusal("statement_not_object")
        return selectFromExtObject(ext)
    }

    /**
     * [selectCommitmentVersion] entered from the raw statement object itself (the value of
     * `com.zer07labs.seam`), with the same duplicate-member guard over it. Throws [CommitmentRefusal].
     */
    fun selectStatementVersion(statementRaw: String): CommitmentVersion =
        selectFromStatement(parseStatementJson(statementRaw))

    /** Selection from an `ext` map already cleared of duplicates. */
    private fun selectFromExtObject(ext: Map<*, *>): CommitmentVersion {
        if (!ext.containsKey(COMMITMENT_EXT_NAMESPACE)) throw CommitmentRefusal("statement_missing")
        return selectFromStatement(ext[COMMITMENT_EXT_NAMESPACE])
    }

    private fun selectFromStatement(statement: Any?): CommitmentVersion {
        val stmt = statement as? Map<*, *> ?: throw CommitmentRefusal("statement_not_object")
        val keys = stmt.keys.toSet()
        val version = when (keys) {
            V5_MEMBERS -> CommitmentVersion.V5
            DOMAIN_MEMBERS -> DIGEST_ROWS.entries
                .firstOrNull { (_, r) -> r.namedInStatement && r.domain == stmt[COMMITMENT_DIGEST_DOMAIN_MEMBER] }
                ?.key ?: throw CommitmentRefusal("statement_domain_not_v6")
            else -> throw CommitmentRefusal("statement_member_set")
        }
        if (stmt["type"] != COMMITMENT_STATEMENT) throw CommitmentRefusal("statement_type")
        val d = stmt["commitment_digest"] as? String
        if (d == null || d.length != 64 || !d.all { it in '0'..'9' || it in 'a'..'f' }) {
            throw CommitmentRefusal("statement_digest_not_lowercase_hex")
        }
        return version
    }

    /**
     * Parse statement JSON strictly: not one well-formed JSON value refuses `statement_not_json`; a
     * repeated member name at any depth refuses `statement_duplicate_member`, detected on the raw text
     * (Gson's streaming reader unescapes each name) before any map parse could keep one of the two.
     */
    private fun parseStatementJson(raw: String): Any? {
        val duplicate = try {
            scanStrict(raw)
        } catch (e: IOException) {
            throw CommitmentRefusal("statement_not_json")
        } catch (e: RuntimeException) {
            throw CommitmentRefusal("statement_not_json")
        }
        if (duplicate) throw CommitmentRefusal("statement_duplicate_member")
        return gson.fromJson(raw, Any::class.java)
    }

    /**
     * The exact bytes [callSigV4] signs: `frame(context) | frame(ticket) | frame(tool_input_digest) |
     * frame(tool_name) | frame(agent_id) | frame(u32le(n_subjects)) | frame(subject_i)... |
     * frame(client_request_id) | frame(session_id) | frame(u32le(n_features)) |
     * (frame(key) | frame(value))... | frame(outcome) | frame(data_digest)`, with
     * `frame(x) = u32le(len_bytes(x)) | x` — the counts are themselves framed. With no decision both
     * trailing frames are empty; with one, `data_digest` is the raw 32-byte SHA-256 of its data.
     *
     * Features are sorted by their UTF-8 **bytes**, compared unsigned. `String.compareTo` would be
     * wrong here: it orders by UTF-16 code unit, which disagrees with byte order for
     * supplementary-plane vs. high-BMP characters.
     *
     * Pinned by `conformance/call_sig_v4_payload_vector.json`. Public so a caller can reproduce or
     * verify the binding without re-deriving it from prose.
     */
    fun callSigV4Payload(f: CallSigV4Fields): ByteArray {
        val out = ByteArrayOutputStream()
        fun frame(b: ByteArray) {
            out.writeBytes(u32le(b.size))
            out.writeBytes(b)
        }
        frame(CALL_SIG_V4_CONTEXT.toByteArray(Charsets.UTF_8))
        frame(f.ticket)
        frame(f.toolInputDigest.toByteArray(Charsets.UTF_8))
        frame(f.toolName.toByteArray(Charsets.UTF_8))
        frame(f.agentId.toByteArray(Charsets.UTF_8))
        frame(u32le(f.subjects.size))
        for (s in f.subjects) frame(s.toByteArray(Charsets.UTF_8))
        frame(f.clientRequestId.toByteArray(Charsets.UTF_8))
        frame(f.sessionId.toByteArray(Charsets.UTF_8))

        val features = f.features
            .map { (k, v) -> k.toByteArray(Charsets.UTF_8) to v.toByteArray(Charsets.UTF_8) }
            .sortedWith { a, b ->
                val c = Arrays.compareUnsigned(a.first, b.first)
                if (c != 0) c else Arrays.compareUnsigned(a.second, b.second)
            }
        frame(u32le(features.size))
        for ((k, v) in features) {
            frame(k)
            frame(v)
        }

        val d = f.decision
        if (d == null) {
            frame(ByteArray(0))
            frame(ByteArray(0))
        } else {
            frame(d.outcome.toByteArray(Charsets.UTF_8))
            frame(sha256(d.data))
        }
        return out.toByteArray()
    }

    /**
     * The per-call proof-of-possession for `Authorize`: Ed25519 by the agent key (32-byte seed) over
     * [callSigV4Payload], returned as the raw 64-byte signature (the `call_sig` bytes field), as
     * Python's `call_sig_v4` does.
     */
    fun callSigV4(agentSeed: ByteArray, f: CallSigV4Fields): ByteArray {
        require(agentSeed.size == 32) { "agent seed must be 32 bytes" }
        return ed25519Sign(agentSeed, callSigV4Payload(f))
    }

    private fun u32le(n: Int): ByteArray =
        ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(n).array()
    // ── Enrolment proof-of-possession (#205) ────────────────────────────────────────────────────

    /**
     * Domain tag of the enrolment proof-of-possession (seam-runtime #1157): the subject AID's own
     * consent, by the key it embeds, to ONE `EnrollTenant` binding. Bump it only in lockstep with the
     * runtime. v2 (#1687) signs the `participant_id` a `voter` enrolment binds (`""` for every other
     * kind); v1 is refused by runtime 0.87.0 and is gone.
     */
    const val ENROLL_POP_V2_CONTEXT = "seam-enroll-pop-v2"

    private val ENROLL_POP_NONCE = Regex("[A-Za-z0-9_-]{1,128}")

    /**
     * The exact bytes [enrollPop] signs: `frame(context) | frame(subject_aid) | frame(tenant) |
     * frame(namespace) | frame(participant_id) | frame(u64le(issued_at_ms)) | frame(nonce)`, with
     * `frame(x) = u32le(len_bytes(x)) | x`. `issued_at_ms` is 8 raw little-endian bytes, not ASCII
     * decimal.
     *
     * Pinned by `conformance/enroll_pop_v2_payload_vector.json`. Public so a caller can reproduce or
     * verify the binding without re-deriving it from prose.
     */
    fun enrollPopPayload(f: EnrollPopFields): ByteArray {
        val out = ByteArrayOutputStream()
        fun frame(b: ByteArray) {
            out.writeBytes(leBytes(b.size.toLong(), 4))
            out.writeBytes(b)
        }
        frame(ENROLL_POP_V2_CONTEXT.toByteArray(Charsets.UTF_8))
        frame(f.subjectAid.toByteArray(Charsets.UTF_8))
        frame(f.tenant.toByteArray(Charsets.UTF_8))
        frame(f.namespace.toByteArray(Charsets.UTF_8))
        frame(f.participantId.toByteArray(Charsets.UTF_8))
        frame(leBytes(f.issuedAtMs.toLong(), 8))
        frame(f.nonce.toByteArray(Charsets.UTF_8))
        return out.toByteArray()
    }

    /** Refuse a nonce the runtime would refuse: 1..=128 characters of `[A-Za-z0-9_-]`. */
    fun validateEnrollPopNonce(nonce: String) {
        require(ENROLL_POP_NONCE.matches(nonce)) {
            "enrol pop nonce must be 1..=128 characters of [A-Za-z0-9_-]"
        }
    }

    /**
     * The enrolment proof-of-possession: Ed25519 by the agent key (32-byte seed) over
     * [enrollPopPayload], returned as the raw 64-byte signature (the `EnrollPop.signature` bytes field;
     * the REST body carries it as unpadded base64url). Refuses a `subjectAid` that is not the seed's
     * own AID — a proof can only speak for the key that signs it — and a nonce the runtime would
     * refuse.
     */
    fun enrollPop(agentSeed: ByteArray, f: EnrollPopFields): ByteArray {
        require(agentSeed.size == 32) { "agent seed must be 32 bytes" }
        validateEnrollPopNonce(f.nonce)
        val own = aidFromPubkey(ed25519Pub(agentSeed))
        require(f.subjectAid == own) { "subjectAid ${f.subjectAid} is not this seed's AID $own" }
        return ed25519Sign(agentSeed, enrollPopPayload(f))
    }

    private fun leBytes(v: Long, n: Int): ByteArray = ByteArray(n) { i -> (v ushr (8 * i)).toByte() }

    // ── Enrolment proof, agent side + REST form (#214) ──────────────────────────────────────────

    private val random = SecureRandom()

    /** A fresh nonce: 16 random bytes as unpadded base64url — 22 characters, inside the contract. */
    fun newEnrollPopNonce(): String = b64urlNoPad(ByteArray(16).also(random::nextBytes))

    /**
     * This agent's consent to being enrolled under [tenant]/[namespace]: the `pop` an operator sends
     * with `EnrollTenant` (gRPC: the raw fields; REST: [EnrollProof.toRest]). Required for enrolment by
     * a tenant-scoped operator token. The subject AID is DERIVED from [agentSeed] — a proof can only
     * ever speak for the key that signs it — and the nonce is validated first.
     *
     * [issuedAtMs] defaults to now and [nonce] to 16 fresh random bytes as 22 base64url characters;
     * both are overridable for tests. The runtime accepts the proof for 5 minutes (and up to 60 s ahead
     * of its clock), so mint it just before the enrolment call. [participantId] is the participant a
     * `voter` enrolment binds (`""`, the default, for every other kind); the operator sends the same
     * value as `EnrollTenantRequest.participant_id`. The counterpart of Python's
     * `Agent.enrolment_proof` and TypeScript's `Agent.enrolmentProof`.
     */
    fun enrolmentProof(
        agentSeed: ByteArray,
        tenant: String,
        namespace: String,
        issuedAtMs: ULong = System.currentTimeMillis().toULong(),
        nonce: String = newEnrollPopNonce(),
        participantId: String = "",
    ): EnrollProof {
        require(agentSeed.size == 32) { "agent seed must be 32 bytes" }
        val subject = aidFromPubkey(ed25519Pub(agentSeed))
        val sig =
            enrollPop(agentSeed, EnrollPopFields(subject, tenant, namespace, issuedAtMs, nonce, participantId))
        return EnrollProof(issuedAtMs, nonce, sig)
    }
    // ── The per-request credential (`seam-request-call-v1`, #508) ──────────────────────────────

    /**
     * Domain tag of the per-request credential — deliberately distinct from the `Authorize` call_sig
     * tag, so a captured call_sig is never spendable as a request credential.
     */
    const val REQUEST_SIG_CONTEXT = "seam-request-call-v1"

    /**
     * The exact bytes [requestSig] signs: `frame(context) | frame(ticket) | frame(rpc_full_name) |
     * frame(resource_id) | frame(body_digest)`, with `frame(x) = u32le(len_bytes(x)) | x`.
     * [rpcFullName] is the gRPC full method path on both transports. A bodyless read binds its id as
     * [resourceId] and an empty [bodyDigest]; a bodied verb over gRPC binds an empty [resourceId] and
     * [bodyDigest] of the request message's exact serialized bytes.
     *
     * Pinned by `conformance/request_sig_payload_vector.json`.
     */
    fun requestSigPayload(ticket: ByteArray, rpcFullName: String, resourceId: String, bodyDigest: String): ByteArray {
        val out = ByteArrayOutputStream()
        for (p in listOf(
            REQUEST_SIG_CONTEXT.toByteArray(Charsets.UTF_8),
            ticket,
            rpcFullName.toByteArray(Charsets.UTF_8),
            resourceId.toByteArray(Charsets.UTF_8),
            bodyDigest.toByteArray(Charsets.UTF_8),
        )) {
            out.writeBytes(u32le(p.size))
            out.writeBytes(p)
        }
        return out.toByteArray()
    }

    /** Ed25519 by the agent key (32-byte seed) over [requestSigPayload]: the raw 64-byte `x-seam-call-sig-bin`. */
    fun requestSig(
        agentSeed: ByteArray,
        ticket: ByteArray,
        rpcFullName: String,
        resourceId: String,
        bodyDigest: String,
    ): ByteArray {
        require(agentSeed.size == 32) { "agent seed must be 32 bytes" }
        return ed25519Sign(agentSeed, requestSigPayload(ticket, rpcFullName, resourceId, bodyDigest))
    }

    /**
     * `"sha256:" + lowercase hex(SHA-256(body))` over the request message's exact wire bytes — never a
     * re-serialization taken after the fact.
     */
    fun bodyDigest(body: ByteArray): String =
        "sha256:" + sha256(body).joinToString("") { "%02x".format(it.toInt() and 0xff) }

    // ── Voter proof-of-possession: seam-voter-pop-v1 (#1687, seam-sdk#359) ─────────────────────
    // A vote, ballot or objection must carry the voter's OWN proof, signed by its enrolled `voter`
    // key (seam-runtime docs/specs/voter-verification.v1.md); runtime 0.87.0 refuses one without
    // (`voter_proof_required`). Byte-exact against conformance/voter_pop_v1_payload_vector.json; the
    // twins are Python `seam_sdk.crypto`, TypeScript `crypto.ts` and Java `SeamCrypto`.

    /** Domain tag of the voter proof's signed payload. */
    const val VOTER_POP_V1_DOMAIN = "seam-voter-pop-v1"

    /** Domain tag of the vote content digest. */
    const val VOTE_CONTENT_V1_DOMAIN = "seam-vote-content-v1"

    /** Version 2 also covers the case and the unit that the call states, through their statement digest. */
    const val VOTE_CONTENT_V2_DOMAIN = "seam-vote-content-v2"
    const val VOTE_STATEMENT_V1_DOMAIN = "seam-vote-statement-v1"

    /** The longest window the runtime accepts: `expires - issued <= 15 min`. */
    const val VOTER_POP_MAX_LIFETIME_MS: Long = 15L * 60 * 1000

    /** The clock skew the runtime allows: `issued <= accepted + 60 s`. */
    const val VOTER_POP_MAX_SKEW_MS: Long = 60L * 1000

    /** The default lifetime of a freshly signed proof (5 minutes). */
    const val VOTER_POP_DEFAULT_LIFETIME_MS: Long = 5L * 60 * 1000

    /** The audience a voter proof names unless told otherwise. */
    const val VOTER_POP_DEFAULT_AUDIENCE = "seam-runtime"

    /** The explanation kinds a voter must sign: each carries a sealed voter record; an evaluation never does. */
    val VOTER_VERIFIED_KINDS: List<String> = listOf("vote", "ballot", "objection")

    private val MAX_LIFETIME = VOTER_POP_MAX_LIFETIME_MS.toULong()
    private val MAX_SKEW = VOTER_POP_MAX_SKEW_MS.toULong()

    private fun ByteArrayOutputStream.frameLE(b: ByteArray) {
        writeBytes(u32le(b.size))
        writeBytes(b)
    }

    /**
     * What the vote is about (32 raw bytes). [content] is the accepted
     * proposal's `option` (vote, objection), the approval request's `action` (ballot), or
     * `votes[0].value` (one-shot); [participants] / [onBehalfOf] as opened, in request order; [context]
     * the sealed provenance in sealed order. [features] is the one-shot `RunDecisionRequest.features` in
     * any order — framed sorted by UTF-8 key bytes, and a repeated key is REFUSED, never deduplicated; a
     * session vote has none. [policy] is the session's bound `vote_policy`; `null` frames `0x00` (the
     * one-shot, server-resolved).
     *
     * [gateCase] and [unit] are what the call states: the one-shot request itself, or the session's open.
     * With one of them it is `seam-vote-content-v2`, which covers both; with neither it is
     * `seam-vote-content-v1`. Give exactly what the call states: a vote for one case does not count for
     * another.
     */
    fun voteContentDigest(
        mode: String,
        proposalId: String,
        content: String,
        participants: List<String> = emptyList(),
        onBehalfOf: List<String> = emptyList(),
        context: List<VoteContext> = emptyList(),
        features: List<Pair<String, String>> = emptyList(),
        policy: VotePolicyRef? = null,
        gateCase: GateRequest.GateCase? = null,
        unit: GateRequest.GateUnit? = null,
    ): ByteArray {
        val statement = if (gateCase == null && unit == null) null else voteStatementDigest(gateCase, unit)
        return voteContent(mode, proposalId, content, participants, onBehalfOf, context, features, policy, statement)
    }

    /**
     * `seam-vote-statement-v1`: the 32-byte digest of the case and the unit a call states. The bytes of the
     * case count as sent: they are not parsed, so voter and caller need the same bytes.
     *
     * @throws IllegalArgumentException for a call that states neither, which has no statement digest
     */
    fun voteStatementDigest(gateCase: GateRequest.GateCase? = null, unit: GateRequest.GateUnit? = null): ByteArray =
        voteStatement(gateCase?.let { it.domain to it.caseJson }, unit?.businessEventId, unit?.unitRef)

    /** [voteStatementDigest] over unchecked fields; an empty case is there and is not absent. */
    internal fun voteStatement(case: Pair<String, ByteArray>?, businessEventId: String?, unitRef: String?): ByteArray {
        require(case != null || businessEventId != null || unitRef != null) {
            "neither a case nor a unit is stated: no statement digest"
        }
        val out = ByteArrayOutputStream()
        out.frameLE(VOTE_STATEMENT_V1_DOMAIN.toByteArray(Charsets.UTF_8))
        if (case == null) {
            out.write(0)
        } else {
            out.write(1)
            out.frameLE(case.first.toByteArray(Charsets.UTF_8))
            out.frameLE(case.second)
        }
        if (businessEventId != null) {
            out.write(1)
            out.frameLE(businessEventId.toByteArray(Charsets.UTF_8))
        } else if (unitRef != null) {
            out.write(2)
            out.frameLE(unitRef.toByteArray(Charsets.UTF_8))
        } else {
            out.write(0)
        }
        return sha256(out.toByteArray())
    }

    /** [voteContentDigest] over a statement digest (version 2) or `null` (version 1). */
    internal fun voteContent(
        mode: String,
        proposalId: String,
        content: String,
        participants: List<String>,
        onBehalfOf: List<String>,
        context: List<VoteContext>,
        features: List<Pair<String, String>>,
        policy: VotePolicyRef?,
        statement: ByteArray?,
    ): ByteArray {
        val out = ByteArrayOutputStream()
        val version = if (statement == null) VOTE_CONTENT_V1_DOMAIN else VOTE_CONTENT_V2_DOMAIN
        out.frameLE(version.toByteArray(Charsets.UTF_8))
        out.frameLE(mode.toByteArray(Charsets.UTF_8))
        out.frameLE(proposalId.toByteArray(Charsets.UTF_8))
        out.frameLE(content.toByteArray(Charsets.UTF_8))
        out.frameLE(u32le(participants.size))
        participants.forEach { out.frameLE(it.toByteArray(Charsets.UTF_8)) }
        out.frameLE(u32le(onBehalfOf.size))
        onBehalfOf.forEach { out.frameLE(it.toByteArray(Charsets.UTF_8)) }
        out.frameLE(u32le(context.size))
        for (c in context) {
            out.frameLE(c.ctxRef.toByteArray(Charsets.UTF_8))
            out.frameLE(c.contentHash.toByteArray(Charsets.UTF_8))
        }
        val feats = features.map { (k, v) -> k.toByteArray(Charsets.UTF_8) to v.toByteArray(Charsets.UTF_8) }
            .sortedWith { a, b -> Arrays.compareUnsigned(a.first, b.first) }
        for (i in 1 until feats.size) {
            require(!feats[i - 1].first.contentEquals(feats[i].first)) {
                "feature key \"${String(feats[i].first, Charsets.UTF_8)}\" is given twice (refused, never deduplicated)"
            }
        }
        out.frameLE(u32le(feats.size))
        for ((k, v) in feats) {
            out.frameLE(k)
            out.frameLE(v)
        }
        if (policy == null) {
            out.write(0)
        } else {
            val rules = policy.rulesDigest
            require(rules.size == 32) { "rulesDigest must be 32 bytes, got ${rules.size}" }
            out.write(1)
            out.frameLE(policy.policyVersion.toByteArray(Charsets.UTF_8))
            out.frameLE(rules)
        }
        if (statement != null) out.writeBytes(statement)
        return sha256(out.toByteArray())
    }

    /**
     * The frozen `entry_bytes` a voter signs (`F(x) = be64(len) ‖ x`): `F(kind) ‖ F(participant) ‖
     * F(proposal_id) ‖ F(value) ‖ F(reason) ‖ opt_conf ‖ opt_ref`. A stated `-0.0` confidence folds to
     * `+0.0`; a non-finite one is refused. Frozen: an explanation-digest bump never changes it.
     */
    fun voteEntryBytes(e: VoteEntry): ByteArray {
        require(e.kind in EXPLANATION_KINDS) { "unknown explanation kind \"${e.kind}\"" }
        val out = ByteArrayOutputStream()
        out.frame(e.kind.toByteArray(Charsets.UTF_8))
        out.frame(e.participant.toByteArray(Charsets.UTF_8))
        out.frame(e.proposalId.toByteArray(Charsets.UTF_8))
        out.frame(e.value.toByteArray(Charsets.UTF_8))
        out.frame(e.reason.toByteArray(Charsets.UTF_8))
        val c = e.confidence
        if (c == null) {
            out.write(0)
        } else {
            require(c.isFinite()) { "non-finite confidence $c" }
            out.write(1)
            out.writeBytes(be64((c + 0.0).toRawBits())) // -0.0 + 0.0 == +0.0
        }
        val r = e.rationaleRef
        if (r == null) {
            out.write(0)
        } else {
            out.write(1)
            out.frame(r.toByteArray(Charsets.UTF_8))
        }
        return out.toByteArray()
    }

    /**
     * The exact bytes a voter proof signs (`framed(x) = u32le(len) ‖ x`): domain, issuer, audience,
     * tenant, namespace, sessionId, u64le(openedAtMillis), voterAid, contentDigest[32], u64le(issuedAtMs),
     * u64le(expiresAtMs), entryBytes.
     */
    fun voterPopPayload(
        target: VoterPopTarget,
        voterAid: String,
        contentDigest: ByteArray,
        issuedAtMs: ULong,
        expiresAtMs: ULong,
        entryBytes: ByteArray,
    ): ByteArray {
        require(contentDigest.size == 32) { "contentDigest must be 32 bytes, got ${contentDigest.size}" }
        val out = ByteArrayOutputStream()
        out.frameLE(VOTER_POP_V1_DOMAIN.toByteArray(Charsets.UTF_8))
        out.frameLE(target.issuer.toByteArray(Charsets.UTF_8))
        out.frameLE(target.audience.toByteArray(Charsets.UTF_8))
        out.frameLE(target.tenant.toByteArray(Charsets.UTF_8))
        out.frameLE(target.namespace.toByteArray(Charsets.UTF_8))
        out.frameLE(target.sessionId.toByteArray(Charsets.UTF_8))
        out.frameLE(leBytes(target.openedAtMillis.toLong(), 8))
        out.frameLE(voterAid.toByteArray(Charsets.UTF_8))
        out.frameLE(contentDigest)
        out.frameLE(leBytes(issuedAtMs.toLong(), 8))
        out.frameLE(leBytes(expiresAtMs.toLong(), 8))
        out.frameLE(entryBytes)
        return out.toByteArray()
    }

    /**
     * Sign a `seam-voter-pop-v1` proof with the voter's OWN enrolled `voter` key (32-byte Ed25519 seed)
     * over [voterPopPayload]. The voter AID is DERIVED from the seed. A window the runtime must refuse
     * (`issued > expires`, or longer than 15 min) is never signed.
     */
    fun signVoterPop(
        voterSeed: ByteArray,
        target: VoterPopTarget,
        contentDigest: ByteArray,
        entryBytes: ByteArray,
        issuedAtMs: ULong,
        expiresAtMs: ULong,
    ): VoterPopProof {
        require(voterSeed.size == 32) { "voter seed must be 32 bytes" }
        require(issuedAtMs <= expiresAtMs && expiresAtMs - issuedAtMs <= MAX_LIFETIME) {
            "voter proof window must satisfy issuedAtMs <= expiresAtMs <= issuedAtMs + 15 min"
        }
        val voterAid = aidFromPubkey(ed25519Pub(voterSeed))
        val payload = voterPopPayload(target, voterAid, contentDigest, issuedAtMs, expiresAtMs, entryBytes)
        return VoterPopProof(voterAid, issuedAtMs, expiresAtMs, ed25519Sign(voterSeed, payload))
    }

    /**
     * [signVoterPop] over the [voteEntryBytes] of [entry]. [issuedAtMs] defaults to now and
     * [expiresAtMs] to [VOTER_POP_DEFAULT_LIFETIME_MS] (5 minutes) later — sign just before the vote call.
     */
    fun signVoterPop(
        voterSeed: ByteArray,
        target: VoterPopTarget,
        contentDigest: ByteArray,
        entry: VoteEntry,
        issuedAtMs: ULong = System.currentTimeMillis().toULong(),
        expiresAtMs: ULong = issuedAtMs + VOTER_POP_DEFAULT_LIFETIME_MS.toULong(),
    ): VoterPopProof = signVoterPop(voterSeed, target, contentDigest, voteEntryBytes(entry), issuedAtMs, expiresAtMs)

    /**
     * `true` iff [signature] is [voterAid]'s over [voterPopPayload]: Ed25519 or P-256, by the AID, under the
     * same strict rule as a person's decision ([PersonDecision.signatureOk]). The binding only;
     * the window is the runtime's (and a re-verifier's) to check. Never throws: anything malformed is
     * `false`.
     */
    fun verifyVoterPop(
        target: VoterPopTarget,
        voterAid: String,
        contentDigest: ByteArray,
        issuedAtMs: ULong,
        expiresAtMs: ULong,
        entryBytes: ByteArray,
        signature: ByteArray,
    ): Boolean =
        try {
            PersonDecision.signatureOk(
                voterAid,
                voterPopPayload(target, voterAid, contentDigest, issuedAtMs, expiresAtMs, entryBytes),
                signature,
            )
        } catch (e: RuntimeException) {
            false
        }

    /** [verifyVoterPop] over the [voteEntryBytes] of [entry]. */
    fun verifyVoterPop(
        target: VoterPopTarget,
        voterAid: String,
        contentDigest: ByteArray,
        issuedAtMs: ULong,
        expiresAtMs: ULong,
        entry: VoteEntry,
        signature: ByteArray,
    ): Boolean =
        try {
            verifyVoterPop(target, voterAid, contentDigest, issuedAtMs, expiresAtMs, voteEntryBytes(entry), signature)
        } catch (e: RuntimeException) {
            false
        }

    /** The REST/JSON `proof` object for [p] — [VoterPopProof.toRest]. */
    fun voterPopToRest(p: VoterPopProof): Map<String, Any> = p.toRest()

    /**
     * Why one sealed entry's voter record does not re-check offline, or `null` when it does. The names are the
     * runtime's `VoterRecordFailure` variants: `Missing`, `UnsupportedMethod`, `Malformed` (the window does not
     * hold at `accepted_at_ms`, or a POP carries a certificate) and `BadSignature`.
     *
     * The kind branch (person-decision.v1): a `person_decision` entry is signed under `seam-person-decision-v1`
     * (its own framing, over the participant and reason as sealed) and holds under the frozen offline rule with
     * no maximum lifetime ([PersonDecision.offlineWindowHolds]); `vote`, `ballot` and `objection` keep
     * `seam-voter-pop-v1` and its 15-minute window. A person decision's signed field with no UTF-8 form (a lone
     * surrogate) was signed by no one: `BadSignature`, as Python reports it. Twin of Python
     * `_voter_record_failure`.
     */
    fun voterRecordFailure(entry: ExplanationEntry): String? {
        val vv = entry.voterVerification ?: return "Missing"
        if (vv.method != "pop") return "UnsupportedMethod"
        return try {
            val issued = vv.issuedAtMs
            val expires = vv.expiresAtMs
            val accepted = vv.acceptedAtMs
            val cert = vv.signerCertificate.isNotEmpty()
            if (entry.kind == PersonDecision.KIND) {
                if (cert || !PersonDecision.offlineWindowHolds(issued, expires, accepted)) return "Malformed"
                val signed = PersonDecision.signed(
                    vv.issuer, vv.audience, vv.principal, entry.participant, vv.contentDigest, issued, expires,
                    entry.reason,
                )
                return if (PersonDecision.signatureOk(vv.principal, signed, vv.signature)) null else "BadSignature"
            }
            val skewOk = issued < MAX_SKEW || issued - MAX_SKEW <= accepted
            if (cert || !(issued <= expires && expires - issued <= MAX_LIFETIME && skewOk && accepted <= expires)) {
                return "Malformed"
            }
            val ok = verifyVoterPop(
                VoterPopTarget(vv.issuer, vv.tenant, vv.namespace, vv.sessionId, vv.openedAtMillis, vv.audience),
                vv.principal,
                vv.contentDigest,
                issued,
                expires,
                VoteEntry(
                    entry.kind,
                    entry.participant,
                    entry.proposalId,
                    entry.value,
                    entry.reason,
                    entry.confidence,
                    entry.rationaleRef,
                ),
                vv.signature,
            )
            if (ok) null else "BadSignature"
        } catch (e: RuntimeException) {
            "BadSignature"
        }
    }

    /**
     * Re-check one sealed entry's voter verification record offline, from the record alone: rebuild the
     * signed input from the record's own addressing fields and the entry, check the window at
     * `accepted_at_ms`, and verify the signature with the key `principal` embeds. `false` for a missing
     * record, a non-`pop` method, a signer certificate, or anything that does not verify.
     *
     * Branches on the entry's kind ([voterRecordFailure]): a `person_decision` entry is re-checked under
     * `seam-person-decision-v1` (Ed25519 or P-256 by the AID, the offline rule with no maximum lifetime); every
     * other kind under `seam-voter-pop-v1` (`issued <= expires <= issued + 15 min`, `issued <= accepted + 60 s`,
     * `accepted <= expires`). Whether a person decision's `content_digest` is this record's is the reader
     * rule's ([PersonDecision.checkPersonRoute]), not this check's. Twin of Python `verify_voter_record`.
     */
    fun verifyVoterRecord(entry: ExplanationEntry): Boolean = voterRecordFailure(entry) == null

    /**
     * The first failure of [verifyCommitmentVoters], named as the runtime's `CommitmentVoterFailure`
     * (`PersonDecisionUnchecked`, `UnexpectedRecord`, `WrongIssuer`, `MixedSession`, `WrongDecision`,
     * `KeyInTwoSpellings`, `KeyOfTwoParticipants`) or its
     * record failure ([voterRecordFailure]), or `null`. [bindPersonToDecision] `= false` leaves a
     * `person_decision` record's decision check to the reader rule, which names it
     * `person_decision_content_mismatch`. Twin of Python `_commitment_voters_failure`.
     */
    fun commitmentVotersFailure(
        entries: List<ExplanationEntry>,
        issuer: String,
        decision: VoterDecisionRef? = null,
        personReader: Boolean = false,
        bindPersonToDecision: Boolean = true,
    ): String? {
        var addressing: List<Any>? = null
        val keys = HashMap<String, Pair<String, String>>()
        for (e in entries) {
            val person = e.kind == PersonDecision.KIND
            if (person && !personReader) return "PersonDecisionUnchecked"
            val vv = e.voterVerification
            val binds = e.kind in VOTER_VERIFIED_KINDS || person
            if (vv == null) {
                if (binds) return "Missing"
                continue
            }
            if (!binds) return "UnexpectedRecord"
            if (vv.issuer != issuer) return "WrongIssuer"
            val a = listOf(vv.tenant, vv.namespace, vv.sessionId, vv.openedAtMillis.toString(), vv.audience)
            if (addressing == null) addressing = a else if (a != addressing) return "MixedSession"
            if (decision != null && (!person || bindPersonToDecision) &&
                (vv.tenant != decision.tenant || vv.sessionId != decision.sessionId)
            ) {
                return "WrongDecision"
            }
            voterRecordFailure(e)?.let { return it }
            val (spelling, participant) = keys.getOrPut(canonicalAid(vv.principal)) { vv.principal to e.participant }
            if (spelling != vv.principal) return "KeyInTwoSpellings"
            if (participant != e.participant) return "KeyOfTwoParticipants"
        }
        return null
    }

    /**
     * The one spelling that names [aid]'s key: `aid:pubkey:<id>` is `aid:pubkey:ed25519:<id>`, every other text
     * is itself. Two AIDs under which [PersonDecision.signatureOk] passed have equal results exactly when their
     * keys are equal, because it decodes strictly.
     */
    private fun canonicalAid(aid: String): String {
        val id = aid.removePrefix("aid:pubkey:")
        return if (id != aid && ':' !in id) "aid:pubkey:ed25519:$id" else aid
    }

    /**
     * The commitment-level voter check (`voter-verification.v1.md` §"The sealed record"). `true` iff
     * every `vote`, `ballot`, `objection` and `person_decision` carries a record and no `evaluation` or
     * `proposal` does; every record's `issuer` is [issuer] (the one the verifier pinned); all records share one
     * `(tenant, namespace, session_id, opened_at_millis, audience)`; when [decision] is given, that is the
     * records' own; each record re-checks ([verifyVoterRecord], which branches on the kind); and no key counts
     * as two voters: one key has one spelling and one participant, compared by the key and not by its text alone
     * (one participant may sign several entries with one key). An explanation
     * with no voter-kind entries passes. `content_digest` is not re-derived: what it covers is not in the
     * commitment. Twin of Python `verify_commitment_voters`. One component check, not a verdict on a record: `true`
     * says nothing about the token, the commitment digest or a v8 record's content state; that verdict is
     * [verifyTct]'s or [CommitmentProof.verifyCommitmentProof]'s.
     *
     * **Fail closed on a person's decision.** A `person_decision` entry is refused unless [personReader] is
     * `true`: only person-decision.v1's reader rule ([PersonDecision.checkPersonRoute]) rebuilds its
     * `content_digest`, and without it the entry would verify on any record. A caller that passes
     * `personReader = true` MUST also run that rule under the decision id the record is bound to.
     */
    fun verifyCommitmentVoters(
        entries: List<ExplanationEntry>,
        issuer: String,
        decision: VoterDecisionRef? = null,
        personReader: Boolean = false,
    ): Boolean = commitmentVotersFailure(entries, issuer, decision, personReader) == null
}

/**
 * The inputs [SeamCrypto.enrollPopPayload] frames, each exactly as sent on the wire. Strings are
 * signed as their UTF-8 bytes; [issuedAtMs] is Unix epoch MILLISECONDS (the proto field is `uint64`).
 */
data class EnrollPopFields(
    val subjectAid: String,
    val tenant: String,
    val namespace: String,
    val issuedAtMs: ULong,
    val nonce: String,
    /** The participant a `voter` enrolment binds (#1687); `""` for every other kind. */
    val participantId: String = "",
)

/**
 * The agent-side enrolment proof-of-possession (seam-runtime #1157 / #1164): the parts of
 * `EnrollTenantRequest.pop` (`EnrollPop`), produced by the AGENT being enrolled and handed to the
 * operator who enrols it. [signature] is the RAW 64-byte Ed25519 signature, as the gRPC `bytes` field
 * carries it; [toRest] gives the `POST /v1/tenants` form, where it is unpadded base64url. The runtime
 * accepts a proof at most 5 minutes old and at most 60 s in the future. Mirrors Python's and
 * TypeScript's `EnrollProof`. Not a data class: it holds a byte array, compared by content here.
 */
class EnrollProof(val issuedAtMs: ULong, val nonce: String, signature: ByteArray) {
    private val sig = signature.copyOf()

    /** The raw 64-byte signature (a copy). */
    val signature: ByteArray get() = sig.copyOf()

    /** The signature as unpadded base64url — the REST form. */
    val signatureB64url: String get() = Base64.getUrlEncoder().withoutPadding().encodeToString(sig)

    /**
     * The REST body's `pop` object, `{issued_at_ms, nonce, signature}` in that order, ready for any
     * JSON encoder. `issued_at_ms` is a [Long], or a [BigInteger] past [Long.MAX_VALUE] — never a
     * [ULong], which a reflective encoder such as Gson would not emit as a number.
     */
    fun toRest(): Map<String, Any> =
        linkedMapOf(
            "issued_at_ms" to
                (if (issuedAtMs <= Long.MAX_VALUE.toULong()) issuedAtMs.toLong() else BigInteger(issuedAtMs.toString())),
            "nonce" to nonce,
            "signature" to signatureB64url,
        )

    override fun equals(other: Any?): Boolean =
        other is EnrollProof && other.issuedAtMs == issuedAtMs && other.nonce == nonce && other.sig.contentEquals(sig)

    override fun hashCode(): Int = 31 * (31 * issuedAtMs.hashCode() + nonce.hashCode()) + sig.contentHashCode()

    override fun toString(): String = "EnrollProof(issuedAtMs=$issuedAtMs, nonce=$nonce, signature=$signatureB64url)"
}

/**
 * Where a vote is cast: the runtime ([issuer] AID and [audience], default `seam-runtime`) and the
 * session's tenant/namespace and open identity ([sessionId], [openedAtMillis] =
 * `SessionStep.opened_at_millis` from the open; `0` on the one-shot `RunDecision` path).
 */
data class VoterPopTarget(
    val issuer: String,
    val tenant: String,
    val namespace: String,
    val sessionId: String,
    val openedAtMillis: ULong = 0uL,
    val audience: String = SeamCrypto.VOTER_POP_DEFAULT_AUDIENCE,
)

/**
 * The entry the runtime will seal, as the voter signs it. [kind] is `vote`, `ballot` or `objection`;
 * [proposalId] is the ballot's `request_id` for a ballot; [value] is the vote value, ballot choice, or
 * objection severity (`""` when omitted). [confidence] and [rationaleRef] are `null` when absent (a
 * stated `0.0` is different bytes).
 */
data class VoteEntry(
    val kind: String,
    val participant: String,
    val proposalId: String,
    val value: String,
    val reason: String = "",
    val confidence: Double? = null,
    val rationaleRef: String? = null,
)

/** One sealed context binding the content digest frames; [contentHash] is `""` when none. */
data class VoteContext(val ctxRef: String, val contentHash: String = "")

/**
 * The session's bound vote policy (`SessionStep.vote_policy` from the open): [policyVersion] and the
 * 32-byte [rulesDigest]. Not a data class: it holds a byte array, compared by content here.
 */
class VotePolicyRef(val policyVersion: String, rulesDigest: ByteArray) {
    private val rules = rulesDigest.copyOf()

    /** The 32-byte rules digest (a copy). */
    val rulesDigest: ByteArray get() = rules.copyOf()

    override fun equals(other: Any?): Boolean =
        other is VotePolicyRef && other.policyVersion == policyVersion && other.rules.contentEquals(rules)

    override fun hashCode(): Int = 31 * policyVersion.hashCode() + rules.contentHashCode()

    override fun toString(): String = "VotePolicyRef(policyVersion=$policyVersion)"
}

/** The decision a commitment-level voter check is pinned to: the records' own tenant and session id. */
data class VoterDecisionRef(val tenant: String, val sessionId: String)

/**
 * A signed voter proof: the parts of the generated `VoterProof.pop` (`VoterPop`). Set [voterAid],
 * [issuedAtMs], [expiresAtMs] and the RAW 64-byte [signature] on a `VoterPop`, wrap it in a
 * `VoterProof`, and put it on `VoteRequest.proof`, `BallotRequest.proof`, `ObjectionRequest.proof` or a
 * one-shot `Vote.proof`. [toRest] is the REST/JSON `proof` object. Not a data class: it holds a byte
 * array, compared by content here.
 */
class VoterPopProof(val voterAid: String, val issuedAtMs: ULong, val expiresAtMs: ULong, signature: ByteArray) {
    private val sig = signature.copyOf()

    /** The raw 64-byte signature (a copy). */
    val signature: ByteArray get() = sig.copyOf()

    /** The signature as unpadded base64url — the REST form. */
    val signatureB64url: String get() = Base64.getUrlEncoder().withoutPadding().encodeToString(sig)

    /**
     * The REST/JSON `proof` object: `{"pop": {voter_aid, issued_at_ms, expires_at_ms, signature}}`, the
     * signature as unpadded base64url and the window as [Long]s. The window is a JSON number, so a value
     * past 2^53 is refused rather than rounded.
     */
    fun toRest(): Map<String, Any> {
        val maxSafe = (1uL shl 53) - 1uL
        for (v in listOf(issuedAtMs, expiresAtMs)) {
            require(v <= maxSafe) { "voter proof window value $v exceeds 2^53 and cannot be carried as a JSON number" }
        }
        return linkedMapOf(
            "pop" to
                linkedMapOf<String, Any>(
                    "voter_aid" to voterAid,
                    "issued_at_ms" to issuedAtMs.toLong(),
                    "expires_at_ms" to expiresAtMs.toLong(),
                    "signature" to signatureB64url,
                ),
        )
    }

    override fun equals(other: Any?): Boolean =
        other is VoterPopProof && other.voterAid == voterAid && other.issuedAtMs == issuedAtMs &&
            other.expiresAtMs == expiresAtMs && other.sig.contentEquals(sig)

    override fun hashCode(): Int =
        31 * (31 * (31 * voterAid.hashCode() + issuedAtMs.hashCode()) + expiresAtMs.hashCode()) + sig.contentHashCode()

    override fun toString(): String =
        "VoterPopProof(voterAid=$voterAid, issuedAtMs=$issuedAtMs, expiresAtMs=$expiresAtMs, signature=$signatureB64url)"
}

/** The commitment digest version a statement selects, or the scheme a trailer decode applies. */
enum class CommitmentVersion { V5, V6, V7, V8 }

/**
 * A refusal by a v6, v7, v8 or Gate-block rule. [rule] names the spec rule. The name is ADVISORY (spec §Refusal rules):
 * where an input breaks more than one rule any applicable one may be named, so a caller must branch on
 * the refusal, never on the name.
 */
open class CommitmentRefusal(val rule: String) : IllegalArgumentException(rule)

/**
 * The digest-function inputs for the fields from 9 ([SeamCrypto.commitmentDigest]). Each digest is `null` when
 * absent, else exactly 32 bytes; [env] is `null` when absent, else exactly `"sandbox"` or `"live"`.
 * Under v5 [gateDigest] is v5's opaque field-10 slot; under v7 and v8 it is the `seam-gate-digest:v2`. v8 alone
 * has the last three, and needs both hashes.
 */
data class CommitmentDigestFields(
    val selectionDigest: ByteArray? = null,
    val gateDigest: ByteArray? = null,
    val governingDocSha256: ByteArray? = null,
    val env: String? = null,
    val itemsHash: ByteArray? = null,
    val criticalTypes: List<Long> = emptyList(),
    val requesterHash: ByteArray? = null,
)

/**
 * A decoded Gate block v1 (`0x05` body). [status] is `answered` or `unavailable`; [onOutage] is
 * `refuse_seal` or `seal_gate_unavailable`. The be64 fields are unsigned ([ULong]). Answered only:
 * [receiptJcs], [keyId], [signature] (64 raw bytes) and [certificateJcs] (`null` for a route answer).
 * Unavailable only: [reason] (`timeout`, `connect`, `http_5xx`, `circuit_open`, `token_mint`) and
 * [givenUpAtMs]. Absent fields are `null`.
 */
data class GateBlock(
    val status: String,
    val attemptId: String,
    val domain: String,
    val flowId: String,
    val env: String,
    val timeoutMs: ULong,
    val onOutage: String,
    val requestedAtMs: ULong,
    val receiptJcs: String? = null,
    val keyId: String? = null,
    val signature: ByteArray? = null,
    val certificateJcs: String? = null,
    val reason: String? = null,
    val givenUpAtMs: ULong? = null,
)

/**
 * The `0x05` / `0x06` trailers decoded ([SeamCrypto.decodeCommitmentTrailers]). [field10]/[field11]/
 * [field12] are the encoded digest fields (`0x00`, or `0x01 ‖ F(x)`); [field12] is `null` when the scheme
 * has no field 12 (v5, or a scheme-free decode without a body v2). [governingBodyVersion] is the `0x06`
 * body version (1 or 2), `null` with no `0x06`. The decoded values beside them are `null` when absent.
 */
data class CommitmentTrailers(
    val field10: ByteArray,
    val field11: ByteArray,
    val field12: ByteArray?,
    val governingBodyVersion: Int?,
    val gateDigest: ByteArray?,
    val gate: GateBlock?,
    val governingDocSha256: ByteArray?,
    val env: String?,
)
