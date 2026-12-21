package com.zer07labs.seam

import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.security.MessageDigest

/**
 * The Gate body v2 and its tag-`0x02` block (decision lifecycle L1-R: readers only).
 *
 * Specs (seam-runtime): `docs/specs/seam-gate-block.v2.md` (the body, `seam-gate-digest:v2`, the tag registry
 * and the L0.5c Q1 prefix bytes) and `docs/specs/decision-lifecycle-rules.v1.md` §2 "Answer binding". Vectors:
 * `conformance/v7/gate_block_tag02_vectors.json` and `conformance/v7/gate_block_v2_vector.json`.
 *
 * ```text
 * gate_body (v2) = u8(0x02) ‖ u8(status) ‖ be64(timeout_ms) ‖ u8(on_outage) ‖ be64(requested_at_ms)
 *   answered:    ‖ u8(tag) ‖ payload                 (to the end of the body, 1..=65536 B)
 *   unavailable: ‖ u8(reason) ‖ be64(given_up_at_ms) (the body ends here)
 * gate_digest_v2 = SHA-256(be64(19) ‖ "seam-gate-digest:v2" ‖ gate_body)
 * ```
 *
 * Every be64 is unsigned (`ULong`, like the Gate v1 reader). Every refusal is a [CommitmentRefusal] whose
 * `rule` is the spec's rule name: `gate_v2_*` / `gate_block_*` (decode and tag rule) or `answer_*` (binding).
 *
 * Reader scope: [compactAnswerFacts] walks the compact answer only as far as `policy_digest`, which is all the
 * answer-binding rule and the seal-kind cross-check ([GateBlockV3.checkSealKind]) read. It does not verify
 * decision-api's signature or anchor, nor canonical form.
 */
object GateBlockV2 {
    /** The version byte leading a Gate body v2 (inside the hashed body). */
    const val GATE_BODY_V2 = 0x02

    /** The Gate body v2 digest's domain tag (19 ASCII bytes). */
    const val GATE_DIGEST_DOMAIN_V2 = "seam-gate-digest:v2"

    /** The largest answered block payload (the bytes after the tag). */
    const val GATE_BLOCK_MAX_LEN = 65536

    /** Tag `0x02`: decision-api gate-response v2, the payload is its compact answer. */
    const val GATE_BLOCK_TAG_DECISION_API_V2 = 0x02

    /** Tag `0xFF`: test and fixture blocks only; never sealable. */
    const val GATE_BLOCK_TAG_TEST = 0xFF

    private val COMPACT_PREFIX = byteArrayOf(0xD2.toByte(), 0x02)
    private val DOMAIN = GATE_DIGEST_DOMAIN_V2.toByteArray(Charsets.US_ASCII)

    /** decision-api's compact answer prefix (gate-response v2 §5.2): `D2 02`. */
    val gateCompactPrefix: ByteArray get() = COMPACT_PREFIX.copyOf()

    private fun refused(rule: String) = CommitmentRefusal(rule)

    /** A strict reader; every overrun refuses with [refusal]. */
    private open class Reader(val b: ByteArray, val refusal: String) {
        var i = 0

        /** [n] is an unsigned count; anything past the remaining bytes refuses. */
        fun take(n: Long): ByteArray {
            if (n < 0 || n > (b.size - i).toLong()) throw refused(refusal)
            val out = b.copyOfRange(i, i + n.toInt())
            i += n.toInt()
            return out
        }

        fun u8(): Int {
            if (i >= b.size) throw refused(refusal)
            return b[i++].toInt() and 0xFF
        }

        fun be64(): ULong = ByteBuffer.wrap(take(8)).long.toULong()
    }

    private fun onOutageWord(v: Int): String? = when (v) {
        1 -> "refuse_seal"
        2 -> "seal_gate_unavailable"
        3 -> "escalate"
        else -> null
    }

    private fun reasonWord(v: Int): String? = when (v) {
        1 -> "timeout"
        2 -> "connect"
        3 -> "http_5xx"
        5 -> "circuit_open"
        6 -> "token_mint"
        7 -> "clock_fault"
        8 -> "window_violation"
        10 -> "stale_answer"
        else -> null
    }

    /**
     * Strictly decode a Gate body v2 (the `0x05` trailer's body, version byte included), in the runtime's
     * order: any overrun is `gate_v2_truncated`; version, status and `on_outage` are checked as read; an
     * answered block runs to the end of the body; an outage under `refuse_seal` is refused before its reason
     * is read. Throws [CommitmentRefusal].
     */
    fun decodeGateBodyV2(body: ByteArray): GateBodyV2 {
        val r = Reader(body, "gate_v2_truncated")
        if (r.u8() != GATE_BODY_V2) throw refused("gate_v2_unknown_version")
        val status = r.u8()
        if (status != 1 && status != 2) throw refused("gate_v2_status_invalid")
        val timeoutMs = r.be64()
        val onOutage = r.u8()
        val onOutageWord = onOutageWord(onOutage) ?: throw refused("gate_v2_on_outage_invalid")
        val requestedAtMs = r.be64()
        if (status == 1) {
            val tag = r.u8()
            val payload = body.copyOfRange(r.i, body.size)
            if (tag < 0x02) throw refused("gate_block_tag_reserved")
            if (payload.isEmpty()) throw refused("gate_block_payload_empty")
            if (payload.size > GATE_BLOCK_MAX_LEN) throw refused("gate_block_payload_too_long")
            return GateBodyV2("answered", timeoutMs, onOutageWord, requestedAtMs, tag = tag, payload = payload)
        }
        if (onOutage == 1) throw refused("gate_v2_unavailable_under_refuse_seal")
        val reason = r.u8()
        if (reason == 4) throw refused("gate_v2_reason_reserved")
        val reasonWord = reasonWord(reason) ?: throw refused("gate_v2_reason_invalid")
        val givenUpAtMs = r.be64()
        if (r.i != body.size) throw refused("gate_v2_trailing_bytes")
        return GateBodyV2(
            "unavailable", timeoutMs, onOutageWord, requestedAtMs, reason = reasonWord, givenUpAtMs = givenUpAtMs,
        )
    }

    /**
     * `seam-gate-digest:v2` (32 raw bytes) over the WHOLE body. The body is strictly decoded first, so a body
     * the runtime could not have sealed is refused, never hashed.
     */
    fun gateDigestV2(body: ByteArray): ByteArray {
        decodeGateBodyV2(body)
        val h = MessageDigest.getInstance("SHA-256")
        h.update(ByteBuffer.allocate(8).putLong(DOMAIN.size.toLong()).array())
        h.update(DOMAIN)
        h.update(body)
        return h.digest()
    }

    /**
     * The runtime boundary's tag rule (L0.5c Q2): the compact answer of an answered tag-`0x02` block whose
     * payload starts `0xD2 0x02`. Refuses `gate_block_not_answered`, `gate_block_tag02_prefix`,
     * `gate_block_tag_test` (`0xFF`) and `gate_block_tag_unassigned` (`0x03..=0xFE`).
     */
    fun sealableAnswer(gate: GateBodyV2): ByteArray {
        val tag = gate.tag
        val payload = gate.payload
        if (gate.status != "answered" || tag == null || payload == null) throw refused("gate_block_not_answered")
        return when (tag and 0xFF) {
            GATE_BLOCK_TAG_DECISION_API_V2 -> {
                if (payload.size < 2 || payload[0] != COMPACT_PREFIX[0] || payload[1] != COMPACT_PREFIX[1]) {
                    throw refused("gate_block_tag02_prefix")
                }
                payload.copyOf()
            }
            GATE_BLOCK_TAG_TEST -> throw refused("gate_block_tag_test")
            else -> throw refused("gate_block_tag_unassigned")
        }
    }

    private class Walk(b: ByteArray) : Reader(b, "answer_unreadable") {
        /** Unsigned LEB128, at most 8 bytes (56 bits: always a non-negative Long). */
        fun varint(): Long {
            var v = 0L
            for (k in 0 until 8) {
                val c = u8()
                v = v or ((c and 0x7F).toLong() shl (7 * k))
                if (c and 0x80 == 0) return v
            }
            throw refused(refusal)
        }

        fun text(): ByteArray {
            val n = varint()
            if (n == 0L) throw refused(refusal)
            return take(n)
        }

        /** A `sym`: its table index, or `null` for an out-of-table string (`0xFF ‖ str`). */
        fun sym(): Int? {
            val i = u8()
            if (i == 0xFF) {
                text()
                return null
            }
            return i
        }
    }

    /** decision-api's closed `instruction.kind` table (gate-response v2 §5.2): the compact byte indexes it. */
    val INSTRUCTION_KINDS: List<String> = listOf("delegate", "option", "escalate", "refuse")

    /** The closed `explore.arm` table (gate-response v2 §2.4): the compact byte indexes it. */
    val EXPLORE_ARMS: List<String> = listOf("explore", "control")

    // AUTHORITIES[1] in decision-api's compact symbol table: the `exploration` authority.
    private const val AUTHORITY_EXPLORATION = 1

    private fun uuidText(b: ByteArray): String {
        val h = b.joinToString("") { "%02x".format(it.toInt() and 0xFF) }
        return "${h.substring(0, 8)}-${h.substring(8, 12)}-${h.substring(12, 16)}-${h.substring(16, 20)}-${h.substring(20, 32)}"
    }

    /**
     * Walk decision-api's compact answer (gate-response v2 §5.2) in layout order up to `policy_digest`. Any
     * overrun, a wrong prefix, an unknown unit source, an over-long varint, an empty string, a non-UTF-8 key
     * id, an `instruction.kind` byte outside 0..=3 or an `explore.arm` byte outside 0..=1 is `answer_unreadable`
     * (both tables are closed; seam-runtime `gate_answer::compact_facts`).
     */
    fun compactAnswerFacts(payload: ByteArray): GateAnswerFacts {
        val w = Walk(payload)
        if (!w.take(2).contentEquals(COMPACT_PREFIX)) throw refused("answer_unreadable")
        val p = w.take(2)
        val presence = ((p[0].toInt() and 0xFF) shl 8) or (p[1].toInt() and 0xFF)
        fun bit(n: Int) = presence and (1 shl n) != 0
        w.take(16) // ask_id
        val prepareId = if (bit(0)) uuidText(w.take(16)) else null
        val inputsHash = w.take(32)
        val unitSource: String
        val unitDigest: ByteArray
        var keyId: String? = null
        when (w.u8()) {
            0 -> {
                unitSource = "decision_id"
                unitDigest = w.take(32)
            }
            1 -> {
                unitSource = "business_event_id"
                unitDigest = w.take(32)
                keyId = try {
                    Charsets.UTF_8.newDecoder()
                        .onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT)
                        .decode(ByteBuffer.wrap(w.text()))
                        .toString()
                } catch (e: CharacterCodingException) {
                    throw refused("answer_unreadable")
                }
            }
            else -> throw refused("answer_unreadable")
        }
        val automate = w.u8() == 0 // action: 0 automate
        if (bit(1)) w.text() // outcome
        if (bit(2)) w.sym() // route_reason
        if (bit(3) && w.u8() == 2) w.sym() // path: interim rule
        val kind = w.u8() // instruction.kind
        if (kind >= INSTRUCTION_KINDS.size) throw refused("answer_unreadable")
        if (bit(11)) w.text() // instruction.option
        val byExploration = w.sym() == AUTHORITY_EXPLORATION // authority
        w.sym() // status
        var exploreArm: String? = null
        if (bit(4)) {
            val arm = w.u8() // explore.arm
            if (arm >= EXPLORE_ARMS.size) throw refused("answer_unreadable")
            exploreArm = EXPLORE_ARMS[arm]
            w.take(2) // propensity_bp
            w.text() // experiment_id
        }
        if (bit(5)) {
            w.text() // score.option
            w.take(8) // probability
            if (bit(6)) w.take(8)
            if (bit(7)) w.text()
            w.take(64) // model_release, manifest_hash
            if (bit(12)) w.text()
            w.sym() // identity_binding
        } else if (bit(13)) {
            w.take(32)
            w.sym()
        }
        if (bit(8)) w.take(32) // certificate_id
        w.varint() // config.rev
        w.take(32) // config.doc_sha256
        val policyDigest = w.take(32)
        return GateAnswerFacts(
            inputsHash, unitSource, unitDigest, keyId, policyDigest, prepareId, bit(4),
            instruction = INSTRUCTION_KINDS[kind],
            exploreArm = exploreArm,
            revealedDraw = automate && byExploration && exploreArm == "explore",
            byExploration = byExploration,
        )
    }

    /**
     * The answer-binding rule (decision-lifecycle-rules.v1 §2) over a compact answer, in order:
     * `answer_case_digest_mismatch`, `answer_unit_mismatch`, `answer_policy_digest_mismatch`,
     * `answer_prepare_id_mismatch`, `answer_explore_missing`. Returns the facts on success.
     */
    fun checkAnswerBinding(payload: ByteArray, seal: GateSealFacts): GateAnswerFacts {
        val f = compactAnswerFacts(payload)
        if (!f.inputsHash.contentEquals(seal.caseDigest)) throw refused("answer_case_digest_mismatch")
        if (f.unitSource != seal.unitSource || !f.unitDigest.contentEquals(seal.unitDigest) ||
            f.unitKeyId != seal.unitKeyId
        ) {
            throw refused("answer_unit_mismatch")
        }
        if (!f.policyDigest.contentEquals(seal.policyDigest)) throw refused("answer_policy_digest_mismatch")
        if (f.prepareId != seal.prepareId) throw refused("answer_prepare_id_mismatch")
        if (seal.exploration && !f.explore) throw refused("answer_explore_missing")
        return f
    }
}

/**
 * One strictly decoded Gate body v2. `status` is `answered` (`tag` and `payload` set) or `unavailable` (`reason`
 * and `givenUpAtMs` set). `onOutage` is `refuse_seal`, `seal_gate_unavailable` or `escalate`.
 */
data class GateBodyV2(
    val status: String,
    val timeoutMs: ULong,
    val onOutage: String,
    val requestedAtMs: ULong,
    val tag: Int? = null,
    val payload: ByteArray? = null,
    val reason: String? = null,
    val givenUpAtMs: ULong? = null,
)

/**
 * The answer fields the binding rule and the seal-kind cross-check read. `unitKeyId` is set only for a
 * `business_event_id` unit.
 *
 * [instruction] is the signed `instruction.kind` word ([GateBlockV2.INSTRUCTION_KINDS]); [exploreArm] is
 * `explore` / `control`, or `null` when the answer carries no `explore`. [revealedDraw] is
 * decision-lifecycle-rules.v1 §2 step 2's draw: action `automate`, authority `exploration` and arm `explore`.
 * [byExploration] is that authority alone, with or without an `explore` block.
 */
data class GateAnswerFacts(
    val inputsHash: ByteArray,
    val unitSource: String,
    val unitDigest: ByteArray,
    val unitKeyId: String?,
    val policyDigest: ByteArray,
    val prepareId: String?,
    val explore: Boolean,
    val instruction: String,
    val exploreArm: String?,
    val revealedDraw: Boolean,
    val byExploration: Boolean,
) {
    override fun equals(other: Any?): Boolean =
        other is GateAnswerFacts &&
            inputsHash.contentEquals(other.inputsHash) &&
            unitSource == other.unitSource &&
            unitDigest.contentEquals(other.unitDigest) &&
            unitKeyId == other.unitKeyId &&
            policyDigest.contentEquals(other.policyDigest) &&
            prepareId == other.prepareId &&
            explore == other.explore &&
            instruction == other.instruction &&
            exploreArm == other.exploreArm &&
            revealedDraw == other.revealedDraw &&
            byExploration == other.byExploration

    override fun hashCode(): Int = listOf(
        inputsHash.contentHashCode(), unitSource, unitDigest.contentHashCode(), unitKeyId,
        policyDigest.contentHashCode(), prepareId, explore, instruction, exploreArm, revealedDraw,
        byExploration,
    ).hashCode()
}

/**
 * What a seal binds the answer to. Digests are 32 raw bytes. `exploration` is an exploration seal
 * (`explore_refused` / `explore_prepared`).
 */
data class GateSealFacts(
    val caseDigest: ByteArray,
    val unitSource: String,
    val unitDigest: ByteArray,
    val policyDigest: ByteArray,
    val domain: String,
    val unitKeyId: String? = null,
    val prepareId: String? = null,
    val exploration: Boolean = false,
)
