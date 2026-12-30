package com.zer07labs.seam

import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.security.MessageDigest

/**
 * The Gate body v3 (`seal_kind` and `unit_ref`), the v2/v3 seal-body dispatch, and the seal-kind cross-check
 * (decision lifecycle L1-rt-P2 P5a/P5b; person-decision-runtime T2/T3: readers only).
 *
 * Specs (seam-runtime): `docs/specs/seam-gate-block.v3.md` (layout, refusals, cross-checks) and
 * `docs/specs/person-decision.v1.md` (seal kind 6, `person_decided`). Vector:
 * `conformance/v7/gate_block_v3_vector.json`. An independent reading, sharing no code with the runtime:
 *
 * ```text
 * gate_body (v3) = u8(0x03) ‖ u8(1) ‖ be64(timeout_ms) ‖ u8(on_outage) ‖ be64(requested_at_ms)
 *                ‖ u8(seal_kind) ‖ u8(len) ‖ unit_ref[len] ‖ u8(tag) ‖ payload   (to the end of the body)
 * gate_digest_v2 = SHA-256(be64(19) ‖ "seam-gate-digest:v2" ‖ gate_body)        (unchanged domain)
 * ```
 *
 * `seal_kind` is numbered like `seam.api.v1` `SealStatus`: 1 `answer`, 3 `explore_refused`, 4
 * `explore_prepared`, 5 `gate_disagrees`, 6 `person_decided`. 2 (`GATE_UNAVAILABLE`) is not a kind (an
 * unavailable seal is always a v2 body); 0 and 7-255 are refused. Every refusal is a [CommitmentRefusal] whose
 * `rule` is the spec's rule name. Twin of Python `seam_sdk._gate_v3`.
 */
object GateBlockV3 {
    /** The version byte leading a Gate body v3 (inside the hashed body). */
    const val GATE_BODY_V3 = 0x03

    /** The seal kinds a v3 body may carry, by wire byte (= `seam.api.v1` `SealStatus` number). */
    val SEAL_KINDS: Map<Int, String> = java.util.Map.of(
        1, "answer",
        3, "explore_refused",
        4, "explore_prepared",
        5, "gate_disagrees",
        6, "person_decided",
    )

    /** `seam.api.v1` `SealStatus` → its word, `GATE_UNAVAILABLE` (2) included. */
    val SEAL_STATUS_WORDS: Map<Int, String> = SEAL_KINDS + (2 to "gate_unavailable")

    // A decision id is at most this many bytes (decision-api's attempt_id cap).
    private const val DECISION_ID_MAX = 128
    private val DOMAIN = GateBlockV2.GATE_DIGEST_DOMAIN_V2.toByteArray(Charsets.US_ASCII)

    private fun refused(rule: String) = CommitmentRefusal(rule)

    private fun onOutageWord(v: Int): String? = when (v) {
        1 -> "refuse_seal"
        2 -> "seal_gate_unavailable"
        3 -> "escalate"
        else -> null
    }

    private fun canonicalUnitRef(raw: ByteArray): String {
        if (raw.size > DECISION_ID_MAX) throw refused("gate_v3_unit_ref_invalid")
        val s = try {
            Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(raw))
                .toString()
        } catch (e: CharacterCodingException) {
            throw refused("gate_v3_unit_ref_invalid")
        }
        val parsed = try {
            SeamIds.parseDecisionId(s)
        } catch (e: SeamIds.InvalidDecisionIdException) {
            throw refused("gate_v3_unit_ref_invalid")
        }
        if (parsed.form != 2 || parsed.toString() != s) throw refused("gate_v3_unit_ref_invalid")
        return s
    }

    /**
     * Strictly decode a Gate body v3 (version byte included), in layout order, refusing at the first field
     * that fails (`seam_types::gate_v3::GateBodyV3::decode`): `gate_v3_unknown_version`,
     * `gate_v3_status_invalid` (any status but 1), `gate_v3_on_outage_invalid`, `gate_v3_seal_kind_invalid`,
     * `gate_v3_unit_ref_invalid` (not a canonical v2 decision id, or over 128 bytes), the three shape rules
     * (`gate_v3_not_canonical`, `gate_v3_prepared_unit_ref`, `gate_v3_person_decided_unit_ref`), then the block
     * (`gate_block_tag_reserved`, `gate_block_payload_empty`, `gate_block_payload_too_long`). Any overrun, an
     * absent block included, is `gate_v3_truncated`.
     */
    fun decodeGateBodyV3(body: ByteArray): GateBodyV3 {
        var i = 0
        fun take(n: Int): ByteArray {
            if (n > body.size - i) throw refused("gate_v3_truncated")
            val out = body.copyOfRange(i, i + n)
            i += n
            return out
        }
        fun u8(): Int = take(1)[0].toInt() and 0xFF
        fun be64(): ULong = ByteBuffer.wrap(take(8)).long.toULong()

        if (u8() != GATE_BODY_V3) throw refused("gate_v3_unknown_version")
        if (u8() != 1) throw refused("gate_v3_status_invalid")
        val timeoutMs = be64()
        val onOutage = onOutageWord(u8()) ?: throw refused("gate_v3_on_outage_invalid")
        val requestedAtMs = be64()
        val kind = SEAL_KINDS[u8()] ?: throw refused("gate_v3_seal_kind_invalid")
        val n = u8()
        val unitRef = if (n == 0) null else canonicalUnitRef(take(n))
        // The codec's three meaningless shapes (seam-gate-block.v3 §Cross-checks).
        if (kind == "answer" && unitRef == null) throw refused("gate_v3_not_canonical")
        if (kind == "explore_prepared" && unitRef != null) throw refused("gate_v3_prepared_unit_ref")
        if (kind == "person_decided" && unitRef != null) throw refused("gate_v3_person_decided_unit_ref")
        val tag = u8()
        val payload = body.copyOfRange(i, body.size)
        if (tag < 0x02) throw refused("gate_block_tag_reserved")
        if (payload.isEmpty()) throw refused("gate_block_payload_empty")
        if (payload.size > GateBlockV2.GATE_BLOCK_MAX_LEN) throw refused("gate_block_payload_too_long")
        return GateBodyV3(timeoutMs, onOutage, requestedAtMs, kind, unitRef, tag, payload)
    }

    /**
     * Decode a record's Gate seal body by its first byte: `0x02` a v2 body, `0x03` a v3 body, `0x04` a v4
     * body. An empty body, any other first byte, or an older body with a `0x04` in front is
     * `gate_seal_body_unknown_version` (`seam_types::gate_v3::GateSealBody::decode`).
     */
    fun decodeGateSealBody(body: ByteArray): GateSealBody {
        val raw = body.copyOf()
        return when (if (raw.isEmpty()) -1 else raw[0].toInt() and 0xFF) {
            GateBlockV2.GATE_BODY_V2 -> GateSealBody(2, GateBlockV2.decodeGateBodyV2(raw), null, null, raw)
            GATE_BODY_V3 -> GateSealBody(3, null, decodeGateBodyV3(raw), null, raw)
            GateBlockV4.GATE_BODY_V4 -> {
                if (raw.size > 1 && raw[1].toInt() in 1..2) throw refused("gate_seal_body_unknown_version")
                GateSealBody(4, null, null, GateBlockV4.decodeGateBodyV4(raw), raw)
            }
            else -> throw refused("gate_seal_body_unknown_version")
        }
    }

    /**
     * `seam-gate-digest:v2` (32 raw bytes) over a whole v2, v3 or v4 body, strictly decoded first: the domain
     * string is the same for each, and the version byte is inside the hashed body.
     */
    fun gateSealDigest(body: ByteArray): ByteArray = decodeGateSealBody(body).digest

    internal fun digestV2(raw: ByteArray): ByteArray {
        val h = MessageDigest.getInstance("SHA-256")
        h.update(ByteBuffer.allocate(8).putLong(DOMAIN.size.toLong()).array())
        h.update(DOMAIN)
        h.update(raw)
        return h.digest()
    }

    /**
     * The answer facts a Gate seal body carries: its block holds an answer v4 whose form is right.
     * `null` for an unavailable seal, a v4 body, any other tag, or an unreadable answer.
     */
    fun answerFactsOf(gate: GateSealBody): GateAnswerFacts? =
        if (gate.v4 != null) null else try {
            GateBlockV2.compactAnswerFacts(GateBlockV2.sealableAnswer(gate.asV2Shape()))
        } catch (e: CommitmentRefusal) {
            null
        }

    /** `read` or `not_read` for a Gate body with an answer, else `null`. */
    internal fun answerWordOf(gate: GateSealBody?): String? = when {
        gate == null || !gate.answered -> null
        answerFactsOf(gate) == null -> "not_read"
        else -> "read"
    }

    private fun v2Id(text: String): SeamIds.DecisionId {
        val parsed = SeamIds.parseDecisionId(text)
        if (parsed.form != 2) throw SeamIds.InvalidDecisionIdException("not a v2 decision id")
        return parsed
    }

    /**
     * The reader's cross-check of a Gate seal against its record and answer (seam-runtime
     * `gate_answer::check_seal_kind`), in the runtime's order and with its rule names:
     *
     * - `person_decided`: an action (`seal_empty_action`), an `escalate` answer
     *   (`seal_person_decided_not_escalate`), no `explore` (`seal_person_decided_with_explore`), no `unit_ref`
     *   (`gate_v3_person_decided_unit_ref`);
     * - `answer` over an `escalate` answer: `seal_answer_on_escalate`;
     * - `explore_prepared`: an empty action (`seal_prepared_with_action`), over a revealed draw
     *   (`seal_prepared_not_drawn`), no `unit_ref` (`seal_prepared_with_unit_ref`);
     * - every other kind needs an action (`seal_empty_action`); `explore_refused` needs `explore`
     *   (`seal_refused_without_explore`) and `gate_disagrees` its absence (`seal_disagrees_with_explore`);
     * - a `unit_ref` names another record (`seal_unit_ref_self`) of the same tenant (`seal_unit_ref_tenant`)
     *   and, on a `decision_id` unit, SHA-256 of its text is the answer's unit digest (`seal_unit_ref_mismatch`).
     *
     * [recordId] is the decision id the record is bound to (canonical v2 text), or `null` when it is not known: then
     * only the two rules that compare [unitRef] with it are left out. Throws [CommitmentRefusal];
     * a [recordId] or [unitRef] that is not a v2 decision id throws [SeamIds.InvalidDecisionIdException].
     */
    fun checkSealKind(
        kind: String,
        recordId: String?,
        unitRef: String?,
        sealedAction: String,
        answer: GateAnswerFacts,
    ) {
        val empty = sealedAction.isEmpty()
        when {
            // Sealed in an outage: there is no answer to check against.
            kind == GateBlockV4.PERSON_DECIDED_IN_OUTAGE -> throw refused("seal_person_decided_not_escalate")
            kind == "person_decided" -> {
                if (empty) throw refused("seal_empty_action")
                if (answer.instruction != "escalate") throw refused("seal_person_decided_not_escalate")
                if (answer.exploreArm != null || answer.byExploration) {
                    throw refused("seal_person_decided_with_explore")
                }
                if (unitRef != null) throw refused("gate_v3_person_decided_unit_ref")
            }
            kind == "answer" && !empty && answer.instruction == "escalate" ->
                throw refused("seal_answer_on_escalate")
            kind == "explore_prepared" -> {
                if (!empty) throw refused("seal_prepared_with_action")
                if (!answer.revealedDraw) throw refused("seal_prepared_not_drawn")
                if (unitRef != null) throw refused("seal_prepared_with_unit_ref")
            }
            empty -> throw refused("seal_empty_action")
            kind == "explore_refused" && answer.exploreArm == null -> throw refused("seal_refused_without_explore")
            kind == "gate_disagrees" && answer.exploreArm != null -> throw refused("seal_disagrees_with_explore")
        }
        if (unitRef != null) {
            val ref = v2Id(unitRef)
            if (recordId != null) {
                val rec = v2Id(recordId)
                if (ref.toString() == rec.toString()) throw refused("seal_unit_ref_self")
                if (ref.tenant != rec.tenant) throw refused("seal_unit_ref_tenant")
            }
            if (answer.unitSource == "decision_id" &&
                !MessageDigest.isEqual(
                    MessageDigest.getInstance("SHA-256").digest(ref.toString().toByteArray(Charsets.UTF_8)),
                    answer.unitDigest,
                )
            ) {
                throw refused("seal_unit_ref_mismatch")
            }
        }
    }
}

/**
 * One strictly decoded Gate body v3: always answered. [sealKind] is a [GateBlockV3.SEAL_KINDS] word; [unitRef]
 * the canonical decision id the seal names (`null` for none). [tag] / [payload] are decision-api's opaque
 * block, exactly as in v2.
 */
data class GateBodyV3(
    val timeoutMs: ULong,
    val onOutage: String,
    val requestedAtMs: ULong,
    val sealKind: String,
    val unitRef: String?,
    val tag: Int,
    val payload: ByteArray,
) {
    override fun equals(other: Any?): Boolean =
        other is GateBodyV3 && timeoutMs == other.timeoutMs && onOutage == other.onOutage &&
            requestedAtMs == other.requestedAtMs && sealKind == other.sealKind && unitRef == other.unitRef &&
            tag == other.tag && payload.contentEquals(other.payload)

    override fun hashCode(): Int =
        listOf(timeoutMs, onOutage, requestedAtMs, sealKind, unitRef, tag, payload.contentHashCode()).hashCode()
}

/**
 * The Gate body a v7 or v8 record seals: [version] 2 ([v2] set), 3 ([v3] set) or, under v8 only, 4 ([v4] set).
 * [raw] is the exact body bytes (the `seam-gate-digest:v2` input).
 */
class GateSealBody internal constructor(
    val version: Int,
    val v2: GateBodyV2?,
    val v3: GateBodyV3?,
    val v4: GateBodyV4?,
    raw: ByteArray,
) {
    private val bytes = raw.copyOf()

    /** The exact body bytes. */
    val raw: ByteArray get() = bytes.copyOf()

    /**
     * `answer` for an answered v2 body, `null` for an unavailable one, the v3 kind, or `person_decided_in_outage` for
     * a v4 body.
     */
    val sealKind: String?
        get() = when {
            v4 != null -> GateBlockV4.PERSON_DECIDED_IN_OUTAGE
            v3 != null -> v3.sealKind
            else -> if (v2?.status == "answered") "answer" else null
        }

    /** Whether a person decided, with the model's answer (kind 6) or in an outage (kind 7). */
    internal val personSealed: Boolean get() = v4 != null || v3?.sealKind == "person_decided"

    /** The v3 `unit_ref`, `null` on a v2 or v4 body. */
    val unitRef: String? get() = v3?.unitRef

    /** Whether the body carries an answered block (every v3 body does, no v4 body does). */
    val answered: Boolean get() = v3 != null || v2?.status == "answered"

    /** `seam-gate-digest:v2` over [raw] (32 raw bytes). */
    val digest: ByteArray get() = GateBlockV3.digestV2(bytes)

    /** The body in v2's shape, so the v2 tag rule ([GateBlockV2.sealableAnswer]) reads either version. Not for a v4 body. */
    internal fun asV2Shape(): GateBodyV2 =
        v2 ?: v3!!.let { GateBodyV2("answered", it.timeoutMs, it.onOutage, it.requestedAtMs, it.tag, it.payload) }
}
