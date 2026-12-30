package com.zer07labs.seam

import com.google.gson.JsonObject
import java.nio.ByteBuffer
import java.security.MessageDigest

/**
 * The Gate body v2, and the answer in a Gate block (readers only).
 *
 * Spec (seam-runtime): `docs/specs/seam-gate-block.v2.md` (the body, `seam-gate-digest:v2`). Vectors:
 * `conformance/v7/gate_block_v2_vector.json`, `conformance/v8/vectors.json` and
 * `conformance/answer-v4/vectors.json`.
 *
 * ```text
 * gate_body (v2) = u8(0x02) ‖ u8(status) ‖ be64(timeout_ms) ‖ u8(on_outage) ‖ be64(requested_at_ms)
 *   answered:    ‖ u8(tag) ‖ payload                 (to the end of the body, 1..=65536 B)
 *   unavailable: ‖ u8(reason) ‖ be64(given_up_at_ms) (the body ends here)
 * gate_digest_v2 = SHA-256(be64(19) ‖ "seam-gate-digest:v2" ‖ gate_body)
 * ```
 *
 * Every be64 is unsigned (`ULong`, like the Gate v1 reader). Every refusal is a [CommitmentRefusal] whose
 * `rule` is the spec's rule name: `gate_v2_*` / `gate_block_*` (decode and tag rule) or `answer_unreadable`.
 *
 * Reader scope: [compactAnswerFacts] reads an answer v4 for its form alone. Its signature and its other rules are
 * [GateAnswerV4]'s.
 */
object GateBlockV2 {
    /** The version byte leading a Gate body v2 (inside the hashed body). */
    const val GATE_BODY_V2 = 0x02

    /** The Gate body v2 digest's domain tag (19 ASCII bytes). */
    const val GATE_DIGEST_DOMAIN_V2 = "seam-gate-digest:v2"

    /** The largest answered block payload (the bytes after the tag). */
    const val GATE_BLOCK_MAX_LEN = 65536

    /** Tag `0x04`: the payload is the compact form of an answer v4. */
    const val GATE_BLOCK_TAG_DECISION_API_V4 = 0x04

    /** Tag `0xFF`: test and fixture blocks only; never sealable. */
    const val GATE_BLOCK_TAG_TEST = 0xFF

    private val DOMAIN = GATE_DIGEST_DOMAIN_V2.toByteArray(Charsets.US_ASCII)

    private fun refused(rule: String) = CommitmentRefusal(rule)

    /** A strict reader; every overrun refuses with [refusal]. */
    private class Reader(val b: ByteArray, val refusal: String) {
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
     * The compact answer of an answered Gate body, by its block tag: tag `0x04` with a payload that starts
     * `0xD2 0x04`. Refuses `gate_block_not_answered`, `gate_block_tag04_prefix` (tag 4, another start),
     * `gate_block_tag_retired` (2 and 3: older answers, which nobody reads any more), `gate_block_tag_test`
     * (`0xFF`) and `gate_block_tag_unassigned`.
     */
    fun sealableAnswer(gate: GateBodyV2): ByteArray {
        val tag = gate.tag
        val payload = gate.payload
        if (gate.status != "answered" || tag == null || payload == null) throw refused("gate_block_not_answered")
        return when (tag and 0xFF) {
            GATE_BLOCK_TAG_DECISION_API_V4 -> {
                if (!GateAnswerV4.isCompact(payload)) throw refused("gate_block_tag04_prefix")
                payload.copyOf()
            }
            2, 3 -> throw refused("gate_block_tag_retired")
            GATE_BLOCK_TAG_TEST -> throw refused("gate_block_tag_test")
            else -> throw refused("gate_block_tag_unassigned")
        }
    }

    /** The `instruction.kind` words. */
    val INSTRUCTION_KINDS: List<String> = java.util.List.of("delegate", "option", "escalate", "refuse")

    /** The `explore.arm` words. */
    val EXPLORE_ARMS: List<String> = java.util.List.of("explore", "control")

    /**
     * The facts of a compact answer whose form is right (`compact_tag`, `compact_form`); any other is
     * `answer_unreadable`. It does not say that the answer is decision-api's or may be used: its signature and
     * its other rules are [GateAnswerV4.readCompact]'s, and the verdict on a record does not hang on them.
     */
    fun compactAnswerFacts(payload: ByteArray): GateAnswerFacts {
        val a = try {
            GateAnswerV4.compactObject(payload)
        } catch (e: CommitmentRefusal) {
            throw refused("answer_unreadable")
        }
        val unit = a.getAsJsonObject("unit")
        val instruction = a.getAsJsonObject("instruction")
        val arm = a.get("explore").takeUnless { it.isJsonNull }?.asJsonObject?.let { text(it, "arm") }
        return GateAnswerFacts(
            inputsHash = raw(text(a, "inputs_hash")!!),
            unitSource = text(unit, "source")!!,
            unitDigest = raw(text(unit, "digest")!!),
            unitKeyId = text(unit, "unit_key_id"),
            policyDigest = raw(text(a, "policy_digest")!!),
            prepareId = text(a, "prepare_id"),
            explore = arm != null,
            instruction = text(instruction, "kind")!!,
            exploreArm = arm,
            revealedDraw = text(a, "action") == "automate" && text(a, "path") == "explore" && arm == "explore",
            byExploration = text(instruction, "authority") == "exploration",
        )
    }

    private fun text(o: JsonObject, name: String): String? = o.get(name).takeUnless { it.isJsonNull }?.asString

    private fun raw(hash: String): ByteArray =
        hash.removePrefix("sha256:").chunked(2).map { it.toInt(16).toByte() }.toByteArray()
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
 * What a record's own rules, or a reader of the record, need of its answer. [unitKeyId] is set only for a
 * `business_event_id` unit. [instruction] is a [GateBlockV2.INSTRUCTION_KINDS] word; [exploreArm] a
 * [GateBlockV2.EXPLORE_ARMS] word, or `null` when the answer carries no `explore`. [revealedDraw] is a draw that
 * was acted on: action `automate`, path `explore` and arm `explore`. [byExploration] says that the answer's
 * authority is `exploration`, with or without an `explore` part.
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
