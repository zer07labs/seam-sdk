package com.zer07labs.seam

/**
 * The Gate body v4 (`0x04`): a person decided while the model was out (seal kind 7). Sealed under
 * `seam-commitment-digest:v8` only. Vectors: `conformance/gate-v4/vectors.json`.
 *
 * ```
 * gate_body (v4) = u8(0x04) ‖ u8(7) ‖ u8(reason) ‖ be64(outage_since_ms) ‖ be64(given_up_at_ms)
 *                ‖ be64(settings_confirmed_at_ms) ‖ be64(terms_rev) ‖ settings_digest[32]
 *                ‖ case_digest[32] ‖ expired_answer_digest[32] ‖ u8(len) ‖ domain[len]
 * ```
 *
 * It has no answer of the model. That the model was out is what the sealing server states under its own
 * signature, and no reader can prove it: show it as such, and never as `person_decided`.
 */
object GateBlockV4 {
    /** The version byte leading a Gate body v4 (inside the hashed body). */
    const val GATE_BODY_V4 = 0x04

    /** The seal kind word of a v4 body (wire byte 7), never of a v3 one. */
    const val PERSON_DECIDED_IN_OUTAGE = "person_decided_in_outage"

    /** Why there is no answer of the model, by wire byte. */
    val OUTAGE_REASONS: Map<Int, String> = mapOf(
        1 to "no answer in time",
        2 to "no connection",
        3 to "a server error",
        5 to "calls paused after failures in a row",
        11 to "closed after a restore",
        12 to "the model is not available",
    )

    private val DOMAIN_FORM = Regex("[A-Za-z0-9._:-]{1,128}")

    /**
     * Strictly decode a Gate body v4 (version byte included), in layout order. Throws [CommitmentRefusal]:
     * `gate_body_version`, `seal_kind`, `reason`, `time_order`, `digest_missing`, `domain`, `bytes_left_over` or
     * `cut_off`.
     */
    fun decodeGateBodyV4(body: ByteArray): GateBodyV4 {
        val r = SeamCrypto.Reader(body, 0, "cut_off")
        if (r.u8() != GATE_BODY_V4) throw CommitmentRefusal("gate_body_version")
        when (r.u8()) {
            7 -> Unit
            // The status byte of an older body that got the new number.
            1, 2 -> throw CommitmentRefusal("gate_body_version")
            else -> throw CommitmentRefusal("seal_kind")
        }
        val reason = r.u8()
        if (reason !in OUTAGE_REASONS) throw CommitmentRefusal("reason")
        val since = r.be64()
        val givenUp = r.be64()
        val confirmed = r.be64()
        if (givenUp < since || confirmed <= since) throw CommitmentRefusal("time_order")
        val termsRev = r.be64()
        val settings = r.take(32u)
        val case = r.take(32u)
        val expired = r.take(32u)
        if (settings.all { it == ZERO } || case.all { it == ZERO }) throw CommitmentRefusal("digest_missing")
        val n = r.u8()
        if (n !in 1..128) throw CommitmentRefusal("domain")
        val domain = r.take(n.toULong()).toString(Charsets.ISO_8859_1)
        if (!DOMAIN_FORM.matches(domain)) throw CommitmentRefusal("domain")
        r.done("bytes_left_over")
        return GateBodyV4(
            reason, since, givenUp, confirmed, termsRev, settings, case,
            expired.takeUnless { e -> e.all { it == ZERO } }, domain,
        )
    }

    private const val ZERO: Byte = 0
}

/**
 * One strictly decoded Gate body v4: what the sealing server states of the outage, and the case. [reason] is a key
 * of [GateBlockV4.OUTAGE_REASONS]; [caseDigest] is what the person signed for; [expiredAnswerDigest] is the last
 * signed answer about this case that ran out, `null` when there was none.
 */
class GateBodyV4 internal constructor(
    val reason: Int,
    val outageSinceMs: ULong,
    val givenUpAtMs: ULong,
    val settingsConfirmedAtMs: ULong,
    val termsRev: ULong,
    val settingsDigest: ByteArray,
    val caseDigest: ByteArray,
    val expiredAnswerDigest: ByteArray?,
    val domain: String,
)
