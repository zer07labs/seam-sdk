package com.zer07labs.seam

import io.grpc.Status

/**
 * Stage B (runtime 0.162.0) refusal classification: the Gate refusal codes, STEP_GAP and the refused
 * admission challenge.
 *
 * Every classifier keys on the Seam-domain `ErrorInfo.reason` ([TenantRouting.errorInfo]), never on the
 * gRPC status alone: the same Gate reason under ABORTED and under FAILED_PRECONDITION classifies the same,
 * and an ABORTED with no Gate reason is not a Gate refusal. The runtime maps GATE_UNAVAILABLE to
 * UNAVAILABLE, GATE_ANSWER_LOST to ABORTED (its only ABORTED), and every other Gate code to
 * FAILED_PRECONDITION. None of them carries RetryInfo.
 */
object Refusals {
    const val GATE_DISAGREES_REASON = "GATE_DISAGREES"
    const val GATE_ESCALATE_REASON = "GATE_ESCALATE"

    /** The one Gate outage class: the only Gate code a FAIL_OPEN policy may run ungated. */
    const val GATE_UNAVAILABLE_REASON = "GATE_UNAVAILABLE"
    const val GATE_INVALID_RESPONSE_REASON = "GATE_INVALID_RESPONSE"
    const val GATE_REJECTED_REASON = "GATE_REJECTED"

    /** The Gate answer's act-by passed before the seal: get a fresh answer and seal again. */
    const val GATE_ANSWER_EXPIRED_REASON = "GATE_ANSWER_EXPIRED"

    /** ABORTED: the Gate answer was lost, nothing sealed. Re-ask as a new attempt; never the outage path. */
    const val GATE_ANSWER_LOST_REASON = "GATE_ANSWER_LOST"

    /** The Gate codes at runtime 0.162.0 (`GateRefusalCode::ALL`), in its declaration order. */
    @JvmField
    val GATE_REFUSAL_REASONS: List<String> =
        listOf(
            GATE_DISAGREES_REASON,
            GATE_ESCALATE_REASON,
            GATE_UNAVAILABLE_REASON,
            GATE_INVALID_RESPONSE_REASON,
            GATE_REJECTED_REASON,
            GATE_ANSWER_EXPIRED_REASON,
            GATE_ANSWER_LOST_REASON,
        )

    /**
     * A FAILED_PRECONDITION refusal: a step arrived past a gap in the transcript the server holds;
     * `metadata["last_step_held"]` is the highest step it holds. Not written until SB-F6.
     */
    const val STEP_GAP_REASON = "STEP_GAP"

    /**
     * The two runtime texts of a refused admission nonce. Not test-pinned runtime-side, so a logging hint
     * only ([refusedChallengeHint]), never what a decision keys on.
     */
    @JvmField
    val REFUSED_CHALLENGE_TEXTS: List<String> =
        listOf("unknown or already-used admission challenge", "admission challenge expired")

    /** What a Gate refusal asks the client to do. Both re-issue the commit. */
    enum class GateRetry {
        /** GATE_ANSWER_EXPIRED: get a fresh answer and seal again. */
        RESEAL,

        /** GATE_ANSWER_LOST: re-ask as a new attempt. */
        NEW_ATTEMPT,
    }

    private val U32_DECIMAL = Regex("0|[1-9][0-9]{0,9}")

    /**
     * The Gate code [t] carries, or `null`. An unknown `GATE_` reason is returned raw: it is still a Gate
     * refusal, never the outage class.
     */
    @JvmStatic
    fun gateRefusal(t: Throwable?): String? {
        if (t == null) return null
        return TenantRouting.errorInfo(t)?.reason?.takeIf { it.startsWith("GATE_") }
    }

    /** True only for GATE_UNAVAILABLE, under any status. EXPIRED and LOST are never the outage class. */
    @JvmStatic
    fun isGateOutage(t: Throwable?): Boolean = gateRefusal(t) == GATE_UNAVAILABLE_REASON

    /** [GateRetry.RESEAL] for GATE_ANSWER_EXPIRED, [GateRetry.NEW_ATTEMPT] for GATE_ANSWER_LOST, else `null`. */
    @JvmStatic
    fun gateRetry(t: Throwable?): GateRetry? =
        when (gateRefusal(t)) {
            GATE_ANSWER_EXPIRED_REASON -> GateRetry.RESEAL
            GATE_ANSWER_LOST_REASON -> GateRetry.NEW_ATTEMPT
            else -> null
        }

    /**
     * `last_step_held` of a STEP_GAP refusal, or `null`: also when the metadata is missing or not a
     * canonical decimal u32. A resend point is never guessed.
     */
    @JvmStatic
    fun stepGap(t: Throwable?): Long? {
        if (t == null) return null
        val info = TenantRouting.errorInfo(t) ?: return null
        if (info.reason != STEP_GAP_REASON) return null
        val raw = info.metadataMap["last_step_held"] ?: return null
        if (!U32_DECIMAL.matches(raw)) return null
        val v = raw.toLong()
        return if (v <= 0xFFFF_FFFFL) v else null
    }

    /**
     * True when [t] refused a call's admission presentation: UNAUTHENTICATED. The remedy is a fresh
     * challenge, then the call again. Meaningful only for a call that carried a presentation; the runtime
     * gives every ticket and nonce failure one class, so this does not key on the text.
     */
    @JvmStatic
    fun isRefusedChallenge(t: Throwable?): Boolean =
        t != null && Status.fromThrowable(t).code == Status.Code.UNAUTHENTICATED

    /** Which [REFUSED_CHALLENGE_TEXTS] entry an UNAUTHENTICATED [t] carries, or `null`. A hint only. */
    @JvmStatic
    fun refusedChallengeHint(t: Throwable?): String? {
        if (!isRefusedChallenge(t)) return null
        val msg = Status.fromThrowable(t).description ?: return null
        return REFUSED_CHALLENGE_TEXTS.firstOrNull { msg.contains(it) }
    }
}
