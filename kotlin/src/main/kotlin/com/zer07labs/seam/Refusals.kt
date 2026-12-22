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

    /**
     * L0.5c: the answer is older than the gate_policy floor, or its projection differs from the cached policy, after the runtime's one retry.
     * Retry class `fallback`: ask again; the runtime applies the domain's fallback. Never applied client-side.
     */
    const val GATE_STALE_ANSWER_REASON = "GATE_STALE_ANSWER"

    /** L0.5c, FAILED_PRECONDITION: the domain is paused or withdrawn. Unprefixed on the wire. */
    const val GATE_PAUSED_REASON = "PAUSED"

    /**
     * L0.5c, INVALID_ARGUMENT: the case fails the domain's schema, or differs from the case its unit or
     * `prepare_id` is bound to. Unprefixed on the wire.
     */
    const val GATE_INVALID_CASE_REASON = "INVALID_CASE"

    /**
     * L0.5c, INVALID_ARGUMENT: the request used a decision-lifecycle field or verb this runtime does not
     * implement. Refused, never ignored; `metadata["field"]` names the field.
     */
    const val GATE_LIFECYCLE_NOT_BUILT_REASON = "GATE_LIFECYCLE_NOT_BUILT"

    /**
     * The eleven Gate codes (`GateRefusalCode::ALL`, L0.5c), in the runtime's declaration order. Three were
     * inserted after GATE_REJECTED, so positions moved: key on the value.
     */
    @JvmField
    val GATE_REFUSAL_REASONS: List<String> =
        listOf(
            GATE_DISAGREES_REASON,
            GATE_ESCALATE_REASON,
            GATE_UNAVAILABLE_REASON,
            GATE_INVALID_RESPONSE_REASON,
            GATE_REJECTED_REASON,
            GATE_STALE_ANSWER_REASON,
            GATE_PAUSED_REASON,
            GATE_INVALID_CASE_REASON,
            GATE_ANSWER_EXPIRED_REASON,
            GATE_ANSWER_LOST_REASON,
            GATE_LIFECYCLE_NOT_BUILT_REASON,
        )

    /**
     * How a client recovers from a Gate refusal: the runtime's `GateRetryClass`, carried as
     * `ErrorInfo.metadata["retry_class"]`. [wire] is the wire word.
     */
    enum class GateRetryClass(val wire: String) {
        /** Commit the answer's instruction under the same unit (GATE_DISAGREES). */
        COMPLY("comply"),

        /** Follow the flow's escalation path (GATE_ESCALATE). */
        ESCALATE("escalate"),

        /** Retry later with backoff (GATE_UNAVAILABLE, GATE_INVALID_RESPONSE). */
        RETRY_LATER("retry_later"),

        /** Fix the request; never resend it unchanged (GATE_REJECTED, INVALID_CASE). */
        FIX_INPUT("fix_input"),

        /** Ask again under the same decision id, then commit (the two act-by codes). */
        REASK("reask"),

        /** Ask again; the runtime applies the domain's fallback if still stale. Never applied client-side (GATE_STALE_ANSWER). */
        FALLBACK("fallback"),

        /** Wait for the domain's resume (PAUSED). */
        WAIT("wait"),

        /** The runtime lacks the feature: upgrade it, or stop sending the field (GATE_LIFECYCLE_NOT_BUILT). */
        UPGRADE("upgrade"),
    }

    private val GATE_RETRY_CLASS: Map<String, GateRetryClass> =
        mapOf(
            GATE_DISAGREES_REASON to GateRetryClass.COMPLY,
            GATE_ESCALATE_REASON to GateRetryClass.ESCALATE,
            GATE_UNAVAILABLE_REASON to GateRetryClass.RETRY_LATER,
            GATE_INVALID_RESPONSE_REASON to GateRetryClass.RETRY_LATER,
            GATE_REJECTED_REASON to GateRetryClass.FIX_INPUT,
            GATE_STALE_ANSWER_REASON to GateRetryClass.FALLBACK,
            GATE_PAUSED_REASON to GateRetryClass.WAIT,
            GATE_INVALID_CASE_REASON to GateRetryClass.FIX_INPUT,
            GATE_ANSWER_EXPIRED_REASON to GateRetryClass.REASK,
            GATE_ANSWER_LOST_REASON to GateRetryClass.REASK,
            GATE_LIFECYCLE_NOT_BUILT_REASON to GateRetryClass.UPGRADE,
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

    /**
     * What a Gate act-by refusal asks the client to do. Both re-issue the commit. Superseded by
     * [GateRetryClass], which covers all eleven codes; kept unchanged for existing callers.
     */
    enum class GateRetry {
        /** GATE_ANSWER_EXPIRED: get a fresh answer and seal again. */
        RESEAL,

        /** GATE_ANSWER_LOST: re-ask as a new attempt. */
        NEW_ATTEMPT,
    }

    /** An INVALID_ARGUMENT refusal: the content is over a limit; `metadata["reason_code"]` says which. */
    const val TOO_LARGE_REASON = "TOO_LARGE"

    /** A FAILED_PRECONDITION refusal: this runtime has no store for the content the call carries. */
    const val NO_CONTENT_STORE_REASON = "NO_CONTENT_STORE"

    /**
     * A refusal of the content of a call that no retry changes: `metadata["reason_code"]`. Send less content, or
     * send it to a runtime that can keep it. It never means that Seam is unavailable.
     */
    enum class FinalRefusal(val wire: String, internal val reason: String) {
        /** One entry is too large. */
        ENTRY_TOO_LARGE("entry_too_large", TOO_LARGE_REASON),

        /** The text of the session is over its budget. */
        TEXT_BUDGET("text_budget", TOO_LARGE_REASON),

        /** The session has too many messages. */
        TOO_MANY_MESSAGES("too_many_messages", TOO_LARGE_REASON),

        /** One part is too large. */
        PART_TOO_LARGE("part_too_large", TOO_LARGE_REASON),

        /** The record would have too many items. */
        TOO_MANY_ITEMS("too_many_items", TOO_LARGE_REASON),

        /** The runtime keeps no content. */
        NO_CONTENT_STORE("no_content_store", NO_CONTENT_STORE_REASON),
    }

    /**
     * The final refusal [t] carries, or `null`. Only the exact triples the runtime sends are final:
     * INVALID_ARGUMENT with `TOO_LARGE` and a size code, or FAILED_PRECONDITION with `NO_CONTENT_STORE` and
     * `no_content_store`. The byte budget (RESOURCE_EXHAUSTED) is not one: it passes, so that call may be retried.
     */
    @JvmStatic
    fun finalRefusal(t: Throwable?): FinalRefusal? {
        val info = TenantRouting.errorInfo(t ?: return null) ?: return null
        val code = info.metadataMap["reason_code"]
        val status = Status.fromThrowable(t).code
        return FinalRefusal.entries.firstOrNull {
            it.reason == info.reason && it.wire == code &&
                status == (if (it == FinalRefusal.NO_CONTENT_STORE) Status.Code.FAILED_PRECONDITION else Status.Code.INVALID_ARGUMENT)
        }
    }

    private val U32_DECIMAL = Regex("0|[1-9][0-9]{0,9}")

    /**
     * The Gate code [t] carries, or `null`. PAUSED and INVALID_CASE are recognised by exact match. An
     * unknown `GATE_` reason is returned raw: it is still a Gate refusal, never the outage class.
     */
    @JvmStatic
    fun gateRefusal(t: Throwable?): String? {
        if (t == null) return null
        return TenantRouting.errorInfo(t)?.reason?.takeIf {
            it.startsWith("GATE_") || it == GATE_PAUSED_REASON || it == GATE_INVALID_CASE_REASON
        }
    }

    /**
     * How to recover from the Gate refusal [t] carries, or `null`. A known code answers from the frozen table;
     * an unknown `GATE_` code answers with the wire `retry_class` when that is a known class, else `null`.
     */
    @JvmStatic
    fun gateRetryClass(t: Throwable?): GateRetryClass? {
        val code = gateRefusal(t) ?: return null
        GATE_RETRY_CLASS[code]?.let { return it }
        val raw = TenantRouting.errorInfo(t!!)?.metadataMap?.get("retry_class") ?: return null
        return GateRetryClass.entries.firstOrNull { it.wire == raw }
    }

    /**
     * The offending request field a Gate refusal names (`ErrorInfo.metadata["field"]`), or `null`. Never set
     * for the PrepareDecision verb's own refusal; `null` for anything not a Gate refusal.
     */
    @JvmStatic
    fun gateRefusalField(t: Throwable?): String? {
        if (gateRefusal(t) == null) return null
        return TenantRouting.errorInfo(t!!)?.metadataMap?.get("field")?.takeIf { it.isNotEmpty() }
    }

    /**
     * True when [t] is GATE_LIFECYCLE_NOT_BUILT: the runtime does not implement the decision-lifecycle field
     * or verb the call used. Upgrade the runtime, or stop sending it.
     */
    @JvmStatic
    fun isLifecycleNotBuilt(t: Throwable?): Boolean = gateRefusal(t) == GATE_LIFECYCLE_NOT_BUILT_REASON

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
