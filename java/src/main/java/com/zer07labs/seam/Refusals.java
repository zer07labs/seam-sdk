package com.zer07labs.seam;

import com.google.rpc.ErrorInfo;
import io.grpc.Status;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.regex.Pattern;

/**
 * Stage B (runtime 0.162.0) refusal classification: the Gate refusal codes, STEP_GAP and the refused
 * admission challenge.
 *
 * <p>Every classifier keys on the Seam-domain {@code ErrorInfo.reason} ({@link TenantRouting#errorInfo}),
 * never on the gRPC status alone: the same Gate reason under ABORTED and under FAILED_PRECONDITION
 * classifies the same, and an ABORTED with no Gate reason is not a Gate refusal. The runtime maps
 * GATE_UNAVAILABLE to UNAVAILABLE, GATE_ANSWER_LOST to ABORTED (its only ABORTED), and every other Gate
 * code to FAILED_PRECONDITION. None of them carries RetryInfo.
 */
public final class Refusals {
    private Refusals() {}

    public static final String GATE_DISAGREES_REASON = "GATE_DISAGREES";
    public static final String GATE_ESCALATE_REASON = "GATE_ESCALATE";
    /** The one Gate outage class: the only Gate code a FAIL_OPEN policy may run ungated. */
    public static final String GATE_UNAVAILABLE_REASON = "GATE_UNAVAILABLE";
    public static final String GATE_INVALID_RESPONSE_REASON = "GATE_INVALID_RESPONSE";
    public static final String GATE_REJECTED_REASON = "GATE_REJECTED";
    /** The Gate answer's act-by passed before the seal: get a fresh answer and seal again. */
    public static final String GATE_ANSWER_EXPIRED_REASON = "GATE_ANSWER_EXPIRED";
    /** ABORTED: the Gate answer was lost, nothing sealed. Re-ask as a new attempt; never the outage path. */
    public static final String GATE_ANSWER_LOST_REASON = "GATE_ANSWER_LOST";
    /**
     * L0.5c: the answer is older than the gate_policy floor, or its projection differs from the cached policy, after the runtime's one retry.
     * Retry class {@code fallback}: ask again; the runtime applies the domain's fallback. Never applied client-side.
     */
    public static final String GATE_STALE_ANSWER_REASON = "GATE_STALE_ANSWER";
    /** L0.5c, FAILED_PRECONDITION: the domain is paused or withdrawn. Unprefixed on the wire. */
    public static final String GATE_PAUSED_REASON = "PAUSED";
    /**
     * L0.5c, INVALID_ARGUMENT: the case fails the domain's schema, or differs from the case its unit or
     * {@code prepare_id} is bound to. Unprefixed on the wire.
     */
    public static final String GATE_INVALID_CASE_REASON = "INVALID_CASE";
    /**
     * L0.5c, INVALID_ARGUMENT: the request used a decision-lifecycle field or verb this runtime does not
     * implement. Refused, never ignored; {@code metadata["field"]} names the field.
     */
    public static final String GATE_LIFECYCLE_NOT_BUILT_REASON = "GATE_LIFECYCLE_NOT_BUILT";

    /**
     * The eleven Gate codes ({@code GateRefusalCode::ALL}, L0.5c), in the runtime's declaration order. Three
     * were inserted after GATE_REJECTED, so positions moved: key on the value.
     */
    public static final List<String> GATE_REFUSAL_REASONS =
            List.of(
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
                    GATE_LIFECYCLE_NOT_BUILT_REASON);

    /**
     * How a client recovers from a Gate refusal: the runtime's {@code GateRetryClass}, carried as {@code
     * ErrorInfo.metadata["retry_class"]}. {@link #wire()} is the wire word.
     */
    public enum GateRetryClass {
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
        UPGRADE("upgrade");

        private final String wire;

        GateRetryClass(String wire) {
            this.wire = wire;
        }

        /** The wire word. */
        public String wire() {
            return wire;
        }

        static Optional<GateRetryClass> fromWire(String w) {
            for (GateRetryClass c : values()) if (c.wire.equals(w)) return Optional.of(c);
            return Optional.empty();
        }
    }

    private static final Map<String, GateRetryClass> GATE_RETRY_CLASS =
            Map.ofEntries(
                    Map.entry(GATE_DISAGREES_REASON, GateRetryClass.COMPLY),
                    Map.entry(GATE_ESCALATE_REASON, GateRetryClass.ESCALATE),
                    Map.entry(GATE_UNAVAILABLE_REASON, GateRetryClass.RETRY_LATER),
                    Map.entry(GATE_INVALID_RESPONSE_REASON, GateRetryClass.RETRY_LATER),
                    Map.entry(GATE_REJECTED_REASON, GateRetryClass.FIX_INPUT),
                    Map.entry(GATE_STALE_ANSWER_REASON, GateRetryClass.FALLBACK),
                    Map.entry(GATE_PAUSED_REASON, GateRetryClass.WAIT),
                    Map.entry(GATE_INVALID_CASE_REASON, GateRetryClass.FIX_INPUT),
                    Map.entry(GATE_ANSWER_EXPIRED_REASON, GateRetryClass.REASK),
                    Map.entry(GATE_ANSWER_LOST_REASON, GateRetryClass.REASK),
                    Map.entry(GATE_LIFECYCLE_NOT_BUILT_REASON, GateRetryClass.UPGRADE));

    /**
     * A FAILED_PRECONDITION refusal: a step arrived past a gap in the transcript the server holds;
     * {@code metadata["last_step_held"]} is the highest step it holds. Not written until SB-F6.
     */
    public static final String STEP_GAP_REASON = "STEP_GAP";

    /**
     * The two runtime texts of a refused admission nonce. Not test-pinned runtime-side, so a logging hint
     * only ({@link #refusedChallengeHint}), never what a decision keys on.
     */
    public static final List<String> REFUSED_CHALLENGE_TEXTS =
            List.of("unknown or already-used admission challenge", "admission challenge expired");

    /**
     * What a Gate act-by refusal asks the client to do. Both re-issue the commit. Superseded by {@link
     * GateRetryClass}, which covers all eleven codes; kept unchanged for existing callers.
     */
    public enum GateRetry {
        /** GATE_ANSWER_EXPIRED: get a fresh answer and seal again. */
        RESEAL,
        /** GATE_ANSWER_LOST: re-ask as a new attempt. */
        NEW_ATTEMPT
    }

    private static final Pattern U32_DECIMAL = Pattern.compile("0|[1-9][0-9]{0,9}");

    /**
     * The Gate code {@code t} carries, or empty. PAUSED and INVALID_CASE are recognised by exact match. An
     * unknown {@code GATE_} reason is returned raw: it is still a Gate refusal, never the outage class.
     */
    public static Optional<String> gateRefusal(Throwable t) {
        if (t == null) return Optional.empty();
        return TenantRouting.errorInfo(t)
                .map(ErrorInfo::getReason)
                .filter(
                        r ->
                                r.startsWith("GATE_")
                                        || r.equals(GATE_PAUSED_REASON)
                                        || r.equals(GATE_INVALID_CASE_REASON));
    }

    /**
     * How to recover from the Gate refusal {@code t} carries, or empty. A known code answers from the frozen
     * table; an unknown {@code GATE_} code answers with the wire {@code retry_class} when that is a known
     * class, else empty (handle it generically).
     */
    public static Optional<GateRetryClass> gateRetryClass(Throwable t) {
        Optional<String> code = gateRefusal(t);
        if (code.isEmpty()) return Optional.empty();
        GateRetryClass known = GATE_RETRY_CLASS.get(code.get());
        if (known != null) return Optional.of(known);
        String raw = TenantRouting.errorInfo(t).get().getMetadataMap().get("retry_class");
        return raw == null ? Optional.empty() : GateRetryClass.fromWire(raw);
    }

    /**
     * The offending request field a Gate refusal names ({@code ErrorInfo.metadata["field"]}), or empty.
     * Never set for the PrepareDecision verb's own refusal; empty for anything not a Gate refusal.
     */
    public static Optional<String> gateRefusalField(Throwable t) {
        if (gateRefusal(t).isEmpty()) return Optional.empty();
        String f = TenantRouting.errorInfo(t).get().getMetadataMap().get("field");
        return f == null || f.isEmpty() ? Optional.empty() : Optional.of(f);
    }

    /**
     * True when {@code t} is GATE_LIFECYCLE_NOT_BUILT: the runtime does not implement the decision-lifecycle
     * field or verb the call used. Upgrade the runtime, or stop sending it.
     */
    public static boolean isLifecycleNotBuilt(Throwable t) {
        return gateRefusal(t).filter(GATE_LIFECYCLE_NOT_BUILT_REASON::equals).isPresent();
    }

    /** True only for GATE_UNAVAILABLE, under any status. EXPIRED and LOST are never the outage class. */
    public static boolean isGateOutage(Throwable t) {
        return gateRefusal(t).filter(GATE_UNAVAILABLE_REASON::equals).isPresent();
    }

    /** RESEAL for GATE_ANSWER_EXPIRED, NEW_ATTEMPT for GATE_ANSWER_LOST, empty otherwise. */
    public static Optional<GateRetry> gateRetry(Throwable t) {
        String code = gateRefusal(t).orElse("");
        if (code.equals(GATE_ANSWER_EXPIRED_REASON)) return Optional.of(GateRetry.RESEAL);
        if (code.equals(GATE_ANSWER_LOST_REASON)) return Optional.of(GateRetry.NEW_ATTEMPT);
        return Optional.empty();
    }

    /**
     * {@code last_step_held} of a STEP_GAP refusal, or empty: also when the metadata is missing or not a
     * canonical decimal u32. A resend point is never guessed.
     */
    public static OptionalLong stepGap(Throwable t) {
        if (t == null) return OptionalLong.empty();
        Optional<ErrorInfo> info = TenantRouting.errorInfo(t);
        if (info.isEmpty() || !STEP_GAP_REASON.equals(info.get().getReason())) return OptionalLong.empty();
        String raw = info.get().getMetadataMap().get("last_step_held");
        if (raw == null || !U32_DECIMAL.matcher(raw).matches()) return OptionalLong.empty();
        long v = Long.parseLong(raw);
        return v <= 0xFFFF_FFFFL ? OptionalLong.of(v) : OptionalLong.empty();
    }

    /**
     * True when {@code t} refused a call's admission presentation: UNAUTHENTICATED. The remedy is a fresh
     * challenge, then the call again. Meaningful only for a call that carried a presentation; the runtime
     * gives every ticket and nonce failure one class, so this does not key on the text.
     */
    public static boolean isRefusedChallenge(Throwable t) {
        return t != null && Status.fromThrowable(t).getCode() == Status.Code.UNAUTHENTICATED;
    }

    /** The content of a decision is over a fixed limit; {@code metadata["reason_code"]} says which. */
    public static final String TOO_LARGE_REASON = "TOO_LARGE";
    /** The runtime has no store for the content the decision came with. */
    public static final String NO_CONTENT_STORE_REASON = "NO_CONTENT_STORE";

    /** The {@code reason_code} values a {@code TOO_LARGE} refusal names. */
    public static final List<String> TOO_LARGE_CODES =
            List.of("entry_too_large", "text_budget", "too_many_messages", "part_too_large", "too_many_items");

    /** The one {@code reason_code} a {@code NO_CONTENT_STORE} refusal names. */
    public static final String NO_CONTENT_STORE_CODE = "no_content_store";

    /**
     * A refusal of the decision's content that the same request always gets again. {@code reasonCode} is
     * the exact cause, or {@code null} when the runtime named none.
     */
    public record FinalRefusal(String reason, String reasonCode) {}

    /**
     * The final content refusal {@code t} carries, or empty. Never retry one, and never treat it as an
     * outage: the request has to change. A byte budget (RESOURCE_EXHAUSTED without one of these reasons)
     * is not final and may be retried. Only the exact triples the runtime sends are final: INVALID_ARGUMENT
     * with {@code TOO_LARGE} and one of {@link #TOO_LARGE_CODES}, or FAILED_PRECONDITION with {@code
     * NO_CONTENT_STORE} and {@code no_content_store}.
     */
    public static Optional<FinalRefusal> finalRefusal(Throwable t) {
        if (t == null) return Optional.empty();
        Status.Code status = Status.fromThrowable(t).getCode();
        return TenantRouting.errorInfo(t)
                .filter(i -> {
                    String code = i.getMetadataMap().get("reason_code");
                    if (NO_CONTENT_STORE_CODE.equals(code)) {
                        return status == Status.Code.FAILED_PRECONDITION
                                && NO_CONTENT_STORE_REASON.equals(i.getReason());
                    }
                    // List.of(...).contains(null) throws: a missing reason_code is simply not final.
                    return code != null
                            && TOO_LARGE_CODES.contains(code)
                            && status == Status.Code.INVALID_ARGUMENT
                            && TOO_LARGE_REASON.equals(i.getReason());
                })
                .map(i -> new FinalRefusal(i.getReason(), i.getMetadataMap().get("reason_code")));
    }

    /** Which {@link #REFUSED_CHALLENGE_TEXTS} entry an UNAUTHENTICATED {@code t} carries, or empty. A hint. */
    public static Optional<String> refusedChallengeHint(Throwable t) {
        if (!isRefusedChallenge(t)) return Optional.empty();
        String msg = Status.fromThrowable(t).getDescription();
        if (msg == null) return Optional.empty();
        return REFUSED_CHALLENGE_TEXTS.stream().filter(msg::contains).findFirst();
    }
}
