package com.zer07labs.seam;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.google.protobuf.Any;
import com.google.rpc.ErrorInfo;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.protobuf.StatusProto;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import org.junit.jupiter.api.Test;

/** Stage B refusal classification, mirroring python/tests/test_refusals.py. */
class RefusalsTest {
    private static final String DOMAIN = "seam.zer07labs.com";

    private static StatusRuntimeException refused(
            Status.Code code, String reason, String domain, Map<String, String> md) {
        ErrorInfo info =
                ErrorInfo.newBuilder().setReason(reason).setDomain(domain).putAllMetadata(md).build();
        com.google.rpc.Status st =
                com.google.rpc.Status.newBuilder()
                        .setCode(code.value())
                        .setMessage("refused")
                        .addDetails(Any.pack(info))
                        .build();
        return StatusProto.toStatusRuntimeException(st);
    }

    private static StatusRuntimeException gate(Status.Code code, String reason) {
        return refused(code, reason, DOMAIN, Map.of());
    }

    @Test
    void theGateReasonsAreTheRuntimesElevenInOrder() {
        assertEquals(
                List.of("GATE_DISAGREES", "GATE_ESCALATE", "GATE_UNAVAILABLE", "GATE_INVALID_RESPONSE",
                        "GATE_REJECTED", "GATE_STALE_ANSWER", "PAUSED", "INVALID_CASE", "GATE_ANSWER_EXPIRED",
                        "GATE_ANSWER_LOST", "GATE_LIFECYCLE_NOT_BUILT"),
                Refusals.GATE_REFUSAL_REASONS);
    }

    @Test
    void eachGateCodeClassifiesByItsReasonUnderAnyStatus() {
        Object[][] table = {
            {"GATE_DISAGREES", Status.Code.FAILED_PRECONDITION, null},
            {"GATE_ESCALATE", Status.Code.FAILED_PRECONDITION, null},
            {"GATE_UNAVAILABLE", Status.Code.UNAVAILABLE, null},
            {"GATE_INVALID_RESPONSE", Status.Code.FAILED_PRECONDITION, null},
            {"GATE_REJECTED", Status.Code.FAILED_PRECONDITION, null},
            {"GATE_ANSWER_EXPIRED", Status.Code.FAILED_PRECONDITION, Refusals.GateRetry.RESEAL},
            {"GATE_ANSWER_LOST", Status.Code.ABORTED, Refusals.GateRetry.NEW_ATTEMPT},
            {"GATE_STALE_ANSWER", Status.Code.FAILED_PRECONDITION, null},
            {"PAUSED", Status.Code.FAILED_PRECONDITION, null},
            {"INVALID_CASE", Status.Code.INVALID_ARGUMENT, null},
            {"GATE_LIFECYCLE_NOT_BUILT", Status.Code.INVALID_ARGUMENT, null},
        };
        for (Object[] row : table) {
            String reason = (String) row[0];
            for (Status.Code s :
                    List.of((Status.Code) row[1], Status.Code.FAILED_PRECONDITION, Status.Code.ABORTED,
                            Status.Code.UNAVAILABLE, Status.Code.INTERNAL)) {
                StatusRuntimeException e = gate(s, reason);
                assertEquals(Optional.of(reason), Refusals.gateRefusal(e), reason + " " + s);
                assertEquals(Optional.ofNullable((Refusals.GateRetry) row[2]), Refusals.gateRetry(e));
                assertEquals(reason.equals("GATE_UNAVAILABLE"), Refusals.isGateOutage(e), reason + " " + s);
            }
        }
    }

    @Test
    void theActByCodesAreNeverTheOutageClass() {
        assertFalse(Refusals.isGateOutage(gate(Status.Code.FAILED_PRECONDITION, "GATE_ANSWER_EXPIRED")));
        assertFalse(Refusals.isGateOutage(gate(Status.Code.ABORTED, "GATE_ANSWER_LOST")));
        assertTrue(Refusals.isGateOutage(gate(Status.Code.UNAVAILABLE, "GATE_UNAVAILABLE")));
    }

    @Test
    void anUnknownCodeABareAbortedAForeignDomainAndNonRpcValues() {
        StatusRuntimeException unknown = gate(Status.Code.FAILED_PRECONDITION, "GATE_SOMETHING_NEW");
        assertEquals(Optional.of("GATE_SOMETHING_NEW"), Refusals.gateRefusal(unknown));
        assertEquals(Optional.empty(), Refusals.gateRetry(unknown));
        assertFalse(Refusals.isGateOutage(unknown));
        List<Throwable> none =
                java.util.Arrays.asList(
                        Status.ABORTED.withDescription("aborted").asRuntimeException(),
                        refused(Status.Code.ABORTED, "GATE_ANSWER_LOST", "example.com", Map.of()),
                        new RuntimeException("GATE_ANSWER_LOST"),
                        null);
        for (Throwable t : none) {
            assertEquals(Optional.empty(), Refusals.gateRefusal(t));
            assertEquals(Optional.empty(), Refusals.gateRetry(t));
            assertFalse(Refusals.isGateOutage(t));
            assertEquals(OptionalLong.empty(), Refusals.stepGap(t));
        }
        assertFalse(Refusals.isRefusedChallenge(null));
        assertEquals(Optional.empty(), Refusals.refusedChallengeHint(null));
    }

    @Test
    void stepGapReadsOnlyACanonicalDecimalU32() {
        Object[][] table = {
            {"0", 0L}, {"7", 7L}, {"4294967295", 4294967295L}, {"4294967296", null},
            {"99999999999", null}, {"07", null}, {"-1", null}, {"+1", null}, {" 7", null},
            {"1e3", null}, {"", null}, {"٣", null},
        };
        for (Object[] row : table) {
            OptionalLong got =
                    Refusals.stepGap(
                            refused(Status.Code.FAILED_PRECONDITION, "STEP_GAP", DOMAIN,
                                    Map.of("last_step_held", (String) row[0])));
            OptionalLong want = row[1] == null ? OptionalLong.empty() : OptionalLong.of((Long) row[1]);
            assertEquals(want, got, (String) row[0]);
        }
        assertEquals(OptionalLong.empty(),
                Refusals.stepGap(refused(Status.Code.FAILED_PRECONDITION, "STEP_GAP", DOMAIN, Map.of())));
        assertEquals(OptionalLong.empty(),
                Refusals.stepGap(refused(Status.Code.FAILED_PRECONDITION, "NOT_STEP_GAP", DOMAIN,
                        Map.of("last_step_held", "7"))));
    }

    @Test
    void aRefusedChallengeIsTheUnauthenticatedClassAndTheTextIsAHint() {
        for (String text : Refusals.REFUSED_CHALLENGE_TEXTS) {
            StatusRuntimeException e = Status.UNAUTHENTICATED.withDescription(text).asRuntimeException();
            assertTrue(Refusals.isRefusedChallenge(e));
            assertEquals(Optional.of(text), Refusals.refusedChallengeHint(e));
        }
        StatusRuntimeException bare = Status.UNAUTHENTICATED.withDescription("ticket refused").asRuntimeException();
        assertTrue(Refusals.isRefusedChallenge(bare));
        assertEquals(Optional.empty(), Refusals.refusedChallengeHint(bare));
        StatusRuntimeException wrong =
                Status.PERMISSION_DENIED.withDescription(Refusals.REFUSED_CHALLENGE_TEXTS.get(0)).asRuntimeException();
        assertFalse(Refusals.isRefusedChallenge(wrong));
        assertEquals(Optional.empty(), Refusals.refusedChallengeHint(wrong));
    }

    /** Every (reason, class, outage) row of the eleven-code table. */
    @Test
    void theGateRefusalTable() {
        Object[][] table = {
            {"GATE_DISAGREES", Refusals.GateRetryClass.COMPLY, false},
            {"GATE_ESCALATE", Refusals.GateRetryClass.ESCALATE, false},
            {"GATE_UNAVAILABLE", Refusals.GateRetryClass.RETRY_LATER, true},
            {"GATE_INVALID_RESPONSE", Refusals.GateRetryClass.RETRY_LATER, false},
            {"GATE_REJECTED", Refusals.GateRetryClass.FIX_INPUT, false},
            {"GATE_STALE_ANSWER", Refusals.GateRetryClass.FALLBACK, false},
            {"PAUSED", Refusals.GateRetryClass.WAIT, false},
            {"INVALID_CASE", Refusals.GateRetryClass.FIX_INPUT, false},
            {"GATE_ANSWER_EXPIRED", Refusals.GateRetryClass.REASK, false},
            {"GATE_ANSWER_LOST", Refusals.GateRetryClass.REASK, false},
            {"GATE_LIFECYCLE_NOT_BUILT", Refusals.GateRetryClass.UPGRADE, false},
        };
        assertEquals(Refusals.GATE_REFUSAL_REASONS.size(), table.length);
        for (int i = 0; i < table.length; i++) {
            String reason = (String) table[i][0];
            assertEquals(Refusals.GATE_REFUSAL_REASONS.get(i), reason);
            // A disagreeing wire retry_class never overrides the table for a known code, and a dropped row
            // would fall back to that wire word and fail here.
            String wire = table[i][1] == Refusals.GateRetryClass.COMPLY ? "wait" : "comply";
            StatusRuntimeException e =
                    refused(Status.Code.FAILED_PRECONDITION, reason, DOMAIN, Map.of("retry_class", wire));
            assertEquals(Optional.of(table[i][1]), Refusals.gateRetryClass(e), reason);
            assertEquals(table[i][2], Refusals.isGateOutage(e), reason);
            assertEquals(reason.equals("GATE_LIFECYCLE_NOT_BUILT"), Refusals.isLifecycleNotBuilt(e), reason);
        }
        assertEquals(8, Refusals.GateRetryClass.values().length);
        assertEquals("retry_later", Refusals.GateRetryClass.RETRY_LATER.wire());
    }

    @Test
    void unprefixedCodesMatchExactlyAndUnknownCodesReadTheWireClass() {
        for (String r : List.of("PAUSED", "INVALID_CASE")) {
            assertEquals(Optional.of(r), Refusals.gateRefusal(gate(Status.Code.FAILED_PRECONDITION, r)));
        }
        for (String r : List.of("paused", "PAUSED_X", "INVALID_CASES", "XPAUSED", "")) {
            assertEquals(Optional.empty(), Refusals.gateRefusal(gate(Status.Code.FAILED_PRECONDITION, r)), r);
        }
        assertEquals(
                Optional.empty(),
                Refusals.gateRefusal(refused(Status.Code.FAILED_PRECONDITION, "PAUSED", "example.com", Map.of())));
        assertEquals(
                Optional.of(Refusals.GateRetryClass.WAIT),
                Refusals.gateRetryClass(
                        refused(Status.Code.FAILED_PRECONDITION, "GATE_NEW", DOMAIN, Map.of("retry_class", "wait"))));
        for (Map<String, String> md :
                List.of(Map.<String, String>of(), Map.of("retry_class", "sometime"), Map.of("retry_class", ""))) {
            assertEquals(
                    Optional.empty(),
                    Refusals.gateRetryClass(refused(Status.Code.FAILED_PRECONDITION, "GATE_NEW", DOMAIN, md)));
        }
        assertEquals(Optional.empty(), Refusals.gateRetryClass(new RuntimeException("GATE_UNAVAILABLE")));
        assertEquals(Optional.empty(), Refusals.gateRetryClass(null));
    }

    @Test
    void gateRefusalFieldNamesTheField() {
        StatusRuntimeException nb =
                refused(Status.Code.INVALID_ARGUMENT, "GATE_LIFECYCLE_NOT_BUILT", DOMAIN, Map.of("field", "gate_case"));
        assertEquals(Optional.of("gate_case"), Refusals.gateRefusalField(nb));
        assertTrue(Refusals.isLifecycleNotBuilt(nb));
        StatusRuntimeException verb = gate(Status.Code.INVALID_ARGUMENT, "GATE_LIFECYCLE_NOT_BUILT");
        assertEquals(Optional.empty(), Refusals.gateRefusalField(verb));
        assertTrue(Refusals.isLifecycleNotBuilt(verb));
        assertEquals(
                Optional.empty(),
                Refusals.gateRefusalField(
                        refused(Status.Code.INVALID_ARGUMENT, "GATE_LIFECYCLE_NOT_BUILT", DOMAIN, Map.of("field", ""))));
        assertEquals(
                Optional.empty(),
                Refusals.gateRefusalField(refused(Status.Code.INVALID_ARGUMENT, "STEP_GAP", DOMAIN, Map.of("field", "x"))));
        assertFalse(
                Refusals.isLifecycleNotBuilt(
                        refused(Status.Code.INVALID_ARGUMENT, "GATE_LIFECYCLE_NOT_BUILT", "example.com", Map.of())));
        assertFalse(Refusals.isLifecycleNotBuilt(null));
    }

    /** Audit 188 F7: a final refusal is the exact (status, reason, reason_code) the runtime sends. */
    @Test
    void aFinalRefusalIsTheExactTriple() {
        for (Status.Code code : List.of(Status.Code.RESOURCE_EXHAUSTED, Status.Code.UNAVAILABLE)) {
            assertEquals(
                    Optional.empty(),
                    Refusals.finalRefusal(
                            refused(code, "TOO_LARGE", DOMAIN, Map.of("reason_code", "entry_too_large"))),
                    code.name());
        }
        for (String reasonCode : List.of("no_content_store", "added_later")) {
            assertEquals(
                    Optional.empty(),
                    Refusals.finalRefusal(
                            refused(Status.Code.INVALID_ARGUMENT, "TOO_LARGE", DOMAIN,
                                    Map.of("reason_code", reasonCode))),
                    reasonCode);
        }
        assertEquals(
                Optional.empty(),
                Refusals.finalRefusal(
                        refused(Status.Code.INVALID_ARGUMENT, "NO_CONTENT_STORE", DOMAIN,
                                Map.of("reason_code", "no_content_store"))));
        assertEquals(
                Optional.of(new Refusals.FinalRefusal("TOO_LARGE", "entry_too_large")),
                Refusals.finalRefusal(
                        refused(Status.Code.INVALID_ARGUMENT, "TOO_LARGE", DOMAIN,
                                Map.of("reason_code", "entry_too_large"))));
        assertEquals(
                Optional.of(new Refusals.FinalRefusal("NO_CONTENT_STORE", "no_content_store")),
                Refusals.finalRefusal(
                        refused(Status.Code.FAILED_PRECONDITION, "NO_CONTENT_STORE", DOMAIN,
                                Map.of("reason_code", "no_content_store"))));
    }
}
