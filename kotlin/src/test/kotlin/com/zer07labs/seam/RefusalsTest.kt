package com.zer07labs.seam

import com.google.protobuf.Any
import com.google.rpc.ErrorInfo
import io.grpc.Status
import io.grpc.StatusRuntimeException
import io.grpc.protobuf.StatusProto
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/** Stage B refusal classification, mirroring python/tests/test_refusals.py. */
class RefusalsTest {
    private val domain = "seam.zer07labs.com"

    private fun refused(
        code: Status.Code,
        reason: String,
        domain: String = this.domain,
        md: Map<String, String> = emptyMap(),
    ): StatusRuntimeException {
        val info = ErrorInfo.newBuilder().setReason(reason).setDomain(domain).putAllMetadata(md).build()
        val st =
            com.google.rpc.Status.newBuilder()
                .setCode(code.value())
                .setMessage("refused")
                .addDetails(Any.pack(info))
                .build()
        return StatusProto.toStatusRuntimeException(st)
    }

    @Test
    fun theGateReasonsAreTheRuntimesElevenInOrder() {
        assertEquals(
            listOf(
                "GATE_DISAGREES", "GATE_ESCALATE", "GATE_UNAVAILABLE", "GATE_INVALID_RESPONSE",
                "GATE_REJECTED", "GATE_STALE_ANSWER", "PAUSED", "INVALID_CASE", "GATE_ANSWER_EXPIRED",
                "GATE_ANSWER_LOST", "GATE_LIFECYCLE_NOT_BUILT",
            ),
            Refusals.GATE_REFUSAL_REASONS,
        )
    }

    @Test
    fun eachGateCodeClassifiesByItsReasonUnderAnyStatus() {
        val table =
            listOf(
                Triple("GATE_DISAGREES", Status.Code.FAILED_PRECONDITION, null),
                Triple("GATE_ESCALATE", Status.Code.FAILED_PRECONDITION, null),
                Triple("GATE_UNAVAILABLE", Status.Code.UNAVAILABLE, null),
                Triple("GATE_INVALID_RESPONSE", Status.Code.FAILED_PRECONDITION, null),
                Triple("GATE_REJECTED", Status.Code.FAILED_PRECONDITION, null),
                Triple("GATE_ANSWER_EXPIRED", Status.Code.FAILED_PRECONDITION, Refusals.GateRetry.RESEAL),
                Triple("GATE_ANSWER_LOST", Status.Code.ABORTED, Refusals.GateRetry.NEW_ATTEMPT),
                Triple("GATE_STALE_ANSWER", Status.Code.FAILED_PRECONDITION, null),
                Triple("PAUSED", Status.Code.FAILED_PRECONDITION, null),
                Triple("INVALID_CASE", Status.Code.INVALID_ARGUMENT, null),
                Triple("GATE_LIFECYCLE_NOT_BUILT", Status.Code.INVALID_ARGUMENT, null),
            )
        for ((reason, status, retry) in table) {
            for (s in listOf(status, Status.Code.FAILED_PRECONDITION, Status.Code.ABORTED, Status.Code.UNAVAILABLE, Status.Code.INTERNAL)) {
                val e = refused(s, reason)
                assertEquals(reason, Refusals.gateRefusal(e), "$reason $s")
                assertEquals(retry, Refusals.gateRetry(e), "$reason $s")
                assertEquals(reason == "GATE_UNAVAILABLE", Refusals.isGateOutage(e), "$reason $s")
            }
        }
    }

    @Test
    fun theActByCodesAreNeverTheOutageClass() {
        assertFalse(Refusals.isGateOutage(refused(Status.Code.FAILED_PRECONDITION, "GATE_ANSWER_EXPIRED")))
        assertFalse(Refusals.isGateOutage(refused(Status.Code.ABORTED, "GATE_ANSWER_LOST")))
        assertTrue(Refusals.isGateOutage(refused(Status.Code.UNAVAILABLE, "GATE_UNAVAILABLE")))
    }

    @Test
    fun anUnknownCodeABareAbortedAForeignDomainAndNonRpcValues() {
        val unknown = refused(Status.Code.FAILED_PRECONDITION, "GATE_SOMETHING_NEW")
        assertEquals("GATE_SOMETHING_NEW", Refusals.gateRefusal(unknown))
        assertNull(Refusals.gateRetry(unknown))
        assertFalse(Refusals.isGateOutage(unknown))
        val none: List<Throwable?> =
            listOf(
                Status.ABORTED.withDescription("aborted").asRuntimeException(),
                refused(Status.Code.ABORTED, "GATE_ANSWER_LOST", domain = "example.com"),
                RuntimeException("GATE_ANSWER_LOST"),
                null,
            )
        for (t in none) {
            assertNull(Refusals.gateRefusal(t))
            assertNull(Refusals.gateRetry(t))
            assertFalse(Refusals.isGateOutage(t))
            assertNull(Refusals.stepGap(t))
        }
        assertFalse(Refusals.isRefusedChallenge(null))
        assertNull(Refusals.refusedChallengeHint(null))
    }

    @Test
    fun stepGapReadsOnlyACanonicalDecimalU32() {
        val table =
            listOf(
                "0" to 0L, "7" to 7L, "4294967295" to 4294967295L, "4294967296" to null,
                "99999999999" to null, "07" to null, "-1" to null, "+1" to null, " 7" to null,
                "1e3" to null, "" to null, "٣" to null,
            )
        for ((raw, want) in table) {
            val got = Refusals.stepGap(refused(Status.Code.FAILED_PRECONDITION, "STEP_GAP", md = mapOf("last_step_held" to raw)))
            assertEquals(want, got, raw)
        }
        assertNull(Refusals.stepGap(refused(Status.Code.FAILED_PRECONDITION, "STEP_GAP")))
        assertNull(Refusals.stepGap(refused(Status.Code.FAILED_PRECONDITION, "NOT_STEP_GAP", md = mapOf("last_step_held" to "7"))))
    }

    @Test
    fun aRefusedChallengeIsTheUnauthenticatedClassAndTheTextIsAHint() {
        for (text in Refusals.REFUSED_CHALLENGE_TEXTS) {
            val e = Status.UNAUTHENTICATED.withDescription(text).asRuntimeException()
            assertTrue(Refusals.isRefusedChallenge(e))
            assertEquals(text, Refusals.refusedChallengeHint(e))
        }
        val bare = Status.UNAUTHENTICATED.withDescription("ticket refused").asRuntimeException()
        assertTrue(Refusals.isRefusedChallenge(bare))
        assertNull(Refusals.refusedChallengeHint(bare))
        val wrong = Status.PERMISSION_DENIED.withDescription(Refusals.REFUSED_CHALLENGE_TEXTS[0]).asRuntimeException()
        assertFalse(Refusals.isRefusedChallenge(wrong))
        assertNull(Refusals.refusedChallengeHint(wrong))
    }

    /** Every (reason, class, outage) row of the eleven-code table. */
    @Test
    fun theGateRefusalTable() {
        val table =
            listOf(
                Triple("GATE_DISAGREES", Refusals.GateRetryClass.COMPLY, false),
                Triple("GATE_ESCALATE", Refusals.GateRetryClass.ESCALATE, false),
                Triple("GATE_UNAVAILABLE", Refusals.GateRetryClass.RETRY_LATER, true),
                Triple("GATE_INVALID_RESPONSE", Refusals.GateRetryClass.RETRY_LATER, false),
                Triple("GATE_REJECTED", Refusals.GateRetryClass.FIX_INPUT, false),
                Triple("GATE_STALE_ANSWER", Refusals.GateRetryClass.FALLBACK, false),
                Triple("PAUSED", Refusals.GateRetryClass.WAIT, false),
                Triple("INVALID_CASE", Refusals.GateRetryClass.FIX_INPUT, false),
                Triple("GATE_ANSWER_EXPIRED", Refusals.GateRetryClass.REASK, false),
                Triple("GATE_ANSWER_LOST", Refusals.GateRetryClass.REASK, false),
                Triple("GATE_LIFECYCLE_NOT_BUILT", Refusals.GateRetryClass.UPGRADE, false),
            )
        assertEquals(Refusals.GATE_REFUSAL_REASONS, table.map { it.first })
        for ((reason, cls, outage) in table) {
            // A disagreeing wire retry_class never overrides the table for a known code, and a dropped row
            // would fall back to that wire word and fail here.
            val wire = if (cls == Refusals.GateRetryClass.COMPLY) "wait" else "comply"
            val e = refused(Status.Code.FAILED_PRECONDITION, reason, md = mapOf("retry_class" to wire))
            assertEquals(cls, Refusals.gateRetryClass(e), reason)
            assertEquals(outage, Refusals.isGateOutage(e), reason)
            assertEquals(reason == "GATE_LIFECYCLE_NOT_BUILT", Refusals.isLifecycleNotBuilt(e), reason)
        }
        assertEquals(8, Refusals.GateRetryClass.entries.size)
        assertEquals("retry_later", Refusals.GateRetryClass.RETRY_LATER.wire)
    }

    @Test
    fun unprefixedCodesMatchExactlyAndUnknownCodesReadTheWireClass() {
        for (r in listOf("PAUSED", "INVALID_CASE")) {
            assertEquals(r, Refusals.gateRefusal(refused(Status.Code.FAILED_PRECONDITION, r)))
        }
        for (r in listOf("paused", "PAUSED_X", "INVALID_CASES", "XPAUSED", "")) {
            assertNull(Refusals.gateRefusal(refused(Status.Code.FAILED_PRECONDITION, r)), r)
        }
        assertNull(Refusals.gateRefusal(refused(Status.Code.FAILED_PRECONDITION, "PAUSED", domain = "example.com")))
        assertEquals(
            Refusals.GateRetryClass.WAIT,
            Refusals.gateRetryClass(refused(Status.Code.FAILED_PRECONDITION, "GATE_NEW", md = mapOf("retry_class" to "wait"))),
        )
        for (md in listOf(emptyMap(), mapOf("retry_class" to "sometime"), mapOf("retry_class" to ""))) {
            assertNull(Refusals.gateRetryClass(refused(Status.Code.FAILED_PRECONDITION, "GATE_NEW", md = md)))
        }
        assertNull(Refusals.gateRetryClass(RuntimeException("GATE_UNAVAILABLE")))
        assertNull(Refusals.gateRetryClass(null))
    }

    @Test
    fun gateRefusalFieldNamesTheField() {
        val nb = refused(Status.Code.INVALID_ARGUMENT, "GATE_LIFECYCLE_NOT_BUILT", md = mapOf("field" to "gate_case"))
        assertEquals("gate_case", Refusals.gateRefusalField(nb))
        assertTrue(Refusals.isLifecycleNotBuilt(nb))
        val verb = refused(Status.Code.INVALID_ARGUMENT, "GATE_LIFECYCLE_NOT_BUILT")
        assertNull(Refusals.gateRefusalField(verb))
        assertTrue(Refusals.isLifecycleNotBuilt(verb))
        assertNull(
            Refusals.gateRefusalField(
                refused(Status.Code.INVALID_ARGUMENT, "GATE_LIFECYCLE_NOT_BUILT", md = mapOf("field" to "")),
            ),
        )
        assertNull(Refusals.gateRefusalField(refused(Status.Code.INVALID_ARGUMENT, "STEP_GAP", md = mapOf("field" to "x"))))
        assertFalse(
            Refusals.isLifecycleNotBuilt(refused(Status.Code.INVALID_ARGUMENT, "GATE_LIFECYCLE_NOT_BUILT", domain = "example.com")),
        )
        assertFalse(Refusals.isLifecycleNotBuilt(null))
    }

    /** Audit 188 F7: a final refusal is the exact (status, reason, reason_code) the runtime sends. */
    @Test
    fun aFinalRefusalIsTheExactTriple() {
        for (code in listOf(Status.Code.RESOURCE_EXHAUSTED, Status.Code.UNAVAILABLE)) {
            assertNull(Refusals.finalRefusal(refused(code, "TOO_LARGE", md = mapOf("reason_code" to "entry_too_large"))))
        }
        for (reasonCode in listOf("no_content_store", "added_later")) {
            val e = refused(Status.Code.INVALID_ARGUMENT, "TOO_LARGE", md = mapOf("reason_code" to reasonCode))
            assertNull(Refusals.finalRefusal(e), reasonCode)
        }
        val wrongStatus = mapOf("reason_code" to "no_content_store")
        assertNull(Refusals.finalRefusal(refused(Status.Code.INVALID_ARGUMENT, "NO_CONTENT_STORE", md = wrongStatus)))
        assertEquals(
            Refusals.FinalRefusal.ENTRY_TOO_LARGE,
            Refusals.finalRefusal(
                refused(Status.Code.INVALID_ARGUMENT, "TOO_LARGE", md = mapOf("reason_code" to "entry_too_large")),
            ),
        )
        assertEquals(
            Refusals.FinalRefusal.NO_CONTENT_STORE,
            Refusals.finalRefusal(
                refused(Status.Code.FAILED_PRECONDITION, "NO_CONTENT_STORE", md = mapOf("reason_code" to "no_content_store")),
            ),
        )
    }
}
