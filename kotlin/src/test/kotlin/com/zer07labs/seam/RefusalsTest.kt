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
    fun theGateReasonsAreTheRuntimesSevenInOrder() {
        assertEquals(
            listOf(
                "GATE_DISAGREES", "GATE_ESCALATE", "GATE_UNAVAILABLE", "GATE_INVALID_RESPONSE",
                "GATE_REJECTED", "GATE_ANSWER_EXPIRED", "GATE_ANSWER_LOST",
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
}
