package com.zer07labs.seam

import java.math.BigDecimal
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * person-decision.v1 over whole records: every runtime-minted record in
 * `conformance/v7/person_decision_records.json`, read from seamd's REST proof JSON (`proof.gate_v2`,
 * `proof.action`, `proof.explanation`) under the file's decision id and issuer.
 *
 * The reading is the one Python `verify_commitment_proof` runs past the token: the person-aware voter check
 * (a `person_decision` record's session left to the reader rule), the seal-kind cross-check for any kind but
 * 6, then [PersonDecision.checkPersonRoute]. The voter failures keep the runtime's names (`BadSignature`). The
 * TCT and the v7 commitment digest are not read here: this SDK does not verify record format v7.
 */
@Suppress("UNCHECKED_CAST")
class PersonDecisionRecordsTest {
    private val file = loadExactVector("v7/person_decision_records.json")
    private val cases = vectorRows(file, "cases")
    private val issuer = file["issuer_aid"] as String
    private val decision = file["decision_id"] as String
    private val bound = SeamIds.parseDecisionId(decision)

    private fun bytes(o: Any?): ByteArray =
        (o as List<BigDecimal>?)?.map { it.toInt().toByte() }?.toByteArray() ?: ByteArray(0)

    private fun vv(m: Map<String, Any?>?): VoterVerification? = m?.let {
        VoterVerification(
            method = it["method"] as String,
            principal = it["principal"] as String,
            contentDigest = bytes(it["content_digest"]),
            issuedAtMs = u64(it["issued_at_ms"]),
            expiresAtMs = u64(it["expires_at_ms"]),
            signature = bytes(it["signature"]),
            signerCertificate = bytes(it["signer_certificate"]),
            tenant = it["tenant"] as String,
            namespace = it["namespace"] as String,
            sessionId = it["session_id"] as String,
            openedAtMillis = u64(it["opened_at_millis"]),
            issuer = it["issuer"] as String,
            audience = it["audience"] as String,
            acceptedAtMs = u64(it["accepted_at_ms"]),
        )
    }

    private fun entries(proof: Map<String, Any?>): List<ExplanationEntry> =
        (proof["explanation"] as List<Map<String, Any?>>? ?: emptyList()).map {
            ExplanationEntry(
                kind = it["kind"] as String,
                participant = it["participant"] as String,
                proposalId = it["proposal_id"] as String? ?: "",
                value = it["value"] as String,
                reason = it["reason"] as String? ?: "",
                confidence = (it["confidence"] as BigDecimal?)?.toDouble(),
                rationaleRef = it["rationale_ref"] as String?,
                voterVerification = vv(it["voter_verification"] as Map<String, Any?>?),
            )
        }

    private class Record(val gate: GateSealBody, val action: String, val entries: List<ExplanationEntry>)

    private fun record(name: String): Record {
        val proof = cases.named(name)["proof"] as Map<String, Any?>
        return Record(GateBlockV3.decodeGateSealBody(bytes(proof["gate_v2"])), proof["action"] as String, entries(proof))
    }

    /** The reading past the token: `person_decided`, `null`, or the first rule broken. */
    private fun read(r: Record, decisionId: String? = decision, namespace: String? = null): Result<String?> {
        val session = VoterDecisionRef(bound.tenant, bound.sessionId)
        SeamCrypto.commitmentVotersFailure(r.entries, issuer, session, personReader = true, bindPersonToDecision = false)
            ?.let { return Result.failure(CommitmentRefusal(it)) }
        val kind = r.gate.sealKind
        if (decisionId != null && kind != null && kind != "person_decided") {
            GateBlockV3.answerFactsOf(r.gate)?.let { f ->
                try {
                    GateBlockV3.checkSealKind(kind, decisionId, r.gate.unitRef, r.action, f)
                } catch (e: CommitmentRefusal) {
                    return Result.failure(e)
                }
            }
        }
        return try {
            Result.success(PersonDecision.checkPersonRoute(r.gate, r.action, r.entries, decisionId, namespace))
        } catch (e: PersonRouteRefusal) {
            Result.failure(e)
        }
    }

    private fun ruleOf(res: Result<String?>): String? = (res.exceptionOrNull() as CommitmentRefusal?)?.rule

    @Test
    fun theFileIsTheOneThisReaderKnows() {
        assertEquals(15, cases.size)
        assertEquals("default", file["namespace"])
        assertTrue(file["other_decision_id"] != decision)
        assertEquals(2, bound.form)
    }

    @Test
    fun everyRecordReadsAsTheRuntimeReadsIt() {
        for (c in cases) {
            val name = c["name"] as String
            val want = c["expect"] as Map<String, Any?>
            val got = read(record(name))
            if (want["verified"] == true) {
                assertTrue(got.isSuccess, "$name: ${ruleOf(got)}")
                assertEquals(want["route"], got.getOrNull(), name)
            } else {
                assertEquals(want["rule"], ruleOf(got), name)
                assertTrue(ruleOf(got) in (want["rule_any_of"] as List<String>), name)
            }
        }
    }

    @Test
    fun theExplanationDigestFramesThePersonKind() {
        for (c in cases) {
            val proof = c["proof"] as Map<String, Any?>
            assertArrayEquals(bytes(proof["explanation_digest"]), SeamCrypto.explanationDigest(entries(proof)), c["name"] as String)
        }
    }

    @Test
    fun aPersonDecidedSealWithoutABoundDecisionIsUnchecked() {
        val r = record("valid")
        for (bad in listOf(null, "dec:acme:s1", "not-an-id")) {
            val e = assertThrows(PersonRouteRefusal::class.java) { PersonDecision.checkPersonRoute(r.gate, r.action, r.entries, bad) }
            assertEquals("seal_person_decided_unchecked", e.rule, "$bad")
        }
    }

    @Test
    fun theExpectedNamespaceBindsThePersonDecision() {
        val r = record("valid")
        assertEquals("person_decided", read(r, namespace = "default").getOrNull())
        assertEquals("person_decision_content_mismatch", ruleOf(read(r, namespace = "other")))
    }

    @Test
    fun aRecordWithNoRouteNeedsNoDecision() {
        val r = record("gate_disagrees_route_null")
        assertNull(PersonDecision.checkPersonRoute(r.gate, r.action, r.entries, null))
    }

    @Test
    fun thePlainVoterCheckFailsClosedOnAPersonDecision() {
        val es = record("valid").entries
        assertTrue(SeamCrypto.verifyVoterRecord(es[0]))
        assertFalse(SeamCrypto.verifyCommitmentVoters(es, issuer))
        assertEquals("PersonDecisionUnchecked", SeamCrypto.commitmentVotersFailure(es, issuer))
        assertTrue(SeamCrypto.verifyCommitmentVoters(es, issuer, personReader = true))
        assertTrue(SeamCrypto.verifyCommitmentVoters(es, issuer, VoterDecisionRef(bound.tenant, bound.sessionId), personReader = true))
    }

    @Test
    fun aPersonDecisionWithoutItsRecordIsMissing() {
        val e = record("valid").entries[0].copy(voterVerification = null)
        assertEquals("Missing", SeamCrypto.commitmentVotersFailure(listOf(e), issuer, personReader = true))
    }

    @Test
    fun anEditedReasonOrParticipantFailsThePersonFraming() {
        val e = record("valid").entries[0]
        assertEquals("BadSignature", SeamCrypto.voterRecordFailure(e.copy(reason = "edited")))
        assertEquals("BadSignature", SeamCrypto.voterRecordFailure(e.copy(participant = "someone")))
        val vv = e.voterVerification!!
        // The offline window has no maximum lifetime, but `accepted <= expires` holds.
        assertEquals("Malformed", SeamCrypto.voterRecordFailure(e.copy(voterVerification = vv.copy(acceptedAtMs = vv.expiresAtMs + 1u))))
        assertEquals("Malformed", SeamCrypto.voterRecordFailure(e.copy(voterVerification = vv.copy(signerCertificate = byteArrayOf(1)))))
        assertEquals("UnsupportedMethod", SeamCrypto.voterRecordFailure(e.copy(voterVerification = vv.copy(method = "cp_signed"))))
    }

    @Test
    fun checkPersonRouteDirectly() {
        val r = record("valid")
        assertEquals("person_decided", PersonDecision.checkPersonRoute(r.gate, r.action, r.entries, decision))
        assertEquals("person_decided", PersonDecision.checkPersonRoute(r.gate.raw, r.action, r.entries, decision))
        val c = Commitment("c", r.action, "gate", null, "aitp", "verified", explanation = r.entries)
        assertEquals("person_decided", PersonDecision.checkPersonRoute(r.gate, c, decision))
        val e = assertThrows(PersonRouteRefusal::class.java) { PersonDecision.checkPersonRoute(null, r.action, r.entries, decision) }
        assertEquals("person_decision_without_route", e.rule)
        assertNull(PersonDecision.checkPersonRoute(null, r.action, emptyList(), null))
    }

    @Test
    fun aMalformedPersonEntry() {
        val r = record("valid")
        val e = r.entries[0]
        for ((why, edited) in listOf(
            "proposal_id" to e.copy(proposalId = "p1"),
            "confidence" to e.copy(confidence = 0.5),
            "rationale_ref" to e.copy(rationaleRef = "r"),
            "no_record" to e.copy(voterVerification = null),
        )) {
            val x = assertThrows(PersonRouteRefusal::class.java) {
                PersonDecision.checkPersonRoute(r.gate, r.action, listOf(edited), decision)
            }
            assertEquals("person_decision_malformed", x.rule, why)
        }
    }
}
