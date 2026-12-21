package com.zer07labs.seam

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.io.File
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * [SeamCrypto.verifyTct] and [SeamCrypto.verifyTctSealedAt] over the runtime-minted v7 records in
 * `conformance/v7/person_decision_records.json`, whole: token, digest and content rules.
 * Twin of Python `tests/test_verify_tct_v7.py`.
 */
class VerifyTctV7Test {
    private val file = JsonParser.parseString(File("../conformance/v7/person_decision_records.json").readText()).asJsonObject
    private val issuer = file["issuer_aid"].asString
    private val decision = file["decision_id"].asString
    private val sealMs = file["seal_ms"].asLong
    private val cases = file["cases"].asJsonArray.map { it.asJsonObject }
    private val valid = proof("valid")
    private val record = CommitmentProof.commitmentOf(valid)
    private val jws = CommitmentProof.signedArtifactOf(valid)

    private fun proof(name: String): JsonObject =
        cases.first { it["name"].asString == name }["proof"].asJsonObject

    private fun sealedAt(c: Commitment, token: String = jws, id: String = decision, at: Long = sealMs): Boolean =
        SeamCrypto.verifyTctSealedAt(issuer, token, c, sealMs / 1000, id, at)

    @Test
    fun everyRecordReadsAsTheRuntimeReadsIt() {
        assertEquals(15, cases.size)
        for (row in cases) {
            val p = row["proof"].asJsonObject
            val got = sealedAt(CommitmentProof.commitmentOf(p), CommitmentProof.signedArtifactOf(p))
            assertEquals(row["expect"].asJsonObject["verified"].asBoolean, got, row["name"].asString)
        }
    }

    /** Only the decision id shows what the person signed, so without one the record is not verified. */
    @Test
    fun aPersonsDecisionNeedsTheDecisionId() {
        assertFalse(SeamCrypto.verifyTct(issuer, jws, record, sealMs / 1000))
        assertTrue(sealedAt(record))
    }

    @Test
    fun anotherDecisionOrSealTimeIsRefused() {
        assertTrue(sealedAt(record), "control")
        assertFalse(sealedAt(record, id = file["other_decision_id"].asString))
        assertFalse(sealedAt(record, at = sealMs + 1))
    }

    @Test
    fun anEditedRecordIsRefused() {
        assertTrue(sealedAt(record), "control")
        val edits = mapOf(
            "action" to record.copy(action = "tampered"),
            "gate_v2 missing" to record.copy(gateV2 = null),
            "env missing" to record.copy(env = null),
            "env" to record.copy(env = "sandbox2"),
            "gate v1 beside" to record.copy(gateBody = byteArrayOf(0x01)),
            "trailers" to record.copy(trailers = byteArrayOf(0x0a, 0x01, 0x78)),
        )
        for ((name, c) in edits) assertFalse(sealedAt(c), name)
    }

    /**
     * Entries that were removed must not hide behind the published digest: a missing list is read as the
     * empty one, whose digest is not the published one.
     */
    @Test
    fun removedEntriesAreRefused() {
        // The entry_on_* records are refused as they stand, so only this one has a control.
        assertTrue(sealedAt(record), "control")
        for (name in listOf("valid", "entry_on_gate_disagrees", "entry_on_a_delegate_answer")) {
            val p = proof(name)
            val c = CommitmentProof.commitmentOf(p)
            assertTrue(c.explanationDigest != null, name)
            for (entries in listOf(null, emptyList<ExplanationEntry>())) {
                val stripped = c.copy(explanation = entries)
                assertFalse(sealedAt(stripped, CommitmentProof.signedArtifactOf(p)), name)
                assertFalse(SeamCrypto.verifyTct(issuer, CommitmentProof.signedArtifactOf(p), stripped, sealMs / 1000), name)
            }
        }
    }

    /** The session a caller names must be the one inside the decision id it also gives. */
    @Test
    fun aSessionThatDisagreesWithTheDecisionIdIsRefused() {
        val id = SeamIds.parseDecisionId(decision)
        fun check(tenant: String, session: String) = SeamCrypto.checkContent(
            CommitmentVersion.V7, record, issuer, decision, VoterDecisionRef(tenant, session),
        )
        assertEquals("person_decided", check(id.tenant, id.sessionId).route)
        for ((tenant, session) in listOf("other" to id.sessionId, id.tenant to "session", "other" to "session")) {
            assertEquals("WrongDecision", assertThrows(CommitmentRefusal::class.java) { check(tenant, session) }.rule)
        }
    }

    /** Text with no UTF-8 form cannot be hashed, so it must not be replaced and read as something else. */
    @Test
    fun aLoneSurrogateIsRefused() {
        assertTrue(sealedAt(record), "control")
        assertTrue(sealedAt(record.copy(explanationDigest = null)), "control: the digest of the entries")
        assertFalse(sealedAt(record.copy(action = record.action + "\ud800")))
        val e = record.explanation!!.first().copy(reason = "\ud800")
        assertFalse(sealedAt(record.copy(explanation = listOf(e), explanationDigest = null)))
    }
}
