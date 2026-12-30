package com.zer07labs.seam

import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonNull
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.io.File
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * [CommitmentProof.verifyCommitmentProof] over the runtime-minted records in
 * `conformance/v7/person_decision_records.json`: each verdict and its rule, then what a caller can get wrong
 * (another decision, another issuer, removed entries, a wrong JSON type).
 * Twin of Python `tests/test_person_decision_records.py`.
 */
class CommitmentProofTest {
    private val file = JsonParser.parseString(File("../conformance/v7/person_decision_records.json").readText()).asJsonObject
    private val issuer = file["issuer_aid"].asString
    private val decision = file["decision_id"].asString
    private val nowS = file["seal_ms"].asLong / 1000
    private val cases = file["cases"].asJsonArray.map { it.asJsonObject }

    private fun proof(name: String = "valid"): JsonObject =
        cases.first { it["name"].asString == name }["proof"].asJsonObject.deepCopy()

    private fun verify(
        p: JsonElement,
        id: String? = decision,
        namespace: String? = null,
        now: Long = nowS,
    ): CommitmentProofReport = CommitmentProof.verifyCommitmentProof(issuer, p.toString(), id, namespace, now)

    private fun ruleOf(block: () -> Unit): String = assertThrows(CommitmentProofRefused::class.java, block).rule

    @Test
    fun everyRecordReadsAsTheRuntimeReadsIt() {
        assertEquals(17, cases.size)
        for (row in cases) {
            val name = row["name"].asString
            val want = row["expect"].asJsonObject
            if (want["verified"].asBoolean) {
                val r = verify(row["proof"])
                assertTrue(r.verified, name)
                assertEquals(want["route"]?.takeUnless { it.isJsonNull }?.asString, r.route, name)
                assertEquals(want["gate_answer"]?.takeUnless { it.isJsonNull }?.asString, r.gateAnswer, name)
                assertEquals(decision, r.decisionId, name)
                assertEquals("v7", r.digestVersion, name)
            } else {
                val rule = ruleOf { verify(row["proof"]) }
                assertEquals(want["rule"].asString, rule, name)
                want["rule_any_of"]?.let { any -> assertTrue(any.asJsonArray.any { it.asString == rule }, name) }
            }
        }
    }

    @Test
    fun theReportNamesThePersonAndTheirAction() {
        val entry = proof()["explanation"].asJsonArray[0].asJsonObject
        val r = verify(proof())
        assertEquals("person_decided", r.sealKind)
        assertEquals(entry["participant"].asString, r.participant)
        assertEquals(entry["value"].asString, r.personAction)
        assertEquals(1, r.votersVerified)
    }

    @Test
    fun theDecisionIdMustBeTheRecordsOwn() {
        assertEquals("seal_person_decided_unchecked", ruleOf { verify(proof(), id = null) })
        assertEquals("record_v7_decision_binding", ruleOf { verify(proof(), id = file["other_decision_id"].asString) })
        assertEquals("record_v7_decision_binding", ruleOf { verify(proof(), id = "") })
    }

    @Test
    fun aGivenNamespaceMustBeTheRecordsOwn() {
        assertEquals("person_decided", verify(proof(), namespace = "default").route)
        assertEquals("person_decision_content_mismatch", ruleOf { verify(proof(), namespace = "other") })
    }

    /** With no person's decision in the record, no decision id is needed and none is reported. */
    @Test
    fun aRecordWithNoPersonsDecisionReadsWithoutTheDecisionId() {
        val r = verify(proof("gate_disagrees_route_null"), id = null)
        assertTrue(r.verified)
        assertNull(r.route)
        assertNull(r.decisionId)
        assertNull(r.participant)
    }

    @Test
    fun theWrappedShapeNamesItsIssuer() {
        fun wrapped(aid: String?) = JsonObject().apply {
            add("commitment", proof())
            addProperty("issuer_aid", aid)
        }
        assertTrue(verify(wrapped(issuer)).verified)
        assertTrue(verify(wrapped(null)).verified)
        assertEquals("issuer_mismatch", ruleOf { verify(wrapped("aid:pubkey:other")) })
    }

    @Test
    fun anEditOrALateReadIsRefused() {
        val edited = proof().apply { addProperty("authority", "other") }
        assertEquals("commitment_digest_mismatch", ruleOf { verify(edited) })
        assertEquals("tct_expired", ruleOf { verify(proof(), now = 1L shl 62) })
    }

    /** Removed entries must not hide behind the published digest. */
    @Test
    fun removedEntriesAreRefused() {
        for (name in listOf("entry_on_gate_disagrees", "entry_on_a_delegate_answer", "valid")) {
            val absent = proof(name).apply { remove("explanation") }
            val nulled = proof(name).apply { add("explanation", JsonNull.INSTANCE) }
            for (p in listOf(absent, nulled)) {
                for (id in listOf(decision, null)) assertEquals("explanation_digest_mismatch", ruleOf { verify(p, id) }, name)
            }
        }
    }

    /** With no decision id both readers must give the same verdict, and never pass a person's entry. */
    @Test
    fun verifyTctAgreesWithNoDecisionId() {
        for (row in cases) {
            val name = row["name"].asString
            val p = row["proof"].asJsonObject
            val mine = runCatching { verify(p, id = null) }.isSuccess
            val c = CommitmentProof.commitmentOf(p)
            assertEquals(mine, SeamCrypto.verifyTct(issuer, CommitmentProof.signedArtifactOf(p), c, nowS), name)
            if (c.explanation!!.any { it.kind == PersonDecision.KIND }) assertFalse(mine, name)
        }
    }

    /** A wrong JSON type is a refusal, never another exception and never a pass. */
    @Test
    fun aWrongTypeIsRefused() {
        val top = listOf(
            "action" to "null", "action" to "7", "id" to """["x"]""", "supersedes" to "0", "committer" to "1",
            "env" to "18446744073709551616", "env" to "true", "selection" to "0", "selection" to "\"x\"",
            "explanation" to "\"x\"", "explanation" to "{}", "explanation" to """["x"]""",
            "gate_v2" to "3", "gate_v2" to "[256]", "gate_v2" to "[1.0]",
            "gate_v2" to "\"0x\"", "signed_artifact" to "0",
        )
        for ((key, json) in top) {
            val p = proof().apply { add(key, JsonParser.parseString(json)) }
            assertEquals("proof_malformed", ruleOf { verify(p) }, "$key=$json")
        }
        val ownRule = listOf(
            Triple("gate_v2", """{"body":[]}""", "gate_seal_body_unknown_version"),
            Triple("signed_artifact", "null", "signed_artifact_missing"),
            Triple("signed_artifact", "[]", "signed_artifact_missing"),
        )
        for ((key, json, rule) in ownRule) {
            val p = proof().apply { add(key, JsonParser.parseString(json)) }
            assertEquals(rule, ruleOf { verify(p) }, "$key=$json")
        }
        val entry = listOf(
            "kind" to "1", "participant" to "5", "confidence" to "\"0.5\"", "confidence" to "true",
            "rationale_ref" to "1", "voter_verification" to "\"x\"",
        )
        for ((key, json) in entry) {
            val p = proof().apply { get("explanation").asJsonArray[0].asJsonObject.add(key, JsonParser.parseString(json)) }
            assertEquals("proof_malformed", ruleOf { verify(p) }, "$key=$json")
        }
        val voter = listOf(
            "method" to "null", "issued_at_ms" to "[0]", "issued_at_ms" to "\"01\"", "issued_at_ms" to "\"+1\"", "issued_at_ms" to "1.0",
            "issued_at_ms" to "true", "accepted_at_ms" to "18446744073709551616", "accepted_at_ms" to "-1",
            "issuer" to "0", "content_digest" to "{}",
        )
        for ((key, json) in voter) {
            val p = proof()
            p["explanation"].asJsonArray[0].asJsonObject["voter_verification"].asJsonObject.add(key, JsonParser.parseString(json))
            assertEquals("proof_malformed", ruleOf { verify(p) }, "$key=$json")
        }
    }

    /** A u64 may be decimal text; what it says is then checked like the number. */
    @Test
    fun aTimeMayBeDecimalText() {
        val p = proof()
        val record = p["explanation"].asJsonArray[0].asJsonObject["voter_verification"].asJsonObject
        record.addProperty("issued_at_ms", record["issued_at_ms"].asString)
        assertTrue(verify(p).verified)
        record.addProperty("issued_at_ms", "1")
        assertEquals("explanation_digest_mismatch", ruleOf { verify(p) })
    }

    /** The proof object is level one. Deeper than 127 is refused, and never exhausts the stack. */
    @Test
    fun aProofNestedDeeperThan127IsRefused() {
        fun read(depth: Int) = CommitmentProof.verifyCommitmentProof(
            issuer,
            proof().toString().dropLast(1) + ",\"ext\":" + "[".repeat(depth - 1) + "]".repeat(depth - 1) + "}",
            decision, null, nowS,
        )
        assertTrue(read(127).verified)
        for (depth in listOf(128, 5000, 200_000)) assertEquals("proof_malformed", ruleOf { read(depth) }, "$depth")
    }

    /** A deeply nested token is refused by name, not by a stack overflow. */
    @Test
    fun aDeeplyNestedTokenIsRefused() {
        for (deep in listOf("[".repeat(200_000) + "]".repeat(200_000), "{\"a\":".repeat(100_000) + "1" + "}".repeat(100_000))) {
            val token = SealKeyTokens.jws(SealKeyTokens.SEAL_SEED, deep)
            val p = proof().apply { addProperty("signed_artifact", base64(token)) }
            assertEquals("tct_payload_shape", ruleOf { verify(p) }, deep.take(12))
            assertFalse(SeamCrypto.verifyTct(issuer, token, CommitmentProof.commitmentOf(proof()), nowS), deep.take(12))
        }
    }

    /** The Gate v2 body and the environment exist only in the v7 layout. */
    @Test
    fun theDigestRefusesV7FieldsUnderAnEarlierVersion() {
        val c = CommitmentProof.commitmentOf(proof())
        for (v in listOf(CommitmentVersion.V5, CommitmentVersion.V6)) {
            val f = CommitmentDigestFields(governingDocSha256 = c.governingDocSha256)
            assertEquals(64, SeamCrypto.commitmentDigest(v, c.copy(gateV2 = null, env = null), f).length)
            val gate = assertThrows(CommitmentRefusal::class.java) { SeamCrypto.commitmentDigest(v, c.copy(env = null), f) }
            assertEquals("gate_body_v2_outside_v7", gate.rule)
            assertThrows(IllegalArgumentException::class.java) { SeamCrypto.commitmentDigest(v, c.copy(gateV2 = null), f) }
        }
    }

    private fun base64(text: String): String = java.util.Base64.getEncoder().encodeToString(text.toByteArray())

    @Test
    fun aProofThatIsNotOneObjectIsRefused() {
        // The entries' digest is looked for before the other fields.
        assertEquals(
            "explanation_digest_missing",
            ruleOf { CommitmentProof.verifyCommitmentProof(issuer, """{"commitment":{"id":1}}""", decision, null, nowS) },
        )
        val nested = "[".repeat(200_000)
        val twice = proof().toString().dropLast(1) + ""","action":"loan.approved"}"""
        for (raw in listOf("null", "[]", "\"x\"", "0", "", "{", "{} {}", nested, twice)) {
            assertEquals(
                "proof_malformed",
                ruleOf { CommitmentProof.verifyCommitmentProof(issuer, raw, decision, null, nowS) },
                raw.take(40),
            )
        }
    }

    /** seamd serves the artifact as base64 text or as bytes; both are the same token. */
    @Test
    fun theArtifactReadsAsTextOrBytes() {
        val token = CommitmentProof.signedArtifactOf(proof())
        val bytes = JsonArray().apply { token.toByteArray().forEach { add(it.toInt()) } }
        assertTrue(verify(proof().apply { addProperty("signed_artifact", base64(token)) }).verified)
        assertEquals("proof_malformed", ruleOf { verify(proof().apply { addProperty("signed_artifact", token) }) })
        assertTrue(verify(proof().apply { add("signed_artifact", bytes) }).verified)
        assertEquals("signed_artifact_missing", ruleOf { verify(proof().apply { remove("signed_artifact") }) })
        val notText = JsonArray().apply { add(0xff) }
        assertEquals("tct_not_compact_jws", ruleOf { verify(proof().apply { add("signed_artifact", notText) }) })
    }

    /** Text with no UTF-8 form cannot be hashed, so it must not be replaced and read as something else. */
    @Test
    fun aLoneSurrogateIsRefused() {
        val action = proof().apply { addProperty("action", "\ud800") }
        assertEquals("proof_malformed", ruleOf { verify(action) })
        val reason = proof().apply { get("explanation").asJsonArray[0].asJsonObject.addProperty("reason", "\ud800") }
        assertEquals("proof_malformed", ruleOf { verify(reason) })
    }
}
