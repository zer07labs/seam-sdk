package com.zer07labs.seam

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * `seam-commitment-digest:v7` against the runtime's vectors (`conformance/v7/commitment_digest_v7_vector.json`
 * and `conformance/v7/commitment_digest_v7_signed_vector.json`), the served projection's refusals in their
 * order, and the shared TCT envelope. Twin of Python `tests/test_commitment_digest_v7.py`.
 */
@Suppress("UNCHECKED_CAST")
class CommitmentDigestV7Test {
    private val vector = loadVector("v7/commitment_digest_v7_vector.json")
    private val signed = loadVector("v7/commitment_digest_v7_signed_vector.json")
    private val cases = vectorRows(vector, "cases")
    private val gated = cases.first { it["gate_body"] != null && it["env"] != null }

    private fun commitment(row: Map<String, Any?>): Commitment =
        commitmentFromJson(row["commitment"] as Map<String, Any?>).copy(
            explanationDigest = unhex(row["explanation_digest"]),
        )

    /** The served form of a case that carries a Gate body: what a reader holds, no digest given. */
    private fun served(row: Map<String, Any?> = gated): Commitment = commitment(row).copy(
        selectionDigest = unhex(row["selection_digest"]),
        governingDocSha256 = unhex(row["governing_doc_sha256"]),
        gateV2 = unhex(row["gate_body"]),
        env = row["env"] as String?,
    )

    private fun fields(row: Map<String, Any?>, gateDigest: ByteArray?) = CommitmentDigestFields(
        selectionDigest = unhex(row["selection_digest"]),
        gateDigest = gateDigest,
        governingDocSha256 = unhex(row["governing_doc_sha256"]),
        env = row["env"] as String?,
    )

    private fun ruleOf(block: () -> Unit): String = assertThrows(CommitmentRefusal::class.java, block).rule

    @Test
    fun theVectorIsTheOneThisReaderKnows() {
        assertEquals(SeamCrypto.COMMITMENT_DIGEST_DOMAIN_V7, vector["commitment_digest_domain"])
        assertEquals("seam-gate-digest:v2", vector["gate_digest_domain"])
        assertEquals(9, cases.size)
        assertEquals(4, vectorRows(vector, "negatives").size)
        assertEquals(5, vectorRows(vector, "statement_selection").size)
    }

    @Test
    fun everyCaseRecomputes() {
        for (row in cases) {
            val name = row["name"] as String
            val c = commitment(row)
            assertEquals(row["field_4"], hexOf(SeamCrypto.supersedesFieldV7(c.supersedes)), name)
            assertEquals(row["field_6"], hexOf(SeamCrypto.trustBasisFieldV7(c.committer, c.trustBasis)), name)
            val gate = unhex(row["gate_body"])?.let { GateBlockV3.gateSealDigest(it) }
            assertEquals(row["gate_digest_v2"], hexOf(gate), name)
            assertEquals(row["commitment_digest"], SeamCrypto.commitmentDigest(CommitmentVersion.V7, c, fields(row, gate)), name)
        }
    }

    /** The body beside its digest must be the same Gate, so one cannot hide the other. */
    @Test
    fun aGateBodyBesideADigestMustAgreeWithIt() {
        val f = fields(gated, unhex(gated["gate_digest_v2"]))
        assertEquals(gated["commitment_digest"], SeamCrypto.commitmentDigest(CommitmentVersion.V7, served(), f))
        assertThrows(IllegalArgumentException::class.java) {
            SeamCrypto.commitmentDigest(CommitmentVersion.V7, served(), f.copy(gateDigest = ByteArray(32)))
        }
    }

    @Test
    fun everyNegativeNamesItsRule() {
        for (row in vectorRows(vector, "negatives")) {
            val c = commitmentFromJson(row["commitment"] as Map<String, Any?>)
            val f = CommitmentDigestFields(governingDocSha256 = unhex(row["governing_doc_sha256"]), env = row["env"] as String?)
            assertEquals(row["rule"], ruleOf { SeamCrypto.commitmentDigest(CommitmentVersion.V7, c, f) }, row["name"] as String)
        }
    }

    @Test
    fun theStatementSelectsTheVersion() {
        for (row in vectorRows(vector, "statement_selection")) {
            val name = row["name"] as String
            val select = {
                val ext = row["ext"] as String?
                if (ext != null) SeamCrypto.selectCommitmentVersion(ext)
                else SeamCrypto.selectStatementVersion(row["statement"] as String)
            }
            if (name == "domain_v8") {
                // The vectors predate v8: this reader knows the domain, and digest v7 still is not v8's.
                assertEquals(CommitmentVersion.V8, select(), name)
            } else if (row["expect"] == "refused") {
                assertEquals(row["rule"], ruleOf { select() }, name)
            } else {
                assertEquals(row["expect"], select().name.lowercase(), name)
            }
        }
    }

    /** v5 has no domain member, so its own domain named in one selects nothing. */
    @Test
    fun aStatementCannotNameTheV5Domain() {
        val statement = """{"type":"seam:commitment","commitment_digest":"${"0".repeat(64)}",""" +
            """"commitment_digest_domain":"seam-commitment-digest:v5"}"""
        assertEquals("statement_domain_not_v6", ruleOf { SeamCrypto.selectStatementVersion(statement) })
    }

    @Test
    fun theProjectionReadsAServedRecord() {
        assertEquals(
            gated["commitment_digest"],
            SeamCrypto.recomputeCommitmentDigest(CommitmentVersion.V7, served(), personReader = true),
        )
    }

    /** The order matters: a record that breaks two rules is refused by the first one. */
    @Test
    fun theProjectionRefusesByName() {
        val c = served()
        val v1 = byteArrayOf(0x01)
        val rows = listOf(
            "v7_trailers_not_read" to c.copy(trailers = ByteArray(0)),
            "v7_trailers_not_read" to c.copy(trailers = v1, gateBody = v1),
            "gate_v1_and_v2" to c.copy(gateBody = v1),
            "v7_refuses_gate_body_v1" to c.copy(gateBody = v1, gateV2 = null),
            "gate_seal_body_unknown_version" to c.copy(gateV2 = v1 + ByteArray(30)),
            "v7_gate_v2_missing" to c.copy(gateV2 = null),
            "v7_gate_v2_missing" to c.copy(gateV2 = null, env = null),
            "gate_seal_body_unknown_version" to c.copy(gateV2 = byteArrayOf(0x04) + ByteArray(30)),
            "v7_env_missing" to c.copy(env = null),
            "env_not_sandbox_or_live" to c.copy(env = "prod"),
        )
        for ((rule, row) in rows) {
            assertEquals(rule, ruleOf { SeamCrypto.recomputeCommitmentDigest(CommitmentVersion.V7, row, personReader = true) })
        }
    }

    @Test
    fun aGateV2BodyIsRefusedOutsideV7() {
        for (version in listOf(CommitmentVersion.V5, CommitmentVersion.V6)) {
            assertEquals("gate_body_v2_outside_v7", ruleOf { SeamCrypto.recomputeCommitmentDigest(version, served()) })
            assertEquals(
                "gate_body_v2_outside_v7",
                ruleOf { SeamCrypto.commitmentDigest(version, served(), CommitmentDigestFields()) },
            )
        }
    }

    /** A caller that does not run the person reader rule must not get a digest for a person's seal. */
    @Test
    fun aPersonDecidedSealNeedsTheReader() {
        val row = vectorRows(loadExactVector("v7/person_decision_records.json"), "cases").named("valid")
        val c = served().copy(gateV2 = unhex(row["gate_body"]))
        assertEquals(
            "seal_person_decided_unchecked",
            ruleOf { SeamCrypto.recomputeCommitmentDigest(CommitmentVersion.V7, c) },
        )
        SeamCrypto.recomputeCommitmentDigest(CommitmentVersion.V7, c, personReader = true)
    }

    @Test
    fun aV7TokenBindsItsOwnRecord() {
        val issuer = signed["issuer_aid"] as String
        val rows = vectorRows(signed, "v7_signed")
        assertEquals(5, rows.size)
        for (row in rows) {
            val name = row["name"] as String
            val sealMs = (row["seal_ms"] as Double).toLong()
            val env = SeamCrypto.tctEnvelope(issuer, row["signed_artifact"] as String, 1_800_000_000L)
            assertEquals(CommitmentVersion.V7, env.version, name)
            assertEquals(sealMs / 1000, env.iat, name)
            assertEquals(SeamCrypto.tctJti(row["decision_id"] as String, sealMs), env.jti, name)
            // The binary record carries its signed statement, so the digest text must be in it.
            val record = String(unhex(row["record_v7"])!!, Charsets.ISO_8859_1)
            assertTrue(record.contains(env.digest), name)
        }
    }

    @Test
    fun aReexpressedV6TokenStillSelectsV6() {
        val rows = vectorRows(signed, "v6_reexpressed")
        assertEquals(3, rows.size)
        for (row in rows) {
            val env = SeamCrypto.tctEnvelope(signed["issuer_aid"] as String, row["signed_artifact"] as String, 1_800_000_000L)
            assertEquals(CommitmentVersion.V6, env.version, row["name"] as String)
        }
    }

    @Test
    fun anotherIssuerIsRefused() {
        val jws = vectorRows(signed, "v7_signed")[0]["signed_artifact"] as String
        val other = "aid:pubkey:wFDFY3pE-oYp__PMzOIwDLNipj2Z2V_FQUUmb0MyRFo"
        assertEquals("seal_key_cert_unverified", ruleOf { SeamCrypto.tctEnvelope(other, jws, 1_800_000_000L) })
    }

    /** One envelope serves both readers, so the shared expiry vector must read the same through each. */
    @Test
    fun theEnvelopeAndVerifyTctAgreeOnExpiry() {
        val v = loadVector("tct_exp_extended.json")
        val issuer = v["issuer_aid"] as String
        val c = commitmentFromJson(v["commitment"] as Map<String, Any?>)
        for (row in vectorRows(v, "cases")) {
            val name = row["name"] as String
            val now = (row["now_s"] as Double).toLong()
            val jws = row["jws"] as String
            assertEquals(row["expect"], SeamCrypto.verifyTct(issuer, jws, c, now), name)
            val rule = runCatching { SeamCrypto.tctEnvelope(issuer, jws, now) }.exceptionOrNull() as CommitmentRefusal?
            assertEquals(row["expect"], rule == null, name)
            if (rule != null) assertTrue(rule.rule in listOf("tct_exp", "tct_expired"), name)
        }
    }

    /** v5 and v6 frame `supersedes` and `trust_basis` as text; only v7 changes those two fields. */
    @Test
    fun theV7FieldsRefuseWhatHasNoBinaryForm() {
        val digest = "ab".repeat(32)
        assertArrayEquals(byteArrayOf(0x00), SeamCrypto.supersedesFieldV7(null))
        for (bad in listOf("", "s-1", "s-1/sha256:", "s-1/sha256:${digest.uppercase()}", "s-1/sha256:${digest}0")) {
            assertEquals("v7_supersedes_not_binary", ruleOf { SeamCrypto.supersedesFieldV7(bad) }, bad)
        }
    }
}
