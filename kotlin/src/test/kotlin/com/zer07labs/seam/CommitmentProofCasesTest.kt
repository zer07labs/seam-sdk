package com.zer07labs.seam

import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.io.File
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.DynamicTest
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestFactory

/**
 * `conformance/v7/commitment_proof_cases.json`: edited copies of the runtime-minted v7 records, each with
 * the one result every language's reader gives it.
 */
class CommitmentProofCasesTest {
    private fun read(name: String): JsonObject =
        JsonParser.parseString(File("../conformance/v7/$name").readText()).asJsonObject

    @TestFactory
    fun everyCaseGetsTheResultEveryLanguageGivesIt(): List<DynamicTest> {
        val file = read("commitment_proof_cases.json")
        assertTrue(file["cases"].asJsonArray.size() == 178, "the shared cases are missing")
        val records = read("person_decision_records.json")["cases"].asJsonArray.map { it.asJsonObject }
        return file["cases"].asJsonArray.map { it.asJsonObject }.map { case ->
            DynamicTest.dynamicTest(case["name"].asString) {
                fun ask(key: String): JsonElement? =
                    (if (case.has(key)) case[key] else file["defaults"].asJsonObject[key]).takeUnless { it.isJsonNull }
                val proof = records.first { it["name"] == case["record"] }["proof"].asJsonObject.deepCopy()
                case["set"]?.asJsonObject?.entrySet()?.forEach { (k, v) -> proof.add(k, v) }
                case["remove"]?.asJsonArray?.forEach { proof.remove(it.asString) }
                case["token"]?.asString?.let { token ->
                    val bytes = JsonArray()
                    token.toByteArray(Charsets.UTF_8).forEach { bytes.add(it.toInt() and 0xff) }
                    proof.add("signed_artifact", bytes)
                }
                val raw = case["raw"]?.asString
                val document = proof.toString().let { if (raw == null) it else "{$raw,${it.drop(1)}" }
                val got = try {
                    val report = CommitmentProof.verifyCommitmentProof(
                        ask("issuer_aid")!!.asString,
                        document,
                        ask("decision_id")?.asString,
                        ask("namespace")?.asString,
                        ask("now_s")!!.asLong,
                    )
                    "verified" to report.route
                } catch (e: CommitmentProofRefused) {
                    e.rule to null
                }
                val route = case["route"]?.takeUnless { it.isJsonNull }?.asString
                assertEquals(case["expect"].asString to route, got)
            }
        }
    }

    /** One shared case as the token methods take it: its commitment, and a check of a commitment with its token. */
    private fun shared(name: String): Pair<Commitment, (Commitment, Boolean) -> Boolean> {
        val file = read("commitment_proof_cases.json")
        val records = read("person_decision_records.json")
        val case = file["cases"].asJsonArray.map { it.asJsonObject }.first { it["name"].asString == name }
        val proof = records["cases"].asJsonArray.map { it.asJsonObject }
            .first { it["name"] == case["record"] }["proof"].asJsonObject.deepCopy()
        case["set"]?.asJsonObject?.entrySet()?.forEach { (k, v) -> proof.add(k, v) }
        val defaults = file["defaults"].asJsonObject
        val issuer = defaults["issuer_aid"].asString
        val id = (case["decision_id"] ?: defaults["decision_id"]).asString
        val token = case["token"].asString
        val sealMs = records["seal_ms"].asLong
        return CommitmentProof.commitmentOf(proof) to { c, sealed ->
            if (sealed) {
                SeamCrypto.verifyTctSealedAt(issuer, token, c, sealMs / 1000, id, sealMs)
            } else {
                SeamCrypto.verifyTct(issuer, token, c, sealMs / 1000)
            }
        }
    }

    @Test
    fun theEnvIsThePlacementsInEveryEntryPoint() {
        for ((name, want) in mapOf("env_sandbox_sandbox_id" to true, "env_live_sandbox_id" to false)) {
            val (c, check) = shared(name)
            assertEquals(want, check(c, true), name)
        }
    }

    /** The runtime computes field 9 from the block, so a digest given alone hides the block. */
    @Test
    fun aSelectionDigestWithoutItsBlockIsRefused() {
        val (c, check) = shared("selection_object")
        val alone = c.copy(selection = null, selectionDigest = SeamCrypto.selectionDigest(SeamCrypto.selectionBody(c.selection!!)))
        for (sealed in listOf(true, false)) {
            assertTrue(check(c, sealed), "the block, sealed=$sealed")
            assertFalse(check(alone, sealed), "the digest alone, sealed=$sealed")
        }
    }
}
