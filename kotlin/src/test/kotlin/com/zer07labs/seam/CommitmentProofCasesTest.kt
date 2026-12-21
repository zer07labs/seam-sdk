package com.zer07labs.seam

import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.io.File
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.DynamicTest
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
        assertTrue(file["cases"].asJsonArray.size() >= 160, "the shared cases are missing")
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
}
