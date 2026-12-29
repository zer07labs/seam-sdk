package com.zer07labs.seam

import com.google.gson.JsonElement
import com.google.gson.JsonNull
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.google.gson.JsonPrimitive
import java.io.File
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test

/**
 * The decided amount, a person's decision in an outage and the rights stamp, replayed from the shared examples; then
 * whole v8 proofs (`conformance/v8/proof_cases.json`), each with the one result every language gives it.
 */
class AmountOutageStampTest {
    private fun read(name: String): JsonObject =
        JsonParser.parseString(File("../conformance/$name").readText()).asJsonObject

    private fun JsonObject.cases(section: String, count: Int): List<JsonObject> =
        this[section].asJsonArray.map { it.asJsonObject }.also { assertEquals(count, it.size, section) }

    private fun JsonObject.text(key: String): String? = this[key]?.takeUnless { it.isJsonNull }?.asString
    private fun JsonObject.hex(key: String): ByteArray? = unhex(text(key))
    private fun JsonObject.names(key: String): List<String>? =
        this[key].takeUnless { it.isJsonNull }?.asJsonArray?.map { it.asString }

    private fun obj(vararg members: Pair<String, Any?>): JsonObject = JsonObject().also { o ->
        for ((k, v) in members) {
            o.add(
                k,
                when (v) {
                    null -> JsonNull.INSTANCE
                    is JsonElement -> v
                    is ByteArray -> JsonPrimitive(hexOf(v))
                    is ULong -> JsonPrimitive(v.toString().toBigInteger())
                    is Number -> JsonPrimitive(v)
                    is Boolean -> JsonPrimitive(v)
                    else -> JsonPrimitive(v.toString())
                },
            )
        }
    }

    private fun array(items: List<JsonElement>) =
        com.google.gson.JsonArray().also { a -> items.forEach(a::add) }

    private fun check(case: JsonObject, reading: () -> JsonElement) {
        val name = case.text("name")
        if (case["accept"].asBoolean) {
            assertEquals(case["result"], JsonParser.parseString(reading().toString()), name)
        } else {
            assertEquals(case.text("rule"), assertThrows(CommitmentRefusal::class.java, { reading() }, name).rule, name)
        }
    }

    @Test
    fun theDecidedAmount() {
        val file = read("v8/amount-vectors.json")
        val currencies = file["currencies"].asJsonObject
        assertEquals(165, currencies.size())
        for ((code, decimals) in currencies.entrySet()) {
            assertEquals(decimals.asInt, SealedItems.currencyDecimals(code), code)
        }
        for (case in file.cases("items", 65)) {
            check(case) {
                val body = SealedItems.decode(case.hex("body")!!)
                obj(
                    "items" to array(body.items.map(CommitmentDigestV8Test()::itemJson)),
                    "unknown_item" to body.unknownItem,
                    "items_hash" to body.hash,
                    "critical_types" to array(body.criticalTypes.map { JsonPrimitive(it) }),
                )
            }
        }
    }

    @Test
    fun theGateBodyV4() {
        val file = read("gate-v4/vectors.json")
        for (case in file.cases("bodies", 51)) {
            check(case) {
                val raw = case.hex("body")!!
                val g = GateBlockV4.decodeGateBodyV4(raw)
                obj(
                    "seal_kind" to 7, "reason" to g.reason, "outage_since_ms" to g.outageSinceMs,
                    "given_up_at_ms" to g.givenUpAtMs, "settings_confirmed_at_ms" to g.settingsConfirmedAtMs,
                    "terms_rev" to g.termsRev, "settings_digest" to g.settingsDigest, "case_digest" to g.caseDigest,
                    "expired_answer_digest" to g.expiredAnswerDigest, "domain" to g.domain,
                    "gate_digest" to GateBlockV3.gateSealDigest(raw),
                )
            }
        }
        for (case in file.cases("person", 8)) {
            val name = case.text("name")
            val e = case["entry"].asJsonObject
            val content = PersonDecision.content(
                e.text("tenant")!!, e.text("namespace")!!, case.text("decision_id")!!, case.hex("case_digest")!!,
                case.text("action")!!,
            )
            val signed = PersonDecision.signed(
                e.text("issuer")!!, e.text("audience")!!, e.text("principal")!!, e.text("participant")!!, content,
                e["issued_at_ms"].asLong.toULong(), e["expires_at_ms"].asLong.toULong(), e.text("reason")!!,
            )
            val same = hexOf(content) == e.text("content_digest")
            val good = PersonDecision.signatureOk(e.text("principal")!!, signed, e.hex("signature")!!)
            assertEquals(case["accept"].asBoolean, same && good, name)
            assertEquals(case.text("rule") != "person_decision_content_mismatch", same, name)
            if (case["accept"].asBoolean) {
                assertEquals(case["result"].asJsonObject.text("content"), hexOf(content), name)
                assertEquals(case["result"].asJsonObject.text("signed"), hexOf(signed), name)
            }
        }
    }

    @Test
    fun theStamp() {
        val file = read("v8/stamp-vectors.json")
        for (case in file.cases("context_hash", 5)) {
            assertEquals(case.text("ctx_ref"), RightsStamp.contextName(case.hex("content")!!), case.text("name"))
        }
        for (case in file.cases("stamp_state", 21)) {
            check(case) { JsonPrimitive(RightsStamp.compare(case.names("contexts"), case.hex("envelope")).wire) }
        }
    }

    @Test
    fun wholeProofs() {
        val file = read("v8/proof_cases.json")
        for (case in file.cases("cases", 8)) {
            val name = case.text("name")
            val verify = {
                CommitmentProof.verifyCommitmentProof(
                    file.text("issuer_aid")!!, case["proof"].toString(), file.text("decision_id"),
                    nowS = file["now_s"].asLong,
                )
            }
            if (case.text("expect") != "verified") {
                assertEquals(case.text("expect"), assertThrows(CommitmentRefusal::class.java, { verify() }, name).rule)
                continue
            }
            val r = verify()
            val want = case["report"].asJsonObject
            assertEquals(want.text("route"), r.route, name)
            assertEquals(r.route != null, r.participant != null, name)
            assertEquals(want.text("amount"), r.decidedAmount?.let { it.amount?.toString() ?: "none" }, name)
            val outage = want["outage"].takeUnless { it.isJsonNull }?.asJsonObject
            assertEquals(outage?.get("reason")?.asInt, r.outage?.reason, name)
            assertEquals(outage?.text("case_digest"), hexOf(r.outage?.caseDigest), name)
            assertEquals(want.names("contexts"), r.contexts, name)
            assertEquals(
                if (r.contexts == null) RightsStamp.State.LOOK_ELSEWHERE else RightsStamp.State.NOT_IN_RECORD,
                RightsStamp.compare(r.contexts, file.hex("stamp")),
                name,
            )
        }
    }
}
