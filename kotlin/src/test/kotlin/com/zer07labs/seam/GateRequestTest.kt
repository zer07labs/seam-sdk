package com.zer07labs.seam

import com.google.gson.Gson
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.google.gson.reflect.TypeToken
import com.zer07labs.seam.GateRequest.GateAnswer
import com.zer07labs.seam.GateRequest.GateCase
import com.zer07labs.seam.GateRequest.GateUnit
import com.zer07labs.seam.GateRequest.InvalidGateRequestException
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.File
import java.math.BigDecimal
import java.math.BigInteger

/**
 * conformance/gate_request_vectors.json, replayed here as by Python (the reference), TS, Go and Java.
 * Outcomes only: each port words its own reason.
 */
class GateRequestTest {
    private val empty = "{}".toByteArray()
    private val v: JsonObject =
        JsonParser.parseString(File("../conformance/gate_request_vectors.json").readText()).asJsonObject

    private fun accepted(block: () -> Unit): Boolean =
        try {
            block()
            true
        } catch (e: InvalidGateRequestException) {
            false
        }

    private fun JsonObject.opt(k: String): String? = if (has(k)) get(k).asString else null

    private fun hex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    @Test
    fun domainVectors() {
        val d = v.getAsJsonObject("domain")
        d.getAsJsonArray("valid").forEach { assertEquals(it.asString, GateCase.fromJson(it.asString, empty).domain) }
        d.getAsJsonArray("invalid").forEach { e -> assertTrue(!accepted { GateCase.fromJson(e.asString, empty) }, e.asString) }
    }

    @Test
    fun caseVectors() {
        val c = v.getAsJsonObject("case")
        val domain = c.get("domain").asString
        val mapType = object : TypeToken<Map<String, Any?>>() {}.type
        for (el in c.getAsJsonArray("cases")) {
            val o = el.asJsonObject
            val ok = o.get("ok").asBoolean
            val why = o.get("why").asString
            if (o.has("case_object")) {
                val m: Map<String, Any?> = Gson().fromJson(o.get("case_object"), mapType)
                assertEquals(ok, accepted { GateCase.of(domain, m) }, "map: $why")
                continue
            }
            val input = o.opt("case_utf8")?.toByteArray(Charsets.UTF_8) ?: hex(o.get("case_hex").asString)
            assertEquals(ok, accepted { GateCase.fromJson(domain, input) }, why)
            if (ok) assertArrayEquals(input, GateCase.fromJson(domain, input).caseJson, why)
        }
    }

    @Test
    fun unitVectors() {
        val u = v.getAsJsonObject("unit")
        for (el in u.getAsJsonArray("business_event")) {
            val o = el.asJsonObject
            assertEquals(o.get("ok").asBoolean, accepted { GateUnit.businessEvent(o.get("id").asString) }, o.get("why").asString)
        }
        for (el in u.getAsJsonArray("first_decision")) {
            val o = el.asJsonObject
            assertEquals(o.get("ok").asBoolean, accepted { GateUnit.firstDecision(o.get("id").asString) }, o.get("why").asString)
        }
    }

    @Test
    fun answerVectors() {
        for (el in v.getAsJsonArray("answer")) {
            val o = el.asJsonObject
            val raw = hex(o.get("hex").asString)
            val full = o.get("form").asString == "full_json"
            assertEquals(
                o.get("ok").asBoolean,
                accepted { if (full) GateAnswer.ofFullJson(raw) else GateAnswer.ofCompact(raw) },
                o.get("why").asString,
            )
        }
    }

    @Test
    fun fieldVectors() {
        val answer = GateAnswer.ofCompact(byteArrayOf(0xD2.toByte(), 0x02))
        for (el in v.getAsJsonArray("fields")) {
            val o = el.asJsonObject
            val a = if (o.has("answer") && o.get("answer").asBoolean) answer else null
            assertEquals(
                o.get("ok").asBoolean,
                accepted { GateRequest.checkFields(prepareId = o.opt("prepare_id"), preparedAnswer = a, decisionId = o.opt("decision_id")) },
                o.get("why").asString,
            )
        }
    }

    @Test
    fun prepareVectors() {
        for (el in v.getAsJsonArray("prepare")) {
            val o = el.asJsonObject
            val why = o.get("why").asString
            val ok = o.get("ok").asBoolean
            assertEquals(ok, accepted { GateRequest.checkPrepare(o.opt("decision_id"), o.opt("ask_id")) }, why)
            if (ok) {
                val sent = GateRequest.checkPrepare(o.opt("decision_id"), o.opt("ask_id"))
                assertTrue(SeamIds.isValidSessionId(sent), why)
                o.opt("ask_id")?.let { assertEquals(it, sent, why) }
            }
        }
    }

    @Test
    fun copiesAreKept() {
        val input = "{\"a\":1}".toByteArray()
        val gc = GateCase.fromJson("payments", input)
        input[1] = 'X'.code.toByte()
        gc.caseJson[2] = 'Y'.code.toByte()
        assertEquals("{\"a\":1}", String(gc.caseJson))
        val raw = byteArrayOf(0xD2.toByte(), 0x02, 0x01)
        val a = GateAnswer.ofCompact(raw)
        raw[2] = 0xFF.toByte()
        assertEquals(0x01.toByte(), a.compact!![2])
        assertNull(a.fullJson)
        assertEquals(a, GateAnswer.ofCompact(byteArrayOf(0xD2.toByte(), 0x02, 0x01)))
    }

    @Test
    fun mapFormKotlinTypes() {
        val m = linkedMapOf<String, Any?>(
            "i" to 7, "l" to GateRequest.CASE_NUMBER_MAX, "big" to BigInteger.valueOf(-GateRequest.CASE_NUMBER_MAX),
            "f" to 0.5f, "dec" to BigDecimal("1.25"), "s" to "\"q\"\n\u00e9\uD83D\uDE00", "b" to false,
        )
        assertEquals(
            "{\"i\":7,\"l\":9007199254740991,\"big\":-9007199254740991,\"f\":0.5,\"dec\":1.25," +
                "\"s\":\"\\\"q\\\"\\n\u00e9\uD83D\uDE00\",\"b\":false}",
            String(GateCase.of("payments", m).caseJson, Charsets.UTF_8),
        )
        val bad = listOf<Any?>(
            GateRequest.CASE_NUMBER_MAX + 1, BigInteger.ONE.shiftLeft(53), BigDecimal("9007199254740991.5"),
            Double.NaN, Float.POSITIVE_INFINITY, "\uD800", "", Any(), null, listOf(1),
        )
        for (b in bad) assertThrows<InvalidGateRequestException>(b.toString()) { GateCase.of("payments", mapOf("a" to b)) }
        assertEquals(GateCase.of("p", mapOf("a" to 1)), GateCase.fromJson("p", "{\"a\":1}".toByteArray()))
    }

    @Test
    fun loneSurrogateBusinessEventAndEmptyAskId() {
        assertThrows<InvalidGateRequestException> { GateUnit.businessEvent("\uD800") }
        assertThrows<InvalidGateRequestException> { GateRequest.checkPrepare(null, "") }
    }
}
