package com.zer07labs.seam

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * The Gate body v2 and its tag-0x02 block: every row of both v2 vectors (decision lifecycle L1-R).
 *
 * - `conformance/v7/gate_block_tag02_vectors.json`: `blocks` (decode, digest, tag rule, answer binding),
 *   `mutations`, `q1` (`escalate` and reasons 7/8/10, sealed and refused) and `tag_rule`.
 * - `conformance/v7/gate_block_v2_vector.json`: `cases` and `refusals` (the 0xFF framing vector).
 *
 * A missing vector file fails the suite; it never skips.
 */
@Suppress("UNCHECKED_CAST")
class GateBlockTag02Test {
    private val tag02 get() = loadVector("v7/gate_block_tag02_vectors.json")
    private val framing get() = loadVector("v7/gate_block_v2_vector.json")

    private fun hex(s: Any?): ByteArray = unhex(s)!!
    private fun hex(b: ByteArray): String = hexOf(b)!!
    private fun num(o: Any?): Long = (o as Number).toLong()
    private fun map(o: Any?) = o as Map<String, Any?>

    private fun blocks(v: Map<String, Any?>) = vectorRows(v, "blocks").associateBy { it["case"] as String }

    private fun seal(s: Map<String, Any?>): GateSealFacts {
        val u = map(s["unit"])
        return GateSealFacts(
            caseDigest = hex(s["case_digest"]),
            unitSource = u["source"] as String,
            unitDigest = hex(u["digest"]),
            policyDigest = hex(s["policy_digest"]),
            domain = s["domain"] as String,
            unitKeyId = u["key_id"] as String?,
            prepareId = s["prepare_id"] as String?,
            exploration = s["exploration"] as Boolean,
        )
    }

    private fun refuses(rule: String, why: String, f: () -> Unit) {
        val e = assertThrows(CommitmentRefusal::class.java, { f() }, why)
        assertEquals(rule, e.rule, why)
    }

    private fun payloadOf(block: Map<String, Any?>) = hex((block["gate_body"] as String).substring(40))

    @Test
    fun everySectionIsAccountedFor() {
        val v = tag02
        assertEquals(setOf("blocks", "mutations", "tag_rule"), v.filterValues { it is List<*> }.keys)
        assertEquals(setOf("given_up_at_ms", "sealed", "refused"), map(v["q1"]).keys)
        assertEquals(GateBlockV2.GATE_DIGEST_DOMAIN_V2, v["gate_digest_domain"])
        assertEquals(2L, num(v["block_tag"]))
        assertEquals(26, vectorRows(v, "blocks").size)
        assertEquals(10, vectorRows(v, "mutations").size)
        assertEquals(GateBlockV2.GATE_BLOCK_MAX_LEN.toLong(), num(framing["max_block_payload_len"]))
    }

    @Test
    fun everyBlockDecodesDigestsAndBinds() {
        val v = tag02
        for (row in vectorRows(v, "blocks")) {
            val name = row["case"] as String
            val body = hex(row["gate_body"])
            val g = GateBlockV2.decodeGateBodyV2(body)
            assertEquals("answered", g.status, name)
            assertEquals(num(v["timeout_ms"]).toULong(), g.timeoutMs, name)
            assertEquals(num(v["requested_at_ms"]).toULong(), g.requestedAtMs, name)
            assertEquals(row["on_outage"], g.onOutage, name)
            assertEquals(num(v["block_tag"]).toInt(), g.tag, name)
            assertEquals(num(row["block_payload_len"]).toInt(), g.payload!!.size, name)
            assertEquals(row["gate_digest_v2"], hex(GateBlockV2.gateDigestV2(body)), name)
            val answer = GateBlockV2.sealableAnswer(g)
            assertArrayEquals(g.payload, answer, name)
            assertEquals("bound", row["expect"], name)
            val s = map(row["seal"])
            val f = GateBlockV2.checkAnswerBinding(answer, seal(s))
            assertEquals(GateBlockV2.compactAnswerFacts(answer), f, name)
            val u = map(s["unit"])
            assertEquals(s["case_digest"], hex(f.inputsHash), name)
            assertEquals(u["source"], f.unitSource, name)
            assertEquals(u["digest"], hex(f.unitDigest), name)
            assertEquals(u["key_id"], f.unitKeyId, name)
            assertEquals(s["policy_digest"], hex(f.policyDigest), name)
            assertEquals(s["prepare_id"], f.prepareId, name)
            assertEquals(s["exploration"], f.explore, name)
        }
    }

    @Test
    fun everyBindingMutationIsRefusedWithItsRule() {
        val v = tag02
        val blocks = blocks(v)
        for (m in vectorRows(v, "mutations")) {
            val name = m["name"] as String
            val src = blocks[m["case"] as String] ?: throw AssertionError("no block for $name")
            val payload = if (m.containsKey("payload")) {
                hex(m["payload"])
            } else {
                GateBlockV2.sealableAnswer(GateBlockV2.decodeGateBodyV2(hex(src["gate_body"])))
            }
            val s = seal(map(m["seal"]))
            refuses(m["rule"] as String, name) { GateBlockV2.checkAnswerBinding(payload, s) }
        }
    }

    @Test
    fun q1SealedBodiesDecodeAndDigest() {
        val v = tag02
        val q1 = map(v["q1"])
        val sealed = q1["sealed"] as List<Map<String, Any?>>
        assertFalse(sealed.isEmpty())
        for (row in sealed) {
            val name = "${row["on_outage"]}-${row["reason"]}"
            val body = hex(row["gate_body"])
            val g = GateBlockV2.decodeGateBodyV2(body)
            assertEquals("unavailable", g.status, name)
            assertEquals(row["on_outage"], g.onOutage, name)
            assertEquals(row["reason"], g.reason, name)
            assertEquals(num(q1["given_up_at_ms"]).toULong(), g.givenUpAtMs, name)
            assertEquals(num(v["timeout_ms"]).toULong(), g.timeoutMs, name)
            assertEquals(num(v["requested_at_ms"]).toULong(), g.requestedAtMs, name)
            assertNull(g.tag, name)
            assertNull(g.payload, name)
            assertEquals(row["gate_digest_v2"], hex(GateBlockV2.gateDigestV2(body)), name)
            refuses("gate_block_not_answered", name) { GateBlockV2.sealableAnswer(g) }
        }
    }

    @Test
    fun q1Refusals() {
        val refused = map(tag02["q1"])["refused"] as List<Map<String, Any?>>
        assertFalse(refused.isEmpty())
        for (row in refused) {
            val name = row["name"] as String
            val rule = row["rule"] as String
            val body = hex(row["gate_body"])
            refuses(rule, name) { GateBlockV2.decodeGateBodyV2(body) }
            refuses(rule, name) { GateBlockV2.gateDigestV2(body) }
        }
    }

    @Test
    fun tagRule() {
        for (row in vectorRows(tag02, "tag_rule")) {
            val name = "tag-${row["tag"]}"
            val g = GateBlockV2.decodeGateBodyV2(hex(row["gate_body"]))
            assertEquals(num(row["tag"]).toInt(), g.tag, name)
            if (row["expect"] == "sealable") {
                assertArrayEquals(g.payload, GateBlockV2.sealableAnswer(g), name)
            } else {
                refuses(row["expect"] as String, name) { GateBlockV2.sealableAnswer(g) }
            }
        }
    }

    @Test
    fun tag02PayloadWithoutTheCompactPrefixIsRefused() {
        val head = (vectorRows(tag02, "tag_rule")[0]["gate_body"] as String).substring(0, 40)
        for (bad in listOf("d203", "d2", "02d2", "00")) {
            val body = hex(head + bad)
            refuses("gate_block_tag02_prefix", bad) {
                GateBlockV2.sealableAnswer(GateBlockV2.decodeGateBodyV2(body))
            }
        }
    }

    private fun indexOf(hay: ByteArray, needle: ByteArray): Int =
        (0..hay.size - needle.size).firstOrNull { i -> needle.indices.all { hay[i + it] == needle[it] } } ?: -1

    @Test
    fun compactWalkerRefusals() {
        val ca = blocks(tag02).getValue("certified_automate")
        val p = payloadOf(ca)
        val policy = hex(map(ca["seal"])["policy_digest"])
        // Offset 52 = prefix(2) + presence(2) + ask_id(16) + inputs_hash(32): the unit source byte.
        assertEquals(0, p[52].toInt())
        val at = indexOf(p, policy)
        assertTrue(at > 0)
        val badSource = p.copyOf().also { it[52] = 5 }
        refuses("answer_unreadable", "presence") { GateBlockV2.compactAnswerFacts(p.copyOfRange(0, 6)) }
        refuses("answer_unreadable", "policy_digest") { GateBlockV2.compactAnswerFacts(p.copyOfRange(0, at + 31)) }
        refuses("answer_unreadable", "unit_source") { GateBlockV2.compactAnswerFacts(badSource) }
    }

    @Test
    fun compactWalkerRefusesAnOverLongVarintAndAnEmptyString() {
        val p = payloadOf(blocks(tag02).getValue("business_event_unit"))
        assertEquals(1, p[52].toInt()) // business_event_id: digest(32) then the key id string
        val at = 53 + 32
        val head = p.copyOfRange(0, at)
        val tail = p.copyOfRange(at + 1, p.size)
        val overLong = head + ByteArray(8) { 0x80.toByte() } + tail
        val empty = head + byteArrayOf(0) + tail
        refuses("answer_unreadable", "varint") { GateBlockV2.compactAnswerFacts(overLong) }
        refuses("answer_unreadable", "empty string") { GateBlockV2.compactAnswerFacts(empty) }
    }

    @Test
    fun compactWalkerRefusesAHugeLengthAndANonUtf8KeyId() {
        val p = payloadOf(blocks(tag02).getValue("business_event_unit"))
        val at = 53 + 32
        assertTrue(p[at] > 0)
        // A 7-byte varint of 2^49-1: far past the remaining bytes and Int.MAX_VALUE; refused, no overflow.
        val huge = ByteArray(6) { 0xFF.toByte() } + byteArrayOf(0x7F)
        val hugeLen = p.copyOfRange(0, at) + huge + p.copyOfRange(at + 1, p.size)
        refuses("answer_unreadable", "huge length") { GateBlockV2.compactAnswerFacts(hugeLen) }
        val notUtf8 = p.copyOf().also { it[at + 1] = 0xFF.toByte() }
        refuses("answer_unreadable", "non-utf8 key id") { GateBlockV2.compactAnswerFacts(notUtf8) }
    }

    @Test
    fun framingCasesDecodeAndDigest() {
        for (row in vectorRows(framing, "cases")) {
            val name = row["name"] as String
            val body = hex(row["gate_body"])
            val g = GateBlockV2.decodeGateBodyV2(body)
            val d = map(row["decoded"])
            assertEquals(d["status"], g.status, name)
            assertEquals(num(d["timeout_ms"]).toULong(), g.timeoutMs, name)
            assertEquals(d["on_outage"], g.onOutage, name)
            assertEquals(num(d["requested_at_ms"]).toULong(), g.requestedAtMs, name)
            if (g.status == "answered") {
                assertEquals(num(d["block_tag"]).toInt(), g.tag, name)
                assertEquals(num(d["block_payload_len"]).toInt(), g.payload!!.size, name)
                // The framing vector's 0xFF fixture block is never sealable.
                refuses("gate_block_tag_test", name) { GateBlockV2.sealableAnswer(g) }
            } else {
                assertEquals(d["reason"], g.reason, name)
                assertEquals(num(d["given_up_at_ms"]).toULong(), g.givenUpAtMs, name)
            }
            assertEquals(row["gate_digest_v2"], hex(GateBlockV2.gateDigestV2(body)), name)
        }
    }

    @Test
    fun framingRefusals() {
        for (row in vectorRows(framing, "refusals")) {
            val name = row["name"] as String
            val body = if (row.containsKey("gate_body")) {
                hex(row["gate_body"])
            } else {
                hex(row["gate_body_prefix"]) + ByteArray(num(row["zero_fill"]).toInt())
            }
            refuses(row["rule"] as String, name) { GateBlockV2.decodeGateBodyV2(body) }
        }
    }
}
