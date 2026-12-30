package com.zer07labs.seam

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/** The compact form of one row of `conformance/answer-v4/vectors.json`. */
internal fun answerV4Compact(name: String): ByteArray =
    unhex(vectorRows(loadVector("answer-v4/vectors.json"), "answers").first { it["name"] == name }["compact"])!!

internal fun answerV4Facts(name: String): GateAnswerFacts = GateBlockV2.compactAnswerFacts(answerV4Compact(name))

/**
 * The Gate body v2 and the block in it: every row of `conformance/v7/gate_block_v2_vector.json`, and which answer
 * may be read out of a block, over `conformance/answer-v4/vectors.json`. A missing vector file fails the suite; it
 * never skips.
 */
@Suppress("UNCHECKED_CAST")
class GateBlockV2Test {
    private val framing get() = loadVector("v7/gate_block_v2_vector.json")

    private fun hex(s: Any?): ByteArray = unhex(s)!!
    private fun hex(b: ByteArray): String = hexOf(b)!!
    private fun num(o: Any?): Long = (o as Number).toLong()
    private fun map(o: Any?) = o as Map<String, Any?>

    private fun refuses(rule: String, why: String, f: () -> Unit) {
        val e = assertThrows(CommitmentRefusal::class.java, { f() }, why)
        assertEquals(rule, e.rule, why)
    }

    private fun read(tag: Int, payload: ByteArray): ByteArray =
        GateBlockV2.sealableAnswer(GateBodyV2("answered", 0u, "escalate", 0u, tag = tag, payload = payload))

    @Test
    fun onlyAnAnswerV4UnderItsOwnTagIsRead() {
        val ok = answerV4Compact("agent_chooses")
        assertArrayEquals(ok, read(0x04, ok))
        for ((tag, rule) in listOf(
            0x02 to "gate_block_tag_retired",
            0x03 to "gate_block_tag_retired",
            0x05 to "gate_block_tag_unassigned",
            0x7F to "gate_block_tag_unassigned",
            0xFF to "gate_block_tag_test",
        )) {
            refuses(rule, "tag $tag") { read(tag, ok) }
        }
        for (bad in listOf("d202", "d2", "04d2", "00")) {
            refuses("gate_block_tag04_prefix", bad) { read(0x04, hex(bad)) }
        }
    }

    @Test
    fun aCompactFormIsReadWhenItsFormAloneIsRight() {
        for (row in vectorRows(loadVector("answer-v4/vectors.json"), "compact_only")) {
            val p = hex(row["compact"])
            if (row["rule"] in listOf("compact_tag", "compact_form")) {
                refuses("answer_unreadable", row["name"] as String) { GateBlockV2.compactAnswerFacts(p) }
            } else {
                GateBlockV2.compactAnswerFacts(p)
            }
        }
    }

    @Test
    fun theFactsOfAnAnswer() {
        assertEquals("delegate", answerV4Facts("agent_chooses").instruction)
        assertEquals("option", answerV4Facts("model_inside_limits").instruction)
        assertNull(answerV4Facts("model_inside_limits").exploreArm)
        assertEquals("escalate", answerV4Facts("certificate_asks_a_person").instruction)
        assertEquals("refuse", answerV4Facts("no_score_refused_paused").instruction)
        assertEquals("explore", answerV4Facts("model_inside_limits_explores").exploreArm)
        assertTrue(answerV4Facts("model_inside_limits_explores").revealedDraw)
        assertEquals("explore", answerV4Facts("explore_skipped").exploreArm)
        assertFalse(answerV4Facts("explore_skipped").revealedDraw)
        assertEquals("control", answerV4Facts("control_arm").exploreArm)
        assertFalse(answerV4Facts("control_arm").revealedDraw)
        // Refused as an answer, but its form is right: a record's own rules see what it says.
        assertTrue(answerV4Facts("automate_by_exploration").byExploration)
        assertEquals("business_event_id", answerV4Facts("business_event").unitSource)
        assertEquals("56828f3a", answerV4Facts("business_event").unitKeyId)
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
                refuses("gate_block_not_answered", name) { GateBlockV2.sealableAnswer(g) }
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
