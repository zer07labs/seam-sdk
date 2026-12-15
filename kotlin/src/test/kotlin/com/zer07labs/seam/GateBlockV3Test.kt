package com.zer07labs.seam

import java.security.MessageDigest
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * Gate body v3 (record format v7): every row of `conformance/v7/gate_block_v3_vector.json`, the v2/v3
 * dispatcher, the answer facts `checkSealKind` reads, and `checkSealKind` rule by rule. Twin of Python
 * `tests/test_gate_block_v3.py`. A missing vector file fails the suite; it never skips.
 */
@Suppress("UNCHECKED_CAST")
class GateBlockV3Test {
    private val v3 get() = loadVector("v7/gate_block_v3_vector.json")
    private val tag02 get() = vectorRows(loadVector("v7/gate_block_tag02_vectors.json"), "blocks")
        .associateBy { it["case"] as String }

    private fun hex(s: Any?): ByteArray = unhex(s)!!
    private fun num(o: Any?): Long = (o as Number).toLong()

    private fun refuses(rule: String, why: String, f: () -> Unit) {
        val e = assertThrows(CommitmentRefusal::class.java, { f() }, why)
        assertEquals(rule, e.rule, why)
    }

    private fun refusalBody(row: Map<String, Any?>): ByteArray =
        (row["gate_body"] as String?)?.let { hex(it) }
            ?: (hex(row["gate_body_prefix"]) + ByteArray(num(row["zero_fill"]).toInt()))

    @Test
    fun theVectorIsTheOneThisReaderKnows() {
        val v = v3
        assertEquals("seam-gate-digest:v2", v["gate_digest_domain"])
        assertEquals(GateBlockV3.GATE_BODY_V3.toLong(), num(v["version"]))
        assertEquals(GateBlockV3.SEAL_KINDS, (v["seal_kinds"] as Map<String, String>).mapKeys { it.key.toInt() })
        assertTrue(vectorRows(v, "cases").size >= 9)
        assertTrue(vectorRows(v, "refusals").size >= 20)
    }

    @Test
    fun everyCaseDecodesAndDigests() {
        for (case in vectorRows(v3, "cases")) {
            val name = case["name"] as String
            val raw = hex(case["gate_body"])
            val got = GateBlockV3.decodeGateBodyV3(raw)
            val want = case["decoded"] as Map<String, Any?>
            assertEquals(num(want["timeout_ms"]).toULong(), got.timeoutMs, name)
            assertEquals(want["on_outage"], got.onOutage, name)
            assertEquals(num(want["requested_at_ms"]).toULong(), got.requestedAtMs, name)
            assertEquals(want["seal_kind"], got.sealKind, name)
            assertEquals(want["unit_ref"], got.unitRef, name)
            assertEquals(num(want["block_tag"]).toInt(), got.tag, name)
            assertEquals(num(want["block_payload_len"]).toInt(), got.payload.size, name)
            assertEquals(case["gate_digest_v2"], hexOf(GateBlockV3.gateSealDigest(raw)), name)
            val sealed = GateBlockV3.decodeGateSealBody(raw)
            assertEquals(3, sealed.version, name)
            assertNotNull(sealed.v3, name)
            assertEquals(want["seal_kind"], sealed.sealKind, name)
            assertEquals(want["unit_ref"], sealed.unitRef, name)
            assertArrayEquals(raw, sealed.raw, name)
            assertEquals(case["gate_digest_v2"], hexOf(sealed.digest), name)
        }
    }

    @Test
    fun everyRefusalNamesItsRule() {
        for (row in vectorRows(v3, "refusals")) {
            val name = row["name"] as String
            val rule = row["rule"] as String
            val raw = refusalBody(row)
            refuses(rule, name) { GateBlockV3.decodeGateBodyV3(raw) }
            // The dispatcher refuses the same body: by its version byte, or as v3 would.
            val e = assertThrows(CommitmentRefusal::class.java, { GateBlockV3.decodeGateSealBody(raw) }, name)
            if (raw.isNotEmpty() && raw[0].toInt() == GateBlockV3.GATE_BODY_V3) assertEquals(rule, e.rule, name)
            assertThrows(CommitmentRefusal::class.java, { GateBlockV3.gateSealDigest(raw) }, name)
        }
    }

    @Test
    fun aV2OnlyReaderRefusesAV3Body() {
        val row = v3["v2_reader_refuses"] as Map<String, Any?>
        refuses(row["rule"] as String, "v2_reader_refuses") { GateBlockV2.decodeGateBodyV2(hex(row["gate_body"])) }
    }

    @Test
    fun theDispatcherRefusesAnyOtherVersion() {
        for (first in listOf(byteArrayOf(), byteArrayOf(0), byteArrayOf(1), byteArrayOf(4), byteArrayOf(-1))) {
            val body = if (first.isEmpty()) first else first + ByteArray(40) { 1 }
            refuses("gate_seal_body_unknown_version", "first=${hexOf(first)}") { GateBlockV3.decodeGateSealBody(body) }
        }
    }

    @Test
    fun theDispatcherReadsEveryV2Body() {
        for ((name, block) in tag02) {
            val raw = hex(block["gate_body"])
            val sealed = GateBlockV3.decodeGateSealBody(raw)
            assertEquals(2, sealed.version, name)
            assertNotNull(sealed.v2, name)
            assertNull(sealed.unitRef, name)
            assertEquals(if (sealed.answered) "answer" else null, sealed.sealKind, name)
            assertEquals(block["gate_digest_v2"], hexOf(sealed.digest), name)
        }
    }

    // ── the facts checkSealKind reads, over the tag-0x02 blocks ──────────────────────────────────────────

    private fun facts(name: String): GateAnswerFacts =
        GateBlockV2.compactAnswerFacts(
            GateBlockV2.sealableAnswer(GateBlockV2.decodeGateBodyV2(hex(tag02.getValue(name)["gate_body"]))),
        )

    @Test
    fun theInstructionAndDrawFacts() {
        assertEquals("delegate", facts("advise_own_rule").instruction)
        assertEquals("option", facts("certified_automate").instruction)
        assertEquals("escalate", facts("held_route").instruction)
        assertEquals("escalate", facts("route_rule").instruction)
        assertEquals("refuse", facts("refused_paused").instruction)
        val draw = facts("exploration_automate")
        assertEquals("explore", draw.exploreArm)
        assertTrue(draw.revealedDraw)
        val control = facts("control_arm")
        assertEquals("control", control.exploreArm)
        assertFalse(control.revealedDraw)
        assertNull(facts("certified_automate").exploreArm)
        val revealed = tag02.keys.filter {
            val b = GateBlockV2.decodeGateBodyV2(hex(tag02.getValue(it)["gate_body"]))
            try {
                GateBlockV2.compactAnswerFacts(GateBlockV2.sealableAnswer(b)).revealedDraw
            } catch (e: CommitmentRefusal) {
                false
            }
        }
        assertEquals(listOf("exploration_automate"), revealed)
    }

    @Test
    fun answerFactsOfReadsATag02BlockOnly() {
        val held = hex(tag02.getValue(escalate)["gate_body"])
        assertEquals(facts(escalate), GateBlockV3.answerFactsOf(GateBlockV3.decodeGateSealBody(held)))
        // Every v3 vector case carries a 0xFF fixture block: no answer to read.
        for (case in vectorRows(v3, "cases")) {
            assertNull(GateBlockV3.answerFactsOf(GateBlockV3.decodeGateSealBody(hex(case["gate_body"]))))
        }
    }

    // ── checkSealKind, rule by rule ──────────────────────────────────────────────────────────────────────

    private val rec = "dec:acme:flow_1:l:019b0c4e-8f00-7abc-8def-0123456789ab"
    private val other = "dec:acme:flow_1:l:019b0c4e-8f00-7abc-8def-0123456789ac"
    private val foreign = "dec:other:flow_1:l:019b0c4e-8f00-7abc-8def-0123456789ac"
    private val escalate = "held_route"
    private val delegate = "certified_automate"

    @Test
    fun checkSealKindRefuses() {
        val rows = listOf(
            listOf("person_decided", null, "", escalate, "seal_empty_action"),
            listOf("person_decided", null, "refund", delegate, "seal_person_decided_not_escalate"),
            listOf("person_decided", other, "refund", escalate, "gate_v3_person_decided_unit_ref"),
            listOf("answer", null, "refund", escalate, "seal_answer_on_escalate"),
            listOf("answer", null, "", delegate, "seal_empty_action"),
            listOf("explore_prepared", null, "refund", "exploration_automate", "seal_prepared_with_action"),
            listOf("explore_prepared", null, "", delegate, "seal_prepared_not_drawn"),
            listOf("explore_prepared", other, "", "exploration_automate", "seal_prepared_with_unit_ref"),
            listOf("explore_refused", null, "refund", delegate, "seal_refused_without_explore"),
            listOf("explore_refused", null, "", "control_arm", "seal_empty_action"),
            listOf("gate_disagrees", null, "refund", "control_arm", "seal_disagrees_with_explore"),
            listOf("answer", rec, "refund", delegate, "seal_unit_ref_self"),
            listOf("answer", foreign, "refund", delegate, "seal_unit_ref_tenant"),
        )
        for ((kind, unitRef, action, f, rule) in rows) {
            refuses(rule as String, "$kind/$rule") {
                GateBlockV3.checkSealKind(kind as String, rec, unitRef as String?, action as String, facts(f as String))
            }
        }
    }

    @Test
    fun personDecidedWithExploreIsRefused() {
        val f = facts(escalate).copy(exploreArm = "control")
        refuses("seal_person_decided_with_explore", "explore") {
            GateBlockV3.checkSealKind("person_decided", rec, null, "refund", f)
        }
    }

    @Test
    fun aDecisionIdUnitMustDigestToItsUnitRef() {
        val good = facts(delegate).copy(
            unitSource = "decision_id",
            unitDigest = MessageDigest.getInstance("SHA-256").digest(other.toByteArray()),
        )
        GateBlockV3.checkSealKind("answer", rec, other, "refund", good)
        val bad = good.copy(unitDigest = ByteArray(32))
        refuses("seal_unit_ref_mismatch", "mismatch") { GateBlockV3.checkSealKind("answer", rec, other, "refund", bad) }
    }

    @Test
    fun checkSealKindAccepts() {
        GateBlockV3.checkSealKind("person_decided", rec, null, "refund", facts(escalate))
        GateBlockV3.checkSealKind("answer", rec, other, "refund", facts("seal_path_business_event_ok"))
        GateBlockV3.checkSealKind("explore_prepared", rec, null, "", facts("exploration_automate"))
        GateBlockV3.checkSealKind("explore_refused", rec, null, "refund", facts("control_arm"))
        GateBlockV3.checkSealKind("gate_disagrees", rec, null, "refund", facts(delegate))
    }
}
