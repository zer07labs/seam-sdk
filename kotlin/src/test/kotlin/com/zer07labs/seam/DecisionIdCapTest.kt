package com.zer07labs.seam

import com.google.gson.JsonParser
import java.io.File
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/** The decision id v2 cap against the hub's `conformance/v7/decision_ref_vectors.json`. */
class DecisionIdCapTest {
    @Test
    fun theDecisionIdCapVectors() {
        val cap =
            JsonParser.parseString(File("../conformance/v7/decision_ref_vectors.json").readText())
                .asJsonObject
                .getAsJsonObject("decision_id_cap")
        assertEquals(85, SeamIds.DECISION_ID_V2_PARTS_MAX)
        assertEquals(128, SeamIds.DECISION_ID_V2_MAX)
        assertEquals(SeamIds.DECISION_ID_V2_PARTS_MAX, cap.get("parts_max").asInt)
        assertEquals(SeamIds.DECISION_ID_V2_MAX, cap.get("id_max").asInt)
        val cases = cap.getAsJsonArray("cases")
        assertEquals(4, cases.size())
        for (e in cases) {
            val c = e.asJsonObject
            val id = c.get("decision_id").asString
            val name = c.get("name").asString
            assertEquals(c.get("id_len").asInt, id.length, name)
            when (c.get("expect").asString) {
                "accept" -> {
                    val d = SeamIds.parseDecisionId(id)
                    assertEquals(2, d.form, name)
                    assertEquals(c.get("tenant").asString, d.tenant, name)
                    assertEquals(c.get("flow_id").asString, d.flowId, name)
                }
                SeamIds.DECISION_ID_TOO_LONG -> {
                    val x = assertThrows(SeamIds.InvalidDecisionIdException::class.java) { SeamIds.parseDecisionId(id) }
                    assertTrue(x.reason.startsWith("${SeamIds.DECISION_ID_TOO_LONG}:"), name)
                }
                else -> throw AssertionError("unknown expect in $name")
            }
        }
    }

    @Test
    fun theCapIsCheckedLast() {
        val longFlow = "f".repeat(80)
        val bad =
            assertThrows(SeamIds.InvalidDecisionIdException::class.java) {
                SeamIds.parseDecisionId("dec:${"a".repeat(10)}:$longFlow:l:not-a-uuid")
            }
        assertFalse(bad.reason.startsWith(SeamIds.DECISION_ID_TOO_LONG), bad.reason)
        val reserved =
            assertThrows(SeamIds.InvalidDecisionIdException::class.java) {
                SeamIds.parseDecisionId("dec:${"a".repeat(10)}:_x$longFlow:l:0193a5b2-7c4e-7d10-8f00-000000000001")
            }
        assertTrue(reserved.reason.contains("reserved"), reserved.reason)
    }

    @Test
    fun aV1IdIsNotCapped() {
        val v1 = "dec:${"t".repeat(128)}:0193a5b2-7c4e-7d10-8f00-000000000001"
        assertTrue(v1.length > SeamIds.DECISION_ID_V2_MAX)
        assertEquals(1, SeamIds.parseDecisionId(v1).form)
    }
}
