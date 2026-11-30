package com.zer07labs.seam

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.io.File
import java.util.HexFormat
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/** [SeamIds] against `conformance/sdk_id_vectors.json`, the vectors every SDK shares. */
class SeamIdsTest {
    private fun section(name: String): JsonObject =
        JsonParser.parseString(File("../conformance/sdk_id_vectors.json").readText())
            .asJsonObject
            .getAsJsonObject(name)

    @Test
    fun uuid7ConstructionMatchesTheVectors() {
        val s = section("uuid7_construction")
        for (e in s.getAsJsonArray("cases")) {
            val c = e.asJsonObject
            val rand = HexFormat.of().parseHex(c["rand_hex"].asString)
            assertEquals(c["uuid"].asString, SeamIds.uuid7From(c["unix_ms"].asLong, rand))
        }
        for (e in s.getAsJsonArray("refused_unix_ms")) {
            val ms = e.asLong
            assertThrows(IllegalArgumentException::class.java) {
                SeamIds.uuid7From(ms, ByteArray(10))
            }
        }
        assertThrows(IllegalArgumentException::class.java) { SeamIds.uuid7From(0, ByteArray(9)) }
    }

    @Test
    fun mintedSessionIdsAreValidDistinctAndCurrent() {
        val seen = HashSet<String>()
        repeat(256) {
            val before = System.currentTimeMillis()
            val id = SeamIds.newSessionId()
            val after = System.currentTimeMillis()
            assertTrue(SeamIds.isValidSessionId(id), id)
            assertTrue(SeamIds.sessionIdUnixMs(id) in before..after)
            assertTrue(seen.add(id))
        }
    }

    @Test
    fun sessionIdsMatchTheVectors() {
        val s = section("session_ids")
        for (e in s.getAsJsonArray("valid")) {
            val id = e.asString
            assertEquals(id, SeamIds.validateSessionId(id))
        }
        for (e in s.getAsJsonArray("invalid")) {
            val c = e.asJsonObject
            val id = c["id"].asString
            val why = c["why"].asString
            assertFalse(SeamIds.isValidSessionId(id), why)
            val ex =
                assertThrows(SeamIds.InvalidSessionIdException::class.java) {
                    SeamIds.validateSessionId(id)
                }
            if (id.length >= 8) assertFalse(ex.message!!.contains(id), "the id is never echoed: $why")
        }
        assertThrows(SeamIds.InvalidSessionIdException::class.java) {
            SeamIds.validateSessionId(null)
        }
    }

    @Test
    fun flowIdsMatchTheVectors() {
        val s = section("flow_ids")
        for (e in s.getAsJsonArray("caller_valid")) {
            assertEquals(e.asString, SeamIds.validateFlowId(e.asString))
        }
        for (e in s.getAsJsonArray("caller_invalid")) {
            val c = e.asJsonObject
            assertThrows(SeamIds.InvalidFlowIdException::class.java, {
                SeamIds.validateFlowId(c["id"].asString)
            }, c["why"].asString)
        }
        assertTrue(SeamIds.isReservedFlowId("_default"))
        assertFalse(SeamIds.isReservedFlowId("payments"))
    }

    @Test
    fun decisionIdsMatchTheVectors() {
        val s = section("decision_ids")
        for (e in s.getAsJsonArray("valid")) {
            val c = e.asJsonObject
            val id = c["id"].asString
            val d = SeamIds.parseDecisionId(id)
            assertEquals(c["form"].asInt, d.form, id)
            assertEquals(c["tenant"].asString, d.tenant, id)
            assertEquals(c["session_id"].asString, d.sessionId, id)
            if (d.form == 2) {
                assertEquals(c["flow_id"].asString, d.flowId, id)
                assertEquals(c["env"].asString, d.env, id)
                assertEquals(c["version"].asLong, d.version, id)
            } else {
                assertNull(d.flowId)
                assertNull(d.env)
                assertEquals(id, SeamIds.decisionIdForSession(d.tenant, d.sessionId))
            }
            assertEquals(id, d.toString(), "round-trips")
        }
        for (e in s.getAsJsonArray("invalid")) {
            val c = e.asJsonObject
            assertThrows(SeamIds.InvalidDecisionIdException::class.java, {
                SeamIds.parseDecisionId(c["id"].asString)
            }, c["why"].asString)
        }
        assertThrows(SeamIds.InvalidDecisionIdException::class.java) {
            SeamIds.parseDecisionId(null)
        }
    }

    @Test
    fun theV1BuilderRefusesABadTenantOrSession() {
        val sid = SeamIds.newSessionId()
        assertEquals("dec:acme:$sid", SeamIds.decisionIdForSession("acme", sid))
        assertThrows(SeamIds.InvalidDecisionIdException::class.java) {
            SeamIds.decisionIdForSession("a:b", sid)
        }
        assertThrows(SeamIds.InvalidDecisionIdException::class.java) {
            SeamIds.decisionIdForSession("acme", "short")
        }
    }
}
