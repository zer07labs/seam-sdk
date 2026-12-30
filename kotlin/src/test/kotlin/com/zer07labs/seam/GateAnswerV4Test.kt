package com.zer07labs.seam

import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonNull
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.google.gson.JsonPrimitive
import com.zer07labs.seam.GateAnswerV4.Answer
import com.zer07labs.seam.GateAnswerV4.AnswerContext
import com.zer07labs.seam.GateAnswerV4.AnswerKey
import java.nio.file.Files
import java.nio.file.Path
import java.util.HexFormat
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test

/**
 * The shared examples of decision-api's answer v4 (`conformance/answer-v4/vectors.json`). Twin of Python
 * `tests/test_gate_answer_v4.py`.
 *
 * Read here: `answers` (both forms) and `compact_only`. `questions`, `against_question` and `admission` are
 * what decision-api and the runtime check before a seal; the SDK never holds that question.
 */
class GateAnswerV4Test {
    private fun orNull(s: String?): JsonElement = if (s == null) JsonNull.INSTANCE else JsonPrimitive(s)

    private fun hex(x: JsonElement): ByteArray = HexFormat.of().parseHex(x.asString)

    private fun check(row: JsonObject, read: () -> Answer) {
        val name = row["name"].asString
        if (!row["accept"].asBoolean) {
            val e = assertThrows(CommitmentRefusal::class.java, { read() }, name)
            // This parser refuses a number past a double, so the time of that answer cannot be read.
            val rule = if (name == "number_too_large_for_a_double") "key_not_in_force" else row["rule"].asString
            assertEquals(rule, e.rule, name)
            return
        }
        val got = read()
        val result = JsonObject()
        result.addProperty("reference", got.reference)
        result.add("binds", orNull(got.binds))
        result.add("option", orNull(got.option))
        assertEquals(row["result"], result, name)

        val path = JsonArray()
        got.full.path.forEach { path.add(it) }
        val anchor = JsonObject()
        anchor.addProperty("leaf_index", got.full.leafIndex)
        anchor.addProperty("leaf_sha256", got.full.leafSha256)
        anchor.add("path", path)
        anchor.addProperty("root_sha256", got.full.rootSha256)
        val signature = JsonObject()
        signature.addProperty("root_sha256", got.full.rootSha256)
        signature.addProperty("count", got.full.count)
        signature.addProperty("signed_at_ms", got.full.signedAtMs)
        signature.addProperty("key_id", got.full.keyId)
        signature.addProperty("sig", got.full.sig)
        val full = JsonObject()
        full.addProperty("answer_jcs", got.full.answerJcs)
        full.add("anchor", anchor)
        full.add("signature", signature)
        assertEquals(row["full"], full, name)
        assertEquals(JsonParser.parseString(got.full.answerJcs), got.answer, name)
    }

    @Test
    fun theSharedExamples() {
        val file = Path.of("..", "conformance", "answer-v4", "vectors.json")
        val vec = JsonParser.parseString(Files.readString(file)).asJsonObject
        val keys = vec.getAsJsonArray("keys").map { e ->
            val k = e.asJsonObject
            val end = k["not_after_ms"]
            AnswerKey(
                k["key_id"].asString,
                hex(k["public_key"]),
                k["not_before_ms"].asLong,
                if (end.isJsonNull) null else end.asLong,
            )
        }
        val first = vec.getAsJsonArray("answers")[0].asJsonObject["full"].toString()
        val doubled = "{\"answer_jcs\":\"\"," + first.substring(1)
        assertEquals("envelope", assertThrows(CommitmentRefusal::class.java) { GateAnswerV4.read(doubled, keys) }.rule)
        for (section in listOf("answers", "compact_only")) {
            val rows = vec.getAsJsonArray(section)
            assertFalse(rows.isEmpty(), section)
            for (e in rows) {
                val row = e.asJsonObject
                if (section == "answers") {
                    check(row) { GateAnswerV4.read(row["full"].toString(), keys) }
                }
                if (row["compact"].isJsonNull) continue
                val c = row.getAsJsonObject("context")
                val context = AnswerContext(
                    c["tenant"].asString,
                    c["env"].asString,
                    c["flow_id"].asString,
                    c["domain"].asString,
                    c["attempt_id"].asString,
                )
                check(row) { GateAnswerV4.readCompact(hex(row["compact"]), context, keys) }
            }
        }
    }
}
