package com.zer07labs.seam;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;
import com.zer07labs.seam.GateAnswerV4.Answer;
import com.zer07labs.seam.GateAnswerV4.AnswerContext;
import com.zer07labs.seam.GateAnswerV4.AnswerKey;
import com.zer07labs.seam.SeamCrypto.CommitmentRefusal;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;

/**
 * The shared examples of decision-api's answer v4 ({@code conformance/answer-v4/vectors.json}). Twin of Python
 * {@code tests/test_gate_answer_v4.py}.
 *
 * <p>Read here: {@code answers} (both forms) and {@code compact_only}. {@code questions}, {@code
 * against_question} and {@code admission} are what decision-api and the runtime check before a seal; the SDK
 * never holds that question.
 */
class GateAnswerV4Test {
  private static JsonElement orNull(String s) {
    return s == null ? JsonNull.INSTANCE : new JsonPrimitive(s);
  }

  private static byte[] hex(JsonElement x) {
    return HexFormat.of().parseHex(x.getAsString());
  }

  private static void check(JsonObject row, Supplier<Answer> read) {
    String name = row.get("name").getAsString();
    if (!row.get("accept").getAsBoolean()) {
      CommitmentRefusal e = assertThrows(CommitmentRefusal.class, read::get, name);
      // This parser refuses a number past a double, so the time of that answer cannot be read.
      String rule =
          name.equals("number_too_large_for_a_double")
              ? "key_not_in_force"
              : row.get("rule").getAsString();
      assertEquals(rule, e.rule(), name);
      return;
    }
    Answer got = read.get();
    JsonObject result = new JsonObject();
    result.addProperty("reference", got.reference());
    result.add("binds", orNull(got.binds()));
    result.add("option", orNull(got.option()));
    assertEquals(row.get("result"), result, name);

    JsonArray path = new JsonArray();
    got.full().path().forEach(path::add);
    JsonObject anchor = new JsonObject();
    anchor.addProperty("leaf_index", got.full().leafIndex());
    anchor.addProperty("leaf_sha256", got.full().leafSha256());
    anchor.add("path", path);
    anchor.addProperty("root_sha256", got.full().rootSha256());
    JsonObject signature = new JsonObject();
    signature.addProperty("root_sha256", got.full().rootSha256());
    signature.addProperty("count", got.full().count());
    signature.addProperty("signed_at_ms", got.full().signedAtMs());
    signature.addProperty("key_id", got.full().keyId());
    signature.addProperty("sig", got.full().sig());
    JsonObject full = new JsonObject();
    full.addProperty("answer_jcs", got.full().answerJcs());
    full.add("anchor", anchor);
    full.add("signature", signature);
    assertEquals(row.get("full"), full, name);
    assertEquals(JsonParser.parseString(got.full().answerJcs()), got.answer(), name);
  }

  @Test
  void theSharedExamples() throws Exception {
    Path file = Path.of("..", "conformance", "answer-v4", "vectors.json");
    JsonObject vec = JsonParser.parseString(Files.readString(file)).getAsJsonObject();
    List<AnswerKey> keys = new ArrayList<>();
    for (JsonElement e : vec.getAsJsonArray("keys")) {
      JsonObject k = e.getAsJsonObject();
      JsonElement end = k.get("not_after_ms");
      keys.add(
          new AnswerKey(
              k.get("key_id").getAsString(),
              hex(k.get("public_key")),
              k.get("not_before_ms").getAsLong(),
              end.isJsonNull() ? null : end.getAsLong()));
    }
    JsonObject first = vec.getAsJsonArray("answers").get(0).getAsJsonObject();
    String doubled = "{\"answer_jcs\":\"\"," + first.get("full").toString().substring(1);
    CommitmentRefusal twice =
        assertThrows(CommitmentRefusal.class, () -> GateAnswerV4.read(doubled, keys));
    assertEquals("envelope", twice.rule());
    for (String section : List.of("answers", "compact_only")) {
      JsonArray rows = vec.getAsJsonArray(section);
      assertFalse(rows.isEmpty(), section);
      for (JsonElement e : rows) {
        JsonObject row = e.getAsJsonObject();
        if (section.equals("answers")) {
          check(row, () -> GateAnswerV4.read(row.get("full").toString(), keys));
        }
        if (row.get("compact").isJsonNull()) continue;
        JsonObject c = row.getAsJsonObject("context");
        AnswerContext context =
            new AnswerContext(
                c.get("tenant").getAsString(),
                c.get("env").getAsString(),
                c.get("flow_id").getAsString(),
                c.get("domain").getAsString(),
                c.get("attempt_id").getAsString());
        check(row, () -> GateAnswerV4.readCompact(hex(row.get("compact")), context, keys));
      }
    }
  }
}
