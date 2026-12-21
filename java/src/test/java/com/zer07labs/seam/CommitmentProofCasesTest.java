package com.zer07labs.seam;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.zer07labs.seam.CommitmentProof.CommitmentProofRefused;
import com.zer07labs.seam.CommitmentProof.CommitmentProofReport;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

/**
 * {@code conformance/v7/commitment_proof_cases.json}: edited copies of the runtime-minted v7
 * records, each with the one result every language's reader gives it.
 */
class CommitmentProofCasesTest {
  private static JsonObject read(String name) throws IOException {
    return JsonParser.parseString(Files.readString(Path.of("..", "conformance", "v7", name)))
        .getAsJsonObject();
  }

  private static JsonElement ask(JsonObject file, JsonObject c, String key) {
    return c.has(key) ? c.get(key) : file.getAsJsonObject("defaults").get(key);
  }

  private static String text(JsonElement value) {
    return value == null || value.isJsonNull() ? null : value.getAsString();
  }

  private static JsonObject proof(JsonObject records, JsonObject c) {
    for (JsonElement r : records.getAsJsonArray("cases")) {
      JsonObject record = r.getAsJsonObject();
      if (!record.get("name").equals(c.get("record"))) continue;
      JsonObject proof = record.getAsJsonObject("proof").deepCopy();
      if (c.has("set")) {
        c.getAsJsonObject("set").entrySet().forEach(e -> proof.add(e.getKey(), e.getValue()));
      }
      if (c.has("remove")) c.getAsJsonArray("remove").forEach(k -> proof.remove(k.getAsString()));
      if (c.has("token")) {
        JsonArray token = new JsonArray();
        for (byte b : c.get("token").getAsString().getBytes(StandardCharsets.UTF_8)) {
          token.add(b & 0xff);
        }
        proof.add("signed_artifact", token);
      }
      return proof;
    }
    throw new AssertionError("no record " + c.get("record"));
  }

  private static String result(Supplier<CommitmentProofReport> read) {
    try {
      return "verified " + read.get().route();
    } catch (CommitmentProofRefused e) {
      return e.rule();
    }
  }

  @TestFactory
  List<DynamicTest> everyCaseGetsTheResultEveryLanguageGivesIt() throws IOException {
    JsonObject file = read("commitment_proof_cases.json");
    JsonObject records = read("person_decision_records.json");
    List<DynamicTest> tests = new ArrayList<>();
    for (JsonElement element : file.getAsJsonArray("cases")) {
      JsonObject c = element.getAsJsonObject();
      tests.add(
          DynamicTest.dynamicTest(
              c.get("name").getAsString(),
              () -> {
                String expect = c.get("expect").getAsString();
                String want = expect.equals("verified") ? "verified " + text(c.get("route")) : expect;
                JsonObject proof = proof(records, c);
                String json = proof.toString();
                if (c.has("raw")) {
                  json = "{" + c.get("raw").getAsString() + "," + json.substring(1);
                } else {
                  // Both ways in give the same result.
                  assertEquals(
                      want,
                      result(
                          () ->
                              CommitmentProof.verifyCommitmentProof(
                                  text(ask(file, c, "issuer_aid")),
                                  proof,
                                  text(ask(file, c, "decision_id")),
                                  text(ask(file, c, "namespace")),
                                  ask(file, c, "now_s").getAsLong())));
                }
                String document = json;
                assertEquals(
                    want,
                    result(
                        () ->
                            CommitmentProof.verifyCommitmentProof(
                                text(ask(file, c, "issuer_aid")),
                                document,
                                text(ask(file, c, "decision_id")),
                                text(ask(file, c, "namespace")),
                                ask(file, c, "now_s").getAsLong())));
              }));
    }
    assertTrue(tests.size() >= 160, "the shared cases are missing");
    return tests;
  }
}
