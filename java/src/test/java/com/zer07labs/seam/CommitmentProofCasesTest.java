package com.zer07labs.seam;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.zer07labs.seam.CommitmentProof.CommitmentProofRefused;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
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
      return proof;
    }
    throw new AssertionError("no record " + c.get("record"));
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
                String got;
                try {
                  got =
                      "verified "
                          + CommitmentProof.verifyCommitmentProof(
                                  text(ask(file, c, "issuer_aid")),
                                  proof(records, c),
                                  text(ask(file, c, "decision_id")),
                                  text(ask(file, c, "namespace")),
                                  ask(file, c, "now_s").getAsLong())
                              .route();
                } catch (CommitmentProofRefused e) {
                  got = e.rule();
                }
                String expect = c.get("expect").getAsString();
                assertEquals(
                    expect.equals("verified") ? "verified " + text(c.get("route")) : expect, got);
              }));
    }
    assertTrue(tests.size() > 60, "the shared cases are missing");
    return tests;
  }
}
