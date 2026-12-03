package com.zer07labs.seam;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;

/** The decision id v2 cap against the hub's {@code conformance/v7/decision_ref_vectors.json}. */
class DecisionIdCapTest {
  @Test
  void theDecisionIdCapVectors() throws Exception {
    JsonObject cap =
        JsonParser.parseString(
                Files.readString(Path.of("..", "conformance", "v7", "decision_ref_vectors.json")))
            .getAsJsonObject()
            .getAsJsonObject("decision_id_cap");
    assertEquals(85, SeamIds.DECISION_ID_V2_PARTS_MAX);
    assertEquals(128, SeamIds.DECISION_ID_V2_MAX);
    assertEquals(SeamIds.DECISION_ID_V2_PARTS_MAX, cap.get("parts_max").getAsInt());
    assertEquals(SeamIds.DECISION_ID_V2_MAX, cap.get("id_max").getAsInt());
    assertEquals(4, cap.getAsJsonArray("cases").size());
    for (JsonElement e : cap.getAsJsonArray("cases")) {
      JsonObject c = e.getAsJsonObject();
      String id = c.get("decision_id").getAsString();
      String name = c.get("name").getAsString();
      assertEquals(c.get("id_len").getAsInt(), id.length(), name);
      switch (c.get("expect").getAsString()) {
        case "accept" -> {
          SeamIds.DecisionId d = SeamIds.parseDecisionId(id);
          assertEquals(2, d.form(), name);
          assertEquals(c.get("tenant").getAsString(), d.tenant(), name);
          assertEquals(c.get("flow_id").getAsString(), d.flowId(), name);
        }
        case SeamIds.DECISION_ID_TOO_LONG -> {
          SeamIds.InvalidDecisionIdException x =
              assertThrows(SeamIds.InvalidDecisionIdException.class, () -> SeamIds.parseDecisionId(id));
          assertTrue(x.reason().startsWith(SeamIds.DECISION_ID_TOO_LONG + ":"), name);
        }
        default -> throw new AssertionError("unknown expect in " + name);
      }
    }
  }

  @Test
  void theCapIsCheckedLast() {
    String longFlow = "f".repeat(80);
    SeamIds.InvalidDecisionIdException bad =
        assertThrows(
            SeamIds.InvalidDecisionIdException.class,
            () -> SeamIds.parseDecisionId("dec:" + "a".repeat(10) + ":" + longFlow + ":l:not-a-uuid"));
    assertFalse(bad.reason().startsWith(SeamIds.DECISION_ID_TOO_LONG), bad.reason());
    SeamIds.InvalidDecisionIdException reserved =
        assertThrows(
            SeamIds.InvalidDecisionIdException.class,
            () ->
                SeamIds.parseDecisionId(
                    "dec:" + "a".repeat(10) + ":_x" + longFlow + ":l:0193a5b2-7c4e-7d10-8f00-000000000001"));
    assertTrue(reserved.reason().contains("reserved"), reserved.reason());
  }

  @Test
  void aV1IdIsNotCapped() {
    String v1 = "dec:" + "t".repeat(128) + ":0193a5b2-7c4e-7d10-8f00-000000000001";
    assertTrue(v1.length() > SeamIds.DECISION_ID_V2_MAX);
    assertEquals(1, SeamIds.parseDecisionId(v1).form());
  }
}
