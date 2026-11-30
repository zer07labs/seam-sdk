package com.zer07labs.seam;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** {@link SeamIds} against {@code conformance/sdk_id_vectors.json}, the vectors every SDK shares. */
class SeamIdsTest {
  private static JsonObject vectors() throws Exception {
    return JsonParser.parseString(
            Files.readString(Path.of("..", "conformance", "sdk_id_vectors.json")))
        .getAsJsonObject();
  }

  private static JsonObject section(String name) throws Exception {
    return vectors().getAsJsonObject(name);
  }

  @Test
  void uuid7ConstructionMatchesTheVectors() throws Exception {
    JsonObject s = section("uuid7_construction");
    for (JsonElement e : s.getAsJsonArray("cases")) {
      JsonObject c = e.getAsJsonObject();
      byte[] rand = HexFormat.of().parseHex(c.get("rand_hex").getAsString());
      assertEquals(
          c.get("uuid").getAsString(), SeamIds.uuid7From(c.get("unix_ms").getAsLong(), rand));
    }
    for (JsonElement e : s.getAsJsonArray("refused_unix_ms")) {
      long ms = e.getAsLong();
      assertThrows(IllegalArgumentException.class, () -> SeamIds.uuid7From(ms, new byte[10]));
    }
    assertThrows(IllegalArgumentException.class, () -> SeamIds.uuid7From(0, new byte[9]));
  }

  @Test
  void mintedSessionIdsAreValidDistinctAndCurrent() {
    Set<String> seen = new HashSet<>();
    for (int i = 0; i < 256; i++) {
      long before = System.currentTimeMillis();
      String id = SeamIds.newSessionId();
      long after = System.currentTimeMillis();
      assertTrue(SeamIds.isValidSessionId(id), id);
      long ms = SeamIds.sessionIdUnixMs(id);
      assertTrue(before <= ms && ms <= after);
      assertTrue(seen.add(id));
    }
  }

  @Test
  void sessionIdsMatchTheVectors() throws Exception {
    JsonObject s = section("session_ids");
    for (JsonElement e : s.getAsJsonArray("valid")) {
      String id = e.isJsonObject() ? e.getAsJsonObject().get("id").getAsString() : e.getAsString();
      assertEquals(id, SeamIds.validateSessionId(id));
      assertTrue(SeamIds.isValidSessionId(id));
    }
    for (JsonElement e : s.getAsJsonArray("invalid")) {
      JsonObject c = e.getAsJsonObject();
      String id = c.get("id").isJsonNull() ? null : c.get("id").getAsString();
      String why = c.get("why").getAsString();
      assertFalse(SeamIds.isValidSessionId(id), why);
      SeamIds.InvalidSessionIdException ex =
          assertThrows(SeamIds.InvalidSessionIdException.class, () -> SeamIds.validateSessionId(id));
      if (id != null && id.length() >= 8) {
        assertFalse(ex.getMessage().contains(id), "the id is never echoed: " + why);
      }
    }
    assertThrows(SeamIds.InvalidSessionIdException.class, () -> SeamIds.validateSessionId(null));
  }

  @Test
  void flowIdsMatchTheVectors() throws Exception {
    JsonObject s = section("flow_ids");
    for (JsonElement e : s.getAsJsonArray("caller_valid")) {
      String id = e.isJsonObject() ? e.getAsJsonObject().get("id").getAsString() : e.getAsString();
      assertEquals(id, SeamIds.validateFlowId(id));
    }
    for (JsonElement e : s.getAsJsonArray("caller_invalid")) {
      JsonObject c = e.getAsJsonObject();
      String id = c.get("id").getAsString();
      assertThrows(
          SeamIds.InvalidFlowIdException.class,
          () -> SeamIds.validateFlowId(id),
          c.get("why").getAsString());
    }
    assertTrue(SeamIds.isReservedFlowId("_default"));
    assertFalse(SeamIds.isReservedFlowId("payments"));
  }

  @Test
  void decisionIdsMatchTheVectors() throws Exception {
    JsonObject s = section("decision_ids");
    for (JsonElement e : s.getAsJsonArray("valid")) {
      JsonObject c = e.getAsJsonObject();
      String id = c.get("id").getAsString();
      SeamIds.DecisionId d = SeamIds.parseDecisionId(id);
      assertEquals(c.get("form").getAsInt(), d.form(), id);
      assertEquals(c.get("tenant").getAsString(), d.tenant(), id);
      assertEquals(c.get("session_id").getAsString(), d.sessionId(), id);
      if (d.form() == 2) {
        assertEquals(c.get("flow_id").getAsString(), d.flowId(), id);
        assertEquals(c.get("env").getAsString(), d.env(), id);
        assertEquals(c.get("version").getAsLong(), d.version(), id);
      } else {
        assertNull(d.flowId());
        assertNull(d.env());
        assertEquals(id, SeamIds.decisionIdForSession(d.tenant(), d.sessionId()));
      }
      assertEquals(id, d.toString(), "round-trips");
    }
    for (JsonElement e : s.getAsJsonArray("invalid")) {
      JsonObject c = e.getAsJsonObject();
      String id = c.get("id").getAsString();
      assertThrows(
          SeamIds.InvalidDecisionIdException.class,
          () -> SeamIds.parseDecisionId(id),
          c.get("why").getAsString());
    }
    assertThrows(SeamIds.InvalidDecisionIdException.class, () -> SeamIds.parseDecisionId(null));
  }

  @Test
  void theV1BuilderRefusesABadTenantOrSession() {
    String sid = SeamIds.newSessionId();
    assertEquals("dec:acme:" + sid, SeamIds.decisionIdForSession("acme", sid));
    assertThrows(
        SeamIds.InvalidDecisionIdException.class, () -> SeamIds.decisionIdForSession("a:b", sid));
    assertThrows(
        SeamIds.InvalidDecisionIdException.class, () -> SeamIds.decisionIdForSession("acme", "short"));
  }
}
