package com.zer07labs.seam;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.zer07labs.seam.GateRequest.GateAnswer;
import com.zer07labs.seam.GateRequest.GateCase;
import com.zer07labs.seam.GateRequest.GateUnit;
import com.zer07labs.seam.GateRequest.InvalidGateRequestException;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * conformance/gate_request_vectors.json, replayed here as by Python (the reference), TS, Go and Kotlin.
 * Outcomes only: each port words its own reason.
 */
class GateRequestTest {
  private static final byte[] EMPTY = "{}".getBytes(StandardCharsets.UTF_8);

  private static JsonObject vectors() throws Exception {
    return JsonParser.parseString(
            Files.readString(Path.of("..", "conformance", "gate_request_vectors.json")))
        .getAsJsonObject();
  }

  private static boolean accepted(Runnable r) {
    try {
      r.run();
      return true;
    } catch (InvalidGateRequestException e) {
      return false;
    }
  }

  private static String opt(JsonObject o, String k) {
    return o.has(k) ? o.get(k).getAsString() : null;
  }

  @Test
  void domainVectors() throws Exception {
    JsonObject d = vectors().getAsJsonObject("domain");
    for (JsonElement e : d.getAsJsonArray("valid")) {
      assertEquals(e.getAsString(), GateCase.fromJson(e.getAsString(), EMPTY).domain());
    }
    for (JsonElement e : d.getAsJsonArray("invalid")) {
      assertTrue(!accepted(() -> GateCase.fromJson(e.getAsString(), EMPTY)), e.getAsString());
    }
  }

  @Test
  @SuppressWarnings("unchecked")
  void caseVectors() throws Exception {
    JsonObject c = vectors().getAsJsonObject("case");
    String domain = c.get("domain").getAsString();
    for (JsonElement el : c.getAsJsonArray("cases")) {
      JsonObject v = el.getAsJsonObject();
      boolean ok = v.get("ok").getAsBoolean();
      String why = v.get("why").getAsString();
      if (v.has("case_object")) {
        Map<String, Object> m = new Gson().fromJson(v.get("case_object"), Map.class);
        assertEquals(ok, accepted(() -> GateCase.of(domain, m)), "map: " + why);
        continue;
      }
      byte[] input =
          v.has("case_utf8")
              ? v.get("case_utf8").getAsString().getBytes(StandardCharsets.UTF_8)
              : HexFormat.of().parseHex(v.get("case_hex").getAsString());
      assertEquals(ok, accepted(() -> GateCase.fromJson(domain, input)), why);
      if (ok) assertArrayEquals(input, GateCase.fromJson(domain, input).caseJson(), why);
    }
  }

  @Test
  void unitVectors() throws Exception {
    JsonObject u = vectors().getAsJsonObject("unit");
    for (JsonElement el : u.getAsJsonArray("business_event")) {
      JsonObject v = el.getAsJsonObject();
      assertEquals(
          v.get("ok").getAsBoolean(),
          accepted(() -> GateUnit.businessEvent(v.get("id").getAsString())),
          v.get("why").getAsString());
    }
    for (JsonElement el : u.getAsJsonArray("first_decision")) {
      JsonObject v = el.getAsJsonObject();
      assertEquals(
          v.get("ok").getAsBoolean(),
          accepted(() -> GateUnit.firstDecision(v.get("id").getAsString())),
          v.get("why").getAsString());
    }
  }

  @Test
  void answerVectors() throws Exception {
    for (JsonElement el : vectors().getAsJsonArray("answer")) {
      JsonObject v = el.getAsJsonObject();
      byte[] raw = HexFormat.of().parseHex(v.get("hex").getAsString());
      boolean full = v.get("form").getAsString().equals("full_json");
      assertEquals(
          v.get("ok").getAsBoolean(),
          accepted(() -> {
            if (full) GateAnswer.ofFullJson(raw);
            else GateAnswer.ofCompact(raw);
          }),
          v.get("why").getAsString());
    }
  }

  @Test
  void fieldVectors() throws Exception {
    GateAnswer answer = GateAnswer.ofCompact(new byte[] {(byte) 0xD2, 0x02});
    for (JsonElement el : vectors().getAsJsonArray("fields")) {
      JsonObject v = el.getAsJsonObject();
      GateAnswer a = v.has("answer") && v.get("answer").getAsBoolean() ? answer : null;
      assertEquals(
          v.get("ok").getAsBoolean(),
          accepted(
              () -> GateRequest.checkFields(null, null, opt(v, "prepare_id"), a, opt(v, "decision_id"))),
          v.get("why").getAsString());
    }
  }

  @Test
  void prepareVectors() throws Exception {
    JsonArray ps = vectors().getAsJsonArray("prepare");
    for (JsonElement el : ps) {
      JsonObject v = el.getAsJsonObject();
      String why = v.get("why").getAsString();
      String askId = opt(v, "ask_id");
      boolean ok = v.get("ok").getAsBoolean();
      assertEquals(ok, accepted(() -> GateRequest.checkPrepare(opt(v, "decision_id"), askId)), why);
      if (ok) {
        String sent = GateRequest.checkPrepare(opt(v, "decision_id"), askId);
        assertTrue(SeamIds.isValidSessionId(sent), why);
        if (askId != null) assertEquals(askId, sent, why);
      }
    }
  }

  @Test
  void copiesAreKept() {
    byte[] in = "{\"a\":1}".getBytes(StandardCharsets.UTF_8);
    GateCase gc = GateCase.fromJson("payments", in);
    in[1] = 'X';
    gc.caseJson()[2] = 'Y';
    assertEquals("{\"a\":1}", new String(gc.caseJson(), StandardCharsets.UTF_8));
    byte[] raw = {(byte) 0xD2, 0x02, 0x01};
    GateAnswer a = GateAnswer.ofCompact(raw);
    raw[2] = (byte) 0xFF;
    assertEquals(0x01, a.compact()[2]);
    assertNull(a.fullJson());
    assertEquals(a, GateAnswer.ofCompact(new byte[] {(byte) 0xD2, 0x02, 0x01}));
  }

  @Test
  void mapFormJavaTypes() {
    Map<String, Object> m = new LinkedHashMap<>();
    m.put("i", 7);
    m.put("l", GateRequest.CASE_NUMBER_MAX);
    m.put("big", BigInteger.valueOf(-GateRequest.CASE_NUMBER_MAX));
    m.put("f", 0.5f);
    m.put("dec", new BigDecimal("1.25"));
    m.put("s", "\"q\"\n\u00e9\uD83D\uDE00");
    m.put("b", false);
    assertEquals(
        "{\"i\":7,\"l\":9007199254740991,\"big\":-9007199254740991,\"f\":0.5,\"dec\":1.25,"
            + "\"s\":\"\\\"q\\\"\\n\u00e9\uD83D\uDE00\",\"b\":false}",
        new String(GateCase.of("payments", m).caseJson(), StandardCharsets.UTF_8));
    for (Object bad :
        new Object[] {
          GateRequest.CASE_NUMBER_MAX + 1,
          BigInteger.ONE.shiftLeft(53),
          new BigDecimal("9007199254740991.5"),
          Double.NaN,
          Float.POSITIVE_INFINITY,
          "\uD800",
          "",
          new Object(),
        }) {
      Map<String, Object> one = Map.of("a", bad);
      assertThrows(InvalidGateRequestException.class, () -> GateCase.of("payments", one), String.valueOf(bad));
    }
    assertThrows(InvalidGateRequestException.class, () -> GateCase.of("payments", null));
    assertEquals(
        GateCase.of("p", Map.of("a", 1)), GateCase.fromJson("p", "{\"a\":1}".getBytes(StandardCharsets.UTF_8)));
  }

  @Test
  void loneSurrogateBusinessEvent() {
    assertThrows(InvalidGateRequestException.class, () -> GateUnit.businessEvent("\uD800"));
    assertThrows(InvalidGateRequestException.class, () -> GateRequest.checkPrepare(null, ""));
  }
}
