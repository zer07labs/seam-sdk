package com.zer07labs.seam;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.zer07labs.seam.CommitmentProof.CommitmentProofReport;
import com.zer07labs.seam.GateBlockV4.GateBodyV4;
import com.zer07labs.seam.SeamCrypto.CommitmentRefusal;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;

/**
 * The decided amount, a person's decision in an outage and the rights stamp, replayed from the shared
 * examples; then whole v8 proofs ({@code conformance/v8/proof_cases.json}), each with the one result every
 * language gives it.
 */
class AmountOutageStampTest {
  private static final HexFormat HEX = HexFormat.of();

  private static JsonObject read(String name) throws IOException {
    return JsonParser.parseString(Files.readString(Path.of("..", "conformance", name)))
        .getAsJsonObject();
  }

  private static List<JsonObject> cases(JsonObject file, String section, int count) {
    List<JsonObject> out = new ArrayList<>();
    for (JsonElement e : file.getAsJsonArray(section)) out.add(e.getAsJsonObject());
    assertEquals(count, out.size(), section);
    return out;
  }

  private static String text(JsonObject o, String key) {
    JsonElement e = o.get(key);
    return e == null || e.isJsonNull() ? null : e.getAsString();
  }

  private static byte[] hex(JsonObject o, String key) {
    String s = text(o, key);
    return s == null ? null : HEX.parseHex(s);
  }

  private static String hex(byte[] b) {
    return b == null ? null : HEX.formatHex(b);
  }

  private static BigInteger unsigned(long v) {
    return new BigInteger(Long.toUnsignedString(v));
  }

  private static void check(JsonObject k, Supplier<JsonElement> reading) {
    String name = text(k, "name");
    if (k.get("accept").getAsBoolean()) {
      assertEquals(k.get("result"), JsonParser.parseString(reading.get().toString()), name);
    } else {
      assertEquals(
          text(k, "rule"), assertThrows(CommitmentRefusal.class, reading::get, name).rule(), name);
    }
  }

  private static JsonObject itemJson(SealedItems.Item item) {
    JsonObject o = new JsonObject();
    o.addProperty("type", item.type());
    o.addProperty("kind", item.kind());
    if (item instanceof SealedItems.DecidedAmount d) {
      o.addProperty("action", d.action());
      o.add("amount", JsonNull.INSTANCE);
      if (d.amount() != null) {
        JsonObject a = new JsonObject();
        a.addProperty("number", Long.toString(d.amount().number()));
        a.addProperty("decimals", d.amount().decimals());
        a.addProperty("unit", d.amount().unit());
        a.addProperty("money", d.amount().money());
        o.add("amount", a);
      }
      return o;
    }
    return CommitmentV8VectorsTest.itemJson(item);
  }

  @Test
  void theDecidedAmount() throws IOException {
    JsonObject file = read("v8/amount-vectors.json");
    JsonObject currencies = file.getAsJsonObject("currencies");
    assertEquals(165, currencies.size());
    for (String code : currencies.keySet()) {
      assertEquals(currencies.get(code).getAsInt(), SealedItems.currencyDecimals(code), code);
    }
    for (JsonObject k : cases(file, "items", 65)) {
      check(
          k,
          () -> {
            SealedItems body = SealedItems.decode(hex(k, "body"));
            JsonArray items = new JsonArray();
            body.items().forEach(i -> items.add(itemJson(i)));
            JsonArray types = new JsonArray();
            body.criticalTypes().forEach(types::add);
            JsonObject o = new JsonObject();
            o.add("items", items);
            o.addProperty("unknown_item", body.unknownItem());
            o.addProperty("items_hash", body.itemsHash());
            o.add("critical_types", types);
            return o;
          });
    }
  }

  @Test
  void theGateBodyV4() throws IOException {
    JsonObject file = read("gate-v4/vectors.json");
    for (JsonObject k : cases(file, "bodies", 51)) {
      check(
          k,
          () -> {
            byte[] raw = hex(k, "body");
            GateBodyV4 g = GateBlockV4.decodeGateBodyV4(raw);
            JsonObject o = new JsonObject();
            o.addProperty("seal_kind", 7);
            o.addProperty("reason", g.reason());
            o.addProperty("outage_since_ms", unsigned(g.outageSinceMs()));
            o.addProperty("given_up_at_ms", unsigned(g.givenUpAtMs()));
            o.addProperty("settings_confirmed_at_ms", unsigned(g.settingsConfirmedAtMs()));
            o.addProperty("terms_rev", unsigned(g.termsRev()));
            o.addProperty("settings_digest", hex(g.settingsDigest()));
            o.addProperty("case_digest", hex(g.caseDigest()));
            o.addProperty("expired_answer_digest", hex(g.expiredAnswerDigest()));
            o.addProperty("domain", g.domain());
            o.addProperty("gate_digest", hex(GateBlockV3.gateSealDigest(raw)));
            return o;
          });
    }
    for (JsonObject k : cases(file, "person", 8)) {
      String name = text(k, "name");
      JsonObject e = k.getAsJsonObject("entry");
      byte[] content =
          PersonDecision.content(
              text(e, "tenant"), text(e, "namespace"), text(k, "decision_id"),
              hex(k, "case_digest"), text(k, "action"));
      byte[] signed =
          PersonDecision.signed(
              text(e, "issuer"), text(e, "audience"), text(e, "principal"),
              text(e, "participant"), content, e.get("issued_at_ms").getAsLong(),
              e.get("expires_at_ms").getAsLong(), text(e, "reason"));
      boolean same = hex(content).equals(text(e, "content_digest"));
      boolean good = PersonDecision.signatureOk(text(e, "principal"), signed, hex(e, "signature"));
      assertEquals(k.get("accept").getAsBoolean(), same && good, name);
      assertEquals(!"person_decision_content_mismatch".equals(text(k, "rule")), same, name);
      if (k.get("accept").getAsBoolean()) {
        assertEquals(text(k.getAsJsonObject("result"), "content"), hex(content), name);
        assertEquals(text(k.getAsJsonObject("result"), "signed"), hex(signed), name);
      }
    }
  }

  private static List<String> names(JsonElement list) {
    if (list == null || list.isJsonNull()) return null;
    List<String> out = new ArrayList<>();
    for (JsonElement e : list.getAsJsonArray()) out.add(e.getAsString());
    return out;
  }

  @Test
  void theStamp() throws IOException {
    JsonObject file = read("v8/stamp-vectors.json");
    for (JsonObject k : cases(file, "context_hash", 5)) {
      assertEquals(text(k, "ctx_ref"), RightsStamp.contextName(hex(k, "content")), text(k, "name"));
    }
    for (JsonObject k : cases(file, "stamp_state", 21)) {
      check(
          k,
          () ->
              new com.google.gson.JsonPrimitive(
                  RightsStamp.compare(names(k.get("contexts")), hex(k, "envelope")).wire()));
    }
  }

  @Test
  void wholeProofs() throws IOException {
    JsonObject file = read("v8/proof_cases.json");
    for (JsonObject k : cases(file, "cases", 8)) {
      String name = text(k, "name");
      Supplier<CommitmentProofReport> verify =
          () ->
              CommitmentProof.verifyCommitmentProof(
                  text(file, "issuer_aid"), k.get("proof").toString(), text(file, "decision_id"),
                  null, file.get("now_s").getAsLong());
      if (!text(k, "expect").equals("verified")) {
        assertEquals(
            text(k, "expect"), assertThrows(CommitmentRefusal.class, verify::get, name).rule());
        continue;
      }
      CommitmentProofReport r = verify.get();
      JsonObject want = k.getAsJsonObject("report");
      assertEquals(text(want, "route"), r.route(), name);
      assertEquals(r.route() != null, r.participant() != null, name);
      String amount = null;
      if (r.decidedAmount() != null) {
        amount = r.decidedAmount().amount() == null ? "none" : r.decidedAmount().amount().toString();
      }
      assertEquals(text(want, "amount"), amount, name);
      if (want.get("outage").isJsonNull()) {
        assertEquals(null, r.outage(), name);
      } else {
        JsonObject outage = want.getAsJsonObject("outage");
        assertEquals(outage.get("reason").getAsInt(), r.outage().reason(), name);
        assertEquals(text(outage, "case_digest"), hex(r.outage().caseDigest()), name);
      }
      assertEquals(names(want.get("contexts")), r.contexts(), name);
      assertEquals(
          r.contexts() == null
              ? RightsStamp.State.LOOK_ELSEWHERE
              : RightsStamp.State.NOT_IN_RECORD,
          RightsStamp.compare(r.contexts(), hex(file, "stamp")),
          name);
    }
  }
}
