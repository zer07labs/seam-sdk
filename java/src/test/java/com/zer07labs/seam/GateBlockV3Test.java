package com.zer07labs.seam;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.zer07labs.seam.GateBlockV2.GateAnswerFacts;
import com.zer07labs.seam.GateBlockV3.GateBodyV3;
import com.zer07labs.seam.GateBlockV3.GateSealBody;
import com.zer07labs.seam.SeamCrypto.CommitmentRefusal;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

/**
 * Gate body v3 (record format v7): every row of {@code conformance/v7/gate_block_v3_vector.json}, the
 * v2/v3 dispatcher, the answer facts {@code checkSealKind} reads, and {@code checkSealKind} rule by
 * rule. Twin of Python {@code tests/test_gate_block_v3.py}. A missing vector file fails the suite.
 */
class GateBlockV3Test {
  private static final HexFormat HEX = HexFormat.of();
  private static final String REC = "dec:acme:flow_1:l:019b0c4e-8f00-7abc-8def-0123456789ab";
  private static final String OTHER = "dec:acme:flow_1:l:019b0c4e-8f00-7abc-8def-0123456789ac";
  private static final String FOREIGN = "dec:other:flow_1:l:019b0c4e-8f00-7abc-8def-0123456789ac";
  private static final String ESCALATE = "certificate_asks_a_person";
  private static final String DELEGATE = "model_inside_limits";

  private static Map<String, Object> v3() throws Exception {
    return CommitmentDigestV6Test.load("v7/gate_block_v3_vector.json");
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> map(Object o) {
    return (Map<String, Object>) o;
  }

  private static long num(Object o) {
    return ((Number) o).longValue();
  }

  private static void refuses(String rule, Executable f, String why) {
    CommitmentRefusal e = assertThrows(CommitmentRefusal.class, f, why);
    assertEquals(rule, e.rule(), why);
  }

  private static byte[] refusalBody(Map<String, Object> row) {
    if (row.containsKey("gate_body")) return HEX.parseHex((String) row.get("gate_body"));
    byte[] prefix = HEX.parseHex((String) row.get("gate_body_prefix"));
    byte[] out = new byte[prefix.length + (int) num(row.get("zero_fill"))];
    System.arraycopy(prefix, 0, out, 0, prefix.length);
    return out;
  }

  @Test
  void theVectorIsTheOneThisReaderKnows() throws Exception {
    Map<String, Object> v = v3();
    assertEquals("seam-gate-digest:v2", v.get("gate_digest_domain"));
    assertEquals(GateBlockV3.GATE_BODY_V3, num(v.get("version")));
    Map<Integer, String> kinds = new HashMap<>();
    map(v.get("seal_kinds")).forEach((k, w) -> kinds.put(Integer.parseInt(k), (String) w));
    assertEquals(GateBlockV3.SEAL_KINDS, kinds);
    assertTrue(CommitmentDigestV6Test.rows(v, "cases").size() >= 9);
    assertTrue(CommitmentDigestV6Test.rows(v, "refusals").size() >= 20);
  }

  @Test
  void everyCaseDecodesAndDigests() throws Exception {
    for (Map<String, Object> c : CommitmentDigestV6Test.rows(v3(), "cases")) {
      String name = (String) c.get("name");
      byte[] raw = HEX.parseHex((String) c.get("gate_body"));
      Map<String, Object> want = map(c.get("decoded"));
      GateBodyV3 got = GateBlockV3.decodeGateBodyV3(raw);
      assertEquals(num(want.get("timeout_ms")), got.timeoutMs(), name);
      assertEquals(want.get("on_outage"), got.onOutage(), name);
      assertEquals(num(want.get("requested_at_ms")), got.requestedAtMs(), name);
      assertEquals(want.get("seal_kind"), got.sealKind(), name);
      assertEquals(want.get("unit_ref"), got.unitRef(), name);
      assertEquals(num(want.get("block_tag")), got.tag(), name);
      assertEquals(num(want.get("block_payload_len")), got.payload().length, name);
      assertEquals(c.get("gate_digest_v2"), HEX.formatHex(GateBlockV3.gateSealDigest(raw)), name);
      GateSealBody sealed = GateBlockV3.decodeGateSealBody(raw);
      assertEquals(3, sealed.version(), name);
      assertNotNull(sealed.v3(), name);
      assertNull(sealed.v2(), name);
      assertEquals(want.get("seal_kind"), sealed.sealKind(), name);
      assertEquals(want.get("unit_ref"), sealed.unitRef(), name);
      assertTrue(sealed.answered(), name);
      assertArrayEquals(raw, sealed.raw(), name);
      assertEquals(c.get("gate_digest_v2"), HEX.formatHex(sealed.digest()), name);
    }
  }

  @Test
  void everyRefusalNamesItsRule() throws Exception {
    for (Map<String, Object> row : CommitmentDigestV6Test.rows(v3(), "refusals")) {
      String name = (String) row.get("name");
      String rule = (String) row.get("rule");
      byte[] raw = refusalBody(row);
      refuses(rule, () -> GateBlockV3.decodeGateBodyV3(raw), name);
      // The dispatcher refuses the same body: by its version byte, or as v3 would.
      CommitmentRefusal e =
          assertThrows(CommitmentRefusal.class, () -> GateBlockV3.decodeGateSealBody(raw), name);
      if (raw.length > 0 && raw[0] == GateBlockV3.GATE_BODY_V3) assertEquals(rule, e.rule(), name);
      assertThrows(CommitmentRefusal.class, () -> GateBlockV3.gateSealDigest(raw), name);
    }
  }

  @Test
  void aV2OnlyReaderRefusesAV3Body() throws Exception {
    Map<String, Object> row = map(v3().get("v2_reader_refuses"));
    byte[] raw = HEX.parseHex((String) row.get("gate_body"));
    refuses((String) row.get("rule"), () -> GateBlockV2.decodeGateBodyV2(raw), "v2 reader");
  }

  @Test
  void theDispatcherRefusesAnyOtherVersion() {
    for (int first : new int[] {-1, 0x00, 0x01, 0x04, 0xFF}) {
      byte[] body = new byte[first < 0 ? 0 : 41];
      if (first >= 0) {
        java.util.Arrays.fill(body, (byte) 1);
        body[0] = (byte) first;
      }
      refuses(
          "gate_seal_body_unknown_version",
          () -> GateBlockV3.decodeGateSealBody(body),
          "first byte " + first);
    }
  }

  @Test
  void theDispatcherReadsEveryV2Body() throws Exception {
    for (Map<String, Object> row :
        CommitmentDigestV6Test.rows(
            CommitmentDigestV6Test.load("v7/gate_block_v2_vector.json"), "cases")) {
      String name = (String) row.get("name");
      GateSealBody sealed =
          GateBlockV3.decodeGateSealBody(HEX.parseHex((String) row.get("gate_body")));
      assertEquals(2, sealed.version(), name);
      assertNotNull(sealed.v2(), name);
      assertNull(sealed.unitRef(), name);
      assertEquals(sealed.answered() ? "answer" : null, sealed.sealKind(), name);
      assertEquals(row.get("gate_digest_v2"), HEX.formatHex(sealed.digest()), name);
    }
  }

  private static GateAnswerFacts facts(String name) throws Exception {
    return GateBlockV2Test.facts(name);
  }

  // ── checkSealKind, rule by rule ───────────────────────────────────────────────────────────────

  private static GateAnswerFacts with(
      GateAnswerFacts f, String unitSource, byte[] unitDigest, String exploreArm) {
    return new GateAnswerFacts(
        f.inputsHash(),
        unitSource,
        unitDigest,
        f.unitKeyId(),
        f.policyDigest(),
        f.prepareId(),
        exploreArm != null,
        f.instruction(),
        exploreArm,
        f.revealedDraw(),
        f.byExploration());
  }

  @Test
  void checkSealKindRefuses() throws Exception {
    Object[][] rows = {
      {"person_decided", null, "", ESCALATE, "seal_empty_action"},
      {"person_decided", null, "refund", DELEGATE, "seal_person_decided_not_escalate"},
      {"person_decided", OTHER, "refund", ESCALATE, "gate_v3_person_decided_unit_ref"},
      {"answer", null, "refund", ESCALATE, "seal_answer_on_escalate"},
      {"answer", null, "", DELEGATE, "seal_empty_action"},
      {"explore_prepared", null, "refund", "model_inside_limits_explores", "seal_prepared_with_action"},
      {"explore_prepared", null, "", DELEGATE, "seal_prepared_not_drawn"},
      {"explore_prepared", OTHER, "", "model_inside_limits_explores", "seal_prepared_with_unit_ref"},
      {"explore_refused", null, "refund", DELEGATE, "seal_refused_without_explore"},
      {"explore_refused", null, "", "control_arm", "seal_empty_action"},
      {"gate_disagrees", null, "refund", "control_arm", "seal_disagrees_with_explore"},
      {"answer", REC, "refund", DELEGATE, "seal_unit_ref_self"},
      {"answer", FOREIGN, "refund", DELEGATE, "seal_unit_ref_tenant"},
    };
    for (Object[] r : rows) {
      GateAnswerFacts f = facts((String) r[3]);
      refuses(
          (String) r[4],
          () -> GateBlockV3.checkSealKind((String) r[0], REC, (String) r[1], (String) r[2], f),
          (String) r[4]);
    }
  }

  @Test
  void personDecidedWithExploreIsRefused() throws Exception {
    GateAnswerFacts f = facts(ESCALATE);
    GateAnswerFacts g = with(f, f.unitSource(), f.unitDigest(), "control");
    refuses(
        "seal_person_decided_with_explore",
        () -> GateBlockV3.checkSealKind("person_decided", REC, null, "refund", g),
        "explore");
  }

  @Test
  void aDecisionIdUnitMustDigestToItsUnitRef() throws Exception {
    GateAnswerFacts f = facts(DELEGATE);
    byte[] digest =
        MessageDigest.getInstance("SHA-256").digest(OTHER.getBytes(StandardCharsets.UTF_8));
    GateAnswerFacts good = with(f, "decision_id", digest, f.exploreArm());
    GateBlockV3.checkSealKind("answer", REC, OTHER, "refund", good);
    GateAnswerFacts bad = with(f, "decision_id", new byte[32], f.exploreArm());
    refuses(
        "seal_unit_ref_mismatch",
        () -> GateBlockV3.checkSealKind("answer", REC, OTHER, "refund", bad),
        "mismatch");
  }

  @Test
  void checkSealKindAccepts() throws Exception {
    Object[][] rows = {
      {"person_decided", null, "refund", ESCALATE},
      {"answer", OTHER, "refund", "business_event"},
      {"explore_prepared", null, "", "model_inside_limits_explores"},
      {"explore_refused", null, "refund", "control_arm"},
      {"gate_disagrees", null, "refund", DELEGATE},
    };
    for (Object[] r : rows) {
      GateBlockV3.checkSealKind(
          (String) r[0], REC, (String) r[1], (String) r[2], facts((String) r[3]));
    }
  }
}
