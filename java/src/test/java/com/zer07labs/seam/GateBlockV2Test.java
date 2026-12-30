package com.zer07labs.seam;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.zer07labs.seam.GateBlockV2.GateAnswerFacts;
import com.zer07labs.seam.GateBlockV2.GateBodyV2;
import com.zer07labs.seam.SeamCrypto.CommitmentRefusal;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

/**
 * The Gate body v2 and the block in it: every row of {@code conformance/v7/gate_block_v2_vector.json}, and
 * which answer may be read out of a block, over {@code conformance/answer-v4/vectors.json}. A missing vector
 * file fails the suite; it never skips.
 */
class GateBlockV2Test {
  private static final HexFormat HEX = HexFormat.of();

  private static Map<String, Object> framing() throws Exception {
    return CommitmentDigestV6Test.load("v7/gate_block_v2_vector.json");
  }

  private static byte[] hex(Object s) {
    return HEX.parseHex((String) s);
  }

  private static String hex(byte[] b) {
    return HEX.formatHex(b);
  }

  private static long num(Object o) {
    return ((Number) o).longValue();
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> map(Object o) {
    return (Map<String, Object>) o;
  }

  private static void refuses(String rule, Executable e, String why) {
    CommitmentRefusal r = assertThrows(CommitmentRefusal.class, e, why);
    assertEquals(rule, r.rule(), why);
  }

  private static byte[] concat(byte[]... parts) {
    int n = 0;
    for (byte[] p : parts) n += p.length;
    byte[] out = new byte[n];
    int at = 0;
    for (byte[] p : parts) {
      System.arraycopy(p, 0, out, at, p.length);
      at += p.length;
    }
    return out;
  }

  /** The compact form of one answer v4 example. */
  static byte[] compact(String name) throws Exception {
    for (Map<String, Object> row :
        CommitmentDigestV6Test.rows(
            CommitmentDigestV6Test.load("answer-v4/vectors.json"), "answers")) {
      if (name.equals(row.get("name"))) return hex(row.get("compact"));
    }
    throw new AssertionError("no example " + name);
  }

  static GateAnswerFacts facts(String name) throws Exception {
    return GateBlockV2.compactAnswerFacts(compact(name));
  }

  private static byte[] read(int tag, byte[] payload) {
    return GateBlockV2.sealableAnswer(
        new GateBodyV2("answered", 0, "escalate", 0, tag, payload, null, null));
  }

  @Test
  void onlyAnAnswerV4UnderItsOwnTagIsRead() throws Exception {
    byte[] ok = compact("agent_chooses");
    assertArrayEquals(ok, read(0x04, ok));
    Map<Integer, String> rules =
        Map.of(
            0x02, "gate_block_tag_retired",
            0x03, "gate_block_tag_retired",
            0x05, "gate_block_tag_unassigned",
            0x7F, "gate_block_tag_unassigned",
            0xFF, "gate_block_tag_test");
    rules.forEach((tag, rule) -> refuses(rule, () -> read(tag, ok), "tag " + tag));
    for (String bad : List.of("d202", "d2", "04d2", "00")) {
      refuses("gate_block_tag04_prefix", () -> read(0x04, hex(bad)), bad);
    }
  }

  @Test
  void aCompactFormIsReadWhenItsFormAloneIsRight() throws Exception {
    for (Map<String, Object> row :
        CommitmentDigestV6Test.rows(
            CommitmentDigestV6Test.load("answer-v4/vectors.json"), "compact_only")) {
      byte[] p = hex(row.get("compact"));
      if (List.of("compact_tag", "compact_form").contains(row.get("rule"))) {
        refuses(
            "answer_unreadable",
            () -> GateBlockV2.compactAnswerFacts(p),
            (String) row.get("name"));
      } else {
        GateBlockV2.compactAnswerFacts(p);
      }
    }
  }

  @Test
  void theFactsOfAnAnswer() throws Exception {
    assertEquals("delegate", facts("agent_chooses").instruction());
    assertEquals("option", facts("model_inside_limits").instruction());
    assertNull(facts("model_inside_limits").exploreArm());
    assertEquals("escalate", facts("certificate_asks_a_person").instruction());
    assertEquals("refuse", facts("no_score_refused_paused").instruction());
    assertEquals("explore", facts("model_inside_limits_explores").exploreArm());
    assertTrue(facts("model_inside_limits_explores").revealedDraw());
    assertEquals("explore", facts("explore_skipped").exploreArm());
    assertFalse(facts("explore_skipped").revealedDraw());
    assertEquals("control", facts("control_arm").exploreArm());
    assertFalse(facts("control_arm").revealedDraw());
    // Refused as an answer, but its form is right: a record's own rules see what it says.
    assertTrue(facts("automate_by_exploration").byExploration());
    assertEquals("business_event_id", facts("business_event").unitSource());
    assertEquals("56828f3a", facts("business_event").unitKeyId());
  }

  @Test
  void framingCasesDecodeAndDigest() throws Exception {
    for (Map<String, Object> row : CommitmentDigestV6Test.rows(framing(), "cases")) {
      String name = (String) row.get("name");
      byte[] body = hex(row.get("gate_body"));
      GateBodyV2 g = GateBlockV2.decodeGateBodyV2(body);
      Map<String, Object> d = map(row.get("decoded"));
      assertEquals(d.get("status"), g.status(), name);
      assertEquals(num(d.get("timeout_ms")), g.timeoutMs(), name);
      assertEquals(d.get("on_outage"), g.onOutage(), name);
      assertEquals(num(d.get("requested_at_ms")), g.requestedAtMs(), name);
      if ("answered".equals(g.status())) {
        assertEquals(num(d.get("block_tag")), (long) g.tag(), name);
        assertEquals(num(d.get("block_payload_len")), g.payload().length, name);
        // The framing vector's 0xFF fixture block is never sealable.
        refuses("gate_block_tag_test", () -> GateBlockV2.sealableAnswer(g), name);
      } else {
        refuses("gate_block_not_answered", () -> GateBlockV2.sealableAnswer(g), name);
        assertEquals(d.get("reason"), g.reason(), name);
        assertEquals(num(d.get("given_up_at_ms")), (long) g.givenUpAtMs(), name);
      }
      assertEquals(row.get("gate_digest_v2"), hex(GateBlockV2.gateDigestV2(body)), name);
    }
  }

  @Test
  void framingRefusals() throws Exception {
    for (Map<String, Object> row : CommitmentDigestV6Test.rows(framing(), "refusals")) {
      String name = (String) row.get("name");
      byte[] body;
      if (row.containsKey("gate_body")) {
        body = hex(row.get("gate_body"));
      } else {
        body = concat(hex(row.get("gate_body_prefix")), new byte[(int) num(row.get("zero_fill"))]);
      }
      refuses((String) row.get("rule"), () -> GateBlockV2.decodeGateBodyV2(body), name);
    }
  }
}
