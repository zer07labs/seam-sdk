package com.zer07labs.seam;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.zer07labs.seam.GateBlockV2.GateAnswerFacts;
import com.zer07labs.seam.GateBlockV2.GateBodyV2;
import com.zer07labs.seam.GateBlockV2.GateSealFacts;
import com.zer07labs.seam.SeamCrypto.CommitmentRefusal;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

/**
 * The Gate body v2 and its tag-0x02 block: every row of both v2 vectors (decision lifecycle L1-R).
 *
 * <ul>
 *   <li>{@code conformance/v7/gate_block_tag02_vectors.json}: {@code blocks} (decode, digest, tag
 *       rule, answer binding), {@code mutations}, {@code q1} ({@code escalate} and reasons 7/8/10,
 *       sealed and refused) and {@code tag_rule}.
 *   <li>{@code conformance/v7/gate_block_v2_vector.json}: {@code cases} and {@code refusals} (the
 *       0xFF framing vector).
 * </ul>
 *
 * A missing vector file fails the suite; it never skips.
 */
class GateBlockTag02Test {
  private static final HexFormat HEX = HexFormat.of();

  private static Map<String, Object> tag02() throws Exception {
    return CommitmentDigestV6Test.load("v7/gate_block_tag02_vectors.json");
  }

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

  private static Map<String, Map<String, Object>> blocks(Map<String, Object> v) {
    Map<String, Map<String, Object>> out = new HashMap<>();
    for (Map<String, Object> b : CommitmentDigestV6Test.rows(v, "blocks")) {
      out.put((String) b.get("case"), b);
    }
    return out;
  }

  private static GateSealFacts seal(Map<String, Object> s) {
    Map<String, Object> u = map(s.get("unit"));
    return new GateSealFacts(
        hex(s.get("case_digest")),
        (String) u.get("source"),
        hex(u.get("digest")),
        hex(s.get("policy_digest")),
        (String) s.get("domain"),
        (String) u.get("key_id"),
        (String) s.get("prepare_id"),
        (Boolean) s.get("exploration"));
  }

  private static void refuses(String rule, Executable e, String why) {
    CommitmentRefusal r = assertThrows(CommitmentRefusal.class, e, why);
    assertEquals(rule, r.rule(), why);
  }

  private static byte[] payloadOf(Map<String, Object> block) {
    String b = (String) block.get("gate_body");
    return hex(b.substring(40));
  }

  @Test
  void everySectionIsAccountedFor() throws Exception {
    Map<String, Object> v = tag02();
    Set<String> lists = new TreeSet<>();
    for (Map.Entry<String, Object> e : v.entrySet()) {
      if (e.getValue() instanceof List) lists.add(e.getKey());
    }
    assertEquals(Set.of("blocks", "mutations", "tag_rule"), lists);
    assertEquals(Set.of("given_up_at_ms", "sealed", "refused"), map(v.get("q1")).keySet());
    assertEquals(GateBlockV2.GATE_DIGEST_DOMAIN_V2, v.get("gate_digest_domain"));
    assertEquals(2L, num(v.get("block_tag")));
    assertEquals(24, CommitmentDigestV6Test.rows(v, "blocks").size());
    assertEquals(10, CommitmentDigestV6Test.rows(v, "mutations").size());
    assertEquals(GateBlockV2.GATE_BLOCK_MAX_LEN, num(framing().get("max_block_payload_len")));
  }

  @Test
  void everyBlockDecodesDigestsAndBinds() throws Exception {
    Map<String, Object> v = tag02();
    for (Map<String, Object> row : CommitmentDigestV6Test.rows(v, "blocks")) {
      String name = (String) row.get("case");
      byte[] body = hex(row.get("gate_body"));
      GateBodyV2 g = GateBlockV2.decodeGateBodyV2(body);
      assertEquals("answered", g.status(), name);
      assertEquals(num(v.get("timeout_ms")), g.timeoutMs(), name);
      assertEquals(num(v.get("requested_at_ms")), g.requestedAtMs(), name);
      assertEquals(row.get("on_outage"), g.onOutage(), name);
      assertEquals(num(v.get("block_tag")), (long) g.tag(), name);
      assertEquals(num(row.get("block_payload_len")), g.payload().length, name);
      assertEquals(row.get("gate_digest_v2"), hex(GateBlockV2.gateDigestV2(body)), name);
      byte[] answer = GateBlockV2.sealableAnswer(g);
      assertArrayEquals(g.payload(), answer, name);
      assertEquals("bound", row.get("expect"), name);
      Map<String, Object> s = map(row.get("seal"));
      GateAnswerFacts f = GateBlockV2.checkAnswerBinding(answer, seal(s));
      assertEquals(GateBlockV2.compactAnswerFacts(answer), f, name);
      Map<String, Object> u = map(s.get("unit"));
      assertEquals(s.get("case_digest"), hex(f.inputsHash()), name);
      assertEquals(u.get("source"), f.unitSource(), name);
      assertEquals(u.get("digest"), hex(f.unitDigest()), name);
      assertEquals(u.get("key_id"), f.unitKeyId(), name);
      assertEquals(s.get("policy_digest"), hex(f.policyDigest()), name);
      assertEquals(s.get("prepare_id"), f.prepareId(), name);
      assertEquals(s.get("exploration"), f.explore(), name);
    }
  }

  @Test
  void everyBindingMutationIsRefusedWithItsRule() throws Exception {
    Map<String, Object> v = tag02();
    Map<String, Map<String, Object>> blocks = blocks(v);
    for (Map<String, Object> m : CommitmentDigestV6Test.rows(v, "mutations")) {
      String name = (String) m.get("name");
      Map<String, Object> src = blocks.get((String) m.get("case"));
      assertTrue(src != null, name);
      byte[] payload =
          m.containsKey("payload")
              ? hex(m.get("payload"))
              : GateBlockV2.sealableAnswer(GateBlockV2.decodeGateBodyV2(hex(src.get("gate_body"))));
      GateSealFacts s = seal(map(m.get("seal")));
      refuses((String) m.get("rule"), () -> GateBlockV2.checkAnswerBinding(payload, s), name);
    }
  }

  @Test
  @SuppressWarnings("unchecked")
  void q1SealedBodiesDecodeAndDigest() throws Exception {
    Map<String, Object> v = tag02();
    Map<String, Object> q1 = map(v.get("q1"));
    List<Map<String, Object>> sealed = (List<Map<String, Object>>) q1.get("sealed");
    assertFalse(sealed.isEmpty());
    for (Map<String, Object> row : sealed) {
      String name = row.get("on_outage") + "-" + row.get("reason");
      byte[] body = hex(row.get("gate_body"));
      GateBodyV2 g = GateBlockV2.decodeGateBodyV2(body);
      assertEquals("unavailable", g.status(), name);
      assertEquals(row.get("on_outage"), g.onOutage(), name);
      assertEquals(row.get("reason"), g.reason(), name);
      assertEquals(num(q1.get("given_up_at_ms")), (long) g.givenUpAtMs(), name);
      assertEquals(num(v.get("timeout_ms")), g.timeoutMs(), name);
      assertEquals(num(v.get("requested_at_ms")), g.requestedAtMs(), name);
      assertNull(g.tag(), name);
      assertNull(g.payload(), name);
      assertEquals(row.get("gate_digest_v2"), hex(GateBlockV2.gateDigestV2(body)), name);
      refuses("gate_block_not_answered", () -> GateBlockV2.sealableAnswer(g), name);
    }
  }

  @Test
  @SuppressWarnings("unchecked")
  void q1Refusals() throws Exception {
    List<Map<String, Object>> refused =
        (List<Map<String, Object>>) map(tag02().get("q1")).get("refused");
    assertFalse(refused.isEmpty());
    for (Map<String, Object> row : refused) {
      String name = (String) row.get("name");
      String rule = (String) row.get("rule");
      byte[] body = hex(row.get("gate_body"));
      refuses(rule, () -> GateBlockV2.decodeGateBodyV2(body), name);
      refuses(rule, () -> GateBlockV2.gateDigestV2(body), name);
    }
  }

  @Test
  void tagRule() throws Exception {
    for (Map<String, Object> row : CommitmentDigestV6Test.rows(tag02(), "tag_rule")) {
      String name = "tag-" + row.get("tag");
      GateBodyV2 g = GateBlockV2.decodeGateBodyV2(hex(row.get("gate_body")));
      assertEquals(num(row.get("tag")), (long) g.tag(), name);
      if ("sealable".equals(row.get("expect"))) {
        assertArrayEquals(g.payload(), GateBlockV2.sealableAnswer(g), name);
      } else {
        refuses((String) row.get("expect"), () -> GateBlockV2.sealableAnswer(g), name);
      }
    }
  }

  @Test
  void tag02PayloadWithoutTheCompactPrefixIsRefused() throws Exception {
    String head =
        ((String) CommitmentDigestV6Test.rows(tag02(), "tag_rule").get(0).get("gate_body"))
            .substring(0, 40);
    for (String bad : List.of("d203", "d2", "02d2", "00")) {
      byte[] body = hex(head + bad);
      refuses(
          "gate_block_tag02_prefix",
          () -> GateBlockV2.sealableAnswer(GateBlockV2.decodeGateBodyV2(body)),
          bad);
    }
  }

  private static int indexOf(byte[] hay, byte[] needle) {
    outer:
    for (int i = 0; i + needle.length <= hay.length; i++) {
      for (int j = 0; j < needle.length; j++) if (hay[i + j] != needle[j]) continue outer;
      return i;
    }
    return -1;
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

  @Test
  void compactWalkerRefusals() throws Exception {
    Map<String, Map<String, Object>> blocks = blocks(tag02());
    Map<String, Object> ca = blocks.get("certified_automate");
    byte[] p = payloadOf(ca);
    byte[] policy = hex(map(ca.get("seal")).get("policy_digest"));
    // Offset 52 = prefix(2) + presence(2) + ask_id(16) + inputs_hash(32): the unit source byte.
    assertEquals(0, p[52]);
    int at = indexOf(p, policy);
    assertTrue(at > 0);
    byte[] presence = Arrays.copyOfRange(p, 0, 6);
    byte[] policyCut = Arrays.copyOfRange(p, 0, at + 31);
    byte[] badSource = p.clone();
    badSource[52] = 5;
    refuses("answer_unreadable", () -> GateBlockV2.compactAnswerFacts(presence), "presence");
    refuses("answer_unreadable", () -> GateBlockV2.compactAnswerFacts(policyCut), "policy_digest");
    refuses("answer_unreadable", () -> GateBlockV2.compactAnswerFacts(badSource), "unit_source");
  }

  @Test
  void compactWalkerRefusesAnOverLongVarintAndAnEmptyString() throws Exception {
    byte[] p = payloadOf(blocks(tag02()).get("business_event_unit"));
    assertEquals(1, p[52]); // business_event_id: digest(32) then the key id string
    int at = 53 + 32;
    byte[] head = Arrays.copyOfRange(p, 0, at);
    byte[] tail = Arrays.copyOfRange(p, at + 1, p.length);
    byte[] eight = new byte[8];
    Arrays.fill(eight, (byte) 0x80);
    byte[] overLong = concat(head, eight, tail);
    byte[] empty = concat(head, new byte[] {0}, tail);
    refuses("answer_unreadable", () -> GateBlockV2.compactAnswerFacts(overLong), "varint");
    refuses("answer_unreadable", () -> GateBlockV2.compactAnswerFacts(empty), "empty string");
  }

  @Test
  void compactWalkerRefusesAHugeLengthAndANonUtf8KeyId() throws Exception {
    byte[] p = payloadOf(blocks(tag02()).get("business_event_unit"));
    int at = 53 + 32;
    int len = p[at];
    byte[] head = Arrays.copyOfRange(p, 0, at);
    // A 7-byte varint of 2^49-1: far past the remaining bytes and Integer.MAX_VALUE; refused, no overflow.
    byte[] huge = {(byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, 0x7F};
    byte[] hugeLen = concat(head, huge, Arrays.copyOfRange(p, at + 1, p.length));
    refuses("answer_unreadable", () -> GateBlockV2.compactAnswerFacts(hugeLen), "huge length");
    byte[] notUtf8 = p.clone();
    notUtf8[at + 1] = (byte) 0xFF;
    assertTrue(len > 0);
    refuses("answer_unreadable", () -> GateBlockV2.compactAnswerFacts(notUtf8), "non-utf8 key id");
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
