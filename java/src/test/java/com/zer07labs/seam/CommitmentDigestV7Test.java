package com.zer07labs.seam;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.zer07labs.seam.SeamCrypto.Commitment;
import com.zer07labs.seam.SeamCrypto.CommitmentDigestFields;
import com.zer07labs.seam.SeamCrypto.CommitmentRefusal;
import com.zer07labs.seam.SeamCrypto.CommitmentVersion;
import com.zer07labs.seam.SeamCrypto.TctEnvelope;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

/**
 * {@code seam-commitment-digest:v7} over the runtime's own vectors ({@code
 * conformance/v7/commitment_digest_v7_vector.json} and {@code
 * conformance/v7/commitment_digest_v7_signed_vector.json}): every row of every section, and the
 * rules a served v7 commitment is read under. Twin of Python {@code
 * tests/test_commitment_digest_v7.py}.
 */
class CommitmentDigestV7Test {
  private static final HexFormat HEX = HexFormat.of();
  private static final String VECTOR = "v7/commitment_digest_v7_vector.json";
  private static final String SIGNED = "v7/commitment_digest_v7_signed_vector.json";
  private static final String ANOTHER_ISSUER =
      "aid:pubkey:wFDFY3pE-oYp__PMzOIwDLNipj2Z2V_FQUUmb0MyRFo";

  private static byte[] hex(Object s) {
    return s == null ? null : HEX.parseHex((String) s);
  }

  private static String hex(byte[] b) {
    return b == null ? null : HEX.formatHex(b);
  }

  private static String rule(Executable x) {
    return assertThrows(CommitmentRefusal.class, x).rule();
  }

  /** The case's strings, its explanation digest, and the given served fields. */
  @SuppressWarnings("unchecked")
  private static Commitment commitment(
      Map<String, Object> k, byte[] trailers, byte[] gateBody, String env, byte[] gateV2) {
    Commitment b = ConformanceTest.commitment((Map<String, Object>) k.get("commitment"));
    return new Commitment(
        b.id(), b.action(), b.authority(), b.supersedes(), b.authMethod(), b.trustBasis(),
        b.committer(), hex(k.get("explanation_digest")), null, hex(k.get("selection_digest")), null,
        hex(k.get("governing_doc_sha256")), trailers, gateBody, env, gateV2);
  }

  private static Commitment digestOnly(Map<String, Object> k) {
    return commitment(k, null, null, null, null);
  }

  private static CommitmentDigestFields fields(Map<String, Object> k) {
    byte[] body = hex(k.get("gate_body"));
    return new CommitmentDigestFields(
        hex(k.get("selection_digest")),
        body == null ? null : GateBlockV3.gateSealDigest(body),
        hex(k.get("governing_doc_sha256")),
        (String) k.get("env"));
  }

  /** The first case with a Gate body and an env: a commitment every projection rule accepts. */
  private static Map<String, Object> gated() throws Exception {
    for (Map<String, Object> k : cases()) {
      if (k.get("gate_body") != null && k.get("env") != null) return k;
    }
    throw new AssertionError("no gated case");
  }

  private static List<Map<String, Object>> cases() throws Exception {
    return CommitmentDigestV6Test.rows(CommitmentDigestV6Test.load(VECTOR), "cases");
  }

  private static String project(Commitment c, CommitmentVersion version, boolean personReader) {
    return SeamCrypto.recomputeCommitmentDigest(version, c, personReader);
  }

  @Test
  void theFileIsTheOneThisReaderKnows() throws Exception {
    Map<String, Object> v = CommitmentDigestV6Test.load(VECTOR);
    assertEquals(SeamCrypto.COMMITMENT_DIGEST_DOMAIN_V7, v.get("commitment_digest_domain"));
    assertEquals("seam-gate-digest:v2", v.get("gate_digest_domain"));
    assertEquals(9, CommitmentDigestV6Test.rows(v, "cases").size());
    assertEquals(4, CommitmentDigestV6Test.rows(v, "negatives").size());
    assertEquals(5, CommitmentDigestV6Test.rows(v, "statement_selection").size());
  }

  @Test
  void everyCaseRecomputes() throws Exception {
    for (Map<String, Object> k : cases()) {
      String name = (String) k.get("name");
      Commitment c = digestOnly(k);
      assertEquals(k.get("field_4"), hex(SeamCrypto.v7Field4(c.supersedes())), name);
      assertEquals(k.get("field_6"), hex(SeamCrypto.v7Field6(c.trustBasis(), c.committer())), name);
      CommitmentDigestFields f = fields(k);
      assertEquals(k.get("gate_digest_v2"), hex(f.gateDigest()), name);
      assertEquals(
          k.get("commitment_digest"), SeamCrypto.commitmentDigest(CommitmentVersion.V7, c, f), name);
    }
  }

  @Test
  void everyNegativeRefusesByItsRule() throws Exception {
    for (Map<String, Object> k :
        CommitmentDigestV6Test.rows(CommitmentDigestV6Test.load(VECTOR), "negatives")) {
      assertEquals(
          k.get("rule"),
          rule(
              () -> SeamCrypto.commitmentDigest(CommitmentVersion.V7, digestOnly(k), fields(k))),
          (String) k.get("name"));
    }
  }

  @Test
  void theSignedStatementSelectsTheVersion() throws Exception {
    for (Map<String, Object> k :
        CommitmentDigestV6Test.rows(CommitmentDigestV6Test.load(VECTOR), "statement_selection")) {
      String name = (String) k.get("name");
      String ext = (String) k.get("ext");
      String statement = (String) k.get("statement");
      if ("domain_v8".equals(name)) {
        // Unknown when the v7 vector was frozen; this reader now knows v8.
        assertEquals(CommitmentVersion.V8, select(ext, statement), name);
      } else if ("refused".equals(k.get("expect"))) {
        assertEquals(k.get("rule"), rule(() -> select(ext, statement)), name);
      } else {
        assertEquals(k.get("expect"), select(ext, statement).name().toLowerCase(), name);
      }
    }
  }

  private static CommitmentVersion select(String ext, String statement) {
    return ext != null
        ? SeamCrypto.selectCommitmentVersion(ext)
        : SeamCrypto.selectStatementVersion(statement);
  }

  @Test
  void aDomainOutsideTheTableIsRefused() {
    String head =
        "{\"type\":\"seam:commitment\",\"commitment_digest\":\""
            + "0".repeat(64)
            + "\",\"commitment_digest_domain\":";
    // v5 has no domain member, so naming it there is not a v5 statement either.
    for (String domain :
        new String[] {"\"seam-commitment-digest:v5\"", "\"seam-commitment-digest:v9\"", "7", "null"}) {
      assertEquals(
          "statement_domain_not_v6",
          rule(() -> SeamCrypto.selectStatementVersion(head + domain + "}")),
          domain);
    }
  }

  @Test
  void aServedCommitmentReadsToTheVectorDigest() throws Exception {
    int n = 0;
    for (Map<String, Object> k : cases()) {
      if (k.get("gate_body") == null || k.get("env") == null) continue;
      Commitment c =
          commitment(k, null, null, (String) k.get("env"), hex(k.get("gate_body")));
      assertEquals(k.get("commitment_digest"), project(c, CommitmentVersion.V7, true));
      n++;
    }
    assertTrue(n > 0);
  }

  @Test
  void aServedCommitmentIsRefusedInTheRulesOrder() throws Exception {
    Map<String, Object> k = gated();
    byte[] body = hex(k.get("gate_body"));
    String env = (String) k.get("env");
    byte[] v1 = {1};
    byte[] unknown = new byte[31];
    unknown[0] = 4;
    byte[] v1Shaped = body.clone();
    v1Shaped[0] = 1;
    Object[][] rows = {
      {"v7_trailers_not_read", commitment(k, new byte[0], v1, env, body)},
      {"gate_v1_and_v2", commitment(k, null, v1, env, body)},
      {"v7_refuses_gate_body_v1", commitment(k, null, v1, env, null)},
      {"gate_seal_body_unknown_version", commitment(k, null, null, env, v1Shaped)},
      {"v7_gate_v2_missing", commitment(k, null, null, null, null)},
      {"gate_seal_body_unknown_version", commitment(k, null, null, null, unknown)},
      {"v7_env_missing", commitment(k, null, null, null, body)},
      {"env_not_sandbox_or_live", commitment(k, null, null, "prod", body)},
    };
    for (Object[] r : rows) {
      assertEquals(r[0], rule(() -> project((Commitment) r[1], CommitmentVersion.V7, true)));
    }
    assertNotNull(project(commitment(k, null, null, env, body), CommitmentVersion.V7, false));
  }

  @Test
  void aGateBodyV2IsRefusedUnderV5AndV6() throws Exception {
    Map<String, Object> k = gated();
    Commitment c =
        commitment(k, null, null, (String) k.get("env"), hex(k.get("gate_body")));
    for (CommitmentVersion v : List.of(CommitmentVersion.V5, CommitmentVersion.V6)) {
      assertEquals("gate_body_v2_outside_v7", rule(() -> project(c, v, true)));
    }
  }

  @Test
  void aPersonDecidedBodyNeedsTheReaderRule() throws Exception {
    Map<String, Object> k = gated();
    byte[] person = CommitmentProofTest.commitment("valid").gateV2();
    Commitment c = commitment(k, null, null, (String) k.get("env"), person);
    assertEquals(
        "seal_person_decided_unchecked", rule(() -> project(c, CommitmentVersion.V7, false)));
    assertNotNull(project(c, CommitmentVersion.V7, true));
  }

  @Test
  void aStringWithNoUtf8FormIsRefused() throws Exception {
    Map<String, Object> k = gated();
    Commitment b = commitment(k, null, null, (String) k.get("env"), hex(k.get("gate_body")));
    // Encoded leniently, a lone surrogate becomes "?" and would hash as the string "?".
    Commitment lone =
        new Commitment(
            "\ud800", b.action(), b.authority(), b.supersedes(), b.authMethod(), b.trustBasis(),
            b.committer(), b.explanationDigest(), null, b.selectionDigest(), null,
            b.governingDocSha256(), null, null, b.env(), b.gateV2());
    assertThrows(
        IllegalArgumentException.class, () -> project(lone, CommitmentVersion.V7, true));
  }

  @Test
  void theSignedV7TokensVerifyUnderTheIssuer() throws Exception {
    Map<String, Object> v = CommitmentDigestV6Test.load(SIGNED);
    String issuer = (String) v.get("issuer_aid");
    List<Map<String, Object>> rows = CommitmentDigestV6Test.rows(v, "v7_signed");
    assertEquals(5, rows.size());
    for (Map<String, Object> k : rows) {
      String name = (String) k.get("name");
      long sealMs = ((Number) k.get("seal_ms")).longValue();
      TctEnvelope e = SeamCrypto.tctEnvelope(issuer, (String) k.get("signed_artifact"), 1_800_000_000L);
      assertEquals(
          CommitmentVersion.V7,
          SeamCrypto.selectCommitmentVersion(new com.google.gson.Gson().toJson(e.ext())),
          name);
      assertEquals(sealMs / 1000, e.iat(), name);
      assertEquals(SeamCrypto.tctJti((String) k.get("decision_id"), sealMs), e.jti(), name);
      Object digest =
          ((Map<?, ?>) e.ext().get(SeamCrypto.COMMITMENT_EXT_NAMESPACE)).get("commitment_digest");
      // The runtime's record carries the digest its token signs.
      String record = new String(hex(k.get("record_v7")), StandardCharsets.ISO_8859_1);
      assertTrue(record.contains((String) digest), name);
      assertEquals(
          "seal_key_cert_unverified",
          rule(
              () ->
                  SeamCrypto.tctEnvelope(ANOTHER_ISSUER, (String) k.get("signed_artifact"), 1_800_000_000L)),
          name);
    }
  }

  @Test
  void theReexpressedV6TokensStillSelectV6() throws Exception {
    Map<String, Object> v = CommitmentDigestV6Test.load(SIGNED);
    List<Map<String, Object>> rows = CommitmentDigestV6Test.rows(v, "v6_reexpressed");
    assertEquals(3, rows.size());
    for (Map<String, Object> k : rows) {
      TctEnvelope e =
          SeamCrypto.tctEnvelope(
              (String) v.get("issuer_aid"), (String) k.get("signed_artifact"), 1_800_000_000L);
      assertEquals(
          CommitmentVersion.V6,
          SeamCrypto.selectCommitmentVersion(new com.google.gson.Gson().toJson(e.ext())));
    }
  }

  @Test
  @SuppressWarnings("unchecked")
  void theEnvelopeAndVerifyTctAgreeOnEveryExp() throws Exception {
    Map<String, Object> v = CommitmentDigestV6Test.load("tct_exp_extended.json");
    String issuer = (String) v.get("issuer_aid");
    Commitment c = ConformanceTest.commitment((Map<String, Object>) v.get("commitment"));
    for (Map<String, Object> k : CommitmentDigestV6Test.rows(v, "cases")) {
      String name = (String) k.get("name");
      long now = ((Number) k.get("now_s")).longValue();
      boolean envelope;
      try {
        SeamCrypto.tctEnvelope(issuer, (String) k.get("jws"), now);
        envelope = true;
      } catch (CommitmentRefusal e) {
        envelope = false;
      }
      assertEquals(k.get("expect"), envelope, name);
      assertEquals(
          k.get("expect"), SeamCrypto.verifyTct(issuer, (String) k.get("jws"), c, now), name);
    }
  }

  @Test
  void theSupersedesFieldSplitsAtTheLastDigestMark() {
    String d = "ab".repeat(32);
    // A session name may itself hold the mark; only the last one ends it.
    byte[] f = SeamCrypto.v7Field4("s/sha256:x/sha256:" + d);
    assertArrayEquals(HEX.parseHex("01" + "000000000000000a" + HEX.formatHex(
        "s/sha256:x".getBytes(StandardCharsets.UTF_8)) + d), f);
    assertEquals("00", hex(SeamCrypto.v7Field4(null)));
    for (String bad : new String[] {"", "s", "s/sha256:" + d + "0", "s/sha256:" + d.toUpperCase()}) {
      assertEquals("v7_supersedes_not_binary", rule(() -> SeamCrypto.v7Field4(bad)), bad);
    }
  }
}
