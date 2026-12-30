package com.zer07labs.seam;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.zer07labs.seam.CommitmentProof.CommitmentProofRefused;
import com.zer07labs.seam.CommitmentProof.CommitmentProofReport;
import com.zer07labs.seam.SeamCrypto.Commitment;
import com.zer07labs.seam.SeamCrypto.CommitmentRefusal;
import com.zer07labs.seam.SeamCrypto.CommitmentVersion;
import com.zer07labs.seam.SeamCrypto.ExplanationEntry;
import com.zer07labs.seam.SeamCrypto.VoterDecisionRef;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * The records the runtime sealed after a person's decision ({@code
 * conformance/v7/person_decision_records.json}), whole: token, v7 digest, voter records, Gate body
 * and the person's part of the route. Once as proof JSON through {@link
 * CommitmentProof#verifyCommitmentProof} and once as a {@link Commitment} through {@link
 * SeamCrypto#verifyTct}. Twin of Python {@code tests/test_person_decision_records.py} and {@code
 * tests/test_verify_tct_v7.py}.
 */
class CommitmentProofTest {
  private static final JsonObject FILE = load();
  private static final String ISSUER = FILE.get("issuer_aid").getAsString();
  private static final String DECISION = FILE.get("decision_id").getAsString();
  private static final String OTHER = FILE.get("other_decision_id").getAsString();
  private static final long SEAL_MS = FILE.get("seal_ms").getAsLong();
  private static final long NOW_S = SEAL_MS / 1000;

  private static JsonObject load() {
    try {
      return JsonParser.parseString(
              Files.readString(Path.of("..", "conformance", "v7", "person_decision_records.json")))
          .getAsJsonObject();
    } catch (java.io.IOException e) {
      throw new java.io.UncheckedIOException(e);
    }
  }

  private static List<JsonObject> cases() {
    List<JsonObject> out = new ArrayList<>();
    for (JsonElement c : FILE.getAsJsonArray("cases")) out.add(c.getAsJsonObject());
    return out;
  }

  private static String name(JsonObject c) {
    return c.get("name").getAsString();
  }

  /** A copy of the case's proof, free to edit. */
  private static JsonObject proof(String name) {
    for (JsonObject c : cases()) {
      if (name(c).equals(name)) return c.getAsJsonObject("proof").deepCopy();
    }
    throw new AssertionError("no case " + name);
  }

  /** The case's proof as a caller of {@code verifyTct} would build it. */
  static Commitment commitment(String name) {
    JsonObject p = proof(name);
    return new Commitment(
        PersonDecisionRecordsTest.str(p, "id"),
        PersonDecisionRecordsTest.str(p, "action"),
        PersonDecisionRecordsTest.str(p, "authority"),
        PersonDecisionRecordsTest.str(p, "supersedes"),
        PersonDecisionRecordsTest.str(p, "auth_method"),
        PersonDecisionRecordsTest.str(p, "trust_basis"),
        PersonDecisionRecordsTest.str(p, "committer"),
        PersonDecisionRecordsTest.bytes(p.get("explanation_digest")),
        PersonDecisionRecordsTest.explanation(p),
        null,
        null,
        PersonDecisionRecordsTest.bytes(p.get("governing_doc_sha256")),
        null,
        null,
        PersonDecisionRecordsTest.str(p, "env"),
        PersonDecisionRecordsTest.bytes(p.get("gate_v2")));
  }

  private static String token(String name) {
    return new String(
        PersonDecisionRecordsTest.bytes(proof(name).get("signed_artifact")),
        StandardCharsets.US_ASCII);
  }

  private static CommitmentProofReport verify(JsonElement proof, String decision) {
    return CommitmentProof.verifyCommitmentProof(ISSUER, proof, decision, null, NOW_S);
  }

  private static String refused(JsonElement proof, String decision) {
    return assertThrows(CommitmentProofRefused.class, () -> verify(proof, decision), "" + decision)
        .rule();
  }

  // ── as proof JSON ──────────────────────────────────────────────────────────────────────────────

  @Test
  void everyRecordHasTheRuntimesVerdict() {
    int n = 0;
    for (JsonObject c : cases()) {
      String name = name(c);
      JsonObject expect = c.getAsJsonObject("expect");
      JsonObject proof = c.getAsJsonObject("proof");
      if (expect.get("verified").getAsBoolean()) {
        CommitmentProofReport r = verify(proof, DECISION);
        assertTrue(r.verified(), name);
        assertEquals(PersonDecisionRecordsTest.str(expect, "route"), r.route(), name);
        assertEquals(PersonDecisionRecordsTest.str(expect, "gate_answer"), r.gateAnswer(), name);
        assertEquals(DECISION, r.decisionId(), name);
        assertEquals(CommitmentVersion.V7, r.digestVersion(), name);
      } else {
        String rule = refused(proof, DECISION);
        assertEquals(expect.get("rule").getAsString(), rule, name);
        List<String> any = new ArrayList<>();
        for (JsonElement e : expect.getAsJsonArray("rule_any_of")) any.add(e.getAsString());
        assertTrue(any.contains(rule), name);
      }
      n++;
    }
    assertEquals(17, n);
  }

  @Test
  void theReportNamesThePersonAndTheirChoice() {
    JsonObject p = proof("valid");
    CommitmentProofReport r = verify(p, DECISION);
    JsonObject entry = p.getAsJsonArray("explanation").get(0).getAsJsonObject();
    assertEquals("person_decided", r.route());
    assertEquals("person_decided", r.sealKind());
    assertEquals(entry.get("participant").getAsString(), r.participant());
    assertEquals(entry.get("value").getAsString(), r.personAction());
    assertEquals(p.get("action").getAsString(), r.personAction());
    assertEquals(1, r.votersVerified());
  }

  /** A person's record is checked against its decision, so without one it is refused. */
  @Test
  void aPersonDecidedRecordNeedsItsDecisionId() {
    assertEquals("seal_person_decided_unchecked", refused(proof("valid"), null));
    assertEquals("record_v7_decision_binding", refused(proof("valid"), OTHER));
    assertEquals("record_v7_decision_binding", refused(proof("valid"), ""));
  }

  @Test
  void aRecordWithoutAPersonVerifiesWithoutADecisionId() {
    CommitmentProofReport r = verify(proof("gate_disagrees_route_null"), null);
    assertTrue(r.verified());
    assertNull(r.route());
    assertNull(r.decisionId());
    assertNull(r.participant());
    assertNull(r.personAction());
  }

  @Test
  void aGivenNamespaceMustBeTheRecordsOwn() {
    JsonObject p = proof("valid");
    String ns = FILE.get("namespace").getAsString();
    assertEquals(
        "person_decided",
        CommitmentProof.verifyCommitmentProof(ISSUER, p, DECISION, ns, NOW_S).route());
    assertEquals(
        "person_decision_content_mismatch",
        assertThrows(
                CommitmentProofRefused.class,
                () -> CommitmentProof.verifyCommitmentProof(ISSUER, p, DECISION, "other", NOW_S))
            .rule());
  }

  @Test
  void aWrappedProofIsReadAndItsIssuerCompared() {
    JsonObject wrapped = new JsonObject();
    wrapped.add("commitment", proof("gate_disagrees_route_null"));
    assertTrue(verify(wrapped, null).verified());
    wrapped.addProperty("issuer_aid", ISSUER);
    assertTrue(verify(wrapped, null).verified());
    wrapped.addProperty("issuer_aid", "aid:pubkey:someone-else");
    assertEquals("issuer_mismatch", refused(wrapped, null));
  }

  @Test
  void anEditedFieldBreaksTheDigest() {
    JsonObject p = proof("gate_disagrees_route_null");
    p.addProperty("authority", p.get("authority").getAsString() + "x");
    assertEquals("commitment_digest_mismatch", refused(p, null));
  }

  @Test
  void anExpiredTokenIsRefused() {
    JsonObject p = proof("gate_disagrees_route_null");
    assertEquals(
        "tct_expired",
        assertThrows(
                CommitmentProofRefused.class,
                () -> CommitmentProof.verifyCommitmentProof(ISSUER, p, null, null, 1L << 62))
            .rule());
    // The two-argument form reads the clock and gives the same verdict as the clock given here.
    long now = System.currentTimeMillis() / 1000;
    assertEquals(
        CommitmentProof.verifyCommitmentProof(ISSUER, p, null, null, now),
        CommitmentProof.verifyCommitmentProof(ISSUER, p));
  }

  /** Taking the entries out of a record must not hide a person's entry from the reader. */
  @Test
  void aRecordWithItsEntriesRemovedIsRefused() {
    for (String name : List.of("entry_on_gate_disagrees", "entry_on_a_delegate_answer", "valid")) {
      JsonObject absent = proof(name);
      absent.remove("explanation");
      JsonObject nul = proof(name);
      nul.add("explanation", JsonNull.INSTANCE);
      JsonObject empty = proof(name);
      empty.add("explanation", new JsonArray());
      for (JsonObject p : List.of(absent, nul, empty)) {
        assertEquals("explanation_digest_mismatch", refused(p, DECISION), name);
      }
    }
  }

  private static JsonElement json(String s) {
    return JsonParser.parseString(s);
  }

  /** A field of another JSON type is refused, never coerced to the type expected. */
  @Test
  void aFieldOfAnotherTypeIsRefused() {
    String[][] top = {
      {"action", "null"}, {"action", "7"}, {"id", "[\"x\"]"}, {"supersedes", "0"},
      {"committer", "1"}, {"env", "18446744073709551616"}, {"env", "true"}, {"selection", "0"},
      {"explanation", "\"x\""}, {"explanation", "{}"}, {"explanation", "[\"x\"]"},
      {"gate_v2", "3"}, {"gate_v2", "[1.0]"}, {"gate_v2", "[256]"},
      {"gate_v2", "[true]"}, {"signed_artifact", "0"}, {"governing_doc_sha256", "\"zz\""},
    };
    String[][] entry = {
      {"kind", "1"}, {"participant", "5"}, {"confidence", "\"0.5\""}, {"confidence", "true"},
      {"rationale_ref", "1"}, {"voter_verification", "\"x\""},
    };
    String[][] voter = {
      {"method", "null"}, {"issued_at_ms", "[0]"}, {"issued_at_ms", "\"01\""},
      {"issued_at_ms", "\"+1\""}, {"issued_at_ms", "\"\""},
      {"issued_at_ms", "1.0"}, {"issued_at_ms", "true"},
      {"accepted_at_ms", "18446744073709551616"}, {"accepted_at_ms", "-1"}, {"issuer", "0"},
      {"content_digest", "{}"},
    };
    for (String[] row : top) {
      JsonObject p = proof("valid");
      p.add(row[0], json(row[1]));
      assertEquals("proof_malformed", refused(p, DECISION), row[0] + "=" + row[1]);
    }
    for (String[] row : entry) {
      JsonObject p = proof("valid");
      p.getAsJsonArray("explanation").get(0).getAsJsonObject().add(row[0], json(row[1]));
      assertEquals("proof_malformed", refused(p, DECISION), row[0] + "=" + row[1]);
    }
    for (String[] row : voter) {
      JsonObject p = proof("valid");
      p.getAsJsonArray("explanation").get(0).getAsJsonObject().getAsJsonObject("voter_verification")
          .add(row[0], json(row[1]));
      assertEquals("proof_malformed", refused(p, DECISION), row[0] + "=" + row[1]);
    }
  }

  /** These read well, so the next rule is the one that refuses them. */
  @Test
  void aWellFormedButWrongFieldIsRefusedByItsOwnRule() {
    JsonObject emptyGate = proof("valid");
    emptyGate.add("gate_v2", json("{\"body\":[]}"));
    assertEquals("gate_seal_body_unknown_version", refused(emptyGate, DECISION));
    // A u64 may be decimal text; this one is not the sealed time.
    JsonObject time = proof("valid");
    JsonObject record =
        time.getAsJsonArray("explanation").get(0).getAsJsonObject()
            .getAsJsonObject("voter_verification");
    String sealed = record.get("issued_at_ms").getAsString();
    record.addProperty("issued_at_ms", sealed);
    assertTrue(verify(time, DECISION).verified());
    record.addProperty("issued_at_ms", "1");
    assertEquals("explanation_digest_mismatch", refused(time, DECISION));
  }

  private static String nested(int depth) {
    String p = proof("valid").toString();
    return p.substring(0, p.length() - 1)
        + ",\"ext\":" + "[".repeat(depth - 1) + "]".repeat(depth - 1) + "}";
  }

  /** The proof object is level one. Deeper than 127 is refused, and never exhausts the stack. */
  @Test
  void aProofNestedDeeperThan127IsRefused() {
    assertTrue(
        CommitmentProof.verifyCommitmentProof(ISSUER, nested(127), DECISION, null, NOW_S)
            .verified());
    for (int depth : new int[] {128, 5000, 200_000}) {
      assertEquals(
          "proof_malformed",
          assertThrows(
                  CommitmentProofRefused.class,
                  () ->
                      CommitmentProof.verifyCommitmentProof(
                          ISSUER, nested(depth), DECISION, null, NOW_S))
              .rule(),
          "" + depth);
    }
  }

  /** The Gate v2 body and the environment exist only in the v7 layout. */
  @Test
  void theDigestRefusesV7FieldsUnderAnEarlierVersion() {
    Commitment c = commitment("valid");
    Commitment plain =
        edited(c, c.action(), c.explanation(), null, null, null, null);
    Commitment withGate =
        edited(c, c.action(), c.explanation(), null, null, null, c.gateV2());
    Commitment withEnv =
        edited(c, c.action(), c.explanation(), null, null, c.env(), null);
    for (CommitmentVersion v : List.of(CommitmentVersion.V5, CommitmentVersion.V6)) {
      SeamCrypto.CommitmentDigestFields f =
          new SeamCrypto.CommitmentDigestFields(null, null, c.governingDocSha256(), null);
      assertEquals(64, SeamCrypto.commitmentDigest(v, plain, f).length());
      assertEquals(
          "gate_body_v2_outside_v7",
          assertThrows(
                  CommitmentRefusal.class, () -> SeamCrypto.commitmentDigest(v, withGate, f))
              .rule());
      assertThrows(
          IllegalArgumentException.class, () -> SeamCrypto.commitmentDigest(v, withEnv, f));
    }
  }

  @Test
  void aProofThatIsNotAProofIsRefused() {
    // The entries' digest is looked for before the other fields.
    for (String s : List.of("{}", "{\"commitment\":{\"id\":1}}")) {
      assertEquals("explanation_digest_missing", refused(json(s), null), s);
    }
    for (String s : List.of("null", "[]", "\"x\"", "0")) {
      assertEquals("proof_malformed", refused(json(s), null), s);
    }
    assertEquals("proof_malformed", refused(null, null));
  }

  @Test
  void aMissingOrBrokenTokenIsRefused() {
    String[][] rows = {
      {"null", "signed_artifact_missing"}, {"[]", "signed_artifact_missing"},
      {"\"\"", "signed_artifact_missing"}, {"[255]", "tct_not_compact_jws"},
      {"\"a.b\"", "proof_malformed"},
      {"[97,46,98]", "tct_not_compact_jws"}, {"[97,46,98,46,99]", "tct_segment_not_base64url"},
    };
    for (String[] row : rows) {
      JsonObject p = proof("valid");
      p.add("signed_artifact", json(row[0]));
      assertEquals(row[1], refused(p, DECISION), row[0]);
    }
  }

  /** Deep nesting is refused by name; it must not exhaust the stack, whose Error a caller does not catch. */
  @Test
  void aDeeplyNestedTokenIsRefused() {
    for (String deep :
        new String[] {
          "[".repeat(200_000) + "]".repeat(200_000),
          "{\"a\":".repeat(100_000) + "1" + "}".repeat(100_000),
          "{\"exp\":4853600000,\"ext\":" + "[".repeat(200_000) + "]".repeat(200_000) + "}",
        }) {
      String jws = SealKeyTokens.jws(SealKeyTokens.SEAL_SEED, deep);
      JsonObject p = proof("valid");
      p.addProperty(
          "signed_artifact",
          java.util.Base64.getEncoder().encodeToString(jws.getBytes(StandardCharsets.US_ASCII)));
      assertEquals("tct_payload_shape", refused(p, DECISION), deep.substring(0, 12));
      assertFalse(SeamCrypto.verifyTct(ISSUER, jws, commitment("valid"), NOW_S), deep.substring(0, 12));
    }
  }

  /** A selection the signature does not cover fails, whatever its shape. */
  @Test
  void anAddedSelectionIsRefused() {
    String block =
        "{\"rule\":\"r\",\"rule_version\":1,\"default_weight\":1,\"weights\":[],\"tie\":\"t\","
            + "\"abstention\":\"a\",\"min_ballots\":0,\"policy_version\":\"\",\"rules_digest\":\""
            + "A".repeat(43) + "=\",\"participants\":[],\"on_behalf_of\":[],\"context\":[],"
            + "\"winner_proposal_id\":\"p\"}";
    JsonObject p = proof("gate_disagrees_route_null");
    p.add("selection", json(block));
    assertEquals("commitment_digest_mismatch", refused(p, null));
    for (String bad : List.of("{}", block.replace(":1,", ":true,"))) {
      p.add("selection", json(bad));
      assertEquals("proof_malformed", refused(p, null), bad);
    }
    for (String bad : List.of("[]", "\"x\"", "1")) {
      p.add("selection", json(bad));
      assertEquals("proof_malformed", refused(p, null), bad);
    }
  }

  // ── through verifyTct ──────────────────────────────────────────────────────────────────────────

  /** Without a decision id verifyTct and the proof verifier agree, and no person's record passes. */
  @Test
  void verifyTctWithoutADecisionGivesTheProofsVerdict() {
    int verified = 0;
    for (JsonObject k : cases()) {
      String name = name(k);
      Commitment c = commitment(name);
      boolean proofOk;
      try {
        proofOk = verify(k.getAsJsonObject("proof"), null).verified();
      } catch (CommitmentProofRefused e) {
        proofOk = false;
      }
      assertEquals(proofOk, SeamCrypto.verifyTct(ISSUER, token(name), c, NOW_S), name);
      for (ExplanationEntry e : c.explanation()) {
        if (e.kind().equals(PersonDecision.KIND)) assertFalse(proofOk, name);
      }
      if (proofOk) verified++;
    }
    assertEquals(2, verified);
  }

  @Test
  void verifyTctSealedAtGivesTheRecordsVerdict() {
    for (JsonObject k : cases()) {
      String name = name(k);
      assertEquals(
          k.getAsJsonObject("expect").get("verified").getAsBoolean(),
          SeamCrypto.verifyTctSealedAt(
              ISSUER, token(name), commitment(name), NOW_S, DECISION, SEAL_MS),
          name);
    }
  }

  @Test
  void aPersonsRecordIsBoundToItsDecisionAndSealTime() {
    Commitment c = commitment("valid");
    String t = token("valid");
    assertTrue(SeamCrypto.verifyTctSealedAt(ISSUER, t, c, NOW_S, DECISION, SEAL_MS));
    assertFalse(SeamCrypto.verifyTct(ISSUER, t, c, NOW_S));
    assertFalse(SeamCrypto.verifyTctSealedAt(ISSUER, t, c, NOW_S, OTHER, SEAL_MS));
    assertFalse(SeamCrypto.verifyTctSealedAt(ISSUER, t, c, NOW_S, DECISION, SEAL_MS + 1));
  }

  /** A caller that gives a session and a decision id must give the same one twice. */
  @Test
  void aSessionThatIsNotTheDecisionsIsRefused() {
    Commitment c = commitment("valid");
    SeamIds.DecisionId d = SeamIds.parseDecisionId(DECISION);
    CommitmentProof.Content ok =
        CommitmentProof.checkContent(
            CommitmentVersion.V7, c, ISSUER, DECISION,
            new VoterDecisionRef(d.tenant(), d.sessionId()), null, null);
    assertEquals("person_decided", ok.route());
    for (VoterDecisionRef other :
        List.of(
            new VoterDecisionRef("globex", d.sessionId()),
            new VoterDecisionRef(d.tenant(), SeamIds.parseDecisionId(OTHER).sessionId() + "x"))) {
      assertEquals(
          "WrongDecision",
          assertThrows(
                  CommitmentRefusal.class,
                  () ->
                      CommitmentProof.checkContent(
                          CommitmentVersion.V7, c, ISSUER, DECISION, other, null, null))
              .rule());
    }
  }

  private static Commitment edited(
      Commitment c, String action, List<ExplanationEntry> explanation, byte[] trailers,
      byte[] gateBody, String env, byte[] gateV2) {
    return new Commitment(
        c.id(), action, c.authority(), c.supersedes(), c.authMethod(), c.trustBasis(),
        c.committer(), c.explanationDigest(), explanation, c.selectionDigest(),
        c.certificateDigest(), c.governingDocSha256(), trailers, gateBody, env, gateV2);
  }

  /** Null entries on a v7 record are read as no entries: the published digest alone proves nothing. */
  @Test
  void anyEditToAPersonsRecordFails() {
    Commitment c = commitment("valid");
    String a = c.action();
    List<ExplanationEntry> x = c.explanation();
    byte[] g = c.gateV2();
    Map<String, Commitment> edits = new LinkedHashMap<>();
    edits.put("action", edited(c, "tampered", x, null, null, "live", g));
    edits.put("no gate_v2", edited(c, a, x, null, null, "live", null));
    edits.put("no env", edited(c, a, x, null, null, null, g));
    edits.put("unknown env", edited(c, a, x, null, null, "sandbox2", g));
    edits.put("null entries", edited(c, a, null, null, null, "live", g));
    edits.put("no entries", edited(c, a, List.of(), null, null, "live", g));
    edits.put("gate_body beside", edited(c, a, x, null, new byte[] {1}, "live", g));
    edits.put("trailers beside", edited(c, a, x, new byte[] {0x0a, 1, 'x'}, null, "live", g));
    assertTrue(
        SeamCrypto.verifyTctSealedAt(
            ISSUER, token("valid"), edited(c, a, x, null, null, "live", g), NOW_S, DECISION, SEAL_MS));
    for (Map.Entry<String, Commitment> e : edits.entrySet()) {
      assertFalse(
          SeamCrypto.verifyTctSealedAt(
              ISSUER, token("valid"), e.getValue(), NOW_S, DECISION, SEAL_MS),
          e.getKey());
    }
    Commitment plain = commitment("gate_disagrees_route_null");
    String t = token("gate_disagrees_route_null");
    assertTrue(SeamCrypto.verifyTct(ISSUER, t, plain, NOW_S));
    Commitment stripped =
        edited(plain, plain.action(), null, null, null, plain.env(), plain.gateV2());
    assertEquals(
        plain.explanation().isEmpty(), SeamCrypto.verifyTct(ISSUER, t, stripped, NOW_S));
  }
}
