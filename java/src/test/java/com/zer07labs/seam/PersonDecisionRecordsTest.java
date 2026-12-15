package com.zer07labs.seam;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.zer07labs.seam.GateBlockV3.GateSealBody;
import com.zer07labs.seam.PersonDecision.PersonRouteRefused;
import com.zer07labs.seam.SeamCrypto.ExplanationEntry;
import com.zer07labs.seam.SeamCrypto.VoterVerification;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * person-decision.v1 end to end over every runtime-minted record in {@code
 * conformance/v7/person_decision_records.json}: per case the record's Gate body ({@code
 * proof.gate_v2}), {@code action} and {@code explanation}, under the file's bound decision id and
 * issuer. The person-aware voter re-check runs first (its failure names are the runtime's: {@code
 * BadSignature} is the voter signature failure), then {@link PersonDecision#checkPersonRoute}. Twin of
 * Python {@code tests/test_person_decision_records.py}, without the TCT/v7 digest (this SDK does not
 * verify v7 records).
 */
class PersonDecisionRecordsTest {
  private static JsonObject records() throws Exception {
    return JsonParser.parseString(
            Files.readString(
                Path.of("..", "conformance", "v7", "person_decision_records.json")))
        .getAsJsonObject();
  }

  private static Map<String, JsonObject> cases() throws Exception {
    Map<String, JsonObject> out = new LinkedHashMap<>();
    for (JsonElement c : records().getAsJsonArray("cases")) {
      out.put(c.getAsJsonObject().get("name").getAsString(), c.getAsJsonObject());
    }
    return out;
  }

  private static byte[] bytes(JsonElement e) {
    if (e == null || e.isJsonNull()) return null;
    JsonArray a = e.getAsJsonArray();
    byte[] out = new byte[a.size()];
    for (int i = 0; i < out.length; i++) {
      int v = a.get(i).getAsInt();
      if (v < 0 || v > 255) throw new AssertionError("not a byte: " + v);
      out[i] = (byte) v;
    }
    return out;
  }

  private static String str(JsonObject o, String k) {
    JsonElement e = o.get(k);
    return e == null || e.isJsonNull() ? null : e.getAsString();
  }

  private static VoterVerification voter(JsonElement e) {
    if (e == null || e.isJsonNull()) return null;
    JsonObject v = e.getAsJsonObject();
    return new VoterVerification(
        str(v, "method"),
        str(v, "principal"),
        bytes(v.get("content_digest")),
        PersonDecisionVectorTest.u64(v.get("issued_at_ms")),
        PersonDecisionVectorTest.u64(v.get("expires_at_ms")),
        bytes(v.get("signature")),
        bytes(v.get("signer_certificate")),
        str(v, "tenant"),
        str(v, "namespace"),
        str(v, "session_id"),
        PersonDecisionVectorTest.u64(v.get("opened_at_millis")),
        str(v, "issuer"),
        str(v, "audience"),
        PersonDecisionVectorTest.u64(v.get("accepted_at_ms")));
  }

  private static List<ExplanationEntry> explanation(JsonObject proof) {
    List<ExplanationEntry> out = new ArrayList<>();
    JsonElement ex = proof.get("explanation");
    if (ex == null || ex.isJsonNull()) return out;
    for (JsonElement e : ex.getAsJsonArray()) {
      JsonObject o = e.getAsJsonObject();
      JsonElement conf = o.get("confidence");
      out.add(
          new ExplanationEntry(
              str(o, "kind"),
              str(o, "participant"),
              str(o, "proposal_id"),
              str(o, "value"),
              str(o, "reason"),
              conf == null || conf.isJsonNull() ? null : conf.getAsDouble(),
              str(o, "rationale_ref"),
              voter(o.get("voter_verification"))));
    }
    return out;
  }

  /**
   * The verdict: {@code route:<route or null>}, or the first failure's rule. The reading Python {@code
   * verify_commitment_proof} runs past the token, as Kotlin's records test runs it: the person-aware
   * voter check under the file's bound session (a {@code person_decision} record's session left to the
   * reader rule), the seal-kind cross-check for any kind but 6, then {@link
   * PersonDecision#checkPersonRoute} under {@code decision}.
   */
  private static String read(JsonObject proof, String issuer, String decision, String namespace)
      throws Exception {
    List<ExplanationEntry> entries = explanation(proof);
    SeamIds.DecisionId bound = SeamIds.parseDecisionId(str(records(), "decision_id"));
    SeamCrypto.VoterDecisionRef session =
        new SeamCrypto.VoterDecisionRef(bound.tenant(), bound.sessionId());
    String failure = SeamCrypto.commitmentVotersFailure(entries, issuer, session, true, false);
    if (failure != null) return failure;
    byte[] gateBody = bytes(proof.get("gate_v2"));
    String action = str(proof, "action");
    GateSealBody gate = gateBody == null ? null : GateBlockV3.decodeGateSealBody(gateBody);
    String kind = gate == null ? null : gate.sealKind();
    if (decision != null && kind != null && !kind.equals(GateBlockV3.PERSON_DECIDED)) {
      GateBlockV2.GateAnswerFacts f = factsOf(gate);
      if (f != null) {
        try {
          GateBlockV3.checkSealKind(kind, decision, gate.unitRef(), action, f);
        } catch (SeamCrypto.CommitmentRefusal e) {
          return e.rule();
        }
      }
    }
    try {
      return "route:" + PersonDecision.checkPersonRoute(gate, action, entries, decision, namespace);
    } catch (PersonRouteRefused e) {
      return e.rule();
    }
  }

  private static GateBlockV2.GateAnswerFacts factsOf(GateSealBody gate) {
    try {
      return GateBlockV2.compactAnswerFacts(gate.sealableAnswer());
    } catch (RuntimeException e) {
      return null;
    }
  }

  @Test
  void theFileIsTheOneThisReaderKnows() throws Exception {
    JsonObject r = records();
    assertEquals(15, cases().size());
    assertEquals("default", str(r, "namespace"));
    assertNotEquals(str(r, "decision_id"), str(r, "other_decision_id"));
  }

  @Test
  void everyRecordReadsAsTheRuntimeReadsIt() throws Exception {
    JsonObject r = records();
    String issuer = str(r, "issuer_aid");
    String decision = str(r, "decision_id");
    int n = 0;
    for (Map.Entry<String, JsonObject> c : cases().entrySet()) {
      JsonObject want = c.getValue().getAsJsonObject("expect");
      String got = read(c.getValue().getAsJsonObject("proof"), issuer, decision, null);
      if (want.get("verified").getAsBoolean()) {
        assertEquals("route:" + str(want, "route"), got, c.getKey());
      } else {
        assertEquals(str(want, "rule"), got, c.getKey());
        boolean listed = false;
        for (JsonElement a : want.getAsJsonArray("rule_any_of")) {
          listed |= a.getAsString().equals(got);
        }
        assertTrue(listed, c.getKey());
      }
      n++;
    }
    assertEquals(15, n);
  }

  @Test
  void aPersonDecidedSealWithoutABoundDecisionIsUnchecked() throws Exception {
    JsonObject r = records();
    JsonObject proof = cases().get("valid").getAsJsonObject("proof");
    for (String bad : new String[] {null, "dec:acme:s1", "not-an-id"}) {
      assertEquals(
          "seal_person_decided_unchecked", read(proof, str(r, "issuer_aid"), bad, null), bad);
    }
  }

  @Test
  void theExpectedNamespaceBindsThePersonDecision() throws Exception {
    JsonObject r = records();
    JsonObject proof = cases().get("valid").getAsJsonObject("proof");
    String issuer = str(r, "issuer_aid");
    String decision = str(r, "decision_id");
    assertEquals("route:person_decided", read(proof, issuer, decision, "default"));
    assertEquals(
        "person_decision_content_mismatch", read(proof, issuer, decision, "other"));
  }

  @Test
  void aRecordWithNoRouteNeedsNoDecision() throws Exception {
    JsonObject r = records();
    JsonObject proof = cases().get("gate_disagrees_route_null").getAsJsonObject("proof");
    assertEquals("route:null", read(proof, str(r, "issuer_aid"), null, null));
  }

  @Test
  void thePlainVoterCheckFailsClosedOnAPersonDecision() throws Exception {
    JsonObject r = records();
    String issuer = str(r, "issuer_aid");
    List<ExplanationEntry> entries = explanation(cases().get("valid").getAsJsonObject("proof"));
    assertTrue(SeamCrypto.verifyVoterRecord(entries.get(0)));
    assertFalse(SeamCrypto.verifyCommitmentVoters(entries, issuer));
    assertFalse(SeamCrypto.verifyCommitmentVoters(entries, issuer, null));
    assertEquals(
        "PersonDecisionUnchecked",
        SeamCrypto.commitmentVotersFailure(entries, issuer, null, false));
    assertTrue(SeamCrypto.verifyCommitmentVoters(entries, issuer, null, true));
    // Without its record, a person decision is Missing even to the person-aware check.
    ExplanationEntry e = entries.get(0);
    ExplanationEntry bare =
        new ExplanationEntry(
            e.kind(), e.participant(), e.proposalId(), e.value(), e.reason(), null, null, null);
    assertEquals("Missing", SeamCrypto.commitmentVotersFailure(List.of(bare), issuer, null, true));
    assertFalse(SeamCrypto.verifyCommitmentVoters(List.of(bare), issuer));
  }

  @Test
  void anEditedReasonFailsThePersonFraming() throws Exception {
    ExplanationEntry e = explanation(cases().get("valid").getAsJsonObject("proof")).get(0);
    ExplanationEntry edited =
        new ExplanationEntry(
            e.kind(),
            e.participant(),
            e.proposalId(),
            e.value(),
            "edited",
            e.confidence(),
            e.rationaleRef(),
            e.voterVerification());
    assertFalse(SeamCrypto.verifyVoterRecord(edited));
    assertEquals("BadSignature", SeamCrypto.voterRecordFailure(edited));
  }

  @Test
  void checkPersonRouteDirectly() throws Exception {
    JsonObject r = records();
    String decision = str(r, "decision_id");
    JsonObject proof = cases().get("valid").getAsJsonObject("proof");
    byte[] gate = bytes(proof.get("gate_v2"));
    String action = str(proof, "action");
    List<ExplanationEntry> entries = explanation(proof);
    GateSealBody sealed = GateBlockV3.decodeGateSealBody(gate);
    assertEquals("person_decided", sealed.sealKind());
    assertEquals(
        "person_decided", PersonDecision.checkPersonRoute(gate, action, entries, decision, null));
    assertEquals(
        "person_decided", PersonDecision.checkPersonRoute(sealed, action, entries, decision, null));
    PersonRouteRefused e =
        assertThrows(
            PersonRouteRefused.class,
            () -> PersonDecision.checkPersonRoute((byte[]) null, action, entries, decision, null));
    assertEquals("person_decision_without_route", e.rule());
    assertNull(PersonDecision.checkPersonRoute((byte[]) null, action, List.of(), null, null));
  }

  @Test
  void aMalformedPersonEntry() throws Exception {
    JsonObject r = records();
    String decision = str(r, "decision_id");
    JsonObject proof = cases().get("valid").getAsJsonObject("proof");
    byte[] gate = bytes(proof.get("gate_v2"));
    String action = str(proof, "action");
    ExplanationEntry e = explanation(proof).get(0);
    List<ExplanationEntry> edits =
        List.of(
            new ExplanationEntry(
                e.kind(), e.participant(), "p1", e.value(), e.reason(), null, null,
                e.voterVerification()),
            new ExplanationEntry(
                e.kind(), e.participant(), "", e.value(), e.reason(), 0.5, null,
                e.voterVerification()),
            new ExplanationEntry(
                e.kind(), e.participant(), "", e.value(), e.reason(), null, "r",
                e.voterVerification()),
            new ExplanationEntry(
                e.kind(), e.participant(), "", e.value(), e.reason(), null, null, null));
    for (ExplanationEntry edit : edits) {
      PersonRouteRefused x =
          assertThrows(
              PersonRouteRefused.class,
              () -> PersonDecision.checkPersonRoute(gate, action, List.of(edit), decision, null));
      assertEquals("person_decision_malformed", x.rule());
    }
  }

  @Test
  void anotherDecisionsRecordIsTheReaderRulesContentMismatch() throws Exception {
    JsonObject r = records();
    String issuer = str(r, "issuer_aid");
    SeamIds.DecisionId bound = SeamIds.parseDecisionId(str(r, "decision_id"));
    SeamCrypto.VoterDecisionRef session =
        new SeamCrypto.VoterDecisionRef(bound.tenant(), bound.sessionId());
    for (String name : new String[] {"an_entry_from_another_decision", "a_record_naming_another_session"}) {
      List<ExplanationEntry> entries = explanation(cases().get(name).getAsJsonObject("proof"));
      // Bound by the voter check, the record is WrongDecision; left to the rule, it is the rule's.
      assertEquals(
          "WrongDecision", SeamCrypto.commitmentVotersFailure(entries, issuer, session, true), name);
      assertNull(SeamCrypto.commitmentVotersFailure(entries, issuer, session, true, false), name);
      assertEquals(
          "person_decision_content_mismatch",
          read(cases().get(name).getAsJsonObject("proof"), issuer, str(r, "decision_id"), null),
          name);
    }
  }

  // ── a lone surrogate has no UTF-8 form ──────────────────────────────────────────────────────────

  private static final String LONE = "a\uD800b";
  /** What {@code String.getBytes(UTF_8)} makes of {@link #LONE}: its replacement byte. */
  private static final String REPLACED = "a?b";

  private static VoterVerification withNamespace(VoterVerification v, String ns, byte[] digest) {
    return new VoterVerification(
        v.method(), v.principal(), digest, v.issuedAtMs(), v.expiresAtMs(), v.signature(),
        v.signerCertificate(), v.tenant(), ns, v.sessionId(), v.openedAtMillis(), v.issuer(),
        v.audience(), v.acceptedAtMs());
  }

  /**
   * An entry whose record a fresh person key signed over {@code signedFields} (issuer, audience,
   * participant, reason), carrying {@code carried} instead.
   */
  private static ExplanationEntry signedEntry(String[] signedFields, String[] carried) {
    byte[] seed = SealKeyTokens.filled((byte) 0x42);
    String aid = "aid:pubkey:ed25519:" + SealKeyTokens.b64(SealKeyTokens.pub(seed));
    byte[] content = new byte[32];
    long issued = 1_795_262_400_000L;
    long expires = issued + 600_000L;
    byte[] msg =
        PersonDecision.signed(
            signedFields[0], signedFields[1], aid, signedFields[2], content, issued, expires,
            signedFields[3]);
    VoterVerification vv =
        new VoterVerification(
            "pop", aid, content, issued, expires, SealKeyTokens.sign(seed, msg), null, "acme",
            "default", "019b0c4e-8f00-7abc-8def-0123456789ab", 1L, carried[0], carried[1],
            issued + 1000);
    return new ExplanationEntry(
        PersonDecision.KIND, carried[2], "", "loan.approved", carried[3], null, null, vv);
  }

  @Test
  void aLoneSurrogateInASignedFieldIsNotTheReplacedString() {
    String[] base = {"aid:pubkey:issuer", "seam-runtime", "reviewer", "income verified"};
    assertNull(SeamCrypto.voterRecordFailure(signedEntry(base, base)), "control");
    for (int i = 0; i < base.length; i++) {
      String[] signed = base.clone();
      String[] carried = base.clone();
      signed[i] = REPLACED;
      carried[i] = LONE;
      // The replaced string is what the key signed, and it verifies as itself ...
      assertNull(SeamCrypto.voterRecordFailure(signedEntry(signed, signed)), "field " + i);
      // ... but the record carrying the lone surrogate was signed by no one.
      assertEquals(
          "BadSignature", SeamCrypto.voterRecordFailure(signedEntry(signed, carried)), "field " + i);
    }
    byte[] c = new byte[32];
    assertThrows(
        IllegalArgumentException.class,
        () -> PersonDecision.signed(LONE, "a", "v", "p", c, 0, 0, ""));
    assertThrows(
        IllegalArgumentException.class,
        () -> PersonDecision.signed("i", "a", LONE, "p", c, 0, 0, ""));
    for (int i = 0; i < 4; i++) {
      String[] f = {"t", "n", "dec:x", "act"};
      f[i] = LONE;
      String[] g = f;
      assertThrows(
          IllegalArgumentException.class,
          () -> PersonDecision.content(g[0], g[1], g[2], c, g[3]),
          "content field " + i);
    }
  }

  @Test
  void aLoneSurrogateInTheRecordNamespaceIsAContentMismatch() throws Exception {
    JsonObject r = records();
    String decision = str(r, "decision_id");
    JsonObject proof = cases().get("valid").getAsJsonObject("proof");
    byte[] gate = bytes(proof.get("gate_v2"));
    String action = str(proof, "action");
    ExplanationEntry e = explanation(proof).get(0);
    VoterVerification v = e.voterVerification();
    byte[] caseDigest = factsOf(GateBlockV3.decodeGateSealBody(gate)).inputsHash();
    // The content over the replaced namespace, carried beside the lone-surrogate one.
    byte[] content =
        PersonDecision.content(
            v.tenant(), REPLACED, SeamIds.parseDecisionId(decision).toString(), caseDigest, action);
    for (String ns : new String[] {REPLACED, LONE}) {
      ExplanationEntry edited =
          new ExplanationEntry(
              e.kind(), e.participant(), e.proposalId(), e.value(), e.reason(), null, null,
              withNamespace(v, ns, content));
      if (ns.equals(REPLACED)) {
        assertEquals(
            "person_decided",
            PersonDecision.checkPersonRoute(gate, action, List.of(edited), decision, null));
      } else {
        PersonRouteRefused x =
            assertThrows(
                PersonRouteRefused.class,
                () -> PersonDecision.checkPersonRoute(gate, action, List.of(edited), decision, null));
        assertEquals("person_decision_content_mismatch", x.rule());
      }
    }
  }

  // ── verifyTct reads v5/v6, where a person decision does not exist ───────────────────────────────

  private static final byte[] ISSUER_SEED = SealKeyTokens.filled((byte) 0x07);
  private static final String ISSUER = SeamCrypto.aidFromPubkey(SealKeyTokens.pub(ISSUER_SEED));

  private static String tct(SeamCrypto.Commitment c, SeamCrypto.CommitmentVersion version) {
    Map<String, Object> p = SealKeyTokens.claims(SealKeyTokens.SEAL_SEED, SealKeyTokens.IAT);
    p.put("exp", 9_999_999_999L);
    p.put("grants", List.of(SeamCrypto.ATTESTATION_GRANT));
    Map<String, Object> stmt = new LinkedHashMap<>();
    stmt.put("type", "seam:commitment");
    stmt.put(
        "commitment_digest",
        SeamCrypto.commitmentDigest(
            version, c, new SeamCrypto.CommitmentDigestFields(null, null, null, null)));
    if (version == SeamCrypto.CommitmentVersion.V6) {
      stmt.put("commitment_digest_domain", "seam-commitment-digest:v6");
    }
    Map<String, Object> ext = new LinkedHashMap<>();
    ext.put("com.zer07labs.seam", stmt);
    ext.put(SeamCrypto.SEAL_KEY_CERT_EXT_KEY, SealKeyTokens.member(ISSUER_SEED, ISSUER));
    p.put("ext", ext);
    return SealKeyTokens.jws(SealKeyTokens.SEAL_SEED, new com.google.gson.Gson().toJson(p));
  }

  @Test
  void verifyTctRefusesAPersonDecisionUnderV5AndV6() throws Exception {
    JsonObject proof = cases().get("valid").getAsJsonObject("proof");
    ExplanationEntry person = explanation(proof).get(0);
    ExplanationEntry evaluation =
        new ExplanationEntry(
            "evaluation", person.participant(), "", person.value(), person.reason(), null, null,
            null);
    for (SeamCrypto.CommitmentVersion version : SeamCrypto.CommitmentVersion.values()) {
      for (ExplanationEntry e : List.of(evaluation, person)) {
        SeamCrypto.Commitment c =
            new SeamCrypto.Commitment(
                "c-1", str(proof, "action"), "gate", null, "aitp", "verified", "committer", null,
                List.of(e), null, null);
        boolean ok = SeamCrypto.verifyTct(ISSUER, tct(c, version), c, SealKeyTokens.IAT + 1);
        // The control (an evaluation) verifies; the issuer-signed person decision does not.
        assertEquals(e == evaluation, ok, version + " " + e.kind());
      }
    }
  }
}
