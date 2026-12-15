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

  /** The verdict: {@code route:<route or null>}, or the first failure's rule. */
  private static String read(JsonObject proof, String issuer, String decision, String namespace) {
    List<ExplanationEntry> entries = explanation(proof);
    String failure = SeamCrypto.commitmentVotersFailure(entries, issuer, null, true);
    if (failure != null) return failure;
    try {
      return "route:"
          + PersonDecision.checkPersonRoute(
              bytes(proof.get("gate_v2")), str(proof, "action"), entries, decision, namespace);
    } catch (PersonRouteRefused e) {
      return e.rule();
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
}
