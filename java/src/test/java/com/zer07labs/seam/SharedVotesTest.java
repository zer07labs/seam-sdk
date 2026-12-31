package com.zer07labs.seam;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import com.google.gson.ToNumberPolicy;
import com.google.gson.reflect.TypeToken;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

/**
 * The shared examples of {@code conformance/votes/vectors.json}: votes, a person's decisions and
 * whole records, signed with Ed25519 and with P-256 keys. The Rust, Go, Python, TypeScript and
 * Kotlin readers replay the same file, so one example has one answer in all of them.
 */
@SuppressWarnings("unchecked")
class SharedVotesTest {
  private static final Map<String, String> FAILURE = new HashMap<>();

  static {
    FAILURE.put("verifies", null);
    FAILURE.put("signature_not_low_s", "BadSignature");
    FAILURE.put("signature_not_64_bytes", "BadSignature");
    FAILURE.put("signature_does_not_verify", "BadSignature");
    FAILURE.put("outside_its_time", "Malformed");
    FAILURE.put("session_is_not_the_decisions", "WrongDecision");
    FAILURE.put("addressed_elsewhere", "WrongIssuer");
    FAILURE.put("one_key_two_spellings", "KeyInTwoSpellings");
    FAILURE.put("one_key_two_participants", "KeyOfTwoParticipants");
  }

  private static byte[] hex(Object h) {
    return HexFormat.of().parseHex((String) h);
  }

  private static long ms(Object o) {
    return ((Number) o).longValue();
  }

  private static Map<String, Object> map(Object o) {
    return (Map<String, Object>) o;
  }

  private static List<Map<String, Object>> rows(Object o) {
    return (List<Map<String, Object>>) o;
  }

  /** One sealed entry: {@code e}'s fields and a record made of {@code vv}'s. */
  private static SeamCrypto.ExplanationEntry entry(Map<String, Object> e, Map<String, Object> vv) {
    Object confidence = e.get("confidence");
    return new SeamCrypto.ExplanationEntry(
        (String) e.get("kind"),
        (String) e.get("participant"),
        (String) e.get("proposal_id"),
        (String) e.get("value"),
        (String) e.get("reason"),
        confidence == null ? null : ((Number) confidence).doubleValue(),
        (String) e.get("rationale_ref"),
        new SeamCrypto.VoterVerification(
            (String) vv.get("method"),
            (String) vv.get("principal"),
            hex(vv.get("content_digest_hex")),
            ms(vv.get("issued_at_ms")),
            ms(vv.get("expires_at_ms")),
            hex(vv.get("signature_hex")),
            hex(vv.get("signer_certificate_hex")),
            (String) vv.get("tenant"),
            (String) vv.get("namespace"),
            (String) vv.get("session_id"),
            ms(vv.get("opened_at_millis")),
            (String) vv.get("issuer"),
            (String) vv.get("audience"),
            ms(vv.get("accepted_at_ms"))));
  }

  private static Map<String, Object> record(Map<String, Object> c, Map<String, Object> address) {
    Map<String, Object> vv = new HashMap<>(address);
    vv.putAll(map(c.get("pop")));
    vv.put("method", "pop");
    vv.put("principal", vv.get("voter_aid"));
    vv.put("content_digest_hex", c.get("content_digest_hex"));
    vv.put("signature_hex", c.get("signature_hex"));
    vv.put("signer_certificate_hex", "");
    vv.put("accepted_at_ms", c.get("now_ms"));
    return vv;
  }

  private static DynamicTest check(
      String name,
      Object because,
      List<SeamCrypto.ExplanationEntry> entries,
      Object issuer,
      Object tenant,
      Object session) {
    return DynamicTest.dynamicTest(
        name,
        () -> {
          assertTrue(FAILURE.containsKey(because), "no word for " + because);
          var decision = new SeamCrypto.VoterDecisionRef((String) tenant, (String) session);
          assertEquals(
              FAILURE.get(because),
              SeamCrypto.commitmentVotersFailure(entries, (String) issuer, decision, true));
        });
  }

  @TestFactory
  List<DynamicTest> everyExampleGetsItsAnswer() throws Exception {
    Map<String, Object> v =
        new GsonBuilder()
            .setObjectToNumberStrategy(ToNumberPolicy.LONG_OR_DOUBLE)
            .create()
            .fromJson(
                Files.readString(Path.of("..", "conformance", "votes", "vectors.json")),
                new TypeToken<Map<String, Object>>() {}.getType());
    List<DynamicTest> out = new ArrayList<>();
    List<Map<String, Object>> votes = new ArrayList<>(rows(v.get("votes")));
    votes.addAll(rows(v.get("votes_v2")));
    for (Map<String, Object> c : votes) {
      Map<String, Object> t = map(c.get("target"));
      var e = entry(map(c.get("entry")), record(c, t));
      String name = "vote/" + c.get("name");
      out.add(
          check(
              name,
              c.get("because"),
              List.of(e),
              t.get("issuer"),
              t.get("tenant"),
              t.get("session_id")));
      out.add(
          DynamicTest.dynamicTest(
              name + ": what the vote is about is rebuilt",
              () ->
                  assertEquals(
                      c.get("content_digest_hex"),
                      HexFormat.of().formatHex(contentDigest(map(c.get("content")))))));
    }
    for (Map<String, Object> c : rows(v.get("person_decisions"))) {
      Map<String, Object> k = map(c.get("content"));
      Map<String, Object> address = new HashMap<>(map(c.get("address")));
      address.put("tenant", k.get("tenant"));
      address.put("namespace", k.get("namespace"));
      Map<String, Object> e = new HashMap<>();
      e.put("kind", PersonDecision.KIND);
      e.put("participant", c.get("participant"));
      e.put("proposal_id", "");
      e.put("value", k.get("action"));
      e.put("reason", c.get("decision_reason"));
      String id = (String) k.get("decision_id");
      out.add(
          check(
              "person/" + c.get("name"),
              c.get("because"),
              List.of(entry(e, record(c, address))),
              address.get("issuer"),
              k.get("tenant"),
              id.substring(id.lastIndexOf(':') + 1)));
    }
    for (Map<String, Object> c : rows(v.get("records"))) {
      List<SeamCrypto.ExplanationEntry> entries = new ArrayList<>();
      for (Map<String, Object> e : rows(c.get("entries"))) {
        entries.add(entry(e, map(e.get("voter_verification"))));
      }
      out.add(
          check(
              "record/" + c.get("name"),
              c.get("because"),
              entries,
              c.get("issuer"),
              c.get("tenant"),
              c.get("session_id")));
    }
    Map<String, Object> two =
        rows(v.get("records")).stream()
            .filter(c -> "one-key-two-spellings-two-people".equals(c.get("name")))
            .findFirst()
            .orElseThrow();
    Map<String, Object> first = rows(two.get("entries")).get(0);
    Map<String, Object> second = rows(two.get("entries")).get(1);
    Map<String, Object> bad = new HashMap<>(map(second.get("voter_verification")));
    bad.put("signature_hex", map(first.get("voter_verification")).get("signature_hex"));
    var longForm = entry(first, map(first.get("voter_verification")));
    var shortForm = entry(second, map(second.get("voter_verification")));
    out.add(
        check(
            "a bad signature comes before the spelling",
            "signature_does_not_verify",
            List.of(longForm, entry(second, bad)),
            two.get("issuer"),
            two.get("tenant"),
            two.get("session_id")));
    out.add(
        check(
            "a short spelling alone",
            "verifies",
            List.of(shortForm),
            two.get("issuer"),
            two.get("tenant"),
            two.get("session_id")));
    statements(rows(v.get("statements")), out);
    selections(rows(v.get("selections")), out);
    // Where the open stated nothing, the answer hangs on the votes that are there: the runtime's to say.
    for (Map<String, Object> c : rows(v.get("sessions"))) {
      Map<String, Object> open = map(c.get("open"));
      Map<String, Object> later = map(c.get("later_call"));
      if (statesNothing(open)) continue;
      out.add(
          DynamicTest.dynamicTest(
              "session/" + c.get("name"),
              () ->
                  assertEquals(
                      "good".equals(c.get("answer")),
                      !statesNothing(later) && Arrays.equals(statement(open), statement(later)))));
    }
    return out;
  }

  private static boolean statesNothing(Map<String, Object> k) {
    return k.get("gate_case") == null && k.get("unit") == null;
  }

  private static GateRequest.GateUnit unit(Map<String, Object> k) {
    Map<String, Object> u = map(k.get("unit"));
    if (u == null) return null;
    return u.get("unit_ref") != null
        ? GateRequest.GateUnit.firstDecision((String) u.get("unit_ref"))
        : GateRequest.GateUnit.businessEvent((String) u.get("business_event_id"));
  }

  private static GateRequest.GateCase gateCase(Map<String, Object> k) {
    Map<String, Object> g = map(k.get("gate_case"));
    return g == null
        ? null
        : GateRequest.GateCase.fromJson((String) g.get("domain"), hex(g.get("case_json_hex")));
  }

  /** The digest of what {@code k} states, also of a case that {@code GateCase} would not build. */
  private static byte[] statement(Map<String, Object> k) {
    try {
      return SeamCrypto.voteStatementDigest(gateCase(k), unit(k));
    } catch (GateRequest.InvalidGateRequestException e) {
      Map<String, Object> g = map(k.get("gate_case"));
      GateRequest.GateUnit u = unit(k);
      return SeamCrypto.voteStatement(
          (String) g.get("domain"),
          hex(g.get("case_json_hex")),
          u == null ? null : u.businessEventId(),
          u == null ? null : u.unitRef());
    }
  }

  private static void statements(List<Map<String, Object>> rows, List<DynamicTest> out) {
    for (Map<String, Object> c : rows) {
      out.add(
          DynamicTest.dynamicTest(
              "statement/" + c.get("name"),
              () -> {
                if ("nothing_stated".equals(c.get("because"))) {
                  assertThrows(IllegalArgumentException.class, () -> statement(c));
                } else {
                  assertEquals(
                      "good".equals(c.get("answer")),
                      Arrays.equals(statement(c), hex(c.get("statement_digest_hex"))));
                }
              }));
    }
  }

  /** What each word means for the digest (agrees, or refused as null) and for the check. */
  private static final Map<String, List<Object>> SELECTION = new HashMap<>();

  static {
    SELECTION.put("verifies", Arrays.asList(true, "verified", null));
    SELECTION.put("selection_digest_does_not_match", Arrays.asList(false, "verified", null));
    SELECTION.put(
        "vote_is_for_another_content",
        Arrays.asList(true, "selection_content_link_mismatch", null));
    SELECTION.put(
        "statement_digest_not_32_bytes",
        Arrays.asList(null, "selection_malformed", "statement_digest_not_32"));
    SELECTION.put(
        "nothing_stated", Arrays.asList(null, "selection_malformed", "statement_of_nothing"));
  }

  private static void selections(List<Map<String, Object>> rows, List<DynamicTest> out) {
    for (Map<String, Object> c : rows) {
      out.add(DynamicTest.dynamicTest("selection/" + c.get("name"), () -> selection(c)));
    }
  }

  private static void selection(Map<String, Object> c) {
    Map<String, Object> b = map(c.get("block"));
    if ("layout_does_not_fit".equals(c.get("because"))) {
      // The version byte is in the sealed bytes, which this SDK does not read; as fields the block has
      // one layout.
      assertEquals(
          hex(c.get("trailer_body_hex"))[4] == 2, b.get("statement_digest_hex") == null);
      return;
    }
    JsonObject served = new Gson().toJsonTree(b).getAsJsonObject();
    for (String name : List.of("rules_digest", "statement_digest")) {
      if (b.get(name + "_hex") == null) continue;
      served.addProperty(name, Base64.getEncoder().encodeToString(hex(b.get(name + "_hex"))));
    }
    var block = CommitmentProof.selectionOf(served);
    List<SeamCrypto.ExplanationEntry> entries = new ArrayList<>();
    for (Map<String, Object> e : rows(c.get("entries"))) {
      Map<String, Object> vv = map(e.get("voter_verification"));
      entries.add(
          new SeamCrypto.ExplanationEntry(
              (String) e.get("kind"),
              (String) e.get("participant"),
              (String) e.get("proposal_id"),
              (String) e.get("value"),
              (String) e.get("reason"),
              null,
              null,
              vv == null
                  ? null
                  : new SeamCrypto.VoterVerification(
                      "pop",
                      (String) vv.get("principal"),
                      hex(vv.get("content_digest_hex")),
                      0,
                      0,
                      new byte[0],
                      new byte[0],
                      "",
                      "",
                      "",
                      0,
                      "",
                      "",
                      0)));
    }
    Object sealed;
    try {
      sealed = Arrays.equals(SeamCrypto.selectionDigest(block), hex(c.get("selection_digest_hex")));
    } catch (IllegalArgumentException refused) {
      sealed = null;
    }
    var r = SeamCrypto.verifySelection(block, entries, "Release the held payment");
    assertEquals(SELECTION.get(c.get("because")), Arrays.asList(sealed, r.result(), r.reason()));
  }

  private static byte[] contentDigest(Map<String, Object> k) {
    List<SeamCrypto.VoteContext> context = new ArrayList<>();
    for (Map<String, Object> x : rows(k.get("context"))) {
      context.add(
          new SeamCrypto.VoteContext((String) x.get("ctx_ref"), (String) x.get("content_hash")));
    }
    List<SeamCrypto.Feature> features = new ArrayList<>();
    map(k.get("features")).forEach((n, x) -> features.add(new SeamCrypto.Feature(n, (String) x)));
    Map<String, Object> p = map(k.get("policy"));
    String mode = (String) k.get("mode");
    String proposal = (String) k.get("proposal_id");
    String content = (String) k.get("content");
    var participants = (List<String>) k.get("participants");
    var onBehalfOf = (List<String>) k.get("on_behalf_of");
    var policy =
        p == null
            ? null
            : new SeamCrypto.VotePolicyRef(
                (String) p.get("policy_version"), hex(p.get("rules_digest_hex")));
    try {
      return SeamCrypto.voteContentDigest(
          mode, proposal, content, participants, onBehalfOf, context, features, policy, gateCase(k),
          unit(k));
    } catch (GateRequest.InvalidGateRequestException e) {
      return SeamCrypto.voteContent(
          mode, proposal, content, participants, onBehalfOf, context, features, policy, statement(k));
    }
  }
}
