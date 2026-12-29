package com.zer07labs.seam;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.protobuf.Any;
import com.google.rpc.ErrorInfo;
import com.zer07labs.seam.CommitmentProof.CommitmentProofRefused;
import com.zer07labs.seam.CommitmentProof.CommitmentProofReport;
import com.zer07labs.seam.SeamCrypto.Commitment;
import com.zer07labs.seam.SeamCrypto.CommitmentDigestFields;
import com.zer07labs.seam.SeamCrypto.CommitmentRefusal;
import com.zer07labs.seam.SeamCrypto.CommitmentVersion;
import com.zer07labs.seam.SeamCrypto.TctEnvelope;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.protobuf.StatusProto;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Every case of {@code conformance/v8/vectors.json} that a reader of served proofs meets. The refusal
 * names are advisory, so a name of ours that differs from the page's is listed, exactly, per section.
 */
class CommitmentV8VectorsTest {
  private static final HexFormat HEX = HexFormat.of();
  private static final Gson GSON = new Gson();
  private static final String DECISION = "dec:acme:flow_1:l:019b0c4e-8f00-7abc-8def-0123456789ab";
  private static final byte[] ISSUER_SEED = SealKeyTokens.filled((byte) 0x21);
  private static final String ISSUER = SealKeyTokens.sealAid(ISSUER_SEED);
  private static JsonObject vectors;

  @BeforeAll
  static void load() throws IOException {
    vectors =
        JsonParser.parseString(
                Files.readString(Path.of("..", "conformance", "v8", "vectors.json")))
            .getAsJsonObject();
  }

  private interface Reading {
    JsonElement read(JsonObject k);
  }

  private static List<JsonObject> cases(String section) {
    List<JsonObject> out = new ArrayList<>();
    for (JsonElement e : vectors.getAsJsonArray(section)) out.add(e.getAsJsonObject());
    return out;
  }

  /** Replays a section and returns how our refusal names differ: {@code "theirs -> ours"}. */
  private static Set<String> replay(
      String section, List<JsonObject> cases, int accepted, int refused, Reading reading) {
    Set<String> names = new TreeSet<>();
    int yes = 0;
    int no = 0;
    for (JsonObject k : cases) {
      String name = section + "/" + text(k, "name");
      if (k.get("accept").getAsBoolean()) {
        yes++;
        JsonElement got;
        try {
          got = reading.read(k);
        } catch (RuntimeException e) {
          throw new AssertionError(name + " is refused: " + e.getMessage(), e);
        }
        assertEquals(k.get("result"), JsonParser.parseString(got.toString()), name);
      } else {
        no++;
        String ours = rule(name, () -> reading.read(k));
        if (!ours.equals(text(k, "rule"))) names.add(text(k, "rule") + " -> " + ours);
      }
    }
    assertEquals(List.of(accepted, refused), List.of(yes, no), section);
    return names;
  }

  private static String rule(String name, Runnable read) {
    return assertThrows(CommitmentRefusal.class, read::run, name).rule();
  }

  private static String text(JsonObject o, String key) {
    JsonElement e = o.get(key);
    return e == null || e.isJsonNull() ? null : e.getAsString();
  }

  private static byte[] hex(JsonObject o, String key) {
    String s = text(o, key);
    return s == null ? null : HEX.parseHex(s);
  }

  // ── the bodies ──────────────────────────────────────────────────────────────────────────────

  static JsonObject itemJson(SealedItems.Item item) {
    JsonObject o = new JsonObject();
    o.addProperty("type", item.type());
    o.addProperty("kind", item.kind());
    if (item instanceof SealedItems.Held h) {
      o.addProperty("role", h.role());
      o.addProperty("media", h.media());
      o.addProperty("message_number", h.messageNumber());
      o.addProperty("plain_length", h.plainLength());
      o.addProperty("stored_length", h.storedLength());
      o.addProperty("proof", HEX.formatHex(h.proof()));
      o.addProperty("stored_hash", HEX.formatHex(h.storedHash()));
    } else if (item instanceof SealedItems.Reference r) {
      o.addProperty("system", r.system());
      o.addProperty("id", r.id());
      o.addProperty("hash", r.hash() == null ? null : HEX.formatHex(r.hash()));
    } else if (item instanceof SealedItems.Decision d) {
      o.addProperty("relation", d.relation());
      o.addProperty("id", d.id());
      o.addProperty("hash", d.hash() == null ? null : HEX.formatHex(d.hash()));
    } else if (item instanceof SealedItems.Other other) {
      o.addProperty("value", HEX.formatHex(other.value()));
    }
    return o;
  }

  private static JsonObject itemsJson(SealedItems read) {
    JsonArray items = new JsonArray();
    for (SealedItems.Item item : read.items()) items.add(itemJson(item));
    JsonObject out = new JsonObject();
    out.add("items", items);
    out.addProperty("unknown_item", read.unknownItem());
    out.addProperty("items_hash", read.itemsHash());
    out.add("critical_types", GSON.toJsonTree(read.criticalTypes()));
    return out;
  }

  @Test
  void theItemsBody() {
    assertEquals(
        Set.of(),
        replay(
            "items", cases("items"), 40, 37,
            k -> itemsJson(SealedItems.decode(hex(k, "body")))));
  }

  @Test
  void theSecretsBody() {
    assertEquals(
        Set.of(),
        replay(
            "secrets", cases("secrets"), 1, 16,
            k -> {
              JsonArray out = new JsonArray();
              SealedItems items = SealedItems.decode(hex(k, "items_body"));
              for (ItemSecrets.Secret s : ItemSecrets.decode(hex(k, "body"), items).secrets()) {
                JsonObject o = new JsonObject();
                o.addProperty("position", s.position());
                o.addProperty("key", HEX.formatHex(s.key()));
                o.addProperty("salt", HEX.formatHex(s.salt()));
                out.add(o);
              }
              return out;
            }));
  }

  @Test
  void theRequesterBody() {
    assertEquals(
        Set.of(),
        replay(
            "requester", cases("requester"), 6, 7,
            k -> {
              SealedRequester r = SealedRequester.decode(hex(k, "body"));
              JsonObject o = new JsonObject();
              o.addProperty("kind", r.kind());
              o.addProperty("id", r.id());
              o.addProperty("requester_hash", r.requesterHash());
              return o;
            }));
  }

  @Test
  void thePartProof() {
    List<JsonObject> cases = cases("part_proof");
    assertEquals(6, cases.size());
    for (JsonObject k : cases) {
      int role = k.get("role").getAsInt();
      int media = k.get("media").getAsInt();
      byte[] salt = hex(k, "salt");
      byte[] plain = hex(k, "plain");
      byte[] proof = SealedItems.partProof(salt, role, media, plain);
      assertEquals(text(k, "proof"), HEX.formatHex(proof), text(k, "name"));
      byte[] stored = new byte[32];
      assertTrue(
          new SealedItems.Held(role, media, 0, plain.length, 0, proof, stored).proves(salt, plain));
      assertFalse(
          new SealedItems.Held(role + 1, media, 0, plain.length, 0, proof, stored)
              .proves(salt, plain));
      assertFalse(
          new SealedItems.Held(role, media, 0, plain.length + 1L, 0, proof, stored)
              .proves(salt, plain));
      // HMAC pads a short key with zeros: a 31-byte salt would prove what its 32-byte form proves.
      byte[] shortSalt = java.util.Arrays.copyOf(salt, 31);
      byte[] padded = java.util.Arrays.copyOf(shortSalt, 32);
      byte[] paddedProof = SealedItems.partProof(padded, role, media, plain);
      assertFalse(
          new SealedItems.Held(role, media, 0, plain.length, 0, paddedProof, stored)
              .proves(shortSalt, plain));
      assertThrows(
          IllegalArgumentException.class,
          () -> SealedItems.partProof(shortSalt, role, media, plain));
      assertThrows(
          IllegalArgumentException.class, () -> SealedItems.partProof(salt, 256, media, plain));
      assertThrows(
          IllegalArgumentException.class, () -> SealedItems.partProof(salt, role, 0x10000, plain));
    }
  }

  @Test
  void theConstants() {
    JsonObject k = vectors.getAsJsonObject("constants");
    assertEquals(
        Set.of(
            "items_hash_none", "requester_hash_none", "digest_domain", "critical_types_none",
            "ed25519_small_order_y"),
        k.keySet());
    assertEquals(text(k, "items_hash_none"), HEX.formatHex(SealedItems.hash(new byte[0])));
    assertEquals(text(k, "requester_hash_none"), HEX.formatHex(SealedRequester.hash(new byte[0])));
    assertEquals(text(k, "digest_domain"), SeamCrypto.COMMITMENT_DIGEST_DOMAIN_V8);
    JsonObject plain = null;
    for (JsonObject d : cases("digest_v8")) {
      if ("nothing_optional".equals(text(d, "name"))) plain = d.getAsJsonObject("commitment");
    }
    assertEquals(
        text(k, "critical_types_none"),
        HEX.formatHex(
            SeamCrypto.digestSlots(CommitmentVersion.V8, digestInput(plain), digestFields(plain))
                .get(14)));
    assertEquals(5, k.getAsJsonArray("ed25519_small_order_y").size());
    // R of small order and S = 0: the equation holds for any message unless the key is refused.
    byte[] sig = new byte[64];
    sig[0] = 1;
    for (JsonElement y : k.getAsJsonArray("ed25519_small_order_y")) {
      byte[] key = HEX.parseHex(y.getAsString());
      assertFalse(SeamCrypto.ed25519VerifyStrict(key, new byte[] {1}, sig), y.getAsString());
    }
  }

  // ── the digest and the token ────────────────────────────────────────────────────────────────

  private static Commitment digestInput(JsonObject commitment) {
    JsonObject o = rest(commitment);
    o.remove("env");
    Commitment b = CommitmentProof.commitmentOf(o);
    return new Commitment(
        b.id(), b.action(), b.authority(), b.supersedes(), b.authMethod(), b.trustBasis(),
        b.committer(), b.explanationDigest(), b.explanation(), null, null, null, null, null, null,
        hex(commitment, "gate_body"));
  }

  private static CommitmentDigestFields digestFields(JsonObject commitment) {
    byte[] gate = hex(commitment, "gate_body");
    List<Integer> types = new ArrayList<>();
    for (JsonElement t : commitment.getAsJsonArray("critical_types")) types.add(t.getAsInt());
    return new CommitmentDigestFields(
        hex(commitment, "selection_digest"),
        gate == null ? null : GateBlockV3.gateSealDigest(gate),
        hex(commitment, "doc_sha256"),
        text(commitment, "env"),
        hex(commitment, "items_hash"),
        types,
        hex(commitment, "requester_hash"));
  }

  @Test
  void theDigest() {
    Set<String> names =
        replay(
            "digest_v8", cases("digest_v8"), 17, 13,
            k -> {
              JsonObject input = k.getAsJsonObject("commitment");
              Commitment c = digestInput(input);
              CommitmentDigestFields f = digestFields(input);
              String digest = SeamCrypto.commitmentDigest(CommitmentVersion.V8, c, f);
              JsonArray slots = new JsonArray();
              for (byte[] slot : SeamCrypto.digestSlots(CommitmentVersion.V8, c, f)) {
                slots.add(HEX.formatHex(slot));
              }
              JsonObject out = new JsonObject();
              out.add("slots", slots);
              out.addProperty("commitment_digest", digest);
              return out;
            });
    assertEquals(
        Set.of(
            "gate_body_version -> gate_seal_body_unknown_version",
            "supersedes_not_binary -> v7_supersedes_not_binary"),
        names);
  }

  @Test
  void theStatementSelection() {
    Set<String> names =
        replay(
            "statement_selection", cases("statement_selection"), 6, 17,
            k -> {
              CommitmentVersion v = SeamCrypto.selectCommitmentVersion(text(k, "ext"));
              JsonObject out = new JsonObject();
              out.addProperty("version", Integer.parseInt(v.name().substring(1)));
              out.addProperty(
                  "commitment_digest",
                  text(
                      JsonParser.parseString(text(k, "ext"))
                          .getAsJsonObject()
                          .getAsJsonObject("com.zer07labs.seam"),
                      "commitment_digest"));
              return out;
            });
    // The names v5, v6 and v7 statements already carry.
    assertEquals(
        Set.of(
            "statement_digest_form -> statement_digest_not_lowercase_hex",
            "statement_domain_unknown -> statement_domain_not_v6",
            "statement_doubled_member -> statement_duplicate_member",
            "statement_json -> statement_not_json",
            "statement_member_set -> statement_missing",
            "statement_member_set -> statement_not_object",
            "statement_member_type -> statement_domain_not_v6"),
        names);
  }

  @Test
  void theTokenBinding() {
    Set<String> names =
        replay(
            "token_binding", cases("token_binding"), 5, 14,
            k -> {
              long ms =
                  CommitmentProof.sealedAtMs(
                          text(k, "decision_id"), k.get("iat").getAsLong(), text(k, "jti"))
                      .orElseThrow(() -> new CommitmentRefusal("decision_binding"));
              JsonObject out = new JsonObject();
              out.addProperty("sealed_at_ms", ms);
              return out;
            });
    assertEquals(Set.of(), names);
  }

  // ── the served form ─────────────────────────────────────────────────────────────────────────

  private static final Set<String> BYTES =
      Set.of(
          "explanation_digest", "governing_doc_sha256", "rules_digest", "content_digest",
          "signature", "signer_certificate");

  private static JsonArray intList(byte[] b) {
    JsonArray out = new JsonArray();
    for (byte x : b) out.add(x & 0xff);
    return out;
  }

  /** The vector's fields as seamd's REST surface serves them: bytes are lists of integers. */
  private static JsonObject rest(JsonObject fields) {
    JsonObject out = new JsonObject();
    for (Map.Entry<String, JsonElement> e : fields.entrySet()) {
      JsonElement v = e.getValue();
      if (v.isJsonPrimitive() && e.getKey().equals("signed_artifact")) {
        v = intList(v.getAsString().getBytes(StandardCharsets.UTF_8));
      } else if (v.isJsonPrimitive() && BYTES.contains(e.getKey())) {
        v = intList(HEX.parseHex(v.getAsString()));
      } else if (v instanceof JsonObject o) {
        v = rest(o);
      } else if (v instanceof JsonArray a) {
        JsonArray list = new JsonArray();
        for (JsonElement x : a) list.add(x instanceof JsonObject o ? rest(o) : x);
        v = list;
      }
      out.add(e.getKey(), v);
    }
    return out;
  }

  private static JsonObject restProof(JsonObject k) {
    JsonObject o = rest(k.getAsJsonObject("fields"));
    if (k.has("new_fields_rest")) {
      for (Map.Entry<String, JsonElement> e : k.getAsJsonObject("new_fields_rest").entrySet()) {
        o.add(e.getKey(), e.getValue());
      }
    }
    return o;
  }

  /** The vector's token under the case's own key. It carries no seal-key certificate. */
  private static TctEnvelope envelope(String jws, String signingKey) {
    int dot = jws.lastIndexOf('.');
    assertTrue(
        SeamCrypto.ed25519VerifyStrict(
            HEX.parseHex(signingKey),
            jws.substring(0, dot).getBytes(StandardCharsets.US_ASCII),
            Base64.getUrlDecoder().decode(jws.substring(dot + 1))));
    Map<?, ?> p =
        GSON.fromJson(
            new String(
                Base64.getUrlDecoder().decode(jws.substring(jws.indexOf('.') + 1, dot)),
                StandardCharsets.UTF_8),
            Map.class);
    return new TctEnvelope(
        (Map<?, ?>) p.get("ext"), ((Number) p.get("iat")).longValue(), (String) p.get("jti"));
  }

  /** The issuer the case's own voter records name; any other when it has none. */
  private static String voterIssuer(JsonObject k) {
    JsonElement entries = k.getAsJsonObject("fields").get("explanation");
    if (entries instanceof JsonArray a) {
      for (JsonElement e : a) {
        if (e.getAsJsonObject().get("voter_verification") instanceof JsonObject v) {
          return text(v, "issuer");
        }
      }
    }
    return ISSUER;
  }

  /** Every step of the public function but those of section 7.1, which the vector's tokens fail. */
  private static JsonElement unbound(JsonObject k) {
    CommitmentProof.Parsed p = CommitmentProof.parse(restProof(k));
    TctEnvelope token = envelope(p.token(), text(k, "signing_key"));
    CommitmentVersion version = CommitmentProof.matchDigest(p, token);
    return report(
        token,
        CommitmentProof.readContent(p, version, voterIssuer(k), text(k, "decision_id"), null));
  }

  private static JsonObject report(TctEnvelope token, CommitmentProofReport r) {
    JsonObject out = new JsonObject();
    out.addProperty("commitment_digest", token.commitmentDigest());
    out.addProperty("content_state", r.contentState().wire());
    out.addProperty("answer", r.answer() ? "yes" : "no");
    out.addProperty("requester_not_shown", r.requesterNotShown());
    return out;
  }

  /** Bytes on the wire that no JSON proof can hold. They have no {@code fields}. */
  private static final Set<String> WIRE_ONLY =
      Set.of(
          "token_not_ascii", "token_not_ascii_but_utf8", "wire_explanation_kind_0",
          "wire_explanation_kind_7", "wire_confidence_above_1", "wire_text_not_utf8", "wire_cut_off",
          "wire_group_not_closed", "wire_group_closed_with_another_number", "wire_field_number_0");

  /**
   * Cases the page accepts and this reader refuses, as it does for v7: it also needs a checked voter
   * record on each vote, recomputes the winner, and checks that a Gate {@code unit_ref} names the
   * answer's unit, which the page leaves to other documents.
   */
  private static final Map<String, String> STRICTER =
      Map.of(
          "explanation", "Missing",
          "person_decided_with_everything", "Missing",
          "person_not_asked", "seal_unit_ref_mismatch",
          "selection", "selection_malformed",
          "selection_with_everything", "Missing",
          "selection_defaults_left_out", "selection_malformed",
          "selection_two_weights", "selection_malformed",
          "selection_context_without_hash", "selection_malformed",
          "wire_selection_in_two_pieces", "selection_malformed");

  private static List<JsonObject> servedCases() {
    List<JsonObject> served = new ArrayList<>();
    Set<String> wire = new TreeSet<>();
    for (JsonObject k : cases("public_form")) {
      if (k.has("fields")) {
        served.add(k);
      } else {
        wire.add(text(k, "name"));
        assertFalse(k.get("accept").getAsBoolean());
      }
    }
    assertEquals(new TreeSet<>(WIRE_ONLY), wire);
    assertEquals(118, served.size());
    return served;
  }

  @Test
  void theServedProof() {
    List<JsonObject> same = new ArrayList<>();
    Map<String, String> stricter = new TreeMap<>();
    for (JsonObject k : servedCases()) {
      String name = text(k, "name");
      if (!STRICTER.containsKey(name)) {
        same.add(k);
        continue;
      }
      assertTrue(k.get("accept").getAsBoolean(), name);
      // The digest agrees with the page; only the later step is stricter.
      CommitmentProof.Parsed p = CommitmentProof.parse(restProof(k));
      TctEnvelope token = envelope(p.token(), text(k, "signing_key"));
      assertEquals(CommitmentVersion.V8, CommitmentProof.matchDigest(p, token), name);
      assertEquals(text(k.getAsJsonObject("result"), "commitment_digest"), token.commitmentDigest());
      stricter.put(name, rule(name, () -> unbound(k)));
    }
    assertEquals(new TreeMap<>(STRICTER), stricter);
    Set<String> names =
        replay(
            "public_form", same, 32 - STRICTER.size(), 86, CommitmentV8VectorsTest::unbound);
    assertEquals(
        new TreeSet<>(
            Set.of(
                // Shared with v7: the digest, the Gate body decoder and the JSON selection reader.
                "digest_length -> slot_length_not_32",
                "digest_mismatch -> commitment_digest_mismatch",
                "gate_body_form -> gate_v2_trailing_bytes",
                "gate_body_form -> gate_v2_truncated",
                "gate_body_form -> gate_v3_not_canonical",
                "gate_body_form -> gate_v3_truncated",
                "gate_body_version -> gate_seal_body_unknown_version",
                "selection_body -> commitment_unreadable",
                "selection_body -> proof_malformed",
                // The voter records of all entries are checked first, with the runtime's names.
                "person_decision_malformed -> Missing",
                "person_decision_malformed -> UnsupportedMethod",
                "person_decision_signature -> BadSignature",
                "person_decision_window -> Malformed",
                // Two rules are broken, and this reader checks the other one first.
                "gate_body_form -> explanation_digest_mismatch",
                "person_decision_without_route -> seal_unit_ref_mismatch",
                "person_decision_without_route -> unknown_item",
                "selection_body -> unknown_item")),
        names);
  }

  /** The case's statement in a token that passes section 7.1 but for the decision {@code jti} names. */
  private static JsonObject resigned(JsonObject k, String jti) {
    JsonObject proof = restProof(k);
    TctEnvelope token =
        envelope(CommitmentProof.parse(proof).token(), text(k, "signing_key"));
    Map<String, Object> claims = SealKeyTokens.claims(SealKeyTokens.SEAL_SEED, SealKeyTokens.IAT);
    claims.put("exp", 4_853_600_000L);
    claims.put("grants", List.of(SeamCrypto.ATTESTATION_GRANT));
    claims.put("jti", jti);
    Map<String, Object> ext = new TreeMap<>();
    token.ext().forEach((name, v) -> ext.put((String) name, v));
    ext.put(
        SeamCrypto.SEAL_KEY_CERT_EXT_KEY, SealKeyTokens.member(ISSUER_SEED, ISSUER));
    claims.put("ext", ext);
    proof.add(
        "signed_artifact",
        intList(
            SealKeyTokens.jws(SealKeyTokens.SEAL_SEED, GSON.toJson(claims))
                .getBytes(StandardCharsets.US_ASCII)));
    return proof;
  }

  private static CommitmentProofReport verify(JsonObject proof, String decisionId) {
    return CommitmentProof.verifyCommitmentProof(
        ISSUER, proof.toString(), decisionId, null, SealKeyTokens.IAT);
  }

  @Test
  void thePublicFunctionNeverSkipsTheBinding() {
    int bound = 0;
    for (JsonObject k : servedCases()) {
      if (!k.get("accept").getAsBoolean()) continue;
      String name = text(k, "name");
      // The vector's own token has no seal-key certificate, which is asked for before the binding.
      assertEquals(
          "tct_unverified", rule(name, () -> verify(restProof(k), DECISION)), name);
      JsonObject unbound = resigned(k, "00000000-0000-4000-8000-000000000008");
      assertEquals(
          "record_v7_decision_binding", rule(name, () -> verify(unbound, DECISION)), name);
      // Without a named decision there is nothing to bind to: as the runtime's public check.
      String withoutId;
      try {
        verify(unbound, null);
        withoutId = null;
      } catch (CommitmentRefusal e) {
        withoutId = e.rule();
      }
      assertNotEquals("record_v7_decision_binding", withoutId, name);

      JsonObject named = resigned(k, SeamCrypto.tctJti(DECISION, SealKeyTokens.NOT_BEFORE_MS + 7));
      JsonElement entries = named.get("explanation");
      boolean noPerson = !(entries instanceof JsonArray a) || a.isEmpty();
      if (!noPerson || STRICTER.containsKey(name)) continue;
      CommitmentProofReport r = verify(named, DECISION);
      assertTrue(r.verified(), name);
      assertEquals(CommitmentVersion.V8, r.digestVersion(), name);
      assertEquals(
          text(k.getAsJsonObject("result"), "content_state"), r.contentState().wire(), name);
      assertEquals("yes".equals(text(k.getAsJsonObject("result"), "answer")), r.answer(), name);
      // The runtime's public check reads a commitment with no decision named; so does this one.
      CommitmentProofReport n = verify(named, null);
      assertTrue(n.verified(), name);
      assertEquals(CommitmentVersion.V8, n.digestVersion(), name);
      assertEquals(r.contentState(), n.contentState(), name);
      assertEquals(r.answer(), n.answer(), name);
      bound++;
    }
    assertTrue(bound > 0);
  }

  @Test
  void theNewObjectsInJson() {
    Set<String> names =
        replay(
            "public_json", cases("public_json"), 14, 25,
            k -> {
              CommitmentProof.SealedFields read =
                  CommitmentProof.sealedFields(
                      k.getAsJsonObject("fields"),
                      CommitmentProof.BytesForm.valueOf(text(k, "form").toUpperCase()));
              JsonObject out = new JsonObject();
              if (read.items() != null) {
                JsonObject o = new JsonObject();
                o.addProperty("digest", HEX.formatHex(read.items().digest()));
                JsonArray types = new JsonArray();
                for (int t : read.items().criticalTypes()) types.add(Integer.toUnsignedLong(t));
                o.add("critical_types", types);
                if (read.items().raw() != null) {
                  o.addProperty("raw", HEX.formatHex(read.items().raw()));
                }
                out.add("items", o);
              }
              if (read.requester() != null) {
                JsonObject o = new JsonObject();
                o.addProperty("digest", HEX.formatHex(read.requester().digest()));
                if (read.requester().raw() != null) {
                  o.addProperty("raw", HEX.formatHex(read.requester().raw()));
                }
                out.add("requester", o);
              }
              return out;
            });
    assertEquals(Set.of(), names);
  }

  /** A second {@code items} would let two readers see two contents. */
  @Test
  void aRepeatedNewMemberIsRefused() {
    JsonObject k = served("raw_items_only");
    String text = resigned(k, "x").toString();
    String doubled = "{\"items\":" + restProof(k).get("items") + "," + text.substring(1);
    assertEquals(
        "proof_malformed",
        assertThrows(
                CommitmentProofRefused.class,
                () ->
                    CommitmentProof.verifyCommitmentProof(
                        ISSUER, doubled, DECISION, null, SealKeyTokens.IAT))
            .rule());
  }

  private static JsonObject served(String name) {
    for (JsonObject k : servedCases()) if (name.equals(text(k, "name"))) return k;
    throw new AssertionError(name);
  }

  // ── the other readers ───────────────────────────────────────────────────────────────────────

  /**
   * The generated Commitment of this release has no fields 16 and 17, so a caller builds a Commitment
   * without them. A v8 record with items or a requester then fails; it never verifies without them. With
   * them, verifyTct says yes only to what the vector answers yes: content not shown is a no.
   */
  @Test
  void aCommitmentWithoutTheNewFieldsFailsClosed() {
    for (String name : List.of("hashes_only", "hash_only_requester", "raw_items_with_held_content")) {
      JsonObject proof =
          resigned(served(name), SeamCrypto.tctJti(DECISION, SealKeyTokens.NOT_BEFORE_MS));
      CommitmentProof.Parsed p = CommitmentProof.parse(proof);
      Commitment c = p.commitment();
      CommitmentProof.matchDigest(p, SeamCrypto.tctEnvelope(ISSUER, p.token(), SealKeyTokens.IAT));
      boolean yes = "yes".equals(text(served(name).getAsJsonObject("result"), "answer"));
      assertEquals(yes, SeamCrypto.verifyTct(ISSUER, p.token(), c, SealKeyTokens.IAT), name);
      Commitment old =
          new Commitment(
              c.id(), c.action(), c.authority(), c.supersedes(), c.authMethod(), c.trustBasis(),
              c.committer(), c.explanationDigest(), c.explanation(), c.selectionDigest(),
              c.certificateDigest(), c.governingDocSha256(), c.trailers(), c.gateBody(), c.env(),
              c.gateV2());
      assertFalse(SeamCrypto.verifyTct(ISSUER, p.token(), old, SealKeyTokens.IAT), name);
    }
  }

  @Test
  void anOlderVersionRefusesTheNewFields() {
    Commitment c =
        CommitmentProof.parse(restProof(served("raw_items_with_held_content"))).commitment();
    for (CommitmentVersion v : CommitmentVersion.values()) {
      if (v == CommitmentVersion.V8) continue;
      assertEquals(
          "public_field_needs_v8",
          rule(v.name(), () -> SeamCrypto.recomputeCommitmentDigest(v, c, true)));
      assertEquals(
          "public_field_needs_v8",
          rule(
              v.name(),
              () ->
                  SeamCrypto.commitmentDigest(
                      v, c.withoutSealedFields(),
                      new CommitmentDigestFields(
                          null, null, null, null, new byte[32], null, null))));
    }
  }

  @Test
  void aStateFromLaterIsNotComplete() {
    JsonObject k = vectors.getAsJsonObject("unknown_state");
    assertEquals("not complete", text(k, "client_reads_it_as"));
    assertFalse(ContentState.isComplete(text(k, "state")));
    assertTrue(ContentState.isComplete("complete"));
  }

  @Test
  void theFinalRefusals() {
    List<JsonObject> cases = cases("errors");
    assertEquals(7, cases.size());
    for (JsonObject k : cases) {
      String reason = text(k, "reason");
      ErrorInfo.Builder info = ErrorInfo.newBuilder().setDomain("seam.zer07labs.com");
      if (reason != null) {
        info.setReason(reason).putMetadata("reason_code", text(k, "reason_code"));
      }
      StatusRuntimeException t =
          StatusProto.toStatusRuntimeException(
              com.google.rpc.Status.newBuilder()
                  .setCode(Status.Code.valueOf(text(k, "grpc")).value())
                  .addDetails(Any.pack(info.build()))
                  .build());
      var refusal = Refusals.finalRefusal(t);
      assertEquals(k.get("client_may_retry").getAsBoolean(), refusal.isEmpty(), k.toString());
      if (reason != null) {
        assertEquals(new Refusals.FinalRefusal(reason, text(k, "reason_code")), refusal.get());
      }
      assertEquals(
          k.get("means_seam_is_away").getAsBoolean(), Refusals.isGateOutage(t), k.toString());
    }
  }

  // ── audit 185: the traps a v8 reader can fall into ────────────────────────────────────────────

  /**
   * Every boolean entry point says no to content not shown, and yes to the same statement with its
   * content complete: the no is the content state, not the token.
   */
  @Test
  void everyBooleanSaysNoToContentNotShown() {
    String jti = SeamCrypto.tctJti(DECISION, SealKeyTokens.NOT_BEFORE_MS);
    long now = SealKeyTokens.IAT;
    long at = SealKeyTokens.NOT_BEFORE_MS;
    for (String name :
        List.of(
            "hashes_only", "hashes_only_held_content", "raw_items_with_held_content",
            "raw_items_only", "hash_only_requester")) {
      JsonObject k = served(name);
      boolean complete = "complete".equals(text(k.getAsJsonObject("result"), "content_state"));
      assertEquals(complete, !name.startsWith("hashes_only") && !name.contains("held"), name);
      CommitmentProof.Parsed p = CommitmentProof.parse(resigned(k, jti));
      Commitment c = p.commitment();
      String t = p.token();
      assertEquals(complete, SeamCrypto.verifyTct(ISSUER, t, c, now), name);
      assertEquals(complete, SeamCrypto.verifyTct(ISSUER, t, c, now, null), name);
      assertEquals(complete, SeamCrypto.verifyTctSealedAt(ISSUER, t, c, now, DECISION, at), name);
      assertEquals(
          complete, SeamCrypto.verifyTctSealedAt(ISSUER, t, c, now, null, DECISION, at), name);
      CommitmentProofReport r = verify(resigned(k, jti), DECISION);
      assertTrue(r.verified(), name);
      assertEquals(complete, r.answer(), name);
      assertEquals(complete, r.contentState() == ContentState.COMPLETE, name);
    }
  }

  /** An item type this reader does not know is its own refusal, never a bad signature. */
  @Test
  void anUnknownItemIsItsOwnRefusal() {
    String jti = SeamCrypto.tctJti(DECISION, SealKeyTokens.NOT_BEFORE_MS);
    for (String name : List.of("hidden_unknown_item", "raw_unknown_item")) {
      JsonObject proof = resigned(served(name), jti);
      assertEquals("unknown_item", rule(name, () -> verify(proof, DECISION)), name);
      Commitment c = CommitmentProof.parse(proof).commitment();
      String t = CommitmentProof.parse(proof).token();
      assertFalse(SeamCrypto.verifyTct(ISSUER, t, c, SealKeyTokens.IAT), name);
      // The same statement under a broken signature is the signature's refusal.
      JsonArray artifact = proof.getAsJsonArray("signed_artifact");
      int mid = artifact.size() - 20;
      int was = artifact.get(mid).getAsInt();
      artifact.set(mid, new com.google.gson.JsonPrimitive((int) (was == 'A' ? 'B' : 'A')));
      String broken = rule(name, () -> verify(proof, DECISION));
      assertEquals("tct_unverified", broken, name);
      assertNotEquals("unknown_item", broken, name);
    }
  }

  /** The case with the hidden items of {@code hashes_only} added, read past a digest that holds. */
  private static JsonElement withHiddenItems(JsonObject k) {
    JsonObject proof = restProof(k);
    proof.add("items", restProof(served("hashes_only")).get("items"));
    CommitmentProof.Parsed p = CommitmentProof.parse(proof);
    Commitment c = p.commitment();
    if (p.selection() != null) {
      c = c.withSelectionDigest(SeamCrypto.selectionDigest(SeamCrypto.selectionBody(p.selection())));
    }
    TctEnvelope token = envelope(p.token(), text(k, "signing_key"));
    Map<String, Object> ext = new TreeMap<>();
    token.ext().forEach((n, v) -> ext.put((String) n, v));
    Map<String, Object> statement = new TreeMap<>();
    ((Map<?, ?>) ext.get(SeamCrypto.COMMITMENT_EXT_NAMESPACE))
        .forEach((n, v) -> statement.put((String) n, v));
    statement.put(
        "commitment_digest", SeamCrypto.recomputeCommitmentDigest(CommitmentVersion.V8, c, true));
    ext.put(SeamCrypto.COMMITMENT_EXT_NAMESPACE, statement);
    TctEnvelope hidden = new TctEnvelope(ext, token.iat(), token.jti());
    CommitmentVersion version = CommitmentProof.matchDigest(p, hidden);
    return report(
        hidden,
        CommitmentProof.readContent(p, version, voterIssuer(k), text(k, "decision_id"), null));
  }

  /**
   * Hidden content is not a way around the checks before it: a record whose person signature, route,
   * voter record or selection fails is refused with that rule, never answered {@code not_shown}.
   */
  @Test
  void hiddenContentNeverHidesARefusal() {
    Map<String, String> refusals = new TreeMap<>();
    for (String name :
        List.of(
            "person_signed_with_another_key", "person_reason_changed",
            "person_route_without_an_entry", "person_route_on_an_exploration",
            "person_route_on_a_delegate_answer", "person_entry_without_a_voter_record",
            "person_not_signed_by_the_person", "person_accepted_after_the_end",
            "person_signed_for_another_decision", "person_decided_no_decision_id_named",
            "selection")) {
      JsonObject k = served(name);
      String plain = rule(name, () -> unbound(k));
      assertEquals(plain, rule(name, () -> withHiddenItems(k)), name);
      refusals.put(name, plain);
    }
    assertEquals(
        new TreeMap<>(
            Map.ofEntries(
                Map.entry("person_signed_with_another_key", "BadSignature"),
                Map.entry("person_reason_changed", "BadSignature"),
                Map.entry("person_route_without_an_entry", "route_without_person"),
                Map.entry("person_route_on_an_exploration", "seal_person_decided_with_explore"),
                Map.entry("person_route_on_a_delegate_answer", "seal_person_decided_not_escalate"),
                Map.entry("person_entry_without_a_voter_record", "Missing"),
                Map.entry("person_not_signed_by_the_person", "UnsupportedMethod"),
                Map.entry("person_accepted_after_the_end", "Malformed"),
                Map.entry("person_signed_for_another_decision", "person_decision_content_mismatch"),
                Map.entry("person_decided_no_decision_id_named", "seal_person_decided_unchecked"),
                Map.entry("selection", "selection_malformed"))),
        refusals);
    // The control: the same items on a record that passes are content not shown.
    JsonObject shown = (JsonObject) withHiddenItems(served("person_decided"));
    assertEquals("not_shown", text(shown, "content_state"));
    assertEquals("no", text(shown, "answer"));
    assertEquals("complete", text((JsonObject) unbound(served("person_decided")), "content_state"));
  }

  /** A JSON {@code null} where a sealed object or its member stands is refused, never read as absent. */
  @Test
  void aNullOrMissingSealedMemberIsRefused() {
    String jti = SeamCrypto.tctJti(DECISION, SealKeyTokens.NOT_BEFORE_MS);
    JsonObject items = resigned(served("raw_items_with_held_content"), jti);
    JsonObject requester = resigned(served("hash_only_requester"), jti);
    assertTrue(verify(items, DECISION).verified());
    assertTrue(verify(requester, DECISION).verified());
    List<java.util.function.Consumer<JsonObject>> onItems =
        List.of(
            o -> o.add("items", com.google.gson.JsonNull.INSTANCE),
            o -> o.getAsJsonObject("items").add("digest", com.google.gson.JsonNull.INSTANCE),
            o -> o.getAsJsonObject("items").add("critical_types", com.google.gson.JsonNull.INSTANCE),
            o -> o.getAsJsonObject("items").add("raw", com.google.gson.JsonNull.INSTANCE),
            o -> o.getAsJsonObject("items").remove("critical_types"));
    List<java.util.function.Consumer<JsonObject>> onRequester =
        List.of(
            o -> o.add("requester", com.google.gson.JsonNull.INSTANCE),
            o -> o.getAsJsonObject("requester").add("digest", com.google.gson.JsonNull.INSTANCE),
            o -> o.getAsJsonObject("requester").add("raw", com.google.gson.JsonNull.INSTANCE));
    for (var change : onItems) {
      JsonObject o = items.deepCopy();
      change.accept(o);
      assertEquals("json_field", rule(o.toString(), () -> verify(o, DECISION)), o.toString());
    }
    for (var change : onRequester) {
      JsonObject o = requester.deepCopy();
      change.accept(o);
      assertEquals("json_field", rule(o.toString(), () -> verify(o, DECISION)), o.toString());
    }
  }

  /** {@code e} as JSON text, with {@code member} of {@code target} (by identity) written twice. */
  private static String doubled(JsonElement e, JsonObject target, String member) {
    if (e instanceof JsonObject o) {
      StringBuilder out = new StringBuilder("{");
      for (Map.Entry<String, JsonElement> m : o.entrySet()) {
        String one = GSON.toJson(m.getKey()) + ":" + doubled(m.getValue(), target, member);
        if (out.length() > 1) out.append(',');
        out.append(one);
        if (o == target && m.getKey().equals(member)) out.append(',').append(one);
      }
      return out.append('}').toString();
    }
    if (e instanceof JsonArray a) {
      StringBuilder out = new StringBuilder("[");
      for (JsonElement x : a) {
        if (out.length() > 1) out.append(',');
        out.append(doubled(x, target, member));
      }
      return out.append(']').toString();
    }
    return GSON.toJson(e);
  }

  /** A member named twice is refused at every depth, also in a proof with no items or requester. */
  @Test
  void aDoubledMemberIsRefusedAtEveryDepth() {
    String jti = SeamCrypto.tctJti(DECISION, SealKeyTokens.NOT_BEFORE_MS);
    JsonObject nothing = resigned(served("nothing"), jti);
    JsonObject both = restProof(served("selection_with_everything"));
    JsonObject person = restProof(served("person_decided"));
    assertFalse(nothing.has("items") || nothing.has("requester"));
    // The same text written once is read; the refusal is the doubling.
    assertTrue(verify(JsonParser.parseString(doubled(nothing, null, "")).getAsJsonObject(), DECISION).verified());
    Map<String, String> texts = new TreeMap<>();
    texts.put("top level", doubled(nothing, nothing, "action"));
    texts.put("items", doubled(both, both.getAsJsonObject("items"), "digest"));
    texts.put("requester", doubled(both, both.getAsJsonObject("requester"), "digest"));
    texts.put("selection", doubled(both, both.getAsJsonObject("selection"), "rule"));
    JsonObject entry = person.getAsJsonArray("explanation").get(0).getAsJsonObject();
    texts.put("explanation entry", doubled(person, entry, "kind"));
    JsonObject record = null;
    for (JsonElement x : person.getAsJsonArray("explanation")) {
      if (x.getAsJsonObject().get("voter_verification") instanceof JsonObject v) record = v;
    }
    texts.put("voter record", doubled(person, record, "issuer"));
    for (Map.Entry<String, String> t : texts.entrySet()) {
      assertEquals(
          "proof_malformed",
          assertThrows(
                  CommitmentProofRefused.class,
                  () ->
                      CommitmentProof.verifyCommitmentProof(
                          ISSUER, t.getValue(), DECISION, null, SealKeyTokens.IAT))
              .rule(),
          t.getKey());
    }
  }

  private static String firstName(JsonObject o) {
    return o.keySet().iterator().next();
  }

  // ── audit 188 ─────────────────────────────────────────────────────────────────────────────────

  private static final String HEADER = "{\"alg\":\"EdDSA\",\"typ\":\"aitp-tct+jwt\"}";

  /** A token certified for {@link #ISSUER} stating {@code digest} under {@code v}, with {@code header}. */
  private static String token(CommitmentVersion v, String digest, String header) {
    Map<String, Object> claims = SealKeyTokens.claims(SealKeyTokens.SEAL_SEED, SealKeyTokens.IAT);
    claims.put("exp", 4_853_600_000L);
    claims.put("grants", List.of(SeamCrypto.ATTESTATION_GRANT));
    claims.put("jti", SeamCrypto.tctJti(DECISION, SealKeyTokens.NOT_BEFORE_MS));
    Map<String, Object> statement = new TreeMap<>();
    statement.put("type", SeamCrypto.COMMITMENT_STATEMENT);
    statement.put("commitment_digest", digest);
    String domain =
        switch (v) {
          case V5 -> null;
          case V6 -> SeamCrypto.COMMITMENT_DIGEST_DOMAIN_V6;
          case V7 -> SeamCrypto.COMMITMENT_DIGEST_DOMAIN_V7;
          case V8 -> SeamCrypto.COMMITMENT_DIGEST_DOMAIN_V8;
        };
    if (domain != null) statement.put(SeamCrypto.COMMITMENT_DIGEST_DOMAIN_MEMBER, domain);
    Map<String, Object> ext = new TreeMap<>();
    ext.put(SeamCrypto.COMMITMENT_EXT_NAMESPACE, statement);
    ext.put(SeamCrypto.SEAL_KEY_CERT_EXT_KEY, SealKeyTokens.member(ISSUER_SEED, ISSUER));
    claims.put("ext", ext);
    return SealKeyTokens.jws(SealKeyTokens.SEAL_SEED, header, GSON.toJson(claims));
  }

  private static Commitment fieldsOf(String name) {
    return CommitmentProof.parse(restProof(served(name))).commitment();
  }

  /** {@code c} with these four fields replaced. */
  private static Commitment with(
      Commitment c,
      byte[] certificateDigest,
      byte[] gateV2,
      SealedItems.Field items,
      SealedRequester.Field requester) {
    return new Commitment(
        c.id(), c.action(), c.authority(), c.supersedes(), c.authMethod(), c.trustBasis(),
        c.committer(), c.explanationDigest(), c.explanation(), c.selectionDigest(), certificateDigest,
        c.governingDocSha256(), c.trailers(), c.gateBody(), c.env(), gateV2, items, requester);
  }

  /** The {@code gate_and_document} commitment under a v8 or a v7 token, accepted as it stands. */
  private static String acceptedToken(CommitmentVersion v, Commitment c, String header) {
    String jws = token(v, SeamCrypto.recomputeCommitmentDigest(v, c, true), header);
    return jws;
  }

  /** F1: a v8 Gate digest beside no Gate body is refused, never read as a digest-only Gate. */
  @Test
  void audit188GateDigestWithoutItsBody() {
    Commitment c = fieldsOf("gate_and_document");
    String jws = acceptedToken(CommitmentVersion.V8, c, HEADER);
    assertTrue(SeamCrypto.verifyTct(ISSUER, jws, c, SealKeyTokens.IAT));
    Commitment stripped = with(c, GateBlockV3.gateSealDigest(c.gateV2()), null, c.items(), c.requester());
    assertFalse(SeamCrypto.verifyTct(ISSUER, jws, stripped, SealKeyTokens.IAT));
    assertThrows(
        RuntimeException.class,
        () -> SeamCrypto.recomputeCommitmentDigest(CommitmentVersion.V8, stripped, true));
  }

  /** F2: items, critical types and a requester are refused on a v5, v6 or v7 statement. */
  @Test
  void audit188PublicFieldNeedsV8() {
    Commitment c = fieldsOf("gate_and_document");
    String v7 = acceptedToken(CommitmentVersion.V7, c, HEADER);
    assertTrue(SeamCrypto.verifyTct(ISSUER, v7, c, SealKeyTokens.IAT));
    SealedItems.Field items = fieldsOf("hashes_only").items();
    SealedRequester.Field requester = fieldsOf("hash_only_requester").requester();
    List<Commitment> added =
        List.of(
            with(c, c.certificateDigest(), c.gateV2(), items, null),
            with(c, c.certificateDigest(), c.gateV2(), new SealedItems.Field(null, List.of(0x8001), null), null),
            with(c, c.certificateDigest(), c.gateV2(), null, requester));
    for (Commitment a : added) {
      assertFalse(SeamCrypto.verifyTct(ISSUER, v7, a, SealKeyTokens.IAT));
      for (CommitmentVersion v : CommitmentVersion.values()) {
        if (v == CommitmentVersion.V8) continue;
        assertEquals(
            "public_field_needs_v8",
            rule(v.name(), () -> SeamCrypto.recomputeCommitmentDigest(v, a, true)));
      }
    }
    List<CommitmentDigestFields> fields =
        List.of(
            new CommitmentDigestFields(null, null, null, null, new byte[32], null, null),
            new CommitmentDigestFields(null, null, null, null, null, List.of(0x8001), null),
            new CommitmentDigestFields(null, null, null, null, null, null, new byte[32]));
    Commitment bare = with(c, null, null, null, null);
    for (CommitmentDigestFields f : fields) {
      for (CommitmentVersion v : CommitmentVersion.values()) {
        if (v == CommitmentVersion.V8) continue;
        assertEquals(
            "public_field_needs_v8",
            rule(v.name(), () -> SeamCrypto.commitmentDigest(v, bare, f)));
      }
    }
  }

  /** F4: the last second a long holds still finds its millisecond. */
  @Test
  void audit188SealedAtTheLastMillisecond() {
    String decision = "dec:acme:flow_1:l:019b0c4e-8f00-7abc-8def-0123456789ab";
    String jti = SeamCrypto.tctJti(decision, Long.MAX_VALUE);
    assertEquals(
        java.util.OptionalLong.of(Long.MAX_VALUE),
        CommitmentProof.sealedAtMs(decision, 9223372036854775L, jti));
    assertEquals(
        java.util.OptionalLong.empty(),
        CommitmentProof.sealedAtMs(decision, 9223372036854776L, jti));
  }

  /** F5: a v8 statement's protected header is exactly these bytes; an older one's is read as before. */
  @Test
  void audit188ExactHeaderForV8() {
    Commitment c = fieldsOf("gate_and_document");
    for (String header :
        List.of(
            "{\"typ\":\"aitp-tct+jwt\",\"alg\":\"EdDSA\"}",
            "{\"alg\":\"EdDSA\",\"typ\":\"aitp-tct+jwt\",\"crit\":[\"x\"]}")) {
      String v8 = acceptedToken(CommitmentVersion.V8, c, header);
      assertFalse(SeamCrypto.verifyTct(ISSUER, v8, c, SealKeyTokens.IAT), header);
      JsonObject proof = restProof(served("gate_and_document"));
      proof.add("signed_artifact", intList(v8.getBytes(StandardCharsets.US_ASCII)));
      assertEquals("tct_header", rule(header, () -> verify(proof, null)));
      String v7 = acceptedToken(CommitmentVersion.V7, c, header);
      assertTrue(SeamCrypto.verifyTct(ISSUER, v7, c, SealKeyTokens.IAT), header);
    }
    assertTrue(
        SeamCrypto.verifyTct(
            ISSUER, acceptedToken(CommitmentVersion.V8, c, HEADER), c, SealKeyTokens.IAT));
  }

  /** F8: a held item answers no to a salt of the wrong length, and a proof covers 1..=16 MiB. */
  @Test
  void audit188PartProofBounds() {
    byte[] salt = new byte[32];
    byte[] plain = "hello".getBytes(StandardCharsets.UTF_8);
    byte[] proof = SealedItems.partProof(salt, 1, 1, plain);
    var held = new SealedItems.Held(1, 1, 0, plain.length, 42, proof, new byte[32]);
    assertTrue(held.proves(salt, plain));
    assertFalse(held.proves(new byte[31], plain));
    assertFalse(held.proves(new byte[33], plain));
    var big = new SealedItems.Held(1, 1, 0, 16_777_217L, 42, proof, new byte[32]);
    assertFalse(big.proves(salt, new byte[16_777_217]));
    assertThrows(IllegalArgumentException.class, () -> SealedItems.partProof(salt, 1, 1, new byte[0]));
    assertThrows(
        IllegalArgumentException.class,
        () -> SealedItems.partProof(salt, 1, 1, new byte[16_777_217]));
    assertEquals(32, SealedItems.partProof(salt, 1, 1, new byte[16_777_216]).length);
  }
}
