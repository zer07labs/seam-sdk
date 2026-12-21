package com.zer07labs.seam;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonPrimitive;
import com.zer07labs.seam.GateBlockV2.GateAnswerFacts;
import com.zer07labs.seam.GateBlockV3.GateSealBody;
import com.zer07labs.seam.SeamCrypto.Commitment;
import com.zer07labs.seam.SeamCrypto.CommitmentRefusal;
import com.zer07labs.seam.SeamCrypto.CommitmentVersion;
import com.zer07labs.seam.SeamCrypto.ExplanationEntry;
import com.zer07labs.seam.SeamCrypto.SelectionBlock;
import com.zer07labs.seam.SeamCrypto.SelectionContext;
import com.zer07labs.seam.SeamCrypto.SelectionResult;
import com.zer07labs.seam.SeamCrypto.SelectionWeight;
import com.zer07labs.seam.SeamCrypto.TctEnvelope;
import com.zer07labs.seam.SeamCrypto.VoterDecisionRef;
import com.zer07labs.seam.SeamCrypto.VoterVerification;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Offline check of seamd's REST commitment proof, sealed under commitment digest v5, v6 or v7. It names
 * the first rule a proof breaks. Twin of Python {@code verify_commitment_proof} and of {@code
 * seam-verify}'s {@code record_v7}.
 */
public final class CommitmentProof {
  private CommitmentProof() {}

  /** A proof that does not verify. {@link #rule()} names the first rule it breaks. */
  public static final class CommitmentProofRefused extends CommitmentRefusal {
    private static final long serialVersionUID = 1L;

    public CommitmentProofRefused(String rule) {
      super(rule);
    }
  }

  /**
   * A verified proof. {@code decisionId} is the decision the record is bound to ({@code null} when the
   * caller gave none). {@code route} is {@code "person_decided"} for a valid seal kind 6 and {@code null}
   * otherwise; then {@code participant} and {@code personAction} are the person's ({@code null}
   * otherwise). {@code sealKind} is the Gate seal kind of a v7 record ({@code null} when it carries none).
   * {@code votersVerified} counts the entries whose voter record was checked.
   */
  public record CommitmentProofReport(
      boolean verified,
      String decisionId,
      String route,
      CommitmentVersion digestVersion,
      String sealKind,
      int votersVerified,
      String participant,
      String personAction) {}

  /** What {@link #checkContent} read: the Gate body ({@code null} under v5/v6) and the route. */
  record Content(GateSealBody gate, String route) {}

  /**
   * What is checked on a commitment once its signed digest matches: the voter records, the seal kind
   * against its Gate block and the person-decision reader rule. {@code bound} is a decision id the signed
   * token names, or {@code null}. {@code decision} is the session a caller asked for, or {@code null}; it
   * must be {@code bound}'s own.
   *
   * @throws CommitmentRefusal naming the first rule broken.
   */
  static Content checkContent(
      CommitmentVersion version,
      Commitment c,
      String issuerAid,
      String bound,
      VoterDecisionRef decision,
      String namespace) {
    VoterDecisionRef session = sessionOf(bound);
    if (decision != null) {
      if (session != null && !session.equals(decision)) throw refused("WrongDecision");
      session = decision;
    }
    // A person_decision record's session is the reader rule's to check (content_mismatch), below.
    String failure =
        SeamCrypto.commitmentVotersFailure(c.explanation(), issuerAid, session, true, false);
    if (failure != null) throw refused(failure);

    GateSealBody gate = null;
    if (version == CommitmentVersion.V7) {
      gate = GateBlockV3.decodeGateSealBody(c.gateV2());
      String kind = gate.sealKind();
      // Kind 6 is checked inside the reader rule; the others here, when the block reads.
      if (bound != null && kind != null && !GateBlockV3.PERSON_DECIDED.equals(kind)) {
        GateAnswerFacts facts = PersonDecision.factsOf(gate);
        if (facts != null) {
          GateBlockV3.checkSealKind(kind, bound, gate.unitRef(), c.action(), facts);
        }
      }
    }
    return new Content(gate, PersonDecision.checkPersonRoute(gate, c, bound, namespace));
  }

  private static VoterDecisionRef sessionOf(String decisionId) {
    if (decisionId == null) return null;
    try {
      SeamIds.DecisionId id = SeamIds.parseDecisionId(decisionId);
      return id.form() == 2 ? new VoterDecisionRef(id.tenant(), id.sessionId()) : null;
    } catch (SeamIds.InvalidDecisionIdException e) {
      return null;
    }
  }

  /**
   * {@link #verifyCommitmentProof(String, JsonElement, String, String, long)} at the current time, with no
   * decision id: a record a person decided is refused ({@code seal_person_decided_unchecked}).
   */
  public static CommitmentProofReport verifyCommitmentProof(String issuerAid, JsonElement proof) {
    return verifyCommitmentProof(
        issuerAid, proof, null, null, System.currentTimeMillis() / 1000);
  }

  /**
   * Verify seamd's REST commitment proof ({@code {"commitment": {...}, "issuer_aid": ...}} or the bare
   * commitment object) against the PINNED {@code issuerAid}, offline.
   *
   * <p>{@code decisionId} is the decision the caller expects this record to be, or {@code null}. It is
   * bound only when the signed token's {@code jti} names it at one millisecond of its {@code iat} second,
   * else {@code record_v7_decision_binding}. It then scopes the voter records to its session and rebuilds a
   * person's decision; without it a {@code person_decided} seal is refused ({@code
   * seal_person_decided_unchecked}). {@code namespace}, when not null, must be the namespace of a person's
   * record. {@code nowS} is the clock for the token's {@code exp}.
   *
   * <p>An absent or null {@code explanation} is read as no entries, so a proof whose entries were removed
   * is refused ({@code explanation_digest_mismatch}).
   *
   * @throws CommitmentProofRefused on any refusal; {@code proof_malformed} when no more specific rule names
   *     it.
   */
  public static CommitmentProofReport verifyCommitmentProof(
      String issuerAid, JsonElement proof, String decisionId, String namespace, long nowS) {
    try {
      return verify(issuerAid, proof, decisionId, namespace, nowS);
    } catch (CommitmentProofRefused e) {
      throw e;
    } catch (CommitmentRefusal e) {
      throw refused(e.rule());
    } catch (RuntimeException e) {
      throw malformed();
    }
  }

  private static CommitmentProofReport verify(
      String issuerAid, JsonElement proof, String decisionId, String namespace, long nowS) {
    JsonObject root = object(proof);
    if (root.get("commitment") instanceof JsonObject inner) {
      JsonElement named = member(root, "issuer_aid");
      if (named != null && !(isString(named) && named.getAsString().equals(issuerAid))) {
        throw refused("issuer_mismatch");
      }
      root = inner;
    }
    Commitment c = commitmentOf(root);
    String tct = signedArtifact(member(root, "signed_artifact"));
    if (tct.isEmpty()) throw refused("signed_artifact_missing");
    try {
      SeamCrypto.requireUtf8Entries(c.explanation());
      SeamCrypto.commitmentExplanationDigest(c);
    } catch (IllegalArgumentException e) {
      throw refused("explanation_digest_mismatch");
    }
    TctEnvelope token = orRule("tct_unverified", () -> SeamCrypto.tctEnvelope(issuerAid, tct, nowS));

    CommitmentVersion version = SeamCrypto.selectFromExtObject(token.ext());
    // The record's own rules come first, then its selection block, which field 9 is computed from.
    String unselected = digestOf(version, c);
    JsonElement selected = member(root, "selection");
    SelectionBlock selection = selected == null ? null : selectionOf(selected);
    String expected =
        selection == null
            ? unselected
            : digestOf(version, c.withSelectionDigest(selectionDigest(selection)));
    if (!token.commitmentDigest().equals(expected)) throw refused("commitment_digest_mismatch");

    if (decisionId != null && !namesDecision(decisionId, token.iat(), token.jti())) {
      throw refused("record_v7_decision_binding");
    }
    Content content = checkContent(version, c, issuerAid, decisionId, null, namespace);
    if (selection != null) {
      SelectionResult r = SeamCrypto.verifySelection(selection, c.explanation(), c.action());
      if (!r.ok()) throw refused(r.result());
    }

    int voters = 0;
    ExplanationEntry person = null;
    for (ExplanationEntry e : c.explanation()) {
      if (e.voterVerification() != null) voters++;
      if (person == null && PersonDecision.KIND.equals(e.kind())) person = e;
    }
    if (!PersonDecision.ROUTE_PERSON_DECIDED.equals(content.route())) person = null;
    return new CommitmentProofReport(
        true,
        decisionId,
        content.route(),
        version,
        content.gate() == null ? null : content.gate().sealKind(),
        voters,
        person == null ? null : person.participant(),
        person == null ? null : person.value());
  }

  private static String digestOf(CommitmentVersion version, Commitment c) {
    return orRule(
        "commitment_unreadable",
        () -> {
          String digest = SeamCrypto.recomputeCommitmentDigest(version, c, true);
          SeamCrypto.requireUtf8Texts(c);
          return digest;
        });
  }

  private static byte[] selectionDigest(SelectionBlock b) {
    return orRule(
        "commitment_unreadable", () -> SeamCrypto.selectionDigest(SeamCrypto.selectionBody(b)));
  }

  /** The {@code jti} is {@code tctJti(decisionId, ms)} for one millisecond of the {@code iat} second. */
  private static boolean namesDecision(String decisionId, long iat, String jti) {
    for (int k = 0; k < 1000; k++) {
      long ms = iat * 1000 + k;
      if (ms >= 0 && SeamCrypto.tctJti(decisionId, ms).equals(jti)) return true;
    }
    return false;
  }

  /** Runs {@code step}: its own rule stands, and any other failure is refused as {@code rule}. */
  private static <T> T orRule(String rule, Supplier<T> step) {
    try {
      return step.get();
    } catch (CommitmentRefusal e) {
      throw e;
    } catch (RuntimeException e) {
      throw refused(rule);
    }
  }

  // ── the proof JSON ──────────────────────────────────────────────────────────────────────────

  /**
   * seamd's proof JSON as the commitment the digest, voter and route checks read. Every member is type
   * checked ({@code proof_malformed}). The entries are mandatory: absent or null is no entries.
   */
  static Commitment commitmentOf(JsonObject o) {
    JsonElement entries = member(o, "explanation");
    if (entries != null && !entries.isJsonArray()) throw malformed();
    String env = optionalText(o, "env");
    JsonElement selection = member(o, "selection");
    if (selection != null && selection.isJsonPrimitive() && !isString(selection)) {
      throw malformed();
    }
    byte[] published = bytes(o, "explanation_digest");
    return new Commitment(
        requiredText(o, "id"),
        requiredText(o, "action"),
        requiredText(o, "authority"),
        optionalText(o, "supersedes"),
        requiredText(o, "auth_method"),
        requiredText(o, "trust_basis"),
        text(o, "committer"),
        published == null || published.length == 0 ? null : published,
        entries == null ? List.of() : list(entries, CommitmentProof::entry),
        null,
        null,
        bytes(o, "governing_doc_sha256"),
        null,
        bytes(o, "gate"),
        env,
        bytes(o, "gate_v2"));
  }

  private static ExplanationEntry entry(JsonElement json) {
    JsonObject o = object(json);
    JsonElement confidence = member(o, "confidence");
    if (confidence != null && !isNumber(confidence)) throw malformed();
    JsonElement record = member(o, "voter_verification");
    return new ExplanationEntry(
        word(requiredText(o, "kind"), "EXPLANATION_KIND_"),
        text(o, "participant"),
        text(o, "proposal_id"),
        text(o, "value"),
        text(o, "reason"),
        confidence == null ? null : confidence.getAsDouble(),
        optionalText(o, "rationale_ref"),
        record == null ? null : voterRecord(object(record)));
  }

  private static VoterVerification voterRecord(JsonObject o) {
    return new VoterVerification(
        word(requiredText(o, "method"), "VOTER_VERIFICATION_"),
        text(o, "principal"),
        bytesOrEmpty(o, "content_digest"),
        u64(o, "issued_at_ms"),
        u64(o, "expires_at_ms"),
        bytesOrEmpty(o, "signature"),
        bytesOrEmpty(o, "signer_certificate"),
        text(o, "tenant"),
        text(o, "namespace"),
        text(o, "session_id"),
        u64(o, "opened_at_millis"),
        text(o, "issuer"),
        text(o, "audience"),
        u64(o, "accepted_at_ms"));
  }

  /** The {@code selection} block; any member that does not read is {@code commitment_unreadable}. */
  private static SelectionBlock selectionOf(JsonElement json) {
    try {
      return selectionBlock(json);
    } catch (RuntimeException e) {
      throw refused("commitment_unreadable");
    }
  }

  private static SelectionBlock selectionBlock(JsonElement json) {
    JsonObject o = object(json);
    return new SelectionBlock(
        utf8Text(o.get("rule")),
        u32(o.get("rule_version")),
        u32(o.get("default_weight")),
        list(
            o.get("weights"),
            w -> {
              JsonElement[] p = pair(w, "participant", "weight");
              return new SelectionWeight(utf8Text(p[0]), u32(p[1]));
            }),
        utf8Text(o.get("tie")),
        utf8Text(o.get("abstention")),
        u32(o.get("min_ballots")),
        utf8Text(o.get("policy_version")),
        bytes(o, "rules_digest"),
        list(o.get("participants"), CommitmentProof::utf8Text),
        list(o.get("on_behalf_of"), CommitmentProof::utf8Text),
        list(
            o.get("context"),
            x -> {
              JsonElement[] p = pair(x, "ctx_ref", "content_hash");
              boolean none = p[1] == null || p[1].isJsonNull();
              return new SelectionContext(utf8Text(p[0]), none ? "" : utf8Text(p[1]));
            }),
        utf8Text(o.get("winner_proposal_id")));
  }

  private static JsonElement[] pair(JsonElement e, String first, String second) {
    if (e instanceof JsonArray a && a.size() == 2) return new JsonElement[] {a.get(0), a.get(1)};
    JsonObject o = object(e);
    return new JsonElement[] {o.get(first), o.get(second)};
  }

  /** The token: a string, or its UTF-8 bytes as an array; {@code ""} when absent. */
  private static String signedArtifact(JsonElement e) {
    if (e == null) return "";
    if (isString(e)) return e.getAsString();
    try {
      return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(byteArray(e))).toString();
    } catch (CharacterCodingException bad) {
      throw refused("tct_not_compact_jws");
    }
  }

  /** The member, or {@code null} when it is absent or JSON null. */
  private static JsonElement member(JsonObject o, String key) {
    JsonElement e = o.get(key);
    return e == null || e.isJsonNull() ? null : e;
  }

  private static JsonObject object(JsonElement e) {
    if (e instanceof JsonObject o) return o;
    throw malformed();
  }

  private static <T> List<T> list(JsonElement e, Function<JsonElement, T> each) {
    if (!(e instanceof JsonArray a)) throw malformed();
    List<T> out = new ArrayList<>(a.size());
    for (JsonElement x : a) out.add(each.apply(x));
    return out;
  }

  private static boolean isString(JsonElement e) {
    return e instanceof JsonPrimitive p && p.isString();
  }

  private static boolean isNumber(JsonElement e) {
    return e instanceof JsonPrimitive p && p.isNumber();
  }

  private static String requiredText(JsonObject o, String key) {
    String text = optionalText(o, key);
    if (text == null) throw malformed();
    return text;
  }

  private static String optionalText(JsonObject o, String key) {
    JsonElement e = member(o, key);
    if (e == null) return null;
    if (!isString(e)) throw malformed();
    return e.getAsString();
  }

  private static String text(JsonObject o, String key) {
    String text = optionalText(o, key);
    return text == null ? "" : text;
  }

  private static String utf8Text(JsonElement e) {
    if (!isString(e) || SeamIds.hasLoneSurrogate(e.getAsString())) {
      throw malformed();
    }
    return e.getAsString();
  }

  /** The digest's word for an enum given by that word or by its proto name. */
  private static String word(String v, String prefix) {
    return v.startsWith(prefix) ? v.substring(prefix.length()).toLowerCase(Locale.ROOT) : v;
  }

  private static final Pattern INTEGER = Pattern.compile("-?(0|[1-9][0-9]{0,39})");

  /** A JSON integer in {@code 0..=2^bits-1}: never a bool, a string or a number written {@code 1.0}. */
  private static BigInteger unsigned(JsonElement e, int bits) {
    if (!isNumber(e) || !INTEGER.matcher(e.getAsString()).matches()) throw malformed();
    BigInteger v = new BigInteger(e.getAsString());
    if (v.signum() < 0 || v.bitLength() > bits) throw malformed();
    return v;
  }

  private static long u64(JsonObject o, String key) {
    JsonElement e = member(o, key);
    return e == null ? 0 : unsigned(e, 64).longValue();
  }

  private static long u32(JsonElement e) {
    return unsigned(e, 32).longValue();
  }

  private static byte[] byteArray(JsonElement e) {
    List<Integer> values = list(e, x -> unsigned(x, 8).intValue());
    byte[] out = new byte[values.size()];
    for (int i = 0; i < out.length; i++) out[i] = values.get(i).byteValue();
    return out;
  }

  /** Bytes as an array of integers or as hex; {@code null} when absent. */
  private static byte[] bytes(JsonObject o, String key) {
    JsonElement e = member(o, key);
    if (e == null) return null;
    if (!isString(e)) return byteArray(e);
    try {
      return HexFormat.of().parseHex(e.getAsString());
    } catch (IllegalArgumentException bad) {
      throw malformed();
    }
  }

  private static byte[] bytesOrEmpty(JsonObject o, String key) {
    byte[] b = bytes(o, key);
    return b == null ? new byte[0] : b;
  }

  private static CommitmentProofRefused refused(String rule) {
    return new CommitmentProofRefused(rule);
  }

  private static CommitmentProofRefused malformed() {
    return refused("proof_malformed");
  }
}
