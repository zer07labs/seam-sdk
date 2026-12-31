package com.zer07labs.seam;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;
import com.zer07labs.seam.GateBlockV2.GateAnswerFacts;
import com.zer07labs.seam.GateBlockV3.GateSealBody;
import com.zer07labs.seam.GateBlockV4.GateBodyV4;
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
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.OptionalLong;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Offline check of seamd's REST commitment proof, sealed under commitment digest v5, v6, v7 or v8. It
 * names the first rule a proof breaks. Twin of Python {@code verify_commitment_proof} and of {@code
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
   * caller gave none). {@code route} is {@code "person_decided"} for a valid seal kind 6, {@code
   * "person_decided_in_outage"} for a valid seal kind 7 and {@code null} otherwise; with a route, {@code participant} and {@code personAction} are the person's ({@code null}
   * otherwise). {@code sealKind} is the Gate seal kind of a v7 or v8 record ({@code null} when it carries
   * none). {@code votersVerified} counts the entries whose voter record was checked.
   *
   * <p>{@code contentState} says whether the proof showed everything the record seals, and {@code
   * requesterNotShown} that it names a requester only by its hash. {@code answer} is the answer yes:
   * verified and complete. A record can verify and still not be an answer, so test {@code answer}. Records
   * before v8 seal no such content and are complete.
   *
   * <p>{@code decidedAmount} is the amount the caller stated, from the items shown. {@code outage} is what
   * the server states of an outage of the model (seal kind 7): its own statement, which nothing here proves.
   * {@code contexts} are the names of the documents sent with the decision ({@link RightsStamp#compare}),
   * {@code null} for a decision without a selection, whose contexts only the seal event covers.
   *
   * <p>{@code gateAnswer} is {@code "read"} when the sealed answer was read, {@code "not_read"} when this SDK
   * cannot read it (an older or unknown answer: the seal kind was not checked against it), and {@code null}
   * for a record without an answer.
   *
   * <p>{@code statedBy} has one member per explanation entry, in order: {@code "caller"} for an evaluation or
   * a proposal without a voter record, which the caller stated, and {@code null} for every other entry.
   */
  public record CommitmentProofReport(
      boolean verified,
      String decisionId,
      String route,
      CommitmentVersion digestVersion,
      String sealKind,
      int votersVerified,
      String participant,
      String personAction,
      ContentState contentState,
      boolean requesterNotShown,
      boolean answer,
      SealedItems.DecidedAmount decidedAmount,
      GateBodyV4 outage,
      List<String> contexts,
      String gateAnswer,
      List<String> statedBy) {}

  /** What {@link #checkContent} read: the Gate body ({@code null} under v5/v6) and the route. */
  record Content(GateSealBody gate, String route) {}

  /**
   * What is checked on a commitment once its signed digest matches: the voter records, the seal kind
   * against its Gate block, the person-decision reader rule and the selection's winner. {@code bound} is a decision id the signed
   * token names, or {@code null}. {@code decision} is the session a caller asked for, or {@code null}; it
   * must be {@code bound}'s own. {@code selection} is the block {@code c}'s selection digest was
   * computed from.
   *
   * @throws CommitmentRefusal naming the first rule broken.
   */
  static Content checkContent(
      CommitmentVersion version,
      Commitment c,
      String issuerAid,
      String bound,
      VoterDecisionRef decision,
      SelectionBlock selection,
      String namespace) {
    SeamIds.DecisionId id = v2IdOf(bound);
    VoterDecisionRef session = id == null ? null : new VoterDecisionRef(id.tenant(), id.sessionId());
    if (decision != null) {
      if (session != null && !session.equals(decision)) throw refused("WrongDecision");
      session = decision;
    }
    // The record does not get to say its env: the decision id's placement names it.
    if (bound != null
        && SeamCrypto.readsGateV2(version)
        && (id == null || !id.env().equals(c.env()))) {
      throw refused("env_not_the_placements");
    }
    // A person_decision record's session is the reader rule's to check (content_mismatch), below.
    String failure =
        SeamCrypto.commitmentVotersFailure(c.explanation(), issuerAid, session, true, false);
    if (failure != null) throw refused(failure);

    GateSealBody gate = null;
    // Under v8 the Gate body is optional.
    if (SeamCrypto.readsGateV2(version) && c.gateV2() != null) {
      gate = GateBlockV3.decodeGateSealBody(c.gateV2());
      String kind = gate.sealKind();
      // Kinds 6 and 7 are checked inside the reader rule; the others here, when the block reads.
      if (kind != null && !gate.personSealed()) {
        GateAnswerFacts facts = PersonDecision.factsOf(gate);
        if (facts != null) {
          GateBlockV3.checkSealKind(kind, bound, gate.unitRef(), c.action(), facts);
        }
      }
    }
    String route = PersonDecision.checkPersonRoute(gate, c, bound, namespace);
    // From v8 the authority alone tells an exploration; the rule above only sees an `explore` part. A
    // decision in an outage has no answer that could be one.
    if (version == CommitmentVersion.V8 && PersonDecision.ROUTE_PERSON_DECIDED.equals(route)) {
      GateAnswerFacts facts = PersonDecision.factsOf(gate);
      if (facts == null || facts.byExploration()) {
        throw refused("seal_person_decided_with_explore");
      }
    }
    if (selection != null) {
      SelectionResult r = SeamCrypto.verifySelection(selection, c.explanation(), c.action());
      if (!r.ok()) throw refused(r.result());
    } else if (SeamCrypto.readsGateV2(version) && c.selectionDigest() != null) {
      // The runtime computes field 9 from the block, so a digest given alone hides the block.
      throw refused("selection_without_its_block");
    }
    return new Content(gate, route);
  }

  /** The id read as a v2 decision id, or {@code null} when it is not one. */
  private static SeamIds.DecisionId v2IdOf(String decisionId) {
    if (decisionId == null) return null;
    try {
      SeamIds.DecisionId id = SeamIds.parseDecisionId(decisionId);
      return id.form() == 2 ? id : null;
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
   * {@link #verifyCommitmentProof(String, String, String, String, long)} at the current time, with no
   * decision id.
   */
  public static CommitmentProofReport verifyCommitmentProof(String issuerAid, String proofJson) {
    return verifyCommitmentProof(
        issuerAid, proofJson, null, null, System.currentTimeMillis() / 1000);
  }

  /**
   * {@link #verifyCommitmentProof(String, String, String, String, long)} for a proof that is already
   * parsed. Prefer the text: a parser may have dropped a repeated member name before this reads it.
   *
   * @throws CommitmentProofRefused on any refusal.
   */
  public static CommitmentProofReport verifyCommitmentProof(
      String issuerAid, JsonElement proof, String decisionId, String namespace, long nowS) {
    String text;
    try {
      text = proof.toString();
    } catch (RuntimeException | StackOverflowError e) {
      throw malformed();
    }
    return verifyCommitmentProof(issuerAid, text, decisionId, namespace, nowS);
  }

  /**
   * Verify seamd's REST commitment proof ({@code {"commitment": {...}, "issuer_aid": ...}} or the bare
   * commitment object) against the PINNED {@code issuerAid}, offline. {@code proofJson} is the response's
   * own JSON text, read strictly: a repeated member name, a number past a double, a lone surrogate or
   * nesting past 127 levels is {@code proof_malformed}.
   *
   * <p>{@code decisionId} is the decision the caller expects this record to be, or {@code null}. It is
   * bound only when the signed token's {@code jti} names it at one millisecond of its {@code iat} second,
   * else {@code record_v7_decision_binding}. It then scopes the voter records to its session and rebuilds a
   * person's decision; without it a {@code person_decided} seal is refused ({@code
   * seal_person_decided_unchecked}). With {@code null}, under every version, no binding is checked and
   * the record is read as the runtime's public check reads it. A v7 or v8 record's {@code env}
   * must be the one the id's placement names ({@code env_not_the_placements}). {@code namespace}, when not null, must be the namespace of a person's
   * record. {@code nowS} is the clock for the token's {@code iat} and {@code exp}, each with the runtime's
   * 30 seconds.
   *
   * <p>{@code explanation_digest} is required ({@code explanation_digest_missing}). An absent or null
   * {@code explanation} is read as no entries, so a proof whose entries were removed
   * is refused ({@code explanation_digest_mismatch}).
   *
   * @throws CommitmentProofRefused on any refusal; {@code proof_malformed} when no more specific rule names
   *     it.
   */
  public static CommitmentProofReport verifyCommitmentProof(
      String issuerAid, String proofJson, String decisionId, String namespace, long nowS) {
    try {
      return verify(issuerAid, proofJson, decisionId, namespace, nowS);
    } catch (CommitmentProofRefused e) {
      throw e;
    } catch (CommitmentRefusal e) {
      throw refused(e.rule());
    } catch (RuntimeException | StackOverflowError e) {
      throw malformed();
    }
  }

  private static CommitmentProofReport verify(
      String issuerAid, String proofJson, String decisionId, String namespace, long nowS) {
    if (!SeamCrypto.isStrictJson(proofJson)) throw malformed();
    JsonObject root = object(JsonParser.parseString(proofJson));
    // A single-record export, which this reader does not read.
    if (root.has("record_export")) throw refused("record_export");
    if (root.get("commitment") instanceof JsonObject inner) {
      JsonElement named = member(root, "issuer_aid");
      if (named != null && !(isString(named) && named.getAsString().equals(issuerAid))) {
        throw refused("issuer_mismatch");
      }
      root = inner;
    }
    Parsed proof = parse(root);
    TctEnvelope token =
        orRule("tct_unverified", () -> SeamCrypto.tctEnvelope(issuerAid, proof.token(), nowS));
    CommitmentVersion version = matchDigest(proof, token);
    // No decision named: nothing to bind to, under every version, as the runtime's public check
    // (verify_sealed_commitment). A person's decision is still refused without one, by its own rule.
    if (decisionId != null && sealedAtMs(decisionId, token.iat(), token.jti()).isEmpty()) {
      throw refused("record_v7_decision_binding");
    }
    return readContent(proof, version, issuerAid, decisionId, namespace);
  }

  /** A proof's own fields, before any signature is checked. {@code selection} may be {@code null}. */
  record Parsed(Commitment commitment, SelectionBlock selection, String token) {}

  static Parsed parse(JsonObject root) {
    Commitment c = commitmentOf(root);
    SelectionBlock selection = selectionOf(member(root, "selection"));
    String tct = signedArtifact(root);
    if (tct.isEmpty()) throw refused("signed_artifact_missing");
    try {
      SeamCrypto.commitmentExplanationDigest(c);
    } catch (IllegalArgumentException e) {
      throw refused("explanation_digest_mismatch");
    }
    return new Parsed(c, selection, tct);
  }

  /** The version the verified token's statement names, once the proof's fields give its digest. */
  static CommitmentVersion matchDigest(Parsed proof, TctEnvelope token) {
    Commitment c = proof.commitment();
    SelectionBlock selection = proof.selection();
    CommitmentVersion version = SeamCrypto.selectFromExtObject(token.ext());
    // The record's own rules come first, then its selection block, which field 9 is computed from.
    String unselected = digestOf(version, c);
    String expected =
        selection == null
            ? unselected
            : digestOf(version, c.withSelectionDigest(selectionDigest(selection)));
    if (!token.commitmentDigest().equals(expected)) throw refused("commitment_digest_mismatch");
    return version;
  }

  /** What is read once the digest and the binding hold: env, voters, seal kind, person, selection. */
  static CommitmentProofReport readContent(
      Parsed proof,
      CommitmentVersion version,
      String issuerAid,
      String decisionId,
      String namespace) {
    Commitment c = proof.commitment();
    SelectionBlock selection = proof.selection();
    Content content = checkContent(version, c, issuerAid, decisionId, null, selection, namespace);

    int voters = 0;
    ExplanationEntry person = null;
    for (ExplanationEntry e : c.explanation()) {
      if (e.voterVerification() != null) voters++;
      if (person == null && PersonDecision.KIND.equals(e.kind())) person = e;
    }
    if (content.route() == null) person = null;
    ContentState state = contentState(c.items());
    return new CommitmentProofReport(
        true,
        decisionId,
        content.route(),
        version,
        content.gate() == null ? null : content.gate().sealKind(),
        voters,
        person == null ? null : person.participant(),
        person == null ? null : person.value(),
        state,
        c.requester() != null && c.requester().raw() == null,
        state == ContentState.COMPLETE,
        c.items() == null || c.items().raw() == null
            ? null
            : SealedItems.decode(c.items().raw()).decidedAmount(),
        content.gate() == null ? null : content.gate().v4(),
        selection == null
            ? null
            : selection.context().stream().map(SelectionContext::ctxRef).toList(),
        PersonDecision.answerWord(content.gate()),
        // `toList` keeps a null, which `List.of` refuses.
        c.explanation().stream().map(CommitmentProof::statedBy).toList());
  }

  private static String statedBy(ExplanationEntry e) {
    boolean unproved = e.voterVerification() == null;
    return unproved && (e.kind().equals("evaluation") || e.kind().equals("proposal")) ? "caller" : null;
  }

  /** A proof never carries a held part, so a record with one is not shown whole. */
  static ContentState contentState(SealedItems.Field items) {
    if (items == null) return ContentState.COMPLETE;
    boolean shown = items.raw() != null && !items.criticalTypes().contains(SealedItems.HELD);
    return shown ? ContentState.COMPLETE : ContentState.NOT_SHOWN;
  }

  private static String digestOf(CommitmentVersion version, Commitment c) {
    return orRule(
        "commitment_unreadable",
        () -> SeamCrypto.recomputeCommitmentDigest(version, c, true));
  }

  private static byte[] selectionDigest(SelectionBlock b) {
    return orRule("commitment_unreadable", () -> SeamCrypto.selectionDigest(b));
  }

  /** The millisecond of the {@code iat} second at which {@code jti} names this decision, if any. */
  static OptionalLong sealedAtMs(String decisionId, long iat, String jti) {
    if (iat < 0 || iat > Long.MAX_VALUE / 1000) return OptionalLong.empty();
    long base = iat * 1000;
    // The last second a long holds is cut short at Long.MAX_VALUE: count up without overflowing.
    for (long k = 0; k < 1000 && k <= Long.MAX_VALUE - base; k++) {
      if (SeamCrypto.tctJti(decisionId, base + k).equals(jti)) return OptionalLong.of(base + k);
    }
    return OptionalLong.empty();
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
   * checked ({@code proof_malformed}). Absent or null entries are no entries. The published digest is
   * required and never trusted alone, or removed entries would go unseen.
   */
  static Commitment commitmentOf(JsonObject o) {
    JsonElement entries = member(o, "explanation");
    if (entries != null && !entries.isJsonArray()) throw malformed();
    String env = optionalText(o, "env");
    byte[] published = bytes(o, "explanation_digest");
    if (published == null || published.length == 0) throw refused("explanation_digest_missing");
    SealedFields sealed = sealedFields(o, BytesForm.REST);
    return new Commitment(
        requiredText(o, "id"),
        requiredText(o, "action"),
        requiredText(o, "authority"),
        optionalText(o, "supersedes"),
        requiredText(o, "auth_method"),
        requiredText(o, "trust_basis"),
        text(o, "committer"),
        published,
        entries == null ? List.of() : list(entries, CommitmentProof::entry),
        null,
        null,
        bytes(o, "governing_doc_sha256"),
        null,
        gateBytes(o, "gate"),
        env,
        gateBytes(o, "gate_v2"),
        sealed.items(),
        sealed.requester());
  }

  /** How a JSON writes bytes: seamd's REST surface a list of integers, a bundle lowercase hex. */
  enum BytesForm {
    REST,
    BUNDLE
  }

  /** A v8 commitment's {@code items} and {@code requester}, each {@code null} when absent. */
  record SealedFields(SealedItems.Field items, SealedRequester.Field requester) {}

  /** Both are new in v8, so they have one bytes form and no null: anything else is {@code json_field}. */
  static SealedFields sealedFields(JsonObject o, BytesForm form) {
    try {
      SealedItems.Field items = null;
      SealedRequester.Field requester = null;
      if (o.has("items")) {
        JsonObject f = object(o.get("items"));
        items =
            new SealedItems.Field(
                sealedBytes(f.get("digest"), form),
                list(f.get("critical_types"), CommitmentProof::criticalType),
                f.has("raw") ? sealedBytes(f.get("raw"), form) : null);
      }
      if (o.has("requester")) {
        JsonObject f = object(o.get("requester"));
        requester =
            new SealedRequester.Field(
                sealedBytes(f.get("digest"), form),
                f.has("raw") ? sealedBytes(f.get("raw"), form) : null);
      }
      return new SealedFields(items, requester);
    } catch (CommitmentProofRefused e) {
      throw refused("json_field");
    }
  }

  /** Any 32-bit number is well formed; which types may stand there is the items rules' to say. */
  private static int criticalType(JsonElement e) {
    if (!isNumber(e)) throw malformed();
    return unsigned(e.getAsString(), 32).intValue();
  }

  private static byte[] sealedBytes(JsonElement e, BytesForm form) {
    if (form == BytesForm.REST) return byteArray(e);
    return hexBytes(string(e));
  }

  private static byte[] hexBytes(String hex) {
    if (!hex.equals(hex.toLowerCase(Locale.ROOT))) throw malformed();
    try {
      return HexFormat.of().parseHex(hex);
    } catch (IllegalArgumentException bad) {
      throw malformed();
    }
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

  /** The {@code selection} block, an object only; {@code null} when absent. */
  static SelectionBlock selectionOf(JsonElement json) {
    if (json == null) return null;
    JsonObject o = object(json);
    byte[] rules = bytes(o, "rules_digest");
    if (rules == null || rules.length != 32) throw malformed();
    return new SelectionBlock(
        text(o, "rule"),
        u32(o, "rule_version"),
        u32(o, "default_weight"),
        listOrEmpty(
            o,
            "weights",
            w -> new SelectionWeight(text(object(w), "participant"), u32(object(w), "weight"))),
        text(o, "tie"),
        text(o, "abstention"),
        u32(o, "min_ballots"),
        text(o, "policy_version"),
        rules,
        listOrEmpty(o, "participants", CommitmentProof::string),
        listOrEmpty(o, "on_behalf_of", CommitmentProof::string),
        listOrEmpty(
            o,
            "context",
            x -> new SelectionContext(text(object(x), "ctx_ref"), text(object(x), "content_hash"))),
        text(o, "winner_proposal_id"),
        bytes(o, "statement_digest"));
  }

  /** The token, from its UTF-8 bytes; {@code ""} when absent. */
  private static String signedArtifact(JsonObject o) {
    try {
      return StandardCharsets.UTF_8
          .newDecoder()
          .decode(ByteBuffer.wrap(bytesOrEmpty(o, "signed_artifact")))
          .toString();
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

  private static <T> List<T> listOrEmpty(JsonObject o, String key, Function<JsonElement, T> each) {
    JsonElement e = member(o, key);
    return e == null ? List.of() : list(e, each);
  }

  private static String string(JsonElement e) {
    if (!isString(e)) throw malformed();
    return e.getAsString();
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
    return e == null ? null : string(e);
  }

  private static String text(JsonObject o, String key) {
    String text = optionalText(o, key);
    return text == null ? "" : text;
  }

  /** The digest's word for an enum given by that word or by its proto name. */
  private static String word(String v, String prefix) {
    return v.startsWith(prefix) ? v.substring(prefix.length()).toLowerCase(Locale.ROOT) : v;
  }

  private static final Pattern INTEGER = Pattern.compile("0|[1-9][0-9]{0,19}");

  /** Digits only, in {@code 0..=2^bits-1}: no sign, fraction, exponent or leading zero. */
  private static BigInteger unsigned(String digits, int bits) {
    if (!INTEGER.matcher(digits).matches()) throw malformed();
    BigInteger v = new BigInteger(digits);
    if (v.bitLength() > bits) throw malformed();
    return v;
  }

  /** A JSON integer, or its decimal text as protobuf's JSON writes a 64-bit one. Absent is 0. */
  private static long unsigned(JsonObject o, String key, int bits) {
    JsonElement e = member(o, key);
    if (e == null) return 0;
    if (!isString(e) && !isNumber(e)) throw malformed();
    return unsigned(e.getAsString(), bits).longValue();
  }

  private static long u64(JsonObject o, String key) {
    return unsigned(o, key, 64);
  }

  private static long u32(JsonObject o, String key) {
    return unsigned(o, key, 32);
  }

  private static byte[] byteArray(JsonElement e) {
    List<Integer> values =
        list(
            e,
            x -> {
              if (!isNumber(x)) throw malformed();
              return unsigned(x.getAsString(), 8).intValue();
            });
    byte[] out = new byte[values.size()];
    for (int i = 0; i < out.length; i++) out[i] = values.get(i).byteValue();
    return out;
  }

  /** Bytes as an array of integers or as padded standard base64; {@code null} when absent. */
  private static byte[] bytes(JsonObject o, String key) {
    JsonElement e = member(o, key);
    if (e == null) return null;
    if (!isString(e)) return byteArray(e);
    try {
      byte[] b = Base64.getDecoder().decode(e.getAsString());
      // Java's decoder also takes missing padding and stray trailing bits.
      if (Base64.getEncoder().encodeToString(b).equals(e.getAsString())) return b;
    } catch (IllegalArgumentException bad) {
      // refused below
    }
    throw malformed();
  }

  /** A Gate body: lowercase hex, an array of integers, or an object whose {@code body} is bytes. */
  private static byte[] gateBytes(JsonObject o, String key) {
    JsonElement e = member(o, key);
    if (e instanceof JsonObject block) return bytesOrEmpty(block, "body");
    if (e == null || !isString(e)) return bytes(o, key);
    return hexBytes(e.getAsString());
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
