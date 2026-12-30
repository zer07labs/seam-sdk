package com.zer07labs.seam;

import com.zer07labs.seam.GateBlockV2.GateAnswerFacts;
import com.zer07labs.seam.GateBlockV3.GateSealBody;
import com.zer07labs.seam.SeamCrypto.CommitmentRefusal;
import com.zer07labs.seam.SeamCrypto.ExplanationEntry;
import com.zer07labs.seam.SeamCrypto.VoterVerification;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.math.ec.ECPoint;

/**
 * {@code seam-person-decision-v1}: a person's signed decision on a routed case, and the reader rule for
 * a record sealed {@code person_decided} (Gate seal kind 6; person-decision-runtime T2/T3).
 *
 * <p>Spec (seam-runtime, frozen): {@code docs/specs/person-decision.v1.md}. Vectors: {@code
 * conformance/person_decision_v1_vector.json} (the byte constructions, both signature algorithms and
 * the offline window) and {@code conformance/v7/person_decision_records.json} (runtime-minted
 * records). Twin of Python {@code seam_sdk._person_decision} and the person code in {@code
 * seam_sdk.crypto}.
 *
 * <pre>
 * F(x)    = u32_LE(len(x)) ‖ x
 * content = SHA-256( F("seam-person-decision-v1") ‖ F(tenant) ‖ F(namespace) ‖ F(decision_id)
 *                  ‖ case_digest[32] ‖ F(action) )
 * signed  = F("seam-person-decision-v1") ‖ F(issuer) ‖ F(audience) ‖ F(voter_aid) ‖ F(participant)
 *         ‖ content[32] ‖ be64(issued_at_ms) ‖ be64(expires_at_ms) ‖ F(reason)
 * </pre>
 *
 * <p>The signature is exactly 64 bytes, by the algorithm the voter AID pins: Ed25519 (strict) for
 * {@code aid:pubkey:[ed25519:]<b64url 32 B>}, or P-256 ES256 (one SHA-256 of {@code signed}, raw
 * {@code R ‖ S}, low-S only) for {@code aid:pubkey:p256:<b64url 33-byte compressed point>}. Every
 * time is an UNSIGNED 64-bit value carried in a Java {@code long}.
 */
public final class PersonDecision {
  private PersonDecision() {}

  /** The explanation kind word of a person's decision ({@code ExplanationKind} 6). */
  public static final String KIND = "person_decision";

  /** The domain tag, framed first in both {@code content} and {@code signed} (FROZEN). */
  public static final String DOMAIN = "seam-person-decision-v1";

  /**
   * The runtime's admission default for {@code expires_at_ms - issued_at_ms} ({@code
   * SEAM_PERSON_DECISION_MAX_LIFETIME_MS}). Admission only: no reader applies it.
   */
  public static final long MAX_LIFETIME_MS_DEFAULT = 15L * 60 * 1000;

  /** The clock skew every reader allows: {@code issued <= accepted + 60 s}. */
  public static final long MAX_SKEW_MS = 60L * 1000;

  /** The route a valid seal kind 6 reports. */
  public static final String ROUTE_PERSON_DECIDED = "person_decided";

  /**
   * The route a valid seal kind 7 reports. The person's choice is proven; that the model was out is the
   * server's statement.
   */
  public static final String ROUTE_PERSON_DECIDED_IN_OUTAGE = GateBlockV4.PERSON_DECIDED_IN_OUTAGE;

  private static final int SIG_LEN = 64;
  private static final String P256_PREFIX = "aid:pubkey:p256:";
  private static final String[] ED25519_PREFIXES = {"aid:pubkey:ed25519:", "aid:pubkey:"};

  /** The P-256 group order, for the explicit low-S rule. */
  private static final BigInteger P256_N =
      new BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16);

  private static final BigInteger P256_HALF_N = P256_N.shiftRight(1);
  private static final X9ECParameters P256 = CustomNamedCurves.getByName("secp256r1");
  private static final ECDomainParameters P256_DOMAIN = new ECDomainParameters(P256);

  // ── the byte constructions ────────────────────────────────────────────────────────────────────

  private static void frame(ByteArrayOutputStream out, byte[] x) {
    out.writeBytes(ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(x.length).array());
    out.writeBytes(x);
  }

  /**
   * The strict UTF-8 of a framed field. {@code String.getBytes(UTF_8)} would turn a lone surrogate into
   * {@code '?'}, so {@code "a\uD800b"} would frame as {@code "a?b"} and verify against a signature or
   * a content digest over that other string; a string with no UTF-8 form refuses instead (Python
   * raises {@code UnicodeEncodeError}, and a Rust {@code String} cannot hold one).
   *
   * @throws IllegalArgumentException when {@code s} is not well-formed UTF-16.
   */
  private static byte[] utf8(String s, String name) {
    Objects.requireNonNull(s, name);
    try {
      ByteBuffer b =
          StandardCharsets.UTF_8
              .newEncoder()
              .onMalformedInput(CodingErrorAction.REPORT)
              .onUnmappableCharacter(CodingErrorAction.REPORT)
              .encode(CharBuffer.wrap(s));
      byte[] out = new byte[b.remaining()];
      b.get(out);
      return out;
    } catch (CharacterCodingException e) {
      throw new IllegalArgumentException(
          name + " is not well-formed UTF-16 (a lone surrogate): it has no UTF-8 form", e);
    }
  }

  private static byte[] sha256(byte[] b) {
    try {
      return MessageDigest.getInstance("SHA-256").digest(b);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  /**
   * An answer's {@code inputs_hash} ({@code sha256:<64 lowercase hex>}) as its 32 raw bytes.
   *
   * @throws IllegalArgumentException on any other form.
   */
  public static byte[] caseDigestBytes(String caseDigest) {
    String hx =
        caseDigest != null && caseDigest.startsWith("sha256:")
            ? caseDigest.substring("sha256:".length())
            : "";
    if (hx.length() != 64 || !hx.chars().allMatch(c -> "0123456789abcdef".indexOf(c) >= 0)) {
      throw new IllegalArgumentException(
          "case_digest must be 'sha256:<64 lowercase hex>' or 32 raw bytes");
    }
    return HexFormat.of().parseHex(hx);
  }

  /**
   * {@code content} (32 raw bytes): what the person decided. {@code caseDigest} is the answer's
   * {@code inputs_hash} as 32 raw bytes; it is hashed raw, never framed.
   *
   * @throws IllegalArgumentException if {@code caseDigest} is not 32 bytes, or a string is not
   *     well-formed UTF-16 (a lone surrogate has no UTF-8 form).
   */
  public static byte[] content(
      String tenant, String namespace, String decisionId, byte[] caseDigest, String action) {
    if (caseDigest == null || caseDigest.length != 32) {
      throw new IllegalArgumentException("case_digest must be 32 bytes");
    }
    ByteArrayOutputStream m = new ByteArrayOutputStream();
    frame(m, DOMAIN.getBytes(StandardCharsets.US_ASCII));
    frame(m, utf8(tenant, "tenant"));
    frame(m, utf8(namespace, "namespace"));
    frame(m, utf8(decisionId, "decisionId"));
    m.writeBytes(caseDigest);
    frame(m, utf8(action, "action"));
    return sha256(m.toByteArray());
  }

  /** {@link #content(String, String, String, byte[], String)} over a {@code sha256:<hex>} digest. */
  public static byte[] content(
      String tenant, String namespace, String decisionId, String caseDigest, String action) {
    return content(tenant, namespace, decisionId, caseDigestBytes(caseDigest), action);
  }

  /**
   * {@code signed}: the exact bytes the person's key signs. {@code content} is {@link #content} (32
   * raw bytes, never framed); the times are unsigned {@code be64}; a {@code null} reason is {@code ""}.
   *
   * @throws IllegalArgumentException if {@code content} is not 32 bytes, or a string is not
   *     well-formed UTF-16 (a lone surrogate has no UTF-8 form).
   */
  public static byte[] signed(
      String issuer,
      String audience,
      String voterAid,
      String participant,
      byte[] content,
      long issuedAtMs,
      long expiresAtMs,
      String reason) {
    if (content == null || content.length != 32) {
      throw new IllegalArgumentException("content must be 32 bytes");
    }
    ByteArrayOutputStream m = new ByteArrayOutputStream();
    frame(m, DOMAIN.getBytes(StandardCharsets.US_ASCII));
    frame(m, utf8(issuer, "issuer"));
    frame(m, utf8(audience, "audience"));
    frame(m, utf8(voterAid, "voterAid"));
    frame(m, utf8(participant, "participant"));
    m.writeBytes(content);
    m.writeBytes(ByteBuffer.allocate(8).putLong(issuedAtMs).array());
    m.writeBytes(ByteBuffer.allocate(8).putLong(expiresAtMs).array());
    frame(m, utf8(reason == null ? "" : reason, "reason"));
    return m.toByteArray();
  }

  /**
   * Whether {@code signature} is {@code voterAid}'s over {@code signed}, by the algorithm the AID
   * pins: exactly 64 bytes; Ed25519 strict (a non-canonical {@code S}, or a small-order key or {@code
   * R}, refuses), or P-256 ES256 over one SHA-256 of {@code signed}, raw {@code R ‖ S}, with {@code 0
   * < R < n} and {@code 0 < S <= n/2} (a high-S twin refuses). An AID of any other form, or one that
   * does not decode, is {@code false}. Never throws.
   */
  public static boolean signatureOk(String voterAid, byte[] signed, byte[] signature) {
    try {
      if (voterAid == null || signed == null || signature == null) return false;
      if (signature.length != SIG_LEN) return false;
      if (voterAid.startsWith(P256_PREFIX)) {
        return p256Verify(voterAid.substring(P256_PREFIX.length()), signed, signature);
      }
      for (String prefix : ED25519_PREFIXES) {
        if (voterAid.startsWith(prefix)) {
          String rest = voterAid.substring(prefix.length());
          if (rest.indexOf(':') >= 0) return false;
          byte[] pk = SeamCrypto.b64urlDecodeStrict(rest);
          return pk != null && SeamCrypto.ed25519VerifyStrict(pk, signed, signature);
        }
      }
      return false;
    } catch (RuntimeException e) {
      return false;
    }
  }

  private static boolean p256Verify(String b64, byte[] signed, byte[] signature) {
    byte[] raw = SeamCrypto.b64urlDecodeStrict(b64);
    if (raw == null || raw.length != 33 || (raw[0] != 0x02 && raw[0] != 0x03)) return false;
    BigInteger r = new BigInteger(1, Arrays.copyOfRange(signature, 0, 32));
    BigInteger s = new BigInteger(1, Arrays.copyOfRange(signature, 32, 64));
    if (r.signum() <= 0 || r.compareTo(P256_N) >= 0) return false;
    if (s.signum() <= 0 || s.compareTo(P256_HALF_N) > 0) return false;
    // decodePoint decompresses by the parity byte and refuses an x off the field or the curve;
    // ECPublicKeyParameters refuses infinity and a point outside the group.
    ECPoint q = P256.getCurve().decodePoint(raw);
    ECDSASigner v = new ECDSASigner();
    v.init(false, new ECPublicKeyParameters(q, P256_DOMAIN));
    return v.verifySignature(sha256(signed), r, s);
  }

  /**
   * The frozen offline rule every reader applies: {@code issued <= expires}, {@code issued <=
   * accepted + 60 s} (unsigned 64-bit, saturating) and {@code accepted <= expires}. There is no
   * maximum lifetime offline.
   */
  public static boolean offlineWindowHolds(long issuedAtMs, long expiresAtMs, long acceptedAtMs) {
    long ceiling =
        Long.compareUnsigned(acceptedAtMs, -1L - MAX_SKEW_MS) > 0
            ? -1L
            : acceptedAtMs + MAX_SKEW_MS;
    return Long.compareUnsigned(issuedAtMs, expiresAtMs) <= 0
        && Long.compareUnsigned(issuedAtMs, ceiling) <= 0
        && Long.compareUnsigned(acceptedAtMs, expiresAtMs) <= 0;
  }

  /**
   * Why one sealed {@code person_decision} entry's voter record does not re-check offline, or {@code
   * null} when it does (the runtime's {@code VoterRecordFailure} names): {@code Missing}, {@code
   * UnsupportedMethod}, {@code Malformed} (a signer certificate, or the offline window does not hold
   * at {@code accepted_at_ms}) or {@code BadSignature}. Signed over the participant and reason as
   * sealed; whether {@code content_digest} is this record's is {@link #checkPersonRoute}'s. A signed
   * field with no UTF-8 form (a lone surrogate) was signed by no one: {@code BadSignature}, as
   * Python's reader reports it.
   */
  static String recordFailure(ExplanationEntry entry) {
    VoterVerification vv = entry.voterVerification();
    if (vv == null) return "Missing";
    if (!"pop".equals(vv.method())) return "UnsupportedMethod";
    try {
      boolean cert = vv.signerCertificate() != null && vv.signerCertificate().length != 0;
      if (cert || !offlineWindowHolds(vv.issuedAtMs(), vv.expiresAtMs(), vv.acceptedAtMs())) {
        return "Malformed";
      }
      byte[] m =
          signed(
              vv.issuer(),
              vv.audience(),
              vv.principal(),
              entry.participant(),
              vv.contentDigest(),
              vv.issuedAtMs(),
              vv.expiresAtMs(),
              entry.reason());
      return signatureOk(vv.principal(), m, vv.signature()) ? null : "BadSignature";
    } catch (RuntimeException e) {
      return "BadSignature";
    }
  }

  // ── the reader rule ──────────────────────────────────────────────────────────────────────────

  /**
   * A record that breaks person-decision.v1's reader rule. {@link #rule()} is the spec's rule name:
   * {@code seal_person_decided_unchecked}, a {@link GateBlockV3#checkSealKind} rule, {@code
   * route_without_person}, {@code person_decisions_too_many}, {@code person_decision_without_route},
   * {@code person_decision_malformed}, {@code person_decision_content_mismatch} or {@code
   * seal_answer_on_escalate}.
   */
  public static final class PersonRouteRefused extends CommitmentRefusal {
    private static final long serialVersionUID = 1L;

    public PersonRouteRefused(String rule) {
      super(rule);
    }
  }

  /** {@code read} or {@code not_read} for a Gate body with an answer, else {@code null}. */
  static String answerWord(GateSealBody gate) {
    if (gate == null || !gate.answered()) return null;
    return factsOf(gate) == null ? "not_read" : "read";
  }

  static GateAnswerFacts factsOf(GateSealBody gate) {
    try {
      return GateBlockV2.compactAnswerFacts(gate.sealableAnswer());
    } catch (RuntimeException e) {
      return null;
    }
  }

  /**
   * {@link #checkPersonRoute(GateSealBody, String, List, String, String)} over the raw Gate seal body
   * ({@code null} for an ungated record), decoded first ({@link GateBlockV3#decodeGateSealBody}).
   *
   * @throws CommitmentRefusal when the body does not decode.
   */
  public static String checkPersonRoute(
      byte[] gateBody,
      String action,
      List<ExplanationEntry> explanation,
      String decisionId,
      String namespace) {
    GateSealBody gate = gateBody == null ? null : GateBlockV3.decodeGateSealBody(gateBody);
    return checkPersonRoute(gate, action, explanation, decisionId, namespace);
  }

  /**
   * {@link #checkPersonRoute(GateSealBody, String, List, String, String)} over a sealed commitment's
   * {@code action} and {@code explanation}.
   */
  public static String checkPersonRoute(
      GateSealBody gate, SeamCrypto.Commitment commitment, String decisionId, String namespace) {
    return checkPersonRoute(
        gate, commitment.action(), commitment.explanation(), decisionId, namespace);
  }

  /**
   * person-decision.v1's reader rule over a record (seam-runtime {@code
   * person_reader::check_person_route}, same rules, same order). Returns {@link
   * #ROUTE_PERSON_DECIDED} for a valid kind 6, {@link #ROUTE_PERSON_DECIDED_IN_OUTAGE} for a valid kind 7
   * (the same rule, over the body's own case digest), {@code null} for any other record; throws {@link
   * PersonRouteRefused} naming the first rule broken.
   *
   * <p>{@code gate} is the record's Gate seal body ({@code null} for an ungated record). {@code action}
   * and {@code explanation} are the sealed commitment's. {@code decisionId} is the decision id the
   * record is BOUND to (a verified TCT's {@code jti} names it), never {@code Commitment.id}; {@code
   * null} when there is none, and then every kind 6 or 7 is {@code seal_person_decided_unchecked}.
   *
   * <p>SDK addition: with {@code namespace} (the caller's expected namespace, may be {@code null}),
   * the entry's record must name it, else {@code person_decision_content_mismatch}: a record header
   * carries no namespace, so only the caller can bind it.
   *
   * <p>This is the rule only: the entry's signature and offline window are the voter check's ({@link
   * SeamCrypto#verifyCommitmentVoters(List, String, SeamCrypto.VoterDecisionRef, boolean)} with
   * {@code personReader = true}); run both.
   */
  public static String checkPersonRoute(
      GateSealBody gate,
      String action,
      List<ExplanationEntry> explanation,
      String decisionId,
      String namespace) {
    String act = action == null ? "" : action;
    List<ExplanationEntry> entries = new ArrayList<>();
    if (explanation != null) {
      for (ExplanationEntry e : explanation) {
        if (e != null && KIND.equals(e.kind())) entries.add(e);
      }
    }
    String kind = gate == null ? null : gate.sealKind();
    if (gate == null || !gate.personSealed()) {
      if (!entries.isEmpty()) throw new PersonRouteRefused("person_decision_without_route");
      // An answered `answer` seal over a route. A block this reader cannot read is left to the
      // readers that already bind it (the TCT binds its bytes).
      if ("answer".equals(kind)) {
        GateAnswerFacts f = factsOf(gate);
        if (f != null && "escalate".equals(f.instruction())) {
          throw new PersonRouteRefused("seal_answer_on_escalate");
        }
      }
      return null;
    }
    SeamIds.DecisionId bound = null;
    if (decisionId != null) {
      try {
        bound = SeamIds.parseDecisionId(decisionId);
      } catch (IllegalArgumentException e) {
        bound = null;
      }
    }
    if (bound == null || bound.form() != 2) {
      throw new PersonRouteRefused("seal_person_decided_unchecked");
    }
    String decisionText = bound.toString();
    byte[] caseDigest;
    if (gate.v4() != null) {
      if (act.isEmpty()) throw new PersonRouteRefused("seal_empty_action");
      caseDigest = gate.v4().caseDigest();
    } else {
      GateAnswerFacts facts = factsOf(gate);
      if (facts == null) throw new PersonRouteRefused("seal_person_decided_unchecked");
      try {
        GateBlockV3.checkSealKind(kind, decisionText, gate.unitRef(), act, facts);
      } catch (CommitmentRefusal e) {
        throw new PersonRouteRefused(e.rule());
      }
      caseDigest = facts.inputsHash();
    }
    if (entries.isEmpty()) throw new PersonRouteRefused("route_without_person");
    if (entries.size() > 1) throw new PersonRouteRefused("person_decisions_too_many");
    ExplanationEntry e = entries.get(0);
    VoterVerification r = e.voterVerification();
    if (r == null) throw new PersonRouteRefused("person_decision_malformed");
    if (!act.equals(e.value())
        || (e.proposalId() != null && !e.proposalId().isEmpty())
        || e.confidence() != null
        || e.rationaleRef() != null) {
      throw new PersonRouteRefused("person_decision_malformed");
    }
    // The session fields are outside the person's signature: the record's session must be the bound
    // decision's, whatever voter check the caller runs.
    if (r.tenant() == null
        || r.namespace() == null
        || !r.tenant().equals(bound.tenant())
        || !Objects.equals(r.sessionId(), bound.sessionId())
        || (namespace != null && !namespace.equals(r.namespace()))) {
      throw new PersonRouteRefused("person_decision_content_mismatch");
    }
    byte[] content;
    try {
      content = content(r.tenant(), r.namespace(), decisionText, caseDigest, act);
    } catch (IllegalArgumentException noUtf8) {
      // A field with no UTF-8 form (a lone surrogate) has no content to match.
      throw new PersonRouteRefused("person_decision_content_mismatch");
    }
    if (r.contentDigest() == null || !MessageDigest.isEqual(r.contentDigest(), content)) {
      throw new PersonRouteRefused("person_decision_content_mismatch");
    }
    return kind;
  }
}
