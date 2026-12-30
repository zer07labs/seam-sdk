package com.zer07labs.seam;

import com.zer07labs.seam.GateBlockV2.GateAnswerFacts;
import com.zer07labs.seam.GateBlockV2.GateBodyV2;
import com.zer07labs.seam.GateBlockV4.GateBodyV4;
import com.zer07labs.seam.SeamCrypto.CommitmentRefusal;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Map;
import java.util.Objects;

/**
 * The Gate body v3 ({@code seal_kind} and {@code unit_ref}), the v2/v3 seal-body dispatch, and the
 * seal-kind cross-check (decision lifecycle L1-rt-P2 P5a/P5b; person-decision-runtime T2/T3: readers
 * only).
 *
 * <p>Specs (seam-runtime): {@code docs/specs/seam-gate-block.v3.md} (layout, refusals, cross-checks)
 * and {@code docs/specs/person-decision.v1.md} (seal kind 6, {@code person_decided}). Vector: {@code
 * conformance/v7/gate_block_v3_vector.json}. Twin of Python {@code seam_sdk._gate_v3}.
 *
 * <pre>
 * gate_body (v3) = u8(0x03) ‖ u8(1) ‖ be64(timeout_ms) ‖ u8(on_outage) ‖ be64(requested_at_ms)
 *                ‖ u8(seal_kind) ‖ u8(len) ‖ unit_ref[len] ‖ u8(tag) ‖ payload   (to the end of the body)
 * gate_digest_v2 = SHA-256(be64(19) ‖ "seam-gate-digest:v2" ‖ gate_body)        (unchanged domain)
 * </pre>
 *
 * <p>{@code seal_kind} is numbered like {@code seam.api.v1} {@code SealStatus}: 1 {@code answer}, 3
 * {@code explore_refused}, 4 {@code explore_prepared}, 5 {@code gate_disagrees}, 6 {@code
 * person_decided}. 2 ({@code GATE_UNAVAILABLE}) is not a kind (an unavailable seal is always a v2
 * body); 0 and 7-255 are refused. Every refusal is a {@link CommitmentRefusal} naming the spec's rule.
 * Every be64 is an UNSIGNED 64-bit value carried in a Java {@code long}.
 */
public final class GateBlockV3 {
  private GateBlockV3() {}

  /** The version byte leading a Gate body v3 (inside the hashed body). */
  public static final int GATE_BODY_V3 = 0x03;

  /** The seal kinds a v3 body may carry, by wire byte (= {@code seam.api.v1} {@code SealStatus}). */
  public static final Map<Integer, String> SEAL_KINDS =
      Map.of(
          1, "answer",
          3, "explore_refused",
          4, "explore_prepared",
          5, "gate_disagrees",
          6, "person_decided");

  /** The seal kind word of a person's decision (Gate seal kind 6). */
  public static final String PERSON_DECIDED = "person_decided";

  // A decision id is at most this many bytes (decision-api's attempt_id cap).
  private static final int DECISION_ID_MAX = 128;

  private static final byte[] DOMAIN =
      GateBlockV2.GATE_DIGEST_DOMAIN_V2.getBytes(StandardCharsets.US_ASCII);

  /**
   * One strictly decoded Gate body v3: always answered. {@code sealKind} is a {@link #SEAL_KINDS}
   * word; {@code unitRef} the canonical v2 decision id the seal names ({@code null} for none). {@code
   * tag} / {@code payload} are decision-api's opaque block, exactly as in v2. {@code onOutage} is
   * {@code refuse_seal}, {@code seal_gate_unavailable} or {@code escalate}.
   */
  public record GateBodyV3(
      long timeoutMs,
      String onOutage,
      long requestedAtMs,
      String sealKind,
      String unitRef,
      int tag,
      byte[] payload) {
    /** Always {@code answered}: the v2 accessor's value. */
    public String status() {
      return "answered";
    }
  }

  private static CommitmentRefusal refused(String rule) {
    return new CommitmentRefusal(rule);
  }

  private static String onOutageWord(int v) {
    switch (v) {
      case 1:
        return "refuse_seal";
      case 2:
        return "seal_gate_unavailable";
      case 3:
        return "escalate";
      default:
        return null;
    }
  }

  private static String canonicalUnitRef(byte[] raw) {
    if (raw.length > DECISION_ID_MAX) throw refused("gate_v3_unit_ref_invalid");
    String s;
    try {
      s =
          StandardCharsets.UTF_8
              .newDecoder()
              .onMalformedInput(CodingErrorAction.REPORT)
              .onUnmappableCharacter(CodingErrorAction.REPORT)
              .decode(ByteBuffer.wrap(raw))
              .toString();
    } catch (CharacterCodingException e) {
      throw refused("gate_v3_unit_ref_invalid");
    }
    if (!isCanonicalV2(s)) throw refused("gate_v3_unit_ref_invalid");
    return s;
  }

  /** The parsed v2 decision id {@code text} is, canonically; {@code null} for anything else. */
  static SeamIds.DecisionId canonicalV2(String text) {
    if (text == null) return null;
    SeamIds.DecisionId id;
    try {
      id = SeamIds.parseDecisionId(text);
    } catch (IllegalArgumentException e) {
      return null;
    }
    return id.form() == 2 && id.toString().equals(text) ? id : null;
  }

  private static boolean isCanonicalV2(String text) {
    return canonicalV2(text) != null;
  }

  // The codec's three meaningless shapes (seam-gate-block.v3 §Cross-checks).
  private static void shape(String kind, String unitRef) {
    if (kind.equals("answer") && unitRef == null) throw refused("gate_v3_not_canonical");
    if (kind.equals("explore_prepared") && unitRef != null) {
      throw refused("gate_v3_prepared_unit_ref");
    }
    if (kind.equals(PERSON_DECIDED) && unitRef != null) {
      throw refused("gate_v3_person_decided_unit_ref");
    }
  }

  /**
   * Strictly decode a Gate body v3 (version byte included), in layout order, refusing at the first
   * field that fails ({@code seam_types::gate_v3::GateBodyV3::decode}): {@code
   * gate_v3_unknown_version}, {@code gate_v3_status_invalid} (any status but 1), {@code
   * gate_v3_on_outage_invalid}, {@code gate_v3_seal_kind_invalid}, {@code gate_v3_unit_ref_invalid}
   * (not a canonical v2 decision id, or over 128 bytes), the three shape rules ({@code
   * gate_v3_not_canonical}, {@code gate_v3_prepared_unit_ref}, {@code
   * gate_v3_person_decided_unit_ref}), then the block ({@code gate_block_tag_reserved}, {@code
   * gate_block_payload_empty}, {@code gate_block_payload_too_long}). Any overrun, an absent block
   * included, is {@code gate_v3_truncated}.
   *
   * @throws CommitmentRefusal on any refusal.
   */
  public static GateBodyV3 decodeGateBodyV3(byte[] body) {
    Objects.requireNonNull(body, "body");
    int[] i = {0};
    if (take(body, i, 1)[0] != GATE_BODY_V3) throw refused("gate_v3_unknown_version");
    if (take(body, i, 1)[0] != 1) throw refused("gate_v3_status_invalid");
    long timeoutMs = ByteBuffer.wrap(take(body, i, 8)).getLong();
    String onOutage = onOutageWord(take(body, i, 1)[0] & 0xFF);
    if (onOutage == null) throw refused("gate_v3_on_outage_invalid");
    long requestedAtMs = ByteBuffer.wrap(take(body, i, 8)).getLong();
    String kind = SEAL_KINDS.get(take(body, i, 1)[0] & 0xFF);
    if (kind == null) throw refused("gate_v3_seal_kind_invalid");
    int n = take(body, i, 1)[0] & 0xFF;
    String unitRef = n == 0 ? null : canonicalUnitRef(take(body, i, n));
    shape(kind, unitRef);
    int tag = take(body, i, 1)[0] & 0xFF;
    byte[] payload = Arrays.copyOfRange(body, i[0], body.length);
    if (tag < 0x02) throw refused("gate_block_tag_reserved");
    if (payload.length == 0) throw refused("gate_block_payload_empty");
    if (payload.length > GateBlockV2.GATE_BLOCK_MAX_LEN) {
      throw refused("gate_block_payload_too_long");
    }
    return new GateBodyV3(timeoutMs, onOutage, requestedAtMs, kind, unitRef, tag, payload);
  }

  private static byte[] take(byte[] b, int[] i, int n) {
    if (n > b.length - i[0]) throw refused("gate_v3_truncated");
    byte[] out = Arrays.copyOfRange(b, i[0], i[0] + n);
    i[0] += n;
    return out;
  }

  /**
   * The Gate body a v7 or v8 record seals: {@code version} 2 ({@code v2} set), 3 ({@code v3} set) or,
   * under v8 only, 4 ({@code v4} set). {@code raw} is the exact body bytes (the {@code
   * seam-gate-digest:v2} input).
   */
  public record GateSealBody(
      int version, GateBodyV2 v2, GateBodyV3 v3, GateBodyV4 v4, byte[] raw) {
    public GateSealBody {
      raw = raw.clone();
    }

    @Override
    public byte[] raw() {
      return raw.clone();
    }

    /**
     * {@code answer} for an answered v2 body, {@code null} for an unavailable one, the v3 kind, or {@code
     * person_decided_in_outage} for a v4 body.
     */
    public String sealKind() {
      if (v4 != null) return GateBlockV4.PERSON_DECIDED_IN_OUTAGE;
      if (v3 != null) return v3.sealKind();
      return answered() ? "answer" : null;
    }

    /** Whether a person decided, with the model's answer (kind 6) or in an outage (kind 7). */
    boolean personSealed() {
      return v4 != null || PERSON_DECIDED.equals(sealKind());
    }

    /** The v3 {@code unit_ref}; {@code null} on a v2 or v4 body or when the seal names none. */
    public String unitRef() {
      return v3 != null ? v3.unitRef() : null;
    }

    /** Whether the body carries an answer block (every v3 body does, no v4 body does). */
    public boolean answered() {
      return v3 != null || (v2 != null && "answered".equals(v2.status()));
    }

    /** {@code seam-gate-digest:v2} over {@link #raw} (32 raw bytes). */
    public byte[] digest() {
      return digestV2(raw);
    }

    /**
     * The compact answer of the block (the runtime boundary's tag rule, {@link
     * GateBlockV2#sealableAnswer}), for a v2 or v3 body. A v4 body has none ({@code
     * gate_block_not_answered}).
     *
     * @throws CommitmentRefusal as {@link GateBlockV2#sealableAnswer} does.
     */
    public byte[] sealableAnswer() {
      if (v4 != null) throw refused("gate_block_not_answered");
      if (v3 != null) {
        return GateBlockV2.sealableAnswer(
            new GateBodyV2(
                "answered",
                v3.timeoutMs(),
                v3.onOutage(),
                v3.requestedAtMs(),
                v3.tag(),
                v3.payload(),
                null,
                null));
      }
      return GateBlockV2.sealableAnswer(v2);
    }
  }

  private static byte[] digestV2(byte[] body) {
    try {
      MessageDigest h = MessageDigest.getInstance("SHA-256");
      h.update(ByteBuffer.allocate(8).putLong(DOMAIN.length).array());
      h.update(DOMAIN);
      h.update(body);
      return h.digest();
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  /**
   * Decode a record's Gate seal body by its first byte: {@code 0x02} a v2 body, {@code 0x03} a v3
   * body, {@code 0x04} a v4 body. An empty body, any other first byte, or an older body with a {@code
   * 0x04} in front is {@code gate_seal_body_unknown_version} ({@code
   * seam_types::gate_v3::GateSealBody::decode}).
   *
   * @throws CommitmentRefusal on any refusal.
   */
  public static GateSealBody decodeGateSealBody(byte[] body) {
    Objects.requireNonNull(body, "body");
    if (body.length > 0 && body[0] == GateBlockV2.GATE_BODY_V2) {
      return new GateSealBody(2, GateBlockV2.decodeGateBodyV2(body), null, null, body);
    }
    if (body.length > 0 && body[0] == GATE_BODY_V3) {
      return new GateSealBody(3, null, decodeGateBodyV3(body), null, body);
    }
    if (body.length > 0
        && body[0] == GateBlockV4.GATE_BODY_V4
        && !(body.length > 1 && (body[1] == 1 || body[1] == 2))) {
      return new GateSealBody(4, null, null, GateBlockV4.decodeGateBodyV4(body), body);
    }
    throw refused("gate_seal_body_unknown_version");
  }

  /**
   * {@code seam-gate-digest:v2} (32 raw bytes) over a whole v2, v3 or v4 body, strictly decoded
   * first: the domain string is the same for each, and the version byte is inside the hashed body.
   *
   * @throws CommitmentRefusal on any decode refusal.
   */
  public static byte[] gateSealDigest(byte[] body) {
    return decodeGateSealBody(body).digest();
  }

  private static SeamIds.DecisionId v2Id(String text) {
    SeamIds.DecisionId id = SeamIds.parseDecisionId(text);
    if (id.form() != 2) throw new SeamIds.InvalidDecisionIdException("not a v2 decision id");
    return id;
  }

  private static byte[] sha256(byte[] b) {
    try {
      return MessageDigest.getInstance("SHA-256").digest(b);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  /**
   * The reader's cross-check of a Gate seal against its record and answer (seam-runtime {@code
   * gate_answer::check_seal_kind}), in the runtime's order and with its rule names:
   *
   * <ul>
   *   <li>{@code person_decided}: an action ({@code seal_empty_action}), an {@code escalate} answer
   *       ({@code seal_person_decided_not_escalate}), no {@code explore} ({@code
   *       seal_person_decided_with_explore}), no {@code unit_ref} ({@code
   *       gate_v3_person_decided_unit_ref});
   *   <li>{@code answer} over an {@code escalate} answer: {@code seal_answer_on_escalate};
   *   <li>{@code explore_prepared}: an empty action ({@code seal_prepared_with_action}), over a
   *       revealed draw ({@code seal_prepared_not_drawn}), no {@code unit_ref} ({@code
   *       seal_prepared_with_unit_ref});
   *   <li>every other kind needs an action ({@code seal_empty_action}); {@code explore_refused} needs
   *       {@code explore} ({@code seal_refused_without_explore}) and {@code gate_disagrees} its
   *       absence ({@code seal_disagrees_with_explore});
   *   <li>a {@code unit_ref} names another record ({@code seal_unit_ref_self}) of the same tenant
   *       ({@code seal_unit_ref_tenant}) and, on a {@code decision_id} unit, SHA-256 of its text is
   *       the answer's unit digest ({@code seal_unit_ref_mismatch}).
   * </ul>
   *
   * {@code recordId} is the decision id the record is bound to (canonical v2 text), or {@code null}
   * when it is not known: then only the two rules that compare {@code unitRef} with it are left out. {@code
   * sealedAction} the record's action ({@code null} reads as empty).
   *
   * @throws CommitmentRefusal naming the first rule broken.
   * @throws SeamIds.InvalidDecisionIdException when {@code recordId} or {@code unitRef} is not a v2
   *     decision id (only read when a {@code unit_ref} is present).
   */
  public static void checkSealKind(
      String kind, String recordId, String unitRef, String sealedAction, GateAnswerFacts answer) {
    boolean empty = sealedAction == null || sealedAction.isEmpty();
    if (GateBlockV4.PERSON_DECIDED_IN_OUTAGE.equals(kind)) {
      // Sealed in an outage: there is no answer to check against.
      throw refused("seal_person_decided_not_escalate");
    }
    if (PERSON_DECIDED.equals(kind)) {
      if (empty) throw refused("seal_empty_action");
      if (!"escalate".equals(answer.instruction())) {
        throw refused("seal_person_decided_not_escalate");
      }
      if (answer.exploreArm() != null || answer.byExploration()) {
        throw refused("seal_person_decided_with_explore");
      }
      if (unitRef != null) throw refused("gate_v3_person_decided_unit_ref");
    } else if ("answer".equals(kind) && !empty && "escalate".equals(answer.instruction())) {
      throw refused("seal_answer_on_escalate");
    } else if ("explore_prepared".equals(kind)) {
      if (!empty) throw refused("seal_prepared_with_action");
      if (!answer.revealedDraw()) throw refused("seal_prepared_not_drawn");
      if (unitRef != null) throw refused("seal_prepared_with_unit_ref");
    } else if (empty) {
      throw refused("seal_empty_action");
    } else if ("explore_refused".equals(kind) && answer.exploreArm() == null) {
      throw refused("seal_refused_without_explore");
    } else if ("gate_disagrees".equals(kind) && answer.exploreArm() != null) {
      throw refused("seal_disagrees_with_explore");
    }
    if (unitRef != null) {
      SeamIds.DecisionId ref = v2Id(unitRef);
      if (recordId != null) {
        SeamIds.DecisionId rec = v2Id(recordId);
        if (ref.toString().equals(rec.toString())) throw refused("seal_unit_ref_self");
        if (!ref.tenant().equals(rec.tenant())) throw refused("seal_unit_ref_tenant");
      }
      if ("decision_id".equals(answer.unitSource())
          && !MessageDigest.isEqual(
              sha256(ref.toString().getBytes(StandardCharsets.UTF_8)), answer.unitDigest())) {
        throw refused("seal_unit_ref_mismatch");
      }
    }
  }
}
