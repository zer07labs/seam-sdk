package com.zer07labs.seam;

import com.zer07labs.seam.SeamCrypto.CommitmentRefusal;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;

/**
 * The Gate body v2 and its tag-{@code 0x02} block (decision lifecycle L1-R: readers only).
 *
 * <p>Specs (seam-runtime): {@code docs/specs/seam-gate-block.v2.md} (the body, {@code
 * seam-gate-digest:v2}, the tag registry and the L0.5c Q1 prefix bytes) and {@code
 * docs/specs/decision-lifecycle-rules.v1.md} §2 "Answer binding". Vectors: {@code
 * conformance/v7/gate_block_tag02_vectors.json} and {@code conformance/v7/gate_block_v2_vector.json}.
 *
 * <pre>
 * gate_body (v2) = u8(0x02) ‖ u8(status) ‖ be64(timeout_ms) ‖ u8(on_outage) ‖ be64(requested_at_ms)
 *   answered:    ‖ u8(tag) ‖ payload                 (to the end of the body, 1..=65536 B)
 *   unavailable: ‖ u8(reason) ‖ be64(given_up_at_ms) (the body ends here)
 * gate_digest_v2 = SHA-256(be64(19) ‖ "seam-gate-digest:v2" ‖ gate_body)
 * </pre>
 *
 * <p>Every be64 is an UNSIGNED 64-bit value carried in a Java {@code long}; this reader never compares
 * one (use {@link Long#toUnsignedString(long)} to print it). Every refusal is a {@link
 * CommitmentRefusal} whose {@link CommitmentRefusal#rule()} is the spec's rule name: {@code gate_v2_*}
 * / {@code gate_block_*} (decode and tag rule) or {@code answer_*} (binding).
 *
 * <p>Reader scope: {@link #compactAnswerFacts(byte[])} walks the compact answer only as far as {@code
 * policy_digest}, which is all the answer-binding rule and the seal-kind cross-check ({@link
 * GateBlockV3#checkSealKind}) read. It does not verify decision-api's signature or anchor, nor
 * canonical form.
 */
public final class GateBlockV2 {
  private GateBlockV2() {}

  /** The version byte leading a Gate body v2 (inside the hashed body). */
  public static final int GATE_BODY_V2 = 0x02;

  /** The Gate body v2 digest's domain tag (19 ASCII bytes). */
  public static final String GATE_DIGEST_DOMAIN_V2 = "seam-gate-digest:v2";

  /** The largest answered block payload (the bytes after the tag). */
  public static final int GATE_BLOCK_MAX_LEN = 65536;

  /** Tag {@code 0x02}: decision-api gate-response v2, the payload is its compact answer. */
  public static final int GATE_BLOCK_TAG_DECISION_API_V2 = 0x02;

  /** Tag {@code 0xFF}: test and fixture blocks only; never sealable. */
  public static final int GATE_BLOCK_TAG_TEST = 0xFF;

  private static final byte[] COMPACT_PREFIX = {(byte) 0xD2, 0x02};
  private static final byte[] DOMAIN = GATE_DIGEST_DOMAIN_V2.getBytes(StandardCharsets.US_ASCII);

  /** decision-api's compact answer prefix (gate-response v2 §5.2): {@code D2 02}. */
  public static byte[] gateCompactPrefix() {
    return COMPACT_PREFIX.clone();
  }

  /**
   * One strictly decoded Gate body v2. {@code status} is {@code answered} ({@code tag} and {@code
   * payload} set) or {@code unavailable} ({@code reason} and {@code givenUpAtMs} set). {@code
   * onOutage} is {@code refuse_seal}, {@code seal_gate_unavailable} or {@code escalate}. Absent
   * fields are {@code null}. The payload is opaque here; {@link #sealableAnswer} applies the tag rule.
   */
  public record GateBodyV2(
      String status,
      long timeoutMs,
      String onOutage,
      long requestedAtMs,
      Integer tag,
      byte[] payload,
      String reason,
      Long givenUpAtMs) {}

  /** decision-api's closed {@code instruction.kind} table (gate-response v2 §5.2): the byte indexes it. */
  public static final List<String> INSTRUCTION_KINDS =
      List.of("delegate", "option", "escalate", "refuse");

  /** The closed {@code explore.arm} table (gate-response v2 §2.4): the compact byte indexes it. */
  public static final List<String> EXPLORE_ARMS = List.of("explore", "control");

  // AUTHORITIES[1] in decision-api's compact symbol table: the `exploration` authority.
  private static final int AUTHORITY_EXPLORATION = 1;

  /**
   * The answer fields the binding rule and the seal-kind cross-check read. {@code unitKeyId} is set
   * only for a {@code business_event_id} unit. A compact answer carries no domain.
   *
   * <p>{@code instruction} is the signed {@code instruction.kind} word ({@link #INSTRUCTION_KINDS});
   * {@code exploreArm} is {@code "explore"} / {@code "control"}, or {@code null} when the answer
   * carries no {@code explore}. {@code revealedDraw} is decision-lifecycle-rules.v1 §2 step 2's draw:
   * action {@code automate}, authority {@code exploration} and arm {@code explore}. {@code byExploration}
   * is that authority alone, with or without an {@code explore} block.
   */
  public record GateAnswerFacts(
      byte[] inputsHash,
      String unitSource,
      byte[] unitDigest,
      String unitKeyId,
      byte[] policyDigest,
      String prepareId,
      boolean explore,
      String instruction,
      String exploreArm,
      boolean revealedDraw,
      boolean byExploration) {
    @Override
    public boolean equals(Object o) {
      return o instanceof GateAnswerFacts f
          && Arrays.equals(inputsHash, f.inputsHash)
          && Objects.equals(unitSource, f.unitSource)
          && Arrays.equals(unitDigest, f.unitDigest)
          && Objects.equals(unitKeyId, f.unitKeyId)
          && Arrays.equals(policyDigest, f.policyDigest)
          && Objects.equals(prepareId, f.prepareId)
          && explore == f.explore
          && Objects.equals(instruction, f.instruction)
          && Objects.equals(exploreArm, f.exploreArm)
          && revealedDraw == f.revealedDraw
          && byExploration == f.byExploration;
    }

    @Override
    public int hashCode() {
      return Objects.hash(
          Arrays.hashCode(inputsHash),
          unitSource,
          Arrays.hashCode(unitDigest),
          unitKeyId,
          Arrays.hashCode(policyDigest),
          prepareId,
          explore,
          instruction,
          exploreArm,
          revealedDraw,
          byExploration);
    }
  }

  /**
   * What a seal binds the answer to. Digests are 32 raw bytes. {@code exploration} is an exploration
   * seal ({@code explore_refused} / {@code explore_prepared}). {@code unitKeyId} and {@code prepareId}
   * may be {@code null}.
   */
  public record GateSealFacts(
      byte[] caseDigest,
      String unitSource,
      byte[] unitDigest,
      byte[] policyDigest,
      String domain,
      String unitKeyId,
      String prepareId,
      boolean exploration) {}

  private static CommitmentRefusal refused(String rule) {
    return new CommitmentRefusal(rule);
  }

  /** A strict reader; every overrun refuses with {@code refusal}. */
  private static class Reader {
    final byte[] b;
    int i;
    final String refusal;

    Reader(byte[] b, String refusal) {
      this.b = b;
      this.refusal = refusal;
    }

    /** {@code n} is an unsigned count; anything past the remaining bytes refuses. */
    byte[] take(long n) {
      if (n < 0 || n > b.length - i) throw refused(refusal);
      byte[] out = Arrays.copyOfRange(b, i, i + (int) n);
      i += (int) n;
      return out;
    }

    int u8() {
      if (i >= b.length) throw refused(refusal);
      return b[i++] & 0xFF;
    }

    long be64() {
      return ByteBuffer.wrap(take(8)).getLong();
    }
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

  private static String reasonWord(int v) {
    switch (v) {
      case 1:
        return "timeout";
      case 2:
        return "connect";
      case 3:
        return "http_5xx";
      case 5:
        return "circuit_open";
      case 6:
        return "token_mint";
      case 7:
        return "clock_fault";
      case 8:
        return "window_violation";
      case 10:
        return "stale_answer";
      default:
        return null;
    }
  }

  /**
   * Strictly decode a Gate body v2 (the {@code 0x05} trailer's body, version byte included), in the
   * runtime's order: any overrun is {@code gate_v2_truncated}; version, status and {@code on_outage}
   * are checked as read; an answered block runs to the end of the body; an outage under {@code
   * refuse_seal} is refused before its reason is read.
   *
   * @throws CommitmentRefusal on any refusal.
   */
  public static GateBodyV2 decodeGateBodyV2(byte[] body) {
    Reader r = new Reader(body, "gate_v2_truncated");
    if (r.u8() != GATE_BODY_V2) throw refused("gate_v2_unknown_version");
    int status = r.u8();
    if (status != 1 && status != 2) throw refused("gate_v2_status_invalid");
    long timeoutMs = r.be64();
    int onOutage = r.u8();
    String onOutageWord = onOutageWord(onOutage);
    if (onOutageWord == null) throw refused("gate_v2_on_outage_invalid");
    long requestedAtMs = r.be64();
    if (status == 1) {
      int tag = r.u8();
      byte[] payload = Arrays.copyOfRange(body, r.i, body.length);
      if (tag < 0x02) throw refused("gate_block_tag_reserved");
      if (payload.length == 0) throw refused("gate_block_payload_empty");
      if (payload.length > GATE_BLOCK_MAX_LEN) throw refused("gate_block_payload_too_long");
      return new GateBodyV2(
          "answered", timeoutMs, onOutageWord, requestedAtMs, tag, payload, null, null);
    }
    if (onOutage == 1) throw refused("gate_v2_unavailable_under_refuse_seal");
    int reason = r.u8();
    if (reason == 4) throw refused("gate_v2_reason_reserved");
    String reasonWord = reasonWord(reason);
    if (reasonWord == null) throw refused("gate_v2_reason_invalid");
    long givenUpAtMs = r.be64();
    if (r.i != body.length) throw refused("gate_v2_trailing_bytes");
    return new GateBodyV2(
        "unavailable", timeoutMs, onOutageWord, requestedAtMs, null, null, reasonWord, givenUpAtMs);
  }

  /**
   * {@code seam-gate-digest:v2} (32 raw bytes) over the WHOLE body. The body is strictly decoded
   * first, so a body the runtime could not have sealed is refused, never hashed.
   *
   * @throws CommitmentRefusal on any decode refusal.
   */
  public static byte[] gateDigestV2(byte[] body) {
    decodeGateBodyV2(body);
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

  private static boolean startsWithPrefix(byte[] p) {
    return p.length >= 2 && p[0] == COMPACT_PREFIX[0] && p[1] == COMPACT_PREFIX[1];
  }

  /**
   * The runtime boundary's tag rule (L0.5c Q2): the compact answer of an answered tag-{@code 0x02}
   * block whose payload starts {@code 0xD2 0x02}. Refuses {@code gate_block_not_answered}, {@code
   * gate_block_tag02_prefix}, {@code gate_block_tag_test} ({@code 0xFF}) and {@code
   * gate_block_tag_unassigned} ({@code 0x03..=0xFE}).
   */
  public static byte[] sealableAnswer(GateBodyV2 gate) {
    if (!"answered".equals(gate.status()) || gate.tag() == null || gate.payload() == null) {
      throw refused("gate_block_not_answered");
    }
    int tag = gate.tag() & 0xFF;
    if (tag == GATE_BLOCK_TAG_DECISION_API_V2) {
      if (!startsWithPrefix(gate.payload())) throw refused("gate_block_tag02_prefix");
      return gate.payload().clone();
    }
    if (tag == GATE_BLOCK_TAG_TEST) throw refused("gate_block_tag_test");
    throw refused("gate_block_tag_unassigned");
  }

  private static final class Walk extends Reader {
    Walk(byte[] b) {
      super(b, "answer_unreadable");
    }

    /** Unsigned LEB128, at most 8 bytes (56 bits: always a non-negative long). */
    long varint() {
      long v = 0;
      for (int k = 0; k < 8; k++) {
        int c = u8();
        v |= (long) (c & 0x7F) << (7 * k);
        if ((c & 0x80) == 0) return v;
      }
      throw refused(refusal);
    }

    byte[] text() {
      long n = varint();
      if (n == 0) throw refused(refusal);
      return take(n);
    }

    /** A {@code sym}: its table index, or {@code -1} for an out-of-table string ({@code 0xFF ‖ str}). */
    int sym() {
      int i = u8();
      if (i == 0xFF) {
        text();
        return -1;
      }
      return i;
    }
  }

  private static String uuidText(byte[] b) {
    String h = HexFormat.of().formatHex(b);
    return h.substring(0, 8)
        + "-"
        + h.substring(8, 12)
        + "-"
        + h.substring(12, 16)
        + "-"
        + h.substring(16, 20)
        + "-"
        + h.substring(20, 32);
  }

  /**
   * Walk decision-api's compact answer (gate-response v2 §5.2) in layout order up to {@code
   * policy_digest}. Any overrun, a wrong prefix, an unknown unit source, an over-long varint, an empty
   * string, a non-UTF-8 key id, an {@code instruction.kind} byte outside {@code 0..=3} or an {@code
   * explore.arm} byte outside {@code 0..=1} is {@code answer_unreadable} (both tables are closed;
   * seam-runtime {@code gate_answer::compact_facts}).
   */
  public static GateAnswerFacts compactAnswerFacts(byte[] payload) {
    Walk w = new Walk(payload);
    if (!Arrays.equals(w.take(2), COMPACT_PREFIX)) throw refused("answer_unreadable");
    byte[] p = w.take(2);
    int presence = ((p[0] & 0xFF) << 8) | (p[1] & 0xFF);
    w.take(16); // ask_id
    String prepareId = bit(presence, 0) ? uuidText(w.take(16)) : null;
    byte[] inputsHash = w.take(32);
    int source = w.u8();
    String unitSource;
    byte[] unitDigest;
    String keyId;
    if (source == 0) {
      unitSource = "decision_id";
      unitDigest = w.take(32);
      keyId = null;
    } else if (source == 1) {
      unitSource = "business_event_id";
      unitDigest = w.take(32);
      try {
        keyId =
            StandardCharsets.UTF_8
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(w.text()))
                .toString();
      } catch (CharacterCodingException e) {
        throw refused("answer_unreadable");
      }
    } else {
      throw refused("answer_unreadable");
    }
    boolean automate = w.u8() == 0; // action: 0 automate
    if (bit(presence, 1)) w.text(); // outcome
    if (bit(presence, 2)) w.sym(); // route_reason
    if (bit(presence, 3) && w.u8() == 2) w.sym(); // path: interim rule
    int kind = w.u8(); // instruction.kind
    if (kind >= INSTRUCTION_KINDS.size()) throw refused("answer_unreadable");
    if (bit(presence, 11)) w.text(); // instruction.option
    boolean byExploration = w.sym() == AUTHORITY_EXPLORATION; // authority
    w.sym(); // status
    String exploreArm = null;
    if (bit(presence, 4)) {
      int arm = w.u8(); // explore.arm
      if (arm >= EXPLORE_ARMS.size()) throw refused("answer_unreadable");
      exploreArm = EXPLORE_ARMS.get(arm);
      w.take(2); // propensity_bp
      w.text(); // experiment_id
    }
    if (bit(presence, 5)) {
      w.text(); // score.option
      w.take(8); // probability
      if (bit(presence, 6)) w.take(8);
      if (bit(presence, 7)) w.text();
      w.take(64); // model_release, manifest_hash
      if (bit(presence, 12)) w.text();
      w.sym(); // identity_binding
    } else if (bit(presence, 13)) {
      w.take(32);
      w.sym();
    }
    if (bit(presence, 8)) w.take(32); // certificate_id
    w.varint(); // config.rev
    w.take(32); // config.doc_sha256
    byte[] policyDigest = w.take(32);
    return new GateAnswerFacts(
        inputsHash,
        unitSource,
        unitDigest,
        keyId,
        policyDigest,
        prepareId,
        bit(presence, 4),
        INSTRUCTION_KINDS.get(kind),
        exploreArm,
        automate && byExploration && "explore".equals(exploreArm),
        byExploration);
  }

  private static boolean bit(int presence, int n) {
    return (presence & (1 << n)) != 0;
  }

  /**
   * The answer-binding rule (decision-lifecycle-rules.v1 §2) over a compact answer, in order: {@code
   * answer_case_digest_mismatch}, {@code answer_unit_mismatch}, {@code
   * answer_policy_digest_mismatch}, {@code answer_prepare_id_mismatch}, {@code
   * answer_explore_missing}. Returns the facts on success.
   */
  public static GateAnswerFacts checkAnswerBinding(byte[] payload, GateSealFacts seal) {
    GateAnswerFacts f = compactAnswerFacts(payload);
    if (!Arrays.equals(f.inputsHash(), seal.caseDigest())) {
      throw refused("answer_case_digest_mismatch");
    }
    if (!Objects.equals(f.unitSource(), seal.unitSource())
        || !Arrays.equals(f.unitDigest(), seal.unitDigest())
        || !Objects.equals(f.unitKeyId(), seal.unitKeyId())) {
      throw refused("answer_unit_mismatch");
    }
    if (!Arrays.equals(f.policyDigest(), seal.policyDigest())) {
      throw refused("answer_policy_digest_mismatch");
    }
    if (!Objects.equals(f.prepareId(), seal.prepareId())) {
      throw refused("answer_prepare_id_mismatch");
    }
    if (seal.exploration() && !f.explore()) throw refused("answer_explore_missing");
    return f;
  }
}
