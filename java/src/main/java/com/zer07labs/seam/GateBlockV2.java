package com.zer07labs.seam;

import com.google.gson.JsonObject;
import com.zer07labs.seam.SeamCrypto.CommitmentRefusal;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;

/**
 * The Gate body v2, and the answer in a Gate block (readers only).
 *
 * <p>Spec (seam-runtime): {@code docs/specs/seam-gate-block.v2.md} (the body, {@code
 * seam-gate-digest:v2}). Vectors: {@code conformance/v7/gate_block_v2_vector.json}, {@code
 * conformance/v8/vectors.json} and {@code conformance/answer-v4/vectors.json}.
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
 * / {@code gate_block_*} (decode and tag rule) or {@code answer_unreadable}.
 *
 * <p>Reader scope: {@link #compactAnswerFacts(byte[])} reads an answer v4 for its form alone. Its signature
 * and its other rules are {@link GateAnswerV4}'s.
 */
public final class GateBlockV2 {
  private GateBlockV2() {}

  /** The version byte leading a Gate body v2 (inside the hashed body). */
  public static final int GATE_BODY_V2 = 0x02;

  /** The Gate body v2 digest's domain tag (19 ASCII bytes). */
  public static final String GATE_DIGEST_DOMAIN_V2 = "seam-gate-digest:v2";

  /** The largest answered block payload (the bytes after the tag). */
  public static final int GATE_BLOCK_MAX_LEN = 65536;

  /** Tag {@code 0x04}: the payload is the compact form of an answer v4. */
  public static final int GATE_BLOCK_TAG_DECISION_API_V4 = 0x04;

  /** Tag {@code 0xFF}: test and fixture blocks only; never sealable. */
  public static final int GATE_BLOCK_TAG_TEST = 0xFF;

  private static final byte[] DOMAIN = GATE_DIGEST_DOMAIN_V2.getBytes(StandardCharsets.US_ASCII);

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

  /** The {@code instruction.kind} words. */
  public static final List<String> INSTRUCTION_KINDS =
      List.of("delegate", "option", "escalate", "refuse");

  /** The {@code explore.arm} words. */
  public static final List<String> EXPLORE_ARMS = List.of("explore", "control");

  /**
   * What a record's own rules, or a reader of the record, need of its answer. {@code unitKeyId} is set only
   * for a {@code business_event_id} unit. {@code instruction} is an {@link #INSTRUCTION_KINDS} word; {@code
   * exploreArm} an {@link #EXPLORE_ARMS} word, or {@code null} when the answer carries no {@code explore}.
   * {@code revealedDraw} is a draw that was acted on: action {@code automate}, path {@code explore} and arm
   * {@code explore}. {@code byExploration} says that the answer's authority is {@code exploration}, with or
   * without an {@code explore} part.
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

  /**
   * The compact answer of an answered Gate body, by its block tag: tag {@code 0x04} with a payload that starts
   * {@code 0xD2 0x04}. Refuses {@code gate_block_not_answered}, {@code gate_block_tag04_prefix} (tag 4, another
   * start), {@code gate_block_tag_retired} (2 and 3: older answers, which nobody reads any more), {@code
   * gate_block_tag_test} ({@code 0xFF}) and {@code gate_block_tag_unassigned}.
   */
  public static byte[] sealableAnswer(GateBodyV2 gate) {
    if (!"answered".equals(gate.status()) || gate.tag() == null || gate.payload() == null) {
      throw refused("gate_block_not_answered");
    }
    int tag = gate.tag() & 0xFF;
    if (tag == GATE_BLOCK_TAG_DECISION_API_V4) {
      if (!GateAnswerV4.isCompact(gate.payload())) throw refused("gate_block_tag04_prefix");
      return gate.payload().clone();
    }
    if (tag == 2 || tag == 3) throw refused("gate_block_tag_retired");
    if (tag == GATE_BLOCK_TAG_TEST) throw refused("gate_block_tag_test");
    throw refused("gate_block_tag_unassigned");
  }

  /**
   * The facts of a compact answer whose form is right ({@code compact_tag}, {@code compact_form}); any other is
   * {@code answer_unreadable}. It does not say that the answer is decision-api's or may be used: its signature
   * and its other rules are {@link GateAnswerV4#readCompact}'s, and the verdict on a record does not hang on
   * them.
   */
  public static GateAnswerFacts compactAnswerFacts(byte[] payload) {
    JsonObject a;
    try {
      a = GateAnswerV4.compactObject(payload);
    } catch (CommitmentRefusal e) {
      throw refused("answer_unreadable");
    }
    JsonObject unit = a.getAsJsonObject("unit");
    JsonObject instruction = a.getAsJsonObject("instruction");
    String arm = a.get("explore").isJsonNull() ? null : text(a.getAsJsonObject("explore"), "arm");
    return new GateAnswerFacts(
        raw(text(a, "inputs_hash")),
        text(unit, "source"),
        raw(text(unit, "digest")),
        text(unit, "unit_key_id"),
        raw(text(a, "policy_digest")),
        text(a, "prepare_id"),
        arm != null,
        text(instruction, "kind"),
        arm,
        "automate".equals(text(a, "action"))
            && "explore".equals(text(a, "path"))
            && "explore".equals(arm),
        "exploration".equals(text(instruction, "authority")));
  }

  private static String text(JsonObject o, String name) {
    return o.get(name).isJsonNull() ? null : o.get(name).getAsString();
  }

  private static byte[] raw(String hash) {
    return HexFormat.of().parseHex(hash.startsWith("sha256:") ? hash.substring(7) : hash);
  }
}
