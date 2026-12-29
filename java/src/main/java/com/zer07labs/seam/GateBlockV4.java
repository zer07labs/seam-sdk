package com.zer07labs.seam;

import com.zer07labs.seam.SeamCrypto.CommitmentRefusal;
import com.zer07labs.seam.SeamCrypto.Reader;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Map;

/**
 * The Gate body v4 ({@code 0x04}): a person decided while the model was out (seal kind 7). Sealed under
 * {@code seam-commitment-digest:v8} only. Vectors: {@code conformance/gate-v4/vectors.json}.
 *
 * <pre>
 * gate_body (v4) = u8(0x04) ‖ u8(7) ‖ u8(reason) ‖ be64(outage_since_ms) ‖ be64(given_up_at_ms)
 *                ‖ be64(settings_confirmed_at_ms) ‖ be64(terms_rev) ‖ settings_digest[32]
 *                ‖ case_digest[32] ‖ expired_answer_digest[32] ‖ u8(len) ‖ domain[len]
 * </pre>
 *
 * <p>It has no answer of the model. That the model was out is what the sealing server states under its own
 * signature, and no reader can prove it: show it as such, and never as {@code person_decided}.
 */
public final class GateBlockV4 {
  private GateBlockV4() {}

  /** The version byte leading a Gate body v4 (inside the hashed body). */
  public static final int GATE_BODY_V4 = 0x04;

  /** The seal kind word of a v4 body (wire byte 7), never of a v3 one. */
  public static final String PERSON_DECIDED_IN_OUTAGE = "person_decided_in_outage";

  /** Why there is no answer of the model, by wire byte. */
  public static final Map<Integer, String> OUTAGE_REASONS =
      Map.of(
          1, "no answer in time",
          2, "no connection",
          3, "a server error",
          5, "calls paused after failures in a row",
          11, "closed after a restore",
          12, "the model is not available");

  /**
   * One strictly decoded Gate body v4: what the sealing server states of the outage, and the case. {@code
   * reason} is a key of {@link #OUTAGE_REASONS}. {@code caseDigest} is what the person signed for. {@code
   * expiredAnswerDigest} is the last signed answer about this case that ran out, {@code null} when there
   * was none. The times and {@code termsRev} are UNSIGNED 64-bit values.
   */
  public record GateBodyV4(
      int reason,
      long outageSinceMs,
      long givenUpAtMs,
      long settingsConfirmedAtMs,
      long termsRev,
      byte[] settingsDigest,
      byte[] caseDigest,
      byte[] expiredAnswerDigest,
      String domain) {}

  /**
   * Strictly decode a Gate body v4 (version byte included), in layout order.
   *
   * @throws CommitmentRefusal {@code gate_body_version}, {@code seal_kind}, {@code reason}, {@code
   *     time_order}, {@code digest_missing}, {@code domain}, {@code bytes_left_over} or {@code cut_off}.
   */
  public static GateBodyV4 decodeGateBodyV4(byte[] body) {
    Reader r = new Reader(body, 0, "cut_off");
    if (r.u8() != GATE_BODY_V4) throw refused("gate_body_version");
    int kind = r.u8();
    // The status byte of an older body that got the new number.
    if (kind == 1 || kind == 2) throw refused("gate_body_version");
    if (kind != 7) throw refused("seal_kind");
    int reason = r.u8();
    if (!OUTAGE_REASONS.containsKey(reason)) throw refused("reason");
    long since = r.be64();
    long givenUp = r.be64();
    long confirmed = r.be64();
    if (Long.compareUnsigned(givenUp, since) < 0 || Long.compareUnsigned(confirmed, since) <= 0) {
      throw refused("time_order");
    }
    long termsRev = r.be64();
    byte[] settings = r.take(32);
    byte[] caseDigest = r.take(32);
    byte[] expired = r.take(32);
    byte[] none = new byte[32];
    if (Arrays.equals(settings, none) || Arrays.equals(caseDigest, none)) {
      throw refused("digest_missing");
    }
    int n = r.u8();
    if (n < 1 || n > 128) throw refused("domain");
    String domain = new String(r.take(n), StandardCharsets.ISO_8859_1);
    if (!domain.matches("[A-Za-z0-9._:-]+")) throw refused("domain");
    r.done("bytes_left_over");
    return new GateBodyV4(
        reason, since, givenUp, confirmed, termsRev, settings, caseDigest,
        Arrays.equals(expired, none) ? null : expired, domain);
  }

  private static CommitmentRefusal refused(String rule) {
    return new CommitmentRefusal(rule);
  }
}
