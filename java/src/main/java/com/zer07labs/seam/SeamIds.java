package com.zer07labs.seam;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Session, decision and flow identifiers (Stage B, runtime 0.162.0). Mirrors Python's {@code
 * seam_sdk.ids}; every SDK language is checked against {@code conformance/sdk_id_vectors.json}.
 *
 * <p>The server is authoritative for every rule here. These helpers let a caller mint, build and parse
 * ids without string-splitting by hand, and catch a malformed session id before an admission challenge
 * is spent on it.
 *
 * <ul>
 *   <li><b>Session id (Stage B, D2).</b> A client-minted UUIDv7 in canonical lowercase form, version 7,
 *       RFC 9562 variant {@code 10}: mint one with {@link #newSessionId()}. A v4 ({@code
 *       UUID.randomUUID()}), an uppercase v7 or a token is refused. Runtime 0.162.0 still accepts a v4
 *       or a token (the v7-only rule is enforced from SB-F3); the SDK refuses them now. The runtime's
 *       ±5-minute window is not checked here: it is measured on the chain leader's clock.
 *   <li><b>Decision id.</b> v1 {@code dec:{tenant}:{session}} (written until SB-F3; its session half
 *       keeps the pre-Stage-B P4 rule) and v2 {@code dec:{tenant}:{flow_id}:{l|s<version>}:{uuidv7}}
 *       (runtime-minted from SB-F3). Three parts is v1, five is v2, anything else is refused.
 *   <li><b>Flow id.</b> {@code ^[A-Za-z0-9_-]{1,128}$}; the leading-{@code _} space is the runtime's,
 *       so a caller-supplied flow id starting with {@code _} is refused. Never check a flow id the
 *       server returned with {@link #validateFlowId}: server answers carry {@code _default}.
 * </ul>
 */
public final class SeamIds {
  private SeamIds() {}

  /** The literal every decision id starts with. */
  public static final String DECISION_ID_PREFIX = "dec:";
  /** The runtime's reserved flow for sessions with no flow (always Live). */
  public static final String DEFAULT_FLOW_ID = "_default";
  /** The runtime's control-chain flow (env {@code ""}); never a decision's flow. */
  public static final String CONTROL_FLOW_ID = "_control";

  /** The longest a whole v2 decision id may be (seam-types {@code DECISION_ID_V2_MAX}). */
  public static final int DECISION_ID_V2_MAX = 128;
  /**
   * Tenant + flow id + placement together: the rest of a v2 id is a fixed 43 bytes, so 85 keeps every id
   * within {@link #DECISION_ID_V2_MAX}. Refused, never truncated.
   */
  public static final int DECISION_ID_V2_PARTS_MAX = DECISION_ID_V2_MAX - 43;
  /** The refusal word of an over-long v2 id, the first word of its reason. */
  public static final String DECISION_ID_TOO_LONG = "decision_id_too_long";

  private static final int SESSION_ID_MAX_BYTES = 128;
  private static final int SESSION_ID_TOKEN_MIN_LEN = 22;
  private static final long MAX_UNIX_MS = (1L << 48) - 1;
  private static final Pattern ID_GRAMMAR = Pattern.compile("[A-Za-z0-9_-]{1,128}");
  private static final Pattern TOKEN = Pattern.compile("[A-Za-z0-9_-]+");
  private static final Pattern UUID_SHAPE =
      Pattern.compile("[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}");
  private static final Pattern CANONICAL_UUID =
      Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
  private static final Pattern CANONICAL_V4_OR_V7 =
      Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[47][0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}");
  private static final Pattern PLACEMENT_SANDBOX = Pattern.compile("s([1-9][0-9]*)");
  private static final SecureRandom RNG = new SecureRandom();

  /** A session id the SDK refuses. The id itself is never echoed. */
  public static final class InvalidSessionIdException extends IllegalArgumentException {
    private final String reason;

    InvalidSessionIdException(String reason) {
      super("invalid session id: " + reason);
      this.reason = reason;
    }

    /** Which rule refused it, in words. */
    public String reason() {
      return reason;
    }
  }

  /** A decision id that is neither a valid v1 nor a valid v2 decision id. */
  public static final class InvalidDecisionIdException extends IllegalArgumentException {
    private final String reason;

    InvalidDecisionIdException(String reason) {
      super("invalid decision id: " + reason);
      this.reason = reason;
    }

    /** Which rule refused it, in words. */
    public String reason() {
      return reason;
    }
  }

  /** A flow id off the grammar or in the runtime's reserved leading-{@code _} space. */
  public static final class InvalidFlowIdException extends IllegalArgumentException {
    private final String reason;

    InvalidFlowIdException(String reason) {
      super("invalid flow id: " + reason);
      this.reason = reason;
    }

    /** Which rule refused it, in words. */
    public String reason() {
      return reason;
    }
  }

  /**
   * A parsed decision id. {@code form} is 1 ({@code dec:{tenant}:{session}}) or 2; {@code flowId},
   * {@code env} and {@code version} are set on form 2 only ({@code flowId}/{@code env} null on form
   * 1). {@code env} is {@code "live"} (placement {@code l}, version 0) or {@code "sandbox"} (placement
   * {@code s<version>}, version ≥ 1); {@code version} is a u32 held in a long.
   */
  public record DecisionId(
      int form, String tenant, String flowId, String env, long version, String sessionId) {
    @Override
    public String toString() {
      if (form == 2) {
        String placement = "live".equals(env) ? "l" : "s" + version;
        return DECISION_ID_PREFIX + tenant + ":" + flowId + ":" + placement + ":" + sessionId;
      }
      return DECISION_ID_PREFIX + tenant + ":" + sessionId;
    }
  }

  private static String v7Refusal(String id) {
    if (id == null) return "must be a string, not null";
    if (!CANONICAL_UUID.matcher(id).matches()) {
      return "must be a canonical lowercase UUID (36 characters, hyphens at 8, 13, 18, 23)";
    }
    if (id.charAt(14) != '7') return "must be a UUID version 7 (mint one with newSessionId())";
    if ("89ab".indexOf(id.charAt(19)) < 0) return "must carry the RFC 9562 variant";
    return null;
  }

  private static String p4Refusal(String id) {
    if (id == null) return "must be a string, not null";
    if (hasLoneSurrogate(id)) return "is not valid UTF-8";
    if (id.getBytes(StandardCharsets.UTF_8).length > SESSION_ID_MAX_BYTES) {
      return "is over the " + SESSION_ID_MAX_BYTES + "-byte cap";
    }
    if (UUID_SHAPE.matcher(id).matches()) {
      return CANONICAL_V4_OR_V7.matcher(id).matches()
          ? null
          : "a UUID-form id must be a canonical lowercase UUID of version 4 or 7";
    }
    if (!TOKEN.matcher(id).matches()) return "uses characters outside [A-Za-z0-9_-]";
    if (id.length() < SESSION_ID_TOKEN_MIN_LEN) {
      return "a token id must be at least " + SESSION_ID_TOKEN_MIN_LEN + " characters";
    }
    return null;
  }

  private static boolean hasLoneSurrogate(String s) {
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (Character.isHighSurrogate(c)) {
        if (i + 1 >= s.length() || !Character.isLowSurrogate(s.charAt(i + 1))) return true;
        i++;
      } else if (Character.isLowSurrogate(c)) {
        return true;
      }
    }
    return false;
  }

  /**
   * The RFC 9562 UUIDv7 for {@code unixMs} with {@code rand} (10 bytes) as its random bits' source.
   * Exported for the conformance vectors; callers want {@link #newSessionId()}.
   *
   * @throws IllegalArgumentException if {@code unixMs} is outside the 48-bit range or {@code rand} is
   *     not 10 bytes
   */
  public static String uuid7From(long unixMs, byte[] rand) {
    if (unixMs < 0 || unixMs > MAX_UNIX_MS) {
      throw new IllegalArgumentException(
          "the clock is outside the UUIDv7 48-bit millisecond range");
    }
    if (rand == null || rand.length != 10) throw new IllegalArgumentException("rand must be 10 bytes");
    byte[] b = new byte[16];
    for (int i = 5; i >= 0; i--) {
      b[i] = (byte) unixMs;
      unixMs >>>= 8;
    }
    System.arraycopy(rand, 0, b, 6, 10);
    b[6] = (byte) (0x70 | (b[6] & 0x0f)); // version 7
    b[8] = (byte) (0x80 | (b[8] & 0x3f)); // variant 10
    StringBuilder h = new StringBuilder(36);
    for (int i = 0; i < 16; i++) {
      if (i == 4 || i == 6 || i == 8 || i == 10) h.append('-');
      h.append(Character.forDigit((b[i] >> 4) & 0xf, 16)).append(Character.forDigit(b[i] & 0xf, 16));
    }
    return h.toString();
  }

  /**
   * Mint a session id: a UUIDv7 of the current Unix time in milliseconds and 74 random bits from a
   * {@link SecureRandom}, in canonical lowercase form.
   */
  public static String newSessionId() {
    byte[] rand = new byte[10];
    RNG.nextBytes(rand);
    return uuid7From(System.currentTimeMillis(), rand);
  }

  /**
   * Return {@code sessionId} unchanged if it is a canonical lowercase UUIDv7.
   *
   * @throws InvalidSessionIdException otherwise
   */
  public static String validateSessionId(String sessionId) {
    String reason = v7Refusal(sessionId);
    if (reason != null) throw new InvalidSessionIdException(reason);
    return sessionId;
  }

  /** {@code true} iff {@code sessionId} is a canonical lowercase UUIDv7. */
  public static boolean isValidSessionId(String sessionId) {
    return v7Refusal(sessionId) == null;
  }

  /** The Unix-millisecond time embedded in a UUIDv7 session id (its first 48 bits). */
  public static long sessionIdUnixMs(String sessionId) {
    validateSessionId(sessionId);
    return Long.parseLong(sessionId.substring(0, 8) + sessionId.substring(9, 13), 16);
  }

  /** {@code true} iff {@code flowId} is in the runtime's reserved leading-{@code _} space. */
  public static boolean isReservedFlowId(String flowId) {
    return flowId != null && flowId.startsWith("_");
  }

  /**
   * Return {@code flowId} unchanged if a caller may name it. Caller-supplied values only.
   *
   * @throws InvalidFlowIdException otherwise
   */
  public static String validateFlowId(String flowId) {
    if (flowId == null || !ID_GRAMMAR.matcher(flowId).matches()) {
      throw new InvalidFlowIdException("must match ^[A-Za-z0-9_-]{1,128}$");
    }
    if (isReservedFlowId(flowId)) {
      throw new InvalidFlowIdException("the leading-'_' flow id space is reserved for the runtime");
    }
    return flowId;
  }

  private static void checkTenant(String tenant) {
    if (tenant == null || !ID_GRAMMAR.matcher(tenant).matches()) {
      throw new InvalidDecisionIdException("tenant must match ^[A-Za-z0-9_-]{1,128}$");
    }
  }

  /**
   * Build the v1 decision id {@code dec:{tenant}:{sessionId}} the runtime writes until SB-F3. The
   * session half is checked by the pre-Stage-B P4 rule. There is no v2 builder: the runtime mints v2
   * ids itself.
   */
  public static String decisionIdForSession(String tenant, String sessionId) {
    checkTenant(tenant);
    String reason = p4Refusal(sessionId);
    if (reason != null) throw new InvalidDecisionIdException("session half: " + reason);
    return DECISION_ID_PREFIX + tenant + ":" + sessionId;
  }

  /**
   * Parse a decision id of either form.
   *
   * @throws InvalidDecisionIdException for anything that is neither a valid v1 nor a valid v2 id
   */
  public static DecisionId parseDecisionId(String decisionId) {
    if (decisionId == null || !decisionId.startsWith(DECISION_ID_PREFIX)) {
      throw new InvalidDecisionIdException("must start with 'dec:'");
    }
    String[] parts = decisionId.split(":", -1);
    if (parts.length == 5) return parseV2(parts);
    if (parts.length != 3) {
      throw new InvalidDecisionIdException(
          "must be dec:{tenant}:{session} or dec:{tenant}:{flow_id}:{l|s<version>}:{uuidv7}");
    }
    checkTenant(parts[1]);
    String reason = p4Refusal(parts[2]);
    if (reason != null) throw new InvalidDecisionIdException("session half: " + reason);
    return new DecisionId(1, parts[1], null, null, 0, parts[2]);
  }

  private static DecisionId parseV2(String[] parts) {
    String tenant = parts[1];
    String flowId = parts[2];
    String placement = parts[3];
    String sessionId = parts[4];
    checkTenant(tenant);
    String env;
    long version;
    if (placement.equals("l")) {
      env = "live";
      version = 0;
    } else {
      Matcher m = PLACEMENT_SANDBOX.matcher(placement);
      long v = -1;
      if (m.matches() && m.group(1).length() <= 10) v = Long.parseLong(m.group(1));
      if (v < 1 || v > 0xFFFF_FFFFL) {
        throw new InvalidDecisionIdException(
            "placement must be l or s<version> (1..=4294967295, no leading zero)");
      }
      env = "sandbox";
      version = v;
    }
    String reason = v7Refusal(sessionId);
    if (reason != null) throw new InvalidDecisionIdException("session part: " + reason);
    if (!ID_GRAMMAR.matcher(flowId).matches()) {
      throw new InvalidDecisionIdException("flow id must match ^[A-Za-z0-9_-]{1,128}$");
    }
    if (isReservedFlowId(flowId) && !(flowId.equals(DEFAULT_FLOW_ID) && env.equals("live"))) {
      throw new InvalidDecisionIdException(
          "flow id is reserved for the runtime (only _default, only on l)");
    }
    // Checked last, in the runtime's order (seam-types ids.rs). Every part is ASCII by its grammar.
    if (tenant.length() + flowId.length() + placement.length() > DECISION_ID_V2_PARTS_MAX) {
      throw new InvalidDecisionIdException(
          DECISION_ID_TOO_LONG
              + ": tenant, flow id and placement are over "
              + DECISION_ID_V2_PARTS_MAX
              + " bytes together (the id would pass "
              + DECISION_ID_V2_MAX
              + ")");
    }
    return new DecisionId(2, tenant, flowId, env, version, Objects.requireNonNull(sessionId));
  }
}
