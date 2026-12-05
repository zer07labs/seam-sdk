package com.zer07labs.seam;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The checked values of the decision lifecycle's request half (seam-runtime {@code
 * docs/specs/decision-lifecycle-api.v1.md}, L0.5c): the typed case a gated decision is decided on
 * ({@link GateCase}), the unit it belongs to ({@link GateUnit}) and decision-api's signed answer carried as
 * its exact bytes ({@link GateAnswer}), plus the pairing rules of a RunDecision / Commit ({@link
 * #checkFields}) and a PrepareDecision ({@link #checkPrepare}).
 *
 * <p>This module has no session client and no generated stubs, so these are the same checks the Python and
 * TS clients run before any RPC, for a caller that builds its own {@code seam.api.v1} request from its own
 * stubs:
 *
 * <pre>{@code
 * GateRequest.GateCase gc = GateRequest.GateCase.fromJson("payments", caseJson); // refused: never sent
 * req.setGateCase(seam.api.v1.GateCase.newBuilder()
 *     .setDomain(gc.domain()).setCaseJson(ByteString.copyFrom(gc.caseJson())));
 * }</pre>
 *
 * <p>Only the wire-pinned shapes are checked: the grammars, the oneofs, the UUIDv7 and v2 decision-id
 * forms, and the prepare_id / decision_id pairing. The case schema, act-by and policy rules are the
 * server's. A runtime that does not implement the lifecycle refuses each field with {@code
 * GATE_LIFECYCLE_NOT_BUILT} ({@link Refusals#isLifecycleNotBuilt}). {@code
 * conformance/gate_request_vectors.json} is the shared oracle.
 */
public final class GateRequest {
  private GateRequest() {}

  /** The largest number magnitude a case value may carry: 2^53 - 1. */
  public static final long CASE_NUMBER_MAX = (1L << 53) - 1;

  /** {@code GateUnit.business_event_id}: 1-256 UTF-8 bytes, used as given. */
  public static final int BUSINESS_EVENT_ID_MAX_BYTES = 256;

  private static final Pattern DOMAIN = Pattern.compile("[A-Za-z0-9._:-]{1,128}");
  private static final Pattern CASE_KEY = Pattern.compile("[A-Za-z0-9_]{1,64}");
  private static final BigInteger MAX_BIG = BigInteger.valueOf(CASE_NUMBER_MAX);
  private static final BigDecimal MAX_DEC = BigDecimal.valueOf(CASE_NUMBER_MAX);

  /**
   * A decision-lifecycle argument the SDK refuses before any RPC. {@link #reason()} says which rule, in
   * words, and never echoes a case value.
   */
  public static final class InvalidGateRequestException extends IllegalArgumentException {
    private final String reason;

    public InvalidGateRequestException(String reason) {
      super("invalid gate request: " + reason);
      this.reason = reason;
    }

    public String reason() {
      return reason;
    }
  }

  private static InvalidGateRequestException refuse(String reason) {
    return new InvalidGateRequestException(reason);
  }

  /**
   * The typed case decision-api decides ({@code seam.api.v1.GateCase}). It keeps a private copy of the
   * bytes it sends; two cases are equal when their domain and bytes are.
   */
  public static final class GateCase {
    private final String domain;
    private final byte[] caseJson;

    private GateCase(String domain, byte[] caseJson) {
      this.domain = domain;
      this.caseJson = caseJson;
    }

    /**
     * Check the case's JSON object bytes and keep them to send exactly as given (the digest is the
     * server's JCS, never the client's). {@code domain} is 1-128 of {@code [A-Za-z0-9._:-]}. The case is
     * one flat I-JSON object: keys 1-64 of {@code [A-Za-z0-9_]}, no key twice; each value a non-empty
     * string, a number of magnitude at most 2^53 - 1, or a boolean; no null, nothing nested.
     */
    public static GateCase fromJson(String domain, byte[] caseJson) {
      checkDomain(domain);
      Objects.requireNonNull(caseJson, "caseJson");
      byte[] raw = caseJson.clone();
      scanFlatCase(raw);
      return new GateCase(domain, raw);
    }

    /**
     * Check a case map and serialize it as compact JSON, in the map's own iteration order. A value is a
     * {@link Boolean}, a {@link String}, or a {@link Byte}, {@link Short}, {@link Integer}, {@link Long},
     * {@link BigInteger}, {@link Float}, {@link Double} or {@link BigDecimal}; the rules of {@link
     * #fromJson} apply.
     */
    public static GateCase of(String domain, Map<String, ?> c) {
      checkDomain(domain);
      if (c == null) throw refuse("the case must be a JSON object");
      StringBuilder out = new StringBuilder("{");
      boolean first = true;
      for (Map.Entry<String, ?> e : c.entrySet()) {
        String key = e.getKey();
        if (key == null || !CASE_KEY.matcher(key).matches()) {
          throw refuse("a case key must be 1-64 characters of [A-Za-z0-9_]");
        }
        if (!first) out.append(',');
        first = false;
        appendString(out, key);
        out.append(':');
        appendValue(out, key, e.getValue());
      }
      out.append('}');
      return new GateCase(domain, out.toString().getBytes(StandardCharsets.UTF_8));
    }

    /** The decision domain ({@code GateCase.domain}). */
    public String domain() {
      return domain;
    }

    /** A fresh copy of the exact bytes sent as {@code GateCase.case_json}. */
    public byte[] caseJson() {
      return caseJson.clone();
    }

    @Override
    public boolean equals(Object o) {
      return o instanceof GateCase g && domain.equals(g.domain) && Arrays.equals(caseJson, g.caseJson);
    }

    @Override
    public int hashCode() {
      return 31 * domain.hashCode() + Arrays.hashCode(caseJson);
    }

    @Override
    public String toString() {
      return "GateCase[domain=" + domain + ", " + caseJson.length + " bytes]";
    }
  }

  private static void checkDomain(String domain) {
    if (domain == null || !DOMAIN.matcher(domain).matches()) {
      throw refuse("the domain must be 1-128 characters of [A-Za-z0-9._:-]");
    }
  }

  private static InvalidGateRequestException valueRefusal(String key, String what) {
    return refuse("case value \"" + key + "\": " + what);
  }

  private static boolean hasLoneSurrogate(String s) {
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (Character.isHighSurrogate(c)) {
        if (i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1))) {
          i++;
          continue;
        }
        return true;
      }
      if (Character.isLowSurrogate(c)) return true;
    }
    return false;
  }

  private static void checkString(String key, String s) {
    if (s.isEmpty()) throw valueRefusal(key, "a string must be non-empty");
    if (hasLoneSurrogate(s)) throw valueRefusal(key, "a lone surrogate is not valid I-JSON");
  }

  private static void checkInt(String key, BigInteger n) {
    if (n.abs().compareTo(MAX_BIG) > 0) {
      throw valueRefusal(key, "a number's magnitude must be at most 2^53-1");
    }
  }

  private static void checkDouble(String key, double d) {
    if (!Double.isFinite(d) || Math.abs(d) > CASE_NUMBER_MAX) {
      throw valueRefusal(key, "a number must be finite with magnitude at most 2^53-1");
    }
  }

  /**
   * The number rule on a well-formed JSON number literal: an integer literal is compared exactly; any
   * other is read as an IEEE double, which must be finite.
   */
  private static void checkNumberLiteral(String key, String lit) {
    if (lit.indexOf('.') < 0 && lit.indexOf('e') < 0 && lit.indexOf('E') < 0) {
      checkInt(key, new BigInteger(lit));
    } else {
      checkDouble(key, Double.parseDouble(lit));
    }
  }

  private static void appendValue(StringBuilder out, String key, Object v) {
    if (v instanceof Boolean b) {
      out.append(b.booleanValue());
    } else if (v instanceof String s) {
      checkString(key, s);
      appendString(out, s);
    } else if (v instanceof Byte || v instanceof Short || v instanceof Integer || v instanceof Long) {
      long n = ((Number) v).longValue();
      checkInt(key, BigInteger.valueOf(n));
      out.append(n);
    } else if (v instanceof BigInteger n) {
      checkInt(key, n);
      out.append(n);
    } else if (v instanceof Float || v instanceof Double) {
      double d = ((Number) v).doubleValue();
      checkDouble(key, d);
      out.append(v instanceof Float f ? Float.toString(f) : Double.toString(d));
    } else if (v instanceof BigDecimal n) {
      if (n.abs().compareTo(MAX_DEC) > 0) {
        throw valueRefusal(key, "a number must be finite with magnitude at most 2^53-1");
      }
      out.append(n.toString());
    } else if (v == null) {
      throw valueRefusal(key, "must be a non-empty string, a number or a boolean (the case has no null)");
    } else {
      throw valueRefusal(key, "must be a non-empty string, a number or a boolean (the case is flat)");
    }
  }

  private static void appendString(StringBuilder out, String s) {
    out.append('"');
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      switch (c) {
        case '"' -> out.append("\\\"");
        case '\\' -> out.append("\\\\");
        case '\n' -> out.append("\\n");
        case '\r' -> out.append("\\r");
        case '\t' -> out.append("\\t");
        case '\b' -> out.append("\\b");
        case '\f' -> out.append("\\f");
        default -> {
          if (c < 0x20) out.append(String.format("\\u%04x", (int) c));
          else out.append(c);
        }
      }
    }
    out.append('"');
  }

  /**
   * A strict reader for the one shape a case may take: it refuses what a lenient JSON reader would let
   * through (a repeated key, a lone surrogate escape, NaN, a raw control character, trailing content).
   */
  private static void scanFlatCase(byte[] raw) {
    String text;
    try {
      text =
          StandardCharsets.UTF_8
              .newDecoder()
              .onMalformedInput(CodingErrorAction.REPORT)
              .onUnmappableCharacter(CodingErrorAction.REPORT)
              .decode(ByteBuffer.wrap(raw))
              .toString();
    } catch (CharacterCodingException e) {
      throw refuse("the case bytes are not UTF-8");
    }
    new Scanner(text).flatObject();
  }

  private static final class Scanner {
    private final String s;
    private int i;

    Scanner(String s) {
      this.s = s;
    }

    void flatObject() {
      ws();
      if (!eat('{')) throw refuse("the case must be a JSON object");
      Set<String> seen = new HashSet<>();
      ws();
      if (!eat('}')) {
        while (true) {
          String key = str();
          if (!seen.add(key)) throw refuse("the case repeats a key (I-JSON forbids duplicates)");
          if (!CASE_KEY.matcher(key).matches()) {
            throw refuse("a case key must be 1-64 characters of [A-Za-z0-9_]");
          }
          ws();
          if (!eat(':')) throw refuse("the case bytes are not JSON (expected ':')");
          ws();
          value(key);
          ws();
          if (eat('}')) break;
          if (!eat(',')) throw refuse("the case bytes are not JSON (expected ',' or '}')");
          ws();
        }
      }
      ws();
      if (i != s.length()) throw refuse("the case bytes are not JSON (trailing content)");
    }

    private void ws() {
      while (i < s.length()) {
        char c = s.charAt(i);
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r') return;
        i++;
      }
    }

    private boolean eat(char c) {
      if (i < s.length() && s.charAt(i) == c) {
        i++;
        return true;
      }
      return false;
    }

    private int hex4() {
      if (i + 4 > s.length()) return -1;
      int v = 0;
      for (int k = 0; k < 4; k++) {
        int d = Character.digit(s.charAt(i + k), 16);
        if (d < 0 || s.charAt(i + k) > 0x7f) return -1;
        v = v * 16 + d;
      }
      i += 4;
      return v;
    }

    private String str() {
      if (!eat('"')) throw refuse("the case bytes are not JSON (expected a string key)");
      StringBuilder out = new StringBuilder();
      while (true) {
        if (i >= s.length()) throw malformedString();
        char c = s.charAt(i++);
        if (c == '"') return out.toString();
        if (c < 0x20) throw malformedString();
        if (c != '\\') {
          out.append(c);
          continue;
        }
        if (i >= s.length()) throw malformedString();
        char e = s.charAt(i++);
        switch (e) {
          case '"', '\\', '/' -> out.append(e);
          case 'b' -> out.append('\b');
          case 'f' -> out.append('\f');
          case 'n' -> out.append('\n');
          case 'r' -> out.append('\r');
          case 't' -> out.append('\t');
          case 'u' -> {
            int u = hex4();
            if (u < 0) throw malformedString();
            char ch = (char) u;
            if (Character.isSurrogate(ch)) {
              if (Character.isLowSurrogate(ch) || !eat('\\') || !eat('u')) throw loneSurrogate();
              int lo = hex4();
              if (lo < 0) throw malformedString();
              if (!Character.isLowSurrogate((char) lo)) throw loneSurrogate();
              out.append(ch).append((char) lo);
            } else {
              out.append(ch);
            }
          }
          default -> throw malformedString();
        }
      }
    }

    private InvalidGateRequestException malformedString() {
      return refuse("the case bytes are not JSON (a malformed string)");
    }

    private InvalidGateRequestException loneSurrogate() {
      return refuse("the case carries a lone surrogate, which is not valid I-JSON");
    }

    private boolean literal(String word) {
      if (s.startsWith(word, i)) {
        i += word.length();
        return true;
      }
      return false;
    }

    private void value(String key) {
      if (i >= s.length()) throw refuse("the case bytes are not JSON (a member has no value)");
      char c = s.charAt(i);
      if (c == '"') {
        if (str().isEmpty()) throw valueRefusal(key, "a string must be non-empty");
        return;
      }
      if (c == 't' && literal("true")) return;
      if (c == 'f' && literal("false")) return;
      if (c == 'n' && literal("null")) {
        throw valueRefusal(key, "must be a non-empty string, a number or a boolean (the case has no null)");
      }
      if (c == '{' || c == '[') {
        throw valueRefusal(key, "must be a non-empty string, a number or a boolean (the case is flat)");
      }
      if (c == '-' || (c >= '0' && c <= '9')) {
        int start = i;
        eat('-');
        if (!eat('0') && !digits()) throw malformedNumber();
        if (eat('.') && !digits()) throw malformedNumber();
        if (eat('e') || eat('E')) {
          if (!eat('+')) eat('-');
          if (!digits()) throw malformedNumber();
        }
        checkNumberLiteral(key, s.substring(start, i));
        return;
      }
      throw refuse("the case bytes are not JSON (an unknown value)");
    }

    private boolean digits() {
      int start = i;
      while (i < s.length() && s.charAt(i) >= '0' && s.charAt(i) <= '9') i++;
      return i > start;
    }

    private InvalidGateRequestException malformedNumber() {
      return refuse("the case bytes are not JSON (a malformed number)");
    }
  }

  /**
   * The unit a decision belongs to ({@code seam.api.v1.GateUnit}): exactly one of {@code
   * business_event_id} (the caller's business event) or {@code unit_ref} (the v2 decision id of the unit's
   * first record, for a retry or a compliance of it).
   */
  public static final class GateUnit {
    private final String businessEventId;
    private final String unitRef;

    private GateUnit(String businessEventId, String unitRef) {
      this.businessEventId = businessEventId;
      this.unitRef = unitRef;
    }

    /** The unit of the caller's business event id: 1-256 UTF-8 bytes, used as given. */
    public static GateUnit businessEvent(String businessEventId) {
      Objects.requireNonNull(businessEventId, "businessEventId");
      if (hasLoneSurrogate(businessEventId)) {
        throw refuse("business_event_id is not valid UTF-8 (a lone surrogate)");
      }
      int n = businessEventId.getBytes(StandardCharsets.UTF_8).length;
      if (n < 1 || n > BUSINESS_EVENT_ID_MAX_BYTES) {
        throw refuse("business_event_id must be 1-256 UTF-8 bytes");
      }
      return new GateUnit(businessEventId, null);
    }

    /** The unit whose first record is the v2 decision id {@code unitRef}. */
    public static GateUnit firstDecision(String unitRef) {
      Objects.requireNonNull(unitRef, "unitRef");
      return new GateUnit(null, checkV2DecisionId(unitRef, "unit_ref"));
    }

    /** The unit's {@code business_event_id}, or null when it is a {@code unit_ref}. */
    public String businessEventId() {
      return businessEventId;
    }

    /** The unit's {@code unit_ref}, or null when it is a {@code business_event_id}. */
    public String unitRef() {
      return unitRef;
    }

    @Override
    public boolean equals(Object o) {
      return o instanceof GateUnit u
          && Objects.equals(businessEventId, u.businessEventId)
          && Objects.equals(unitRef, u.unitRef);
    }

    @Override
    public int hashCode() {
      return Objects.hash(businessEventId, unitRef);
    }
  }

  private static String checkV2DecisionId(String id, String what) {
    SeamIds.DecisionId d;
    try {
      d = SeamIds.parseDecisionId(id);
    } catch (SeamIds.InvalidDecisionIdException e) {
      throw refuse(what + ": " + e.getMessage());
    }
    if (d.form() != 2) {
      throw refuse(what + " must be a v2 decision id dec:{tenant}:{flow_id}:{l|s<version>}:{uuidv7}");
    }
    return id;
  }

  private static String checkUuid7(String id, String what) {
    try {
      return SeamIds.validateSessionId(id);
    } catch (SeamIds.InvalidSessionIdException e) {
      throw refuse(what + ": " + e.getMessage());
    }
  }

  /**
   * decision-api's signed answer as its exact bytes ({@code seam.api.v1.GateAnswer}): exactly one of the
   * full JSON form or the compact form (starting {@code 0xD2 0x02}). Presented on a commit when the
   * runtime may no longer hold the prepared answer; the runtime verifies it and never trusts it.
   */
  public static final class GateAnswer {
    private final byte[] fullJson;
    private final byte[] compact;

    private GateAnswer(byte[] fullJson, byte[] compact) {
      this.fullJson = fullJson;
      this.compact = compact;
    }

    /** The full JSON form, which must be non-empty. A copy is kept. */
    public static GateAnswer ofFullJson(byte[] fullJson) {
      Objects.requireNonNull(fullJson, "fullJson");
      if (fullJson.length == 0) throw refuse("an answer form must be non-empty");
      return new GateAnswer(fullJson.clone(), null);
    }

    /** The compact form, which must start {@code 0xD2 0x02}. A copy is kept. */
    public static GateAnswer ofCompact(byte[] compact) {
      Objects.requireNonNull(compact, "compact");
      if (compact.length == 0) throw refuse("an answer form must be non-empty");
      if (compact.length < 2 || compact[0] != (byte) 0xD2 || compact[1] != 0x02) {
        throw refuse("a compact answer must start 0xD2 0x02");
      }
      return new GateAnswer(null, compact.clone());
    }

    /** A copy of the full JSON form, or null when the answer is compact. */
    public byte[] fullJson() {
      return fullJson == null ? null : fullJson.clone();
    }

    /** A copy of the compact form, or null when the answer is full JSON. */
    public byte[] compact() {
      return compact == null ? null : compact.clone();
    }

    @Override
    public boolean equals(Object o) {
      return o instanceof GateAnswer a
          && Arrays.equals(fullJson, a.fullJson)
          && Arrays.equals(compact, a.compact);
    }

    @Override
    public int hashCode() {
      return 31 * Arrays.hashCode(fullJson) + Arrays.hashCode(compact);
    }
  }

  /**
   * Check the Gate fields of a RunDecision or Commit before any RPC. A null argument is absent and leaves
   * its proto field unset, so a request that sets none of them sends the bytes it sent before. {@code
   * decisionId} is required with {@code prepareId} and absent without it (decision-lifecycle-rules.v1.md
   * §2 check 3), {@code preparedAnswer} only travels with the {@code prepareId} it was prepared under,
   * {@code prepareId} is a UUIDv7 and {@code decisionId} a v2 decision id.
   *
   * @throws InvalidGateRequestException on the first rule broken
   */
  public static void checkFields(
      GateCase gateCase,
      GateUnit unit,
      String prepareId,
      GateAnswer preparedAnswer,
      String decisionId) {
    if ((prepareId == null) != (decisionId == null)) {
      throw refuse(
          "prepare_id and decision_id travel together: the commit names the decision id it was prepared under");
    }
    if (preparedAnswer != null && prepareId == null) {
      throw refuse("prepared_answer needs the prepare_id it was prepared under");
    }
    if (prepareId != null) checkUuid7(prepareId, "prepare_id");
    if (decisionId != null) checkV2DecisionId(decisionId, "decision_id");
  }

  /**
   * Check the ids of a PrepareDecisionRequest and return the {@code ask_id} to send. {@code decisionId},
   * when given, re-asks for a decision already prepared and is a v2 decision id. With no {@code askId}
   * (null) one is minted (a UUIDv7), so a resend of the same request repeats the same ask rather than
   * making a second; send the returned value on every resend.
   *
   * @throws InvalidGateRequestException on the first rule broken
   */
  public static String checkPrepare(String decisionId, String askId) {
    if (decisionId != null) checkV2DecisionId(decisionId, "decision_id");
    return askId == null ? SeamIds.newSessionId() : checkUuid7(askId, "ask_id");
  }
}
