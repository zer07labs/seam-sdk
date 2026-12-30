package com.zer07labs.seam;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;
import com.zer07labs.seam.SeamCrypto.CommitmentRefusal;
import com.zer07labs.seam.SeamIds.DecisionId;
import com.zer07labs.seam.SeamIds.InvalidDecisionIdException;
import java.io.IOException;
import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.function.Predicate;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * The signed answer of decision-api, version 4 ({@code decision-api-gate-response.v4}): a full reader.
 *
 * <p>It reads both forms, the full JSON one and the compact one that a record holds, checks the signature
 * under keys that the caller trusts, and then every rule of the format. An answer is returned only when all
 * of it holds; otherwise a {@link CommitmentRefusal} names the first rule that failed. {@code compact_tag},
 * {@code compact_form}, {@code envelope}, {@code anchor}, {@code key_not_in_force} and {@code signature} say
 * that it is not decision-api's answer; every other name, that it is one nobody may use. Vectors: {@code
 * conformance/answer-v4/vectors.json}. Twin of Python {@code seam_sdk._gate_answer_v4}.
 *
 * <pre>
 * leaf    = SHA-256(JCS(answer))
 * node    = SHA-256(0x01 ‖ left ‖ right)                       (the tree has the shape of RFC 6962)
 * message = "decision-api-gate-response.v4" ‖ 0x0A ‖ root[32] ‖ u8(count) ‖ be64(signed_at_ms)
 * </pre>
 *
 * <p>The compact bytes are decoded to the same answer and written as JCS again, so both forms go through the
 * same checks. <b>A model's option binds only inside the customer's signed limits.</b>
 */
public final class GateAnswerV4 {
  private GateAnswerV4() {}

  /** The answer's {@code format}, and the first bytes of the signed message. */
  public static final String FORMAT = "decision-api-gate-response.v4";

  private static final int PREFIX_0 = 0xD2;
  private static final int PREFIX_1 = 0x04;
  private static final long MAX_INT = (1L << 53) - 1;
  private static final long MAX_WINDOW_MS = 3_600_000;
  private static final String INTERIM = "interim_rule:";
  private static final HexFormat HEX = HexFormat.of();

  /**
   * One key the caller trusts for answers of this tenant and env. {@code publicKey} is 32 raw bytes. It is in
   * force from {@code notBeforeMs} until just before {@code notAfterMs} ({@code null}: no end).
   */
  public record AnswerKey(String keyId, byte[] publicKey, long notBeforeMs, Long notAfterMs) {}

  /**
   * What the compact form leaves out, taken from the record that holds it. With a wrong value another answer
   * comes out, and its signature fails.
   */
  public record AnswerContext(
      String tenant, String env, String flowId, String domain, String attemptId) {}

  /** The full form of an answer: the signed text, its place in the batch, and the batch's signature. */
  public record FullAnswer(
      String answerJcs,
      int leafIndex,
      String leafSha256,
      List<String> path,
      String rootSha256,
      int count,
      long signedAtMs,
      String keyId,
      String sig) {}

  /**
   * An answer that passed every check. {@code answer} is the signed JSON object, {@code full} its full form.
   * {@code binds} is {@code "model"}, {@code "rule"} (a rule under a certificate) or {@code null}; {@code
   * option} is what the agent must do then, else {@code null}.
   */
  public record Answer(
      JsonObject answer, String reference, String binds, String option, FullAnswer full) {}

  private static final List<String> KEYS =
      List.of(
          ("format tenant env flow_id domain attempt_id ask_id prepare_id inputs_hash unit action outcome "
                  + "route_reason path instruction status explore score model_release manifest_hash "
                  + "model_observed identity_binding certificate_id config policy_digest prereg_digest "
                  + "lifecycle hold_reason answered_at_ms execute_by_ms control_gen waiting_case "
                  + "no_score_reason limits subject_tags")
              .split(" "));
  private static final Map<String, List<String>> NESTED = new LinkedHashMap<>();

  static {
    NESTED.put("unit", List.of("source", "digest", "unit_key_id"));
    NESTED.put("instruction", List.of("kind", "option", "authority"));
    NESTED.put("explore", List.of("arm", "propensity_bp", "experiment_id"));
    NESTED.put("score", List.of("option", "probability", "threshold", "segment"));
    NESTED.put("config", List.of("rev", "doc_sha256"));
    NESTED.put("limits", List.of("result", "version", "key_id", "share_draw", "check_draw"));
  }

  private static final List<String> DRAW = List.of("value", "rate_bp");

  // The compact form's lists. Their order is part of the format, and they never grow.
  private static final List<String> SOURCES = List.of("decision_id", "business_event_id");
  private static final List<String> ACTIONS = List.of("automate", "advise", "route", "refused");
  private static final List<String> PATHS =
      List.of("certified", "explore", INTERIM, "model_limits");
  private static final List<String> NO_SCORE =
      List.of("scorer_failed", "rule", "draws_stopped", "refused", "not_asked");
  private static final List<String> ROUTE_REASONS =
      List.of(
          "rule",
          "uncertified",
          "below_threshold",
          "cannot_tell",
          "option_not_automated",
          "drift_hold",
          "outcome_hold",
          "certificate_expired",
          "certificate_model_mismatch",
          "require_calibration",
          "cost",
          "cost_field_missing",
          "capacity_deferred",
          "model_failed",
          "outside_limits",
          "waiting_case");
  private static final List<String> RULES = List.of("own_rule", "follow_model", "escalate");
  private static final List<String> AUTHORITIES =
      List.of("certificate", "exploration", "interim_rule", "rule", "control", "model_limits");
  private static final List<String> STATUSES =
      List.of(
          "answered", "score_unavailable", "explore_skipped", "cap_exhausted", "paused", "withdrawn");
  private static final List<String> LIFECYCLES =
      List.of("setup", "settling", "certified", "held", "lapsed");
  private static final List<String> HOLDS = List.of("outcome_hold", "drift_hold");
  private static final List<String> BINDINGS = List.of("pinned", "alias", "unobservable");
  private static final List<String> RESULTS =
      List.of(
          "inside",
          "no_limits",
          "not_checked",
          "other_release",
          "answer_not_allowed",
          "below_bar",
          "over_amount",
          "amount_unreadable",
          "outside_share",
          "held_back");

  /** The actions a status word may stand with. A word that is not here is accepted, except on automate. */
  private static final Map<String, List<String>> STATUS_ACTIONS =
      Map.of(
          "answered", List.of("automate", "advise", "route"),
          "score_unavailable", List.of("advise"),
          "explore_skipped", List.of("advise"),
          "cap_exhausted", List.of("advise"),
          "paused", List.of("refused"),
          "withdrawn", List.of("refused"));

  private static void need(boolean ok, String rule) {
    if (!ok) throw new CommitmentRefusal(rule);
  }

  // ── The form of each value ──

  private static final Predicate<JsonElement> IS_ID = matching("[A-Za-z0-9._:-]{1,128}");
  private static final Predicate<JsonElement> IS_REASON = matching("[a-z][a-z0-9_]{0,63}");
  private static final Predicate<JsonElement> IS_HASH = matching("sha256:[0-9a-f]{64}");
  private static final Pattern UUID7 =
      Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}");
  private static final Pattern PATH =
      Pattern.compile("certified|explore|model_limits|interim_rule:[a-z][a-z0-9_]{0,63}");
  private static final Pattern TAG = Pattern.compile("hmac-sha256:[0-9a-f]{8}:[0-9a-f]{64}");
  private static final Pattern INTEGER = Pattern.compile("0|[1-9][0-9]{0,15}");
  private static final Predicate<JsonElement> IS_UUID7 = matching(UUID7.pattern());
  private static final Predicate<JsonElement> IS_INT = x -> integer(x) != null;
  private static final Predicate<JsonElement> IS_SHARE = x -> share(x) != null;
  private static final Predicate<JsonElement> IS_TEXT = x -> text(x) != null;
  private static final Predicate<JsonElement> IS_LABEL =
      x -> {
        String s = text(x);
        return s != null
            && !s.isEmpty()
            && s.codePointCount(0, s.length()) <= 128
            && s.chars().noneMatch(Character::isISOControl);
      };
  private static final Predicate<JsonElement> IS_DRAW =
      orNull(
          x ->
              within(x.getAsJsonObject().get("value"), 0, 9999)
                  && within(x.getAsJsonObject().get("rate_bp"), 0, 10000));

  private static final Map<String, Predicate<JsonElement>> FORMS = new LinkedHashMap<>();

  static {
    FORMS.put("tenant", IS_ID);
    FORMS.put("env", oneOf(List.of("live", "sandbox")));
    FORMS.put("flow_id", IS_ID);
    FORMS.put("domain", IS_ID);
    FORMS.put("attempt_id", IS_ID);
    FORMS.put("ask_id", IS_UUID7);
    FORMS.put("prepare_id", orNull(IS_UUID7));
    FORMS.put("inputs_hash", IS_HASH);
    FORMS.put("unit.source", oneOf(SOURCES));
    FORMS.put("unit.digest", matching("[0-9a-f]{64}"));
    FORMS.put("unit.unit_key_id", orNull(matching("[0-9a-f]{8}")));
    FORMS.put("action", oneOf(ACTIONS));
    FORMS.put("outcome", orNull(IS_LABEL));
    FORMS.put("route_reason", orNull(IS_REASON));
    FORMS.put("path", orNull(matching(PATH.pattern())));
    FORMS.put("instruction.kind", oneOf(GateBlockV2.INSTRUCTION_KINDS));
    FORMS.put("instruction.option", orNull(IS_LABEL));
    FORMS.put("instruction.authority", IS_REASON);
    FORMS.put("status", IS_REASON);
    FORMS.put("explore.arm", oneOf(GateBlockV2.EXPLORE_ARMS));
    FORMS.put("explore.propensity_bp", x -> within(x, 1, 9999));
    FORMS.put("explore.experiment_id", IS_ID);
    FORMS.put("score.option", IS_LABEL);
    FORMS.put("score.probability", IS_SHARE);
    FORMS.put("score.threshold", orNull(IS_SHARE));
    FORMS.put("score.segment", orNull(IS_LABEL));
    FORMS.put("model_release", orNull(IS_HASH));
    FORMS.put("manifest_hash", orNull(IS_HASH));
    FORMS.put("model_observed", orNull(IS_LABEL));
    FORMS.put("identity_binding", orNull(IS_REASON));
    FORMS.put("certificate_id", orNull(IS_HASH));
    FORMS.put("config.rev", IS_INT);
    FORMS.put("config.doc_sha256", IS_HASH);
    FORMS.put("policy_digest", IS_HASH);
    FORMS.put("prereg_digest", orNull(IS_HASH));
    FORMS.put("lifecycle", IS_REASON);
    FORMS.put("hold_reason", orNull(IS_REASON));
    FORMS.put("answered_at_ms", IS_INT);
    FORMS.put("execute_by_ms", IS_INT);
    FORMS.put("control_gen", IS_INT);
    FORMS.put("waiting_case", orNull(IS_TEXT));
    FORMS.put("no_score_reason", orNull(oneOf(NO_SCORE)));
    FORMS.put("limits.result", IS_REASON);
    FORMS.put("limits.version", orNull(IS_INT));
    FORMS.put("limits.key_id", orNull(matching("hmac-sha256:[0-9a-f]{16}")));
    FORMS.put("limits.share_draw", IS_DRAW);
    FORMS.put("limits.check_draw", IS_DRAW);
    FORMS.put("subject_tags", x -> x.isJsonArray() && x.getAsJsonArray().asList().stream().allMatch(IS_TEXT));
  }

  private static Predicate<JsonElement> matching(String regex) {
    Pattern p = Pattern.compile(regex);
    return x -> text(x) != null && p.matcher(text(x)).matches();
  }

  private static Predicate<JsonElement> oneOf(List<String> words) {
    return x -> text(x) != null && words.contains(text(x));
  }

  private static Predicate<JsonElement> orNull(Predicate<JsonElement> form) {
    return x -> x.isJsonNull() || form.test(x);
  }

  private static String text(JsonElement x) {
    return x instanceof JsonPrimitive p && p.isString() ? p.getAsString() : null;
  }

  /** An integer written without a fraction, from 0 to 2^53-1, or {@code null}. */
  private static Long integer(JsonElement x) {
    if (!(x instanceof JsonPrimitive p) || !p.isNumber()) return null;
    String s = p.getAsString();
    if (!INTEGER.matcher(s).matches()) return null;
    long v = Long.parseLong(s);
    return v <= MAX_INT ? v : null;
  }

  private static boolean within(JsonElement x, long low, long top) {
    Long v = integer(x);
    return v != null && low <= v && v <= top;
  }

  private static Double share(JsonElement x) {
    if (!(x instanceof JsonPrimitive p) || !p.isNumber()) return null;
    double v = Double.parseDouble(p.getAsString());
    return v >= 0 && v <= 1 ? v : null;
  }

  // ── The answer's fields, once their form is checked ──

  private static String str(JsonObject o, String key) {
    return text(o.get(key));
  }

  private static long num(JsonObject o, String key) {
    return integer(o.get(key));
  }

  private static boolean there(JsonObject o, String... keys) {
    return Arrays.stream(keys).noneMatch(k -> o.get(k).isJsonNull());
  }

  private static boolean gone(JsonObject o, String... keys) {
    return Arrays.stream(keys).allMatch(k -> o.get(k).isJsonNull());
  }

  private static boolean hasKeys(JsonElement x, List<String> names) {
    return x instanceof JsonObject o && o.size() == names.size() && o.keySet().containsAll(names);
  }

  private static void nested(JsonElement x, List<String> names) {
    need(x.isJsonObject(), "answer_value");
    need(hasKeys(x, names), "answer_keys");
  }

  private static void checkShape(JsonObject a) {
    need(FORMAT.equals(text(a.get("format"))), "format");
    need(hasKeys(a, KEYS), "answer_keys");
    NESTED.forEach(
        (k, names) -> {
          if (there(a, k) || !(k.equals("explore") || k.equals("score"))) nested(a.get(k), names);
        });
    JsonObject limits = a.getAsJsonObject("limits");
    for (String k : List.of("share_draw", "check_draw")) {
      if (there(limits, k)) nested(limits.get(k), DRAW);
    }
    FORMS.forEach(
        (name, form) -> {
          String[] at = name.split("\\.");
          JsonElement x = a.get(at[0]);
          if (at.length == 2) {
            if (x.isJsonNull()) return; // explore or score
            x = x.getAsJsonObject().get(at[1]);
          }
          need(form.test(x), "answer_value");
        });
  }

  private static void checkAction(JsonObject a) {
    JsonObject ins = a.getAsJsonObject("instruction");
    String kind = str(ins, "kind");
    String option = str(ins, "option");
    String authority = str(ins, "authority");
    String path = str(a, "path");
    String life = str(a, "lifecycle");
    boolean interim = path != null && path.startsWith(INTERIM);
    boolean binds = kind.equals("option");
    // Where nothing binds, a word that the format does not name is accepted.
    boolean unknown = !AUTHORITIES.contains(authority);

    need((option != null) == binds, "action");
    boolean ok;
    switch (str(a, "action")) {
      case "automate" -> {
        List<String> states =
            path == null
                ? List.of()
                : switch (path) {
                  case "certified" -> List.of("certified");
                  case "explore" -> List.of("settling");
                  case "model_limits" -> List.of("setup", "settling", "certified", "lapsed");
                  default -> List.of();
                };
        boolean certified = "certified".equals(path);
        ok =
            binds
                && option.equals(str(a, "outcome"))
                && gone(a, "route_reason")
                && states.contains(life)
                && (authority.equals("model_limits") || (authority.equals("certificate") && certified))
                && certified == there(a, "certificate_id");
      }
      case "advise" ->
          ok =
              interim
                  && gone(a, "outcome", "route_reason", "certificate_id")
                  && (binds
                      ? authority.equals("model_limits")
                          && path.equals("interim_rule:follow_model")
                          && !life.equals("held")
                      : kind.equals("delegate") && (unknown || authority.equals("interim_rule")));
      case "route" ->
          ok =
              kind.equals("escalate")
                  && there(a, "route_reason")
                  && gone(a, "outcome", "certificate_id")
                  && (interim
                      ? unknown || authority.equals("interim_rule")
                      : path == null
                          && (unknown || authority.equals("certificate") || authority.equals("rule")));
      default ->
          ok =
              kind.equals("refuse")
                  && gone(
                      a, "outcome", "route_reason", "path", "certificate_id", "score", "explore")
                  && (unknown || authority.equals("control"));
    }
    need(ok, "action");
  }

  private static void checkLimits(JsonObject a) {
    String rule = "limits";
    JsonObject limits = a.getAsJsonObject("limits");
    String result = str(limits, "result");
    boolean inside = result.equals("inside");
    boolean versioned = there(limits, "version");
    boolean drawn = there(limits, "share_draw");
    need(result.equals("not_checked") == gone(a, "score"), rule);
    if (result.equals("no_limits")) need(!versioned, rule);
    else if (!result.equals("not_checked")) need(versioned, rule);
    need(!versioned || num(limits, "version") <= num(a.getAsJsonObject("config"), "rev"), rule);
    boolean outsideShare = result.equals("outside_share");
    if (inside || outsideShare || result.equals("held_back")) {
      need(drawn, rule);
      JsonObject draw = limits.getAsJsonObject("share_draw");
      need((num(draw, "value") < num(draw, "rate_bp")) != outsideShare, rule);
    }
    if (result.equals("no_limits") || result.equals("not_checked")) need(!drawn, rule);
    need(there(limits, "check_draw") == inside, rule);
    need(there(limits, "key_id") == drawn, rule);
    if (inside || result.equals("below_bar")) {
      JsonObject score = a.getAsJsonObject("score");
      Double bar = share(score.get("threshold"));
      need(bar != null && (share(score.get("probability")) >= bar) == inside, rule);
    }
    if ("outside_limits".equals(str(a, "route_reason"))) {
      need(!List.of("inside", "no_limits", "not_checked", "held_back").contains(result), rule);
    }
  }

  private static DecisionId namedCase(String id) {
    try {
      DecisionId d = SeamIds.parseDecisionId(id);
      need(d.form() == 2, "waiting_case");
      return d;
    } catch (InvalidDecisionIdException e) {
      throw new CommitmentRefusal("waiting_case");
    }
  }

  private static void checkWaitingCase(JsonObject a) {
    String rule = "waiting_case";
    if (gone(a, "waiting_case")) {
      need(!rule.equals(str(a, "route_reason")), rule);
      return;
    }
    DecisionId named = namedCase(str(a, "waiting_case"));
    need(
        named.tenant().equals(str(a, "tenant")) && named.flowId().equals(str(a, "flow_id")), rule);
    DecisionId own = namedCase(str(a, "attempt_id"));
    need(
        own.tenant().equals(named.tenant())
            && own.flowId().equals(named.flowId())
            && own.env().equals(named.env())
            && own.version() == named.version(),
        rule);
    String action = str(a, "action");
    need(action.equals("route") || action.equals("refused"), rule);
    if (action.equals("route")) {
      need(
          rule.equals(str(a, "route_reason"))
              && str(a.getAsJsonObject("instruction"), "authority").equals("rule")
              && gone(a, "path", "score", "explore", "model_release")
              && "not_asked".equals(str(a, "no_score_reason")),
          rule);
    }
  }

  /** Every rule on the answer itself, in the format's order. Returns what binds. */
  private static String checkAnswer(JsonObject a, long signedAtMs) {
    checkShape(a);
    String action = str(a, "action");
    String status = str(a, "status");
    String life = str(a, "lifecycle");
    String reason = str(a, "route_reason");
    String why = str(a, "no_score_reason");
    boolean scored = there(a, "score");
    JsonObject ins = a.getAsJsonObject("instruction");
    JsonObject unit = a.getAsJsonObject("unit");
    long answered = num(a, "answered_at_ms");
    long executeBy = num(a, "execute_by_ms");
    boolean automate = action.equals("automate");
    boolean advise = action.equals("advise");
    boolean route = action.equals("route");
    boolean refused = action.equals("refused");

    need(answered < executeBy && executeBy - answered <= MAX_WINDOW_MS, "time_order");
    need(answered <= signedAtMs && signedAtMs < executeBy, "time_order");
    need(gone(unit, "unit_key_id") == str(unit, "source").equals("decision_id"), "unit");
    checkAction(a);

    List<String> allowed = STATUS_ACTIONS.get(status);
    need(allowed == null ? !automate : allowed.contains(action), "status");
    boolean unavailable = status.equals("score_unavailable");
    need(!unavailable || (str(ins, "kind").equals("delegate") && !scored), "status");
    need(there(a, "prereg_digest") == life.equals("settling"), "status");
    need(there(a, "hold_reason") == life.equals("held"), "status");

    String arm = there(a, "explore") ? str(a.getAsJsonObject("explore"), "arm") : null;
    need(arm == null || life.equals("settling"), "explore");
    boolean drawn =
        "explore".equals(str(a, "path"))
            || (advise && (status.equals("explore_skipped") || status.equals("cap_exhausted")));
    need(drawn == "explore".equals(arm), "explore");
    need(!"control".equals(arm) || advise || route, "explore");

    boolean failedOrNotAsked = "scorer_failed".equals(why) || "not_asked".equals(why);
    boolean release = there(a, "model_release");
    need(there(a, "manifest_hash") == scored && (scored || gone(a, "model_observed")), "score");
    need(scored ? release : !release || failedOrNotAsked, "score");
    need(there(a, "identity_binding") == release, "score");

    String noScore = "no_score_reason";
    need((why == null) == scored, noScore);
    need("refused".equals(why) == refused, noScore);
    need(!unavailable || failedOrNotAsked, noScore);
    need(!automate || scored || "rule".equals(why), noScore);
    need(!"rule".equals(reason) || "rule".equals(why), noScore);
    need(!route || "scorer_failed".equals(why) == "model_failed".equals(reason), noScore);

    checkLimits(a);

    // A model's option binds only inside the customer's limits: all three together, or none of them.
    boolean option = str(ins, "kind").equals("option");
    boolean byModel = option && scored;
    String rule = "model_option";
    need(byModel == str(ins, "authority").equals("model_limits"), rule);
    need(byModel == str(a.getAsJsonObject("limits"), "result").equals("inside"), rule);
    need(!byModel || str(ins, "option").equals(str(a.getAsJsonObject("score"), "option")), rule);

    checkWaitingCase(a);
    JsonArray tags = a.getAsJsonArray("subject_tags");
    need(tags.size() <= 16, "subject_tags");
    String last = "";
    for (JsonElement t : tags) {
      String tag = text(t);
      need(TAG.matcher(tag).matches() && last.compareTo(tag) < 0, "subject_tags");
      last = tag;
    }
    return byModel ? "model" : option ? "rule" : null;
  }

  // ── RFC 8785 ──

  /**
   * The fewest digits that read back as {@code x}, and of those the nearest, at a tie the even one. JDK 17's
   * own printer may give more digits.
   */
  private static BigDecimal shortest(double x) {
    BigDecimal exact = new BigDecimal(x);
    for (int digits = 1; digits < 17; digits++) {
      BigDecimal best = null;
      for (RoundingMode way : List.of(RoundingMode.HALF_EVEN, RoundingMode.DOWN, RoundingMode.UP)) {
        BigDecimal near = exact.round(new MathContext(digits, way));
        if (near.doubleValue() != x) continue;
        if (best == null
            || near.subtract(exact).abs().compareTo(best.subtract(exact).abs()) < 0) {
          best = near;
        }
      }
      if (best != null) return best;
    }
    return exact.round(new MathContext(17, RoundingMode.HALF_EVEN));
  }

  /** A double as ES6 prints it (RFC 8785, 3.2.2.3). */
  private static String jcsNumber(double x) {
    if (x == 0) return "0";
    String sign = x < 0 ? "-" : "";
    BigDecimal d = shortest(Math.abs(x)).stripTrailingZeros();
    String digits = d.unscaledValue().toString();
    int k = digits.length();
    int n = k - d.scale();
    if (k <= n && n <= 21) return sign + digits + "0".repeat(n - k);
    if (0 < n && n <= 21) return sign + digits.substring(0, n) + "." + digits.substring(n);
    if (-6 < n && n <= 0) return sign + "0." + "0".repeat(-n) + digits;
    String rest = k > 1 ? "." + digits.substring(1) : "";
    return sign + digits.charAt(0) + rest + "e" + (n > 0 ? "+" : "") + (n - 1);
  }

  private static void jcsString(String s, StringBuilder out) {
    out.append('"');
    for (int i = 0; i < s.length(); i++) {
      char ch = s.charAt(i);
      switch (ch) {
        case '"', '\\' -> out.append('\\').append(ch);
        case '\b' -> out.append("\\b");
        case '\t' -> out.append("\\t");
        case '\n' -> out.append("\\n");
        case '\f' -> out.append("\\f");
        case '\r' -> out.append("\\r");
        default -> {
          if (ch < 0x20) out.append(String.format("\\u%04x", (int) ch));
          else out.append(ch);
        }
      }
    }
    out.append('"');
  }

  /** A JSON value in the canonical form of RFC 8785. */
  private static void jcs(JsonElement x, StringBuilder out) {
    if (x instanceof JsonObject o) {
      String comma = "{";
      for (String key : new TreeSet<>(o.keySet())) { // in UTF-16 order, as RFC 8785 asks
        out.append(comma);
        comma = ",";
        jcsString(key, out);
        out.append(':');
        jcs(o.get(key), out);
      }
      out.append(o.isEmpty() ? "{}" : "}");
    } else if (x instanceof JsonArray list) {
      String comma = "[";
      for (JsonElement e : list) {
        out.append(comma);
        comma = ",";
        jcs(e, out);
      }
      out.append(list.isEmpty() ? "[]" : "]");
    } else if (x instanceof JsonPrimitive p && p.isString()) {
      jcsString(p.getAsString(), out);
    } else if (x instanceof JsonPrimitive p && p.isNumber()) {
      out.append(jcsNumber(Double.parseDouble(p.getAsString())));
    } else {
      out.append(x);
    }
  }

  // ── The anchor and the signature ──

  private static byte[] node(byte[] left, byte[] right) {
    return SeamCrypto.sha256(ByteBuffer.allocate(65).put((byte) 1).put(left).put(right).array());
  }

  /** The root that an audit path leads to (RFC 9162, 2.1.3.2), or null when its length is wrong. */
  private static byte[] rootOf(byte[] leaf, int index, int count, List<byte[]> path) {
    int i = index;
    int last = count - 1;
    byte[] at = leaf;
    for (byte[] p : path) {
      if (last == 0) return null;
      if ((i & 1) == 1 || i == last) {
        at = node(p, at);
        while ((i & 1) == 0 && i != 0) {
          i >>= 1;
          last >>= 1;
        }
      } else {
        at = node(at, p);
      }
      i >>= 1;
      last >>= 1;
    }
    return last == 0 ? at : null;
  }

  private static String hashText(byte[] b) {
    return "sha256:" + HEX.formatHex(b);
  }

  /** The JSON value of {@code json}, or {@code null} when it is not strict JSON. A doubled key may pass. */
  private static JsonElement parse(String json) {
    try {
      SeamCrypto.scanStrict(json);
      return JsonParser.parseString(json);
    } catch (IOException | RuntimeException e) {
      return null;
    }
  }

  /** Key, signature, then the answer. The anchor of {@code full} is already checked against the root. */
  private static Answer verify(FullAnswer full, byte[] root, byte[] sig, List<AnswerKey> keys) {
    JsonElement parsed = parse(full.answerJcs());
    JsonObject a = parsed instanceof JsonObject o ? o : new JsonObject();
    Long at = integer(a.get("answered_at_ms"));
    AnswerKey key =
        keys.stream().filter(k -> k.keyId().equals(full.keyId())).findFirst().orElse(null);
    need(key != null && at != null, "key_not_in_force");
    need(
        key.notBeforeMs() <= at && (key.notAfterMs() == null || at < key.notAfterMs()),
        "key_not_in_force");
    byte[] head = (FORMAT + "\n").getBytes(StandardCharsets.US_ASCII);
    byte[] message =
        ByteBuffer.allocate(head.length + 41)
            .put(head)
            .put(root)
            .put((byte) full.count())
            .putLong(full.signedAtMs())
            .array();
    need(SeamCrypto.ed25519VerifyStrict(key.publicKey(), message, sig), "signature");

    // A doubled key, a space or a number in another form does not come back as the same text.
    StringBuilder canonical = new StringBuilder();
    jcs(a, canonical);
    need(canonical.toString().equals(full.answerJcs()), "answer_json");
    String binds = checkAnswer(a, full.signedAtMs());
    String option = str(a.getAsJsonObject("instruction"), "option");
    return new Answer(a, "decision-api:" + full.leafSha256(), binds, option, full);
  }

  /**
   * Read the full form, the JSON {@code {"answer_jcs", "anchor", "signature"}}. {@code keys} are the ones the
   * caller trusts for this tenant and env.
   *
   * @throws CommitmentRefusal naming the first rule that failed
   */
  public static Answer read(String json, List<AnswerKey> keys) {
    String rule = "envelope";
    need(SeamCrypto.isStrictJson(json), rule);
    JsonElement parsed = parse(json);
    need(hasKeys(parsed, List.of("answer_jcs", "anchor", "signature")), rule);
    JsonObject f = parsed.getAsJsonObject();
    String text = text(f.get("answer_jcs"));
    need(
        text != null
            && hasKeys(f.get("anchor"), List.of("leaf_index", "leaf_sha256", "path", "root_sha256"))
            && hasKeys(
                f.get("signature"),
                List.of("root_sha256", "count", "signed_at_ms", "key_id", "sig")),
        rule);
    JsonObject anchor = f.getAsJsonObject("anchor");
    JsonObject s = f.getAsJsonObject("signature");
    need(IS_HASH.test(anchor.get("leaf_sha256")) && IS_HASH.test(anchor.get("root_sha256")), rule);
    need(IS_HASH.test(s.get("root_sha256")) && anchor.get("path").isJsonArray(), rule);
    JsonArray path = anchor.getAsJsonArray("path");
    need(path.size() <= 8 && path.asList().stream().allMatch(IS_HASH), rule);
    need(within(s.get("count"), 1, 255), rule);
    need(within(anchor.get("leaf_index"), 0, num(s, "count") - 1) && IS_INT.test(s.get("signed_at_ms")), rule);
    need(matching("ed25519:[0-9a-f]{16}").test(s.get("key_id")), rule);
    byte[] sig = SeamCrypto.b64urlDecodeStrict(str(s, "sig"));
    need(sig != null && sig.length == 64, rule);
    FullAnswer full =
        new FullAnswer(
            text,
            (int) num(anchor, "leaf_index"),
            str(anchor, "leaf_sha256"),
            path.asList().stream().map(JsonElement::getAsString).toList(),
            str(anchor, "root_sha256"),
            (int) num(s, "count"),
            num(s, "signed_at_ms"),
            str(s, "key_id"),
            str(s, "sig"));

    byte[] leaf = SeamCrypto.sha256(text.getBytes(StandardCharsets.UTF_8));
    need(hashText(leaf).equals(full.leafSha256()), "anchor");
    List<byte[]> steps =
        full.path().stream().map(p -> HEX.parseHex(p.substring("sha256:".length()))).toList();
    byte[] root = rootOf(leaf, full.leafIndex(), full.count(), steps);
    need(
        root != null
            && hashText(root).equals(full.rootSha256())
            && full.rootSha256().equals(str(s, "root_sha256")),
        "anchor");
    return verify(full, root, sig, keys);
  }

  // ── The compact form ──

  private static final String COMPACT_FORM = "compact_form";

  /** The compact form's values. Anything that has a second spelling is {@code compact_form}. */
  private static final class Cursor {
    private final byte[] b;
    private int i;

    Cursor(byte[] b, int from) {
      this.b = b;
      this.i = from;
    }

    byte[] take(long n) {
      need(n <= b.length - i, COMPACT_FORM);
      i += (int) n;
      return Arrays.copyOfRange(b, i - (int) n, i);
    }

    boolean done() {
      return i == b.length;
    }

    int u8() {
      return take(1)[0] & 0xFF;
    }

    int u16() {
      return u8() << 8 | u8();
    }

    long varint() {
      long v = 0;
      for (int k = 0; k < 8; k++) {
        int c = u8();
        v |= (long) (c & 0x7F) << (7 * k);
        if (c < 0x80) {
          need((k == 0 || c != 0) && v <= MAX_INT, COMPACT_FORM);
          return v;
        }
      }
      throw new CommitmentRefusal(COMPACT_FORM);
    }

    String text() {
      byte[] raw = take(varint());
      need(raw.length > 0, COMPACT_FORM);
      try {
        return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(raw)).toString();
      } catch (CharacterCodingException e) {
        throw new CommitmentRefusal(COMPACT_FORM);
      }
    }

    String pick(List<String> words) {
      int at = u8();
      need(at < words.size(), COMPACT_FORM);
      return words.get(at);
    }

    String sym(List<String> words) {
      int at = u8();
      if (at != 0xFF) {
        need(at < words.size(), COMPACT_FORM);
        return words.get(at);
      }
      String word = text();
      need(!words.contains(word), COMPACT_FORM);
      return word;
    }

    String hex(int n) {
      return HEX.formatHex(take(n));
    }

    String hash() {
      return "sha256:" + hex(32);
    }

    String uuid() {
      String h = hex(16);
      String text =
          String.join(
              "-",
              h.substring(0, 8),
              h.substring(8, 12),
              h.substring(12, 16),
              h.substring(16, 20),
              h.substring(20));
      need(UUID7.matcher(text).matches(), COMPACT_FORM);
      return text;
    }

    double share() {
      double x = ByteBuffer.wrap(take(8)).getDouble();
      need(x >= 0 && x <= 1 && Double.compare(x, 0.0) >= 0, COMPACT_FORM); // -0.0 sorts below 0.0
      return x;
    }

    JsonObject draw() {
      return object("value", u16(), "rate_bp", u16());
    }
  }

  private static JsonElement json(Object v) {
    if (v == null) return JsonNull.INSTANCE;
    if (v instanceof JsonElement e) return e;
    return v instanceof Number n ? new JsonPrimitive(n) : new JsonPrimitive((String) v);
  }

  /** A JSON object of names and values. Java evaluates arguments from left to right: the order of the bytes. */
  private static JsonObject object(Object... pairs) {
    JsonObject o = new JsonObject();
    for (int i = 0; i < pairs.length; i += 2) o.add((String) pairs[i], json(pairs[i + 1]));
    return o;
  }

  /** A value that is there only when its bit says so. */
  private static Object when(boolean there, Supplier<Object> read) {
    return there ? read.get() : null;
  }

  private static String readPath(Cursor c) {
    String path = c.pick(PATHS);
    if (!path.equals(INTERIM)) return path;
    path += c.sym(RULES);
    need(PATH.matcher(path).matches(), COMPACT_FORM);
    return path;
  }

  /**
   * Read the compact form, the bytes under Gate block tag {@code 0x04}. {@code context} is what the record
   * says; {@code keys} are the ones the caller trusts for this tenant and env.
   *
   * @throws CommitmentRefusal naming the first rule that failed
   */
  public static Answer readCompact(byte[] compact, AnswerContext context, List<AnswerKey> keys) {
    Decoded d = decode(compact, context);
    return verify(d.full(), d.root(), d.sig(), keys);
  }

  /** Whether these bytes start like the compact form. */
  static boolean isCompact(byte[] b) {
    return b.length >= 2 && (b[0] & 0xFF) == PREFIX_0 && (b[1] & 0xFF) == PREFIX_1;
  }

  /** The answer of a compact form, read for its form alone: what the record says of it is left empty. */
  static JsonObject compactObject(byte[] compact) {
    return decode(compact, new AnswerContext("", "", "", "", "")).answer();
  }

  private record Decoded(JsonObject answer, FullAnswer full, byte[] root, byte[] sig) {}

  private static Decoded decode(byte[] compact, AnswerContext context) {
    need(isCompact(compact), "compact_tag");
    Cursor c = new Cursor(compact, 2);
    int bits = c.u16();
    boolean[] has = new boolean[16];
    for (int n = 0; n < 16; n++) has[n] = (bits >> n & 1) == 1;
    boolean scored = has[5];
    need(!has[14] && (scored ? !has[13] : !has[6] && !has[7] && !has[12]), COMPACT_FORM);

    // The order of the reads below is the order of the bytes.
    JsonObject a =
        object(
            "format", FORMAT,
            "tenant", context.tenant(),
            "env", context.env(),
            "flow_id", context.flowId(),
            "domain", context.domain(),
            "attempt_id", context.attemptId(),
            "ask_id", c.uuid(),
            "prepare_id", when(has[0], c::uuid),
            "inputs_hash", c.hash());
    JsonObject unit = object("source", c.pick(SOURCES), "digest", c.hex(32));
    boolean event = str(unit, "source").equals("business_event_id");
    unit.add("unit_key_id", json(when(event, () -> c.hex(4))));
    a.add("unit", unit);
    a.addProperty("action", c.pick(ACTIONS));
    a.add("outcome", json(when(has[1], c::text)));
    a.add("route_reason", json(when(has[2], () -> c.sym(ROUTE_REASONS))));
    a.add("path", json(when(has[3], () -> readPath(c))));
    a.add(
        "instruction",
        object(
            "kind", c.pick(GateBlockV2.INSTRUCTION_KINDS),
            "option", when(has[11], c::text),
            "authority", c.sym(AUTHORITIES)));
    a.addProperty("status", c.sym(STATUSES));
    a.add(
        "explore",
        json(
            when(
                has[4],
                () ->
                    object(
                        "arm", c.pick(GateBlockV2.EXPLORE_ARMS),
                        "propensity_bp", c.u16(),
                        "experiment_id", c.text()))));
    a.add(
        "score",
        json(
            when(
                scored,
                () ->
                    object(
                        "option", c.text(),
                        "probability", c.share(),
                        "threshold", when(has[6], c::share),
                        "segment", when(has[7], c::text)))));
    a.add("model_release", json(when(scored || has[13], c::hash)));
    a.add("manifest_hash", json(when(scored, c::hash)));
    a.add("model_observed", json(when(has[12], c::text)));
    a.add("identity_binding", json(when(scored || has[13], () -> c.sym(BINDINGS))));
    a.add("certificate_id", json(when(has[8], c::hash)));
    a.add("config", object("rev", c.varint(), "doc_sha256", c.hash()));
    a.addProperty("policy_digest", c.hash());
    a.add("prereg_digest", json(when(has[9], c::hash)));
    a.addProperty("lifecycle", c.sym(LIFECYCLES));
    a.add("hold_reason", json(when(has[10], () -> c.sym(HOLDS))));
    long answered = c.varint();
    long executeBy = answered + c.varint();
    a.addProperty("answered_at_ms", answered);
    a.addProperty("execute_by_ms", executeBy);
    a.addProperty("control_gen", c.varint());
    a.add("waiting_case", json(when(has[15], c::text)));
    a.add("no_score_reason", json(when(!scored, () -> c.pick(NO_SCORE))));
    String result = c.sym(RESULTS);
    int parts = c.u8();
    need(parts < 16, COMPACT_FORM);
    a.add(
        "limits",
        object(
            "result", result,
            "version", when((parts & 1) != 0, c::varint),
            "key_id", when((parts & 2) != 0, () -> "hmac-sha256:" + c.hex(8)),
            "share_draw", when((parts & 4) != 0, c::draw),
            "check_draw", when((parts & 8) != 0, c::draw)));
    JsonArray tags = new JsonArray();
    for (int n = c.u8(); n > 0; n--) tags.add("hmac-sha256:" + c.hex(4) + ":" + c.hex(32));
    a.add("subject_tags", tags);

    int index = c.u8();
    List<byte[]> steps = new ArrayList<>();
    for (int n = c.u8(); n > 0; n--) steps.add(c.take(32));
    int count = c.u8();
    long signedAt = answered + c.varint();
    String keyId = "ed25519:" + c.hex(8);
    byte[] sig = c.take(64);
    need(c.done() && index < count && Math.max(signedAt, executeBy) <= MAX_INT, COMPACT_FORM);

    StringBuilder text = new StringBuilder();
    jcs(a, text);
    byte[] leaf = SeamCrypto.sha256(text.toString().getBytes(StandardCharsets.UTF_8));
    byte[] root = rootOf(leaf, index, count, steps);
    need(steps.size() <= 8 && root != null, COMPACT_FORM);
    FullAnswer full =
        new FullAnswer(
            text.toString(),
            index,
            hashText(leaf),
            steps.stream().map(GateAnswerV4::hashText).toList(),
            hashText(root),
            count,
            signedAt,
            keyId,
            SeamCrypto.b64urlNoPad(sig));
    return new Decoded(a, full, root, sig);
  }
}
