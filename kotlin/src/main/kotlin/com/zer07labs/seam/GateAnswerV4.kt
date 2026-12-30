package com.zer07labs.seam

import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonNull
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.google.gson.JsonPrimitive
import java.io.IOException
import java.math.BigDecimal
import java.math.MathContext
import java.math.RoundingMode
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.util.HexFormat
import java.util.TreeSet
import kotlin.math.abs

/**
 * The signed answer of decision-api, version 4 (`decision-api-gate-response.v4`): a full reader.
 *
 * It reads both forms, the full JSON one and the compact one that a record holds, checks the signature
 * under keys that the caller trusts, and then every rule of the format. An answer is returned only when all
 * of it holds; otherwise a [CommitmentRefusal] names the first rule that failed. `compact_tag`,
 * `compact_form`, `envelope`, `anchor`, `key_not_in_force` and `signature` say that it is not
 * decision-api's answer; every other name, that it is one nobody may use. Vectors:
 * `conformance/answer-v4/vectors.json`. Twin of Python `seam_sdk._gate_answer_v4`.
 *
 * ```text
 * leaf    = SHA-256(JCS(answer))
 * node    = SHA-256(0x01 ‖ left ‖ right)                       (the tree has the shape of RFC 6962)
 * message = "decision-api-gate-response.v4" ‖ 0x0A ‖ root[32] ‖ u8(count) ‖ be64(signed_at_ms)
 * ```
 *
 * The compact bytes are decoded to the same answer and written as JCS again, so both forms go through the
 * same checks. **A model's option binds only inside the customer's signed limits.**
 */
object GateAnswerV4 {
    /** The answer's `format`, and the first bytes of the signed message. */
    const val FORMAT = "decision-api-gate-response.v4"

    private const val PREFIX_0 = 0xD2
    private const val PREFIX_1 = 0x04
    private const val MAX_INT = (1L shl 53) - 1
    private const val MAX_WINDOW_MS = 3_600_000L
    private const val INTERIM = "interim_rule:"
    private val HEX = HexFormat.of()

    /**
     * One key the caller trusts for answers of this tenant and env. [publicKey] is 32 raw bytes. It is in
     * force from [notBeforeMs] until just before [notAfterMs] (`null`: no end).
     */
    data class AnswerKey(
        val keyId: String,
        val publicKey: ByteArray,
        val notBeforeMs: Long,
        val notAfterMs: Long? = null,
    ) {
        override fun equals(other: Any?): Boolean =
            other is AnswerKey && keyId == other.keyId && publicKey.contentEquals(other.publicKey) &&
                notBeforeMs == other.notBeforeMs && notAfterMs == other.notAfterMs

        override fun hashCode(): Int =
            listOf(keyId, publicKey.contentHashCode(), notBeforeMs, notAfterMs).hashCode()
    }

    /**
     * What the compact form leaves out, taken from the record that holds it. With a wrong value another answer
     * comes out, and its signature fails.
     */
    data class AnswerContext(
        val tenant: String,
        val env: String,
        val flowId: String,
        val domain: String,
        val attemptId: String,
    )

    /** The full form of an answer: the signed text, its place in the batch, and the batch's signature. */
    data class FullAnswer(
        val answerJcs: String,
        val leafIndex: Int,
        val leafSha256: String,
        val path: List<String>,
        val rootSha256: String,
        val count: Int,
        val signedAtMs: Long,
        val keyId: String,
        val sig: String,
    )

    /**
     * An answer that passed every check. [answer] is the signed JSON object, [full] its full form.
     * [binds] is `"model"`, `"rule"` (a rule under a certificate) or `null`; [option] is what the agent must
     * do then, else `null`.
     */
    data class Answer(
        val answer: JsonObject,
        val reference: String,
        val binds: String?,
        val option: String?,
        val full: FullAnswer,
    )

    private val KEYS = (
        "format tenant env flow_id domain attempt_id ask_id prepare_id inputs_hash unit action outcome " +
            "route_reason path instruction status explore score model_release manifest_hash " +
            "model_observed identity_binding certificate_id config policy_digest prereg_digest " +
            "lifecycle hold_reason answered_at_ms execute_by_ms control_gen waiting_case " +
            "no_score_reason limits subject_tags"
        ).split(" ")

    private val NESTED: Map<String, List<String>> = mapOf(
        "unit" to listOf("source", "digest", "unit_key_id"),
        "instruction" to listOf("kind", "option", "authority"),
        "explore" to listOf("arm", "propensity_bp", "experiment_id"),
        "score" to listOf("option", "probability", "threshold", "segment"),
        "config" to listOf("rev", "doc_sha256"),
        "limits" to listOf("result", "version", "key_id", "share_draw", "check_draw"),
    )

    private val DRAW = listOf("value", "rate_bp")

    // The compact form's lists. Their order is part of the format, and they never grow.
    private val SOURCES = listOf("decision_id", "business_event_id")
    private val ACTIONS = listOf("automate", "advise", "route", "refused")
    private val PATHS = listOf("certified", "explore", INTERIM, "model_limits")
    private val NO_SCORE = listOf("scorer_failed", "rule", "draws_stopped", "refused", "not_asked")
    private val ROUTE_REASONS = listOf(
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
        "waiting_case",
    )
    private val RULES = listOf("own_rule", "follow_model", "escalate")
    private val AUTHORITIES = listOf("certificate", "exploration", "interim_rule", "rule", "control", "model_limits")
    private val STATUSES = listOf(
        "answered", "score_unavailable", "explore_skipped", "cap_exhausted", "paused", "withdrawn",
    )
    private val LIFECYCLES = listOf("setup", "settling", "certified", "held", "lapsed")
    private val HOLDS = listOf("outcome_hold", "drift_hold")
    private val BINDINGS = listOf("pinned", "alias", "unobservable")
    private val RESULTS = listOf(
        "inside",
        "no_limits",
        "not_checked",
        "other_release",
        "answer_not_allowed",
        "below_bar",
        "over_amount",
        "amount_unreadable",
        "outside_share",
        "held_back",
    )

    /** The actions a status word may stand with. A word that is not here is accepted, except on automate. */
    private val STATUS_ACTIONS: Map<String, List<String>> = mapOf(
        "answered" to listOf("automate", "advise", "route"),
        "score_unavailable" to listOf("advise"),
        "explore_skipped" to listOf("advise"),
        "cap_exhausted" to listOf("advise"),
        "paused" to listOf("refused"),
        "withdrawn" to listOf("refused"),
    )

    private fun need(ok: Boolean, rule: String) {
        if (!ok) throw CommitmentRefusal(rule)
    }

    // ── The form of each value ──

    private val IS_ID = matching("[A-Za-z0-9._:-]{1,128}")
    private val IS_REASON = matching("[a-z][a-z0-9_]{0,63}")
    private val IS_HASH = matching("sha256:[0-9a-f]{64}")
    private val IS_KEY_ID = matching("ed25519:[0-9a-f]{16}")
    private val UUID7 = Regex("[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
    private val PATH = Regex("certified|explore|model_limits|interim_rule:[a-z][a-z0-9_]{0,63}")
    private val TAG = Regex("hmac-sha256:[0-9a-f]{8}:[0-9a-f]{64}")
    private val INTEGER = Regex("0|[1-9][0-9]{0,15}")
    private val IS_UUID7 = matching(UUID7.pattern)
    private val IS_INT: (JsonElement?) -> Boolean = { x -> integer(x) != null }
    private val IS_SHARE: (JsonElement?) -> Boolean = { x -> share(x) != null }
    private val IS_TEXT: (JsonElement?) -> Boolean = { x -> text(x) != null }
    private val IS_LABEL: (JsonElement?) -> Boolean = { x ->
        val s = text(x)
        s != null &&
            s.isNotEmpty() &&
            s.codePointCount(0, s.length) <= 128 &&
            s.none { it.isISOControl() }
    }
    private val IS_DRAW = orNull { x ->
        within(x.asJsonObject["value"], 0, 9999) && within(x.asJsonObject["rate_bp"], 0, 10000)
    }

    private val FORMS: Map<String, (JsonElement?) -> Boolean> = mapOf(
        "tenant" to IS_ID,
        "env" to oneOf(listOf("live", "sandbox")),
        "flow_id" to IS_ID,
        "domain" to IS_ID,
        "attempt_id" to IS_ID,
        "ask_id" to IS_UUID7,
        "prepare_id" to orNull(IS_UUID7),
        "inputs_hash" to IS_HASH,
        "unit.source" to oneOf(SOURCES),
        "unit.digest" to matching("[0-9a-f]{64}"),
        "unit.unit_key_id" to orNull(matching("[0-9a-f]{8}")),
        "action" to oneOf(ACTIONS),
        "outcome" to orNull(IS_LABEL),
        "route_reason" to orNull(IS_REASON),
        "path" to orNull(matching(PATH.pattern)),
        "instruction.kind" to oneOf(GateBlockV2.INSTRUCTION_KINDS),
        "instruction.option" to orNull(IS_LABEL),
        "instruction.authority" to IS_REASON,
        "status" to IS_REASON,
        "explore.arm" to oneOf(GateBlockV2.EXPLORE_ARMS),
        "explore.propensity_bp" to { x -> within(x, 1, 9999) },
        "explore.experiment_id" to IS_ID,
        "score.option" to IS_LABEL,
        "score.probability" to IS_SHARE,
        "score.threshold" to orNull(IS_SHARE),
        "score.segment" to orNull(IS_LABEL),
        "model_release" to orNull(IS_HASH),
        "manifest_hash" to orNull(IS_HASH),
        "model_observed" to orNull(IS_LABEL),
        "identity_binding" to orNull(IS_REASON),
        "certificate_id" to orNull(IS_HASH),
        "config.rev" to IS_INT,
        "config.doc_sha256" to IS_HASH,
        "policy_digest" to IS_HASH,
        "prereg_digest" to orNull(IS_HASH),
        "lifecycle" to IS_REASON,
        "hold_reason" to orNull(IS_REASON),
        "answered_at_ms" to IS_INT,
        "execute_by_ms" to IS_INT,
        "control_gen" to IS_INT,
        "waiting_case" to orNull(IS_TEXT),
        "no_score_reason" to orNull(oneOf(NO_SCORE)),
        "limits.result" to IS_REASON,
        "limits.version" to orNull(IS_INT),
        "limits.key_id" to orNull(matching("hmac-sha256:[0-9a-f]{16}")),
        "limits.share_draw" to IS_DRAW,
        "limits.check_draw" to IS_DRAW,
        "subject_tags" to { x -> x != null && x.isJsonArray && x.asJsonArray.all(IS_TEXT) },
    )

    private fun matching(regex: String): (JsonElement?) -> Boolean {
        val p = Regex(regex)
        return { x -> text(x)?.let(p::matches) == true }
    }

    private fun oneOf(words: List<String>): (JsonElement?) -> Boolean = { x -> text(x)?.let { it in words } == true }

    private fun orNull(form: (JsonElement) -> Boolean): (JsonElement?) -> Boolean =
        { x -> x != null && (x.isJsonNull || form(x)) }

    private fun text(x: JsonElement?): String? = if (x is JsonPrimitive && x.isString) x.asString else null

    /** An integer written without a fraction, from 0 to 2^53-1, or `null`. */
    private fun integer(x: JsonElement?): Long? {
        if (x !is JsonPrimitive || !x.isNumber) return null
        val s = x.asString
        if (!INTEGER.matches(s)) return null
        val v = s.toLong()
        return if (v <= MAX_INT) v else null
    }

    private fun within(x: JsonElement?, low: Long, top: Long): Boolean {
        val v = integer(x)
        return v != null && low <= v && v <= top
    }

    private fun share(x: JsonElement?): Double? {
        if (x !is JsonPrimitive || !x.isNumber) return null
        val v = x.asString.toDouble()
        return if (v >= 0.0 && v <= 1.0) v else null
    }

    // ── The answer's fields, once their form is checked ──

    private fun str(o: JsonObject, key: String): String? = text(o[key])

    private fun num(o: JsonObject, key: String): Long = integer(o[key])!!

    private fun there(o: JsonObject, vararg keys: String): Boolean = keys.none { o[it].isJsonNull }

    private fun gone(o: JsonObject, vararg keys: String): Boolean = keys.all { o[it].isJsonNull }

    private fun hasKeys(x: JsonElement?, names: List<String>): Boolean =
        x is JsonObject && x.size() == names.size && x.keySet().containsAll(names)

    private fun nested(x: JsonElement, names: List<String>) {
        need(x.isJsonObject, "answer_value")
        need(hasKeys(x, names), "answer_keys")
    }

    private fun checkShape(a: JsonObject) {
        need(text(a["format"]) == FORMAT, "format")
        need(hasKeys(a, KEYS), "answer_keys")
        for ((k, names) in NESTED) {
            if (there(a, k) || (k != "explore" && k != "score")) nested(a[k], names)
        }
        val limits = a.getAsJsonObject("limits")
        for (k in listOf("share_draw", "check_draw")) {
            if (there(limits, k)) nested(limits[k], DRAW)
        }
        for ((name, form) in FORMS) {
            val at = name.split(".")
            var x = a[at[0]]
            if (at.size == 2) {
                if (x.isJsonNull) continue // explore or score
                x = x.asJsonObject[at[1]]
            }
            need(form(x), "answer_value")
        }
    }

    private fun checkAction(a: JsonObject) {
        val ins = a.getAsJsonObject("instruction")
        val kind = str(ins, "kind")!!
        val option = str(ins, "option")
        val authority = str(ins, "authority")!!
        val path = str(a, "path")
        val life = str(a, "lifecycle")!!
        val interim = path != null && path.startsWith(INTERIM)
        val binds = kind == "option"
        // Where nothing binds, a word that the format does not name is accepted.
        val unknown = authority !in AUTHORITIES

        need((option != null) == binds, "action")
        val ok = when (str(a, "action")!!) {
            "automate" -> {
                val states = when (path) {
                    "certified" -> listOf("certified")
                    "explore" -> listOf("settling")
                    "model_limits" -> listOf("setup", "settling", "certified", "lapsed")
                    else -> emptyList()
                }
                val certified = path == "certified"
                binds &&
                    option == str(a, "outcome") &&
                    gone(a, "route_reason") &&
                    life in states &&
                    (authority == "model_limits" || (authority == "certificate" && certified)) &&
                    certified == there(a, "certificate_id")
            }
            "advise" ->
                interim &&
                    gone(a, "outcome", "route_reason", "certificate_id") &&
                    if (binds) {
                        authority == "model_limits" &&
                            path == "interim_rule:follow_model" &&
                            life != "held"
                    } else {
                        kind == "delegate" && (unknown || authority == "interim_rule")
                    }
            "route" ->
                kind == "escalate" &&
                    there(a, "route_reason") &&
                    gone(a, "outcome", "certificate_id") &&
                    if (interim) {
                        unknown || authority == "interim_rule"
                    } else {
                        path == null && (unknown || authority == "certificate" || authority == "rule")
                    }
            else ->
                kind == "refuse" &&
                    gone(a, "outcome", "route_reason", "path", "certificate_id", "score", "explore") &&
                    (unknown || authority == "control")
        }
        need(ok, "action")
    }

    private fun checkLimits(a: JsonObject) {
        val rule = "limits"
        val limits = a.getAsJsonObject("limits")
        val result = str(limits, "result")!!
        val inside = result == "inside"
        val versioned = there(limits, "version")
        val drawn = there(limits, "share_draw")
        need((result == "not_checked") == gone(a, "score"), rule)
        if (result == "no_limits") need(!versioned, rule)
        else if (result != "not_checked") need(versioned, rule)
        need(!versioned || num(limits, "version") <= num(a.getAsJsonObject("config"), "rev"), rule)
        val outsideShare = result == "outside_share"
        if (inside || outsideShare || result == "held_back") {
            need(drawn, rule)
            val draw = limits.getAsJsonObject("share_draw")
            need((num(draw, "value") < num(draw, "rate_bp")) != outsideShare, rule)
        }
        if (result == "no_limits" || result == "not_checked") need(!drawn, rule)
        need(there(limits, "check_draw") == inside, rule)
        need(there(limits, "key_id") == drawn, rule)
        if (inside || result == "below_bar") {
            val score = a.getAsJsonObject("score")
            val bar = share(score["threshold"])
            need(bar != null && (share(score["probability"])!! >= bar) == inside, rule)
        }
        if (str(a, "route_reason") == "outside_limits") {
            need(result !in listOf("inside", "no_limits", "not_checked", "held_back"), rule)
        }
    }

    private fun namedCase(id: String): SeamIds.DecisionId =
        try {
            val d = SeamIds.parseDecisionId(id)
            need(d.form == 2, "waiting_case")
            d
        } catch (e: SeamIds.InvalidDecisionIdException) {
            throw CommitmentRefusal("waiting_case")
        }

    private fun checkWaitingCase(a: JsonObject) {
        val rule = "waiting_case"
        if (gone(a, "waiting_case")) {
            need(str(a, "route_reason") != rule, rule)
            return
        }
        val named = namedCase(str(a, "waiting_case")!!)
        need(named.tenant == str(a, "tenant") && named.flowId == str(a, "flow_id"), rule)
        val own = namedCase(str(a, "attempt_id")!!)
        need(
            own.tenant == named.tenant &&
                own.flowId == named.flowId &&
                own.env == named.env &&
                own.version == named.version,
            rule,
        )
        val action = str(a, "action")!!
        need(action == "route" || action == "refused", rule)
        if (action == "route") {
            need(
                str(a, "route_reason") == rule &&
                    str(a.getAsJsonObject("instruction"), "authority") == "rule" &&
                    gone(a, "path", "score", "explore", "model_release") &&
                    str(a, "no_score_reason") == "not_asked",
                rule,
            )
        }
    }

    /** Every rule on the answer itself, in the format's order. Returns what binds. */
    private fun checkAnswer(a: JsonObject, signedAtMs: Long): String? {
        checkShape(a)
        val action = str(a, "action")!!
        val status = str(a, "status")!!
        val life = str(a, "lifecycle")!!
        val reason = str(a, "route_reason")
        val why = str(a, "no_score_reason")
        val scored = there(a, "score")
        val ins = a.getAsJsonObject("instruction")
        val unit = a.getAsJsonObject("unit")
        val answered = num(a, "answered_at_ms")
        val executeBy = num(a, "execute_by_ms")
        val automate = action == "automate"
        val advise = action == "advise"
        val route = action == "route"
        val refused = action == "refused"

        need(answered < executeBy && executeBy - answered <= MAX_WINDOW_MS, "time_order")
        need(answered <= signedAtMs && signedAtMs < executeBy, "time_order")
        need(gone(unit, "unit_key_id") == (str(unit, "source") == "decision_id"), "unit")
        checkAction(a)

        val allowed = STATUS_ACTIONS[status]
        need(if (allowed == null) !automate else action in allowed, "status")
        val unavailable = status == "score_unavailable"
        need(!unavailable || (str(ins, "kind") == "delegate" && !scored), "status")
        need(there(a, "prereg_digest") == (life == "settling"), "status")
        need(there(a, "hold_reason") == (life == "held"), "status")

        val arm = if (there(a, "explore")) str(a.getAsJsonObject("explore"), "arm") else null
        need(arm == null || life == "settling", "explore")
        val drawn = str(a, "path") == "explore" ||
            (advise && (status == "explore_skipped" || status == "cap_exhausted"))
        need(drawn == (arm == "explore"), "explore")
        need(arm != "control" || advise || route, "explore")

        val failedOrNotAsked = why == "scorer_failed" || why == "not_asked"
        val release = there(a, "model_release")
        need(there(a, "manifest_hash") == scored && (scored || gone(a, "model_observed")), "score")
        need(if (scored) release else !release || failedOrNotAsked, "score")
        need(there(a, "identity_binding") == release, "score")

        val noScore = "no_score_reason"
        need((why == null) == scored, noScore)
        need((why == "refused") == refused, noScore)
        need(!unavailable || failedOrNotAsked, noScore)
        need(!automate || scored || why == "rule", noScore)
        need(reason != "rule" || why == "rule", noScore)
        need(!route || (why == "scorer_failed") == (reason == "model_failed"), noScore)

        checkLimits(a)

        // A model's option binds only inside the customer's limits: all three together, or none of them.
        val option = str(ins, "kind") == "option"
        val byModel = option && scored
        val rule = "model_option"
        need(byModel == (str(ins, "authority") == "model_limits"), rule)
        need(byModel == (str(a.getAsJsonObject("limits"), "result") == "inside"), rule)
        need(!byModel || str(ins, "option") == str(a.getAsJsonObject("score"), "option"), rule)

        checkWaitingCase(a)
        val tags = a.getAsJsonArray("subject_tags")
        need(tags.size() <= 16, "subject_tags")
        var last = ""
        for (t in tags) {
            val tag = text(t)!!
            need(TAG.matches(tag) && last < tag, "subject_tags")
            last = tag
        }
        return when {
            byModel -> "model"
            option -> "rule"
            else -> null
        }
    }

    // ── RFC 8785 ──

    /**
     * The fewest digits that read back as [x], and of those the nearest, at a tie the even one. JDK 17's own
     * printer may give more digits.
     */
    private fun shortest(x: Double): BigDecimal {
        val exact = BigDecimal(x)
        for (digits in 1 until 17) {
            var best: BigDecimal? = null
            for (way in listOf(RoundingMode.HALF_EVEN, RoundingMode.DOWN, RoundingMode.UP)) {
                val near = exact.round(MathContext(digits, way))
                if (near.toDouble() != x) continue
                if (best == null || near.subtract(exact).abs() < best.subtract(exact).abs()) {
                    best = near
                }
            }
            if (best != null) return best
        }
        return exact.round(MathContext(17, RoundingMode.HALF_EVEN))
    }

    /** A double as ES6 prints it (RFC 8785, 3.2.2.3). */
    private fun jcsNumber(x: Double): String {
        if (x == 0.0) return "0"
        val sign = if (x < 0) "-" else ""
        val d = shortest(abs(x)).stripTrailingZeros()
        val digits = d.unscaledValue().toString()
        val k = digits.length
        val n = k - d.scale()
        if (k <= n && n <= 21) return sign + digits + "0".repeat(n - k)
        if (n in 1..21) return sign + digits.substring(0, n) + "." + digits.substring(n)
        if (n in -5..0) return sign + "0." + "0".repeat(-n) + digits
        val rest = if (k > 1) "." + digits.substring(1) else ""
        return sign + digits[0] + rest + "e" + (if (n > 0) "+" else "") + (n - 1)
    }

    private fun jcsString(s: String, out: StringBuilder) {
        out.append('"')
        for (ch in s) {
            when (ch) {
                '"', '\\' -> out.append('\\').append(ch)
                '\b' -> out.append("\\b")
                '\t' -> out.append("\\t")
                '\n' -> out.append("\\n")
                '\u000C' -> out.append("\\f")
                '\r' -> out.append("\\r")
                else -> {
                    if (ch.code < 0x20) out.append("\\u%04x".format(ch.code))
                    else out.append(ch)
                }
            }
        }
        out.append('"')
    }

    /** A JSON value in the canonical form of RFC 8785. */
    private fun jcs(x: JsonElement, out: StringBuilder) {
        when {
            x is JsonObject -> {
                var comma = "{"
                for (key in TreeSet(x.keySet())) { // in UTF-16 order, as RFC 8785 asks
                    out.append(comma)
                    comma = ","
                    jcsString(key, out)
                    out.append(':')
                    jcs(x[key], out)
                }
                out.append(if (x.isEmpty()) "{}" else "}")
            }
            x is JsonArray -> {
                var comma = "["
                for (e in x) {
                    out.append(comma)
                    comma = ","
                    jcs(e, out)
                }
                out.append(if (x.isEmpty()) "[]" else "]")
            }
            x is JsonPrimitive && x.isString -> jcsString(x.asString, out)
            x is JsonPrimitive && x.isNumber -> out.append(jcsNumber(x.asString.toDouble()))
            else -> out.append(x)
        }
    }

    // ── The anchor and the signature ──

    private fun node(left: ByteArray, right: ByteArray): ByteArray =
        SeamCrypto.sha256(ByteBuffer.allocate(65).put(1.toByte()).put(left).put(right).array())

    /** The root that an audit path leads to (RFC 9162, 2.1.3.2), or null when its length is wrong. */
    private fun rootOf(leaf: ByteArray, index: Int, count: Int, path: List<ByteArray>): ByteArray? {
        var i = index
        var last = count - 1
        var at = leaf
        for (p in path) {
            if (last == 0) return null
            if ((i and 1) == 1 || i == last) {
                at = node(p, at)
                while ((i and 1) == 0 && i != 0) {
                    i = i shr 1
                    last = last shr 1
                }
            } else {
                at = node(at, p)
            }
            i = i shr 1
            last = last shr 1
        }
        return if (last == 0) at else null
    }

    private fun hashText(b: ByteArray): String = "sha256:" + HEX.formatHex(b)

    /** The JSON value of [json], or `null` when it is not strict JSON. A doubled key may pass. */
    private fun parse(json: String): JsonElement? =
        try {
            SeamCrypto.scanStrict(json)
            JsonParser.parseString(json)
        } catch (e: IOException) {
            null
        } catch (e: RuntimeException) {
            null
        }

    /** Key, signature, then the answer. The anchor of [full] is already checked against the root. */
    private fun verify(full: FullAnswer, root: ByteArray, sig: ByteArray, keys: List<AnswerKey>): Answer {
        val parsed = parse(full.answerJcs)
        val a = parsed as? JsonObject ?: JsonObject()
        val at = integer(a["answered_at_ms"])
        val key = keys.firstOrNull { it.keyId == full.keyId }
        need(key != null && at != null, "key_not_in_force")
        need(
            key!!.notBeforeMs <= at!! && (key.notAfterMs == null || at < key.notAfterMs),
            "key_not_in_force",
        )
        val head = "$FORMAT\n".toByteArray(Charsets.US_ASCII)
        val message = ByteBuffer.allocate(head.size + 41)
            .put(head)
            .put(root)
            .put(full.count.toByte())
            .putLong(full.signedAtMs)
            .array()
        need(SeamCrypto.ed25519VerifyStrict(key.publicKey, message, sig), "signature")

        // A doubled key, a space or a number in another form does not come back as the same text.
        val canonical = StringBuilder()
        jcs(a, canonical)
        need(canonical.toString() == full.answerJcs, "answer_json")
        val binds = checkAnswer(a, full.signedAtMs)
        val option = str(a.getAsJsonObject("instruction"), "option")
        return Answer(a, "decision-api:${full.leafSha256}", binds, option, full)
    }

    /**
     * Read the full form, the JSON `{"answer_jcs", "anchor", "signature"}`. [keys] are the ones the
     * caller trusts for this tenant and env.
     *
     * @throws CommitmentRefusal naming the first rule that failed
     */
    fun read(json: String, keys: List<AnswerKey>): Answer {
        val rule = "envelope"
        need(SeamCrypto.isStrictJson(json), rule)
        val parsed = parse(json)
        need(hasKeys(parsed, listOf("answer_jcs", "anchor", "signature")), rule)
        val f = parsed!!.asJsonObject
        val text = text(f["answer_jcs"])
        need(
            text != null &&
                hasKeys(f["anchor"], listOf("leaf_index", "leaf_sha256", "path", "root_sha256")) &&
                hasKeys(f["signature"], listOf("root_sha256", "count", "signed_at_ms", "key_id", "sig")),
            rule,
        )
        val anchor = f.getAsJsonObject("anchor")
        val s = f.getAsJsonObject("signature")
        need(IS_HASH(anchor["leaf_sha256"]) && IS_HASH(anchor["root_sha256"]), rule)
        need(IS_HASH(s["root_sha256"]) && anchor["path"].isJsonArray, rule)
        val path = anchor.getAsJsonArray("path")
        need(path.size() <= 8 && path.all(IS_HASH), rule)
        need(within(s["count"], 1, 255), rule)
        need(within(anchor["leaf_index"], 0, num(s, "count") - 1) && IS_INT(s["signed_at_ms"]), rule)
        need(IS_KEY_ID(s["key_id"]), rule)
        val sig = str(s, "sig")?.let(SeamCrypto::b64urlDecodeStrict)
        need(sig != null && sig.size == 64, rule)
        val full = FullAnswer(
            text!!,
            num(anchor, "leaf_index").toInt(),
            str(anchor, "leaf_sha256")!!,
            path.map { it.asString },
            str(anchor, "root_sha256")!!,
            num(s, "count").toInt(),
            num(s, "signed_at_ms"),
            str(s, "key_id")!!,
            str(s, "sig")!!,
        )

        val leaf = SeamCrypto.sha256(text.toByteArray(Charsets.UTF_8))
        need(hashText(leaf) == full.leafSha256, "anchor")
        val steps = full.path.map { HEX.parseHex(it.substring("sha256:".length)) }
        val root = rootOf(leaf, full.leafIndex, full.count, steps)
        need(
            root != null &&
                hashText(root) == full.rootSha256 &&
                full.rootSha256 == str(s, "root_sha256"),
            "anchor",
        )
        return verify(full, root!!, sig!!, keys)
    }

    // ── The compact form ──

    private const val COMPACT_FORM = "compact_form"

    /** The compact form's values. Anything that has a second spelling is `compact_form`. */
    private class Cursor(private val b: ByteArray, private var i: Int) {
        fun take(n: Long): ByteArray {
            need(n <= (b.size - i).toLong(), COMPACT_FORM)
            i += n.toInt()
            return b.copyOfRange(i - n.toInt(), i)
        }

        fun done(): Boolean = i == b.size

        fun u8(): Int = take(1)[0].toInt() and 0xFF

        fun u16(): Int = (u8() shl 8) or u8()

        fun varint(): Long {
            var v = 0L
            for (k in 0 until 8) {
                val c = u8()
                v = v or ((c and 0x7F).toLong() shl (7 * k))
                if (c < 0x80) {
                    need((k == 0 || c != 0) && v <= MAX_INT, COMPACT_FORM)
                    return v
                }
            }
            throw CommitmentRefusal(COMPACT_FORM)
        }

        fun text(): String {
            val raw = take(varint())
            need(raw.isNotEmpty(), COMPACT_FORM)
            return try {
                Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(raw)).toString()
            } catch (e: CharacterCodingException) {
                throw CommitmentRefusal(COMPACT_FORM)
            }
        }

        fun pick(words: List<String>): String {
            val at = u8()
            need(at < words.size, COMPACT_FORM)
            return words[at]
        }

        fun sym(words: List<String>): String {
            val at = u8()
            if (at != 0xFF) {
                need(at < words.size, COMPACT_FORM)
                return words[at]
            }
            val word = text()
            need(word !in words, COMPACT_FORM)
            return word
        }

        fun hex(n: Int): String = HEX.formatHex(take(n.toLong()))

        fun hash(): String = "sha256:" + hex(32)

        fun uuid(): String {
            val h = hex(16)
            val text = listOf(
                h.substring(0, 8),
                h.substring(8, 12),
                h.substring(12, 16),
                h.substring(16, 20),
                h.substring(20),
            ).joinToString("-")
            need(UUID7.matches(text), COMPACT_FORM)
            return text
        }

        fun share(): Double {
            val x = ByteBuffer.wrap(take(8)).double
            need(x >= 0.0 && x <= 1.0 && java.lang.Double.compare(x, 0.0) >= 0, COMPACT_FORM) // -0.0 sorts below 0.0
            return x
        }

        fun draw(): JsonObject = jsonObject("value", u16(), "rate_bp", u16())
    }

    private fun json(v: Any?): JsonElement = when (v) {
        null -> JsonNull.INSTANCE
        is JsonElement -> v
        is Number -> JsonPrimitive(v)
        else -> JsonPrimitive(v as String)
    }

    /** A JSON object of names and values. Kotlin evaluates arguments from left to right: the order of the bytes. */
    private fun jsonObject(vararg pairs: Any?): JsonObject {
        val o = JsonObject()
        var i = 0
        while (i < pairs.size) {
            o.add(pairs[i] as String, json(pairs[i + 1]))
            i += 2
        }
        return o
    }

    /** A value that is there only when its bit says so. */
    private fun ifThere(there: Boolean, read: () -> Any?): Any? = if (there) read() else null

    private fun readPath(c: Cursor): String {
        var path = c.pick(PATHS)
        if (path != INTERIM) return path
        path += c.sym(RULES)
        need(PATH.matches(path), COMPACT_FORM)
        return path
    }

    /**
     * Read the compact form, the bytes under Gate block tag `0x04`. [context] is what the record
     * says; [keys] are the ones the caller trusts for this tenant and env.
     *
     * @throws CommitmentRefusal naming the first rule that failed
     */
    fun readCompact(compact: ByteArray, context: AnswerContext, keys: List<AnswerKey>): Answer {
        val d = decode(compact, context)
        return verify(d.full, d.root, d.sig, keys)
    }

    /** Whether these bytes start like the compact form. */
    internal fun isCompact(b: ByteArray): Boolean =
        b.size >= 2 && (b[0].toInt() and 0xFF) == PREFIX_0 && (b[1].toInt() and 0xFF) == PREFIX_1

    /** The answer of a compact form, read for its form alone: what the record says of it is left empty. */
    internal fun compactObject(compact: ByteArray): JsonObject =
        decode(compact, AnswerContext("", "", "", "", "")).answer

    private class Decoded(val answer: JsonObject, val full: FullAnswer, val root: ByteArray, val sig: ByteArray)

    private fun decode(compact: ByteArray, context: AnswerContext): Decoded {
        need(isCompact(compact), "compact_tag")
        val c = Cursor(compact, 2)
        val bits = c.u16()
        val has = BooleanArray(16) { n -> ((bits shr n) and 1) == 1 }
        val scored = has[5]
        need(!has[14] && (if (scored) !has[13] else !has[6] && !has[7] && !has[12]), COMPACT_FORM)

        // The order of the reads below is the order of the bytes.
        val a = jsonObject(
            "format", FORMAT,
            "tenant", context.tenant,
            "env", context.env,
            "flow_id", context.flowId,
            "domain", context.domain,
            "attempt_id", context.attemptId,
            "ask_id", c.uuid(),
            "prepare_id", ifThere(has[0], c::uuid),
            "inputs_hash", c.hash(),
        )
        val unit = jsonObject("source", c.pick(SOURCES), "digest", c.hex(32))
        val event = str(unit, "source") == "business_event_id"
        unit.add("unit_key_id", json(ifThere(event) { c.hex(4) }))
        a.add("unit", unit)
        a.addProperty("action", c.pick(ACTIONS))
        a.add("outcome", json(ifThere(has[1], c::text)))
        a.add("route_reason", json(ifThere(has[2]) { c.sym(ROUTE_REASONS) }))
        a.add("path", json(ifThere(has[3]) { readPath(c) }))
        a.add(
            "instruction",
            jsonObject(
                "kind", c.pick(GateBlockV2.INSTRUCTION_KINDS),
                "option", ifThere(has[11], c::text),
                "authority", c.sym(AUTHORITIES),
            ),
        )
        a.addProperty("status", c.sym(STATUSES))
        a.add(
            "explore",
            json(
                ifThere(has[4]) {
                    jsonObject(
                        "arm", c.pick(GateBlockV2.EXPLORE_ARMS),
                        "propensity_bp", c.u16(),
                        "experiment_id", c.text(),
                    )
                },
            ),
        )
        a.add(
            "score",
            json(
                ifThere(scored) {
                    jsonObject(
                        "option", c.text(),
                        "probability", c.share(),
                        "threshold", ifThere(has[6], c::share),
                        "segment", ifThere(has[7], c::text),
                    )
                },
            ),
        )
        a.add("model_release", json(ifThere(scored || has[13], c::hash)))
        a.add("manifest_hash", json(ifThere(scored, c::hash)))
        a.add("model_observed", json(ifThere(has[12], c::text)))
        a.add("identity_binding", json(ifThere(scored || has[13]) { c.sym(BINDINGS) }))
        a.add("certificate_id", json(ifThere(has[8], c::hash)))
        a.add("config", jsonObject("rev", c.varint(), "doc_sha256", c.hash()))
        a.addProperty("policy_digest", c.hash())
        a.add("prereg_digest", json(ifThere(has[9], c::hash)))
        a.addProperty("lifecycle", c.sym(LIFECYCLES))
        a.add("hold_reason", json(ifThere(has[10]) { c.sym(HOLDS) }))
        val answered = c.varint()
        val executeBy = answered + c.varint()
        a.addProperty("answered_at_ms", answered)
        a.addProperty("execute_by_ms", executeBy)
        a.addProperty("control_gen", c.varint())
        a.add("waiting_case", json(ifThere(has[15], c::text)))
        a.add("no_score_reason", json(ifThere(!scored) { c.pick(NO_SCORE) }))
        val result = c.sym(RESULTS)
        val parts = c.u8()
        need(parts < 16, COMPACT_FORM)
        a.add(
            "limits",
            jsonObject(
                "result", result,
                "version", ifThere((parts and 1) != 0, c::varint),
                "key_id", ifThere((parts and 2) != 0) { "hmac-sha256:" + c.hex(8) },
                "share_draw", ifThere((parts and 4) != 0, c::draw),
                "check_draw", ifThere((parts and 8) != 0, c::draw),
            ),
        )
        val tags = JsonArray()
        repeat(c.u8()) { tags.add("hmac-sha256:" + c.hex(4) + ":" + c.hex(32)) }
        a.add("subject_tags", tags)

        val index = c.u8()
        val steps = List(c.u8()) { c.take(32) }
        val count = c.u8()
        val signedAt = answered + c.varint()
        val keyId = "ed25519:" + c.hex(8)
        val sig = c.take(64)
        need(c.done() && index < count && maxOf(signedAt, executeBy) <= MAX_INT, COMPACT_FORM)

        val text = StringBuilder()
        jcs(a, text)
        val leaf = SeamCrypto.sha256(text.toString().toByteArray(Charsets.UTF_8))
        val root = rootOf(leaf, index, count, steps)
        need(steps.size <= 8 && root != null, COMPACT_FORM)
        val full = FullAnswer(
            text.toString(),
            index,
            hashText(leaf),
            steps.map(::hashText),
            hashText(root!!),
            count,
            signedAt,
            keyId,
            SeamCrypto.b64urlNoPad(sig),
        )
        return Decoded(a, full, root, sig)
    }
}
