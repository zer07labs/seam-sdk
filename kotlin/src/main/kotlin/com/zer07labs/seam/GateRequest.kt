package com.zer07labs.seam

import java.math.BigDecimal
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction

/**
 * The checked values of the decision lifecycle's request half (seam-runtime
 * `docs/specs/decision-lifecycle-api.v1.md`, L0.5c): the typed case a gated decision is decided on
 * ([GateCase]), the unit it belongs to ([GateUnit]) and decision-api's signed answer carried as its exact
 * bytes ([GateAnswer]), plus the pairing rules of a RunDecision / Commit ([checkFields]) and a
 * PrepareDecision ([checkPrepare]).
 *
 * This module has no session client and no generated stubs, so these are the same checks the Python and
 * TS clients run before any RPC, for a caller that builds its own `seam.api.v1` request from its own stubs:
 *
 * ```
 * val gc = GateRequest.GateCase.fromJson("payments", caseJson) // refused: never sent
 * req.setGateCase(GateCase.newBuilder().setDomain(gc.domain).setCaseJson(ByteString.copyFrom(gc.caseJson)))
 * ```
 *
 * Only the wire-pinned shapes are checked: the grammars, the oneofs, the UUIDv7 and v2 decision-id forms,
 * and the prepare_id / decision_id pairing. The case schema, act-by and policy rules are the server's. A
 * runtime that does not implement the lifecycle refuses each field with `GATE_LIFECYCLE_NOT_BUILT`
 * ([Refusals.isLifecycleNotBuilt]). `conformance/gate_request_vectors.json` is the shared oracle.
 */
object GateRequest {
    /** The largest number magnitude a case value may carry: 2^53 - 1. */
    const val CASE_NUMBER_MAX: Long = (1L shl 53) - 1

    /** `GateUnit.business_event_id`: 1-256 UTF-8 bytes, used as given. */
    const val BUSINESS_EVENT_ID_MAX_BYTES = 256

    private val DOMAIN = Regex("[A-Za-z0-9._:-]{1,128}")
    private val CASE_KEY = Regex("[A-Za-z0-9_]{1,64}")
    private val MAX_BIG = BigInteger.valueOf(CASE_NUMBER_MAX)
    private val MAX_DEC = BigDecimal.valueOf(CASE_NUMBER_MAX)

    /** A decision-lifecycle argument the SDK refuses before any RPC. [reason] names the rule, never a value. */
    class InvalidGateRequestException(val reason: String) :
        IllegalArgumentException("invalid gate request: $reason")

    private fun refuse(reason: String) = InvalidGateRequestException(reason)

    /**
     * The typed case decision-api decides (`seam.api.v1.GateCase`). It keeps a private copy of the bytes it
     * sends; two cases are equal when their domain and bytes are.
     */
    class GateCase private constructor(val domain: String, private val bytes: ByteArray) {
        /** A fresh copy of the exact bytes sent as `GateCase.case_json`. */
        val caseJson: ByteArray get() = bytes.copyOf()

        override fun equals(other: Any?): Boolean =
            other is GateCase && domain == other.domain && bytes.contentEquals(other.bytes)

        override fun hashCode(): Int = 31 * domain.hashCode() + bytes.contentHashCode()

        override fun toString(): String = "GateCase(domain=$domain, ${bytes.size} bytes)"

        companion object {
            /**
             * Check the case's JSON object bytes and keep them to send exactly as given (the digest is the
             * server's JCS, never the client's). [domain] is 1-128 of `[A-Za-z0-9._:-]`. The case is one flat
             * I-JSON object: keys 1-64 of `[A-Za-z0-9_]`, no key twice; each value a non-empty string, a
             * number of magnitude at most 2^53 - 1, or a boolean; no null, nothing nested.
             */
            @JvmStatic
            fun fromJson(domain: String, caseJson: ByteArray): GateCase {
                checkDomain(domain)
                val raw = caseJson.copyOf()
                scanFlatCase(raw)
                return GateCase(domain, raw)
            }

            /**
             * Check a case map and serialize it as compact JSON, in the map's own iteration order. A value is
             * a [Boolean], a [String], or a [Byte], [Short], [Int], [Long], [BigInteger], [Float], [Double]
             * or [BigDecimal]; the rules of [fromJson] apply.
             */
            @JvmStatic
            fun of(domain: String, case: Map<String, Any?>): GateCase {
                checkDomain(domain)
                val out = StringBuilder("{")
                var first = true
                for ((key, value) in case) {
                    if (!CASE_KEY.matches(key)) throw refuse("a case key must be 1-64 characters of [A-Za-z0-9_]")
                    if (!first) out.append(',')
                    first = false
                    appendString(out, key)
                    out.append(':')
                    appendValue(out, key, value)
                }
                out.append('}')
                return GateCase(domain, out.toString().toByteArray(Charsets.UTF_8))
            }
        }
    }

    private fun checkDomain(domain: String) {
        if (!DOMAIN.matches(domain)) throw refuse("the domain must be 1-128 characters of [A-Za-z0-9._:-]")
    }

    private fun valueRefusal(key: String, what: String) = refuse("case value \"$key\": $what")

    private fun hasLoneSurrogate(s: String): Boolean {
        var i = 0
        while (i < s.length) {
            val c = s[i]
            if (c.isHighSurrogate()) {
                if (i + 1 < s.length && s[i + 1].isLowSurrogate()) {
                    i += 2
                    continue
                }
                return true
            }
            if (c.isLowSurrogate()) return true
            i++
        }
        return false
    }

    private fun checkString(key: String, s: String) {
        if (s.isEmpty()) throw valueRefusal(key, "a string must be non-empty")
        if (hasLoneSurrogate(s)) throw valueRefusal(key, "a lone surrogate is not valid I-JSON")
    }

    private fun checkInt(key: String, n: BigInteger) {
        if (n.abs() > MAX_BIG) throw valueRefusal(key, "a number's magnitude must be at most 2^53-1")
    }

    private fun checkDouble(key: String, d: Double) {
        if (!d.isFinite() || Math.abs(d) > CASE_NUMBER_MAX) {
            throw valueRefusal(key, "a number must be finite with magnitude at most 2^53-1")
        }
    }

    /** The number rule on a well-formed literal: an integer is compared exactly, any other read as a double. */
    private fun checkNumberLiteral(key: String, lit: String) {
        if (lit.none { it == '.' || it == 'e' || it == 'E' }) checkInt(key, BigInteger(lit))
        else checkDouble(key, lit.toDouble())
    }

    private fun appendValue(out: StringBuilder, key: String, v: Any?) {
        when (v) {
            is Boolean -> out.append(v)
            is String -> {
                checkString(key, v)
                appendString(out, v)
            }
            is Byte, is Short, is Int, is Long -> {
                val n = (v as Number).toLong()
                checkInt(key, BigInteger.valueOf(n))
                out.append(n)
            }
            is BigInteger -> {
                checkInt(key, v)
                out.append(v)
            }
            is Float -> {
                checkDouble(key, v.toDouble())
                out.append(v.toString())
            }
            is Double -> {
                checkDouble(key, v)
                out.append(v.toString())
            }
            is BigDecimal -> {
                if (v.abs() > MAX_DEC) throw valueRefusal(key, "a number must be finite with magnitude at most 2^53-1")
                out.append(v.toString())
            }
            null -> throw valueRefusal(key, "must be a non-empty string, a number or a boolean (the case has no null)")
            else -> throw valueRefusal(key, "must be a non-empty string, a number or a boolean (the case is flat)")
        }
    }

    private fun appendString(out: StringBuilder, s: String) {
        out.append('"')
        for (c in s) {
            when (c) {
                '"' -> out.append("\\\"")
                '\\' -> out.append("\\\\")
                '\n' -> out.append("\\n")
                '\r' -> out.append("\\r")
                '\t' -> out.append("\\t")
                '\b' -> out.append("\\b")
                '\u000C' -> out.append("\\f")
                else -> if (c < ' ') out.append(String.format("\\u%04x", c.code)) else out.append(c)
            }
        }
        out.append('"')
    }

    /**
     * A strict reader for the one shape a case may take: it refuses what a lenient JSON reader would let
     * through (a repeated key, a lone surrogate escape, NaN, a raw control character, trailing content).
     */
    private fun scanFlatCase(raw: ByteArray) {
        val text =
            try {
                Charsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(raw))
                    .toString()
            } catch (e: CharacterCodingException) {
                throw refuse("the case bytes are not UTF-8")
            }
        Scanner(text).flatObject()
    }

    private class Scanner(private val s: String) {
        private var i = 0

        fun flatObject() {
            ws()
            if (!eat('{')) throw refuse("the case must be a JSON object")
            val seen = HashSet<String>()
            ws()
            if (!eat('}')) {
                while (true) {
                    val key = str()
                    if (!seen.add(key)) throw refuse("the case repeats a key (I-JSON forbids duplicates)")
                    if (!CASE_KEY.matches(key)) throw refuse("a case key must be 1-64 characters of [A-Za-z0-9_]")
                    ws()
                    if (!eat(':')) throw refuse("the case bytes are not JSON (expected ':')")
                    ws()
                    value(key)
                    ws()
                    if (eat('}')) break
                    if (!eat(',')) throw refuse("the case bytes are not JSON (expected ',' or '}')")
                    ws()
                }
            }
            ws()
            if (i != s.length) throw refuse("the case bytes are not JSON (trailing content)")
        }

        private fun ws() {
            while (i < s.length && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) i++
        }

        private fun eat(c: Char): Boolean {
            if (i < s.length && s[i] == c) {
                i++
                return true
            }
            return false
        }

        private fun hex4(): Int {
            if (i + 4 > s.length) return -1
            var v = 0
            for (k in 0 until 4) {
                val ch = s[i + k]
                val d = if (ch.code > 0x7f) -1 else Character.digit(ch, 16)
                if (d < 0) return -1
                v = v * 16 + d
            }
            i += 4
            return v
        }

        private fun malformedString() = refuse("the case bytes are not JSON (a malformed string)")

        private fun loneSurrogate() = refuse("the case carries a lone surrogate, which is not valid I-JSON")

        private fun str(): String {
            if (!eat('"')) throw refuse("the case bytes are not JSON (expected a string key)")
            val out = StringBuilder()
            while (true) {
                if (i >= s.length) throw malformedString()
                val c = s[i++]
                if (c == '"') return out.toString()
                if (c < ' ') throw malformedString()
                if (c != '\\') {
                    out.append(c)
                    continue
                }
                if (i >= s.length) throw malformedString()
                when (val e = s[i++]) {
                    '"', '\\', '/' -> out.append(e)
                    'b' -> out.append('\b')
                    'f' -> out.append('\u000C')
                    'n' -> out.append('\n')
                    'r' -> out.append('\r')
                    't' -> out.append('\t')
                    'u' -> {
                        val u = hex4()
                        if (u < 0) throw malformedString()
                        val ch = u.toChar()
                        if (ch.isSurrogate()) {
                            if (ch.isLowSurrogate() || !eat('\\') || !eat('u')) throw loneSurrogate()
                            val lo = hex4()
                            if (lo < 0) throw malformedString()
                            if (!lo.toChar().isLowSurrogate()) throw loneSurrogate()
                            out.append(ch).append(lo.toChar())
                        } else {
                            out.append(ch)
                        }
                    }
                    else -> throw malformedString()
                }
            }
        }

        private fun literal(word: String): Boolean {
            if (s.startsWith(word, i)) {
                i += word.length
                return true
            }
            return false
        }

        private fun malformedNumber() = refuse("the case bytes are not JSON (a malformed number)")

        private fun value(key: String) {
            if (i >= s.length) throw refuse("the case bytes are not JSON (a member has no value)")
            val c = s[i]
            when {
                c == '"' -> {
                    if (str().isEmpty()) throw valueRefusal(key, "a string must be non-empty")
                    return
                }
                c == 't' && literal("true") -> return
                c == 'f' && literal("false") -> return
                c == 'n' && literal("null") ->
                    throw valueRefusal(key, "must be a non-empty string, a number or a boolean (the case has no null)")
                c == '{' || c == '[' ->
                    throw valueRefusal(key, "must be a non-empty string, a number or a boolean (the case is flat)")
                c == '-' || c in '0'..'9' -> {
                    val start = i
                    eat('-')
                    if (!eat('0') && !digits()) throw malformedNumber()
                    if (eat('.') && !digits()) throw malformedNumber()
                    if (eat('e') || eat('E')) {
                        if (!eat('+')) eat('-')
                        if (!digits()) throw malformedNumber()
                    }
                    checkNumberLiteral(key, s.substring(start, i))
                    return
                }
            }
            throw refuse("the case bytes are not JSON (an unknown value)")
        }

        private fun digits(): Boolean {
            val start = i
            while (i < s.length && s[i] in '0'..'9') i++
            return i > start
        }
    }

    /**
     * The unit a decision belongs to (`seam.api.v1.GateUnit`): exactly one of [businessEventId] (the
     * caller's business event) or [unitRef] (the v2 decision id of the unit's first record, for a retry or
     * a compliance of it).
     */
    class GateUnit private constructor(val businessEventId: String?, val unitRef: String?) {
        override fun equals(other: Any?): Boolean =
            other is GateUnit && businessEventId == other.businessEventId && unitRef == other.unitRef

        override fun hashCode(): Int = 31 * (businessEventId?.hashCode() ?: 0) + (unitRef?.hashCode() ?: 0)

        companion object {
            /** The unit of the caller's business event id: 1-256 UTF-8 bytes, used as given. */
            @JvmStatic
            fun businessEvent(businessEventId: String): GateUnit {
                if (hasLoneSurrogate(businessEventId)) {
                    throw refuse("business_event_id is not valid UTF-8 (a lone surrogate)")
                }
                val n = businessEventId.toByteArray(Charsets.UTF_8).size
                if (n < 1 || n > BUSINESS_EVENT_ID_MAX_BYTES) throw refuse("business_event_id must be 1-256 UTF-8 bytes")
                return GateUnit(businessEventId, null)
            }

            /** The unit whose first record is the v2 decision id [unitRef]. */
            @JvmStatic
            fun firstDecision(unitRef: String): GateUnit = GateUnit(null, checkV2DecisionId(unitRef, "unit_ref"))
        }
    }

    private fun checkV2DecisionId(id: String, what: String): String {
        val d =
            try {
                SeamIds.parseDecisionId(id)
            } catch (e: SeamIds.InvalidDecisionIdException) {
                throw refuse("$what: ${e.reason}")
            }
        if (d.form != 2) {
            throw refuse("$what must be a v2 decision id dec:{tenant}:{flow_id}:{l|s<version>}:{uuidv7}")
        }
        return id
    }

    private fun checkUuid7(id: String, what: String): String =
        try {
            SeamIds.validateSessionId(id)
        } catch (e: SeamIds.InvalidSessionIdException) {
            throw refuse("$what: ${e.reason}")
        }

    /**
     * decision-api's signed answer as its exact bytes (`seam.api.v1.GateAnswer`): exactly one of the full
     * JSON form or the compact form (starting `0xD2 0x02`). Presented on a commit when the runtime may no
     * longer hold the prepared answer; the runtime verifies it and never trusts it.
     */
    class GateAnswer private constructor(private val full: ByteArray?, private val compactForm: ByteArray?) {
        /** A copy of the full JSON form, or null when the answer is compact. */
        val fullJson: ByteArray? get() = full?.copyOf()

        /** A copy of the compact form, or null when the answer is full JSON. */
        val compact: ByteArray? get() = compactForm?.copyOf()

        override fun equals(other: Any?): Boolean =
            other is GateAnswer &&
                (full?.contentEquals(other.full) ?: (other.full == null)) &&
                (compactForm?.contentEquals(other.compactForm) ?: (other.compactForm == null))

        override fun hashCode(): Int = 31 * (full?.contentHashCode() ?: 0) + (compactForm?.contentHashCode() ?: 0)

        companion object {
            /** The full JSON form, which must be non-empty. A copy is kept. */
            @JvmStatic
            fun ofFullJson(fullJson: ByteArray): GateAnswer {
                if (fullJson.isEmpty()) throw refuse("an answer form must be non-empty")
                return GateAnswer(fullJson.copyOf(), null)
            }

            /** The compact form, which must start `0xD2 0x02`. A copy is kept. */
            @JvmStatic
            fun ofCompact(compact: ByteArray): GateAnswer {
                if (compact.isEmpty()) throw refuse("an answer form must be non-empty")
                if (compact.size < 2 || compact[0] != 0xD2.toByte() || compact[1] != 0x02.toByte()) {
                    throw refuse("a compact answer must start 0xD2 0x02")
                }
                return GateAnswer(null, compact.copyOf())
            }
        }
    }

    /**
     * Check the Gate fields of a RunDecision or Commit before any RPC. A null argument is absent and leaves
     * its proto field unset, so a request that sets none of them sends the bytes it sent before.
     * [decisionId] is required with [prepareId] and absent without it (decision-lifecycle-rules.v1.md §2
     * check 3), [preparedAnswer] only travels with the [prepareId] it was prepared under, [prepareId] is a
     * UUIDv7 and [decisionId] a v2 decision id.
     *
     * @throws InvalidGateRequestException on the first rule broken
     */
    @JvmStatic
    @Suppress("UNUSED_PARAMETER")
    fun checkFields(
        gateCase: GateCase? = null,
        unit: GateUnit? = null,
        prepareId: String? = null,
        preparedAnswer: GateAnswer? = null,
        decisionId: String? = null,
    ) {
        if ((prepareId == null) != (decisionId == null)) {
            throw refuse(
                "prepare_id and decision_id travel together: the commit names the decision id it was prepared under",
            )
        }
        if (preparedAnswer != null && prepareId == null) {
            throw refuse("prepared_answer needs the prepare_id it was prepared under")
        }
        if (prepareId != null) checkUuid7(prepareId, "prepare_id")
        if (decisionId != null) checkV2DecisionId(decisionId, "decision_id")
    }

    /**
     * Check the ids of a PrepareDecisionRequest and return the `ask_id` to send. [decisionId], when given,
     * re-asks for a decision already prepared and is a v2 decision id. With no [askId] one is minted (a
     * UUIDv7), so a resend of the same request repeats the same ask rather than making a second; send the
     * returned value on every resend.
     *
     * @throws InvalidGateRequestException on the first rule broken
     */
    @JvmStatic
    fun checkPrepare(decisionId: String? = null, askId: String? = null): String {
        if (decisionId != null) checkV2DecisionId(decisionId, "decision_id")
        return if (askId == null) SeamIds.newSessionId() else checkUuid7(askId, "ask_id")
    }
}
