package com.zer07labs.seam

import java.security.SecureRandom

/**
 * Session, decision and flow identifiers (Stage B, runtime 0.162.0). Mirrors Python's
 * `seam_sdk.ids`; every SDK language is checked against `conformance/sdk_id_vectors.json`.
 *
 * The server is authoritative for every rule here. These helpers let a caller mint, build and parse
 * ids without string-splitting by hand, and catch a malformed session id before an admission
 * challenge is spent on it.
 *
 * - **Session id (Stage B, D2).** A client-minted UUIDv7 in canonical lowercase form, version 7,
 *   RFC 9562 variant `10`: mint one with [newSessionId]. A v4 (`UUID.randomUUID()`), an uppercase
 *   v7 or a token is refused. Runtime 0.162.0 still accepts a v4 or a token (the v7-only rule is
 *   enforced from SB-F3); the SDK refuses them now. The runtime's ±5-minute window is not checked
 *   here: it is measured on the chain leader's clock.
 * - **Decision id.** v1 `dec:{tenant}:{session}` (written until SB-F3; its session half keeps the
 *   pre-Stage-B P4 rule) and v2 `dec:{tenant}:{flow_id}:{l|s<version>}:{uuidv7}` (runtime-minted
 *   from SB-F3). Three parts is v1, five is v2, anything else is refused.
 * - **Flow id.** `^[A-Za-z0-9_-]{1,128}$`; the leading-`_` space is the runtime's, so a
 *   caller-supplied flow id starting with `_` is refused. Never check a flow id the server returned
 *   with [validateFlowId]: server answers carry `_default`.
 */
object SeamIds {
    /** The literal every decision id starts with. */
    const val DECISION_ID_PREFIX = "dec:"

    /** The runtime's reserved flow for sessions with no flow (always Live). */
    const val DEFAULT_FLOW_ID = "_default"

    /** The runtime's control-chain flow (env `""`); never a decision's flow. */
    const val CONTROL_FLOW_ID = "_control"

    /** The longest a whole v2 decision id may be (seam-types `DECISION_ID_V2_MAX`). */
    const val DECISION_ID_V2_MAX = 128

    /**
     * Tenant + flow id + placement together: the rest of a v2 id is a fixed 43 bytes, so 85 keeps every id
     * within [DECISION_ID_V2_MAX]. Refused, never truncated.
     */
    const val DECISION_ID_V2_PARTS_MAX = DECISION_ID_V2_MAX - 43

    /** The refusal word of an over-long v2 id, the first word of its reason. */
    const val DECISION_ID_TOO_LONG = "decision_id_too_long"

    private const val SESSION_ID_MAX_BYTES = 128
    private const val SESSION_ID_TOKEN_MIN_LEN = 22
    private const val MAX_UNIX_MS = (1L shl 48) - 1
    private val ID_GRAMMAR = Regex("[A-Za-z0-9_-]{1,128}")
    private val TOKEN = Regex("[A-Za-z0-9_-]+")
    private val UUID_SHAPE =
        Regex("[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}")
    private val CANONICAL_UUID =
        Regex("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
    private val CANONICAL_V4_OR_V7 =
        Regex("[0-9a-f]{8}-[0-9a-f]{4}-[47][0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}")
    private val PLACEMENT_SANDBOX = Regex("s([1-9][0-9]*)")
    private val RNG = SecureRandom()

    /** A session id the SDK refuses. The id itself is never echoed. [reason] names the rule. */
    class InvalidSessionIdException(val reason: String) :
        IllegalArgumentException("invalid session id: $reason")

    /** A decision id that is neither a valid v1 nor a valid v2 decision id. */
    class InvalidDecisionIdException(val reason: String) :
        IllegalArgumentException("invalid decision id: $reason")

    /** A flow id off the grammar or in the runtime's reserved leading-`_` space. */
    class InvalidFlowIdException(val reason: String) :
        IllegalArgumentException("invalid flow id: $reason")

    /**
     * A parsed decision id. [form] is 1 (`dec:{tenant}:{session}`) or 2; [flowId], [env] and
     * [version] are set on form 2 only ([flowId]/[env] null on form 1). [env] is `"live"`
     * (placement `l`, version 0) or `"sandbox"` (placement `s<version>`, version ≥ 1); [version] is
     * a u32 held in a Long.
     */
    data class DecisionId(
        val form: Int,
        val tenant: String,
        val flowId: String?,
        val env: String?,
        val version: Long,
        val sessionId: String,
    ) {
        override fun toString(): String =
            if (form == 2) {
                val placement = if (env == "live") "l" else "s$version"
                "$DECISION_ID_PREFIX$tenant:$flowId:$placement:$sessionId"
            } else {
                "$DECISION_ID_PREFIX$tenant:$sessionId"
            }
    }

    private fun v7Refusal(id: String?): String? =
        when {
            id == null -> "must be a string, not null"
            !CANONICAL_UUID.matches(id) ->
                "must be a canonical lowercase UUID (36 characters, hyphens at 8, 13, 18, 23)"
            id[14] != '7' -> "must be a UUID version 7 (mint one with newSessionId())"
            id[19] !in "89ab" -> "must carry the RFC 9562 variant"
            else -> null
        }

    private fun hasLoneSurrogate(s: String): Boolean {
        var i = 0
        while (i < s.length) {
            val c = s[i]
            if (c.isHighSurrogate()) {
                if (i + 1 >= s.length || !s[i + 1].isLowSurrogate()) return true
                i++
            } else if (c.isLowSurrogate()) {
                return true
            }
            i++
        }
        return false
    }

    private fun p4Refusal(id: String?): String? =
        when {
            id == null -> "must be a string, not null"
            hasLoneSurrogate(id) -> "is not valid UTF-8"
            id.toByteArray(Charsets.UTF_8).size > SESSION_ID_MAX_BYTES ->
                "is over the $SESSION_ID_MAX_BYTES-byte cap"
            UUID_SHAPE.matches(id) ->
                if (CANONICAL_V4_OR_V7.matches(id)) {
                    null
                } else {
                    "a UUID-form id must be a canonical lowercase UUID of version 4 or 7"
                }
            !TOKEN.matches(id) -> "uses characters outside [A-Za-z0-9_-]"
            id.length < SESSION_ID_TOKEN_MIN_LEN ->
                "a token id must be at least $SESSION_ID_TOKEN_MIN_LEN characters"
            else -> null
        }

    /**
     * The RFC 9562 UUIDv7 for [unixMs] with [rand] (10 bytes) as its random bits' source. Exported
     * for the conformance vectors; callers want [newSessionId].
     *
     * @throws IllegalArgumentException if [unixMs] is outside the 48-bit range or [rand] is not 10
     *   bytes
     */
    @JvmStatic
    fun uuid7From(unixMs: Long, rand: ByteArray): String {
        require(unixMs in 0..MAX_UNIX_MS) {
            "the clock is outside the UUIDv7 48-bit millisecond range"
        }
        require(rand.size == 10) { "rand must be 10 bytes" }
        val b = ByteArray(16)
        var ms = unixMs
        for (i in 5 downTo 0) {
            b[i] = ms.toByte()
            ms = ms ushr 8
        }
        rand.copyInto(b, 6)
        b[6] = (0x70 or (b[6].toInt() and 0x0f)).toByte() // version 7
        b[8] = (0x80 or (b[8].toInt() and 0x3f)).toByte() // variant 10
        val h = StringBuilder(36)
        for (i in 0 until 16) {
            if (i == 4 || i == 6 || i == 8 || i == 10) h.append('-')
            h.append(Character.forDigit((b[i].toInt() shr 4) and 0xf, 16))
            h.append(Character.forDigit(b[i].toInt() and 0xf, 16))
        }
        return h.toString()
    }

    /**
     * Mint a session id: a UUIDv7 of the current Unix time in milliseconds and 74 random bits from
     * a [SecureRandom], in canonical lowercase form.
     */
    @JvmStatic
    fun newSessionId(): String {
        val rand = ByteArray(10)
        RNG.nextBytes(rand)
        return uuid7From(System.currentTimeMillis(), rand)
    }

    /**
     * Return [sessionId] unchanged if it is a canonical lowercase UUIDv7.
     *
     * @throws InvalidSessionIdException otherwise
     */
    @JvmStatic
    fun validateSessionId(sessionId: String?): String {
        v7Refusal(sessionId)?.let { throw InvalidSessionIdException(it) }
        return sessionId!!
    }

    /** `true` iff [sessionId] is a canonical lowercase UUIDv7. */
    @JvmStatic fun isValidSessionId(sessionId: String?): Boolean = v7Refusal(sessionId) == null

    /** The Unix-millisecond time embedded in a UUIDv7 session id (its first 48 bits). */
    @JvmStatic
    fun sessionIdUnixMs(sessionId: String): Long {
        validateSessionId(sessionId)
        return (sessionId.substring(0, 8) + sessionId.substring(9, 13)).toLong(16)
    }

    /** `true` iff [flowId] is in the runtime's reserved leading-`_` space. */
    @JvmStatic fun isReservedFlowId(flowId: String?): Boolean = flowId?.startsWith("_") == true

    /**
     * Return [flowId] unchanged if a caller may name it. Caller-supplied values only.
     *
     * @throws InvalidFlowIdException otherwise
     */
    @JvmStatic
    fun validateFlowId(flowId: String?): String {
        if (flowId == null || !ID_GRAMMAR.matches(flowId)) {
            throw InvalidFlowIdException("must match ^[A-Za-z0-9_-]{1,128}$")
        }
        if (isReservedFlowId(flowId)) {
            throw InvalidFlowIdException("the leading-'_' flow id space is reserved for the runtime")
        }
        return flowId
    }

    private fun checkTenant(tenant: String?) {
        if (tenant == null || !ID_GRAMMAR.matches(tenant)) {
            throw InvalidDecisionIdException("tenant must match ^[A-Za-z0-9_-]{1,128}$")
        }
    }

    /**
     * Build the v1 decision id `dec:{tenant}:{sessionId}` the runtime writes until SB-F3. The
     * session half is checked by the pre-Stage-B P4 rule. There is no v2 builder: the runtime mints
     * v2 ids itself.
     */
    @JvmStatic
    fun decisionIdForSession(tenant: String, sessionId: String): String {
        checkTenant(tenant)
        p4Refusal(sessionId)?.let { throw InvalidDecisionIdException("session half: $it") }
        return "$DECISION_ID_PREFIX$tenant:$sessionId"
    }

    /**
     * Parse a decision id of either form.
     *
     * @throws InvalidDecisionIdException for anything that is neither a valid v1 nor a valid v2 id
     */
    @JvmStatic
    fun parseDecisionId(decisionId: String?): DecisionId {
        if (decisionId == null || !decisionId.startsWith(DECISION_ID_PREFIX)) {
            throw InvalidDecisionIdException("must start with 'dec:'")
        }
        val parts = decisionId.split(":")
        if (parts.size == 5) return parseV2(parts)
        if (parts.size != 3) {
            throw InvalidDecisionIdException(
                "must be dec:{tenant}:{session} or dec:{tenant}:{flow_id}:{l|s<version>}:{uuidv7}"
            )
        }
        checkTenant(parts[1])
        p4Refusal(parts[2])?.let { throw InvalidDecisionIdException("session half: $it") }
        return DecisionId(1, parts[1], null, null, 0, parts[2])
    }

    private fun parseV2(parts: List<String>): DecisionId {
        val (_, tenant, flowId, placement, sessionId) = parts
        checkTenant(tenant)
        val env: String
        val version: Long
        if (placement == "l") {
            env = "live"
            version = 0
        } else {
            val digits = PLACEMENT_SANDBOX.matchEntire(placement)?.groupValues?.get(1)
            val v = if (digits != null && digits.length <= 10) digits.toLong() else -1
            if (v < 1 || v > 0xFFFF_FFFFL) {
                throw InvalidDecisionIdException(
                    "placement must be l or s<version> (1..=4294967295, no leading zero)"
                )
            }
            env = "sandbox"
            version = v
        }
        v7Refusal(sessionId)?.let { throw InvalidDecisionIdException("session part: $it") }
        if (!ID_GRAMMAR.matches(flowId)) {
            throw InvalidDecisionIdException("flow id must match ^[A-Za-z0-9_-]{1,128}$")
        }
        if (isReservedFlowId(flowId) && !(flowId == DEFAULT_FLOW_ID && env == "live")) {
            throw InvalidDecisionIdException(
                "flow id is reserved for the runtime (only _default, only on l)"
            )
        }
        // Checked last, in the runtime's order (seam-types ids.rs). Every part is ASCII by its grammar.
        if (tenant.length + flowId.length + placement.length > DECISION_ID_V2_PARTS_MAX) {
            throw InvalidDecisionIdException(
                "$DECISION_ID_TOO_LONG: tenant, flow id and placement are over $DECISION_ID_V2_PARTS_MAX " +
                    "bytes together (the id would pass $DECISION_ID_V2_MAX)"
            )
        }
        return DecisionId(2, tenant, flowId, env, version, sessionId)
    }
}
