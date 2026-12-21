package com.zer07labs.seam

import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException

/**
 * Checks a served commitment proof offline: the JSON the runtime returns for one sealed commitment, against a
 * pinned issuer. Same checks, order and rule names as Python's `verify_commitment_proof` and `seam-verify`.
 */
object CommitmentProof {
    private const val HEX = "0123456789abcdef"
    private val INTEGER = Regex("0|[1-9][0-9]*")

    /**
     * Verify [proof], the proof as JSON text: `{"issuer_aid", "commitment": {...}}` or the commitment object
     * itself. The token is checked first ([SeamCrypto.verifyTct]), then the digest is recomputed under the one
     * version its statement names (v5, v6 or v7), then the voter records, the seal kind, the person route and
     * the selection.
     *
     * [decisionId] is the decision the caller asked about; the signed token must name it
     * (`record_v7_decision_binding` otherwise). Without one, a `person_decided` record is refused, because its
     * signature is about one decision. [namespace], when given, must be the one the person signed for.
     *
     * An absent or `null` `explanation` is the empty explanation: the published `explanation_digest` is never
     * trusted alone, so a proof whose entries were removed is refused.
     *
     * Throws [CommitmentProofRefused] naming the rule, and nothing else, whatever the input.
     */
    @JvmStatic
    @JvmOverloads
    fun verifyCommitmentProof(
        issuerAid: String,
        proof: String,
        decisionId: String? = null,
        namespace: String? = null,
        nowS: Long = System.currentTimeMillis() / 1000,
    ): CommitmentProofReport =
        try {
            verify(issuerAid, proof, decisionId, namespace, nowS)
        } catch (e: CommitmentProofRefused) {
            throw e
        } catch (e: CommitmentRefusal) {
            throw CommitmentProofRefused(e.rule)
        } catch (e: RuntimeException) {
            throw malformed()
        } catch (e: StackOverflowError) {
            throw malformed() // nested too deep to read
        }

    private fun verify(
        issuerAid: String,
        proof: String,
        decisionId: String?,
        namespace: String?,
        nowS: Long,
    ): CommitmentProofReport {
        // A repeated member could be read one way here and another way elsewhere.
        if (SeamCrypto.hasDuplicateKey(proof)) throw malformed()
        val outer = JsonParser.parseString(proof) as? JsonObject ?: throw malformed()
        val root = outer["commitment"] as? JsonObject
        if (root != null) {
            val named = outer.given("issuer_aid")
            if (named != null && (!named.isString() || named.asString != issuerAid)) {
                throw CommitmentProofRefused("issuer_mismatch")
            }
        }
        val served = root ?: outer
        val plain = fieldsOf(served)
        val token = signedArtifactOf(served)
        val entries = plain.explanation.orEmpty()
        orRefuse("explanation_digest_mismatch") {
            SeamCrypto.requireEntriesUtf8(entries)
            SeamCrypto.commitmentExplanationDigest(plain)
        }
        val tct = SeamCrypto.tctEnvelope(issuerAid, token, nowS)
        lateinit var c: Commitment
        val expected = orRefuse("commitment_unreadable") {
            c = plain.copy(selection = selectionOf(served))
            SeamCrypto.requireFieldsUtf8(c)
            SeamCrypto.recomputeCommitmentDigest(tct.version, c, personReader = true)
        }
        if (tct.digest != expected) throw CommitmentProofRefused("commitment_digest_mismatch")
        if (decisionId != null && !namesDecision(decisionId, tct)) {
            throw CommitmentProofRefused("record_v7_decision_binding")
        }
        val content = SeamCrypto.checkContent(tct.version, c, issuerAid, decisionId, namespace = namespace)
        val person = if (content.route == "person_decided") entries.first { it.kind == PersonDecision.KIND } else null
        return CommitmentProofReport(
            verified = true,
            decisionId = decisionId,
            route = content.route,
            digestVersion = tct.version.name.lowercase(),
            sealKind = content.gate?.sealKind,
            votersVerified = entries.count { it.voterVerification != null },
            participant = person?.participant,
            personAction = person?.value,
        )
    }

    /** [body], with any refusal that names no rule of its own reported as [rule]. */
    private inline fun <T> orRefuse(rule: String, body: () -> T): T =
        try {
            body()
        } catch (e: CommitmentRefusal) {
            throw e
        } catch (e: RuntimeException) {
            throw CommitmentProofRefused(rule)
        }

    /** The `jti` is derived from the decision id and the seal millisecond, which is one of the `iat` second. */
    private fun namesDecision(decisionId: String, tct: SeamCrypto.TctEnvelope): Boolean {
        try {
            PersonDecision.utf8(decisionId)
        } catch (e: IllegalArgumentException) {
            return false
        }
        val base = tct.iat * 1000 // the envelope check keeps this inside a Long
        return (0L..999L).any { k ->
            val ms = base + k
            ms >= 0 && SeamCrypto.tctJti(decisionId, ms) == tct.jti
        }
    }

    /** The served commitment as [Commitment]. Every member is type-checked (`proof_malformed`). */
    internal fun commitmentOf(c: JsonObject): Commitment = fieldsOf(c).copy(selection = selectionOf(c))

    /** [commitmentOf] without the selection block, whose content is read only when the digest is recomputed. */
    private fun fieldsOf(c: JsonObject): Commitment {
        val selection = c.given("selection")
        if (selection != null && selection.isJsonPrimitive && !selection.isString()) throw malformed()
        return Commitment(
            id = c.requiredText("id"),
            action = c.requiredText("action"),
            authority = c.requiredText("authority"),
            supersedes = c.optionalText("supersedes"),
            authMethod = c.requiredText("auth_method"),
            trustBasis = c.requiredText("trust_basis"),
            committer = c.text("committer"),
            explanation = c.given("explanation")?.let { array(it).map(::entryOf) } ?: emptyList(),
            explanationDigest = c.bytes("explanation_digest")?.takeIf { it.isNotEmpty() },
            governingDocSha256 = c.bytes("governing_doc_sha256"),
            gateBody = c.bytes("gate"),
            env = c.optionalText("env"),
            gateV2 = c.bytes("gate_v2"),
        )
    }

    /** The token text: a string, or the array of its UTF-8 bytes. */
    internal fun signedArtifactOf(c: JsonObject): String {
        val v = c.given("signed_artifact")
        val text = when {
            v == null -> ""
            v.isString() -> v.asString
            else -> try {
                Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(byteArray(array(v)))).toString()
            } catch (e: CharacterCodingException) {
                throw CommitmentProofRefused("tct_not_compact_jws")
            }
        }
        if (text.isEmpty()) throw CommitmentProofRefused("signed_artifact_missing")
        return text
    }

    private fun entryOf(e: JsonElement): ExplanationEntry {
        val o = e as? JsonObject ?: throw malformed()
        val confidence = o.given("confidence")
        if (confidence != null && !(confidence.isJsonPrimitive && confidence.asJsonPrimitive.isNumber)) throw malformed()
        return ExplanationEntry(
            kind = word(o.requiredText("kind"), "EXPLANATION_KIND_"),
            participant = o.text("participant"),
            proposalId = o.text("proposal_id"),
            value = o.text("value"),
            reason = o.text("reason"),
            confidence = confidence?.asDouble,
            rationaleRef = o.optionalText("rationale_ref"),
            voterVerification = o.given("voter_verification")?.let(::voterRecordOf),
        )
    }

    private fun voterRecordOf(e: JsonElement): VoterVerification {
        val o = e as? JsonObject ?: throw malformed()
        return VoterVerification(
            method = word(o.requiredText("method"), "VOTER_VERIFICATION_"),
            principal = o.text("principal"),
            contentDigest = o.bytes("content_digest") ?: ByteArray(0),
            issuedAtMs = o.u64("issued_at_ms"),
            expiresAtMs = o.u64("expires_at_ms"),
            signature = o.bytes("signature") ?: ByteArray(0),
            signerCertificate = o.bytes("signer_certificate") ?: ByteArray(0),
            tenant = o.text("tenant"),
            namespace = o.text("namespace"),
            sessionId = o.text("session_id"),
            openedAtMillis = o.u64("opened_at_millis"),
            issuer = o.text("issuer"),
            audience = o.text("audience"),
            acceptedAtMs = o.u64("accepted_at_ms"),
        )
    }

    private fun selectionOf(c: JsonObject): SelectionBlock? {
        val v = c.given("selection") ?: return null
        val o = v as? JsonObject ?: throw malformedSelection()
        fun u32(from: JsonObject, key: String): UInt =
            from.given(key)?.let { integerLiteral(it).toUIntOrNull() } ?: throw malformedSelection()
        fun texts(key: String): List<String> =
            o.given(key)?.let(::array)?.toList().orEmpty().map { if (it.isString()) it.asString else throw malformedSelection() }
        fun objects(key: String): List<JsonObject> =
            o.given(key)?.let(::array)?.toList().orEmpty().map { it as? JsonObject ?: throw malformedSelection() }
        return orUnreadable {
            SelectionBlock(
                rule = o.requiredText("rule"),
                ruleVersion = u32(o, "rule_version"),
                defaultWeight = u32(o, "default_weight"),
                weights = objects("weights").map { SelectionWeight(it.requiredText("participant"), u32(it, "weight")) },
                tie = o.requiredText("tie"),
                abstention = o.requiredText("abstention"),
                minBallots = u32(o, "min_ballots"),
                policyVersion = o.requiredText("policy_version"),
                rulesDigest = o.bytes("rules_digest")?.takeIf { it.size == 32 } ?: throw malformedSelection(),
                participants = texts("participants"),
                onBehalfOf = texts("on_behalf_of"),
                context = objects("context").map { SelectionContext(it.requiredText("ctx_ref"), it.text("content_hash")) },
                winnerProposalId = o.requiredText("winner_proposal_id"),
            )
        }
    }

    /** A selection block that does not read is an unreadable commitment, not a malformed proof. */
    private inline fun <T> orUnreadable(body: () -> T): T =
        try {
            body()
        } catch (e: CommitmentProofRefused) {
            throw malformedSelection()
        }

    private fun malformedSelection() = CommitmentProofRefused("commitment_unreadable")

    private fun malformed() = CommitmentProofRefused("proof_malformed")

    // ── Typed reads of the JSON; anything of another type is malformed ─────────────────────────

    /** The member, or `null` when it is absent or JSON `null`. */
    private fun JsonObject.given(key: String): JsonElement? = this[key]?.takeUnless { it.isJsonNull }

    private fun JsonElement.isString(): Boolean = isJsonPrimitive && asJsonPrimitive.isString

    /** An absent or `null` member is `null`; a present one must be a string. */
    private fun JsonObject.optionalText(key: String): String? =
        given(key)?.let { if (it.isString()) it.asString else throw malformed() }

    /** An absent member is empty. */
    private fun JsonObject.text(key: String): String = optionalText(key) ?: ""

    private fun JsonObject.requiredText(key: String): String = optionalText(key) ?: throw malformed()

    private fun array(e: JsonElement): JsonArray = e as? JsonArray ?: throw malformed()

    /** The digits of a non-negative integer literal; `1.0`, `1e3` and `true` are not one. */
    private fun integerLiteral(e: JsonElement): String {
        if (!e.isJsonPrimitive || !e.asJsonPrimitive.isNumber || !INTEGER.matches(e.asString)) throw malformed()
        return e.asString
    }

    private fun JsonObject.u64(key: String): ULong =
        given(key)?.let { integerLiteral(it).toULongOrNull() ?: throw malformed() } ?: 0uL

    private fun byteArray(a: JsonArray): ByteArray =
        ByteArray(a.size()) { i ->
            integerLiteral(a[i]).toIntOrNull()?.takeIf { it <= 255 }?.toByte() ?: throw malformed()
        }

    /** Bytes as an array of 0..255 or as hex text; `null` when absent. */
    private fun JsonObject.bytes(key: String): ByteArray? {
        val v = given(key) ?: return null
        if (!v.isString()) return byteArray(array(v))
        val hex = v.asString.map { if (it in 'A'..'F') it.lowercaseChar() else it }
        if (hex.size % 2 != 0 || hex.any { it !in HEX }) throw malformed()
        return ByteArray(hex.size / 2) { (HEX.indexOf(hex[2 * it]) * 16 + HEX.indexOf(hex[2 * it + 1])).toByte() }
    }

    /** The word of a generated enum name (`EXPLANATION_KIND_VOTE` is `vote`); any other text is unchanged. */
    private fun word(v: String, prefix: String): String =
        if (v.startsWith(prefix)) v.removePrefix(prefix).lowercase() else v
}

/**
 * What a verified commitment proof says. [decisionId] is the id the caller asked about, now shown to be the
 * token's own, or `null` when none was given. [digestVersion] is `v5`, `v6` or `v7`. [sealKind] is the v7 Gate
 * seal kind, `null` under v5/v6 or when the Gate was unavailable. [votersVerified] counts the voter records
 * checked. [participant] and [personAction] are the person and their choice when [route] is `person_decided`.
 */
data class CommitmentProofReport(
    val verified: Boolean,
    val decisionId: String?,
    val route: String?,
    val digestVersion: String,
    val sealKind: String?,
    val votersVerified: Int,
    val participant: String?,
    val personAction: String?,
)

/** [CommitmentProof.verifyCommitmentProof] refused the proof; [rule] names why. */
class CommitmentProofRefused(rule: String) : CommitmentRefusal(rule)
