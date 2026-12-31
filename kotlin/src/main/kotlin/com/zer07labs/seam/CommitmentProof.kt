package com.zer07labs.seam

import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.util.Base64

/**
 * Checks a served commitment proof offline: the JSON the runtime returns for one sealed commitment, against a
 * pinned issuer. Same checks, order and rule names as Python's `verify_commitment_proof` and `seam-verify`.
 */
object CommitmentProof {
    internal val INTEGER = Regex("0|[1-9][0-9]*")

    /**
     * Verify [proof], the proof as JSON text: `{"issuer_aid", "commitment": {...}}` or the commitment object
     * itself. The token is checked first ([SeamCrypto.verifyTct]), then the digest is recomputed under the one
     * version its statement names (v5, v6, v7 or v8), then the voter records, the seal kind, the person route and
     * the selection.
     *
     * [decisionId] is the decision the caller asked about; the signed token must name it
     * (`record_v7_decision_binding` otherwise). Without one, a `person_decided` record is refused, because its
     * signature is about one decision. [namespace], when given, must be the one the person signed for.
     *
     * With a decision id, a v7 or v8 record's `env` must be the one the id's placement names
     * (`env_not_the_placements`).
     *
     * A v8 record may have `items` and a `requester`. Their digests are sealed; the bodies are there only when the
     * server shows them, and [CommitmentProofReport.answer] is true only when no content is left unshown. An item
     * this reader must know and does not is `unknown_item`: a newer SDK is needed to read the record.
     *
     * The text is read strictly: a repeated member name, a number past a double, a lone surrogate or nesting
     * past 127 levels is `proof_malformed`. `explanation_digest` is required (`explanation_digest_missing`). An
     * absent or `null` `explanation` is the empty explanation: the published digest is never trusted alone, so
     * a proof whose entries were removed is refused.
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
            checkProof(issuerAid, proof, decisionId, namespace, { SeamCrypto.tctEnvelope(issuerAid, it, nowS) }) { tct ->
                if (decisionId != null) sealedAtMs(decisionId, tct)
            }
        } catch (e: CommitmentProofRefused) {
            throw e
        } catch (e: CommitmentRefusal) {
            throw CommitmentProofRefused(e.rule)
        } catch (e: RuntimeException) {
            throw malformed()
        } catch (e: StackOverflowError) {
            throw malformed()
        }

    /**
     * [verifyCommitmentProof] with its two steps about the token as arguments: [readToken] checks and reads it,
     * [bind] ties it to the decision. The conformance tokens can pass neither, so only tests pass others.
     */
    internal fun checkProof(
        issuerAid: String,
        proof: String,
        decisionId: String?,
        namespace: String?,
        readToken: (String) -> SeamCrypto.TctEnvelope,
        bind: (SeamCrypto.TctEnvelope) -> Unit,
    ): CommitmentProofReport {
        if (!SeamCrypto.isStrictJson(proof)) throw malformed()
        val outer = JsonParser.parseString(proof) as? JsonObject ?: throw malformed()
        // A single-record export, which this reader does not read.
        if (outer.has("record_export")) throw CommitmentProofRefused("record_export")
        val root = outer["commitment"] as? JsonObject
        if (root != null) {
            val named = outer.given("issuer_aid")
            if (named != null && (!named.isString() || named.asString != issuerAid)) {
                throw CommitmentProofRefused("issuer_mismatch")
            }
        }
        val served = root ?: outer
        val plain = fieldsOf(served)
        val c = plain.copy(selection = selectionOf(served))
        val token = signedArtifactOf(served)
        val entries = c.explanation.orEmpty()
        orRefuse("explanation_digest_mismatch") { SeamCrypto.commitmentExplanationDigest(c) }
        val tct = readToken(token)
        val expected = orRefuse("commitment_unreadable") {
            // The record's own rules come first, then its selection block, which field 9 is computed from.
            val unselected = SeamCrypto.recomputeCommitmentDigest(tct.version, plain, personReader = true)
            if (c.selection == null) {
                unselected
            } else {
                SeamCrypto.recomputeCommitmentDigest(tct.version, c, personReader = true)
            }
        }
        if (tct.digest != expected) throw CommitmentProofRefused("commitment_digest_mismatch")
        bind(tct)
        val content = SeamCrypto.checkContent(tct.version, c, issuerAid, decisionId, namespace = namespace)
        val person = if (content.route != null) entries.first { it.kind == PersonDecision.KIND } else null
        return CommitmentProofReport(
            verified = true,
            decisionId = decisionId,
            route = content.route,
            digestVersion = tct.version.name.lowercase(),
            sealKind = content.gate?.sealKind,
            votersVerified = entries.count { it.voterVerification != null },
            participant = person?.participant,
            personAction = person?.value,
            contentState = c.items?.contentState ?: ContentState.COMPLETE,
            requesterNotShown = c.requester != null && c.requester.raw == null,
            decidedAmount = c.items?.raw?.let { SealedItems.decode(it).decidedAmount },
            outage = content.gate?.v4,
            contexts = c.selection?.context?.map { it.ctxRef },
            gateAnswer = GateBlockV3.answerWordOf(content.gate),
            statedBy = entries.map {
                if (it.voterVerification == null && it.kind in setOf("evaluation", "proposal")) "caller" else null
            },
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

    /**
     * The seal millisecond: the one of the `iat` second from which, with [decisionId], the token's `jti` is
     * derived. There is none when the token names another decision (`record_v7_decision_binding`).
     */
    internal fun sealedAtMs(decisionId: String, tct: SeamCrypto.TctEnvelope): Long {
        val refused = CommitmentProofRefused("record_v7_decision_binding")
        try {
            PersonDecision.utf8(decisionId)
        } catch (e: IllegalArgumentException) {
            throw refused
        }
        if (tct.iat !in 0..Long.MAX_VALUE / 1000) throw refused
        val base = tct.iat * 1000
        // The last second of a Long ends early: past it, base + k is negative.
        return (0L..999L).map { base + it }.firstOrNull { it >= 0 && SeamCrypto.tctJti(decisionId, it) == tct.jti }
            ?: throw refused
    }

    /** The served commitment as [Commitment]. Every member is type-checked (`proof_malformed`). */
    internal fun commitmentOf(c: JsonObject): Commitment = fieldsOf(c).copy(selection = selectionOf(c))

    /** [commitmentOf] without the selection block. */
    private fun fieldsOf(c: JsonObject): Commitment {
        val explanation = c.given("explanation")?.let(::array)
        val env = c.optionalText("env")
        // Required, and never trusted alone, or removed entries would go unseen.
        val published = c.bytes("explanation_digest")?.takeIf { it.isNotEmpty() }
            ?: throw CommitmentProofRefused("explanation_digest_missing")
        val (items, requester) = SealedObjects.read(c, SealedObjects.Form.REST)
        return Commitment(
            id = c.requiredText("id"),
            action = c.requiredText("action"),
            authority = c.requiredText("authority"),
            supersedes = c.optionalText("supersedes"),
            authMethod = c.requiredText("auth_method"),
            trustBasis = c.requiredText("trust_basis"),
            committer = c.text("committer"),
            explanation = explanation?.map(::entryOf).orEmpty(),
            explanationDigest = published,
            governingDocSha256 = c.bytes("governing_doc_sha256"),
            gateBody = c.gateBytes("gate"),
            env = env,
            gateV2 = c.gateBytes("gate_v2"),
            items = items,
            requester = requester,
        )
    }

    /** The token, from its UTF-8 bytes. */
    internal fun signedArtifactOf(c: JsonObject): String {
        val raw = c.bytes("signed_artifact") ?: ByteArray(0)
        val text = try {
            Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(raw)).toString()
        } catch (e: CharacterCodingException) {
            throw CommitmentProofRefused("tct_not_compact_jws")
        }
        if (text.isEmpty()) throw CommitmentProofRefused("signed_artifact_missing")
        return text
    }

    private fun entryOf(e: JsonElement): ExplanationEntry {
        val o = e as? JsonObject ?: throw malformed()
        val confidence = o.given("confidence")
        if (confidence != null && !confidence.isNumber()) throw malformed()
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

    /** The `selection` block, an object only; `null` when absent. */
    private fun selectionOf(c: JsonObject): SelectionBlock? {
        val v = c.given("selection") ?: return null
        val o = v as? JsonObject ?: throw malformed()
        fun texts(key: String): List<String> =
            o.given(key)?.let(::array)?.map { if (it.isString()) it.asString else throw malformed() }.orEmpty()
        fun objects(key: String): List<JsonObject> =
            o.given(key)?.let(::array)?.map { it as? JsonObject ?: throw malformed() }.orEmpty()
        return SelectionBlock(
            rule = o.text("rule"),
            ruleVersion = o.u32("rule_version"),
            defaultWeight = o.u32("default_weight"),
            weights = objects("weights").map { SelectionWeight(it.text("participant"), it.u32("weight")) },
            tie = o.text("tie"),
            abstention = o.text("abstention"),
            minBallots = o.u32("min_ballots"),
            policyVersion = o.text("policy_version"),
            rulesDigest = o.bytes("rules_digest")?.takeIf { it.size == 32 } ?: throw malformed(),
            participants = texts("participants"),
            onBehalfOf = texts("on_behalf_of"),
            context = objects("context").map { SelectionContext(it.text("ctx_ref"), it.text("content_hash")) },
            winnerProposalId = o.text("winner_proposal_id"),
            statementDigest = o.bytes("statement_digest"),
        )
    }

    private fun malformed() = CommitmentProofRefused("proof_malformed")

    // ── Typed reads of the JSON; anything of another type is malformed ─────────────────────────

    /** The member, or `null` when it is absent or JSON `null`. */
    private fun JsonObject.given(key: String): JsonElement? = this[key]?.takeUnless { it.isJsonNull }

    private fun JsonElement.isNumber(): Boolean = isJsonPrimitive && asJsonPrimitive.isNumber

    private fun JsonElement.isString(): Boolean = isJsonPrimitive && asJsonPrimitive.isString

    /** An absent or `null` member is `null`; a present one must be a string. */
    private fun JsonObject.optionalText(key: String): String? =
        given(key)?.let { if (it.isString()) it.asString else throw malformed() }

    /** An absent member is empty. */
    private fun JsonObject.text(key: String): String = optionalText(key) ?: ""

    private fun JsonObject.requiredText(key: String): String = optionalText(key) ?: throw malformed()

    private fun array(e: JsonElement): JsonArray = e as? JsonArray ?: throw malformed()

    /** Digits only: no sign, fraction, exponent or leading zero. */
    private fun digits(text: String): String = if (INTEGER.matches(text)) text else throw malformed()

    /** A JSON integer, or its decimal text as protobuf's JSON writes a 64-bit one. Absent is 0. */
    private fun JsonObject.u64(key: String): ULong {
        val e = given(key) ?: return 0uL
        if (!e.isString() && !e.isNumber()) throw malformed()
        return digits(e.asString).toULongOrNull() ?: throw malformed()
    }

    private fun JsonObject.u32(key: String): UInt =
        u64(key).let { if (it <= UInt.MAX_VALUE) it.toUInt() else throw malformed() }

    private fun byteArray(a: JsonArray): ByteArray =
        ByteArray(a.size()) { i ->
            val digits = if (a[i].isNumber()) digits(a[i].asString) else throw malformed()
            digits.toIntOrNull()?.takeIf { it <= 255 }?.toByte() ?: throw malformed()
        }

    /** Bytes as an array of integers or as padded standard base64; `null` when absent. */
    private fun JsonObject.bytes(key: String): ByteArray? {
        val v = given(key) ?: return null
        if (!v.isString()) return byteArray(array(v))
        val b = try {
            Base64.getDecoder().decode(v.asString)
        } catch (e: IllegalArgumentException) {
            throw malformed()
        }
        // Java's decoder also takes missing padding and stray trailing bits.
        return if (Base64.getEncoder().encodeToString(b) == v.asString) b else throw malformed()
    }

    /** A Gate body: lowercase hex, an array of integers, or an object whose `body` is bytes. */
    private fun JsonObject.gateBytes(key: String): ByteArray? {
        val v = given(key) ?: return null
        if (v is JsonObject) return v.bytes("body") ?: ByteArray(0)
        if (!v.isString()) return byteArray(array(v))
        return lowercaseHex(v.asString) ?: throw malformed()
    }

    internal fun lowercaseHex(hex: String): ByteArray? {
        if (hex.length % 2 != 0 || hex.any { it !in '0'..'9' && it !in 'a'..'f' }) return null
        return ByteArray(hex.length / 2) { hex.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
    }

    /** The word of a generated enum name (`EXPLANATION_KIND_VOTE` is `vote`); any other text is unchanged. */
    private fun word(v: String, prefix: String): String =
        if (v.startsWith(prefix)) v.removePrefix(prefix).lowercase() else v
}

/**
 * What a verified commitment proof says. [decisionId] is the id the caller asked about, now shown to be the
 * token's own, or `null` when none was given. [digestVersion] is `v5`, `v6`, `v7` or `v8`. [sealKind] is the Gate
 * seal kind of a v7 or v8 record, `null` under v5/v6, without a Gate block or when the Gate was unavailable. [votersVerified] counts the voter records
 * checked. [participant] and [personAction] are the person and their choice when there is a [route]:
 * `person_decided`, or `person_decided_in_outage` for a decision made while the model was out.
 *
 * [contentState] says whether the record has content this proof does not show; [requesterNotShown] whether it names a
 * requester this proof does not show. Read a record as an answer only when [answer] is true.
 *
 * [decidedAmount] is the amount the caller stated, from the items shown. [outage] is what the server states of an
 * outage of the model: its own statement, which nothing here proves. [contexts] are the names of the documents sent
 * with the decision ([RightsStamp.compare]), `null` for a decision without a selection, whose contexts only the seal
 * event covers.
 *
 * [gateAnswer] is `read` when the sealed answer was read, `not_read` when this SDK cannot read it (an older or
 * unknown answer: the seal kind was not checked against it), and `null` for a record without an answer.
 *
 * [statedBy] has one member per explanation entry, in order: `caller` for an evaluation or a proposal without a voter
 * record, which the caller stated, and `null` for every other entry.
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
    val contentState: ContentState,
    val requesterNotShown: Boolean,
    val decidedAmount: SealedItems.DecidedAmount?,
    val outage: GateBodyV4?,
    val contexts: List<String>?,
    val gateAnswer: String?,
    val statedBy: List<String?>,
) {
    /** The record verifies and nothing of its content is left unshown. */
    val answer: Boolean get() = verified && contentState == ContentState.COMPLETE
}

/** [CommitmentProof.verifyCommitmentProof] refused the proof; [rule] names why. */
class CommitmentProofRefused(rule: String) : CommitmentRefusal(rule)
