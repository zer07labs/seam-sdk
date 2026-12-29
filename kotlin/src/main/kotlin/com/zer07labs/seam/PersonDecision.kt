package com.zer07labs.seam

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.CharBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.security.MessageDigest
import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner

/**
 * `seam-person-decision-v1`: a person's signed decision on a routed case, and the reader rule for a record
 * sealed `person_decided` (Gate seal kind 6; person-decision-runtime T2/T3).
 *
 * Spec (seam-runtime, frozen): `docs/specs/person-decision.v1.md`. Vectors:
 * `conformance/person_decision_v1_vector.json` (the byte constructions, both signature algorithms and the
 * offline window) and `conformance/v7/person_decision_records.json` (runtime-minted records). An independent
 * reading, sharing no code with the runtime:
 *
 * ```text
 * F(x)    = u32_LE(len(x)) ‖ x
 * content = SHA-256( F("seam-person-decision-v1") ‖ F(tenant) ‖ F(namespace) ‖ F(decision_id)
 *                  ‖ case_digest[32] ‖ F(action) )
 * signed  = F("seam-person-decision-v1") ‖ F(issuer) ‖ F(audience) ‖ F(voter_aid) ‖ F(participant)
 *         ‖ content[32] ‖ be64(issued_at_ms) ‖ be64(expires_at_ms) ‖ F(reason)
 * ```
 *
 * The signature is exactly 64 bytes, by the algorithm the voter AID pins: Ed25519 (strict) for
 * `aid:pubkey:[ed25519:]<b64url 32 B>`, or P-256 ES256 (one SHA-256 of `signed`, raw `R ‖ S`, low-S only) for
 * `aid:pubkey:p256:<b64url 33-byte compressed point>`. Twin of Python `seam_sdk._person_decision`.
 */
object PersonDecision {
    /** The explanation kind word of a person's decision (`ExplanationKind` 6). */
    const val KIND = "person_decision"

    /** The domain tag, framed first in both `content` and `signed` (FROZEN: a change is a `-v2` tag). */
    const val DOMAIN = "seam-person-decision-v1"

    /** How far ahead of acceptance a decision may be issued (the voter PoP skew, 60 s). */
    const val SKEW_MS: Long = 60L * 1000

    /** The runtime's admission default for `expires - issued`. Admission only: no reader applies it. */
    const val MAX_LIFETIME_MS_DEFAULT: Long = 15L * 60 * 1000

    /** Every person decision signature is exactly 64 bytes (Ed25519 `R‖S`, or P-256 raw `R‖S`). */
    const val SIGNATURE_LEN = 64

    private const val P256_PREFIX = "aid:pubkey:p256:"
    private val ED25519_PREFIXES = listOf("aid:pubkey:ed25519:", "aid:pubkey:")
    private val P256 = CustomNamedCurves.getByName("secp256r1")
    private val P256_DOMAIN = ECDomainParameters(P256.curve, P256.g, P256.n, P256.h)

    /** The P-256 group order, for the explicit low-S rule. */
    val P256_N: BigInteger = P256.n
    private val HALF_N: BigInteger = P256_N.shiftRight(1)

    private fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)

    private fun ByteArrayOutputStream.frame(x: ByteArray) {
        writeBytes(ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(x.size).array())
        writeBytes(x)
    }

    /**
     * The strict UTF-8 of a framed field. `toByteArray(UTF_8)` would turn a lone surrogate into `'?'`, so
     * `"a\uD800b"` would frame as `"a?b"` and verify against a signature or a content digest over that other
     * string; a string with no UTF-8 form refuses instead (`IllegalArgumentException`; Python raises
     * `UnicodeEncodeError`, and a Rust `String` cannot hold one).
     */
    internal fun utf8(s: String): ByteArray {
        val b = try {
            Charsets.UTF_8.newEncoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .encode(CharBuffer.wrap(s))
        } catch (e: CharacterCodingException) {
            throw IllegalArgumentException("not well-formed UTF-16 (a lone surrogate): it has no UTF-8 form", e)
        }
        return ByteArray(b.remaining()).also { b.get(it) }
    }

    /** `sha256:<64 lowercase hex>` (an answer's `inputs_hash`) as its 32 raw bytes. */
    fun caseDigestBytes(caseDigest: String): ByteArray {
        val hx = if (caseDigest.startsWith("sha256:")) caseDigest.substring(7) else ""
        require(hx.length == 64 && hx.all { it in '0'..'9' || it in 'a'..'f' }) {
            "case_digest must be 'sha256:<64 lowercase hex>' or 32 raw bytes"
        }
        return ByteArray(32) { hx.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    }

    /**
     * `content` (32 raw bytes): what the person decided. [caseDigest] is the answer's `inputs_hash` as 32 raw
     * bytes; it is hashed raw, never framed. A string that is not well-formed UTF-16 (a lone surrogate) has no
     * UTF-8 form and throws `IllegalArgumentException`.
     */
    fun content(tenant: String, namespace: String, decisionId: String, caseDigest: ByteArray, action: String): ByteArray {
        require(caseDigest.size == 32) { "case_digest must be 32 bytes, got ${caseDigest.size}" }
        val out = ByteArrayOutputStream()
        out.frame(utf8(DOMAIN))
        out.frame(utf8(tenant))
        out.frame(utf8(namespace))
        out.frame(utf8(decisionId))
        out.writeBytes(caseDigest)
        out.frame(utf8(action))
        return sha256(out.toByteArray())
    }

    /** [content] with [caseDigest] as `sha256:<64 lowercase hex>`. */
    fun content(tenant: String, namespace: String, decisionId: String, caseDigest: String, action: String): ByteArray =
        content(tenant, namespace, decisionId, caseDigestBytes(caseDigest), action)

    /**
     * `signed`: the exact bytes the person's key signs. [content] is [PersonDecision.content] (32 raw bytes,
     * never framed); the times are unsigned `be64`. A string that is not well-formed UTF-16 (a lone surrogate)
     * has no UTF-8 form and throws `IllegalArgumentException`.
     */
    fun signed(
        issuer: String,
        audience: String,
        voterAid: String,
        participant: String,
        content: ByteArray,
        issuedAtMs: ULong,
        expiresAtMs: ULong,
        reason: String = "",
    ): ByteArray {
        require(content.size == 32) { "content must be 32 bytes, got ${content.size}" }
        val out = ByteArrayOutputStream()
        out.frame(utf8(DOMAIN))
        out.frame(utf8(issuer))
        out.frame(utf8(audience))
        out.frame(utf8(voterAid))
        out.frame(utf8(participant))
        out.writeBytes(content)
        out.writeBytes(ByteBuffer.allocate(8).putLong(issuedAtMs.toLong()).array())
        out.writeBytes(ByteBuffer.allocate(8).putLong(expiresAtMs.toLong()).array())
        out.frame(utf8(reason))
        return out.toByteArray()
    }

    private fun p256PublicKey(aid: String): ECPublicKeyParameters? {
        val raw = SeamCrypto.b64urlDecodeStrict(aid.substring(P256_PREFIX.length)) ?: return null
        if (raw.size != 33 || (raw[0].toInt() != 2 && raw[0].toInt() != 3)) return null
        return try {
            // decodePoint decompresses by the parity byte and refuses an x with no point on the curve.
            val q = P256.curve.decodePoint(raw)
            if (q.isInfinity || !q.isValid) null else ECPublicKeyParameters(q, P256_DOMAIN)
        } catch (e: IllegalArgumentException) {
            null
        }
    }

    /**
     * Whether [signature] is [voterAid]'s over [signed], by the algorithm the AID pins: exactly 64 bytes;
     * Ed25519 strict (a non-canonical `S` or a small-order key or `R` refuses), or P-256 ES256 over one
     * SHA-256 of [signed], raw `R ‖ S`, with `0 < R < n` and `0 < S <= n/2` (a high-S twin refuses). An AID of
     * any other form, or one that does not decode, is `false`. Never throws.
     */
    fun signatureOk(voterAid: String, signed: ByteArray, signature: ByteArray): Boolean =
        try {
            when {
                signature.size != SIGNATURE_LEN -> false
                voterAid.startsWith(P256_PREFIX) -> {
                    val pk = p256PublicKey(voterAid)
                    val r = BigInteger(1, signature.copyOfRange(0, 32))
                    val s = BigInteger(1, signature.copyOfRange(32, 64))
                    if (pk == null || r.signum() <= 0 || r >= P256_N || s.signum() <= 0 || s > HALF_N) {
                        false
                    } else {
                        val v = ECDSASigner()
                        v.init(false, pk)
                        v.verifySignature(sha256(signed), r, s)
                    }
                }
                else -> {
                    val prefix = ED25519_PREFIXES.firstOrNull { voterAid.startsWith(it) }
                    val rest = prefix?.let { voterAid.substring(it.length) }
                    if (rest == null || ':' in rest) {
                        false
                    } else {
                        val pub = SeamCrypto.b64urlDecodeStrict(rest)
                        pub != null && SeamCrypto.ed25519VerifyStrict(pub, signed, signature)
                    }
                }
            }
        } catch (e: RuntimeException) {
            false
        }

    /**
     * The frozen offline rule every reader applies: `issued <= expires`, `issued <= accepted + 60 s` (in u64,
     * saturating) and `accepted <= expires`. There is no maximum lifetime offline.
     */
    fun offlineWindowHolds(issuedAtMs: ULong, expiresAtMs: ULong, acceptedAtMs: ULong): Boolean {
        val skew = SKEW_MS.toULong()
        val bound = if (acceptedAtMs > ULong.MAX_VALUE - skew) ULong.MAX_VALUE else acceptedAtMs + skew
        return issuedAtMs <= expiresAtMs && issuedAtMs <= bound && acceptedAtMs <= expiresAtMs
    }

    // ── the reader rule ──────────────────────────────────────────────────────────────────────────────────

    /**
     * person-decision.v1's reader rule over a record (seam-runtime `person_reader::check_person_route`, same
     * rules, same order). Returns `"person_decided"` for a valid kind 6, `"person_decided_in_outage"` for a valid
     * kind 7 (the same rule, over the body's own case digest), `null` for any other record; throws
     * [PersonRouteRefusal] naming the first rule broken.
     *
     * [gate] is the record's Gate seal body (`null` for an ungated record). [action] / [explanation] are the
     * sealed commitment's. [decisionId] is the decision id the record is BOUND to (a verified TCT's `jti`
     * names it), never `Commitment.id`; `null` when there is none, and then every kind 6 or 7 is
     * `seal_person_decided_unchecked`.
     *
     * SDK addition: with [namespace] (the caller's expected namespace), the entry's record must name it, else
     * `person_decision_content_mismatch`: a record header carries no namespace, so only the caller can bind it.
     *
     * This is the rule only: the entry's signature and offline window are the voter check's
     * ([SeamCrypto.verifyCommitmentVoters] with `personReader = true`); run both.
     */
    fun checkPersonRoute(
        gate: GateSealBody?,
        action: String,
        explanation: List<ExplanationEntry>,
        decisionId: String?,
        namespace: String? = null,
    ): String? {
        val entries = explanation.filter { it.kind == KIND }
        val kind = gate?.sealKind
        if (gate == null || !gate.personSealed) {
            if (entries.isNotEmpty()) throw PersonRouteRefusal("person_decision_without_route")
            // An answered `answer` seal over a route. A block this reader cannot read is left to the readers
            // that already bind it (the TCT binds its bytes).
            if (gate != null && kind == "answer") {
                val f = GateBlockV3.answerFactsOf(gate)
                if (f != null && f.instruction == "escalate") throw PersonRouteRefusal("seal_answer_on_escalate")
            }
            return null
        }
        val bound = try {
            decisionId?.let { SeamIds.parseDecisionId(it) }
        } catch (e: SeamIds.InvalidDecisionIdException) {
            null
        }
        if (bound == null || bound.form != 2) throw PersonRouteRefusal("seal_person_decided_unchecked")
        val decisionText = bound.toString()
        val caseDigest = if (gate.v4 != null) {
            if (action.isEmpty()) throw PersonRouteRefusal("seal_empty_action")
            gate.v4.caseDigest
        } else {
            val facts = GateBlockV3.answerFactsOf(gate) ?: throw PersonRouteRefusal("seal_person_decided_unchecked")
            try {
                GateBlockV3.checkSealKind("person_decided", decisionText, gate.unitRef, action, facts)
            } catch (e: CommitmentRefusal) {
                throw PersonRouteRefusal(e.rule)
            }
            facts.inputsHash
        }
        if (entries.isEmpty()) throw PersonRouteRefusal("route_without_person")
        if (entries.size > 1) throw PersonRouteRefusal("person_decisions_too_many")
        val e = entries[0]
        val r = e.voterVerification ?: throw PersonRouteRefusal("person_decision_malformed")
        if (e.value != action || e.proposalId.isNotEmpty() || e.confidence != null || e.rationaleRef != null) {
            throw PersonRouteRefusal("person_decision_malformed")
        }
        // A field with no UTF-8 form (a lone surrogate) has no content to match.
        val content = try {
            content(r.tenant, r.namespace, decisionText, caseDigest, action)
        } catch (e: IllegalArgumentException) {
            throw PersonRouteRefusal("person_decision_content_mismatch")
        }
        // The session fields are outside the person's signature: the record's session must be the bound
        // decision's, whatever voter check the caller runs.
        if (r.tenant != bound.tenant ||
            r.sessionId != bound.sessionId ||
            !MessageDigest.isEqual(r.contentDigest, content) ||
            (namespace != null && r.namespace != namespace)
        ) {
            throw PersonRouteRefusal("person_decision_content_mismatch")
        }
        return kind
    }

    /** [checkPersonRoute] over the exact Gate seal body bytes (strictly decoded first). */
    fun checkPersonRoute(
        gateBody: ByteArray,
        action: String,
        explanation: List<ExplanationEntry>,
        decisionId: String?,
        namespace: String? = null,
    ): String? = checkPersonRoute(
        GateBlockV3.decodeGateSealBody(gateBody), action, explanation, decisionId, namespace,
    )

    /** [checkPersonRoute] over a commitment's `action` and `explanation` (an absent explanation is empty). */
    fun checkPersonRoute(
        gate: GateSealBody?,
        commitment: Commitment,
        decisionId: String?,
        namespace: String? = null,
    ): String? = checkPersonRoute(gate, commitment.action, commitment.explanation.orEmpty(), decisionId, namespace)
}

/**
 * A record that breaks person-decision.v1's reader rule. [rule] is the spec's rule name:
 * `seal_person_decided_unchecked`, a [GateBlockV3.checkSealKind] rule, `route_without_person`,
 * `person_decisions_too_many`, `person_decision_without_route`, `person_decision_malformed` or
 * `person_decision_content_mismatch`.
 */
class PersonRouteRefusal(rule: String) : CommitmentRefusal(rule)
