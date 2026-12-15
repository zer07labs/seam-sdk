package com.zer07labs.seam

import com.google.gson.GsonBuilder
import com.google.gson.ToNumberPolicy
import com.google.gson.reflect.TypeToken
import java.io.File
import java.math.BigDecimal
import java.math.BigInteger
import java.security.SecureRandom
import java.util.Base64
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.HMacDSAKCalculator
import org.bouncycastle.util.BigIntegers
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/** A conformance file with every JSON number kept exact (u64 times reach 2^64 - 1). */
internal fun loadExactVector(file: String): Map<String, Any?> =
    GsonBuilder().setObjectToNumberStrategy(ToNumberPolicy.BIG_DECIMAL).create()
        .fromJson(File("../conformance/$file").readText(), object : TypeToken<Map<String, Any?>>() {}.type)

internal fun u64(o: Any?): ULong = (o as BigDecimal).toBigIntegerExact().toString().toULong()

/**
 * person-decision.v1: every row of `conformance/person_decision_v1_vector.json` (seam-runtime's frozen vector).
 * Each case rebuilds `content` and `signed` byte for byte, then reads the offline verdict in the spec's order:
 * the signature first (`bad_signature`), then the offline window (`lifetime`). The admission default (a
 * 15-minute maximum lifetime) is the runtime's alone. Twin of Python `tests/test_person_decision_vector.py`.
 */
@Suppress("UNCHECKED_CAST")
class PersonDecisionVectorTest {
    private val vector = loadExactVector("person_decision_v1_vector.json")
    private val cases = vectorRows(vector, "cases")
    private fun named(n: String) = cases.named(n)
    private fun fields(c: Map<String, Any?>) = c["fields"] as Map<String, Any?>

    private fun built(f: Map<String, Any?>): Pair<ByteArray, ByteArray> {
        val content = PersonDecision.content(
            f["tenant"] as String, f["namespace"] as String, f["decision_id"] as String,
            f["case_digest"] as String, f["action"] as String,
        )
        val signed = PersonDecision.signed(
            f["issuer"] as String, f["audience"] as String, f["voter_aid"] as String, f["participant"] as String,
            content, u64(f["issued_at_ms"]), u64(f["expires_at_ms"]), f["reason"] as String,
        )
        return content to signed
    }

    private fun offline(c: Map<String, Any?>): String {
        val f = fields(c)
        val (_, signed) = built(f)
        if (!PersonDecision.signatureOk(f["voter_aid"] as String, signed, unhex(c["signature_hex"])!!)) {
            return "bad_signature"
        }
        if (!PersonDecision.offlineWindowHolds(u64(f["issued_at_ms"]), u64(f["expires_at_ms"]), u64(f["accepted_at_ms"]))) {
            return "lifetime"
        }
        return "ok"
    }

    @Test
    fun theVectorIsTheOneThisReaderKnows() {
        assertEquals(PersonDecision.DOMAIN, vector["domain"])
        assertEquals(60_000L, (vector["skew_ms"] as BigDecimal).toLong())
        assertEquals(PersonDecision.MAX_LIFETIME_MS_DEFAULT, (vector["admission_max_lifetime_ms_default"] as BigDecimal).toLong())
        assertEquals(32, cases.size)
        assertEquals(32, cases.map { it["name"] }.toSet().size)
    }

    @Test
    fun everyCaseBuildsItsBytesAndReadsItsVerdict() {
        for (c in cases) {
            val name = c["name"] as String
            val (content, signed) = built(fields(c))
            assertEquals(c["content_hex"], hexOf(content), name)
            assertEquals(c["signed_hex"], hexOf(signed), name)
            assertEquals((c["expect"] as Map<String, Any?>)["offline"], offline(c), name)
        }
    }

    @Test
    fun theCaseDigestReadsAsTextOrRawBytes() {
        val c = named("ed25519")
        val f = fields(c)
        val raw = unhex((f["case_digest"] as String).substring(7))!!
        assertEquals(
            c["content_hex"],
            hexOf(PersonDecision.content(f["tenant"] as String, f["namespace"] as String, f["decision_id"] as String, raw, f["action"] as String)),
        )
        for (bad in listOf("sha256:" + "A".repeat(64), "sha256:" + "a".repeat(63), "a".repeat(64))) {
            assertThrows(IllegalArgumentException::class.java) { PersonDecision.content("t", "n", "d", bad, "a") }
        }
        assertThrows(IllegalArgumentException::class.java) { PersonDecision.content("t", "n", "d", ByteArray(31), "a") }
    }

    @Test
    fun theOfflineWindowHasNoMaximum() {
        val max = ULong.MAX_VALUE
        assertTrue(PersonDecision.offlineWindowHolds(0u, max, 5u))
        assertFalse(PersonDecision.offlineWindowHolds(10u, 9u, 9u))
        assertTrue(PersonDecision.offlineWindowHolds(60_000u, 70_000u, 0u))
        assertFalse(PersonDecision.offlineWindowHolds(60_001u, 70_000u, 0u))
        assertFalse(PersonDecision.offlineWindowHolds(0u, 10u, 11u))
        assertTrue(PersonDecision.offlineWindowHolds(max, max, max))
        assertTrue(PersonDecision.offlineWindowHolds(max, max, max - 1u)) // accepted + 60 s saturates
    }

    @Test
    fun anAidOfAnotherFormNeverVerifies() {
        val c = named("ed25519")
        val f = fields(c)
        val (_, signed) = built(f)
        val sig = unhex(c["signature_hex"])!!
        val aid = f["voter_aid"] as String
        assertTrue(PersonDecision.signatureOk(aid, signed, sig))
        val bare = "aid:pubkey:" + aid.substring("aid:pubkey:ed25519:".length)
        assertTrue(PersonDecision.signatureOk(bare, signed, sig))
        for (other in listOf("aid:pubkey:p256:" + aid.substring(19), "aid:key:x", "$aid=", "")) {
            assertFalse(PersonDecision.signatureOk(other, signed, sig), other)
        }
    }

    // ── P-256: a round trip under a fresh key, and its high-S twin ───────────────────────────────────────

    @Test
    fun aP256SignatureVerifiesLowSOnlyAndAnOffCurveAidNever() {
        val curve = CustomNamedCurves.getByName("secp256r1")
        val domain = ECDomainParameters(curve.curve, curve.g, curve.n, curve.h)
        val n = curve.n
        val rnd = SecureRandom()
        val d = BigInteger(256, rnd).mod(n.subtract(BigInteger.ONE)).add(BigInteger.ONE)
        val q = curve.g.multiply(d).normalize()
        val aid = "aid:pubkey:p256:" + Base64.getUrlEncoder().withoutPadding().encodeToString(q.getEncoded(true))
        val f = fields(named("p256"))
        val content = PersonDecision.content(
            f["tenant"] as String, f["namespace"] as String, f["decision_id"] as String,
            f["case_digest"] as String, f["action"] as String,
        )
        val signed = PersonDecision.signed(f["issuer"] as String, f["audience"] as String, aid, f["participant"] as String, content, 1000u, 2000u, f["reason"] as String)
        val signer = ECDSASigner(HMacDSAKCalculator(SHA256Digest()))
        signer.init(true, ECPrivateKeyParameters(d, domain))
        val rs = signer.generateSignature(java.security.MessageDigest.getInstance("SHA-256").digest(signed))
        val r = rs[0]
        var s = rs[1]
        if (s > n.shiftRight(1)) s = n.subtract(s)
        fun raw(x: BigInteger) = BigIntegers.asUnsignedByteArray(32, x)
        val low = raw(r) + raw(s)
        val high = raw(r) + raw(n.subtract(s))
        assertTrue(PersonDecision.signatureOk(aid, signed, low))
        assertFalse(PersonDecision.signatureOk(aid, signed, high))
        assertFalse(PersonDecision.signatureOk(aid, signed, low.copyOf(63)))
        // The same x with the other parity is another key.
        val enc = q.getEncoded(true)
        enc[0] = (enc[0].toInt() xor 1).toByte()
        val flipped = "aid:pubkey:p256:" + Base64.getUrlEncoder().withoutPadding().encodeToString(enc)
        assertFalse(PersonDecision.signatureOk(flipped, signed, low))
        // An uncompressed point, or a prefix byte other than 2/3, is not this AID form.
        val uncompressed = "aid:pubkey:p256:" + Base64.getUrlEncoder().withoutPadding().encodeToString(q.getEncoded(false))
        assertFalse(PersonDecision.signatureOk(uncompressed, signed, low))
    }
}
