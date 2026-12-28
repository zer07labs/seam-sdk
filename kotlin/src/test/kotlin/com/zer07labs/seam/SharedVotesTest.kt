package com.zer07labs.seam

import com.google.gson.Gson
import com.google.gson.reflect.TypeToken
import java.io.File
import java.util.HexFormat
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.DynamicTest
import org.junit.jupiter.api.TestFactory

/**
 * The shared examples of `conformance/votes/vectors.json`: votes, a person's decisions and whole records,
 * signed with Ed25519 and with P-256 keys. The Rust, Go, Python, TypeScript and Java readers replay the same
 * file, so one example has one answer in all of them.
 */
@Suppress("UNCHECKED_CAST")
class SharedVotesTest {
    private val failure = mapOf(
        "verifies" to null,
        "signature_not_low_s" to "BadSignature",
        "signature_not_64_bytes" to "BadSignature",
        "signature_does_not_verify" to "BadSignature",
        "outside_its_time" to "Malformed",
        "session_is_not_the_decisions" to "WrongDecision",
        "addressed_elsewhere" to "WrongIssuer",
        "one_key_two_spellings" to "KeyInTwoSpellings",
        "one_key_two_participants" to "KeyOfTwoParticipants",
    )

    private fun hex(o: Any?): ByteArray = HexFormat.of().parseHex(o as String)

    private fun ms(o: Any?): ULong = (o as Number).toLong().toULong()

    private fun map(o: Any?) = o as Map<String, Any?>

    private fun rows(o: Any?) = o as List<Map<String, Any?>>

    /** One sealed entry: [e]'s fields and a record made of [vv]'s. */
    private fun entry(e: Map<String, Any?>, vv: Map<String, Any?>) = ExplanationEntry(
        kind = e["kind"] as String,
        participant = e["participant"] as String,
        proposalId = e["proposal_id"] as String,
        value = e["value"] as String,
        reason = e["reason"] as String,
        confidence = (e["confidence"] as Number?)?.toDouble(),
        rationaleRef = e["rationale_ref"] as String?,
        voterVerification = VoterVerification(
            method = vv["method"] as String,
            principal = vv["principal"] as String,
            contentDigest = hex(vv["content_digest_hex"]),
            issuedAtMs = ms(vv["issued_at_ms"]),
            expiresAtMs = ms(vv["expires_at_ms"]),
            signature = hex(vv["signature_hex"]),
            signerCertificate = hex(vv["signer_certificate_hex"]),
            tenant = vv["tenant"] as String,
            namespace = vv["namespace"] as String,
            sessionId = vv["session_id"] as String,
            openedAtMillis = ms(vv["opened_at_millis"]),
            issuer = vv["issuer"] as String,
            audience = vv["audience"] as String,
            acceptedAtMs = ms(vv["accepted_at_ms"]),
        ),
    )

    private fun record(c: Map<String, Any?>, address: Map<String, Any?>): Map<String, Any?> {
        val pop = map(c["pop"])
        return address + pop + mapOf(
            "method" to "pop",
            "principal" to pop["voter_aid"],
            "content_digest_hex" to c["content_digest_hex"],
            "signature_hex" to c["signature_hex"],
            "signer_certificate_hex" to "",
            "accepted_at_ms" to c["now_ms"],
        )
    }

    private fun check(
        name: String,
        because: Any?,
        entries: List<ExplanationEntry>,
        issuer: Any?,
        tenant: Any?,
        session: Any?,
    ): DynamicTest = DynamicTest.dynamicTest(name) {
        assertTrue(because in failure, "no word for $because")
        val decision = VoterDecisionRef(tenant as String, session as String)
        assertEquals(
            failure[because],
            SeamCrypto.commitmentVotersFailure(entries, issuer as String, decision, personReader = true),
        )
    }

    private fun contentDigest(k: Map<String, Any?>): ByteArray = SeamCrypto.voteContentDigest(
        mode = k["mode"] as String,
        proposalId = k["proposal_id"] as String,
        content = k["content"] as String,
        participants = k["participants"] as List<String>,
        onBehalfOf = k["on_behalf_of"] as List<String>,
        context = rows(k["context"]).map { VoteContext(it["ctx_ref"] as String, it["content_hash"] as String) },
        features = map(k["features"]).map { (n, x) -> n to x as String },
        policy = (k["policy"] as Map<String, Any?>?)?.let {
            VotePolicyRef(it["policy_version"] as String, hex(it["rules_digest_hex"]))
        },
    )

    @TestFactory
    fun everyExampleGetsItsAnswer(): List<DynamicTest> {
        val v: Map<String, Any?> = Gson().fromJson(
            File("../conformance/votes/vectors.json").readText(),
            object : TypeToken<Map<String, Any?>>() {}.type,
        )
        val votes = rows(v["votes"]).flatMap { c ->
            val t = map(c["target"])
            val e = entry(map(c["entry"]), record(c, t))
            listOf(
                check("vote/${c["name"]}", c["because"], listOf(e), t["issuer"], t["tenant"], t["session_id"]),
                DynamicTest.dynamicTest("vote/${c["name"]}: what the vote is about is rebuilt") {
                    assertEquals(c["content_digest_hex"], HexFormat.of().formatHex(contentDigest(map(c["content"]))))
                },
            )
        }
        val persons = rows(v["person_decisions"]).map { c ->
            val k = map(c["content"])
            val address = map(c["address"]) + mapOf("tenant" to k["tenant"], "namespace" to k["namespace"])
            val e = mapOf(
                "kind" to PersonDecision.KIND,
                "participant" to c["participant"],
                "proposal_id" to "",
                "value" to k["action"],
                "reason" to c["decision_reason"],
            )
            val session = (k["decision_id"] as String).substringAfterLast(':')
            val entries = listOf(entry(e, record(c, address)))
            check("person/${c["name"]}", c["because"], entries, address["issuer"], k["tenant"], session)
        }
        val records = rows(v["records"]).map { c ->
            val entries = rows(c["entries"]).map { entry(it, map(it["voter_verification"])) }
            check("record/${c["name"]}", c["because"], entries, c["issuer"], c["tenant"], c["session_id"])
        }
        val two = rows(v["records"]).first { it["name"] == "one-key-two-spellings-two-people" }
        val (long, short) = rows(two["entries"])
        val (longVv, shortVv) = listOf(long, short).map { map(it["voter_verification"]) }
        val forged = entry(short, shortVv + ("signature_hex" to longVv["signature_hex"]))
        val derived = listOf(
            Triple("a bad signature comes before the spelling", "signature_does_not_verify", listOf(entry(long, longVv), forged)),
            Triple("a short spelling alone", "verifies", listOf(entry(short, shortVv))),
        ).map { (name, because, entries) -> check(name, because, entries, two["issuer"], two["tenant"], two["session_id"]) }
        return votes + persons + records + derived
    }
}
