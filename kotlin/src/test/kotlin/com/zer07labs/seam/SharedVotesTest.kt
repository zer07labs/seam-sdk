package com.zer07labs.seam

import com.google.gson.Gson
import com.google.gson.reflect.TypeToken
import java.io.File
import java.util.HexFormat
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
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

    private fun contentDigest(k: Map<String, Any?>): ByteArray {
        val mode = k["mode"] as String
        val proposal = k["proposal_id"] as String
        val content = k["content"] as String
        val participants = k["participants"] as List<String>
        val onBehalfOf = k["on_behalf_of"] as List<String>
        val context = rows(k["context"]).map { VoteContext(it["ctx_ref"] as String, it["content_hash"] as String) }
        val features = map(k["features"]).map { (n, x) -> n to x as String }
        val policy = (k["policy"] as Map<String, Any?>?)?.let {
            VotePolicyRef(it["policy_version"] as String, hex(it["rules_digest_hex"]))
        }
        return try {
            SeamCrypto.voteContentDigest(
                mode, proposal, content, participants, onBehalfOf, context, features, policy, gateCase(k), unit(k),
            )
        } catch (e: GateRequest.InvalidGateRequestException) {
            SeamCrypto.voteContent(
                mode, proposal, content, participants, onBehalfOf, context, features, policy, statement(k),
            )
        }
    }

    @TestFactory
    fun everyExampleGetsItsAnswer(): List<DynamicTest> {
        val v: Map<String, Any?> = Gson().fromJson(
            File("../conformance/votes/vectors.json").readText(),
            object : TypeToken<Map<String, Any?>>() {}.type,
        )
        val votes = (rows(v["votes"]) + rows(v["votes_v2"])).flatMap { c ->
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
        val statements = rows(v["statements"]).map { c ->
            DynamicTest.dynamicTest("statement/${c["name"]}") {
                if (c["because"] == "nothing_stated") {
                    assertThrows(IllegalArgumentException::class.java) { statement(c) }
                } else {
                    assertEquals(c["answer"] == "good", statement(c).contentEquals(hex(c["statement_digest_hex"])))
                }
            }
        }
        // Where the open stated nothing, the answer hangs on the votes that are there: the runtime's to say.
        val sessions = rows(v["sessions"]).filterNot { statesNothing(map(it["open"])) }.map { c ->
            val later = map(c["later_call"])
            DynamicTest.dynamicTest("session/${c["name"]}") {
                val same = !statesNothing(later) && statement(map(c["open"])).contentEquals(statement(later))
                assertEquals(c["answer"] == "good", same)
            }
        }
        val selections = rows(v["selections"]).map { c ->
            DynamicTest.dynamicTest("selection/${c["name"]}") { selection(c) }
        }
        return votes + persons + records + derived + statements + sessions + selections
    }

    private fun statesNothing(k: Map<String, Any?>) = k["gate_case"] == null && k["unit"] == null

    private fun unit(k: Map<String, Any?>): GateRequest.GateUnit? = (k["unit"] as Map<String, String?>?)?.let { u ->
        u["unit_ref"]?.let(GateRequest.GateUnit::firstDecision)
            ?: GateRequest.GateUnit.businessEvent(u["business_event_id"]!!)
    }

    private fun rawCase(k: Map<String, Any?>): Pair<String, ByteArray>? =
        (k["gate_case"] as Map<String, String>?)?.let { it.getValue("domain") to hex(it["case_json_hex"]) }

    private fun gateCase(k: Map<String, Any?>) = rawCase(k)?.let { (d, j) -> GateRequest.GateCase.fromJson(d, j) }

    /** The digest of what [k] states, also of a case that `GateCase` would not build. */
    private fun statement(k: Map<String, Any?>): ByteArray =
        try {
            SeamCrypto.voteStatementDigest(gateCase(k), unit(k))
        } catch (e: GateRequest.InvalidGateRequestException) {
            SeamCrypto.voteStatement(rawCase(k), unit(k)?.businessEventId, unit(k)?.unitRef)
        }

    private fun selection(c: Map<String, Any?>) {
        val b = map(c["block"])
        val statement = b["statement_digest_hex"]?.let(::hex)
        if (c["because"] == "layout_does_not_fit") {
            // The version byte is in the sealed bytes, which this SDK does not read; as fields the block has
            // one layout.
            assertEquals(hex(c["trailer_body_hex"])[4].toInt() == 2, statement == null)
            return
        }
        fun u32(o: Any?) = (o as Number).toLong().toUInt()
        val block = SelectionBlock(
            rule = b["rule"] as String,
            ruleVersion = u32(b["rule_version"]),
            defaultWeight = u32(b["default_weight"]),
            weights = rows(b["weights"]).map { SelectionWeight(it["participant"] as String, u32(it["weight"])) },
            tie = b["tie"] as String,
            abstention = b["abstention"] as String,
            minBallots = u32(b["min_ballots"]),
            policyVersion = b["policy_version"] as String,
            rulesDigest = hex(b["rules_digest_hex"]),
            participants = b["participants"] as List<String>,
            onBehalfOf = b["on_behalf_of"] as List<String>,
            context = rows(b["context"]).map { SelectionContext(it["ctx_ref"] as String, it["content_hash"] as String) },
            winnerProposalId = b["winner_proposal_id"] as String,
            statementDigest = statement,
        )
        val none = mapOf(
            "issued_at_ms" to 0, "expires_at_ms" to 0, "signature_hex" to "", "signer_certificate_hex" to "",
            "tenant" to "", "namespace" to "", "session_id" to "", "opened_at_millis" to 0, "issuer" to "",
            "audience" to "", "accepted_at_ms" to 0,
        )
        val entries = rows(c["entries"]).map { e ->
            val vv = e["voter_verification"] as Map<String, Any?>?
            if (vv != null) entry(e, none + vv) else entry(e, none + mapOf("method" to "", "principal" to "", "content_digest_hex" to "")).copy(voterVerification = null)
        }
        val sealed: Boolean? =
            try {
                SeamCrypto.selectionDigest(block).contentEquals(hex(c["selection_digest_hex"]))
            } catch (e: IllegalArgumentException) {
                null
            }
        val r = SeamCrypto.verifySelection(block, entries, "Release the held payment")
        val want = when (c["because"]) {
            "verifies" -> listOf(true, "verified", null)
            "selection_digest_does_not_match" -> listOf(false, "verified", null)
            "vote_is_for_another_content" -> listOf(true, "selection_content_link_mismatch", null)
            "statement_digest_not_32_bytes" -> listOf(null, "selection_malformed", "statement_digest_not_32")
            "nothing_stated" -> listOf(null, "selection_malformed", "statement_of_nothing")
            else -> error("no word for ${c["because"]}")
        }
        assertEquals(want, listOf(sealed, r.result, r.reason))
    }
}
