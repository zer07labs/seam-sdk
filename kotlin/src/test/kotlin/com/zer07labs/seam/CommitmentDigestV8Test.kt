package com.zer07labs.seam

import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.google.protobuf.Any as ProtoAny
import com.google.rpc.ErrorInfo
import io.grpc.Status
import io.grpc.protobuf.StatusProto
import java.io.File
import java.util.Base64
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * `seam-commitment-digest:v8`, the sealed items and the requester against `conformance/v8/vectors.json`: every case
 * of the sections a proof reader needs. The whole result and the accept/refuse verdict must agree. A refusal
 * name is advisory; where ours is another one, the test lists it exactly.
 */
class CommitmentDigestV8Test {
    private val vectors = JsonParser.parseString(File("../conformance/v8/vectors.json").readText()).asJsonObject

    private fun cases(section: String, count: Int): List<JsonObject> =
        vectors[section].asJsonArray.map { it.asJsonObject }.also { assertEquals(count, it.size, section) }

    private fun JsonObject.text(key: String): String = this[key].asString
    private fun JsonObject.textOrNull(key: String): String? = this[key]?.takeUnless { it.isJsonNull }?.asString
    private fun JsonObject.hex(key: String): ByteArray? = unhex(textOrNull(key))

    /**
     * Runs [read] on every case. The refusals named otherwise than in the vector must be exactly [renamed]; the
     * accepted cases this SDK refuses must be exactly [stricter], with that rule.
     */
    private fun replay(
        section: List<JsonObject>,
        renamed: Map<String, Pair<String, String>> = emptyMap(),
        stricter: Map<String, String> = emptyMap(),
        read: (JsonObject) -> JsonObject,
    ) {
        val differs = sortedMapOf<String, Pair<String, String>>()
        for (case in section) {
            val name = case.text("name")
            val (result, rule) = try {
                read(case) to null
            } catch (e: CommitmentRefusal) {
                null to e.rule
            }
            if (name in stricter) {
                assertTrue(case["accept"].asBoolean, name)
                assertEquals(stricter[name], rule, name)
            } else if (case["accept"].asBoolean) {
                assertNull(rule, name)
                assertEquals(case["result"], result, name)
            } else {
                assertNotNull(rule, "$name must be refused")
                if (rule != case.text("rule")) differs[name] = case.text("rule") to rule!!
            }
        }
        assertEquals(renamed.toSortedMap().entries.joinToString("\n"), differs.entries.joinToString("\n"))
    }

    private fun obj(vararg members: Pair<String, Any?>): JsonObject = JsonObject().also { o ->
        for ((k, v) in members) o.add(k, json(v))
    }

    private fun json(v: Any?): JsonElement = when (v) {
        null -> com.google.gson.JsonNull.INSTANCE
        is JsonElement -> v
        is ByteArray -> com.google.gson.JsonPrimitive(hexOf(v))
        is Number -> JsonParser.parseString(v.toString())
        is Boolean -> com.google.gson.JsonPrimitive(v)
        is List<*> -> JsonArray().also { a -> v.forEach { a.add(json(it)) } }
        else -> com.google.gson.JsonPrimitive(v.toString())
    }

    private fun ruleOf(block: () -> Unit): String = assertThrows(CommitmentRefusal::class.java, block).rule

    // ── The bodies ─────────────────────────────────────────────────────────────────────────────

    @Test
    fun constants() {
        val c = vectors["constants"].asJsonObject
        assertEquals(c.text("items_hash_none"), hexOf(SealedItems.NONE_HASH))
        assertEquals(c.text("requester_hash_none"), hexOf(SealedRequester.NONE_HASH))
        assertEquals(c.text("digest_domain"), SeamCrypto.COMMITMENT_DIGEST_DOMAIN_V8)
        assertEquals(c.text("critical_types_none"), hexOf(SeamCrypto.criticalTypesField(emptyList())))
        // A key of small order verifies nothing, not even the signature it would accept everywhere.
        val small = c["ed25519_small_order_y"].asJsonArray.map { unhex(it.asString)!! }
        assertEquals(5, small.size)
        val identity = ByteArray(64).also { it[0] = 1 }
        for (y in small) assertFalse(SeamCrypto.ed25519VerifyStrict(y, ByteArray(0), identity), hexOf(y))
    }

    internal fun itemJson(i: SealedItems.Item): JsonObject = when (i) {
        is SealedItems.Held -> obj(
            "type" to i.type, "kind" to i.kind, "role" to i.role, "media" to i.media,
            "message_number" to i.messageNumber, "plain_length" to i.plainLength, "stored_length" to i.storedLength,
            "proof" to i.proof, "stored_hash" to i.storedHash,
        )
        is SealedItems.Reference ->
            obj("type" to i.type, "kind" to i.kind, "system" to i.system, "id" to i.id, "hash" to i.hash)
        is SealedItems.Decision ->
            obj("type" to i.type, "kind" to i.kind, "relation" to i.relation, "id" to i.id, "hash" to i.hash)
        is SealedItems.DecidedAmount -> obj(
            "type" to i.type, "kind" to i.kind, "action" to i.action,
            "amount" to i.amount?.let {
                obj("number" to it.number.toString(), "decimals" to it.decimals, "unit" to it.unit, "money" to it.money)
            },
        )
        is SealedItems.Other -> obj("type" to i.type, "kind" to i.kind, "value" to i.value)
    }

    @Test
    fun items() = replay(cases("items", 77)) { case ->
        val items = SealedItems.decode(case.hex("body")!!)
        if (items.unknownItem) assertEquals("unknown_item", ruleOf { items.requireKnown() }) else items.requireKnown()
        obj(
            "items" to items.items.map(::itemJson),
            "unknown_item" to items.unknownItem,
            "items_hash" to items.hash,
            "critical_types" to items.criticalTypes,
        )
    }

    @Test
    fun secrets() {
        for (case in cases("secrets", 17)) {
            val read = { ItemSecrets.decode(case.hex("body")!!, SealedItems.decode(case.hex("items_body")!!)) }
            val name = case.text("name")
            if (!case["accept"].asBoolean) {
                assertEquals(case.text("rule"), ruleOf { read() }, name)
                continue
            }
            assertEquals(
                case["result"],
                json(read().secrets.map { obj("position" to it.position, "key" to it.key, "salt" to it.salt) }),
                name,
            )
        }
    }

    @Test
    fun requester() = replay(cases("requester", 13)) { case ->
        val r = SealedRequester.decode(case.hex("body")!!)
        obj("kind" to r.kind, "id" to r.id, "requester_hash" to r.hash)
    }

    @Test
    fun partProof() {
        for (case in cases("part_proof", 6)) {
            val name = case.text("name")
            val salt = case.hex("salt")!!
            val plain = case.hex("plain")!!
            val role = case["role"].asInt
            val media = case["media"].asInt
            val proof = SealedItems.partProof(salt, role, media, plain)
            assertEquals(case.text("proof"), hexOf(proof), name)
            val held = SealedItems.Held(role, media, 0, plain.size.toLong(), 42, proof, ByteArray(32))
            assertTrue(held.proves(salt, plain), name)
            assertFalse(held.proves(salt, plain + 0), name)
            assertFalse(held.proves(ByteArray(32), plain), name)
            assertFalse(held.proves(ByteArray(31), plain), name)
        }
    }

    // ── The digest and the statement ───────────────────────────────────────────────────────────

    @Test
    fun digest() = replay(
        cases("digest_v8", 30),
        // The v7 encoders and slots keep their names.
        mapOf(
            "supersedes_upper_case" to ("supersedes_not_binary" to "v7_supersedes_not_binary"),
            "supersedes_short" to ("supersedes_not_binary" to "v7_supersedes_not_binary"),
            "supersedes_no_hash" to ("supersedes_not_binary" to "v7_supersedes_not_binary"),
        ),
    ) { case ->
        val k = case["commitment"].asJsonObject
        val entries = k["explanation"].asJsonArray.map { it.asJsonObject }.map {
            ExplanationEntry(
                kind = it.text("kind"), participant = it.text("participant"), proposalId = it.text("proposal_id"),
                value = it.text("value"), reason = it.text("reason"),
                confidence = it.textOrNull("confidence")?.toDouble(), rationaleRef = it.textOrNull("rationale_ref"),
            )
        }
        val gate = k.hex("gate_body")
        val c = Commitment(
            id = k.text("id"), action = k.text("action"), authority = k.text("authority"),
            supersedes = k.textOrNull("supersedes"), authMethod = k.text("auth_method"),
            trustBasis = k.text("trust_basis"), committer = k.text("committer"), explanation = entries,
            explanationDigest = k.hex("explanation_digest"), env = k.textOrNull("env"), gateV2 = gate,
        )
        val f = CommitmentDigestFields(
            selectionDigest = k.hex("selection_digest"),
            gateDigest = gate?.let { SealKeyTokens.sha256(f64("seam-gate-digest:v2".toByteArray()) + it) },
            governingDocSha256 = k.hex("doc_sha256"),
            env = k.textOrNull("env"),
            itemsHash = k.hex("items_hash"),
            criticalTypes = k["critical_types"]?.takeUnless { it.isJsonNull }?.asJsonArray?.map { it.asLong }.orEmpty(),
            requesterHash = k.hex("requester_hash"),
        )
        val digest = SeamCrypto.commitmentDigest(CommitmentVersion.V8, c, f)
        obj("slots" to SeamCrypto.digestSlots(CommitmentVersion.V8, c, f), "commitment_digest" to digest)
    }

    private fun f64(b: ByteArray): ByteArray = java.nio.ByteBuffer.allocate(8 + b.size).putLong(b.size.toLong()).put(b).array()

    @Test
    fun statementSelection() = replay(cases("statement_selection", 23), STATEMENT_NAMES) { case ->
        val ext = case.text("ext")
        val version = SeamCrypto.selectCommitmentVersion(ext)
        val statement = JsonParser.parseString(ext).asJsonObject[SeamCrypto.COMMITMENT_EXT_NAMESPACE].asJsonObject
        obj("version" to version.name.drop(1).toInt(), "commitment_digest" to statement.text("commitment_digest"))
    }

    @Test
    fun tokenBinding() = replay(cases("token_binding", 19), TOKEN_BINDING_NAMES) { case ->
        val tct = SeamCrypto.TctEnvelope(case["iat"].asLong, case.textOrNull("jti"), CommitmentVersion.V8, "")
        obj("sealed_at_ms" to CommitmentProof.sealedAtMs(case.text("decision_id"), tct))
    }

    // ── The proof JSON ─────────────────────────────────────────────────────────────────────────

    /** The vector's tokens are signed by the case's own key and carry no certificate: everything but section 7.1. */
    private fun tokenOf(key: ByteArray): (String) -> SeamCrypto.TctEnvelope = { jws ->
        val parts = jws.split(".")
        val url = Base64.getUrlDecoder()
        assertEquals("""{"alg":"EdDSA","typ":"aitp-tct+jwt"}""", String(url.decode(parts[0])))
        val signed = "${parts[0]}.${parts[1]}".toByteArray()
        assertTrue(SeamCrypto.ed25519VerifyStrict(key, signed, url.decode(parts[2])))
        val claims = JsonParser.parseString(String(url.decode(parts[1]))).asJsonObject
        val ext = claims["ext"].asJsonObject
        SeamCrypto.TctEnvelope(
            claims["iat"].asLong, claims.text("jti"), SeamCrypto.selectCommitmentVersion(ext.toString()),
            ext[SeamCrypto.COMMITMENT_EXT_NAMESPACE].asJsonObject.text("commitment_digest"),
        )
    }

    private val byteMembers = setOf(
        "explanation_digest", "governing_doc_sha256", "content_digest", "signature", "signer_certificate", "rules_digest",
    )

    /** The hex members of the vector as REST writes them: arrays of integers. The Gate bodies stay hex. */
    private fun rest(e: JsonElement): JsonElement = when {
        e.isJsonObject -> JsonObject().also { o ->
            for ((k, v) in e.asJsonObject.entrySet()) {
                val text = v.isJsonPrimitive && v.asJsonPrimitive.isString
                o.add(
                    k,
                    when {
                        k in byteMembers && text -> ints(unhex(v.asString)!!)
                        k == "signed_artifact" && text -> ints(v.asString.toByteArray())
                        else -> rest(v)
                    },
                )
            }
        }
        e.isJsonArray -> JsonArray().also { a -> e.asJsonArray.forEach { a.add(rest(it)) } }
        else -> e
    }

    private fun ints(b: ByteArray) = JsonArray().also { a -> b.forEach { a.add(it.toInt() and 0xff) } }

    private fun commitment(case: JsonObject): JsonObject = rest(case["fields"]).asJsonObject.also { c ->
        for ((k, v) in case["new_fields_rest"].asJsonObject.entrySet()) c.add(k, v)
    }

    /** The voter records name the runtime they were signed for, which is the issuer a reader pins. */
    private fun issuerOf(commitment: JsonObject): String =
        commitment["explanation"]?.takeIf { it.isJsonArray }?.asJsonArray
            ?.firstNotNullOfOrNull { it.asJsonObject["voter_verification"]?.takeIf { v -> v.isJsonObject } }
            ?.asJsonObject?.text("issuer") ?: "aid:pubkey:none"

    private val publicForm = cases("public_form", 128)

    /** Broken protobuf bytes: no JSON says the same, and Kotlin reads no protobuf here. The Rust reader replays them. */
    private val wireOnly = setOf(
        "token_not_ascii", "token_not_ascii_but_utf8", "wire_explanation_kind_0", "wire_explanation_kind_7",
        "wire_confidence_above_1", "wire_text_not_utf8", "wire_cut_off", "wire_group_not_closed",
        "wire_group_closed_with_another_number", "wire_field_number_0",
    )

    @Test
    fun publicForm() {
        assertEquals(wireOnly, publicForm.filter { it["fields"] == null }.map { it.text("name") }.toSet())
        val readable = publicForm.filter { it["fields"] != null }
        assertEquals(118, readable.size)
        replay(readable, PUBLIC_FORM_NAMES, STRICTER) { case ->
            val c = commitment(case)
            val r = CommitmentProof.checkProof(
                issuerOf(c), c.toString(), case.textOrNull("decision_id"), null, tokenOf(case.hex("signing_key")!!),
            ) {}
            assertEquals("v8", r.digestVersion)
            assertTrue(r.verified)
            obj(
                "commitment_digest" to tokenOf(case.hex("signing_key")!!)(case["fields"].asJsonObject.text("signed_artifact")).digest,
                "content_state" to r.contentState.wire,
                "answer" to if (r.answer) "yes" else "no",
                "requester_not_shown" to r.requesterNotShown,
            )
        }
    }

    /**
     * The public function never skips section 7.1. The vector's own tokens carry no certificate and are refused for it.
     * The same commitments under a certified token are refused for the binding alone, and pass once `jti` names
     * the decision.
     */
    @Test
    fun thePublicFunctionBindsEveryAcceptedCase() {
        val issuerSeed = ByteArray(32) { 7 }
        val issuer = "aid:pubkey:" + SealKeyTokens.b64(SealKeyTokens.pub(issuerSeed))
        val now = SealKeyTokens.IAT + 1
        val fixed = "00000000-0000-4000-8000-000000000008"
        var certified = 0
        for (case in publicForm.filter { it["accept"].asBoolean }) {
            val name = case.text("name")
            val c = commitment(case)
            val id = case.textOrNull("decision_id") ?: "dec:acme:flow_1:l:019b0c4e-8f00-7abc-8def-0123456789ab"
            fun rule(proof: JsonObject, decision: String?, by: String) =
                ruleOf { CommitmentProof.verifyCommitmentProof(by, proof.toString(), decision, nowS = now) }
            assertEquals("tct_unverified", rule(c, id, issuerOf(c)), name)

            val digest = case["result"].asJsonObject.text("commitment_digest")
            fun signed(jti: String) = c.deepCopy().also { it.add("signed_artifact", ints(token(issuerSeed, issuer, jti, digest).toByteArray())) }
            assertEquals("record_v7_decision_binding", rule(signed(fixed), id, issuer), name)
            val jti = SeamCrypto.tctJti(id, SealKeyTokens.NOT_BEFORE_MS + 5)
            // A voter record names its own runtime, whose key is not ours to sign with.
            if (issuerOf(c) != "aid:pubkey:none") continue
            if (name in STRICTER) {
                assertEquals(STRICTER[name], rule(signed(jti), id, issuer), name)
                continue
            }
            val r = CommitmentProof.verifyCommitmentProof(issuer, signed(jti).toString(), id, nowS = now)
            assertEquals(case["result"].asJsonObject.text("content_state"), r.contentState.wire, name)
            certified++
        }
        // 32 accepted, less the 9 of STRICTER and the 2 with a voter record.
        assertEquals(21, certified)
    }

    private fun token(
        issuerSeed: ByteArray,
        issuer: String,
        jti: String,
        digest: String,
        domain: String? = SeamCrypto.COMMITMENT_DIGEST_DOMAIN_V8,
        header: String = """{"alg":"EdDSA","typ":"aitp-tct+jwt"}""",
    ): String {
        val claims = SealKeyTokens.claims(SealKeyTokens.SEAL_SEED, SealKeyTokens.IAT)
        claims["exp"] = SealKeyTokens.IAT + 600
        claims["grants"] = listOf(SeamCrypto.ATTESTATION_GRANT)
        claims["jti"] = jti
        claims["ext"] = mapOf(
            SeamCrypto.COMMITMENT_EXT_NAMESPACE to mapOf(
                "type" to SeamCrypto.COMMITMENT_STATEMENT,
                "commitment_digest" to digest,
            ) + listOfNotNull(domain?.let { "commitment_digest_domain" to it }),
            SeamCrypto.SEAL_KEY_CERT_EXT_KEY to SealKeyTokens.member(issuerSeed, issuer),
        )
        return SealKeyTokens.jws(SealKeyTokens.SEAL_SEED, header, com.google.gson.Gson().toJson(claims))
    }

    /**
     * A caller that fills [Commitment] from the published stubs has no items: a v8 record that has some fails.
     * With them, verifyTct is a yes only when the content is complete.
     */
    @Test
    fun aCommitmentFromStubsWithoutTheNewFieldsFailsClosed() {
        val issuerSeed = ByteArray(32) { 7 }
        val issuer = "aid:pubkey:" + SealKeyTokens.b64(SealKeyTokens.pub(issuerSeed))
        fun verified(name: String, change: (Commitment) -> Commitment): Boolean {
            val case = publicForm.first { it.text("name") == name }
            val digest = case["result"].asJsonObject.text("commitment_digest")
            val jws = token(issuerSeed, issuer, "00000000-0000-4000-8000-000000000008", digest)
            val c = change(CommitmentProof.commitmentOf(commitment(case)))
            return SeamCrypto.verifyTct(issuer, jws, c, SealKeyTokens.IAT + 1)
        }
        // Signed and whole, but content not shown is never a yes (SPEC.md, "Content states").
        assertFalse(verified("hashes_only") { it })
        assertFalse(verified("raw_items_with_held_content") { it })
        assertTrue(verified("raw_items_only") { it })
        assertTrue(verified("hash_only_requester") { it })
        assertFalse(verified("hashes_only") { it.copy(items = null) })
        assertFalse(verified("hashes_only") { it.copy(requester = null) })
        assertFalse(verified("hashes_only") { it.copy(items = null, requester = null) })
        assertFalse(verified("hash_only_requester") { it.copy(requester = null) })
        assertTrue(verified("nothing") { it.copy(items = null, requester = null) })
    }

    @Test
    fun publicJson() = replay(cases("public_json", 39)) { case ->
        val form = SealedObjects.Form.valueOf(case.text("form").uppercase())
        val (items, requester) = SealedObjects.read(case["fields"].asJsonObject, form)
        JsonObject().also { o ->
            items?.let {
                val r = obj("digest" to it.digest, "critical_types" to it.criticalTypes)
                it.raw?.let { raw -> r.add("raw", json(raw)) }
                o.add("items", r)
            }
            requester?.let {
                val r = obj("digest" to it.digest)
                it.raw?.let { raw -> r.add("raw", json(raw)) }
                o.add("requester", r)
            }
        }
    }

    /** The strict JSON rule covers the two objects too: a member name that occurs twice is refused. */
    @Test
    fun aDoubledMemberOfTheNewObjectsIsRefused() {
        val text = commitment(publicForm.first { it.text("name") == "hashes_only" }).toString()
        val doubled = text.replaceFirst("\"critical_types\":", "\"critical_types\":[],\"critical_types\":")
        assertFalse(doubled == text)
        assertEquals("proof_malformed", ruleOf { CommitmentProof.verifyCommitmentProof("aid:x", doubled) })
    }

    // ── States and errors ──────────────────────────────────────────────────────────────────────

    @Test
    fun aStateFromLaterIsNotComplete() {
        val u = vectors["unknown_state"].asJsonObject
        assertEquals("not complete", u.text("client_reads_it_as"))
        assertFalse(ContentState.isComplete(u.text("state")))
        assertFalse(ContentState.isComplete(null))
        assertEquals(
            listOf("erased", "unknown_item", "not_shown", "missing", "not_available_now", "complete"),
            ContentState.entries.map { it.wire },
        )
        assertEquals(listOf("complete"), ContentState.entries.map { it.wire }.filter(ContentState::isComplete))
    }

    @Test
    fun finalRefusals() {
        val rows = cases("errors", 7)
        assertEquals(6, rows.count { it.textOrNull("reason_code") != null })
        for (row in rows) {
            val code = row.textOrNull("reason_code")
            val status = com.google.rpc.Status.newBuilder().setCode(Status.Code.valueOf(row.text("grpc")).value())
            row.textOrNull("reason")?.let {
                val info = ErrorInfo.newBuilder().setReason(it).setDomain("seam.zer07labs.com")
                if (code != null) info.putMetadata("reason_code", code)
                status.addDetails(ProtoAny.pack(info.build()))
            }
            val e = StatusProto.toStatusRuntimeException(status.build())
            val refusal = Refusals.finalRefusal(e)
            assertEquals(code, refusal?.wire)
            assertEquals(row["client_may_retry"].asBoolean, refusal == null, code)
            assertEquals(row["means_seam_is_away"].asBoolean, Refusals.isGateOutage(e), code)
        }
    }

    // ── audit 185: the traps a v8 reader can fall into ─────────────────────────────────────────

    private val auditSeed = ByteArray(32) { 7 }
    private val auditIssuer = "aid:pubkey:" + SealKeyTokens.b64(SealKeyTokens.pub(auditSeed))
    private val auditDecision = "dec:acme:flow_1:l:019b0c4e-8f00-7abc-8def-0123456789ab"
    private val auditJti = SeamCrypto.tctJti(auditDecision, SealKeyTokens.NOT_BEFORE_MS)

    private fun served(name: String) = publicForm.first { it.text("name") == name }

    /** The case's commitment under a certified token whose `jti` names [auditDecision]. */
    private fun certified(name: String): JsonObject {
        val case = served(name)
        // The digest the vector's own token states: a refused case has no result to read it from.
        val digest = tokenOf(case.hex("signing_key")!!)(case["fields"].asJsonObject.text("signed_artifact")).digest
        return commitment(case).also {
            it.add("signed_artifact", ints(token(auditSeed, auditIssuer, auditJti, digest).toByteArray()))
        }
    }

    private fun auditVerify(proof: String) =
        CommitmentProof.verifyCommitmentProof(auditIssuer, proof, auditDecision, nowS = SealKeyTokens.IAT + 1)

    /** Every boolean entry point says no to content not shown, and yes to the same statement complete. */
    @Test
    fun everyBooleanSaysNoToContentNotShown() {
        val now = SealKeyTokens.IAT + 1
        for (name in listOf(
            "hashes_only", "hashes_only_held_content", "raw_items_with_held_content", "raw_items_only",
            "hash_only_requester",
        )) {
            val complete = served(name)["result"].asJsonObject.text("content_state") == "complete"
            assertEquals(!name.startsWith("hashes_only") && "held" !in name, complete, name)
            val proof = certified(name)
            val c = CommitmentProof.commitmentOf(proof)
            val jws = String(proof["signed_artifact"].asJsonArray.map { it.asInt.toByte() }.toByteArray())
            assertEquals(complete, SeamCrypto.verifyTct(auditIssuer, jws, c, now), name)
            assertEquals(
                complete,
                SeamCrypto.verifyTctSealedAt(auditIssuer, jws, c, now, auditDecision, SealKeyTokens.NOT_BEFORE_MS),
                name,
            )
            val r = auditVerify(proof.toString())
            assertTrue(r.verified, name)
            assertEquals(complete, r.answer, name)
            assertEquals(complete, r.contentState == ContentState.COMPLETE, name)
        }
    }

    /** An item type this reader does not know is its own refusal, never a bad signature. */
    @Test
    fun anUnknownItemIsItsOwnRefusal() {
        for (name in listOf("hidden_unknown_item", "raw_unknown_item")) {
            val proof = certified(name)
            assertEquals("unknown_item", ruleOf { auditVerify(proof.toString()) }, name)
            val jws = String(proof["signed_artifact"].asJsonArray.map { it.asInt.toByte() }.toByteArray())
            assertFalse(SeamCrypto.verifyTct(auditIssuer, jws, CommitmentProof.commitmentOf(proof), SealKeyTokens.IAT + 1))
            // The same statement under a broken signature is the signature's refusal.
            val artifact = proof["signed_artifact"].asJsonArray
            val mid = artifact.size() - 20
            artifact.set(mid, com.google.gson.JsonPrimitive(if (artifact[mid].asInt == 'A'.code) 'B'.code else 'A'.code))
            val broken = ruleOf { auditVerify(proof.toString()) }
            assertEquals("tct_unverified", broken, name)
        }
    }

    /** The case with the hidden items of `hashes_only` added, read past a digest that holds. */
    private fun withHiddenItems(case: JsonObject): CommitmentProofReport {
        val c = commitment(case)
        c.add("items", commitment(served("hashes_only"))["items"])
        val digest = SeamCrypto.recomputeCommitmentDigest(CommitmentVersion.V8, CommitmentProof.commitmentOf(c), true)
        val read = tokenOf(case.hex("signing_key")!!)
        return CommitmentProof.checkProof(
            issuerOf(c), c.toString(), case.textOrNull("decision_id"), null,
            { jws -> read(jws).let { SeamCrypto.TctEnvelope(it.iat, it.jti, it.version, digest) } },
        ) {}
    }

    private fun plain(case: JsonObject) = CommitmentProof.checkProof(
        issuerOf(commitment(case)), commitment(case).toString(), case.textOrNull("decision_id"), null,
        tokenOf(case.hex("signing_key")!!),
    ) {}

    /**
     * Hidden content is not a way around the checks before it: a record whose person signature, route, voter
     * record or selection fails is refused with that rule, never answered `not_shown`.
     */
    @Test
    fun hiddenContentNeverHidesARefusal() {
        val refusals = sortedMapOf<String, String>()
        for (name in listOf(
            "person_signed_with_another_key", "person_reason_changed", "person_route_without_an_entry",
            "person_route_on_an_exploration", "person_route_on_a_delegate_answer", "person_entry_without_a_voter_record",
            "person_not_signed_by_the_person", "person_accepted_after_the_end", "person_signed_for_another_decision",
            "person_decided_no_decision_id_named", "selection",
        )) {
            val case = served(name)
            val rule = ruleOf { plain(case) }
            assertEquals(rule, ruleOf { withHiddenItems(case) }, name)
            refusals[name] = rule
        }
        assertEquals(
            sortedMapOf(
                "person_signed_with_another_key" to "BadSignature",
                "person_reason_changed" to "BadSignature",
                "person_route_without_an_entry" to "route_without_person",
                "person_route_on_an_exploration" to "seal_person_decided_with_explore",
                "person_route_on_a_delegate_answer" to "seal_person_decided_not_escalate",
                "person_entry_without_a_voter_record" to "Missing",
                "person_not_signed_by_the_person" to "UnsupportedMethod",
                "person_accepted_after_the_end" to "Malformed",
                "person_signed_for_another_decision" to "person_decision_content_mismatch",
                "person_decided_no_decision_id_named" to "seal_person_decided_unchecked",
                "selection" to "selection_malformed",
            ),
            refusals,
        )
        // The control: the same items on a record that passes are content not shown.
        val shown = withHiddenItems(served("person_decided"))
        assertEquals(ContentState.NOT_SHOWN, shown.contentState)
        assertFalse(shown.answer)
        assertEquals(ContentState.COMPLETE, plain(served("person_decided")).contentState)
    }

    /** A JSON `null` where a sealed object or its member stands is refused, never read as absent. */
    @Test
    fun aNullOrMissingSealedMemberIsRefused() {
        val items = certified("raw_items_with_held_content")
        val requester = certified("hash_only_requester")
        assertTrue(auditVerify(items.toString()).verified)
        assertTrue(auditVerify(requester.toString()).verified)
        val nul = com.google.gson.JsonNull.INSTANCE
        val onItems = listOf<(JsonObject) -> Unit>(
            { it.add("items", nul) },
            { it["items"].asJsonObject.add("digest", nul) },
            { it["items"].asJsonObject.add("critical_types", nul) },
            { it["items"].asJsonObject.add("raw", nul) },
            { it["items"].asJsonObject.remove("critical_types") },
        )
        val onRequester = listOf<(JsonObject) -> Unit>(
            { it.add("requester", nul) },
            { it["requester"].asJsonObject.add("digest", nul) },
            { it["requester"].asJsonObject.add("raw", nul) },
        )
        for ((base, changes) in listOf(items to onItems, requester to onRequester)) {
            for (change in changes) {
                val o = base.deepCopy().also(change)
                assertEquals("json_field", ruleOf { auditVerify(o.toString()) }, o.toString())
            }
        }
    }

    /** [e] as JSON text, with [member] of [target] (by identity) written twice. */
    private fun doubled(e: JsonElement, target: JsonObject?, member: String): String = when {
        e.isJsonObject -> e.asJsonObject.entrySet().flatMap { (k, v) ->
            val one = com.google.gson.Gson().toJson(k) + ":" + doubled(v, target, member)
            if (e === target && k == member) listOf(one, one) else listOf(one)
        }.joinToString(",", "{", "}")
        e.isJsonArray -> e.asJsonArray.joinToString(",", "[", "]") { doubled(it, target, member) }
        else -> com.google.gson.Gson().toJson(e)
    }

    /** A member named twice is refused at every depth, also in a proof with no items or requester. */
    @Test
    fun aDoubledMemberIsRefusedAtEveryDepth() {
        val nothing = certified("nothing")
        assertFalse(nothing.has("items") || nothing.has("requester"))
        // The same text written once is read; the refusal is the doubling.
        assertTrue(auditVerify(doubled(nothing, null, "")).verified)
        val both = commitment(served("selection_with_everything"))
        val person = commitment(served("person_decided"))
        val entries = person["explanation"].asJsonArray.map { it.asJsonObject }
        val record = entries.first { it["voter_verification"]?.isJsonObject == true }["voter_verification"].asJsonObject
        val wrapped = JsonObject().also {
            it.add("commitment", nothing)
            it.addProperty("issuer_aid", auditIssuer)
        }
        assertTrue(auditVerify(wrapped.toString()).verified)
        val texts = mapOf(
            "top level" to doubled(nothing, nothing, "action"),
            "items" to doubled(both, both["items"].asJsonObject, "digest"),
            "requester" to doubled(both, both["requester"].asJsonObject, "digest"),
            "selection" to doubled(both, both["selection"].asJsonObject, "rule"),
            "explanation entry" to doubled(person, entries[0], "kind"),
            "voter record" to doubled(person, record, "issuer"),
            "wrapper" to doubled(wrapped, wrapped, "issuer_aid"),
            "wrapped commitment" to doubled(wrapped, nothing, "action"),
        )
        for ((where, text) in texts) {
            assertEquals("proof_malformed", ruleOf { auditVerify(text) }, where)
        }
    }


    // ── audit 188 ──────────────────────────────────────────────────────────────────────────────

    private val v8Header = """{"alg":"EdDSA","typ":"aitp-tct+jwt"}"""

    private fun fieldsOf(name: String) = CommitmentProof.commitmentOf(commitment(served(name)))

    private fun domainOf(v: CommitmentVersion) = when (v) {
        CommitmentVersion.V5 -> null
        CommitmentVersion.V6 -> SeamCrypto.COMMITMENT_DIGEST_DOMAIN_V6
        CommitmentVersion.V7 -> SeamCrypto.COMMITMENT_DIGEST_DOMAIN_V7
        CommitmentVersion.V8 -> SeamCrypto.COMMITMENT_DIGEST_DOMAIN_V8
    }

    /** [c] under a certified [v] token with [header]. */
    private fun tokenFor(v: CommitmentVersion, c: Commitment, header: String = v8Header) = token(
        auditSeed, auditIssuer, auditJti, SeamCrypto.recomputeCommitmentDigest(v, c, true), domainOf(v), header,
    )

    /** F1: a v8 Gate digest beside no Gate body is refused, never read as a digest-only Gate. */
    @Test
    fun audit188GateDigestWithoutItsBody() {
        val c = fieldsOf("gate_and_document")
        val jws = tokenFor(CommitmentVersion.V8, c)
        assertTrue(SeamCrypto.verifyTct(auditIssuer, jws, c, SealKeyTokens.IAT + 1))
        val stripped = c.copy(certificateDigest = GateBlockV3.gateSealDigest(c.gateV2!!), gateV2 = null)
        assertFalse(SeamCrypto.verifyTct(auditIssuer, jws, stripped, SealKeyTokens.IAT + 1))
        assertThrows(RuntimeException::class.java) {
            SeamCrypto.recomputeCommitmentDigest(CommitmentVersion.V8, stripped, true)
        }
    }

    /** F2: items, critical types and a requester are refused on a v5, v6 or v7 statement. */
    @Test
    fun audit188PublicFieldNeedsV8() {
        val c = fieldsOf("gate_and_document")
        val v7 = tokenFor(CommitmentVersion.V7, c)
        assertTrue(SeamCrypto.verifyTct(auditIssuer, v7, c, SealKeyTokens.IAT + 1))
        val added = listOf(
            c.copy(items = fieldsOf("hashes_only").items),
            c.copy(items = SealedItems.Field(ByteArray(32), listOf(0x8001L))),
            c.copy(requester = fieldsOf("hash_only_requester").requester),
        )
        val older = CommitmentVersion.entries.filter { it != CommitmentVersion.V8 }
        // Without a Gate, so no other version rule can refuse first.
        val bare = c.copy(certificateDigest = null, gateV2 = null, items = null, requester = null)
        for (a in added) {
            assertFalse(SeamCrypto.verifyTct(auditIssuer, v7, a, SealKeyTokens.IAT + 1))
            val plain = bare.copy(items = a.items, requester = a.requester)
            for (v in older) {
                assertEquals("public_field_needs_v8", ruleOf { SeamCrypto.recomputeCommitmentDigest(v, plain, true) }, v.name)
            }
        }
        for (f in listOf(
            CommitmentDigestFields(itemsHash = ByteArray(32)),
            CommitmentDigestFields(criticalTypes = listOf(0x8001L)),
            CommitmentDigestFields(requesterHash = ByteArray(32)),
        )) {
            for (v in older) {
                assertEquals("public_field_needs_v8", ruleOf { SeamCrypto.commitmentDigest(v, bare, f) }, v.name)
            }
        }
    }

    /** F4: the last second a Long holds still finds its millisecond. */
    @Test
    fun audit188SealedAtTheLastMillisecond() {
        val jti = SeamCrypto.tctJti(auditDecision, Long.MAX_VALUE)
        val last = SeamCrypto.TctEnvelope(9223372036854775L, jti, CommitmentVersion.V8, "")
        assertEquals(Long.MAX_VALUE, CommitmentProof.sealedAtMs(auditDecision, last))
        val past = SeamCrypto.TctEnvelope(9223372036854776L, jti, CommitmentVersion.V8, "")
        assertThrows(CommitmentProofRefused::class.java) { CommitmentProof.sealedAtMs(auditDecision, past) }
    }

    /** F5: a v8 statement's protected header is exactly these bytes; an older one's is read as before. */
    @Test
    fun audit188ExactHeaderForV8() {
        val c = fieldsOf("gate_and_document")
        for (header in listOf(
            """{"typ":"aitp-tct+jwt","alg":"EdDSA"}""",
            """{"alg":"EdDSA","typ":"aitp-tct+jwt","crit":["x"]}""",
        )) {
            val v8 = tokenFor(CommitmentVersion.V8, c, header)
            assertFalse(SeamCrypto.verifyTct(auditIssuer, v8, c, SealKeyTokens.IAT + 1), header)
            val proof = commitment(served("gate_and_document"))
            proof.add("signed_artifact", ints(v8.toByteArray()))
            assertEquals("tct_header", ruleOf { auditVerify(proof.toString()) }, header)
            val v7 = tokenFor(CommitmentVersion.V7, c, header)
            assertTrue(SeamCrypto.verifyTct(auditIssuer, v7, c, SealKeyTokens.IAT + 1), header)
        }
        assertTrue(SeamCrypto.verifyTct(auditIssuer, tokenFor(CommitmentVersion.V8, c), c, SealKeyTokens.IAT + 1))
    }

    /** F8: a held item answers no to a salt of the wrong length, and a proof covers 1..=16 MiB. */
    @Test
    fun audit188PartProofBounds() {
        val salt = ByteArray(32)
        val plain = "hello".toByteArray()
        val proof = SealedItems.partProof(salt, 1, 1, plain)
        val held = SealedItems.Held(1, 1, 0, plain.size.toLong(), 42, proof, ByteArray(32))
        assertTrue(held.proves(salt, plain))
        assertFalse(held.proves(ByteArray(31), plain))
        assertFalse(held.proves(ByteArray(33), plain))
        val big = SealedItems.Held(1, 1, 0, 16_777_217L, 42, proof, ByteArray(32))
        assertFalse(big.proves(salt, ByteArray(16_777_217)))
        assertThrows(IllegalArgumentException::class.java) { SealedItems.partProof(salt, 1, 1, ByteArray(0)) }
        assertThrows(IllegalArgumentException::class.java) { SealedItems.partProof(salt, 1, 1, ByteArray(16_777_217)) }
        assertEquals(32, SealedItems.partProof(salt, 1, 1, ByteArray(16_777_216)).size)
    }

    private companion object {
        /** The cases of one difference: the vector's name, ours, and the cases that have it. */
        fun named(vector: String, ours: String, vararg cases: String) = cases.associateWith { vector to ours }

        /** The public function has said this since v7. */
        val TOKEN_BINDING_NAMES = named(
            "decision_binding", "record_v7_decision_binding",
            "another_decision", "another_placement", "another_tenant", "iat_negative", "iat_one_second_later",
            "length_little_endian", "ms_after_the_second", "ms_before_the_second", "no_length_before_the_id",
            "not_derived_at_all", "other_name_for_the_hash", "time_in_seconds", "time_little_endian",
            "uuid_marks_not_set",
        )

        /** The statement rules keep the names of the v6 vector. */
        val STATEMENT_NAMES =
            named("statement_digest_form", "statement_digest_not_lowercase_hex", "digest_63", "digest_upper_case") +
                named(
                    "statement_domain_unknown", "statement_domain_not_v6",
                    "domain_upper_case", "domain_v5", "domain_with_space", "v9",
                ) +
                named("statement_member_type", "statement_domain_not_v6", "domain_not_a_string") +
                named(
                    "statement_doubled_member", "statement_duplicate_member",
                    "doubled_member", "doubled_member_deep_in_ext", "doubled_member_elsewhere_in_ext",
                    "doubled_member_escaped",
                ) +
                named("statement_json", "statement_not_json", "not_json") +
                named("statement_member_set", "statement_missing", "statement_absent") +
                named("statement_member_set", "statement_not_object", "statement_not_an_object")

        val PUBLIC_FORM_NAMES =
            // The public function has said this since v5.
            named(
                "digest_mismatch", "commitment_digest_mismatch",
                "hidden_unknown_item_type_left_out", "hidden_held_content_left_out", "items_cut_out",
                "requester_cut_out", "items_hash_changed", "requester_hash_changed", "explanation_and_digest_changed",
                "gate_cut_out", "selection_cut_out", "selection_added", "selection_other_winner",
                "selection_other_weight", "selection_other_minimum", "selection_participants_in_another_order",
                "selection_context_hash_left_out", "wire_last_value_counts_and_is_wrong",
                "wire_last_value_counts_in_a_piece", "wire_selection_second_piece_adds",
            ) +
                // The shared check of the older hash fields.
                named("digest_length", "slot_length_not_32", "document_hash_31_bytes", "document_hash_empty") +
                // The Gate body decoder says what is wrong with the form.
                named("gate_body_form", "gate_v2_truncated", "gate_body_one_byte", "gate_body_cut_off") +
                named("gate_body_form", "gate_v3_truncated", "gate_body_one_byte_v3") +
                named("gate_body_form", "gate_v2_trailing_bytes", "gate_body_one_byte_more") +
                named("gate_body_form", "gate_v3_not_canonical", "gate_body_answer_v3_without_a_unit") +
                // The JSON reader and the selection encoder refuse these before any selection rule.
                named(
                    "selection_body", "proof_malformed",
                    "selection_rules_digest_31_bytes", "selection_rules_digest_empty", "selection_empty_message",
                ) +
                named(
                    "selection_body", "commitment_unreadable",
                    "selection_weights_not_rising", "selection_weight_twice", "selection_without_a_winner",
                ) +
                // The voter records of all entries are checked first, with the runtime's names.
                named("person_decision_malformed", "Missing", "person_entry_without_a_voter_record") +
                named("person_decision_malformed", "UnsupportedMethod", "person_not_signed_by_the_person") +
                named(
                    "person_decision_signature", "BadSignature",
                    "person_reason_changed", "person_signed_with_another_key",
                ) +
                named("person_decision_window", "Malformed", "person_accepted_after_the_end") +
                // Two rules are broken, and this reader checks the other one first.
                named("gate_body_form", "explanation_digest_mismatch", "order_gate_body_before_explanation") +
                named("selection_body", "unknown_item", "order_selection_before_items") +
                named("person_decision_without_route", "unknown_item", "person_order_route_before_items") +
                named("person_decision_without_route", "seal_unit_ref_mismatch", "person_entry_on_a_delegate_answer")

        /**
         * Accepted by the page, which leaves the meaning of these parts to other pages; refused here, as under v7.
         * The digest is compared before any of these rules, so each of these cases has matched it.
         */
        val STRICTER: Map<String, String> = mapOf(
            // A vote, an objection or a ballot needs a voter record.
            "explanation" to "Missing",
            "selection_with_everything" to "Missing",
            "person_decided_with_everything" to "Missing",
            // The winner is recomputed, and these have no proposals and votes to do it from.
            "selection" to "selection_malformed",
            "selection_defaults_left_out" to "selection_malformed",
            "selection_two_weights" to "selection_malformed",
            "selection_context_without_hash" to "selection_malformed",
            "wire_selection_in_two_pieces" to "selection_malformed",
            // The unit reference does not hash to the unit of the answer.
            "person_not_asked" to "seal_unit_ref_mismatch",
        )
    }
}
