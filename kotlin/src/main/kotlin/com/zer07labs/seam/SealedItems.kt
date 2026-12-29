package com.zer07labs.seam

import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import java.math.BigDecimal
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * What a reader could learn about the content of a sealed record. [wire] is the word an API or a report carries.
 * Only a record that verifies and is [COMPLETE] is an answer.
 */
enum class ContentState(val wire: String) {
    /** The content was erased. */
    ERASED("erased"),

    /** An item says "refuse what you do not know", and this reader does not know it. */
    UNKNOWN_ITEM("unknown_item"),

    /** The record has content that was not shown to this reader. */
    NOT_SHOWN("not_shown"),

    /** The content should be there and is not. */
    MISSING("missing"),

    /** The content cannot be fetched at the moment. */
    NOT_AVAILABLE_NOW("not_available_now"),

    /** Nothing is missing. */
    COMPLETE("complete"),
    ;

    companion object {
        /** Whether [word] says complete. A word from a later version, or none, never does. */
        @JvmStatic
        fun isComplete(word: String?): Boolean = word == COMPLETE.wire
    }
}

/**
 * The items of a sealed record: a decoded `0x08` body. [criticalTypes] are the types a reader must refuse when it
 * does not know them, each once and rising; [hash] is the items hash that the v8 digest seals.
 */
class SealedItems private constructor(val items: List<Item>, val criticalTypes: List<Long>, val hash: ByteArray) {
    /** One item. [kind] is `held`, `reference`, `decision`, `decided_amount`, `must_refuse`, `customer_box` or `unknown`. */
    sealed interface Item {
        val type: Int
        val kind: String
    }

    /**
     * Content held in the content store and sealed here by [proof]. [storedHash] is the hash of the stored bytes,
     * [plainLength] the length of the content itself.
     */
    class Held(
        val role: Int,
        val media: Int,
        val messageNumber: Long,
        val plainLength: Long,
        val storedLength: Long,
        val proof: ByteArray,
        val storedHash: ByteArray,
    ) : Item {
        override val type: Int get() = HELD
        override val kind: String get() = "held"

        /** Whether [plain] is this item's content, given the item's [salt] from [ItemSecrets]. */
        fun proves(salt: ByteArray, plain: ByteArray): Boolean =
            salt.size == 32 && plain.size in 1..MAX_PLAIN && plain.size.toLong() == plainLength &&
                role in 0..0xFF && media in 0..0xFFFF &&
                MessageDigest.isEqual(partProof(salt, role, media, plain), proof)
    }

    /** Something in another system. [hash] is of its content, or `null`. */
    class Reference(val system: String, val id: String, val hash: ByteArray?) : Item {
        override val type: Int get() = REFERENCE
        override val kind: String get() = "reference"
    }

    /** Another decision, and its [relation] to this one. */
    class Decision(val relation: Int, val id: String, val hash: ByteArray?) : Item {
        override val type: Int get() = DECISION
        override val kind: String get() = "decision"
    }

    /**
     * What the caller stated the amount of the decision to be. [action] says what the amount is of; it is not
     * compared with the action of the record. [amount] is `null` for "no amount", which is not 0.
     */
    class DecidedAmount(val action: String, val amount: Amount?) : Item {
        override val type: Int get() = DECIDED_AMOUNT
        override val kind: String get() = "decided_amount"
    }

    /**
     * [number] / 10^[decimals] of [unit]. A direction is part of the action, so [number] is never negative.
     * As text it has all its decimals: `1250.00 EUR`.
     */
    data class Amount(val number: Long, val decimals: Int, val unit: String) {
        /** Whether the unit is a currency (three capitals). */
        val money: Boolean get() = CURRENCY_FORM.matches(unit)

        override fun toString(): String = BigDecimal.valueOf(number, decimals).toPlainString() + " " + unit
    }

    /** The decided amount, `null` when the record states none. */
    val decidedAmount: DecidedAmount? get() = items.firstNotNullOfOrNull { it as? DecidedAmount }

    /** An item whose type has no meaning here; its bytes are kept as they are. */
    class Other(override val type: Int, val value: ByteArray) : Item {
        override val kind: String
            get() = when (type) {
                in 0x8000..0xFFFF -> "must_refuse"
                in 0x4000..0x4FFF -> "customer_box"
                else -> "unknown"
            }
    }

    /**
     * `items` of a served v8 commitment: the items [digest], the [criticalTypes], and the body when the server
     * shows it ([raw]).
     */
    class Field(val digest: ByteArray, val criticalTypes: List<Long>, val raw: ByteArray? = null) {
        /** The served forms agree with each other. The digest then ties them to the signature. */
        internal fun check() {
            checkHash(digest, NONE_HASH, "items_hash_missing")
            requireCriticalTypes(criticalTypes)
            val body = decode(raw ?: return)
            if (!body.hash.contentEquals(digest)) throw CommitmentRefusal("items_hash_mismatch")
            if (body.criticalTypes != criticalTypes) throw CommitmentRefusal("critical_types_mismatch")
        }

        /** Held content is sealed by its proof only, so the items alone never show it. */
        internal val contentState: ContentState
            get() = if (raw == null || HELD.toLong() in criticalTypes) ContentState.NOT_SHOWN else ContentState.COMPLETE
    }

    /** Whether an item must be refused by this reader: a critical type it does not know. */
    val unknownItem: Boolean get() = hasUnknown(criticalTypes)

    /** Refuses (`unknown_item`) when [unknownItem]: the record then means something this reader cannot tell. */
    fun requireKnown() = requireKnown(criticalTypes)

    companion object {
        const val REFERENCE = 1
        const val DECISION = 2
        const val DECIDED_AMOUNT = 3
        const val HELD = 0x8001

        private const val MAX_BODY = 4096
        private const val HELD_LENGTH = 79
        private val HASH_DOMAIN = "seam-items:v1".toByteArray(Charsets.US_ASCII)
        private val PROOF_DOMAIN = "seam.part.v1".toByteArray(Charsets.US_ASCII)

        private val CURRENCY_FORM = Regex("[A-Z]{3}")
        private val UNIT_FORM = Regex("[a-z][a-z0-9_]{0,31}")

        // ISO 4217 list one, published 2026-09-17. The table only grows, and the decimals of a code never change.
        private val CURRENCIES: Map<String, Int> = mapOf(
            0 to "BIF CLP DJF GNF ISK JPY KMF KRW PYG RWF UGX UYI VND VUV XAF XOF XPF",
            2 to "AED AFN ALL AMD AOA ARS AUD AWG AZN BAM BBD BDT BMD BND BOB BOV BRL BSD " +
                "BTN BWP BYN BZD CAD CDF CHE CHF CHW CNY COP COU CRC CUP CVE CZK DKK DOP " +
                "DZD EGP ERN ETB EUR FJD FKP GBP GEL GHS GIP GMD GTQ GYD HKD HNL HTG HUF " +
                "IDR ILS INR IRR JMD KES KGS KHR KPW KYD KZT LAK LBP LKR LRD LSL MAD MDL " +
                "MGA MKD MMK MNT MOP MRU MUR MVR MWK MXN MXV MYR MZN NAD NGN NIO NOK NPR " +
                "NZD PAB PEN PGK PHP PKR PLN QAR RON RSD RUB SAR SBD SCR SDG SEK SGD SHP " +
                "SLE SOS SRD SSP STN SVC SYP SZL THB TJS TMT TOP TRY TTD TWD TZS UAH USD " +
                "USN UYU UZS VED VES WST XAD XCD XCG YER ZAR ZMW ZWG",
            3 to "BHD IQD JOD KWD LYD OMR TND",
            4 to "CLF UYW",
        ).flatMap { (decimals, codes) -> codes.split(" ").map { it to decimals } }.toMap()

        /** The decimals of a currency; `null` for a code that is not in this SDK's table. */
        @JvmStatic
        fun currencyDecimals(code: String): Int? = CURRENCIES[code]

        /** The items hash of a record without items. */
        internal val NONE_HASH: ByteArray = bodyHash(HASH_DOMAIN, ByteArray(0))

        /**
         * Decodes an items body strictly. Throws [CommitmentRefusal]; an unknown item is not a refusal here.
         * At most one item is a decided amount (`amount_twice`). `amount_currency_unknown` says nothing against
         * the record: its currency may be younger than this SDK. Show it as "not verified", never as forged.
         */
        @JvmStatic
        fun decode(body: ByteArray): SealedItems {
            if (body.size > MAX_BODY) throw CommitmentRefusal("items_too_long")
            val r = Reader(body, 0, "items_truncated")
            if (r.u8() != 1) throw CommitmentRefusal("items_version")
            r.take(32u) // the salt: it only keeps the hash from being guessed
            val count = r.u8()
            if (count !in 1..16) throw CommitmentRefusal("items_count")
            var previous = ByteArray(0)
            val items = List(count) {
                val type = r.be(2).toInt()
                val value = r.take(r.be(2).toULong())
                val item = itemOf(type, value)
                val order = byteArrayOf((type shr 8).toByte(), type.toByte()) + value
                if (java.util.Arrays.compareUnsigned(previous, order) >= 0) throw CommitmentRefusal("items_order")
                previous = order
                item
            }
            r.done("items_trailing")
            val amounts = items.filterIsInstance<DecidedAmount>()
            if (amounts.size > 1) throw CommitmentRefusal("amount_twice")
            // Last, so that it is only said of a body without any other fault.
            val amount = amounts.firstOrNull()?.amount
            if (amount != null && amount.money && currencyDecimals(amount.unit) == null) {
                throw CommitmentRefusal("amount_currency_unknown")
            }
            val critical = items.map { it.type.toLong() }.filter { it >= 0x8000 }.distinct()
            return SealedItems(items, critical, bodyHash(HASH_DOMAIN, body))
        }

        private fun itemOf(type: Int, value: ByteArray): Item {
            val r = Reader(value, 0, "item_value")
            val item = when (type) {
                HELD -> {
                    if (value.size != HELD_LENGTH) throw CommitmentRefusal("item_value")
                    val held = Held(r.u8(), r.be(2).toInt(), r.be(4), r.be(4), r.be(4), r.take(32u), r.take(32u))
                    // 42 bytes is the least a stored part can be: its nonce, its tag and one more.
                    if (held.role == 0 || held.media == 0 || held.plainLength == 0L || held.storedLength < 42) {
                        throw CommitmentRefusal("item_value")
                    }
                    held
                }
                REFERENCE -> Reference(name(r), name(r), optionalHash(r))
                DECISION -> {
                    val relation = r.u8()
                    if (relation == 0) throw CommitmentRefusal("item_value")
                    Decision(relation, name(r), optionalHash(r))
                }
                DECIDED_AMOUNT -> DecidedAmount(name(r), optionalAmount(r))
                else -> return Other(type, value)
            }
            r.done("item_value")
            return item
        }

        private fun optionalAmount(r: Reader): Amount? {
            when (r.u8()) {
                0 -> return null
                1 -> Unit
                else -> throw CommitmentRefusal("item_value")
            }
            val a = Amount(r.be64().toLong(), r.u8(), name(r))
            // One form of each value. A currency that is not in the table is refused last, by decode.
            val good = if (a.money) {
                currencyDecimals(a.unit).let { it == null || it == a.decimals }
            } else {
                UNIT_FORM.matches(a.unit) && (a.decimals == 0 || a.number % 10 != 0L)
            }
            if (!good || a.number < 0 || a.decimals > 18) throw CommitmentRefusal("item_value")
            return a
        }

        private fun name(r: Reader): String {
            val raw = r.take(r.u8().toULong())
            if (raw.isEmpty()) throw CommitmentRefusal("item_value")
            return strictUtf8(raw, "item_value")
        }

        private fun optionalHash(r: Reader): ByteArray? = when (r.u8()) {
            0 -> null
            1 -> r.take(32u)
            else -> throw CommitmentRefusal("item_value")
        }

        /** The most content one proof covers, in bytes (16 MiB), as the runtime. */
        const val MAX_PLAIN = 16_777_216

        /**
         * The proof an item seals of one piece of content: HMAC-SHA256 under the item's 32-byte [salt], over its
         * [role], its [media] type, its length and its bytes.
         */
        @JvmStatic
        fun partProof(salt: ByteArray, role: Int, media: Int, plain: ByteArray): ByteArray {
            require(salt.size == 32) { "the salt is 32 bytes" }
            require(plain.size in 1..MAX_PLAIN) { "the content is 1 to 16,777,216 bytes" }
            require(role in 0..0xFF && media in 0..0xFFFF) { "the role is one byte and the media type two" }
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(salt, "HmacSHA256"))
            mac.update(PROOF_DOMAIN)
            mac.update(byteArrayOf(role.toByte(), (media shr 8).toByte(), media.toByte()))
            mac.update(java.nio.ByteBuffer.allocate(4).putInt(plain.size).array())
            return mac.doFinal(plain)
        }

        /** The types a digest may name: each of the class a reader must refuse, once, rising. */
        internal fun requireCriticalTypes(types: List<Long>) {
            if (types.any { it !in 0x8000L..0xFFFFL } || types.zipWithNext().any { (a, b) -> a >= b }) {
                throw CommitmentRefusal("critical_types_form")
            }
        }

        private fun hasUnknown(criticalTypes: List<Long>): Boolean = criticalTypes.any { it != HELD.toLong() }

        internal fun requireKnown(criticalTypes: List<Long>) {
            if (hasUnknown(criticalTypes)) throw CommitmentRefusal("unknown_item")
        }
    }
}

/** The keys and salts of the held items: a decoded `0x09` body. Whoever holds it can open the content. */
class ItemSecrets private constructor(val secrets: List<Secret>) {
    /** The secrets of the item at [position] (from 0) in [SealedItems.items]. */
    class Secret(val position: Int, val key: ByteArray, val salt: ByteArray)

    companion object {
        /** Decodes a secrets body strictly; it must have exactly one entry per held item of [items], in order. */
        @JvmStatic
        fun decode(body: ByteArray, items: SealedItems): ItemSecrets {
            val r = Reader(body, 0, "secrets_truncated")
            if (r.u8() != 1) throw CommitmentRefusal("secrets_version")
            val count = r.u8()
            if (count !in 1..16) throw CommitmentRefusal("secrets_count")
            val secrets = List(count) { Secret(r.u8(), r.take(32u), r.take(32u)) }
            r.done("secrets_trailing")
            if (secrets.map { it.position } != items.items.indices.filter { items.items[it] is SealedItems.Held }) {
                throw CommitmentRefusal("secrets_positions")
            }
            return ItemSecrets(secrets)
        }
    }
}

/** Who asked for the decision: a decoded `0x0A` body. [hash] is the requester hash that the v8 digest seals. */
class SealedRequester private constructor(val kind: Int, val id: String, val hash: ByteArray) {
    /** `requester` of a served v8 commitment: the [digest], and the body when the server shows it ([raw]). */
    class Field(val digest: ByteArray, val raw: ByteArray? = null) {
        internal fun check() {
            checkHash(digest, NONE_HASH, "requester_hash_missing")
            if (!decode(raw ?: return).hash.contentEquals(digest)) throw CommitmentRefusal("requester_hash_mismatch")
        }
    }

    companion object {
        private val HASH_DOMAIN = "seam-requester:v1".toByteArray(Charsets.US_ASCII)

        /** The requester hash of a record that names none. */
        internal val NONE_HASH: ByteArray = bodyHash(HASH_DOMAIN, ByteArray(0))

        /** Decodes a requester body strictly. Throws [CommitmentRefusal]. */
        @JvmStatic
        fun decode(body: ByteArray): SealedRequester {
            val r = Reader(body, 0, "requester_value")
            if (r.u8() != 1) throw CommitmentRefusal("requester_version")
            r.take(32u) // the salt
            val kind = r.u8()
            val id = r.rest()
            if (kind == 0 || id.isEmpty()) throw CommitmentRefusal("requester_value")
            return SealedRequester(kind, strictUtf8(id, "requester_value"), bodyHash(HASH_DOMAIN, body))
        }
    }
}

/** The `items` and `requester` objects of a proof JSON. Every fault of their form is `json_field`. */
internal object SealedObjects {
    /** How the JSON writes bytes: the REST API as integer arrays, a bundle as lowercase hex. */
    enum class Form { REST, BUNDLE }

    /** A named member must have a value: unlike the older members, `null` is not the same as absent. */
    fun read(c: JsonObject, form: Form): Pair<SealedItems.Field?, SealedRequester.Field?> {
        val items = c.member("items")?.let {
            val o = it as? JsonObject ?: throw fault()
            val types = o.member("critical_types") as? JsonArray ?: throw fault()
            SealedItems.Field(
                bytes(o.member("digest"), form) ?: throw fault(),
                types.map { t -> number(t, 0xFFFF_FFFFL) },
                bytes(o.member("raw"), form),
            )
        }
        val requester = c.member("requester")?.let {
            val o = it as? JsonObject ?: throw fault()
            SealedRequester.Field(bytes(o.member("digest"), form) ?: throw fault(), bytes(o.member("raw"), form))
        }
        return items to requester
    }

    private fun fault() = CommitmentRefusal("json_field")

    private fun JsonObject.member(key: String): JsonElement? =
        this[key]?.also { if (it.isJsonNull) throw fault() }

    private fun number(e: JsonElement, max: Long): Long {
        if (!e.isJsonPrimitive || !e.asJsonPrimitive.isNumber) throw fault()
        return CommitmentProof.INTEGER.takeIf { it.matches(e.asString) }?.let { e.asString.toLongOrNull() }
            ?.takeIf { it <= max } ?: throw fault()
    }

    private fun bytes(e: JsonElement?, form: Form): ByteArray? = when {
        e == null -> null
        form == Form.REST -> {
            val a = e as? JsonArray ?: throw fault()
            ByteArray(a.size()) { number(a[it], 255).toByte() }
        }
        e.isJsonPrimitive && e.asJsonPrimitive.isString ->
            CommitmentProof.lowercaseHex(e.asString) ?: throw fault()
        else -> throw fault()
    }
}

/** `SHA-256(be64(len) ‖ domain ‖ body)`. */
private fun bodyHash(domain: ByteArray, body: ByteArray): ByteArray =
    MessageDigest.getInstance("SHA-256").run {
        update(java.nio.ByteBuffer.allocate(8).putLong(domain.size.toLong()).array())
        update(domain)
        digest(body)
    }

/** A served hash: there, 32 bytes, and not the hash of nothing, which only an absent object says. */
private fun checkHash(digest: ByteArray, none: ByteArray, missing: String) {
    if (digest.isEmpty()) throw CommitmentRefusal(missing)
    if (digest.size != 32) throw CommitmentRefusal("digest_length")
    if (digest.contentEquals(none)) throw CommitmentRefusal("public_empty_field")
}

private typealias Reader = SeamCrypto.Reader

private fun strictUtf8(raw: ByteArray, rule: String): String = SeamCrypto.strictUtf8(raw, rule)
