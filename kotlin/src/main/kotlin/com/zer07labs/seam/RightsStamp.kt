package com.zer07labs.seam

import com.google.protobuf.CodedInputStream
import java.io.IOException
import java.security.MessageDigest

/**
 * The contexts of a decision and the rights stamp among them. Vectors: `conformance/v8/stamp-vectors.json`.
 *
 * A document sent with a decision is sealed by name only. Whoever holds the document can compare: the answer says
 * whether the decision names exactly these bytes, never whether the stamp is good.
 */
object RightsStamp {
    /** The `doc_type` of a rights stamp. */
    const val DOC_TYPE = "loop.rights_stamp.v1"

    /** What a decision and a rights stamp have to do with each other. [wire] is the word a report carries. */
    enum class State(val wire: String) {
        /** The decision names exactly these bytes. */
        SEALED_HERE("sealed_here"),

        /** It names its contexts, and this stamp is not one of them. */
        NOT_IN_RECORD("not_in_record"),

        /** It has contexts, and no stamp was given. */
        NOT_SHOWN("not_shown"),

        /** It has no context, so no stamp. */
        NONE("none"),

        /** This form does not list them; the seal event covers them. */
        LOOK_ELSEWHERE("look_elsewhere"),
    }

    /** The name (ctx_ref) a decision seals for a document whose bytes came with the request. */
    @JvmStatic
    fun contextName(document: ByteArray): String {
        val text = document.joinToString(",", "{\"content\":[", "]}") { (it.toInt() and 0xff).toString() }
        val hash = MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.US_ASCII))
        return "sha256:" + hash.joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }

    /**
     * Compares the names a decision seals ([CommitmentProofReport.contexts]) with a rights stamp, given as the exact
     * bytes that were sent. `null` [contexts] are "this form does not list them", an empty list is "none"; a `null`
     * [stamp] is "none to compare". No answer changes whether the decision is verified, and none says that the stamp
     * gives the right. Bytes that are no rights stamp are refused (`not_a_stamp`).
     */
    @JvmStatic
    fun compare(contexts: List<String>?, stamp: ByteArray?): State {
        if (stamp != null && !isStamp(stamp)) throw CommitmentRefusal("not_a_stamp")
        return when {
            contexts == null -> State.LOOK_ELSEWHERE
            stamp != null -> if (contextName(stamp) in contexts) State.SEALED_HERE else State.NOT_IN_RECORD
            contexts.isEmpty() -> State.NONE
            else -> State.NOT_SHOWN
        }
    }

    // SignedDocument: 1 signed_bytes, 2 doc_type, 3 digest, 4 signatures {1 key_id, 2 signature}. Any other field is
    // passed over.
    private fun isStamp(stamp: ByteArray): Boolean =
        try {
            var docType = ""
            fields(stamp) { input, tag ->
                when (tag ushr 3) {
                    1 -> bytes(input, tag)
                    2 -> docType = text(input, tag)
                    3 -> text(input, tag)
                    4 -> fields(bytes(input, tag)) { signature, t ->
                        when (t ushr 3) {
                            1 -> text(signature, t)
                            2 -> bytes(signature, t)
                            else -> skip(signature, t)
                        }
                    }
                    else -> skip(input, tag)
                }
            }
            docType == DOC_TYPE
        } catch (e: IOException) {
            false
        }

    private fun fields(message: ByteArray, each: (CodedInputStream, Int) -> Unit) {
        val input = CodedInputStream.newInstance(message)
        while (true) {
            val tag = input.readTag()
            if (tag == 0) return
            each(input, tag)
        }
    }

    private fun bytes(input: CodedInputStream, tag: Int): ByteArray {
        if (tag and 7 != 2) throw IOException("not a length-delimited field")
        return input.readByteArray()
    }

    private fun text(input: CodedInputStream, tag: Int): String {
        if (tag and 7 != 2) throw IOException("not a length-delimited field")
        return input.readStringRequireUtf8()
    }

    private fun skip(input: CodedInputStream, tag: Int) {
        if (!input.skipField(tag)) throw IOException("a group ends that did not begin")
    }
}
