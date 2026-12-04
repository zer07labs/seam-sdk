package com.zer07labs.seam

import com.google.protobuf.InvalidProtocolBufferException
import com.google.rpc.ErrorInfo
import io.grpc.CallOptions
import io.grpc.Channel
import io.grpc.ClientCall
import io.grpc.ClientInterceptor
import io.grpc.ForwardingClientCall
import io.grpc.Metadata
import io.grpc.MethodDescriptor
import io.grpc.Status
import io.grpc.protobuf.StatusProto

/**
 * The `x-seam-tenant` routing hint on every seam.api.v1 call, and the runtime's WRONG_CELL refusal
 * (seam-runtime k8s P15, D123). Mirrors Python's `seam_sdk.tenant`.
 *
 * seam-cell-router routes each call to the cell where the caller's tenant lives. IssueChallenge, Admit
 * and RunDecision carry no tenant before authentication, so the router reads it from this header, on
 * every call. It is a routing hint, never authority: the cell still derives the tenant from identity and
 * refuses a misrouted call FAILED_PRECONDITION reason WRONG_CELL. Install it on the channel the generated
 * stubs run over: `ClientInterceptors.intercept(channel, TenantRouting.interceptor("acme"))`. A channel
 * straight to its cell (no router in front) needs none of this.
 */
object TenantRouting {
    /** The request header seam-cell-router routes on (D123). */
    const val TENANT_HEADER = "x-seam-tenant"

    /** The ErrorInfo domain every Seam refusal carries. */
    const val SEAM_ERROR_DOMAIN = "seam.zer07labs.com"

    /**
     * ErrorInfo reason of a FAILED_PRECONDITION refusal: the call reached a cell that does not hold the
     * caller's tenant (runtime 0.58.0). Its metadata names the `cell` that answered and the fleet root it
     * routed by (`root_snapshot_id`, `root_generated_at`). Never retryable: the same call to the same
     * endpoint reaches the same cell; the remedy is the routing.
     */
    const val WRONG_CELL_REASON = "WRONG_CELL"

    /**
     * The ErrorInfo reason of a FAILED_PRECONDITION refusal with RetryInfo: the caller's tenant is moving
     * between cells (runtime 0.59.0, k8s P16). Its metadata names the `move_id` and the `target_cell`.
     * Retryable after the RetryInfo delay: the refusal lands before any write. Once the tenant flips,
     * the source cell answers WRONG_CELL instead.
     */
    const val TENANT_MOVING_REASON = "TENANT_MOVING"

    /**
     * The ErrorInfo reason of a FAILED_PRECONDITION refusal with no RetryInfo: the control plane drained the
     * agent version an OpenSession or RunDecision was admitted under, and the drain floor passed the snapshot
     * generation it was admitted at (seam-runtime DC2 S5). Only those two verbs return it; nothing was
     * registered or sealed. Its metadata names `admitted_generation` and `floor_generation` (decimal
     * strings). Never retryable as the same call: REOPEN once, re-issuing the call with a fresh challenge and
     * presentation (same session id); the runtime resolves the current version itself.
     */
    const val VERSION_DRAINED_REASON = "VERSION_DRAINED"

    /**
     * The ErrorInfo reason of a FAILED_PRECONDITION refusal with RetryInfo (Authorize D3): the runtime
     * reached a commit-time refusal (a policy or scope denial) but could not write its chained audit
     * entry, so the refusal is not delivered as final. The call applied nothing. Never an allow: no fail
     * policy may run the action on it. Retryable after the RetryInfo delay (1 s on most paths; Authorize
     * and Admit draw it per refusal from [0.5 s, 1.5 s), seam-runtime FAILOPEN-2); the retry is evaluated
     * afresh. A replay-guarded write's request proof was burned at admission, so a retry must sign under
     * a fresh admission ticket. Select on this reason, never the message.
     */
    const val REFUSAL_UNRECORDED_REASON = "REFUSAL_UNRECORDED"

    /**
     * The ErrorInfo reason (domain seam.zer07labs.com) of an UNAVAILABLE (HTTP 503) refusal with no
     * RetryInfo: the tenant's key custody refused to open a key (a KEK revoked or disabled, a KMS unreachable).
     * Deliberately not classified retryable on its
     * own: on a write, the refusal's side effects are the call's to judge.
     */
    const val KEY_ACCESS_DENIED_REASON = "KEY_ACCESS_DENIED"

    private val KEY: Metadata.Key<String> = Metadata.Key.of(TENANT_HEADER, Metadata.ASCII_STRING_MARSHALLER)

    /**
     * An interceptor that attaches `x-seam-tenant: tenant` to every call, unary and streaming. A call that
     * already names the header keeps its own value.
     *
     * @throws IllegalArgumentException for an empty tenant, which is refused rather than sent
     */
    fun interceptor(tenant: String): ClientInterceptor {
        require(tenant.isNotEmpty()) {
            "tenant must be this caller's enrolled tenant id (non-empty); omit the interceptor to send no " +
                "x-seam-tenant header"
        }
        return object : ClientInterceptor {
            override fun <Q, R> interceptCall(
                method: MethodDescriptor<Q, R>,
                options: CallOptions,
                next: Channel,
            ): ClientCall<Q, R> =
                object : ForwardingClientCall.SimpleForwardingClientCall<Q, R>(next.newCall(method, options)) {
                    override fun start(listener: Listener<R>, headers: Metadata) {
                        if (!headers.containsKey(KEY)) headers.put(KEY, tenant)
                        super.start(listener, headers)
                    }
                }
        }
    }

    /**
     * The Seam-domain ErrorInfo on [t]'s status, or `null`. Its metadata holds the refusal's structured
     * facts, unfiltered. A malformed detail reads as absent.
     */
    fun errorInfo(t: Throwable): ErrorInfo? {
        val st = StatusProto.fromThrowable(t) ?: return null
        for (d in st.detailsList) {
            if (!d.`is`(ErrorInfo::class.java)) continue
            val info =
                try {
                    d.unpack(ErrorInfo::class.java)
                } catch (e: InvalidProtocolBufferException) {
                    return null
                }
            if (info.domain == SEAM_ERROR_DOMAIN) return info
        }
        return null
    }

    /** Whether [t] is the runtime's WRONG_CELL refusal. Never retry it. */
    fun isWrongCell(t: Throwable): Boolean =
        Status.fromThrowable(t).code == Status.Code.FAILED_PRECONDITION &&
            errorInfo(t)?.reason == WRONG_CELL_REASON

    /** Whether [t] is the runtime's TENANT_MOVING refusal. Retry it after the RetryInfo delay. */
    fun isTenantMoving(t: Throwable): Boolean =
        Status.fromThrowable(t).code == Status.Code.FAILED_PRECONDITION &&
            errorInfo(t)?.reason == TENANT_MOVING_REASON

    /** Whether [t] is the runtime's VERSION_DRAINED refusal. Never resend it: reopen once. */
    fun isVersionDrained(t: Throwable): Boolean =
        Status.fromThrowable(t).code == Status.Code.FAILED_PRECONDITION &&
            errorInfo(t)?.reason == VERSION_DRAINED_REASON

    /**
     * Whether [t] is the runtime's REFUSAL_UNRECORDED refusal. Retry it after the RetryInfo delay, under
     * a fresh admission ticket; never treat it as an allow.
     */
    fun isRefusalUnrecorded(t: Throwable): Boolean =
        Status.fromThrowable(t).code == Status.Code.FAILED_PRECONDITION &&
            errorInfo(t)?.reason == REFUSAL_UNRECORDED_REASON

    /**
     * Whether [t] is the one miss of SeamAuthorization/GetAuthorizeRecord (runtime 0.153.0, R5b): NOT_FOUND
     * for an unknown id, another tenant's id, an id outside the caller's namespace scope, an expired or erased
     * record, a tenant whose authorize_records section is absent or refused, an unenrolled caller, and
     * (subject enforcement off) a call with no proven subject. The runtime makes these indistinguishable on
     * purpose and its message never echoes the id: this reads the status code only, never the text. Not
     * retryable. Apply it only to an error GetAuthorizeRecord returned; other verbs' NOT_FOUND means other
     * things.
     */
    fun isAuthorizeRecordNotFound(t: Throwable?): Boolean =
        t != null && Status.fromThrowable(t).code == Status.Code.NOT_FOUND

    /**
     * Whether SeamAuthorization/GetAuthorizeRecord could not be served (UNAVAILABLE, HTTP 503): in scope, the
     * tenant's key custody refused to open the record (ErrorInfo reason KEY_ACCESS_DENIED, no RetryInfo), or
     * the transport failed. Retryable, because the read writes nothing, but only BOUNDED: cap the attempts and
     * back off. It may never clear: a key revoked or disabled stays refused until its owner restores it,
     * which may be never. Never retry it indefinitely, and never read it as a miss. (A crypto-shredded
     * tenant's records are a miss: isAuthorizeRecordNotFound.) Apply it only to an error GetAuthorizeRecord returned.
     */
    fun isAuthorizeRecordUnavailable(t: Throwable?): Boolean =
        t != null && Status.fromThrowable(t).code == Status.Code.UNAVAILABLE
}
