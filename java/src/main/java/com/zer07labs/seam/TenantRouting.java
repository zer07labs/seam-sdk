package com.zer07labs.seam;

import com.google.protobuf.Any;
import com.google.protobuf.InvalidProtocolBufferException;
import com.google.rpc.ErrorInfo;
import io.grpc.CallOptions;
import io.grpc.Channel;
import io.grpc.ClientCall;
import io.grpc.ClientInterceptor;
import io.grpc.ForwardingClientCall;
import io.grpc.Metadata;
import io.grpc.MethodDescriptor;
import io.grpc.Status;
import io.grpc.protobuf.StatusProto;
import java.util.Optional;

/**
 * The {@code x-seam-tenant} routing hint on every seam.api.v1 call, and the runtime's WRONG_CELL
 * refusal (seam-runtime k8s P15, D123). Mirrors Python's {@code seam_sdk.tenant}.
 *
 * <p>seam-cell-router routes each call to the cell where the caller's tenant lives. IssueChallenge,
 * Admit and RunDecision carry no tenant before authentication, so the router reads it from this
 * header, on every call. It is a routing hint, never authority: the cell still derives the tenant
 * from identity and refuses a misrouted call FAILED_PRECONDITION reason WRONG_CELL. Install it on the
 * channel the generated stubs run over:
 *
 * <pre>{@code
 * Channel routed = ClientInterceptors.intercept(channel, TenantRouting.interceptor("acme"));
 * }</pre>
 *
 * A channel straight to its cell (no router in front) needs none of this.
 */
public final class TenantRouting {
    private TenantRouting() {}

    /** The request header seam-cell-router routes on (D123). */
    public static final String TENANT_HEADER = "x-seam-tenant";

    /** The ErrorInfo domain every Seam refusal carries. */
    public static final String SEAM_ERROR_DOMAIN = "seam.zer07labs.com";

    /**
     * ErrorInfo reason of a FAILED_PRECONDITION refusal: the call reached a cell that does not hold
     * the caller's tenant (runtime 0.58.0). Its metadata names the {@code cell} that answered and the
     * fleet root it routed by ({@code root_snapshot_id}, {@code root_generated_at}). Never retryable:
     * the same call to the same endpoint reaches the same cell; the remedy is the routing.
     */
    public static final String WRONG_CELL_REASON = "WRONG_CELL";

    /**
     * The ErrorInfo reason of a FAILED_PRECONDITION refusal with RetryInfo: the caller's tenant is moving
     * between cells (runtime 0.59.0, k8s P16). Its metadata names the {@code move_id} and the
     * {@code target_cell}. Retryable after the RetryInfo delay: the refusal lands before any write. Once
     * the tenant flips, the source cell answers WRONG_CELL instead.
     */
    public static final String TENANT_MOVING_REASON = "TENANT_MOVING";

    /**
     * The ErrorInfo reason of a FAILED_PRECONDITION refusal with no RetryInfo: the control plane drained the
     * agent version an OpenSession or RunDecision was admitted under, and the drain floor passed the snapshot
     * generation it was admitted at (seam-runtime DC2 S5). Only those two verbs return it; nothing was
     * registered or sealed. Its metadata names {@code admitted_generation} and {@code floor_generation}
     * (decimal strings). Never retryable as the same call: REOPEN once, re-issuing the call with a fresh
     * challenge and presentation (same session id); the runtime resolves the current version itself.
     */
    public static final String VERSION_DRAINED_REASON = "VERSION_DRAINED";

    /**
     * The ErrorInfo reason of a FAILED_PRECONDITION refusal with RetryInfo (Authorize D3): the runtime
     * reached a commit-time refusal (a policy or scope denial) but could not write its chained audit
     * entry, so the refusal is not delivered as final. The call applied nothing. Never an allow: no fail
     * policy may run the action on it. Retryable after the RetryInfo delay (1 s on most paths; Authorize
     * and Admit draw it per refusal from [0.5 s, 1.5 s), seam-runtime FAILOPEN-2); the retry is evaluated
     * afresh. A replay-guarded write's request proof was burned at admission, so a retry must sign under
     * a fresh admission ticket. Select on this reason, never the message.
     */
    public static final String REFUSAL_UNRECORDED_REASON = "REFUSAL_UNRECORDED";

    /**
     * The ErrorInfo reason (domain seam.zer07labs.com) of an UNAVAILABLE (HTTP 503) refusal with no
     * RetryInfo: the tenant's key custody refused to open a key (a KEK revoked or disabled, a KMS unreachable).
     * Deliberately not classified retryable on its
     * own: on a write, the refusal's side effects are the call's to judge.
     */
    public static final String KEY_ACCESS_DENIED_REASON = "KEY_ACCESS_DENIED";

    private static final Metadata.Key<String> KEY =
            Metadata.Key.of(TENANT_HEADER, Metadata.ASCII_STRING_MARSHALLER);

    /**
     * An interceptor that attaches {@code x-seam-tenant: tenant} to every call, unary and streaming. A
     * call that already names the header keeps its own value.
     *
     * @throws IllegalArgumentException for a null or empty tenant, which is refused rather than sent
     */
    public static ClientInterceptor interceptor(String tenant) {
        if (tenant == null || tenant.isEmpty()) {
            throw new IllegalArgumentException(
                    "tenant must be this caller's enrolled tenant id (non-empty); omit the interceptor"
                            + " to send no x-seam-tenant header");
        }
        return new ClientInterceptor() {
            @Override
            public <Q, R> ClientCall<Q, R> interceptCall(
                    MethodDescriptor<Q, R> method, CallOptions options, Channel next) {
                return new ForwardingClientCall.SimpleForwardingClientCall<>(
                        next.newCall(method, options)) {
                    @Override
                    public void start(Listener<R> listener, Metadata headers) {
                        if (!headers.containsKey(KEY)) headers.put(KEY, tenant);
                        super.start(listener, headers);
                    }
                };
            }
        };
    }

    /**
     * The Seam-domain ErrorInfo on {@code t}'s status, if any. Its metadata holds the refusal's
     * structured facts, unfiltered. A malformed detail reads as absent.
     */
    public static Optional<ErrorInfo> errorInfo(Throwable t) {
        com.google.rpc.Status st = StatusProto.fromThrowable(t);
        if (st == null) return Optional.empty();
        for (Any d : st.getDetailsList()) {
            if (!d.is(ErrorInfo.class)) continue;
            try {
                ErrorInfo info = d.unpack(ErrorInfo.class);
                if (SEAM_ERROR_DOMAIN.equals(info.getDomain())) return Optional.of(info);
            } catch (InvalidProtocolBufferException e) {
                return Optional.empty();
            }
        }
        return Optional.empty();
    }

    /** Whether {@code t} is the runtime's WRONG_CELL refusal. Never retry it. */
    public static boolean isWrongCell(Throwable t) {
        return Status.fromThrowable(t).getCode() == Status.Code.FAILED_PRECONDITION
                && errorInfo(t).map(i -> WRONG_CELL_REASON.equals(i.getReason())).orElse(false);
    }

    /** Whether {@code t} is the runtime's TENANT_MOVING refusal. Retry it after the RetryInfo delay. */
    public static boolean isTenantMoving(Throwable t) {
        return Status.fromThrowable(t).getCode() == Status.Code.FAILED_PRECONDITION
                && errorInfo(t).map(i -> TENANT_MOVING_REASON.equals(i.getReason())).orElse(false);
    }

    /** Whether {@code t} is the runtime's VERSION_DRAINED refusal. Never resend it: reopen once. */
    public static boolean isVersionDrained(Throwable t) {
        return Status.fromThrowable(t).getCode() == Status.Code.FAILED_PRECONDITION
                && errorInfo(t).map(i -> VERSION_DRAINED_REASON.equals(i.getReason())).orElse(false);
    }

    /**
     * Whether {@code t} is the runtime's REFUSAL_UNRECORDED refusal. Retry it after the RetryInfo delay,
     * under a fresh admission ticket; never treat it as an allow.
     */
    public static boolean isRefusalUnrecorded(Throwable t) {
        return Status.fromThrowable(t).getCode() == Status.Code.FAILED_PRECONDITION
                && errorInfo(t).map(i -> REFUSAL_UNRECORDED_REASON.equals(i.getReason())).orElse(false);
    }

    /**
     * Whether {@code t} is the one miss of SeamAuthorization/GetAuthorizeRecord (runtime 0.153.0, R5b):
     * NOT_FOUND for an unknown id, another tenant's id, an id outside the caller's namespace scope, an expired
     * or erased record, a tenant whose authorize_records section is absent or refused, an unenrolled caller,
     * and (subject enforcement off) a call with no proven subject. The runtime makes these indistinguishable
     * on purpose and its message never echoes the id: this reads the status code only, never the text. Not
     * retryable. Apply it only to an error GetAuthorizeRecord returned; other verbs' NOT_FOUND means other
     * things.
     */
    public static boolean isAuthorizeRecordNotFound(Throwable t) {
        return t != null && Status.fromThrowable(t).getCode() == Status.Code.NOT_FOUND;
    }

    /**
     * Whether SeamAuthorization/GetAuthorizeRecord could not be served (UNAVAILABLE, HTTP 503): in scope, the
     * tenant's key custody refused to open the record (ErrorInfo reason KEY_ACCESS_DENIED, no RetryInfo), or
     * the transport failed. Retryable, because the read writes nothing, but only BOUNDED: cap the attempts and
     * back off. It may never clear: a key revoked or disabled stays refused until its owner restores it,
     * which may be never. Never retry it indefinitely, and never read it as a miss. (A crypto-shredded
     * tenant's records are a miss: isAuthorizeRecordNotFound.) Apply it only to an error GetAuthorizeRecord returned.
     */
    public static boolean isAuthorizeRecordUnavailable(Throwable t) {
        return t != null && Status.fromThrowable(t).getCode() == Status.Code.UNAVAILABLE;
    }
}
