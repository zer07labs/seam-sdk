// Seam SDK error taxonomy.
//
// `IssuerMismatchError` (in client.ts) is the one client-side semantic error. Server-returned failures
// arrive as Connect's `ConnectError` (which already carries a typed `.code`); this module retypes them to
// status-code-specific `SeamRpcError` subclasses so callers can `catch`/`instanceof` a specific error.
// The retype is **lossless and non-breaking** — it mutates the existing error's prototype in place, so the
// object still satisfies `instanceof ConnectError` and keeps its `code`/`message`/`metadata`/`details`.

import { Code, ConnectError, type Interceptor } from "@connectrpc/connect";

/**
 * The server answered something the wire contract forbids — e.g. a TRANSFORM verdict with no
 * `transformed_input`. Typed (not a bare `Error`) so adapters can route it to their hard-deny path:
 * a caller that gated on truthiness would otherwise execute the ORIGINAL, unredacted input.
 * Client-side (like `IssuerMismatchError`), not a `SeamRpcError` — the server returned an OK status;
 * the violation is in the payload.
 */
export class ProtocolViolationError extends Error {
  override readonly name: string = "ProtocolViolationError";
  constructor(
    message: string,
    readonly authorizeId: string = "",
  ) {
    super(message);
  }
}

/**
 * Base for every server-returned, status-typed error. Still a `ConnectError`.
 *
 * Two deliberate choices, both forced by `ConnectError`'s custom `Symbol.hasInstance`:
 *
 * 1. `Symbol.hasInstance` is overridden here with real prototype-chain semantics. The inherited
 *    ConnectError check matches ANY ConnectError against ANY subclass (it duck-types on
 *    `name === "ConnectError"` plus field shape, ignoring which class is on the right of
 *    `instanceof`) — so before this override, a NOT_FOUND error was `instanceof
 *    UnauthenticatedError`, which silently mis-routed every typed catch.
 *
 * 2. `name` stays `"ConnectError"` on this family. ConnectError's duck-typed `hasInstance`
 *    REQUIRES `name === "ConnectError"` for a non-direct instance to satisfy
 *    `instanceof ConnectError` — renaming would break this module's documented non-breaking
 *    guarantee (and cross-package copies of @connectrpc/connect). The class name is still
 *    available as `e.constructor.name`.
 */
export class SeamRpcError extends ConnectError {
  static [Symbol.hasInstance](v: unknown): boolean {
    return typeof v === "object" && v !== null && this.prototype.isPrototypeOf(v);
  }

  /** Set by `reportOutcome` on the error it throws: `true` when the reply was lost, so the report may have
   * been recorded (send it again with the SAME `idempotencyKey`), `false` when the runtime refused it.
   * `undefined` when nothing is stated: every other call, and a failure before the report was sent. */
  declare mayHaveHappened?: boolean;

  /** Seam's error class — `ErrorInfo.reason` (domain `seam.zer07labs.com`) from
   * `grpc-status-details-bin` — or `undefined` when the server sent no such detail.
   *
   * `PROTOCOL` means MACP refused the call and {@link macpCode} names why; `POLICY_DENIED`
   * (`PERMISSION_DENIED`) is the bound policy refusing a commitment; `QUOTA_EXCEEDED`
   * (`RESOURCE_EXHAUSTED`) is load-shed, with {@link retryAfter} — including, since seam-runtime#2761,
   * `IssueChallenge` refusing because the nonce store is at capacity (it was `UNAVAILABLE`
   * `CHALLENGE_REFUSED`) — **retryable** after {@link retryAfter}, never an identity failure.
   * `REFUSAL_UNRECORDED` and `CONFIG_STALE` (`FAILED_PRECONDITION`) are a fault the runtime refused
   * rather than risk, and a stale replica; `COORDINATION` (`INVALID_ARGUMENT`) also names a session id
   * already in use (it was `ALREADY_EXISTS` `SESSION_ALREADY_EXISTS`). Branch on these, never on message
   * text. Decoded fail-soft: a malformed detail reads as absent, never displacing the typed error. */
  get reason(): string | undefined {
    return seamErrorInfo(this)?.reason;
  }

  /** `ErrorInfo.metadata` of the Seam-domain error detail, as a fresh object, or `undefined` when the
   * server sent no such detail.
   *
   * This is where a refusal's structured facts travel. `WRONG_CELL` ({@link WRONG_CELL_REASON}) carries
   * `cell`, `root_snapshot_id` and `root_generated_at`; `PROTOCOL` carries `macp_code` (also
   * {@link macpCode}). Keys are whatever the server sent, unfiltered: the runtime grows them on its own
   * schedule, and a client that cannot name a key must still be able to log it. A copy, so mutating it
   * changes nothing on the error. */
  get errorMetadata(): Record<string, string> | undefined {
    const info = seamErrorInfo(this);
    return info ? { ...info.metadata } : undefined;
  }

  /** MACP's own error code (`ErrorInfo.metadata["macp_code"]`) on a `PROTOCOL` refusal, or
   * `undefined`.
   *
   * Returned as the **raw string**, not an enum: MACP grows codes on its own schedule, and a client
   * that cannot name a new code must still be able to log and route it. Present **only** when
   * {@link reason} is `PROTOCOL` — every other error class has no `macp_code` by contract (seam-runtime
   * `docs/specs/error-model.md`), so a stray key on another reason is ignored rather than surfaced as if
   * it were one. */
  get macpCode(): string | undefined {
    const info = seamErrorInfo(this);
    if (!info || info.reason !== PROTOCOL_REASON) return undefined;
    return Object.prototype.hasOwnProperty.call(info.metadata, "macp_code")
      ? info.metadata.macp_code
      : undefined;
  }

  /** The server's `google.rpc.RetryInfo.retry_delay` in seconds, or `undefined` when it sent none.
   *
   * Carried on a load-shed refusal (`RESOURCE_EXHAUSTED`, reason `QUOTA_EXCEEDED`, which since
   * seam-runtime#2761 includes a full nonce store on `IssueChallenge`) and on `FAILED_PRECONDITION`
   * `REFUSAL_UNRECORDED` (1s, or jittered 0.5–1.5s on the seal verbs) and `CONFIG_STALE` (5s); read off whatever status carries it. The SDK **does not retry for you**: it surfaces the delay so the caller's own retry
   * policy can honour it before re-issuing. A refused admission challenge was never issued, so a retry
   * asks for a fresh one. */
  get retryAfter(): number | undefined {
    for (const d of statusDetails(this)) {
      if (d.type !== RETRY_INFO_TYPE) continue;
      try {
        return decodeRetryDelay(d.value);
      } catch {
        return undefined;
      }
    }
    return undefined;
  }
}

/** The `ErrorInfo.domain` every Seam refusal carries (seam-runtime `docs/specs/error-model.md`). */
export const SEAM_ERROR_DOMAIN = "seam.zer07labs.com";
/** The one `ErrorInfo.reason` that carries a `macp_code` — MACP's own protocol refusals. */
export const PROTOCOL_REASON = "PROTOCOL";
/** `ErrorInfo.reason` of an `UNAVAILABLE` (HTTP 503) refusal of a session-scoped verb because another
 * runtime replica holds the live session's lease, or the shared session store is unreachable
 * (seam-runtime k8s P6). `retryAfter` carries the holder's remaining lease (at most the 30s lease
 * TTL), or 1s while the store is down. A single-replica runtime never returns it. **Retryable** —
 * see {@link isSessionUnavailable} and {@link withSessionRetry}. */
export const SESSION_UNAVAILABLE_REASON = "SESSION_UNAVAILABLE";
/** `ErrorInfo.reason` of a `PERMISSION_DENIED` (HTTP 403) refusal: a subject the request binds (the
 * opener/trust subject or an `onBehalfOf` subject) carries a GDPR erasure tombstone in the tenant
 * (seam-runtime#1774, runtime 0.96.0). **Not retryable**: the same request is always refused. The
 * message is a fixed string naming no subject or commitment; branch on this reason only — see
 * {@link isSubjectErased}. */
export const SUBJECT_ERASED_REASON = "SUBJECT_ERASED";
/** `ErrorInfo.reason` of a `FAILED_PRECONDITION` refusal: the call reached a cell that does not hold the
 * caller's tenant (seam-runtime k8s P15, D123; runtime 0.58.0). {@link SeamRpcError.errorMetadata}
 * names the `cell` that answered and the fleet root it routed by (`root_snapshot_id`,
 * `root_generated_at`). **Never retryable:** the same call to the same endpoint reaches the same cell;
 * the remedy is the routing (a stale router root, or a wrong `x-seam-tenant`), not a retry. */
export const WRONG_CELL_REASON = "WRONG_CELL";
/** `ErrorInfo.reason` of a `FAILED_PRECONDITION` refusal with `RetryInfo`: the caller's tenant is
 * moving between cells (seam-runtime k8s P16, `docs/design/cells.md` §7; runtime 0.59.0). New opens,
 * authorizes and one-shot decisions are refused while the source cell drains and seals; live sessions
 * finish. {@link SeamRpcError.errorMetadata} names the `move_id` and the `target_cell`, and `retryAfter`
 * the delay (5s today). **Retryable:** the refusal lands before any write, so the same call is safe to
 * re-issue after the delay. Once the control plane flips the tenant, a routed client reaches the target
 * cell; a client pinned to the source cell gets {@link WRONG_CELL_REASON} instead, which is not
 * retryable. A move outlasts its live sessions, so give {@link withSessionRetry} a `budgetMs` sized
 * for the drain, not the default. */
export const TENANT_MOVING_REASON = "TENANT_MOVING";
/** `ErrorInfo.reason` of a `FAILED_PRECONDITION` refusal with `RetryInfo` (HTTP 409 + `Retry-After`): the
 * runtime reached a commit-time refusal (a policy or scope denial) but could not write its chained audit
 * entry, so the refusal is **not delivered as final** (seam-runtime Authorize D3, `docs/specs/error-model.md`
 * §REFUSAL_UNRECORDED). The call applied nothing: an interactive session stays open, a one-shot run is
 * dropped. **Never an allow** — it is a refusal of unknown outcome, so no fail policy may run the action on
 * it. **Retryable:** re-issue the same call after `retryAfter` (1s on most paths; Authorize and Admit draw
 * it per refusal from [0.5s, 1.5s), so HTTP `Retry-After` reads 1 or 2 — seam-runtime FAILOPEN-2); it is
 * evaluated afresh and usually answers the refusal itself. It is not a session-lease refusal
 * ({@link isSessionUnavailable} is false). The proof of a replay-guarded write was burned at admission, so
 * the client drops that ticket exactly as for {@link TENANT_MOVING_REASON}. Branch on this reason, never the
 * message. */
export const REFUSAL_UNRECORDED_REASON = "REFUSAL_UNRECORDED";
/** `ErrorInfo.reason` of a `FAILED_PRECONDITION` refusal with `RetryInfo` 5s (HTTP 409 + `Retry-After`):
 * this replica has not confirmed its governing config with the control plane inside the staleness
 * bound, so it refuses before admitting anything. Since seam-runtime#2761 a stale tenant directory
 * answers it on `IssueChallenge` and on every admission. The call applied nothing; the remedy is to wait
 * out the replica's sync, then send the same call again — the opt-in {@link loadShedRetryClassifier}
 * does that. Not {@link isRetryable} (a blind re-invoke is not its remedy) and never an allow. Which
 * config is stale is in the message text only, so branch on this reason, never the message. */
export const CONFIG_STALE_REASON = "CONFIG_STALE";
/** `ErrorInfo.reason` of a `FAILED_PRECONDITION` (HTTP 409) refusal with no `RetryInfo`: the control plane
 * drained the agent version this open or one-shot decision was admitted under, and the drain floor passed
 * the snapshot generation it was admitted at (seam-runtime DC2 S5). Returned only by `OpenSession` (the
 * session never opened) and `RunDecision` (nothing sealed). {@link SeamRpcError.errorMetadata} carries
 * `admitted_generation` and `floor_generation` (decimal strings). **Not retryable as the same call** (never
 * {@link isRetryable}): the remedy is to REOPEN, which re-admits against the current snapshot; the runtime
 * resolves the pin server-side and no request names a version. `SeamClient.runDecision` and
 * `SeamClient.openSession` reopen ONCE by themselves (D-VERSION-DRAINED); a second refusal throws typed. A
 * runtime that never sends it leaves every call unchanged. */
export const VERSION_DRAINED_REASON = "VERSION_DRAINED";
/** `ErrorInfo.reason` of an `UNAVAILABLE` (HTTP 503) refusal with no `RetryInfo`: the tenant's key custody
 * refused to open a key (a KEK revoked or disabled, a KMS unreachable). On `getAuthorizeRecord` it surfaces as {@link AuthorizeRecordUnavailableError}.
 * Deliberately **not** {@link isRetryable} on its own: on a write, the refusal's side effects are the call's,
 * not the SDK's, to judge. */
export const KEY_ACCESS_DENIED_REASON = "KEY_ACCESS_DENIED";

/** `ErrorInfo.reason` of an `INVALID_ARGUMENT` (HTTP 413) refusal of content over a limit. See {@link finalRefusal}. */
export const TOO_LARGE_REASON = "TOO_LARGE";
/** `ErrorInfo.reason` of a `FAILED_PRECONDITION` (HTTP 409) refusal: this cell holds no content store. See
 * {@link finalRefusal}. */
export const NO_CONTENT_STORE_REASON = "NO_CONTENT_STORE";
/** The `reason_code` values of a refusal that the same call always gets again. */
export const FINAL_REFUSAL_CODES = [
  "entry_too_large",
  "text_budget",
  "too_many_messages",
  "part_too_large",
  "too_many_items",
  "no_content_store",
] as const;
export type FinalRefusalCode = (typeof FINAL_REFUSAL_CODES)[number];

const STATUS_DETAILS_KEY = "grpc-status-details-bin";
const ERROR_INFO_TYPE = "google.rpc.ErrorInfo";
const RETRY_INFO_TYPE = "google.rpc.RetryInfo";
const utf8 = new TextDecoder("utf-8", { fatal: true });

type Field = { num: number; wt: number; v: bigint | Uint8Array | undefined };

function varint(buf: Uint8Array, i: number): [bigint, number] {
  let out = 0n;
  let shift = 0n;
  for (;;) {
    if (i >= buf.length || shift > 63n) throw new RangeError("truncated varint");
    const b = buf[i++];
    out |= BigInt(b & 0x7f) << shift;
    if (!(b & 0x80)) return [out, i];
    shift += 7n;
  }
}

/** The `(field_number, wire_type, value)` triples of one protobuf message. Length-delimited values are
 * bytes, varints are bigints; fixed32/fixed64 are skipped. Throws on a malformed buffer.
 *
 * Hand-rolled on purpose, as in the Python twin: decoding `google.rpc.Status` with real classes needs
 * the googleapis protos, and three tiny shapes are all that is read — `Status`/`Any`, `ErrorInfo`,
 * `RetryInfo` — with nothing trusted beyond "a string the server sent". */
function fields(buf: Uint8Array): Field[] {
  const out: Field[] = [];
  let i = 0;
  while (i < buf.length) {
    const [key, j] = varint(buf, i);
    i = j;
    const num = Number(key >> 3n);
    const wt = Number(key & 7n);
    let v: bigint | Uint8Array | undefined;
    if (wt === 0) {
      [v, i] = varint(buf, i);
    } else if (wt === 2) {
      const [n, k] = varint(buf, i);
      if (BigInt(k) + n > BigInt(buf.length)) throw new RangeError("truncated field");
      v = buf.subarray(k, k + Number(n));
      i = k + Number(n);
    } else if (wt === 1) {
      i += 8;
    } else if (wt === 5) {
      i += 4;
    } else {
      throw new RangeError(`unsupported wire type ${wt}`);
    }
    if (i > buf.length) throw new RangeError("truncated field");
    out.push({ num, wt, v });
  }
  return out;
}

/** The `google.rpc.Status.details` of an error as `(type, value)` pairs, `type` being the fully
 * qualified message name (`google.rpc.ErrorInfo`), or `[]`.
 *
 * Connect's gRPC transport has already parsed `grpc-status-details-bin` into `details`; that is read
 * first. A `ConnectError` built elsewhere (or by another transport) may carry only the raw trailer in
 * `metadata`, so that is decoded as the fallback. Fail-soft throughout: a malformed payload yields
 * `[]` — the typed error must never be displaced by a failure to read metadata about it. */
function statusDetails(e: ConnectError): { type: string; value: Uint8Array }[] {
  const parsed: { type: string; value: Uint8Array }[] = [];
  for (const d of e.details ?? []) {
    const t = (d as { type?: unknown }).type;
    const v = (d as { value?: unknown }).value;
    if (typeof t === "string" && v instanceof Uint8Array)
      parsed.push({ type: t.substring(t.lastIndexOf("/") + 1), value: v });
  }
  if (parsed.length > 0) return parsed;
  const raw = e.metadata?.get(STATUS_DETAILS_KEY);
  if (!raw) return [];
  try {
    const bytes = new Uint8Array(Buffer.from(raw, "base64"));
    const out: { type: string; value: Uint8Array }[] = [];
    for (const f of fields(bytes)) {
      if (f.num !== 3 || f.wt !== 2) continue;
      let typeUrl = "";
      let value: Uint8Array = new Uint8Array(0);
      for (const a of fields(f.v as Uint8Array)) {
        if (a.num === 1 && a.wt === 2) typeUrl = utf8.decode(a.v as Uint8Array);
        else if (a.num === 2 && a.wt === 2) value = a.v as Uint8Array;
      }
      out.push({ type: typeUrl.substring(typeUrl.lastIndexOf("/") + 1), value });
    }
    return out;
  } catch {
    return [];
  }
}

function decodeErrorInfo(value: Uint8Array): {
  reason: string;
  domain: string;
  metadata: Record<string, string>;
} {
  let reason = "";
  let domain = "";
  const metadata: Record<string, string> = Object.create(null);
  for (const f of fields(value)) {
    if (f.wt !== 2) continue;
    const v = f.v as Uint8Array;
    if (f.num === 1) reason = utf8.decode(v);
    else if (f.num === 2) domain = utf8.decode(v);
    else if (f.num === 3) {
      let mk = "";
      let mv = "";
      for (const e of fields(v)) {
        if (e.num === 1 && e.wt === 2) mk = utf8.decode(e.v as Uint8Array);
        else if (e.num === 2 && e.wt === 2) mv = utf8.decode(e.v as Uint8Array);
      }
      metadata[mk] = mv;
    }
  }
  return { reason, domain, metadata };
}

function seamErrorInfo(
  e: ConnectError,
): { reason: string; metadata: Record<string, string> } | undefined {
  for (const d of statusDetails(e)) {
    if (d.type !== ERROR_INFO_TYPE) continue;
    let info;
    try {
      info = decodeErrorInfo(d.value);
    } catch {
      return undefined;
    }
    if (info.domain === SEAM_ERROR_DOMAIN) return { reason: info.reason, metadata: info.metadata };
  }
  return undefined;
}

function signed64(v: bigint): bigint {
  return v >= 1n << 63n ? v - (1n << 64n) : v;
}

function decodeRetryDelay(value: Uint8Array): number | undefined {
  for (const f of fields(value)) {
    if (f.num !== 1 || f.wt !== 2) continue;
    let seconds = 0n;
    let nanos = 0n;
    for (const d of fields(f.v as Uint8Array)) {
      if (d.num === 1 && d.wt === 0) seconds = signed64(d.v as bigint);
      else if (d.num === 2 && d.wt === 0) nanos = signed64(d.v as bigint);
    }
    return Number(seconds) + Number(nanos) / 1e9;
  }
  return undefined;
}

export class InvalidArgumentError extends SeamRpcError {}
/** `FAILED_PRECONDITION` — the server's state does not admit the request yet.
 *
 * **A policy refusal of a session commit is no longer this error.** Until the protocol pass it was;
 * the runtime now answers a `POLICY_DENIED` with `PERMISSION_DENIED`, the MACP error-code registry's
 * status (RFC-MACP-0006 §13) — see {@link PermissionDeniedError}. */
export class FailedPreconditionError extends SeamRpcError {}
/** `PERMISSION_DENIED` — shared by five refusal classes, so **branch on** `reason`, **never on the
 * status or the message text**:
 *
 * - `POLICY_DENIED` — the bound coordination policy refused the commitment (ballots, objections,
 *   evaluation, or a round with no APPROVE/REJECT ballot at all, seam-runtime#565). Replay refusals
 *   (policy unavailable, policy mismatch, replay diverged) are `POLICY_DENIED` too. **Not terminal
 *   and not retryable as-is**: the session is still live; do the missing thing (cast ballots,
 *   address objections) and commit again. No `macpCode` by contract.
 * - `SCOPE_DENIED` — the caller's credential lacks the scope for the action (the R8 floor).
 * - `FACT_ATTESTOR_REJECTED` — a fact's attestor is not accepted.
 * - `PROTOCOL` with `macpCode` `FORBIDDEN` — MACP refused the sender.
 * - `SUBJECT_ERASED` — a subject the request binds has been erased in the tenant (runtime 0.96.0).
 *   **Not retryable**; see {@link isSubjectErased}. */
export class PermissionDeniedError extends SeamRpcError {}
/** `UNAUTHENTICATED` — a refused admission ticket / request credential, or a missing or invalid
 * management operator token. Thrown from `authorize`, a credentialed read (`sessionStatus`,
 * `getDecision`, `replayDecision`, `getCommitmentProof`/`verifyDecision`, `getEscalation`) or
 * `reportOutcome`, it is the SECOND rejection: the SDK already refreshed the ticket once (#275). Every
 * other credentialed write throws it on the first. Do not branch on the message: the runtime gives
 * every ticket failure, and some scope refusals, one byte-identical text. */
export class UnauthenticatedError extends SeamRpcError {}
export class NotFoundError extends SeamRpcError {}
export class AlreadyExistsError extends SeamRpcError {}
export class ResourceExhaustedError extends SeamRpcError {}
/** `UNAVAILABLE` — transport/server not reachable, or a capacity refusal the caller may retry. A
 * runtime from before seam-runtime#2761 answers a full nonce store on `IssueChallenge` with `reason`
 * `CHALLENGE_REFUSED` here (HTTP 503 on REST): **retryable** after `retryAfter`, with a fresh challenge.
 * A current runtime never sends it: a full store is `RESOURCE_EXHAUSTED` `QUOTA_EXCEEDED` on
 * {@link ResourceExhaustedError} (HTTP 429 + `Retry-After`), a store fault is `FAILED_PRECONDITION`
 * `REFUSAL_UNRECORDED`, and the HTTP in-flight shed is a 429 `QUOTA_EXCEEDED` with `Retry-After: 1`
 * rather than a plain 503. `GATE_UNAVAILABLE` stays here on purpose (the Gate outage class). The SDK itself never retries a load-shed — including when it is
 * the refresh `Admit` of a credentialed call's one ticket refresh (#275): it propagates typed. */
export class UnavailableError extends SeamRpcError {}

/** Stable typed governing refusal, emitted by seamd >= 0.82.0. */
export const NOT_GOVERNED_REASON = "namespace_not_governed";

/** Recognise INVALID_ARGUMENT by reason, then COORDINATION's cause; never message text. */
export function isNotGoverned(e: unknown): boolean {
  if (!(e instanceof InvalidArgumentError)) return false;
  if (e.reason === NOT_GOVERNED_REASON) return true;
  return e.reason === "COORDINATION" && e.errorMetadata?.cause === NOT_GOVERNED_REASON;
}

/** True for the runtime's `SUBJECT_ERASED` refusal (see {@link SUBJECT_ERASED_REASON}). Never retryable. */
export function isSubjectErased(e: unknown): boolean {
  return e instanceof PermissionDeniedError && e.reason === SUBJECT_ERASED_REASON;
}

/** True for the runtime's `SESSION_UNAVAILABLE` refusal (see {@link SESSION_UNAVAILABLE_REASON}). */
export function isSessionUnavailable(e: unknown): boolean {
  return e instanceof UnavailableError && e.reason === SESSION_UNAVAILABLE_REASON;
}

/** True when `e` is the runtime's `WRONG_CELL` refusal: a {@link FailedPreconditionError} whose
 * `reason` is {@link WRONG_CELL_REASON}. Never {@link isRetryable}. */
export function isWrongCell(e: unknown): boolean {
  return e instanceof FailedPreconditionError && e.reason === WRONG_CELL_REASON;
}

/** True when `e` is the runtime's `TENANT_MOVING` refusal: a {@link FailedPreconditionError} whose
 * `reason` is {@link TENANT_MOVING_REASON}. {@link isRetryable}, unlike {@link isWrongCell}. */
export function isTenantMoving(e: unknown): boolean {
  return e instanceof FailedPreconditionError && e.reason === TENANT_MOVING_REASON;
}

/** True when `e` is the runtime's `REFUSAL_UNRECORDED` refusal: a {@link FailedPreconditionError} whose
 * `reason` is {@link REFUSAL_UNRECORDED_REASON}. {@link isRetryable}; never an allow. */
export function isRefusalUnrecorded(e: unknown): boolean {
  return e instanceof FailedPreconditionError && e.reason === REFUSAL_UNRECORDED_REASON;
}

/** True when `e` is the runtime's `CONFIG_STALE` refusal: a {@link FailedPreconditionError} whose `reason`
 * is {@link CONFIG_STALE_REASON}. Retried by the opt-in {@link loadShedRetryClassifier} after its
 * `retryAfter`; not {@link isRetryable}; never an allow. */
export function isConfigStale(e: unknown): boolean {
  return e instanceof FailedPreconditionError && e.reason === CONFIG_STALE_REASON;
}

/** True when `e` is the runtime's `VERSION_DRAINED` refusal: a {@link FailedPreconditionError} whose
 * `reason` is {@link VERSION_DRAINED_REASON}. Never {@link isRetryable}: reopening is the remedy. */
export function isVersionDrained(e: unknown): boolean {
  return e instanceof FailedPreconditionError && e.reason === VERSION_DRAINED_REASON;
}

/** The `reason_code` of a refusal that is final: the content is over a limit, or there is no store to hold it.
 * The same call is always refused again, so {@link withSessionRetry} never repeats it, whatever its classifier
 * says. It does not mean that Seam is away. `undefined` for any other error; the byte budget
 * (`RESOURCE_EXHAUSTED`, HTTP 429) is one, and may be retried. */
export function finalRefusal(e: unknown): FinalRefusalCode | undefined {
  // The exact triple, as Python's `content_refusal` reads it (audit 188 F7): TOO_LARGE on INVALID_ARGUMENT with
  // one of its five codes, or NO_CONTENT_STORE on FAILED_PRECONDITION with its own. No other pairing is final.
  let codes: readonly FinalRefusalCode[];
  if (e instanceof InvalidArgumentError && e.reason === TOO_LARGE_REASON)
    codes = FINAL_REFUSAL_CODES.filter((code) => code !== "no_content_store");
  else if (e instanceof FailedPreconditionError && e.reason === NO_CONTENT_STORE_REASON) codes = ["no_content_store"];
  else return undefined;
  return codes.find((code) => code === e.errorMetadata?.reason_code);
}

/** True when re-invoking the same SDK call, unchanged, is safe and is the remedy. Today that is exactly
 * {@link isSessionUnavailable}, {@link isTenantMoving} or {@link isRefusalUnrecorded}. Deliberately narrow: the runtime's other retryable refusals each need a
 * different recovery first (`QUOTA_EXCEEDED` and `CONFIG_STALE` a wait for their hint, a fact conflict
 * a re-read chain head), so a blind re-invoke is not their remedy. `VERSION_DRAINED` is excluded on purpose
 * ({@link isVersionDrained}): its remedy is a reopen. Classification only: the SDK still never retries
 * on its own; {@link withSessionRetry} is the opt-in loop. */
export function isRetryable(e: unknown): boolean {
  return isSessionUnavailable(e) || isTenantMoving(e) || isRefusalUnrecorded(e) || isAuthorizeRecordUnavailable(e);
}

/** `getAuthorizeRecord` found nothing this caller may read (runtime 0.153.0, seam-runtime R5b). One error
 * for every miss: an unknown id, another tenant's id, an id outside the caller's namespace scope, an expired
 * or erased record, a tenant whose `authorize_records` section is absent or refused, an unenrolled caller,
 * and (subject enforcement off) a call with no proven subject. The runtime makes these indistinguishable on
 * purpose and its message never echoes the id, so there is nothing to parse: catch this class. Not
 * retryable. A {@link NotFoundError}, so an existing `instanceof NotFoundError` still matches. */
export class AuthorizeRecordNotFoundError extends NotFoundError {}

/** `getAuthorizeRecord` could not be served right now (`UNAVAILABLE`, HTTP 503). In scope, the runtime
 * answers this when the tenant's key custody refuses to open the record (`reason`
 * {@link KEY_ACCESS_DENIED_REASON}, no `RetryInfo`); a transport failure on this read is the same class. It
 * is {@link isRetryable} — the read writes nothing, so re-invoking it is safe — but only **bounded**, under
 * {@link withSessionRetry}'s attempt and budget caps. It may never clear: a key revoked or disabled stays
 * refused until its owner restores it, which may be never. Never retry it indefinitely, and never read it as
 * a miss. (A crypto-shredded tenant's records are a miss: {@link AuthorizeRecordNotFoundError}.) A {@link UnavailableError}, so an existing
 * `instanceof UnavailableError` still matches. */
export class AuthorizeRecordUnavailableError extends UnavailableError {}

/** True when `e` is {@link AuthorizeRecordUnavailableError}. {@link isRetryable}, bounded: it may be
 * permanent (a key that stays revoked). */
export function isAuthorizeRecordUnavailable(e: unknown): boolean {
  return e instanceof AuthorizeRecordUnavailableError;
}

/** Retype a `getAuthorizeRecord` failure in place: every `NOT_FOUND` becomes
 * {@link AuthorizeRecordNotFoundError}, every `UNAVAILABLE` {@link AuthorizeRecordUnavailableError}. By status
 * code only, never the message. Anything else is returned as {@link toSeamError} leaves it. @internal */
export function authorizeRecordError(e: unknown): unknown {
  const t = toSeamError(e);
  if (t instanceof ConnectError) {
    if (t.code === Code.NotFound) Object.setPrototypeOf(t, AuthorizeRecordNotFoundError.prototype);
    else if (t.code === Code.Unavailable) Object.setPrototypeOf(t, AuthorizeRecordUnavailableError.prototype);
  }
  return t;
}
/** `ABORTED` — today exactly one refusal: `GATE_ANSWER_LOST` (runtime 0.162.0, Stage B SB-F1). The Gate's
 * answer was lost before the seal: nothing sealed, the decision id not claimed. Re-ask as a **new attempt**
 * ({@link gateRetry}), never the outage path. Before 0.162.0 an `ABORTED` mapped to {@link InternalError}.
 * Branch on {@link gateRefusal}, not on this class alone: an `ABORTED` without a Gate reason is not a Gate
 * refusal. */
export class AbortedError extends SeamRpcError {}

/** The Gate refusal codes (`seam_traits::GateRefusalCode`; seam-runtime `docs/specs/error-model.md` "Gate
 * refusals", frozen by L0.5c: codes are added, never renamed or re-classed), carried as `ErrorInfo.reason` in
 * the Seam domain. `PAUSED` and `INVALID_CASE` are unprefixed; every other code starts `GATE_`, and an
 * unknown `GATE_*` reason is still a Gate refusal ({@link gateRefusal} returns it raw), never the outage
 * class. */
export const GATE_DISAGREES_REASON = "GATE_DISAGREES";
export const GATE_ESCALATE_REASON = "GATE_ESCALATE";
/** The one Gate **outage class** (gRPC `UNAVAILABLE`, HTTP 503): the only Gate code a `FAIL_OPEN` policy
 * may run ungated. */
export const GATE_UNAVAILABLE_REASON = "GATE_UNAVAILABLE";
export const GATE_INVALID_RESPONSE_REASON = "GATE_INVALID_RESPONSE";
export const GATE_REJECTED_REASON = "GATE_REJECTED";
/** `FAILED_PRECONDITION` (HTTP 409): the Gate answer's act-by passed before the seal. Get a fresh answer
 * and seal again (`"RESEAL"`). Never the outage class. */
export const GATE_ANSWER_EXPIRED_REASON = "GATE_ANSWER_EXPIRED";
/** `ABORTED` (HTTP 409): the Gate answer was lost; nothing sealed. Re-ask as a new attempt
 * (`"NEW_ATTEMPT"`). Never the outage class. */
export const GATE_ANSWER_LOST_REASON = "GATE_ANSWER_LOST";
/** `FAILED_PRECONDITION` (HTTP 409, L0.5c): the answer is older than the `gate_policy` floor, or its
 * projection differs from the cached policy, after the runtime's one retry. `retry_class` `fallback`. */
export const GATE_STALE_ANSWER_REASON = "GATE_STALE_ANSWER";
/** `FAILED_PRECONDITION` (HTTP 409, L0.5c): the domain is paused or its automation withdrawn. Nothing is
 * sealed. `retry_class` `wait`. Unprefixed on the wire. */
export const GATE_PAUSED_REASON = "PAUSED";
/** `INVALID_ARGUMENT` (HTTP 400, L0.5c): the typed case fails the domain's case schema, or differs from the
 * case its unit or `prepareId` is bound to. `retry_class` `fix_input`. Unprefixed on the wire. */
export const GATE_INVALID_CASE_REASON = "INVALID_CASE";
/** `INVALID_ARGUMENT` (HTTP 400, L0.5c): the request sets a decision-lifecycle field (or calls
 * `PrepareDecision`) that this runtime does not implement. Refused, never ignored. `retry_class` `upgrade`;
 * `field` names the first offending field (absent for the `PrepareDecision` verb). */
export const GATE_LIFECYCLE_NOT_BUILT_REASON = "GATE_LIFECYCLE_NOT_BUILT";
/** Every Gate refusal code, in the runtime's declaration order (`GateRefusalCode::ALL`, eleven). Three codes
 * were inserted for L0.5c, so positions after `GATE_REJECTED` moved: key on the value. */
export const GATE_REFUSAL_REASONS: readonly string[] = Object.freeze([
  GATE_DISAGREES_REASON,
  GATE_ESCALATE_REASON,
  GATE_UNAVAILABLE_REASON,
  GATE_INVALID_RESPONSE_REASON,
  GATE_REJECTED_REASON,
  GATE_STALE_ANSWER_REASON,
  GATE_PAUSED_REASON,
  GATE_INVALID_CASE_REASON,
  GATE_ANSWER_EXPIRED_REASON,
  GATE_ANSWER_LOST_REASON,
  GATE_LIFECYCLE_NOT_BUILT_REASON,
]);
/** The two Gate codes without the `GATE_` prefix. Recognised by exact match only. */
const UNPREFIXED_GATE_REASONS: ReadonlySet<string> = new Set([GATE_PAUSED_REASON, GATE_INVALID_CASE_REASON]);
/** `FAILED_PRECONDITION` (seam-runtime `docs/specs/error-model.md`): a step arrived past a gap in the
 * transcript the server holds; `ErrorInfo.metadata["last_step_held"]` is the highest step it holds.
 * Re-send this participant's later steps, then retry. Not written until SB-F6. */
export const STEP_GAP_REASON = "STEP_GAP";
/** The two runtime texts of a refused admission nonce (`seam-trust-aitp`). Not test-pinned runtime-side,
 * so a logging hint only ({@link refusedChallengeHint}), never what a decision keys on. */
export const REFUSED_CHALLENGE_TEXTS: readonly string[] = Object.freeze([
  "unknown or already-used admission challenge",
  "admission challenge expired",
]);
const U32_DECIMAL = /^(?:0|[1-9][0-9]{0,9})$/;
const U32_MAX = 0xffff_ffff;

/** What a Gate act-by refusal asks the client to do. Both re-issue the commit; the label is for logging.
 *
 * Superseded by {@link GateRetryClass} ({@link gateRetryClass}), the runtime's own wire classification of
 * every Gate code, in which both act-by codes are `reask`. Kept, unchanged, for existing callers. */
export type GateRetry = "RESEAL" | "NEW_ATTEMPT";

/** How a client recovers from a Gate refusal: the runtime's `GateRetryClass`, carried as
 * `ErrorInfo.metadata["retry_class"]` on every Gate refusal. The value is the wire word.
 * - `comply`: commit the answer's instruction under the same unit before `respond_by_ms` (`GATE_DISAGREES`).
 * - `escalate`: follow the flow's escalation path (`GATE_ESCALATE`).
 * - `retry_later`: retry later with backoff (`GATE_UNAVAILABLE`, `GATE_INVALID_RESPONSE`).
 * - `fix_input`: fix the request; never resend it unchanged (`GATE_REJECTED`, `INVALID_CASE`).
 * - `reask`: ask again (a new `askId`) under the same decision id, then commit (the two act-by codes).
 * - `fallback`: ask again; the runtime applies the domain's fallback if still stale. Never applied
 *   client-side (`GATE_STALE_ANSWER`).
 * - `wait`: wait for the domain's resume (`PAUSED`).
 * - `upgrade`: the runtime lacks the feature: upgrade it, or stop sending the field
 *   (`GATE_LIFECYCLE_NOT_BUILT`). */
export type GateRetryClass =
  | "comply"
  | "escalate"
  | "retry_later"
  | "fix_input"
  | "reask"
  | "fallback"
  | "wait"
  | "upgrade";

/** Every {@link GateRetryClass}, in the runtime's declaration order. */
export const GATE_RETRY_CLASSES: readonly GateRetryClass[] = Object.freeze([
  "comply",
  "escalate",
  "retry_later",
  "fix_input",
  "reask",
  "fallback",
  "wait",
  "upgrade",
] as const);

/** The frozen code → class table (`GateRefusalCode::retry_class`). A known code's class never comes from
 * the wire: the contract fixes it, so a trailer cannot re-class it. */
const GATE_RETRY_CLASS: ReadonlyMap<string, GateRetryClass> = new Map<string, GateRetryClass>([
  [GATE_DISAGREES_REASON, "comply"],
  [GATE_ESCALATE_REASON, "escalate"],
  [GATE_UNAVAILABLE_REASON, "retry_later"],
  [GATE_INVALID_RESPONSE_REASON, "retry_later"],
  [GATE_REJECTED_REASON, "fix_input"],
  [GATE_STALE_ANSWER_REASON, "fallback"],
  [GATE_PAUSED_REASON, "wait"],
  [GATE_INVALID_CASE_REASON, "fix_input"],
  [GATE_ANSWER_EXPIRED_REASON, "reask"],
  [GATE_ANSWER_LOST_REASON, "reask"],
  [GATE_LIFECYCLE_NOT_BUILT_REASON, "upgrade"],
]);

/** The Gate refusal code (`ErrorInfo.reason`, Seam domain) `e` carries, or `undefined`. Keyed on the
 * reason, never the status: the same code under `ABORTED` or `FAILED_PRECONDITION` classifies the same.
 * `PAUSED` and `INVALID_CASE` are recognised by exact match; an unknown `GATE_*` code is returned raw, so a
 * newer runtime's code is still recognisably a Gate refusal. */
export function gateRefusal(e: unknown): string | undefined {
  if (!(e instanceof SeamRpcError)) return undefined;
  const reason = e.reason;
  if (reason === undefined) return undefined;
  return reason.startsWith("GATE_") || UNPREFIXED_GATE_REASONS.has(reason) ? reason : undefined;
}

function gateMetadataValue(e: SeamRpcError, key: string): unknown {
  const meta = e.errorMetadata ?? {};
  return Object.prototype.hasOwnProperty.call(meta, key) ? meta[key] : undefined;
}

/** How to recover from the Gate refusal `e` carries, or `undefined` when it carries none. A known code
 * answers from the frozen table; an unknown `GATE_*` code answers with the wire `retry_class` when that is
 * a known class, else `undefined` (handle it generically). */
export function gateRetryClass(e: unknown): GateRetryClass | undefined {
  const code = gateRefusal(e);
  if (code === undefined) return undefined;
  const known = GATE_RETRY_CLASS.get(code);
  if (known !== undefined) return known;
  const raw = gateMetadataValue(e as SeamRpcError, "retry_class");
  return typeof raw === "string" && (GATE_RETRY_CLASSES as readonly string[]).includes(raw)
    ? (raw as GateRetryClass)
    : undefined;
}

/** The offending request field a Gate refusal names (`ErrorInfo.metadata["field"]`), or `undefined`. Set
 * by `INVALID_CASE` and `GATE_LIFECYCLE_NOT_BUILT` when the refusing site knows it; never set for the
 * `PrepareDecision` verb's own refusal. `undefined` for anything that is not a Gate refusal. */
export function gateRefusalField(e: unknown): string | undefined {
  if (gateRefusal(e) === undefined) return undefined;
  const raw = gateMetadataValue(e as SeamRpcError, "field");
  return typeof raw === "string" && raw !== "" ? raw : undefined;
}

/** True when `e` is `GATE_LIFECYCLE_NOT_BUILT`: the runtime does not implement the decision-lifecycle field
 * or verb the call used. Upgrade the runtime, or stop sending it. */
export function isLifecycleNotBuilt(e: unknown): boolean {
  return gateRefusal(e) === GATE_LIFECYCLE_NOT_BUILT_REASON;
}

/** True only for `GATE_UNAVAILABLE`, under any status. `GATE_ANSWER_EXPIRED` and `GATE_ANSWER_LOST` are
 * never the outage class. */
export function isGateOutage(e: unknown): boolean {
  return gateRefusal(e) === GATE_UNAVAILABLE_REASON;
}

/** `"RESEAL"` for `GATE_ANSWER_EXPIRED`, `"NEW_ATTEMPT"` for `GATE_ANSWER_LOST`, `undefined` otherwise.
 * {@link isRetryable} stays false for both: the remedy is a re-issued commit with its own bound. */
export function gateRetry(e: unknown): GateRetry | undefined {
  const code = gateRefusal(e);
  if (code === GATE_ANSWER_EXPIRED_REASON) return "RESEAL";
  if (code === GATE_ANSWER_LOST_REASON) return "NEW_ATTEMPT";
  return undefined;
}

/** `last_step_held` of a `STEP_GAP` refusal, or `undefined` — also when the metadata is missing or not a
 * canonical decimal u32: a resend point is never guessed. */
export function stepGap(e: unknown): number | undefined {
  if (!(e instanceof SeamRpcError) || e.reason !== STEP_GAP_REASON) return undefined;
  const meta = e.errorMetadata ?? {};
  const raw = Object.prototype.hasOwnProperty.call(meta, "last_step_held") ? meta.last_step_held : undefined;
  if (typeof raw !== "string" || !U32_DECIMAL.test(raw)) return undefined;
  const value = Number(raw);
  return value <= U32_MAX ? value : undefined;
}

/** True when `e` is the refusal of a call's admission presentation: an {@link UnauthenticatedError}. The
 * remedy is a fresh challenge (re-admit), then the call again. Meaningful only for a call that carried a
 * presentation; the runtime gives every ticket and nonce failure one class, so this does not key on the
 * text (see {@link refusedChallengeHint}). */
export function isRefusedChallenge(e: unknown): boolean {
  return e instanceof UnauthenticatedError;
}

/** Which {@link REFUSED_CHALLENGE_TEXTS} entry an {@link UnauthenticatedError} carries, or `undefined`. A
 * logging hint only. */
export function refusedChallengeHint(e: unknown): string | undefined {
  if (!(e instanceof UnauthenticatedError)) return undefined;
  const text = e.rawMessage ?? "";
  return REFUSED_CHALLENGE_TEXTS.find((t) => text.includes(t));
}

export class DeadlineExceededError extends SeamRpcError {}
export class UnimplementedError extends SeamRpcError {}
export class InternalError extends SeamRpcError {}

const BY_CODE: Partial<Record<Code, typeof SeamRpcError>> = {
  [Code.InvalidArgument]: InvalidArgumentError,
  [Code.FailedPrecondition]: FailedPreconditionError,
  [Code.PermissionDenied]: PermissionDeniedError,
  [Code.Unauthenticated]: UnauthenticatedError,
  [Code.NotFound]: NotFoundError,
  [Code.AlreadyExists]: AlreadyExistsError,
  [Code.ResourceExhausted]: ResourceExhaustedError,
  [Code.Unavailable]: UnavailableError,
  [Code.DeadlineExceeded]: DeadlineExceededError,
  [Code.Unimplemented]: UnimplementedError,
  [Code.Internal]: InternalError,
  [Code.Aborted]: AbortedError,
};

/**
 * Retype a `ConnectError` to its status-code-specific `SeamRpcError` subclass, in place. Lossless (same
 * object → `code`/`message`/`metadata`/`details` preserved) and still `instanceof ConnectError`. Non-Connect
 * values pass through unchanged.
 */
export function toSeamError(e: unknown): unknown {
  if (e instanceof ConnectError && !(e instanceof SeamRpcError)) {
    const cls = BY_CODE[e.code] ?? InternalError;
    Object.setPrototypeOf(e, cls.prototype);
  }
  return e;
}

/** A Connect interceptor that retypes unary-call errors to their `SeamRpcError` subclass. */
export function errorMappingInterceptor(): Interceptor {
  return (next) => async (req) => {
    try {
      return await next(req);
    } catch (e) {
      throw toSeamError(e);
    }
  };
}
