// Ergonomic Seam client over the generated gRPC stubs (protobuf-es v2 + @connectrpc/connect) + the stock
// crypto shim. `runDecision` owns the full binding path (pinned-key PoP admission → decide → seal);
// `verifyDecision` verifies a sealed decision's rooted TCT locally — zero server trust beyond the fetch.

import { assertTransportSecurity } from "./transport_security.js";
import { Code, createClient, type Client } from "@connectrpc/connect";
import { createGrpcTransport, Http2SessionManager } from "@connectrpc/connect-node";
import { create, toBinary, type DescMessage, type MessageInitShape } from "@bufbuild/protobuf";
import { ed25519 } from "@noble/curves/ed25519";

import { requesterMessage } from "./requester.js";
import { decisionOf } from "./_decision.js";
import { flowAssertion, type ExpectedFlow } from "./flow.js";
import { validateSessionId } from "./ids.js";
import { Deadline, resolveResend, waitBeforeNext, type ResendWhenFull } from "./resend.js";
import {
  type GateCase,
  type GateRequestOptions,
  type GateUnit,
  InvalidGateRequestError,
  gateFields,
  prepareRequestInit,
} from "./lifecycle.js";
import { type PersonDecisionProof } from "./person_decision.js";
import {
  AllocationAvailability,
  ApprovalRequestRequestSchema,
  AuthorizeVerdict,
  BallotChoice,
  BallotRequestSchema,
  CollectiveVerdict,
  CommitRequestSchema,
  type DecisionItemSchema,
  EvaluationRequestSchema,
  PrepareDecisionRequestSchema,
  IssueChallengeRequestSchema,
  ObjectionRequestSchema,
  OpenSessionRequestSchema,
  RunDecisionRequestSchema,
  ProposalRequestSchema,
  RegisterContextRequestSchema,
  ReportOutcomeRequestSchema,
  ResolveContextRequestSchema,
  SealAttestationAvailability,
  SealReason,
  SeamAdmission,
  SeamAuthorization,
  SeamContext,
  SeamCoordination,
  SeamTrust,
  SessionRefSchema,
  VoteRequestSchema,
  ExplanationKind,
  VoterVerification,
  type Anchor,
  type Commitment,
  type ContextBinding,
  type DecisionRecordView,
  type DecisionResponse,
  type DecisionStreamRequest,
  type DecisionStreamResponse,
  type PersonDecision,
  type SessionStep,
  type VoterProof,
  type VoterVerificationRecord,
} from "../gen/seam/api/v1/seam_pb.js";
// ChainHeadAttestation moved to the canonical seam.event.v1 package.
import { type ChainHeadAttestation } from "../gen/seam/event/v1/seam_event_pb.js";
import { tenantHeaderInterceptor } from "./tenant.js";
import { type Clearance, checkClearance, withClearance } from "./clearance.js";
import { type ObservedAt, checkOutcomeFields, checkOutcomeResult, outcomeSender } from "./outcome.js";
import {
  aidFromPubkey,
  buildPresentation,
  callSigV4,
  type CallSigDecision,
  enrollPop,
  jcsCanonicalize,
  newEnrollPopNonce,
  requestSig,
  toolInputDigest,
  type Commitment as CommitmentView,
  type EnrollProof,
  type VoterPopProof,
  type VoterVerificationInput,
} from "./crypto.js";
import { selectFromStatementObject, tctEnvelope, verifyTctAsked } from "./commitment_reader.js";
import { checkPublicItems, checkPublicRequester } from "./items.js";
import {
  authorizeRecordError,
  errorMappingInterceptor,
  InvalidArgumentError,
  ProtocolViolationError,
  UnauthenticatedError,
  isConfigStale,
  isRetryable,
  isVersionDrained,
  toSeamError,
} from "./errors.js";

/** Run `attempt()`; on `VERSION_DRAINED` run it exactly once more (D-VERSION-DRAINED). Only the two
 * verbs the runtime refuses it on use it: `runDecision` and `openSession`. Neither request names a
 * version — the runtime resolves the Active pin from its installed tenant snapshot at admission — so a
 * reopen is the same call re-admitted against the current snapshot. `attempt` must build its request
 * afresh (a new challenge and presentation), never resend the refused bytes. Same session id: the
 * refusal registered and sealed nothing, and on `RunDecision` the id is the idempotency key (a resubmit
 * of a sealed decision returns the stored record, seam-runtime #882). No wait: the refusal carries no
 * `RetryInfo`. A second refusal, and every other error, propagates typed — this is not a loop. Inert on a
 * runtime that never sends `VERSION_DRAINED`. */
async function reopenOnceOnDrain<T>(attempt: () => Promise<T>): Promise<T> {
  try {
    return await attempt();
  } catch (e) {
    if (!isVersionDrained(e)) throw e;
  }
  return attempt();
}

// The credentialed writes the runtime's seen-proof cache burns at admission (seam-runtime
// `authorize.rs` `replay_guarded`: every credentialed write but `ReportOutcome`, and from runtime 0.72.0
// `SeamContext/RegisterContext` too — `ResolveContext` writes nothing, so it is exempt like a read and a
// resend may carry the same signature). It burns BEFORE the
// session lease is taken and before the tenant-move check (seamd `session.rs` `refuse_moving`),
// and before a commit-time refusal's audit write (Authorize D3), so a `SESSION_UNAVAILABLE`,
// `TENANT_MOVING` or `REFUSAL_UNRECORDED` refusal — exactly the `isRetryable` set — has already spent
// the signature, and so has a `CONFIG_STALE` refusal (seam-runtime#2761: the seal admission hook checks
// freshness after the burn), which the opt-in load-shed classifier re-sends:
// re-signing the same body under the same ticket yields the same bytes, refused `request_replayed`.
// `forgetBurnedTicket` drops that ticket so a retry re-admits and signs fresh bytes.
const REPLAY_GUARDED: ReadonlySet<string> = new Set(
  [
    "OpenSession",
    "SubmitProposal",
    "SubmitEvaluation",
    "SubmitObjection",
    "SubmitVote",
    "SubmitCommit",
    "SubmitApprovalRequest",
    "SubmitBallot",
    "CancelSession",
    "ExpireSession",
    // L0.5c (dark): the runtime guards PrepareDecision (`grpc_credential.rs`), so a burned proof's ticket
    // is dropped like any other guarded write's.
    "PrepareDecision",
  ]
    .map((verb) => `/seam.api.v1.SeamCoordination/${verb}`)
    // A FULL path, not a verb name: RegisterContext lives in the SeamContext service, not
    // SeamCoordination, so it cannot ride the prefix above.
    .concat(["/seam.api.v1.SeamContext/RegisterContext"]),
);

// `timeoutMs` is PER-RPC, not an overall budget for the call. Decided, not accidental — and it has a
// consequence callers must size around, so it is stated here rather than discovered.
//
// Every unary method takes `{ timeoutMs }` and propagates it as the deadline on each wire call it
// makes. Most methods make exactly one, so per-RPC and overall coincide. Three do not:
//
//   * `authorize` may make up to SIX: an admit (challenge + Admit = 2) when the ticket is cold or
//     stale, the Authorize itself (1), and — on `UNAUTHENTICATED` — a refresh (another 2) plus one
//     retried Authorize (1). So the worst case is 6x the value passed, not the 1x it reads as.
//   * The credentialed reads — `sessionStatus`, `getDecision`, `replayDecision`,
//     `getCommitmentProof` (so `verifyDecision`), `getEscalation`, `getAuthorizeRecord` — and `reportOutcome` have the same
//     SIX-call bound when they carry a credential (`credential` or a bound agent): they refresh a
//     rejected ticket once and resend once, exactly as `authorize` does (#275). So do the seven
//     `submit*` steps (D-SUBMIT-RETRY): the resend re-signs the same request.
//   * `runDecision` and `openSession` each begin with the challenge→Admit handshake (3x), and on a
//     `VERSION_DRAINED` refusal reopen ONCE (D-VERSION-DRAINED): a fresh challenge and the call again,
//     so their worst case doubles.
//
// A caller that needs a hard overall bound must impose its own outer clock (the adapters' `Gate`
// does exactly that). `reportOutcome` also sends a report again, for about 5 s, while its decision is not
// known yet, on top of the bounds here. Otherwise the SDK never retries beyond that single ticket refresh and the one
// `VERSION_DRAINED` reopen of `runDecision` / `openSession` (a re-admission, not a resend), and only `authorize`,
// the credentialed reads, `reportOutcome` and the seven `submit*` steps take it — `openSession`,
// `cancelSession` and `expireSession` make exactly one call (#275, D-WRITES-EXCLUDED). Adapters own
// every other retry (opt-in: `withSessionRetry`). A deadline breach surfaces as a typed
// `DeadlineExceededError`, distinct from a DENY verdict, and is never retried. Mirrors the Python
// SDK's `DEFAULT_TIMEOUT_S = 2.0`.
export const DEFAULT_TIMEOUT_MS = 2_000;

/** Per-call options accepted by every unary method. `timeoutMs` overrides the plane's default
 * deadline (`DEFAULT_TIMEOUT_MS` on the data plane, `DEFAULT_ADMIN_TIMEOUT_MS` on the management
 * plane); it is a PER-RPC deadline — see the note on {@link DEFAULT_TIMEOUT_MS}. */
export interface UnaryCallOptions {
  timeoutMs?: number;
}

/** {@link UnaryCallOptions} plus the opt-in per-request credential (`seam-request-call-v1`, #508) —
 * accepted only by the subject-scoped verbs it applies to, deliberately NOT folded into the base
 * {@link UnaryCallOptions} every unary method shares, so passing `credential` to a method that does
 * not wire it is a compile error rather than a silently-ignored option. */
export interface CredentialedCallOptions extends UnaryCallOptions {
  /** Carries the caller's identity in band, alongside an already-admitted ticket — the sound posture
   * on a deployment that strips `x-seam-subject` at its edge (`SEAM_SUBJECT_HEADERS=deny`, #710).
   * Reuses the same cached/admitted ticket {@link SeamClient.authorize} would for this agent. Omitted,
   * it defaults to the agent the client is bound to ({@link SeamClientOptions.agent}, seam-sdk#202);
   * on an unbound client no credential is sent. */
  credential?: Agent;
}

/** {@link CredentialedCallOptions} plus the opt-in {@link Clearance} — accepted only by the decision
 * reads it applies to ({@link SeamClient.getDecision}, {@link SeamClient.replayDecision},
 * {@link SeamClient.getCommitmentProof}, {@link SeamClient.verifyDecision}). */
export interface DecisionReadOptions extends CredentialedCallOptions {
  /** Omitted, no `x-seam-clearance` is sent and the wire is byte-identical to an SDK without it. */
  clearance?: Clearance;
}

/** Options for {@link SeamClient.connect} and the {@link SeamClient} constructor. */
export interface SeamClientOptions {
  /** Binds the client to one identity (seam-sdk#202): every subject-scoped verb then attaches this
   * agent's `seam-request-call-v1` credential unless the call passes its own `credential`. Unbound
   * (the default), the credential stays opt-in per call. */
  agent?: Agent;
  /** This caller's enrolled tenant id, sent as `x-seam-tenant` on every call — IssueChallenge and Admit
   * included — so a `seam-cell-router` in front can route it (k8s P15, D123). Applied by
   * {@link SeamClient.connect}; over a transport you build yourself, add
   * {@link tenantHeaderInterceptor} to its `interceptors` instead. Omitted, no header is sent: right for
   * a direct-to-cell endpoint. */
  tenant?: string;
  /** Permit a plaintext `http://` base URL to a non-loopback host. Off by default: {@link SeamClient.connect}
   * accepts `http://` only for `localhost`, `127.0.0.0/8` and `[::1]`, and throws
   * {@link InsecureTransportError} otherwise. Use `https://` for anything that crosses a network. */
  allowInsecure?: boolean;
}

/** {@link UnaryCallOptions} plus the decision-lifecycle options (L0.5c, dark) for {@link SeamClient.runDecision}. */
export interface RunDecisionOptions extends UnaryCallOptions, GateRequestOptions {
  items?: readonly DecisionItemInit[];
  /** The value of the thing that a comparison divides by, where the decision point's settings name one, such as the
   * customer's id. Send the same value for the same thing. It is sent as given: a value that is absent, empty or over 256
   * bytes never refuses the decision, which is then in no comparison. The runtime keeps a keyed tag of it, never the
   * value. A voter's signature does not cover it. A runtime up to 0.246.0 does not know the field and ignores it. */
  splitUnit?: string;
  /** The flow this decision must run in. The runtime checks it against the flow of the caller's namespace and
   * decides nothing when it is another one: {@link PermissionDeniedError}, {@link flowRefusal} `FLOW_MISMATCH`. The
   * assertion counts only when the whole request is signed by the agent that decides, so the call is then signed by
   * that agent. */
  expectedFlow?: ExpectedFlow;
  /** Sign the call with this agent instead, with or without `expectedFlow`. One that is not the deciding agent cannot
   * assert a flow (`FLOW_ASSERTION_UNSIGNED`). With neither option the call is not signed, also on a client with a
   * bound agent: the presentation alone proves who decides. */
  credential?: Agent;
}

/** One thing a decision is about, as {@link SeamClient.runDecision} and {@link SeamClient.openSession} send it: the
 * generated `pb.DecisionItem` or its plain form, e.g. `{ value: { case: "reference", value: { system: "crm", id: "42" } } }`.
 * The runtime checks the items, not this SDK.
 *
 * **The decided amount** is the item `{ value: { case: "decidedAmount", value: { action: "refund", number: 125000n,
 * decimals: 2, unit: "EUR" } } }` (1250.00 EUR). Leave `number`, `decimals` and `unit` out together for "no amount", which is not 0. A
 * runtime that does not take an amount yet refuses the whole request with `INVALID_ARGUMENT`
 * `decided_amount_not_served`; nothing is decided then. */
export type DecisionItemInit = MessageInitShape<typeof DecisionItemSchema>;

/** {@link SeamClient.runDecisionResending}'s options: the caller's whole-call deadline, the resend policy,
 * and `runDecision`'s optional fields. There is no per-RPC `timeoutMs`: each wire call gets the time left. */
export interface RunDecisionResendingOptions extends GateRequestOptions {
  /** Milliseconds from now; bounds every wait and wire call. Required, finite, greater than zero. */
  deadlineMs: number;
  resend?: ResendWhenFull;
  features?: Record<string, string>;
  onBehalfOf?: string[];
  items?: readonly DecisionItemInit[];
  /** As in {@link RunDecisionOptions}. */
  splitUnit?: string;
  /** As in {@link RunDecisionOptions}. */
  expectedFlow?: ExpectedFlow;
  /** As in {@link RunDecisionOptions}. Each attempt is signed anew. */
  credential?: Agent;
}

/** Options for {@link SeamClient.prepareDecision} (L0.5c, dark). */
export interface PrepareDecisionOptions extends CredentialedCallOptions {
  /** The unit the decision belongs to. Absent, the decision is its own unit. */
  unit?: GateUnit;
  /** Re-ask for a decision already prepared (a v2 decision id): after `GATE_ANSWER_EXPIRED` or
   * `GATE_ANSWER_LOST`, keep the decision id and send a new `askId` (or none). */
  decisionId?: string;
  /** A lowercase UUIDv7 naming this ask. Absent, one is minted, so the call's own re-signed resend after a
   * refused ticket repeats the same ask instead of making a second one. */
  askId?: string;
  /** This question is about a case that already waits for a person: the decision id of the first question about
   * it. The runtime checks that it is the same case, and refuses `INVALID_CASE` one whose first question it does
   * not know. Send it only when every server of the runtime is newer than 0.248.0: an older one ignores the field. */
  waitingCaseId?: string;
}

/** {@link CredentialedCallOptions} plus `submitCommit`'s write-side override hint (#141) —
 * deliberately not folded into the base options either, for the same reason `credential` isn't. */
export interface SubmitCommitOptions extends CredentialedCallOptions, GateRequestOptions {
  /** The prior decision this one replaces, **by its decision id** — the id the runtime returned for it,
   * v1 `dec:{tenant}:{session}` (build it with `decisionIdForSession`) or, from SB-F3, v2
   * `dec:{tenant}:{flow_id}:{l|s<version>}:{uuidv7}` (runtime-minted; pass it through unchanged). The runtime resolves it within this session's tenant, hashes the
   * prior's sealed commitment, and seals `{session}/sha256:<hex>` into the record — so the served
   * `Commitment.supersedes` is that stored form, not what was sent. A prior that is missing, in
   * another tenant, not `Resolved`, or carries no MACP commitment is refused with one uniform
   * `INVALID_ENVELOPE` (seam-runtime `docs/specs/seam-commitment-digest.v4.md` §supersedes). Omit it
   * rather than passing `""`: absence and an empty value are different digests under v3. */
  supersedes?: string;
  /** **A person's decision (person-decision.v1).** At most one: the person's signed decision on the case
   * the prepared answer routed ({@link signPersonDecision}, or a generated `PersonDecision`); the runtime
   * seals it as a `person_decided` Gate seal. It travels with `prepareId` only. Refused before any RPC
   * ({@link InvalidGateRequestError}): `person_decision_without_prepare`, `person_decisions_too_many`.
   * Absent or empty, the request bytes are unchanged. */
  personDecisions?: readonly (PersonDecisionProof | PersonDecision)[] | null;
}

const call = (opts?: UnaryCallOptions) => ({
  timeoutMs: opts?.timeoutMs ?? DEFAULT_TIMEOUT_MS,
});

/** The `seam-request-call-v1` body digest of a bodied verb's exact (schema, init) — the same pair the
 * RPC serializes — or `""` for a bodyless read, whose id rides in `resourceId` instead. */
function bodyDigestOf<Desc extends DescMessage>(body?: {
  schema: Desc;
  init: MessageInitShape<Desc>;
}): string {
  return body === undefined
    ? ""
    : toolInputDigest(toBinary(body.schema, create(body.schema, body.init)));
}

/** The two credential headers for one attempt, signed over `ticket`. `-bin` metadata is base64 on the
 * wire; connect-node does not encode it for us, so it happens here. */
function signedHeaders(
  signer: Agent,
  ticket: Uint8Array,
  rpcFullName: string,
  resourceId: string,
  bodyDigest: string,
): Record<string, string> {
  const sig = requestSig(signer.seed(), ticket, rpcFullName, resourceId, bodyDigest);
  return {
    "x-seam-ticket-bin": Buffer.from(ticket).toString("base64"),
    "x-seam-call-sig-bin": Buffer.from(sig).toString("base64"),
  };
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

/** Range-check a `uint32` at the client boundary.
 *
 * protobuf-es coerces silently here in a way Python's does not: a negative or fractional `number`
 * assigned to a `uint32` field marshals to *some* value rather than throwing, so an off-by-one in
 * `requiredApprovals` would reach the server as a different quorum than the caller asked for. Fail
 * here instead, naming the SDK argument. */
function u32(value: number, field: string): number {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw new RangeError(
      `${field} must be an integer in a uint32 (0..4294967295), got ${value}`,
    );
  }
  return value;
}

/**
 * The fetched proof's issuer AID does not match the issuer the caller pinned out of band.
 *
 * Thrown by {@link SeamClient.verifyDecision}. This is a **distinct security signal** — a malicious server
 * attempting to substitute its own issuer key — and must never be conflated with an ordinary
 * cryptographically-invalid decision (which resolves to `false`). Mirrors the Rust reference
 * (`ClientError::Crypto("issuer AID mismatch…")`).
 */
export class IssuerMismatchError extends Error {
  readonly name = "IssuerMismatchError";
  constructor(
    readonly proofIssuer: string,
    readonly expectedIssuer: string,
  ) {
    super(`issuer AID mismatch: proof carried ${JSON.stringify(proofIssuer)}, expected ${JSON.stringify(expectedIssuer)}`);
  }
}

/**
 * An agent identity: an Ed25519 seed and the AID derived from it.
 *
 * The seed lives in an ECMAScript `#private` field (security-q1): it is not an own property, so
 * `JSON.stringify`, `Object.keys`, spread and `util.inspect` never see it (a TS `private` field would be
 * enumerable at runtime). {@link Agent.seed} returns a copy, mirroring Java's `Agent.seed()`.
 */
export class Agent {
  readonly #seed: Uint8Array;

  constructor(seed: Uint8Array) {
    if (seed.length !== 32) throw new Error("agent seed must be 32 bytes");
    this.#seed = Uint8Array.from(seed);
  }

  /** A copy of the 32-byte private seed. Treat it as a secret: never log or serialize it. */
  seed(): Uint8Array {
    return Uint8Array.from(this.#seed);
  }

  /** `JSON.stringify` gets the AID only — never the seed. */
  toJSON(): { aid: string } {
    return { aid: this.aid };
  }

  toString(): string {
    return `Agent(aid=${JSON.stringify(this.aid)})`;
  }

  /** `util.inspect` / `console.log` render the AID only. */
  [Symbol.for("nodejs.util.inspect.custom")](): string {
    return this.toString();
  }

  /** A new agent identity from 32 CSPRNG bytes (`crypto.getRandomValues`). To persist it, use
   * {@link createIdentityFile}, which generates and writes in one step and never returns the seed. */
  static generate(): Agent {
    return new Agent(globalThis.crypto.getRandomValues(new Uint8Array(32)));
  }

  get aid(): string {
    return aidFromPubkey(ed25519.getPublicKey(this.#seed));
  }

  /** This agent's consent to being enrolled under `tenant`/`namespace` (seam-runtime #1157): the `pop`
   * an operator passes to `SeamAdminClient.enrollTenant(subjectAid, tenant, namespace, pop)`. Required
   * for enrolment by a tenant-scoped operator token.
   *
   * The proof is `seam-enroll-pop-v2` (#1687): `participantId` is the participant a `voter` enrolment
   * binds, and must equal the `participantId` passed to `enrollTenant`; it defaults to `""`, the value
   * for every other kind. `issuedAtMs` defaults to now and `nonce` to 16 fresh random bytes as 22
   * base64url characters; both are overridable for tests. The runtime accepts the proof for 5 minutes (and up to 60 s ahead of its
   * clock), so mint it just before the enrolment call. */
  enrolmentProof(
    tenant: string,
    namespace: string,
    opts?: { participantId?: string; issuedAtMs?: number | bigint; nonce?: string },
  ): EnrollProof {
    return enrollPop(this.#seed, {
      tenant,
      namespace,
      participantId: opts?.participantId ?? "",
      issuedAtMs: opts?.issuedAtMs ?? BigInt(Date.now()),
      nonce: opts?.nonce ?? newEnrollPopNonce(),
    });
  }
}

/**
 * `Authorize` returned a verdict this SDK version does not recognize (including the proto zero value
 * `AUTHORIZE_VERDICT_UNSPECIFIED`, which a correct server never emits). Growth policy (normative, from
 * the proto): an unrecognized verdict MUST route to the adapter's FailPolicy — never to an implicit
 * allow. Throwing a typed error is how this SDK enforces that.
 */
export class UnknownVerdictError extends Error {
  readonly name = "UnknownVerdictError";
  constructor(
    readonly rawValue: number,
    readonly authorizeId: string,
  ) {
    super(
      `unrecognized AuthorizeVerdict value ${rawValue} (authorize_id=${authorizeId || "<none>"}); treat as failure, never allow`,
    );
  }
}

/**
 * A `collectiveOutcome` — on a `DecisionResponse` **or** a `SessionStep` — carried a
 * `CollectiveVerdict` this SDK version does not recognize, including the proto zero value
 * `COLLECTIVE_VERDICT_UNSPECIFIED`, which a correct server never emits.
 *
 * `decisionId` may be `""`: it is required on `DecisionResponse` and `DecisionRecordView` but
 * `optional` on `SessionStep`, and an absent one renders as `<none>` rather than blocking the throw.
 *
 * Growth policy (normative, copied verbatim into the proto from `AuthorizeVerdict`'s): any value a
 * client does not recognize, INCLUDING `COLLECTIVE_VERDICT_UNSPECIFIED`, MUST route to the adapter's
 * FailPolicy, never to allow. Throwing is how this SDK enforces that — the same discipline
 * {@link UnknownVerdictError} applies on the Authorize path, and for the same reason: a returned
 * value has a truthiness that can go the wrong way, and a thrown one does not.
 */
export class UnknownCollectiveVerdictError extends Error {
  readonly name = "UnknownCollectiveVerdictError";
  constructor(
    readonly rawValue: number,
    readonly decisionId: string,
  ) {
    super(
      `unrecognized CollectiveVerdict value ${rawValue} (decision_id=${decisionId || "<none>"}); treat as failure, never allow`,
    );
  }
}

/** The closed verdict set this SDK version understands. Anything outside it — including the zero
 * value — is a failure per the growth policy above. */
// NOTE the bare names. The proto deliberately PREFIXES these values (`COLLECTIVE_VERDICT_APPROVED`)
// because proto3 scopes enum values at the FILE level, so bare `APPROVED`/`DECLINED` would collide
// with `AuthorizeVerdict`'s vocabulary. protobuf-es strips that prefix back off per-enum, so in
// TypeScript they are `CollectiveVerdict.APPROVED` — the collision the prefix guards against cannot
// occur here, since each enum is its own object.
const COLLECTIVE_VERDICT_NAMES: Record<number, CollectiveOutcome["verdict"]> = {
  [CollectiveVerdict.APPROVED]: "APPROVED",
  [CollectiveVerdict.DECLINED]: "DECLINED",
  [CollectiveVerdict.SPLIT]: "SPLIT",
  [CollectiveVerdict.ESCALATED]: "ESCALATED",
  [CollectiveVerdict.NO_VOTES]: "NO_VOTES",
};

/** The runtime's own judgment of what a panel decided, as it derived it from the actual tally.
 *
 * `verdict` is the judgment and the only field to branch on. The counters are OBSERVABILITY — they
 * are here so a caller can *show* the tally, not so it can recompute the verdict from them. The
 * proto is explicit that a client-side tally is self-grading and unverifiable, which is the whole
 * reason `verdict` exists as a field. */
export interface CollectiveOutcome {
  verdict: "APPROVED" | "DECLINED" | "SPLIT" | "ESCALATED" | "NO_VOTES";
  approveCount: number;
  /** REJECT and BLOCK both, matching the runtime's own fold. */
  rejectCount: number;
  /** Includes ESCALATE / REVIEW. */
  abstainCount: number;
  /** Not redundant with the vote counts — MACP's `unanimous` algorithm uses DECLARED participants
   * as its denominator, so a panel of 3 with 2 APPROVE votes is denied for not all having voted.
   * It is **unanimous's** denominator and not the universal one: a QUORUM round's denominator is
   * {@link CollectiveOutcome.effectiveThreshold}, and reading the declared count as quorum's is the
   * specific misreading the proto records as having let a round that MISSED its bar seal with an
   * APPROVED verdict. */
  declaredParticipantCount: number;
  statedValueContradictedTally: boolean;
  /** The quorum round's EFFECTIVE APPROVAL THRESHOLD — how many APPROVE ballots the round actually
   * needed, after any bound policy override REPLACED the wire's `required_approvals`. This is
   * quorum's denominator; `declaredParticipantCount` is unanimous's.
   *
   * `undefined` means NOT APPLICABLE and must never be read as zero. The field is `optional` on the
   * wire for exactly that reason: decision mode has no threshold concept, so a present-but-
   * meaningless `0` would be a fabricated claim rather than a missing one — and `0` is the more
   * dangerous of the two to fabricate, because "zero approvals needed" reads as satisfied by every
   * round. Absence also covers the producer's narrower fail-silent path (an unreadable round
   * state), which is why the proto promises presence on a quorum commit-terminal step *whose round
   * state is readable* rather than on every quorum step.
   *
   * Carried through verbatim rather than defaulted: protobuf-es already models the wire's
   * `optional` as `number | undefined`, so the one thing this decoder must not do is `?? 0`. */
  effectiveThreshold?: number;
}

/** Decode `resp.collectiveOutcome`, fail-closed. Accepts a `DecisionResponse` **or** a `SessionStep`.
 *
 * Returns `undefined` **iff the field is absent** — the runtime did not carry one on this response
 * (an older runtime, or a read verb that per the proto never does: `GetDecision` carries its sealed
 * collective outcome inside `sealAttestation` instead, read with {@link sealAttestationOf}). That is
 * not "the panel decided nothing"; it is "this response does not answer the question", and the caller must decide what
 * that means for its own fail policy rather than being handed a value.
 *
 * **On a `SessionStep`, absent is the common case and does not mean "not supported".** The field is
 * present ONLY on the step that applied the commit envelope and **freshly sealed** the session — the
 * durable write performed on this call; it is absent on every open/propose/vote/ballot step, and
 * also on the sealed-idempotent replay and the pending-commitment seal retry (`seam.api.v1`,
 * `SessionStep.collective_outcome` field 4 — cited by field, not by line: the proto lives in another
 * repository that nothing here tracks or gates).
 * Read `undefined` from a non-terminal step as "not yet decided", never as a missing feature.
 *
 * **"Freshly" is load-bearing, and this said only "sealed the session" until seam-runtime#561.** The
 * two readings used to differ on the store fast path, which could return a verdict folded from a
 * different round than the `decisionId` beside it named. #561 closed that gap in the only safe
 * direction — the fast path now yields absence rather than a mismatched verdict — so the reading
 * that used to be wrong is the correct one. One consequence is worth having: **in the affirmative
 * direction only**, this field is now a sound answer to "did *this* call seal?". Presence means yes.
 * Absence still means nothing of the sort, because it also covers every step that never seals.
 *
 * **On a `DecisionResponse`, the same freshly-sealed gate applies, added for seam-runtime#817.**
 * The field is present ONLY when THIS call's own write produced the `decisionId` returned beside
 * it — a durable seal performed on this call. It is absent on an idempotent resubmit of an
 * already-sealed `sessionId` and on the losing side of a concurrent seal race, even though
 * `decisionId` still names the real stored record in both cases (`seam.api.v1`,
 * `DecisionResponse.collective_outcome` field 9 — cited by field, not by line, same convention as
 * the `SessionStep` citation above). Pair with `participantVerdicts`: an empty array there is NOT
 * on its own a freshness signal — a genuine no-votes call looks identical — but this field's
 * presence is.
 *
 * One decoder, two message types, on purpose: the hazard being guarded is a property of the FIELD —
 * `optional` presence over an open enum whose zero value is UNSPECIFIED — not of the message that
 * carries it. A second implementation per message type is a second place for the fail-open inversion
 * to reappear.
 *
 * Throws {@link UnknownCollectiveVerdictError} for `COLLECTIVE_VERDICT_UNSPECIFIED` or any value
 * this SDK version does not know — never an implicit allow.
 *
 * Why this helper exists at all: `collectiveOutcome` is `optional`, and proto3 makes `0` the silent
 * default, so reading `resp.collectiveOutcome?.verdict` on an absent field is indistinguishable
 * from UNSPECIFIED — and the natural negative test (`verdict !== DECLINED`) allows on every
 * unrecognized value, which is the exact inversion the growth policy forbids. */
export function collectiveOutcomeOf(
  resp: DecisionResponse | SessionStep,
): CollectiveOutcome | undefined {
  const outcome = resp.collectiveOutcome;
  if (outcome === undefined) return undefined;
  // `decisionId` is required on DecisionResponse but `optional` on SessionStep, so the union
  // narrows it to `string | undefined`. Coalesce rather than widen the error's field: the message
  // already renders an empty id as `<none>` (see the constructor above).
  return decodeCollective(outcome, resp.decisionId ?? "");
}

/** Decode one `CollectiveOutcome` message, fail-closed — the single place the verdict is named.
 * Shared by {@link collectiveOutcomeOf} (the top-level field on the immediate carriers) and
 * {@link sealAttestationOf} (the one sealed inside `DecisionRecordView.sealAttestation`), so the
 * growth policy is enforced by one implementation rather than two. Presence is the caller's job.
 * Module-private: not exported. */
function decodeCollective(
  outcome: NonNullable<DecisionResponse["collectiveOutcome"]>,
  decisionId: string,
): CollectiveOutcome {
  const verdict = COLLECTIVE_VERDICT_NAMES[outcome.verdict];
  if (!verdict) throw new UnknownCollectiveVerdictError(outcome.verdict, decisionId);

  return {
    verdict,
    approveCount: outcome.approveCount,
    rejectCount: outcome.rejectCount,
    abstainCount: outcome.abstainCount,
    declaredParticipantCount: outcome.declaredParticipantCount,
    statedValueContradictedTally: outcome.statedValueContradictedTally,
    effectiveThreshold: outcome.effectiveThreshold,
  };
}

// ── Seal attestation (runtime 0.61.0, seam-runtime#1361) ─────────────────────────────────────────

/** The availability states this SDK version names. Anything outside the map — UNSPECIFIED included
 * — reads `"UNRECOGNIZED"`, which the proto's growth policy says to treat as WITHHELD. */
const SEAL_AVAILABILITY_NAMES: Record<
  number,
  Exclude<SealAttestation["availability"], "UNRECOGNIZED">
> = {
  [SealAttestationAvailability.RECORDED]: "RECORDED",
  [SealAttestationAvailability.NOT_RECORDED]: "NOT_RECORDED",
  [SealAttestationAvailability.KEY_UNAVAILABLE]: "KEY_UNAVAILABLE",
  [SealAttestationAvailability.ARCHIVED]: "ARCHIVED",
  [SealAttestationAvailability.CLEARANCE_DENIED]: "CLEARANCE_DENIED",
  [SealAttestationAvailability.UNAVAILABLE]: "UNAVAILABLE",
};

const SEAL_REASON_NAMES: Record<
  number,
  Exclude<NonNullable<SealAttestation["sealReason"]>, "UNRECOGNIZED">
> = {
  [SealReason.COMMIT]: "COMMIT",
  [SealReason.CANCEL]: "CANCEL",
  [SealReason.EXPIRE_TTL]: "EXPIRE_TTL",
  [SealReason.EXPIRE_SUSPEND_CAP]: "EXPIRE_SUSPEND_CAP",
  // Retention E2a (seam-runtime#2112): the session reached its maximum total age (8 days of database
  // time from open, or the tenant's lower max_session_age), however often it was suspended.
  [SealReason.EXPIRE_MAX_AGE]: "EXPIRE_MAX_AGE",
  // decision-api refused the session for good, so it ended. No runtime sends it yet.
  [SealReason.EXPIRE_GATE_REFUSED]: "EXPIRE_GATE_REFUSED",
};

/** The runtime's sealed statement of why a decision record was sealed — read from a `GetDecision`
 * record with {@link sealAttestationOf} (runtime 0.61.0+).
 *
 * Fields are `readonly`, for the reason the Python twin is a frozen dataclass (erased at compile
 * time, so it stops the accident, not the determined). Deliberately **three fields, no convenience
 * booleans and no raw numbers**: a caller writes `att.availability === "RECORDED"`, and the raw
 * values stay reachable on `view.sealAttestation` for diagnostics. Same rule
 * {@link PolicyEnforcement} and {@link CollectiveOutcome} follow.
 *
 * **Trust standing.** Chain-bound (an operator alteration breaks the runtime's own chain re-verify)
 * but **not client-verifiable**: it is not a TCT input, so `verifyDecision` does not cover it.
 *
 * The `availability` and `sealReason` unions may gain members in any release, since this SDK
 * follows the runtime's version rather than semver. Keep a `default` branch; do not
 * exhaustiveness-check them with `never`.
 *
 * Declared on both sides: this name and the generated `pb.SealAttestation` are different types, and
 * at the package root this one is what you get; see the dual-declaration note in `index.ts`. */
export interface SealAttestation {
  /** Closed set. Only `"RECORDED"` means the payload below was read. `"NOT_RECORDED"` — sealed by a
   * runtime that wrote none — is normal, and is what **every 0.61.x record** reads; for such a
   * record the seal-time immediate response is the only source of its collective outcome.
   * `"KEY_UNAVAILABLE"` is crypto-shred (the structural columns and `policyEnforcement` still
   * answer). `"ARCHIVED"` means cold storage; cold-replay the archive bundle. `"CLEARANCE_DENIED"`
   * means this read's clearance — PUBLIC unless `clearance` was sent and honoured — is below the
   * record's decrypt floor; never an error on the call. `"UNAVAILABLE"` is the runtime saying it
   * could not read it (a transient fault, where a retry may succeed, or an attestation it cannot
   * decode). `"UNRECOGNIZED"` is THIS SDK not knowing the value, UNSPECIFIED included: read it as
   * withheld, and upgrade. */
  readonly availability:
    | "RECORDED"
    | "NOT_RECORDED"
    | "KEY_UNAVAILABLE"
    | "ARCHIVED"
    | "CLEARANCE_DENIED"
    | "UNAVAILABLE"
    | "UNRECOGNIZED";
  /** `undefined` unless `availability` is `"RECORDED"`. Always a present property. */
  readonly sealReason:
    | "COMMIT"
    | "CANCEL"
    | "EXPIRE_TTL"
    | "EXPIRE_SUSPEND_CAP"
    | "EXPIRE_MAX_AGE"
    | "EXPIRE_GATE_REFUSED"
    | "UNRECOGNIZED"
    | undefined;
  /** The runtime's own collective outcome for the commit that sealed this record — so it describes
   * that round, never a later re-drive. Set **only** when `availability` is `"RECORDED"`,
   * `sealReason` is `"COMMIT"`, and the wire carries one; `undefined` otherwise. An absent one under
   * RECORDED + COMMIT is `undefined`, not an error: absence makes no claim, which is the fail-closed
   * direction. Always a present property. */
  readonly collectiveOutcome: CollectiveOutcome | undefined;
}

/** Decode `view.sealAttestation` from a `GetDecision` record — why the record was sealed.
 *
 * Returns `undefined` **iff the field is absent** — a runtime older than 0.61.0. Otherwise an object,
 * whatever the availability; `"NOT_RECORDED"` and the other non-recorded states are normal results,
 * not errors.
 *
 * The generated surface makes three wrong readings easy, and this closes each — deliberately the
 * same content as the Python twin (`seam_sdk._seal`), so neither language is the authoritative copy:
 *
 * 1. **Reading the payload when it means nothing.** The payload is meaningful ONLY under
 *    `RECORDED`. Outside it, `sealReason` and `collectiveOutcome` are `undefined` whatever the wire
 *    carries — they are not read at all.
 * 2. **Reading an unknown availability as permission to read the payload.** The proto's growth
 *    policy is normative: any `availability` a client does not recognize — INCLUDING UNSPECIFIED —
 *    MUST be read as WITHHELD, never as RECORDED, and any unrecognized `seal_reason` as unknown.
 *    Both read `"UNRECOGNIZED"` here, and neither throws: that is a reading rule, not a
 *    fail-to-FailPolicy rule. `"UNRECOGNIZED"` is kept apart from the runtime's own
 *    `"UNAVAILABLE"` because the remedies differ — upgrade this SDK, versus retry. A value from a
 *    newer runtime is a plain number at runtime, so the lookup misses and maps to `"UNRECOGNIZED"`.
 * 3. **Reading absence as zero.** An absent attestation is `undefined` — "this record does not
 *    answer the question", never "nothing was attested".
 *
 * **Throws {@link UnknownCollectiveVerdictError}** (carrying `view.decisionId`) **only** when a
 * RECORDED commit attestation carries a collective outcome whose verdict this SDK does not know,
 * UNSPECIFIED included — `CollectiveVerdict`'s own growth policy is fail-closed and the
 * `SealAttestation` doc defers to it. `getDecision` itself never throws on this: it returns the raw
 * view, and decoding is opt-in.
 *
 * `DecisionRecordView.policyVersion` and `.policyRulesDigest` stay raw: plain proto3 scalars with no
 * presence and no enum. An empty `policyVersion` means staged under no policy (or a solo or legacy
 * record); `policyRulesDigest` has length 0 when no policy bound, 32 bytes otherwise. They are
 * display values and cannot be fed back into `recordDigestV4`, which distinguishes absent from empty
 * — a distinction these fields have already lost — and needs inputs the view does not carry.
 *
 * A TypeScript caller cannot pass a non-carrier — the parameter type is a compile error. **A
 * JavaScript caller can**, and gets `undefined` (indistinguishable from an older runtime), where the
 * Python twin's `HasField` raises — the same divergence {@link policyEnforcementOf} documents. */
export function sealAttestationOf(
  view: DecisionRecordView,
): SealAttestation | undefined {
  const att = view.sealAttestation;
  if (att === undefined) return undefined;

  const availability =
    SEAL_AVAILABILITY_NAMES[att.availability] ?? "UNRECOGNIZED";
  if (availability !== "RECORDED") {
    // The payload is meaningful ONLY under RECORDED, so it is not read at all here — whatever the
    // wire carries. Withhold rather than guess.
    return {
      availability,
      sealReason: undefined,
      collectiveOutcome: undefined,
    };
  }

  const sealReason = SEAL_REASON_NAMES[att.sealReason] ?? "UNRECOGNIZED";
  const collectiveOutcome =
    sealReason === "COMMIT" && att.collectiveOutcome !== undefined
      ? decodeCollective(att.collectiveOutcome, view.decisionId)
      : undefined;
  return { availability, sealReason, collectiveOutcome };
}

// ── Experiment allocation (runtime 0.76.0, Branchpoint BP-8, seam-runtime#1652) ──────────────────

/** The availability states this SDK version names. Anything outside the map — UNSPECIFIED included
 * — reads `"UNRECOGNIZED"`, which the proto's growth policy says to treat as WITHHELD. */
const ALLOCATION_AVAILABILITY_NAMES: Record<
  number,
  Exclude<AllocationView["availability"], "UNRECOGNIZED">
> = {
  [AllocationAvailability.RECORDED]: "RECORDED",
  [AllocationAvailability.NOT_RECORDED]: "NOT_RECORDED",
  [AllocationAvailability.KEY_UNAVAILABLE]: "KEY_UNAVAILABLE",
  [AllocationAvailability.ARCHIVED]: "ARCHIVED",
  [AllocationAvailability.CLEARANCE_DENIED]: "CLEARANCE_DENIED",
  [AllocationAvailability.UNAVAILABLE]: "UNAVAILABLE",
};

/** The sealed experiment allocation of one decision — field for field the wire message, as the runtime
 * read it from the commitment's Allocation trailer. Reached only through {@link allocationOf}, and only
 * under `"RECORDED"`. A record holds body version 1 or 2; what its version does not have reads as `""`,
 * `0` or `false`. `optionVersion` is never empty under version 2.
 *
 * Fields are `readonly`, for the reason the Python twin is a frozen dataclass. Every field is the
 * raw proto3 scalar, presence-less on the wire: a field a later runtime phase fills reads as `""`
 * or `0` until then. Only `allocationPropensity` can be `undefined`.
 *
 * Declared on both sides: this name and the generated `pb.Allocation` are different types, and at
 * the package root this one is what you get; see the dual-declaration note in `index.ts`. */
export interface Allocation {
  /** `"split"`, `"holdout"`, `"none"` or `"router"` today. A raw string, not a union: the proto declares no enum. */
  readonly mode: string;
  readonly experimentId: string;
  /** The option that was used: the arm id for a split, the policy for `"none"` and `"router"`; empty for a holdout. */
  readonly variantId: string;
  /** The action the experiment arm chose. */
  readonly intendedAction: string;
  /** The action actually served (equal to `intendedAction` for a split). */
  readonly servedAction: string;
  /** The ALLOCATION probability of this arm, in [0, 1] — never the within-variant action
   * propensity. Passed through exactly as decoded (no clamping, no rounding). `undefined` with mode
   * `"router"`: the share is not known. That is not 0. */
  readonly allocationPropensity: number | undefined;
  /** The exploration budget in basis points, at most 10000 (0 for a split). */
  readonly budgetBp: number;
  /** A uint64, so a `bigint`: a `number` would lose precision above 2^53. */
  readonly budgetEpoch: bigint;
  /** The experiment config snapshot the allocation was made under. */
  readonly snapshotId: string;
  /** The keyed tag of the allocation unit (32 lowercase hex); never the unit itself. */
  readonly unitTag: string;
  /** The caller-supplied unit's digest (43-char base64url); empty unless the point requires one. */
  readonly unitDigest: string;
  /** The bucketing algorithm version. */
  readonly bucketVersion: number;
  /** The public kid (8 hex) of the commitment key that derived the bucket salt. */
  readonly commitmentKid: string;
  /** The decision point; empty until the point is recorded. */
  readonly decisionPoint: string;
  /** The version of the option that was used (`variantId` is the option). */
  readonly optionVersion: string;
  /** The kind of case; empty when the flow has no rules for it. */
  readonly caseKind: string;
  /** The version of the rules that gave `caseKind`. */
  readonly caseKindRulesVersion: string;
  /** The caller named no unit, so the decision is in no comparison. */
  readonly noUnit: boolean;
}

/** Whether a record's sealed experiment allocation could be read, and if so what it says — read
 * from a `GetDecision` record with {@link allocationOf} (runtime 0.76.0+).
 *
 * Deliberately **two fields, no convenience booleans and no raw numbers**, by the same rule as
 * {@link SealAttestation}: a caller writes `view.availability === "RECORDED"`, and the raw values
 * stay reachable on `record.allocation` for diagnostics.
 *
 * **Trust standing.** Chain-bound (via `ciphertext_digest`: an operator alteration breaks the
 * runtime's own chain re-verify) but **not client-verifiable**: it is not
 * a TCT input, so `verifyDecision` does not cover it, and a verifier that checks `ciphertext_digest`
 * only never opens it. Treat it as the runtime's statement.
 *
 * The `availability` union may gain members in any release, since this SDK follows the runtime's
 * version rather than semver. Keep a `default` branch; do not exhaustiveness-check it with `never`.
 *
 * Declared on both sides: this name and the generated `pb.AllocationView` are different types, and
 * at the package root this one is what you get; see the dual-declaration note in `index.ts`. */
export interface AllocationView {
  /** Closed set. Only `"RECORDED"` means `allocation` was read. `"NOT_RECORDED"` — sealed
   * by a runtime up to 0.247.0 outside any experiment, or the allocation could not be made — is normal.
   * A later runtime writes an allocation on every decision that it seals. `"KEY_UNAVAILABLE"` is crypto-shred. `"ARCHIVED"` means cold
   * storage; cold-replay the archive bundle. `"CLEARANCE_DENIED"` means this read's clearance —
   * PUBLIC unless `clearance` was sent and honoured — is below the record's decrypt floor; never
   * an error on the call. `"UNAVAILABLE"` is the runtime saying it could not open or decode it: a
   * transient fault (a retry may succeed) or a trailer that runtime cannot decode (persists until
   * the RUNTIME is upgraded). `"UNRECOGNIZED"` is THIS SDK not knowing the value, UNSPECIFIED
   * included: read it as withheld, and upgrade. */
  readonly availability:
    | "RECORDED"
    | "NOT_RECORDED"
    | "KEY_UNAVAILABLE"
    | "ARCHIVED"
    | "CLEARANCE_DENIED"
    | "UNAVAILABLE"
    | "UNRECOGNIZED";
  /** Set **only** when `availability` is `"RECORDED"` and the wire carries the inner message;
   * `undefined` otherwise. An absent one under RECORDED is `undefined`, not an error: absence makes
   * no claim, which is the fail-closed direction. Always a present property. */
  readonly allocation: Allocation | undefined;
}

/** Decode `view.allocation` from a `GetDecision` record — which experiment arm it was allocated to.
 *
 * Returns `undefined` **iff the field is absent** — a runtime older than 0.76.0. Otherwise an object,
 * whatever the availability; `"NOT_RECORDED"` and the other non-recorded states are normal results,
 * not errors.
 *
 * Deliberately the same reading rules as {@link sealAttestationOf} and the Python twin
 * (`seam_sdk._allocation`): the inner allocation is not read at all outside `RECORDED`; any
 * availability this SDK does not recognize — INCLUDING UNSPECIFIED — reads `"UNRECOGNIZED"`
 * (WITHHELD), never RECORDED or NOT_RECORDED; absence is `undefined`, never "outside any
 * experiment". **Never throws** on any wire value: every inner field is a plain scalar, and `mode`
 * stays a raw string because the proto gives it no enum.
 *
 * A TypeScript caller cannot pass a non-carrier — the parameter type is a compile error. **A
 * JavaScript caller can**, and an object with no `allocation` field gets `undefined`
 * (indistinguishable from an older runtime), where the Python twin's `HasField` raises — the same
 * divergence {@link sealAttestationOf} documents. `null` or `undefined` as the view is a caller bug
 * and throws a `TypeError`. */
export function allocationOf(
  view: DecisionRecordView,
): AllocationView | undefined {
  const wire = view.allocation;
  if (wire === undefined) return undefined;

  const availability =
    ALLOCATION_AVAILABILITY_NAMES[wire.availability] ?? "UNRECOGNIZED";
  const a = wire.allocation;
  if (availability !== "RECORDED" || a === undefined) {
    // The payload is meaningful ONLY under RECORDED, so it is not read at all otherwise — whatever
    // the wire carries. Withhold rather than guess.
    return { availability, allocation: undefined };
  }
  return {
    availability,
    allocation: {
      mode: a.mode,
      experimentId: a.experimentId,
      variantId: a.variantId,
      intendedAction: a.intendedAction,
      servedAction: a.servedAction,
      allocationPropensity: a.mode === "router" ? undefined : a.allocationPropensity,
      budgetBp: a.budgetBp,
      budgetEpoch: a.budgetEpoch,
      snapshotId: a.snapshotId,
      unitTag: a.unitTag,
      unitDigest: a.unitDigest,
      bucketVersion: a.bucketVersion,
      commitmentKid: a.commitmentKid,
      decisionPoint: a.decisionPoint,
      optionVersion: a.optionVersion,
      caseKind: a.caseKind,
      caseKindRulesVersion: a.caseKindRulesVersion,
      noUnit: a.noUnit,
    },
  };
}

/** The runtime's statement about whether a policy gated this decision.
 *
 * Both fields are `readonly`, for the reason the Python twin is a frozen dataclass: this is the
 * runtime's claim, and a caller should not edit it and pass it on as though it came from the wire.
 * That buys strictly less here than it does there, and saying so is the point of writing it down —
 * `readonly` is erased at compile time, so `(pe as { enforced: boolean }).enforced = true` succeeds
 * at runtime where Python raises `FrozenInstanceError`. It stops the accident, not the determined.
 *
 * Deliberately two fields and no convenience booleans. `enforced` is already the boolean, and the
 * unsafe-to-guess case is already expressed by {@link policyEnforcementOf} returning `undefined`
 * rather than an instance. An `allowed`-style twin would be a second falsiness that can go the wrong
 * way — the same argument {@link CollectiveOutcome} makes for having no `declined` counterpart.
 *
 * Declared on both sides: this name and the generated `pb.PolicyEnforcement` are different types,
 * and at the package root this one is what you get. The wire message stays reachable as
 * `pb.PolicyEnforcement`; see the dual-declaration note at the top of `index.ts` for why, and for
 * the hazard that runs opposite to intuition. */
export interface PolicyEnforcement {
  /** `true` iff a real, mode-matching policy definition gated this commitment.
   *
   * **On the immediate carriers (`DecisionResponse`, `SessionStep`), `false` has
   * THREE distinct meanings, and only two of them mean what it looks like.** Read it
   * as **"no enforcement evidence for this call"**, never as "this ran ungoverned" — under the third
   * that reading is exactly backwards:
   *
   * 1. no real policy was bound — no registry, an unresolvable bound id, or a `mode` that did not
   *    match the session's. The commit was evaluated as if this field did not exist;
   * 2. a real policy WAS bound but did not gate the record being returned, so attesting it would be
   *    false (a synthetic `session.expired`/`session.cancelled`; governance moved under an
   *    evicted-and-re-driven id; a record sealed fail-open while its policy id did not resolve);
   * 3. the record **was** gated and carries its own rules digest proving it, but the runtime no
   *    longer holds a live binding to say WHICH policy, so it withholds the name rather than guess.
   *    This is not an edge case — it is every response served from the store after the live run was
   *    evicted or dropped by a restart.
   *
   * An auditor reading only 1 and 2 concludes the decision ran ungoverned. Under 3 it proves the
   * opposite. **This SDK cannot distinguish the three**, and neither can the wire: that is the
   * deliberate cost of a runtime that refuses to fabricate a policy name. `SessionStep` expresses
   * case 2 by omitting the field entirely; `DecisionResponse` has no presence to use and reports
   * this zero value instead.
   *
   * **On a `DecisionRecordView` meaning 3 does not occur**: that field is derived from the record's
   * own columns and needs no live binding, so it never withholds after eviction. Meaning 2's
   * fail-open case still applies there (a record sealed fail-open — staged id, no digest — reads
   * `enforced: false`), as does the runtime's documented LOW limit: two genuinely concurrent opens of
   * the same session id can bind each other's staged policy, so on that path alone the named id
   * could be the other caller's.
   *
   * `true` says a real policy definition gated the commitment and names its **id** — not its
   * **revision**. Nothing in the response binds the record's rules digest to whatever is registered
   * under that id now. */
  readonly enforced: boolean;
  /** `undefined` **iff the id is absent**, never `""`. `policy_id` has explicit presence of its own,
   * so an explicitly-encoded empty string is a different answer from an unset one; collapsing them
   * would reintroduce this helper's own bug one level down, inside the fix for it. It is always a
   * present property, so `"policyId" in pe` is never how to tell — the value is, one way only. */
  readonly policyId: string | undefined;
}

/** Decode `resp.policyEnforcement`. Accepts a `DecisionResponse`, a `SessionStep` or a
 * `DecisionRecordView` (from `GetDecision`, runtime 0.61.0+).
 *
 * Returns `undefined` **iff the field is absent**, and an object otherwise — including when that
 * object carries `enforced: false`. Three states, and the middle one is the one that gets lost:
 *
 * | state                      | `resp.policyEnforcement` | `…?.enforced` | this helper |
 * | -------------------------- | ------------------------ | ------------- | ----------- |
 * | absent                     | `undefined`              | `undefined`   | `undefined` |
 * | present, `enforced: false` | an object                | `false`       | an object   |
 * | present, `enforced: true`  | an object                | `true`        | an object   |
 *
 * **The hazard is not the same shape as the Python twin's, and which one it is matters.** In
 * `seam_sdk._policy` the first two rows are *value-identical*: `resp.policy_enforcement` compares
 * equal across them, and only `HasField` separates them. protobuf-es models presence natively, so in
 * TypeScript those rows are already distinguishable by value. What collapses them is the read a
 * caller actually writes — `undefined` and `false` are different values with the *same falsiness*:
 *
 *     if (!resp.policyEnforcement?.enforced) { … }   // WRONG: true for BOTH of the first two rows
 *
 * which reads "the runtime never told me" as "the runtime told me none was enforced" — the fail-open
 * direction, reached by the idiomatic spelling rather than by a mistake. What this helper returns is
 * the one shape whose falsiness cannot answer the unanswered question: absent is `undefined`, and
 * every other state is a truthy object whose `.enforced` the caller must then actually read.
 *
 * **When the field is present at all — on all three carriers, since this decoder takes all three.**
 * On a `DecisionResponse` it accompanies the immediate `RunDecision` response. `ReplayDecision` does
 * **not** carry it, so a replayed decision reads `undefined` regardless of what was enforced when it
 * was sealed.
 *
 * **`GetDecision` carries it since runtime 0.61.0** (seam-runtime#1361), on `DecisionRecordView`
 * field 11 — and there it is **derived and always present**: the runtime computes it from the
 * record's own digest-bound columns (`outcome`, `policy_version`, `policy_rules_digest`) rather than
 * from a live binding, so it answers even after crypto-shred and archive. On a record from a runtime
 * older than 0.61.0 it is absent and this decoder returns `undefined`.
 *
 * On the immediate carriers, this rule is about the VERB (`RunDecision` vs. `ReplayDecision`), not
 * about freshness — do not read it as "every immediate `RunDecision`
 * response carries `policyEnforcement`, `collectiveOutcome`, and `participantVerdicts` alike." The
 * latter two carry a SECOND, narrower condition (seam-runtime#817): they are further withheld on an
 * idempotent resubmit or a lost concurrent-seal race, even though that response is still the
 * immediate one. `policyEnforcement` itself has no such further condition on `DecisionResponse` —
 * it is derived from the returned record's own governing policy, not from which call produced that
 * record.
 *
 * On a `SessionStep`, **absent is the common case** — not an error, and not a missing
 * feature: the field is reachable on three steps — the **commit-terminal** step; the
 * **sealed-idempotent replay** (a resubmit against an already-sealed session, re-reporting a seal
 * this call did not perform); and the **pending-commitment seal retry** — and on each of those only
 * when the `decisionId` being returned was sealed by **this runtime process** *and* was sealed by a
 * **commit** (seam-runtime#561). Both clauses were added after a measurement contradicted the rule
 * as previously written, and each names a real absence a caller can reach: a session id re-driven
 * after its live state was evicted (the engine holds the policy governing the *new* round while the
 * id names a record sealed under the *old* one), and any step taken after a **cancel or expiry
 * seal** inside the post-terminal grace window (the commitment is a synthetic
 * `session.expired`/`session.cancelled` termination that no policy evaluated — before #561 this
 * reported `{enforced: true, policyId: …}`, contradicting the expiry step immediately before it).
 * It is absent on every non-terminal step — open, propose, vote, ballot — on **both suspended
 * shapes** (awaiting an approver, and the budget breach), and on the **expiry seal**.
 *
 * **Until seam-runtime#561 this gave those three sites as a bare count with no further condition,
 * and that was wrong in the FAIL-OPEN direction** — the one direction this helper exists to close.
 * A caller who reads a bare count as a guarantee treats absence on a commit-terminal step as
 * impossible, and either crashes on the unwrap or, worse for an audit trail, reads absence as
 * "unenforced". Those are opposite conclusions. **Read an `undefined` as "no enforcement evidence
 * for this call", never as "this ran ungoverned".** The enumeration is still the right shape; what
 * it needed is the per-site condition above, not a general rule. The retracted sentence is
 * deliberately not reproduced here — a reader skimming for the rule finds whichever version is on
 * the page, and `python/tests/test_presence_rules_agree_across_languages.py` refuses it in either
 * language.
 *
 * Two things in that list contradict the proto's own comment for this field (`seam.api.v1`,
 * `SessionStep.policy_enforcement` field 3 — cited by field, not by line: the proto lives in another
 * repository that nothing here tracks or gates). It is **not** "only on a step that resolves the
 * session via commit": the sealed-idempotent replay resolves nothing and carries the field anyway.
 * And **presence is not tied to `decisionId`**, whose terminal-only presence the proto comment
 * offers as the analogy — the expiry seal is the counterexample, carrying a `decisionId` with no
 * `policyEnforcement`, so a reader who follows the analogy infers the opposite of the truth.
 *
 * The three sites are enumerated rather than generalised, deliberately: every short general rule
 * anyone has written for this field has been wrong, including both of the proto comment's. The
 * enumeration and the matrix behind it are measured in **zer07labs/seam-runtime#526**, which is the
 * citation this carries — `PROGRESS.md`'s clean-room constraint forbids reading that repository's
 * Rust sources, and the issue publishes the matrix in its own body. It describes the runtime as
 * measured at the time of writing, is not enforced by anything here, and is not a contract the SDK
 * can check: read it as orientation for interpreting an `undefined`, never as a guarantee to branch
 * on. This block and the Python module docstring are deliberately the same content in two places, so
 * neither language is the authoritative copy of it.
 *
 * One decoder, three message types, on purpose: the hazard is a property of the **field** —
 * explicit presence over a message whose absent form is falsy — not of the message carrying it.
 * Field numbers differ (7 on `DecisionResponse`, 3 on `SessionStep`, 11 on `DecisionRecordView`) and
 * all three have explicit presence, so the one `undefined` check covers them all; a second implementation per carrier would be a second place for the
 * same inversion to reappear.
 *
 * Never throws — for every input, not only the ones the union admits. Unlike
 * {@link collectiveOutcomeOf} there is no enum here and no growth policy, so there is no
 * unrecognized value to fail closed on; the only distinction to preserve is present-versus-absent.
 * Worth stating directly rather than by comparison, because the languages genuinely differ here: the
 * Python twin's `HasField` **raises** on a message type that has no such field, and its docstring
 * qualifies "never raises" for exactly that reason. A TypeScript caller cannot reach that case — the
 * union is a compile error. **A JavaScript caller can**, and this package ships `dist/*.js`: pass an
 * `AuthorizeResponse`, a `TerminalResponse` or a `SessionStatusResponse` from plain JS and you get
 * `undefined`, indistinguishable from a genuine absent field. So on a non-carrier the two languages
 * disagree — Python surfaces the programming error, this reports "not answered" — and only the type
 * system stands between a JS caller and that. */
export function policyEnforcementOf(
  resp: DecisionResponse | SessionStep | DecisionRecordView,
): PolicyEnforcement | undefined {
  const enforcement = resp.policyEnforcement;
  if (enforcement === undefined) return undefined;

  // A fresh object, not `enforcement` itself: the generated message carries a `$typeName` brand, and
  // handing it back would put the stub tree in this function's public contract. `policyId` passes
  // straight through because protobuf-es already models its explicit presence as `string |
  // undefined` — this is the line where the Python twin needs a `HasField` and this one does not.
  return {
    enforced: enforcement.enforced,
    policyId: enforcement.policyId,
  };
}

/** One advisory verdict. `transformedInput` is the guard-redacted canonical JSON, set iff
 * `verdict === "TRANSFORM"`. `authorizeId` correlates the advisory event — NOT a decisionId. */
export interface AuthorizeResult {
  verdict: "ALLOW" | "DENY" | "TRANSFORM" | "ESCALATE";
  reason: string;
  transformedInput?: Uint8Array;
  authorizeId: string;
  policyVersion: string;
  allowed: boolean;
}

const VERDICT_NAMES: Partial<Record<AuthorizeVerdict, AuthorizeResult["verdict"]>> = {
  [AuthorizeVerdict.ALLOW]: "ALLOW",
  [AuthorizeVerdict.DENY]: "DENY",
  [AuthorizeVerdict.TRANSFORM]: "TRANSFORM",
  [AuthorizeVerdict.ESCALATE]: "ESCALATE",
};

/**
 * Multi-dimension session budget (enterprise 6.2). Every field is optional; an unset dimension is
 * unlimited. `messages` is the message budget (unset ⇒ the server default, 32). `softPct` is the soft-warning
 * threshold as a percent of any limit (server default 80). `uint64` dimensions are `bigint`.
 */
export interface BudgetLimits {
  messages?: bigint;
  tokens?: bigint;
  costMicros?: bigint;
  wallMs?: bigint;
  softPct?: number;
}

/**
 * Caller-reported per-step resource spend (enterprise 6.2), debited to the session ledger. The protocol
 * cannot know what an agent runtime spent; the orchestrator reports it. Absent = zero.
 */
export interface StepUsage {
  tokens?: bigint;
  costMicros?: bigint;
}

/** `AuthorizeDecision.outcome`'s closed shape (seam.proto): 1–64 bytes of `[a-z0-9_.-]`. It rides the
 * un-shredable event outbox, so a value outside it is refused here rather than sent; the runtime refuses
 * it at ingress too (`INVALID_ARGUMENT`), and is authoritative. */
const OUTCOME_RE = /^[a-z0-9_.-]{1,64}$/;
/** `AuthorizeDecision.data`'s ceiling (seam.proto): at most 65536 bytes. */
export const MAX_DECISION_DATA_BYTES = 65536;

/** Validate a decision and SNAPSHOT its data, before a ticket or a signature is spent. The copy is what
 * gets both digested and sent, so a caller mutating its buffer afterwards cannot make the signed digest
 * and the wire bytes disagree. `undefined` is "no decision"; an empty outcome never is. */
function checkDecision(d: CallSigDecision | undefined): CallSigDecision | undefined {
  if (d === undefined) return undefined;
  if (typeof d !== "object" || d === null) throw new TypeError("decision must be { outcome, data } or undefined");
  if (typeof d.outcome !== "string" || !OUTCOME_RE.test(d.outcome))
    throw new RangeError(
      "decision.outcome must be 1-64 characters of [a-z0-9_.-]: a closed-vocabulary label, never personal " +
        "data (it rides the un-shredable event outbox). An empty outcome is NOT 'no decision': omit `decision` for that.",
    );
  if (!(d.data instanceof Uint8Array)) throw new TypeError("decision.data must be a Uint8Array");
  if (d.data.length > MAX_DECISION_DATA_BYTES)
    throw new RangeError(`decision.data is ${d.data.length} bytes; the ceiling is ${MAX_DECISION_DATA_BYTES}.`);
  return { outcome: d.outcome, data: Uint8Array.from(d.data) };
}

/** Return the canonical bytes for exactly one of `toolInput` / `canonical`.
 *
 * Passing both is an error rather than a precedence rule. Silently preferring one would be the same
 * shape of failure this parameter exists to remove: a disagreement resolved quietly, in a signed
 * digest, where nobody looks (seam-sdk#60).
 */
function resolveCanonical(toolInput: unknown, canonical: Uint8Array | undefined): Uint8Array {
  if (canonical === undefined) return jcsCanonicalize(toolInput ?? {});
  if (toolInput !== undefined)
    throw new Error(
      "toolInput and canonical are mutually exclusive — pass the value OR the bytes you already derived " +
        "from it, never both. Accepting both would mean choosing one silently, which is the failure this " +
        "option exists to remove (seam-sdk#60).",
    );
  if (!(canonical instanceof Uint8Array))
    throw new Error(`canonical must be a Uint8Array, got ${typeof canonical}`);
  if (canonical.length === 0)
    throw new Error(
      "canonical is empty; JCS never produces zero bytes (a no-argument call is `{}`). An empty value " +
        "would digest to something no re-derivation can reproduce.",
    );
  return canonical;
}

type PersonDecisionInit = { participant: string; proof: VoterProofInit; reason: string };

/** `CommitRequest.person_decisions` (person-decision.v1), checked before any RPC: any without `prepareId`
 * is `person_decision_without_prepare` (a person decides a case a prepared answer routed), more than one
 * `person_decisions_too_many` ({@link InvalidGateRequestError}). `undefined`, `null` and `[]` send nothing.
 * Twin of Python `_lifecycle.person_decisions_pb`. */
function personDecisionsInit(
  personDecisions: SubmitCommitOptions["personDecisions"],
  prepareId: string | null | undefined,
): PersonDecisionInit[] {
  if (personDecisions === undefined || personDecisions === null) return [];
  if (!Array.isArray(personDecisions)) throw new TypeError("personDecisions must be an array of person decisions");
  if (personDecisions.length === 0) return [];
  if (prepareId === undefined || prepareId === null)
    throw new InvalidGateRequestError("person_decision_without_prepare: a person decision travels with prepareId");
  if (personDecisions.length > 1)
    throw new InvalidGateRequestError("person_decisions_too_many: at most one person decision per commit");
  return personDecisions.map((d, i): PersonDecisionInit => {
    const where = `personDecisions[${i}]`;
    if (typeof d !== "object" || d === null) throw new TypeError(`${where} must be a PersonDecisionProof or a PersonDecision`);
    let proof: VoterProofInit | undefined;
    if ((d as { $typeName?: string }).$typeName === "seam.api.v1.PersonDecision") {
      proof = voterProofInit((d as PersonDecision).proof, where);
    } else if ("voterAid" in d && "signature" in d) {
      proof = voterProofInit(d as PersonDecisionProof, where);
    } else {
      throw new TypeError(`${where} must be a PersonDecisionProof (signPersonDecision) or a PersonDecision message`);
    }
    if (proof === undefined) throw new TypeError(`${where}: a person decision carries a proof`);
    if (typeof d.participant !== "string" || d.participant === "")
      throw new TypeError(`${where}: participant must be a non-empty string`);
    if (typeof d.reason !== "string") throw new TypeError(`${where}: reason must be a string`);
    return { participant: d.participant, proof, reason: d.reason };
  });
}

/** A voter's `seam-voter-pop-v1` proof as a vote API takes it: a {@link VoterPopProof} from
 * `signVoterPop`, or a generated `VoterProof` message. Runtime 0.87.0 (#1687) refuses a vote, ballot or
 * objection without one (`voter_proof_required` / `voter_proof_invalid`, `PERMISSION_DENIED`). */
export type VoterProofInput = VoterPopProof | VoterProof;

type VoterProofInit = { proof: { case: "pop"; value: { voterAid: string; issuedAtMs: bigint; expiresAtMs: bigint; signature: Uint8Array } } };

/** The wire `VoterProof` of `proof`, `undefined` when none is given (none is sent). A malformed proof is
 * a caller bug, refused before the wire — never sent for the runtime to refuse. */
function voterProofInit(proof: VoterProofInput | undefined | null, where: string): VoterProofInit | undefined {
  if (proof === undefined || proof === null) return undefined;
  let pop: { voterAid: unknown; issuedAtMs: unknown; expiresAtMs: unknown; signature: unknown };
  if (typeof proof === "object" && (proof as { $typeName?: string }).$typeName === "seam.api.v1.VoterProof") {
    const p = (proof as VoterProof).proof;
    if (p.case !== "pop") throw new TypeError(`${where}: a VoterProof must carry a pop`);
    pop = p.value;
  } else if (typeof proof === "object" && "voterAid" in proof && "signature" in proof) {
    pop = proof as VoterPopProof;
  } else {
    throw new TypeError(`${where}: proof must be a VoterPopProof (signVoterPop) or a VoterProof message`);
  }
  if (typeof pop.voterAid !== "string" || pop.voterAid === "") throw new TypeError(`${where}: proof.voterAid must be a non-empty string`);
  if (!(pop.signature instanceof Uint8Array) || pop.signature.length !== 64)
    throw new RangeError(`${where}: proof.signature must be 64 bytes`);
  const ms = (n: string, v: unknown): bigint => {
    if (typeof v === "bigint") return v;
    if (typeof v === "number" && Number.isSafeInteger(v) && v >= 0) return BigInt(v);
    throw new TypeError(`${where}: proof.${n} must be a non-negative integer`);
  };
  return {
    proof: {
      case: "pop",
      value: {
        voterAid: pop.voterAid,
        issuedAtMs: ms("issuedAtMs", pop.issuedAtMs),
        expiresAtMs: ms("expiresAtMs", pop.expiresAtMs),
        signature: pop.signature,
      },
    },
  };
}

/** One `runDecision` vote: `[agent, value]`, `[agent, value, reason]`, or `[agent, value, reason, proof]`
 * to carry the voter's proof (#1687 — runtime 0.87.0 refuses a vote without one). On the one-shot path
 * `value` must be exactly `APPROVE`, `REJECT` or `ABSTAIN`; the proof is addressed `(sessionId, 0)`, mode
 * `macp.mode.decision.v1`, proposal `p1`, content `votes[0].value`. */
export type RunDecisionVote =
  | readonly [agent: string, value: string]
  | readonly [agent: string, value: string, reason: string]
  | readonly [agent: string, value: string, reason: string, proof: VoterProofInput];

/** Shape only: an entry of any other length is a caller bug, refused before the wire with its index.
 * The reason's content is the runtime's to judge, never checked here. */
function voteMessages(
  votes: readonly RunDecisionVote[],
): { agent: string; value: string; reason: string; proof?: VoterProofInit }[] {
  return votes.map((vote, i) => {
    if (!Array.isArray(vote) || vote.length < 2 || vote.length > 4) {
      throw new TypeError(
        `votes[${i}] must be [agent, value], [agent, value, reason] or [agent, value, reason, proof]`,
      );
    }
    const [agent, value, reason, proof] = vote as readonly [string, string, string?, VoterProofInput?];
    const wire = voterProofInit(proof, `votes[${i}]`);
    return { agent: agent!, value: value!, reason: reason ?? "", ...(wire ? { proof: wire } : {}) };
  });
}

export class SeamClient {
  private readonly admission: Client<typeof SeamAdmission>;
  private readonly coord: Client<typeof SeamCoordination>;
  private readonly trust: Client<typeof SeamTrust>;
  private readonly context: Client<typeof SeamContext>;
  private readonly authz: Client<typeof SeamAuthorization>;
  // Admission-ticket lifecycle (advisory Authorize path), keyed by agent AID: admit-once, refreshed
  // at 80% TTL, retried exactly once on UNAUTHENTICATED. `admitting` serializes concurrent admits so
  // parallel authorize() calls share one handshake instead of racing N of them.
  private readonly tickets = new Map<string, { ticket: Uint8Array; refreshAtMs: number }>();
  private readonly admitting = new Map<string, Promise<Uint8Array>>();

  // The HTTP/2 session this client owns (set by `connect`), so `close()` can tear it down. A client
  // constructed over an externally-supplied transport owns no session and `close()` is a no-op.
  private readonly session?: Http2SessionManager;

  // The identity subject-scoped verbs default their `credential` to (seam-sdk#202), if bound.
  private readonly agent?: Agent;

  constructor(
    transport: ReturnType<typeof createGrpcTransport>,
    session?: Http2SessionManager,
    options?: SeamClientOptions,
  ) {
    this.agent = options?.agent;
    this.admission = createClient(SeamAdmission, transport);
    this.coord = createClient(SeamCoordination, transport);
    this.trust = createClient(SeamTrust, transport);
    this.context = createClient(SeamContext, transport);
    this.authz = createClient(SeamAuthorization, transport);
    this.session = session;
  }

  /**
   * Connect to a Seam gRPC endpoint: `https://…` (TLS), or `http://` to a loopback host
   * (`http://127.0.0.1:8090`). A plaintext `http://` URL to any other host throws
   * {@link InsecureTransportError} before anything is opened, unless `allowInsecure: true` is passed.
   */
  static connect(baseUrl: string, options?: SeamClientOptions): SeamClient {
    assertTransportSecurity(baseUrl, options?.allowInsecure === true);
    // Built before the session, so a refused tenant leaves nothing open behind it.
    const tenant = options?.tenant !== undefined ? [tenantHeaderInterceptor(options.tenant)] : [];
    // An explicit session manager (rather than the transport's internal one) is the only public
    // path connect-node offers to tear the HTTP/2 session down — it is what makes close() real.
    const session = new Http2SessionManager(baseUrl);
    return new SeamClient(
      createGrpcTransport({
        baseUrl,
        interceptors: [...tenant, errorMappingInterceptor()],
        sessionManager: session,
      }),
      session,
      options,
    );
  }

  /**
   * Close the underlying HTTP/2 session (connection + any open streams), releasing its socket and
   * keepalive timers. A long-lived worker that rebuilds its client on reconnect would otherwise
   * leak one connection per rebuild. Mirrors the Python SDK's `close()`.
   *
   * Idempotent — a repeated close is a no-op. Limitation: a client constructed directly over an
   * externally-created transport (rather than via {@link SeamClient.connect}) has no handle on that
   * transport's internal session (connect-node exposes none), so `close()` is a documented no-op
   * there; the transport's own idle timeout eventually reaps the connection.
   */
  close(): void {
    this.session?.abort();
  }

  private async presentation(agent: Agent, opts?: UnaryCallOptions) {
    const ch = await this.admission.issueChallenge(create(IssueChallengeRequestSchema), call(opts));
    const body = buildPresentation(agent.seed(), ch.receiverAid, ch.nonce, Date.now());
    return { presentationJson: new TextEncoder().encode(JSON.stringify(body)) };
  }

  // ── Advisory authorization (1-RTT, unsealed) ──────────────────────────────────────────────────

  /** Run the challenge→`Admit` handshake now and cache the admission ticket. {@link authorize} calls
   * this lazily; an explicit `admit` only front-loads the 2-RTT handshake (e.g. at worker startup). */
  async admit(agent: Agent, opts?: UnaryCallOptions): Promise<Uint8Array> {
    // Coalesce concurrent admits per agent: everyone awaits the one in-flight handshake.
    const aid = agent.aid;
    const inFlight = this.admitting.get(aid);
    if (inFlight) return inFlight;
    const p = (async () => {
      const t = await this.admission.admit(await this.presentation(agent, opts), call(opts));
      const nowMs = Date.now();
      const ttlMs = Number(t.expiresAtMs) - nowMs;
      if (ttlMs > 0 && t.ticket.length > 0) {
        this.tickets.set(aid, { ticket: t.ticket, refreshAtMs: nowMs + ttlMs * 0.8 });
      } else {
        this.tickets.delete(aid); // never cache an expired/empty ticket
      }
      return t.ticket;
    })();
    this.admitting.set(aid, p);
    try {
      return await p;
    } finally {
      this.admitting.delete(aid);
    }
  }

  /**
   * Ask one advisory `(toolName, toolInput) -> verdict` question — 1 RTT steady-state, seals nothing.
   *
   * `toolInput` is the tool call's input as a plain JSON-able value; it is JCS-canonicalized and
   * digested here, and the per-call `callSig` binds the ticket to that exact digest.
   * `digestOnly: true` sends the digest without the raw input (audit-grade; no guard scan or
   * TRANSFORM). Ticket lifecycle: lazy admit, cached, refreshed at 80% TTL, retried exactly once on
   * `UNAUTHENTICATED`. An unknown verdict throws {@link UnknownVerdictError} — never an implicit
   * allow. An old runtime without the Authorize service throws `UnimplementedError`; adapters
   * typically degrade to their Observe tier on it.
   */
  async authorize(
    agent: Agent,
    toolName: string,
    toolInput?: unknown,
    opts?: {
      /** Already-canonical JCS bytes you derived yourself, via {@link jcsCanonicalize}. Mutually
       * exclusive with `toolInput`, and the point of it: pass this and the value is derived exactly
       * ONCE, by you. Otherwise a caller that needs the digest before the call canonicalizes the
       * object, this SDK canonicalizes it again, and the two derivations can disagree across the gap
       * between them (seam-sdk#60). The bytes are NOT re-canonicalized to validate them — doing so
       * would reinstate the second derivation — so canonicality is your assertion. */
      canonical?: Uint8Array;
      digestOnly?: boolean;
      features?: Record<string, string>;
      sessionId?: string;
      /** The call's end-user data subjects: the server dedupes first-wins and caps the set at 16;
       * each is signed by `callSig` v4, in the order passed. The retired singular `subject` is gone
       * (deep-cleanup 3.3 S3-O4); pass `subjects: [s]`. */
      subjects?: string[];
      agentId?: string;
      clientRequestId?: string;
      /** The caller's decision to record with the call (`AuthorizeRequest.decision`), signed by
       * `callSig` v4. Omit it to send none. An invalid one (outcome outside 1-64 of `[a-z0-9_.-]`, data
       * over 64 KiB) throws before any round trip. */
      decision?: CallSigDecision;
      timeoutMs?: number;
    },
  ): Promise<AuthorizeResult> {
    const decision = checkDecision(opts?.decision);
    const canonical = resolveCanonical(toolInput, opts?.canonical);
    const digest = toolInputDigest(canonical);
    const request = (ticket: Uint8Array) => {
      // Signed v4 (#2076) over the WIRE values assembled here. The runtime rebuilds the payload from
      // the request it received, so signing anything else is a rejected call.
      const wire = {
        ticket,
        toolInputDigest: digest,
        toolName,
        agentId: opts?.agentId ?? "",
        subjects: opts?.subjects ?? [],
        clientRequestId: opts?.clientRequestId ?? "",
        sessionId: opts?.sessionId ?? "",
        features: opts?.features ?? {},
        // Presence on the wire is the field being set, the same presence the signature framed.
        decision,
      };
      return {
        ...wire,
        toolInput: opts?.digestOnly ? new Uint8Array(0) : canonical,
        callSig: callSigV4(agent.seed(), wire),
      };
    };

    const cached = this.tickets.get(agent.aid);
    let ticket =
      cached && Date.now() < cached.refreshAtMs ? cached.ticket : await this.admit(agent, opts);
    let resp;
    try {
      resp = await this.authz.authorize(request(ticket), call(opts));
    } catch (e) {
      if (!(e instanceof UnauthenticatedError)) throw e;
      // Expired/rejected ticket: refresh once, retry once. A second failure propagates typed.
      ticket = await this.refreshTicket(agent, ticket, opts);
      resp = await this.authz.authorize(request(ticket), call(opts));
    }
    const verdict = VERDICT_NAMES[resp.verdict];
    if (!verdict) throw new UnknownVerdictError(resp.verdict, resp.authorizeId);
    if (verdict === "TRANSFORM" && resp.transformedInput.length === 0)
      // A TRANSFORM that carries no rewrite is a protocol violation; surfacing it as a result would
      // hand a truthiness-gating caller the ORIGINAL (unredacted) input to execute.
      throw new ProtocolViolationError(
        `TRANSFORM verdict without transformed_input (authorize_id=${resp.authorizeId || "<none>"}); treat as failure, never execute the original input`,
        resp.authorizeId,
      );
    return {
      verdict,
      reason: resp.reason,
      transformedInput: verdict === "TRANSFORM" ? resp.transformedInput : undefined,
      authorizeId: resp.authorizeId,
      policyVersion: resp.policyVersion,
      allowed: verdict === "ALLOW",
    };
  }

  /**
   * Re-admit after an `UNAUTHENTICATED`, coalescing concurrent refreshes to ONE.
   *
   * The re-check is the whole point (mirrors Python's `_refresh_ticket`). Unconditionally
   * invalidating and re-admitting meant N concurrent callers produced N re-admits: each one threw
   * away the ticket the previous caller had just minted, so every caller admitted for itself. Cold
   * start already coalesced correctly (they all find an empty cache and `admit`'s in-flight map
   * serializes them) — which is what made this easy to miss.
   *
   * It matters under mass revocation, which is precisely when the admission endpoint is already the
   * most loaded thing in the system: every in-flight call fails at once and, before this, every one
   * of them stampeded it.
   *
   * So: if the cache now holds a fresh ticket that is NOT the one we failed on, some other caller
   * already refreshed and we adopt theirs. Only the caller still holding the dead ticket (or
   * finding none) pays for the round trip — and even then `admit`'s coalescing bounds the fan-out
   * to one in-flight handshake. When the adopted ticket is ALSO dead (a revocation that killed
   * every outstanding ticket), the adopter's single retry fails typed — there is no second refresh,
   * because the retry in {@link authorize} is deliberately one-shot. That trade is the right one:
   * the alternative re-opens the stampede on exactly the failure that causes it.
   */
  private async refreshTicket(
    agent: Agent,
    failed: Uint8Array,
    opts?: UnaryCallOptions,
  ): Promise<Uint8Array> {
    const cached = this.tickets.get(agent.aid);
    if (cached && Date.now() < cached.refreshAtMs && !bytesEqual(cached.ticket, failed)) {
      return cached.ticket; // a concurrent caller already refreshed — adopt, never stampede
    }
    this.tickets.delete(agent.aid);
    return this.admit(agent, opts); // coalesces with any in-flight handshake
  }

  // ── The per-request credential (`seam-request-call-v1`, #508) ────────────────────────────────

  /** The headers one subject-scoped call's per-request credential rides on, or `undefined` when no
   * `credential` was supplied and the client is not bound to an agent (seam-sdk#202). `resourceId` is the verb's id for a
   * bodyless read (`getDecision`'s `decisionId` and friends); pass `""` for a bodied verb, whose id
   * lives inside `body` instead — gRPC leaves `resourceId` empty there and binds the WHOLE request
   * message instead (see {@link requestSigPayload} in `crypto.ts`). `body` is the exact schema +
   * init the caller is about to send; its `toBinary()` encoding is what the digest covers, computed
   * from the same (schema, init) pair the RPC call below serializes — never a re-derivation that
   * could disagree with what actually reaches the wire.
   *
   * `-bin`-suffixed gRPC metadata is base64 on the wire (the HTTP/2 header value is always text);
   * unlike Python's grpc library, connect-node does not do that encoding for us, so
   * {@link signedHeaders} does it. This is the NO-retry path, for `openSession`, `cancelSession` and
   * `expireSession` (D-WRITES-EXCLUDED); every other credentialed verb goes through
   * {@link credentialedCall}. `send(headers)` performs the RPC, once. */
  private async signedOnce<T, Desc extends DescMessage>(
    credential: Agent | undefined,
    rpcFullName: string,
    resourceId: string,
    opts: UnaryCallOptions | undefined,
    send: (headers: Record<string, string> | undefined) => Promise<T>,
    body?: { schema: Desc; init: MessageInitShape<Desc> },
  ): Promise<T> {
    const signer = this.signer(credential);
    if (!signer) return send(undefined);
    const ticket = await this.ticketFor(signer, opts);
    try {
      return await send(signedHeaders(signer, ticket, rpcFullName, resourceId, bodyDigestOf(body)));
    } catch (e) {
      this.forgetBurnedTicket(signer, ticket, rpcFullName, e);
      throw e;
    }
  }

  /** On a retryable refusal (`isRetryable`: `SESSION_UNAVAILABLE`, `TENANT_MOVING`, `REFUSAL_UNRECORDED`),
   * or `CONFIG_STALE`, for a {@link REPLAY_GUARDED} write, drop `ticket` (see
   * there): the runtime burned this call's proof, so the next attempt must re-admit to sign new bytes. Every other
   * error, and every read, leaves the cache alone. */
  private forgetBurnedTicket(agent: Agent, ticket: Uint8Array, rpcFullName: string, e: unknown): void {
    if (REPLAY_GUARDED.has(rpcFullName) && (isRetryable(e) || isConfigStale(e))) {
      this.invalidateTicket(agent, ticket);
    }
  }

  /** Who signs a subject-scoped call: an explicit `credential` wins, else the bound agent, else
   * nobody (no credential is sent). The one resolve step both credentialed paths share. */
  private signer(credential: Agent | undefined): Agent | undefined {
    return credential ?? this.agent;
  }

  /** The cached ticket for `agent` if it is still fresh, else a (coalesced) admit. Split out of header
   * building so the refresh path can hand {@link refreshTicket} the ticket that actually failed. */
  private async ticketFor(agent: Agent, opts?: UnaryCallOptions): Promise<Uint8Array> {
    const cached = this.tickets.get(agent.aid);
    return cached && Date.now() < cached.refreshAtMs ? cached.ticket : this.admit(agent, opts);
  }

  /**
   * Send one subject-scoped call, refreshing a rejected ticket ONCE and resending ONCE (#275) — the
   * twin of the Python clients' `_credentialed_call`, and the one place the rule lives here.
   *
   * `send(headers)` performs the RPC; it runs once, or twice when the first attempt is refused
   * `UNAUTHENTICATED`.
   *
   * - **No signer, no retry.** Without `credential` and without a bound agent there is no ticket to
   *   refresh, so `send(undefined)` runs once and its error propagates.
   * - **Refresh through {@link refreshTicket}**, the coalesced path `authorize` uses: N concurrent
   *   rejections on one AID — reads and `authorize` mixed — cost ONE re-admit (adopt-if-different,
   *   plus `admit`'s in-flight map). The refresh is keyed to the SIGNER, never to a bound agent that
   *   an explicit `credential` overrode.
   * - **Re-sign over the same body.** The signature frames the ticket bytes, so the resend is
   *   re-signed; the body digest is computed once from the one `init` both attempts send, so the two
   *   serialized requests are byte-identical.
   * - **Exactly once.** A second `UNAUTHENTICATED` propagates typed; so does a failure of the
   *   refresh's own challenge/`Admit` (a load-shed included), never looped. Any other status
   *   propagates on the first attempt with no refresh.
   * - **`retry: false` is "invalidate, then throw"**: the rejected ticket is dropped if it is still
   *   the cached one, and the error propagates. No call site uses it today: it is the flip-back path
   *   for the `submit*` steps (D-SUBMIT-RETRY) — pass `false` there and they invalidate-then-throw,
   *   with no API change.
   *
   * A rejection a new ticket cannot fix (an out-of-scope id — the runtime makes it indistinguishable
   * from a dead ticket on purpose) costs one re-admit and one resend before it throws: at most six
   * wire calls, the bound `authorize` already has. No negative cache is kept.
   */
  private async credentialedCall<T, Desc extends DescMessage = DescMessage>(
    credential: Agent | undefined,
    rpcFullName: string,
    resourceId: string,
    opts: UnaryCallOptions | undefined,
    send: (headers: Record<string, string> | undefined) => Promise<T>,
    body?: { schema: Desc; init: MessageInitShape<Desc> },
    retry = true,
  ): Promise<T> {
    const signer = this.signer(credential);
    if (!signer) return send(undefined);
    const bodyDigest = bodyDigestOf(body);
    let ticket = await this.ticketFor(signer, opts);
    try {
      return await send(signedHeaders(signer, ticket, rpcFullName, resourceId, bodyDigest));
    } catch (e) {
      this.forgetBurnedTicket(signer, ticket, rpcFullName, e);
      if (!(e instanceof UnauthenticatedError)) throw e;
      if (!retry) {
        this.invalidateTicket(signer, ticket);
        throw e;
      }
      ticket = await this.refreshTicket(signer, ticket, opts);
    }
    try {
      return await send(signedHeaders(signer, ticket, rpcFullName, resourceId, bodyDigest));
    } catch (e) {
      this.forgetBurnedTicket(signer, ticket, rpcFullName, e);
      throw e;
    }
  }

  /** Drop `failed` from the cache only if it is still the cached ticket — never a ticket a
   * concurrent caller has since refreshed in (the same rule as {@link refreshTicket}'s adopt). */
  private invalidateTicket(agent: Agent, failed: Uint8Array): void {
    const cached = this.tickets.get(agent.aid);
    if (cached && bytesEqual(cached.ticket, failed)) this.tickets.delete(agent.aid);
  }

  /** Read back one ESCALATE verdict by the `authorizeId` its `authorize()` result returned
   * (#517). NOT_FOUND for an ALLOW/DENY/TRANSFORM id, or one outside this caller's scope. */
  async getEscalation(authorizeId: string, opts?: CredentialedCallOptions) {
    return this.credentialedCall(
      opts?.credential,
      "/seam.api.v1.SeamAuthorization/GetEscalation",
      authorizeId,
      opts,
      (headers) => this.authz.getEscalation({ authorizeId }, { ...call(opts), headers }),
    );
  }

  /**
   * Read back one Authorize record by the `authorizeId` its recording `authorize(..., { decision })` call
   * returned (`SeamAuthorization/GetAuthorizeRecord`, runtime 0.153.0+, seam-runtime R5b). The view's
   * `proof` is always `PROOF_NONE`: a record is the caller's own decision, encrypted at rest and
   * retention-bounded, never evidence.
   *
   * Rejects with {@link AuthorizeRecordNotFoundError} for every miss (unknown, out of scope, expired, erased,
   * records disabled for the tenant) — one error, by status code, never by message — and
   * {@link AuthorizeRecordUnavailableError} ({@link isRetryable}, bounded; possibly permanent) when the
   * tenant's key custody refuses the open. Check {@link WIRE_FEATURE_AUTHORIZE_RECORDS} in
   * {@link serverWireFeatures} to learn whether a replica serves records at all. `credential` carries the
   * caller's identity in band (#508), with the same refresh-once rule as {@link getEscalation}; with subject
   * enforcement off the runtime serves only a proven subject, so pass one.
   */
  async getAuthorizeRecord(authorizeId: string, opts?: CredentialedCallOptions) {
    return this.credentialedCall(
      opts?.credential,
      "/seam.api.v1.SeamAuthorization/GetAuthorizeRecord",
      authorizeId,
      opts,
      // Retyped inside `send` only: a failure of the credential's refresh `Admit` (QUOTA_EXCEEDED,
      // REFUSAL_UNRECORDED) keeps its own class.
      (headers) =>
        this.authz.getAuthorizeRecord({ authorizeId }, { ...call(opts), headers }).catch((e: unknown) => {
          throw authorizeRecordError(e);
        }),
    );
  }

  /**
   * Admit (the PoP handshake) → run a coordinated decision → seal, in one call.
   *
   * `features` are optional pre-decision request features (e.g. `{ amount_band: "high" }`) that the advisory
   * learning classifier keys `context_class` on. They **never** affect the sealed record — the decision seals
   * identically with or without them. Omitted ⇒ no features (non-breaking). Mirrors the Rust reference's
   * `run_decision_with_features`.
   *
   * `votes` holds `[agent, value]`, `[agent, value, reason]` or `[agent, value, reason, proof]`, mixed freely;
   * the runtime refuses a vote without its proof. `reason` is
   * the voter's stated reason, sealed in that vote's envelope (`Vote.reason`, seam-runtime #804/#851)
   * exactly as `submitVote`'s is. A pair, or an empty reason, sends none — byte-identical to a vote
   * without one. The runtime bounds it (4096 bytes, redacted, classified) and REQUIRES it — non-empty
   * after trimming whitespace — on every vote when the governing policy sets
   * `rules["x-com.zer07labs.seam"].capture_dissent`, refusing the whole decision otherwise; neither rule is
   * mirrored here.
   * A malformed entry rejects with a `TypeError` before any RPC, the handshake included.
   *
   * **Decision lifecycle (L0.5c, dark).** `opts.gateCase`, `unit`, `prepareId`, `preparedAnswer` and
   * `decisionId` set the matching `RunDecisionRequest` fields ({@link GateRequestOptions}). Each is absent by
   * default, and an absent one leaves its field unset, so the request bytes are unchanged. `decisionId` (a v2
   * id) travels with `prepareId` (the one {@link prepareDecision} returned) and never without it. All are
   * checked before the handshake ({@link InvalidGateRequestError}). A runtime that does not implement the
   * lifecycle refuses each with `INVALID_ARGUMENT` `GATE_LIFECYCLE_NOT_BUILT` ({@link isLifecycleNotBuilt},
   * {@link gateRefusalField}). Runtimes after 0.246.0 take `gateCase` and `unit` here and still refuse the other three.
   * Every vote signs both: give {@link voteContentDigest} the same `gateCase` and `unit`.
   *
   * **A business event is decided once** by such a runtime: when `unit` names an event that was decided before, this
   * call decides nothing, and the response's `earlierDecision` is the id of that first decision.
   *
   * `opts.items` is what the decision is about ({@link DecisionItemInit}), sealed with it and covered by its signature.
   *
   * A `VERSION_DRAINED` refusal (the version this decision was admitted under was drained before it sealed;
   * nothing sealed) is answered by ONE automatic reopen — a fresh challenge and the same request, which the
   * runtime admits on the current version. A second one throws typed ({@link isVersionDrained}).
   */
  async runDecision(
    agent: Agent,
    sessionId: string,
    participants: string[],
    votes: readonly RunDecisionVote[],
    features?: Record<string, string>,
    onBehalfOf?: string[],
    opts?: RunDecisionOptions,
  ) {
    // Stage B (D2): a non-UUIDv7 session id is refused before the handshake spends a challenge.
    validateSessionId(sessionId);
    const voteMsgs = voteMessages(votes);
    // Before the handshake too: a refused Gate argument spends no challenge.
    const gate = gateFields(opts);
    const timeoutMs = call(opts).timeoutMs;
    const expectedFlow = opts?.expectedFlow && flowAssertion(opts.expectedFlow);
    const signer = opts?.credential ?? (expectedFlow && agent);
    return this.runDecisionOnce(
      agent, sessionId, participants, voteMsgs, gate, features, onBehalfOf, opts?.items, opts?.splitUnit, expectedFlow, signer, () => timeoutMs,
    );
  }

  /** One decision attempt (with its one `VERSION_DRAINED` reopen). `rpcTimeoutMs()` is read before each
   * wire call, so {@link SeamClient.runDecisionResending} can bound them by the caller's deadline. */
  private runDecisionOnce(
    agent: Agent,
    sessionId: string,
    participants: string[],
    voteMsgs: ReturnType<typeof voteMessages>,
    gate: ReturnType<typeof gateFields>,
    features: Record<string, string> | undefined,
    onBehalfOf: string[] | undefined,
    items: readonly DecisionItemInit[] | undefined,
    splitUnit: string | undefined,
    expectedFlow: ReturnType<typeof flowAssertion> | undefined,
    signer: Agent | undefined,
    rpcTimeoutMs: () => number,
  ) {
    return reopenOnceOnDrain(async () => {
      const presentation = await this.presentation(agent, { timeoutMs: rpcTimeoutMs() });
      const init = {
        sessionId,
        participants,
        votes: voteMsgs,
        ...gate,
        presentation,
        features: features ?? {},
        // Phase 0b: end-user data subjects. The engine never reads them; the kernel folds each into
        // the sealed record's participation as an inert `subject:<i>` declaration (GDPR-erasure join).
        onBehalfOf: onBehalfOf ?? [],
        items: [...(items ?? [])],
        splitUnit,
        ...(expectedFlow && { expectedFlow }),
      };
      const send = (headers?: Record<string, string>) => this.coord.runDecision(init, { timeoutMs: rpcTimeoutMs(), headers });
      if (!signer) return send();
      return this.signedOnce(
        signer,
        "/seam.api.v1.SeamCoordination/RunDecision",
        "",
        { timeoutMs: rpcTimeoutMs() },
        send,
        { schema: RunDecisionRequestSchema, init },
      );
    });
  }

  /**
   * Run many decisions over one `RunDecisions` stream. A thin pass-through: each `DecisionStreamRequest` of
   * `frames` is sent as given, and one `DecisionStreamResponse` comes back per frame, matched by `id` and in
   * completion order.
   *
   * A frame asks either for a block of admission nonces or for one decision, exactly as `RunDecision` takes
   * it. Build each decision's presentation with `buildPresentation` from a nonce and the `receiverAid` of a
   * `NonceBlock`; each nonce is spent once.
   *
   * A refused frame is an ANSWER (`refusal`: the status code, message and details the unary verb would have
   * thrown) and the stream goes on. Only the stream's own failure throws, as a typed {@link SeamRpcError},
   * while you iterate; frames not answered by then have an unknown result. Nothing is checked, resent or
   * reopened for you, unlike {@link SeamClient.runDecision}.
   *
   * `timeoutMs` bounds the WHOLE stream and is absent by default; bound one frame with its own `timeoutMs`.
   * Aborting `signal`, or leaving the loop early, ends the call. The call starts at the first read.
   */
  runDecisions(
    frames: AsyncIterable<DecisionStreamRequest>,
    opts?: { signal?: AbortSignal; timeoutMs?: number },
  ): AsyncIterable<DecisionStreamResponse> {
    const coord = this.coord;
    return (async function* () {
      // Connect leaves the call open when its iteration is left early, so the wrapper aborts it itself.
      const left = new AbortController();
      const caller = opts?.signal;
      const abort = () => left.abort(caller?.reason);
      if (caller?.aborted) abort();
      else caller?.addEventListener("abort", abort, { once: true });
      try {
        yield* coord.runDecisions(frames, { signal: left.signal, timeoutMs: opts?.timeoutMs });
      } catch (e) {
        throw toSeamError(e);
      } finally {
        caller?.removeEventListener("abort", abort);
        left.abort();
      }
    })();
  }

  /** {@link SeamClient.runDecision}, sent again with the same session id while the runtime refuses it for
   * overload, until `deadlineMs` from now (opt-in; `src/resend.ts` has the rules).
   *
   * `deadlineMs` bounds the whole call — waits and every wire call — instead of `timeoutMs`'s per-RPC
   * bound. Only an overload refusal ({@link isOverloaded}) is resent, after a random, growing wait; every
   * other error, and the last refusal when the next wait would reach the deadline, is thrown typed.
   * `resend` tunes it; `{ enabled: false }` makes one attempt bounded by the deadline. */
  async runDecisionResending(
    agent: Agent,
    sessionId: string,
    participants: string[],
    votes: readonly RunDecisionVote[],
    opts: RunDecisionResendingOptions,
  ) {
    const policy = resolveResend(opts.resend);
    const deadline = new Deadline(opts.deadlineMs, policy.now);
    validateSessionId(sessionId);
    const voteMsgs = voteMessages(votes);
    const gate = gateFields(opts);
    const expectedFlow = opts.expectedFlow && flowAssertion(opts.expectedFlow);
    const signer = opts.credential ?? (expectedFlow && agent);
    for (let attempt = 1; ; attempt++) {
      try {
        return await this.runDecisionOnce(
          agent,
          sessionId,
          participants,
          voteMsgs,
          gate,
          opts.features,
          opts.onBehalfOf,
          opts.items,
          opts.splitUnit,
          expectedFlow,
          signer,
          deadline.rpcTimeoutMs,
        );
      } catch (e) {
        const delay = waitBeforeNext(policy, e, attempt, deadline);
        if (delay === undefined) throw e;
        policy.onResend?.(attempt, delay);
        await policy.sleep(delay);
      }
    }
  }

  // ── Incremental session lifecycle (enterprise 6.2 budget surface) ─────────────────────────────
  // open → propose/vote → commit, with resume/cancel/expire/status. Budgets are first-class:
  // multi-dimension `limits` at open, per-step `usage`, and the dimension-raising resume. A step
  // whose `state === "Suspended"` is a hard budget breach (a resolved step, not a thrown error — the
  // R9 approver then resumes with a raise). A scope-floor denial throws a `PERMISSION_DENIED`.

  /** Admit (the PoP handshake) → open an incremental session. `limits` sets the 6.2 budget
   * dimensions; absent, the message count is the server default (32). The legacy `budget` count is
   * gone (deep-cleanup 3.3 S3-O3); use `limits: { messages: n }`.
   *
   * A `VERSION_DRAINED` refusal (the session never opened) is answered by ONE automatic reopen on the
   * current version, as {@link SeamClient.runDecision} does; the reopen signs fresh bytes (its presentation
   * is new), so the cached ticket is kept. A second one throws typed. */
  async openSession(
    agent: Agent,
    opts: {
      sessionId: string;
      participants: string[];
      limits?: BudgetLimits;
      mode?: string;
      onBehalfOf?: string[];
      /** The human principal the session is opened for, as the control plane's pseudonymous `p_…` id
       * (RT4, runtime 0.95.0). Optional; sent with kind `REQUESTER_KIND_HUMAN`. An id the runtime would
       * refuse throws a `RangeError` before any RPC, without echoing it. */
      requester?: string;
      /** What the decision is about ({@link DecisionItemInit}). Fixed at the open. */
      items?: readonly DecisionItemInit[];
      /** As in {@link RunDecisionOptions}, fixed at the open. It never refuses the open. A runtime up to 0.247.0 does
       * not know the field here and ignores it. When the unit is erased while the session is open, the session's
       * commit is refused `SUBJECT_ERASED`; it never gets a record, so open a new one. */
      splitUnit?: string;
      /** The case this session decides, fixed at the open and checked before the handshake. With it or `unit`, every
       * vote, ballot and objection of the session signs both: give {@link voteContentDigest} the same `gateCase` and
       * `unit`. A plain {@link submitCommit} states neither and goes by these; {@link prepareDecision} and a commit
       * with a `prepareId` state the same ones. In a flow with a Gate a plain commit of such a session is refused
       * (`INVALID_CASE`): call {@link prepareDecision}, then commit with its `prepareId`. There `unit` without `gateCase` is
       * refused at the open, with the same reason. A runtime that does not know the two fields ignores them, and refuses
       * votes signed with them. */
      gateCase?: GateCase;
      /** The unit this session's decision belongs to. Fixed and signed as `gateCase`. */
      unit?: GateUnit;
      credential?: Agent;
      timeoutMs?: number;
    },
  ) {
    // Stage B (D2): a non-UUIDv7 session id is refused before the handshake spends a challenge.
    validateSessionId(opts.sessionId);
    const requester = requesterMessage(opts.requester);
    const gate = gateFields({ gateCase: opts.gateCase, unit: opts.unit });
    return reopenOnceOnDrain(async () => {
      const init = {
        sessionId: opts.sessionId,
        participants: opts.participants,
        mode: opts.mode ?? "",
        presentation: await this.presentation(agent, opts),
        limits: opts.limits,
        onBehalfOf: opts.onBehalfOf ?? [],
        requester,
        items: [...(opts.items ?? [])],
        splitUnit: opts.splitUnit,
        ...gate,
      };
      return this.signedOnce(
        opts.credential,
        "/seam.api.v1.SeamCoordination/OpenSession",
        "",
        opts,
        (headers) => this.coord.openSession(init, { ...call(opts), headers }),
        { schema: OpenSessionRequestSchema, init },
      );
    });
  }

  /**
   * Propose an option for the session to decide.
   *
   * **Refresh-once (#275).** With a credential (`credential` or a bound agent), a rejected ticket is
   * refreshed once and this SAME request is re-signed under the new ticket and resent once; a second
   * `UNAUTHENTICATED` throws `UnauthenticatedError`. Resending an identical body is safe: the runtime
   * refuses a reused signature as `UNAUTHENTICATED` and dedupes a byte-identical step, with no second
   * effect and no second budget debit, so an application resend after a lost response, refreshed
   * here, also lands at most once.
   * - `usage` is NOT part of a step's identity: a resend differing only in `usage` is deduped and its
   *   `usage` silently dropped (not debited). A changed `reason`, proposal id or value is a new message.
   * - `SessionStep` cannot say "deduped". A duplicate of a NON-resolving step returns `decisionId`,
   *   `collectiveOutcome` and `policyEnforcement` all unset. A resend after a step that SEALED the
   *   session returns the sealed `decisionId` but NO `collectiveOutcome` (`policyEnforcement` only if
   *   the session is attestable), so after a retried write the record's copy is {@link sealAttestationOf} on {@link getDecision} (`NOT_RECORDED` on 0.61.x).
   * - A resend after the session was swept, or while an Expire/Cancel seal is pending, throws
   *   `FailedPreconditionError` (`session_not_open`) instead of returning the sealed id.
   * - A resend whose `reason` trips the runtime's boundary guard adds one more
   *   `boundary.data_flagged` audit row; the step itself is still applied once.
   */
  async submitProposal(
    sessionId: string,
    proposer: string,
    proposalId: string,
    option: string,
    usage?: StepUsage,
    opts?: CredentialedCallOptions,
  ) {
    const init = { sessionId, proposer, proposalId, option, usage };
    // Refresh-once over the SAME `init` (#275, D-SUBMIT-RETRY); see this verb's doc.
    return this.credentialedCall(
      opts?.credential,
      "/seam.api.v1.SeamCoordination/SubmitProposal",
      "",
      opts,
      (headers) => this.coord.submitProposal(init, { ...call(opts), headers }),
      { schema: ProposalRequestSchema, init },
      true,
    );
  }

  /**
   * Cast a vote on a proposal. `opts.proof` is the voter's `seam-voter-pop-v1` proof ({@link signVoterPop}
   * over {@link voteContentDigest} of the accepted proposal, with the `gateCase` and `unit` that the session was
   * opened with, if any; addressed to `SessionStep.openedAtMillis`
   * from the open); runtime 0.87.0 (#1687) refuses a vote without one (`voter_proof_required`). The same
   * `opts.proof` is taken by {@link submitObjection} and {@link submitBallot}.
   *
   * `opts.reason` is the voter's stated reason, sealed into the vote envelope
   * (seam-runtime #804). Omitted or empty means no reason, byte-identical to a vote without one. The
   * server bounds it (4096 bytes, injection-redacted, classified) and REQUIRES it when the governing
   * policy sets `rules["x-com.zer07labs.seam"].capture_dissent`; those checks are deliberately not
   * mirrored here.
   *
   * **Refresh-once (#275).** With a credential (`credential` or a bound agent), a rejected ticket is
   * refreshed once and this SAME request is re-signed under the new ticket and resent once; a second
   * `UNAUTHENTICATED` throws `UnauthenticatedError`. Resending an identical body is safe: the runtime
   * refuses a reused signature as `UNAUTHENTICATED` and dedupes a byte-identical step, with no second
   * effect and no second budget debit, so an application resend after a lost response, refreshed
   * here, also lands at most once.
   * - `usage` is NOT part of a step's identity: a resend differing only in `usage` is deduped and its
   *   `usage` silently dropped (not debited). A changed `reason`, proposal id or value is a new message.
   * - `SessionStep` cannot say "deduped". A duplicate of a NON-resolving step returns `decisionId`,
   *   `collectiveOutcome` and `policyEnforcement` all unset. A resend after a step that SEALED the
   *   session returns the sealed `decisionId` but NO `collectiveOutcome` (`policyEnforcement` only if
   *   the session is attestable), so after a retried write the record's copy is {@link sealAttestationOf} on {@link getDecision} (`NOT_RECORDED` on 0.61.x).
   * - A resend after the session was swept, or while an Expire/Cancel seal is pending, throws
   *   `FailedPreconditionError` (`session_not_open`) instead of returning the sealed id.
   * - A resend whose `reason` trips the runtime's boundary guard adds one more
   *   `boundary.data_flagged` audit row; the step itself is still applied once.
   */
  async submitVote(
    sessionId: string,
    voter: string,
    proposalId: string,
    value: string,
    usage?: StepUsage,
    opts?: { reason?: string; proof?: VoterProofInput } & CredentialedCallOptions,
  ) {
    const proof = voterProofInit(opts?.proof, "submitVote");
    const init = { sessionId, voter, proposalId, value, usage, reason: opts?.reason ?? "", ...(proof ? { proof } : {}) };
    // Refresh-once over the SAME `init` (#275, D-SUBMIT-RETRY); see this verb's doc.
    return this.credentialedCall(
      opts?.credential,
      "/seam.api.v1.SeamCoordination/SubmitVote",
      "",
      opts,
      (headers) => this.coord.submitVote(init, { ...call(opts), headers }),
      { schema: VoteRequestSchema, init },
      true,
    );
  }

  /**
   * Submit a MACP evaluation for a proposal.
   *
   * `recommendation` is MACP's closed vocabulary: `APPROVE | REVIEW | BLOCK | REJECT`.
   *
   * `confidence` is EXPLICIT PRESENCE on the wire: omitting it means *declined to claim* and is
   * **not** `0`  — the runtime never fabricates a value into the caller's intent. When present it
   * must be in `[0.0, 1.0]`; out-of-range is the server's `INVALID_ARGUMENT` (MACP refuses it —
   * `macp-modes-0.5.0 src/mode/decision.rs:166-171`), deliberately not mirrored client-side.
   *
   * `rationaleRef` is a `sha256:<hex>` context ref, or the typed `decision-cert:sha256:<64 hex>` form,
   * which the runtime accepts only when the tenant's `cert_ref` flag is on. Since runtime 0.44.0 it is **sealed**: every
   * accepted evaluation's `rationaleRef` (and whether a `confidence` was stated at all) is bound
   * into the Commitment's explanation under `seam-explanation-digest:v2`, which
   * `seam-commitment-digest:v5` covers. `verifyDecision` recomputes it locally.
   *
   * **Refresh-once (#275).** With a credential (`credential` or a bound agent), a rejected ticket is
   * refreshed once and this SAME request is re-signed under the new ticket and resent once; a second
   * `UNAUTHENTICATED` throws `UnauthenticatedError`. Resending an identical body is safe: the runtime
   * refuses a reused signature as `UNAUTHENTICATED` and dedupes a byte-identical step, with no second
   * effect and no second budget debit, so an application resend after a lost response, refreshed
   * here, also lands at most once.
   * - `usage` is NOT part of a step's identity: a resend differing only in `usage` is deduped and its
   *   `usage` silently dropped (not debited). A changed `reason`, proposal id or value is a new message.
   * - `SessionStep` cannot say "deduped". A duplicate of a NON-resolving step returns `decisionId`,
   *   `collectiveOutcome` and `policyEnforcement` all unset. A resend after a step that SEALED the
   *   session returns the sealed `decisionId` but NO `collectiveOutcome` (`policyEnforcement` only if
   *   the session is attestable), so after a retried write the record's copy is {@link sealAttestationOf} on {@link getDecision} (`NOT_RECORDED` on 0.61.x).
   * - A resend after the session was swept, or while an Expire/Cancel seal is pending, throws
   *   `FailedPreconditionError` (`session_not_open`) instead of returning the sealed id.
   * - A resend whose `reason` trips the runtime's boundary guard adds one more
   *   `boundary.data_flagged` audit row; the step itself is still applied once.
   */
  async submitEvaluation(
    sessionId: string,
    evaluator: string,
    proposalId: string,
    recommendation: string,
    opts?: {
      confidence?: number;
      reason?: string;
      rationaleRef?: string;
      usage?: StepUsage;
      credential?: Agent;
      timeoutMs?: number;
    },
  ) {
    const init = {
      sessionId,
      evaluator,
      proposalId,
      recommendation,
      reason: opts?.reason ?? "",
      // Omitting the key is absence on the wire — never `?? 0`, which would collapse "declined
      // to claim" into a real confidence value the caller never gave.
      ...(opts?.confidence !== undefined ? { confidence: opts.confidence } : {}),
      ...(opts?.rationaleRef !== undefined ? { rationaleRef: opts.rationaleRef } : {}),
      usage: opts?.usage,
    };
    // Refresh-once over the SAME `init` (#275, D-SUBMIT-RETRY); see this verb's doc.
    return this.credentialedCall(
      opts?.credential,
      "/seam.api.v1.SeamCoordination/SubmitEvaluation",
      "",
      opts,
      (headers) => this.coord.submitEvaluation(init, { ...call(opts), headers }),
      { schema: EvaluationRequestSchema, init },
      true,
    );
  }

  /**
   * Submit a MACP objection against a proposal.
   *
   * `severity` is one of `low | medium | high | critical`; empty defaults to `medium` (the MACP
   * default, applied server-side).
   *
   * **Refresh-once (#275).** With a credential (`credential` or a bound agent), a rejected ticket is
   * refreshed once and this SAME request is re-signed under the new ticket and resent once; a second
   * `UNAUTHENTICATED` throws `UnauthenticatedError`. Resending an identical body is safe: the runtime
   * refuses a reused signature as `UNAUTHENTICATED` and dedupes a byte-identical step, with no second
   * effect and no second budget debit, so an application resend after a lost response, refreshed
   * here, also lands at most once.
   * - `usage` is NOT part of a step's identity: a resend differing only in `usage` is deduped and its
   *   `usage` silently dropped (not debited). A changed `reason`, proposal id or value is a new message.
   * - `SessionStep` cannot say "deduped". A duplicate of a NON-resolving step returns `decisionId`,
   *   `collectiveOutcome` and `policyEnforcement` all unset. A resend after a step that SEALED the
   *   session returns the sealed `decisionId` but NO `collectiveOutcome` (`policyEnforcement` only if
   *   the session is attestable), so after a retried write the record's copy is {@link sealAttestationOf} on {@link getDecision} (`NOT_RECORDED` on 0.61.x).
   * - A resend after the session was swept, or while an Expire/Cancel seal is pending, throws
   *   `FailedPreconditionError` (`session_not_open`) instead of returning the sealed id.
   * - A resend whose `reason` trips the runtime's boundary guard adds one more
   *   `boundary.data_flagged` audit row; the step itself is still applied once.
   */
  async submitObjection(
    sessionId: string,
    objector: string,
    proposalId: string,
    reason: string,
    opts?: {
      severity?: string;
      usage?: StepUsage;
      proof?: VoterProofInput;
      credential?: Agent;
      timeoutMs?: number;
    },
  ) {
    const proof = voterProofInit(opts?.proof, "submitObjection");
    const init = {
      sessionId,
      objector,
      proposalId,
      reason,
      severity: opts?.severity ?? "",
      usage: opts?.usage,
      ...(proof ? { proof } : {}),
    };
    // Refresh-once over the SAME `init` (#275, D-SUBMIT-RETRY); see this verb's doc.
    return this.credentialedCall(
      opts?.credential,
      "/seam.api.v1.SeamCoordination/SubmitObjection",
      "",
      opts,
      (headers) => this.coord.submitObjection(init, { ...call(opts), headers }),
      { schema: ObjectionRequestSchema, init },
      true,
    );
  }

  /**
   * Ask decision-api, through the runtime, before committing (`PrepareDecision`, L0.5c; dark).
   *
   * Resolves to the answer to act on, the `prepareId` and `decisionId` the commit presents
   * ({@link runDecision} / {@link submitCommit} `prepareId` + `decisionId`), and the act-by `executeByMs`: the
   * commit must be admitted by then, or it is refused `GATE_ANSWER_EXPIRED` and the caller prepares again.
   *
   * Give the `gateCase` and `unit` that the session was opened with, or the runtime refuses `INVALID_CASE`. For a
   * session opened with neither, a case can be stated here only while the session has no signed vote, ballot or
   * objection, and a vote that lands during the call stops it: open the session with the case instead.
   *
   * A credentialed, replay-guarded write verb, signed like {@link submitCommit} (`body_digest` over the whole
   * request). Without a signer it is sent unsigned, as every credentialed verb is (the peer-certificate
   * route). Every argument is checked before any RPC ({@link InvalidGateRequestError},
   * {@link InvalidSessionIdError}). A runtime that does not implement the lifecycle refuses the verb outright
   * with `INVALID_ARGUMENT` `GATE_LIFECYCLE_NOT_BUILT` and no `field` ({@link isLifecycleNotBuilt}).
   */
  async prepareDecision(sessionId: string, gateCase: GateCase, opts?: PrepareDecisionOptions) {
    validateSessionId(sessionId);
    const init = prepareRequestInit(sessionId, gateCase, {
      unit: opts?.unit,
      decisionId: opts?.decisionId,
      askId: opts?.askId,
      waitingCaseId: opts?.waitingCaseId,
    });
    // Refresh-once over the SAME `init`: the resend re-signs the identical body, the same askId, the same ask.
    return this.credentialedCall(
      opts?.credential,
      "/seam.api.v1.SeamCoordination/PrepareDecision",
      "",
      opts,
      (headers) => this.coord.prepareDecision(init, { ...call(opts), headers }),
      { schema: PrepareDecisionRequestSchema, init },
      true,
    );
  }

  /**
   * Submit a MACP commit, sealing `commitmentId`'s decision.
   *
   * **A person's decision (person-decision.v1).** `opts.personDecisions` (at most one) carries the person's
   * signed decision on the case the prepared answer routed ({@link signPersonDecision}); it travels with
   * `prepareId` / `decisionId` only, and is refused before any RPC otherwise ({@link SubmitCommitOptions}).
   *
   * **Refresh-once (#275).** With a credential (`credential` or a bound agent), a rejected ticket is
   * refreshed once and this SAME request is re-signed under the new ticket and resent once; a second
   * `UNAUTHENTICATED` throws `UnauthenticatedError`. Resending an identical body is safe: the runtime
   * refuses a reused signature as `UNAUTHENTICATED` and dedupes a byte-identical step, with no second
   * effect and no second budget debit, so an application resend after a lost response, refreshed
   * here, also lands at most once.
   * - `usage` is NOT part of a step's identity: a resend differing only in `usage` is deduped and its
   *   `usage` silently dropped (not debited). A changed `reason`, proposal id or value is a new message.
   * - `SessionStep` cannot say "deduped". A duplicate of a NON-resolving step returns `decisionId`,
   *   `collectiveOutcome` and `policyEnforcement` all unset. A resend after a step that SEALED the
   *   session returns the sealed `decisionId` but NO `collectiveOutcome` (`policyEnforcement` only if
   *   the session is attestable), so after a retried write the record's copy is {@link sealAttestationOf} on {@link getDecision} (`NOT_RECORDED` on 0.61.x).
   * - A resend after the session was swept, or while an Expire/Cancel seal is pending, throws
   *   `FailedPreconditionError` (`session_not_open`) instead of returning the sealed id.
   * - A resend whose `reason` trips the runtime's boundary guard adds one more
   *   `boundary.data_flagged` audit row; the step itself is still applied once.
   */
  async submitCommit(
    sessionId: string,
    commitmentId: string,
    action: string,
    usage?: StepUsage,
    opts?: SubmitCommitOptions,
  ) {
    // person-decision.v1: checked before any RPC, beside the Gate options; none given, none sent.
    const persons = personDecisionsInit(opts?.personDecisions, opts?.prepareId);
    const init = {
      sessionId,
      commitmentId,
      action,
      usage,
      // Omitting the key is absence on the wire — see the EXPLICIT PRESENCE note on
      // `submitEvaluation`'s `confidence`/`rationaleRef` above for why this isn't `?? ""`.
      ...(opts?.supersedes !== undefined ? { supersedes: opts.supersedes } : {}),
      // L0.5c (dark): only the Gate options given, each checked before any RPC; none given, none sent.
      ...gateFields(opts),
      ...(persons.length > 0 ? { personDecisions: persons } : {}),
    };
    // Refresh-once over the SAME `init` (#275, D-SUBMIT-RETRY); see this verb's doc.
    return this.credentialedCall(
      opts?.credential,
      "/seam.api.v1.SeamCoordination/SubmitCommit",
      "",
      opts,
      (headers) => this.coord.submitCommit(init, { ...call(opts), headers }),
      { schema: CommitRequestSchema, init },
      true,
    );
  }

  // ── Quorum-mode-only steps (`macp.mode.quorum.v1`) ────────────────────────────────────────────
  // request -> ballot x N -> submitCommit (reused unchanged). Both are rejected with a typed
  // mode-mismatch error against a session opened in any other mode. That check is the server's to
  // make and is deliberately NOT mirrored here: a client-side copy of a server-side rule is a
  // second grammar to keep in sync, and the first thing to drift.

  /**
   * Open an N-of-M approval round. Only the session initiator may submit one (enforced by the
   * mode engine, not the contract). `requiredApprovals` is the N: how many APPROVE ballots close
   * the round. Range-checked as a `uint32` here so an out-of-range value names this argument
   * rather than surfacing from the generated setter.
   *
   * **Refresh-once (#275).** With a credential (`credential` or a bound agent), a rejected ticket is
   * refreshed once and this SAME request is re-signed under the new ticket and resent once; a second
   * `UNAUTHENTICATED` throws `UnauthenticatedError`. Resending an identical body is safe: the runtime
   * refuses a reused signature as `UNAUTHENTICATED` and dedupes a byte-identical step, with no second
   * effect and no second budget debit, so an application resend after a lost response, refreshed
   * here, also lands at most once.
   * - `usage` is NOT part of a step's identity: a resend differing only in `usage` is deduped and its
   *   `usage` silently dropped (not debited). A changed `reason`, proposal id or value is a new message.
   * - `SessionStep` cannot say "deduped". A duplicate of a NON-resolving step returns `decisionId`,
   *   `collectiveOutcome` and `policyEnforcement` all unset. A resend after a step that SEALED the
   *   session returns the sealed `decisionId` but NO `collectiveOutcome` (`policyEnforcement` only if
   *   the session is attestable), so after a retried write the record's copy is {@link sealAttestationOf} on {@link getDecision} (`NOT_RECORDED` on 0.61.x).
   * - A resend after the session was swept, or while an Expire/Cancel seal is pending, throws
   *   `FailedPreconditionError` (`session_not_open`) instead of returning the sealed id.
   * - A resend whose `reason` trips the runtime's boundary guard adds one more
   *   `boundary.data_flagged` audit row; the step itself is still applied once.
   */
  async submitApprovalRequest(
    sessionId: string,
    requester: string,
    requestId: string,
    action: string,
    requiredApprovals: number,
    usage?: StepUsage,
    opts?: CredentialedCallOptions,
  ) {
    const init = {
      sessionId,
      requester,
      requestId,
      action,
      requiredApprovals: u32(requiredApprovals, "requiredApprovals"),
      usage,
    };
    // Refresh-once over the SAME `init` (#275, D-SUBMIT-RETRY); see this verb's doc.
    return this.credentialedCall(
      opts?.credential,
      "/seam.api.v1.SeamCoordination/SubmitApprovalRequest",
      "",
      opts,
      (headers) => this.coord.submitApprovalRequest(init, { ...call(opts), headers }),
      { schema: ApprovalRequestRequestSchema, init },
      true,
    );
  }

  /**
   * Cast one ballot against an open approval request. One RPC covers approve/reject/abstain: the
   * three upstream MACP payloads are structurally identical, and `choice` is what selects the wire
   * envelope. `BALLOT_CHOICE_UNSPECIFIED` is not a vote — passing it is the server's
   * INVALID_ARGUMENT to raise.
   *
   * **Refresh-once (#275).** With a credential (`credential` or a bound agent), a rejected ticket is
   * refreshed once and this SAME request is re-signed under the new ticket and resent once; a second
   * `UNAUTHENTICATED` throws `UnauthenticatedError`. Resending an identical body is safe: the runtime
   * refuses a reused signature as `UNAUTHENTICATED` and dedupes a byte-identical step, with no second
   * effect and no second budget debit, so an application resend after a lost response, refreshed
   * here, also lands at most once.
   * - `usage` is NOT part of a step's identity: a resend differing only in `usage` is deduped and its
   *   `usage` silently dropped (not debited). A changed `reason`, proposal id or value is a new message.
   * - `SessionStep` cannot say "deduped". A duplicate of a NON-resolving step returns `decisionId`,
   *   `collectiveOutcome` and `policyEnforcement` all unset. A resend after a step that SEALED the
   *   session returns the sealed `decisionId` but NO `collectiveOutcome` (`policyEnforcement` only if
   *   the session is attestable), so after a retried write the record's copy is {@link sealAttestationOf} on {@link getDecision} (`NOT_RECORDED` on 0.61.x).
   * - A resend after the session was swept, or while an Expire/Cancel seal is pending, throws
   *   `FailedPreconditionError` (`session_not_open`) instead of returning the sealed id.
   * - A resend whose `reason` trips the runtime's boundary guard adds one more
   *   `boundary.data_flagged` audit row; the step itself is still applied once.
   */
  async submitBallot(
    sessionId: string,
    voter: string,
    requestId: string,
    choice: BallotChoice,
    reason = "",
    usage?: StepUsage,
    opts?: { proof?: VoterProofInput } & CredentialedCallOptions,
  ) {
    const proof = voterProofInit(opts?.proof, "submitBallot");
    const init = { sessionId, voter, requestId, choice, reason, usage, ...(proof ? { proof } : {}) };
    // Refresh-once over the SAME `init` (#275, D-SUBMIT-RETRY); see this verb's doc.
    return this.credentialedCall(
      opts?.credential,
      "/seam.api.v1.SeamCoordination/SubmitBallot",
      "",
      opts,
      (headers) => this.coord.submitBallot(init, { ...call(opts), headers }),
      { schema: BallotRequestSchema, init },
      true,
    );
  }

  async cancelSession(sessionId: string, opts?: CredentialedCallOptions) {
    const init = { sessionId };
    return this.signedOnce(
      opts?.credential,
      "/seam.api.v1.SeamCoordination/CancelSession",
      "",
      opts,
      (headers) => this.coord.cancelSession(init, { ...call(opts), headers }),
      { schema: SessionRefSchema, init },
    );
  }
  async expireSession(sessionId: string, opts?: CredentialedCallOptions) {
    const init = { sessionId };
    return this.signedOnce(
      opts?.credential,
      "/seam.api.v1.SeamCoordination/ExpireSession",
      "",
      opts,
      (headers) => this.coord.expireSession(init, { ...call(opts), headers }),
      { schema: SessionRefSchema, init },
    );
  }
  async sessionStatus(sessionId: string, opts?: CredentialedCallOptions) {
    return this.credentialedCall(
      opts?.credential,
      "/seam.api.v1.SeamCoordination/SessionStatus",
      sessionId,
      opts,
      (headers) => this.coord.sessionStatus({ sessionId }, { ...call(opts), headers }),
    );
  }

  /** Returns the raw `DecisionRecordView`. Read its policy enforcement with
   * {@link policyEnforcementOf}, its seal attestation with {@link sealAttestationOf} (runtime
   * 0.61.0+) and its experiment allocation with {@link allocationOf} (runtime 0.76.0+) rather than
   * the raw fields. `opts.clearance` sends `x-seam-clearance` ({@link Clearance}); omitted, the read
   * is at `Public`. */
  async getDecision(decisionId: string, opts?: DecisionReadOptions) {
    checkClearance("getDecision", opts?.clearance);
    return this.credentialedCall(
      opts?.credential,
      "/seam.api.v1.SeamCoordination/GetDecision",
      decisionId,
      opts,
      (headers) =>
        this.coord.getDecision(
          { decisionId },
          { ...call(opts), headers: withClearance(headers, opts?.clearance) },
        ),
    );
  }
  async replayDecision(decisionId: string, opts?: DecisionReadOptions) {
    checkClearance("replayDecision", opts?.clearance);
    return this.credentialedCall(
      opts?.credential,
      "/seam.api.v1.SeamCoordination/ReplayDecision",
      decisionId,
      opts,
      (headers) =>
        this.coord.replayDecision(
          { decisionId },
          { ...call(opts), headers: withClearance(headers, opts?.clearance) },
        ),
    );
  }
  issuerAid(opts?: UnaryCallOptions) {
    return this.trust.issuerAid({}, call(opts)).then((r) => r.issuerAid);
  }
  /**
   * The runtime's version (seam.api.v1 `SeamTrust/ServerInfo`, runtime 0.63.0+): a semver string
   * such as `"0.63.0"` — the seamd crate version, which the runtime always sets — returned verbatim,
   * not parsed or normalised. Like {@link issuerAid} it needs no credential or ticket (only TLS/mTLS
   * gates it), and the SDK never retries it. A runtime older than 0.63.0 rejects with
   * `UnimplementedError`: fall back to an explicitly configured version or to control-plane
   * discovery. The value is server-asserted and unsigned — an input for picking a compatible SDK or
   * adapter, never a trust signal.
   */
  serverInfo(opts?: UnaryCallOptions) {
    return this.trust.serverInfo({}, call(opts)).then((r) => r.runtimeVersion);
  }

  /** The wire features this runtime replica accepts (`ServerInfoResponse.wireFeatures`, OI-R6), sorted,
   * e.g. `["enroll.kind", "outcome.observed_at", "outcome.reward_metrics"]`. Same call as
   * {@link serverInfo} (no credential, never retried). A gated request field is sent only while its
   * feature is listed ({@link WIRE_FEATURE_OUTCOME_REWARD_METRICS}, {@link WIRE_FEATURE_OUTCOME_OBSERVED_AT},
   * {@link WIRE_FEATURE_ENROLL_KIND}). The list is a build constant of the replica that answers: during a
   * rolling deploy behind a load balancer, re-check per connection or per cycle rather than caching it
   * for the process. A runtime 0.63.0-0.70.x resolves `[]`; an older one rejects with
   * `UnimplementedError`. */
  serverWireFeatures(opts?: UnaryCallOptions): Promise<string[]> {
    return this.trust.serverInfo({}, call(opts)).then((r) => [...r.wireFeatures]);
  }
  /**
   * The identity the runtime resolves for the caller's credential (seam.api.v1 `SeamTrust/WhoAmI`,
   * runtime 0.71.0+): a `WhoAmIResponse` with `tenant`, `namespace`, `kind` (the enrolment kind — one
   * of `ENROLMENT_KINDS`) and `subjectEnforcement`, returned as the runtime sent it.
   *
   * Unlike {@link serverInfo} it is subject-bearing: the call carries `opts.credential` (default: the
   * bound agent) as a `seam-request-call-v1` credential that binds the verb only (no resource id, no
   * body digest), and refreshes a rejected ticket once, like every credentialed read (#275). It writes
   * nothing and is permitted for every enrolment kind. With subject enforcement on, an unenrolled or
   * revoked AID (or no credential at all) rejects with `UnauthenticatedError` — which is how a caller
   * tells "my credential is wrong" from "this resource is out of my scope". With it off, an unproven
   * caller gets the empty triple and `subjectEnforcement: false`. A runtime older than 0.71.0 rejects
   * with `UnimplementedError`.
   */
  async whoAmI(opts?: CredentialedCallOptions) {
    return this.credentialedCall(
      opts?.credential,
      "/seam.api.v1.SeamTrust/WhoAmI",
      "",
      opts,
      (headers) => this.trust.whoAmI({}, { ...call(opts), headers }),
    );
  }
  async getCommitmentProof(decisionId: string, opts?: DecisionReadOptions) {
    checkClearance("getCommitmentProof", opts?.clearance);
    return this.credentialedCall(
      opts?.credential,
      "/seam.api.v1.SeamCoordination/GetCommitmentProof",
      decisionId,
      opts,
      (headers) =>
        this.coord.getCommitmentProof(
          { decisionId },
          { ...call(opts), headers: withClearance(headers, opts?.clearance) },
        ),
    );
  }

  /** Report a delayed correctness outcome for a sealed decision (advisory, Plan R). The sealed record is
   * never mutated; this only emits a LEARNING_OUTCOME. Resolves whether it was recorded.
   *
   * `idempotencyKey` is **required** (seam-runtime #1154): 1–128 printable ASCII characters, checked
   * here before any network call. It must be **stable per logical outcome**. A retry of the same report
   * must reuse the key, which makes the retry a no-op that answers `recorded` again. Another measure, or a
   * second reporter, needs a NEW key. Send one final value per measure: a report without a label can't be
   * corrected yet, and this method sends no label. Reusing a key with a different `correct`/`verifiedBy` is
   * refused with `INVALID_ARGUMENT`. Derive it from your own outcome identity (for example your review
   * or ticket id), never from a fresh random value per attempt, which would turn every retry into a
   * second report. It is stored durably and never erased, so keep personal data out of it.
   *
   * The key lives in a required options object rather than a positional argument on purpose: the old
   * third positional was `verifiedBy`, and a string there must not silently become the key.
   * `credential` opts in to the in-band request credential (#508), digest over the whole message.
   * With a credential (explicit or the bound agent), an `UNAUTHENTICATED` refreshes the ticket once
   * and re-signs and resends the SAME request once (#275); a second rejection throws
   * `UnauthenticatedError`.
   *
   * `correct` is `true` (the decision was right), `false` (it was wrong) or `null` (nobody said). `null` needs a
   * `reward` or `metrics`, because without one the report says nothing. Send `null` only while
   * {@link serverWireFeatures} lists {@link WIRE_FEATURE_OUTCOME_RESULT}: an older runtime records it as wrong.
   *
   * `reward`, `metrics` and `observedAt` (Branchpoint BP-2 / OI-R1) are optional and **gated by the
   * runtime**: send them only while {@link serverWireFeatures} lists
   * {@link WIRE_FEATURE_OUTCOME_REWARD_METRICS} (`reward`/`metrics`) or
   * {@link WIRE_FEATURE_OUTCOME_OBSERVED_AT} (`observedAt`), and never probe for support with a real
   * report — an outcome is permanent. A runtime that does not accept them (0.71.0 and 0.72.x, before
   * BP-2c in 0.73.0) refuses the report with `INVALID_ARGUMENT`; a runtime older than 0.71.0 **silently drops
   * them** and records the outcome without them. `reward` is a finite number; `metrics` maps at most 16
   * keys matching `^[a-z][a-z0-9_]{0,62}$` to finite numbers (an empty object is the same as none);
   * `observedAt` is the source-event time, a `Date` or integer ms since the Unix epoch, and the runtime
   * refuses one earlier than the decision's seal or more than 300 s past its clock. Every check but that
   * last one runs here, before any network call (`InvalidArgumentError`). They are part of the outcome
   * the key identifies: a replay of the key with a different value is refused.
   *
   * Right after a decision the runtime can refuse the report because it cannot read the decision yet
   * (`FAILED_PRECONDITION`, reason `RECORD_UNAVAILABLE`). Only that refusal is tried again, with the same key,
   * for about 5 seconds; then it is thrown. So the call can last that long on top of `timeoutMs`, which bounds
   * each attempt. A lost reply is not tried again: the error carries `mayHaveHappened = true`, and sending the
   * same report with the same key is safe. */
  async reportOutcome(
    decisionId: string,
    correct: boolean | null,
    opts: {
      idempotencyKey: string;
      verifiedBy?: string;
      reward?: number;
      metrics?: { [key: string]: number };
      observedAt?: ObservedAt;
    } & CredentialedCallOptions,
  ): Promise<boolean> {
    const idempotencyKey = checkIdempotencyKey(opts.idempotencyKey);
    const fields = checkOutcomeFields(opts);
    const init = {
      decisionId,
      ...checkOutcomeResult(correct, fields),
      verifiedBy: opts.verifiedBy,
      idempotencyKey,
      // Only the set ones: a field left out stays off the wire.
      ...fields,
    };
    // Refresh-once over the SAME `init` (#275): idempotent on the signed key, exempt from the replay
    // guard, so a resend of a report that already landed is a no-op.
    const resp = await this.credentialedCall(
      opts.credential,
      "/seam.api.v1.SeamCoordination/ReportOutcome",
      "",
      opts,
      outcomeSender((headers) => this.coord.reportOutcome(init, { ...call(opts), headers })),
      { schema: ReportOutcomeRequestSchema, init },
    );
    return resp.recorded;
  }

  // ── Context binding (data plane) ──────────────────────────────────────────────────────────────

  /** Register context content at a `fidelity` (`Digest` | `Reference` | `Value`); resolves its content
   * ref (a `sha256:` ref or an `acdp://` remote id).
   *
   * **A credential is required from runtime 0.72.0** (B1 Phase 2): `SeamContext` serves only a proven
   * subject — this in-band request credential (#508) or a cert-bound mTLS identity — and scopes the
   * registration by that subject's enrolment. `credential` defaults to the bound agent
   * ({@link SeamClientOptions.agent}); on an unbound client with no `credential` and no cert-bound
   * mTLS, a 0.72.0 runtime rejects the call `UNAUTHENTICATED`. Against an older runtime the headers
   * pass through unchecked and the call behaves as before.
   *
   * The signature binds the bodied framing: an empty resource id and a digest of the whole request.
   * `RegisterContext` is replay-guarded ({@link REPLAY_GUARDED}), so a resend is never the same bytes:
   * an `UNAUTHENTICATED` refreshes the ticket once and re-signs the SAME request under the fresh ticket
   * once (#275); a second rejection throws `UnauthenticatedError`. */
  async registerContext(
    content: Uint8Array,
    fidelity: string,
    derivedFrom: string[] = [],
    opts?: CredentialedCallOptions,
  ): Promise<string> {
    const init = { content, fidelity, derivedFrom };
    const resp = await this.credentialedCall(
      opts?.credential,
      "/seam.api.v1.SeamContext/RegisterContext",
      "",
      opts,
      (headers) => this.context.registerContext(init, { ...call(opts), headers }),
      { schema: RegisterContextRequestSchema, init },
    );
    return resp.contentRef;
  }

  /**
   * Resolve context refs to their bindings.
   *
   * Returns the generated `ContextBinding` unchanged — nothing is projected or renamed, so every
   * field the contract carries arrives, including the five ACDP receipt slots (`contentHash`,
   * `receiptHash`, `keyStatus`, `resolvedStatus`, `receiptKeyStatus`), `retraction`, and the P3
   * key-revocation pair (`revocation`, `revocationTrustClass`), all of which this SDK passes through
   * without interpreting. `keyStatus` and `receiptKeyStatus` (closed, PascalCase) and
   * `resolvedStatus` (open, lowercase) are byte-identical to what enters the `context_digest`
   * preimage — do not case-fold, normalise or map them. `receiptKeyStatus` is present exactly when
   * `receiptHash` is: `Historical` means the receipt was verified under a rotated-out registry key —
   * valid history, NOT a current registry attestation, and must not be presented as one.
   * `contextDigestV4` (crypto.ts) recomputes the sealed digest from these bindings and refuses an unpaired
   * or out-of-vocabulary slot.
   *
   * **A credential is required from runtime 0.72.0** (B1 Phase 2), exactly as for
   * {@link registerContext}: `credential` (default: the bound agent) is sent as a bodied #508 request
   * credential (empty resource id, whole-message digest), and the runtime resolves only refs within the
   * proven subject's scope. `ResolveContext` writes nothing, so it is NOT replay-guarded: an
   * `UNAUTHENTICATED` refreshes the ticket once and resends once (#275), like every credentialed read.
   */
  async resolveContext(refs: string[], opts?: CredentialedCallOptions): Promise<ContextBinding[]> {
    const init = { refs };
    const resp = await this.credentialedCall(
      opts?.credential,
      "/seam.api.v1.SeamContext/ResolveContext",
      "",
      opts,
      (headers) => this.context.resolveContext(init, { ...call(opts), headers }),
      { schema: ResolveContextRequestSchema, init },
    );
    return resp.bindings;
  }

  // ── Trust / verification (data plane) ─────────────────────────────────────────────────────────

  /** The runtime's answer on a rooted commitment, relayed: not a verdict this SDK reached. The message
   * this sends carries the caller's `Commitment` as given, v8 `items` and `requester` (fields 16 and 17)
   * included, each with its `raw` body when the caller has it; what the runtime makes of them is its answer.
   * For a local, zero-server-trust verdict use {@link verifyDecision}, which answers yes only on complete content. */
  async verifyCommitment(
    commitment: Commitment,
    signedArtifact: Uint8Array,
    opts?: UnaryCallOptions,
  ): Promise<boolean> {
    return (await this.trust.verifyCommitment({ commitment, signedArtifact }, call(opts))).valid;
  }

  /** Verify a counterparty's published audit-chain anchor (network mode). `opts.tenant` scopes the
   * lookup to the partition the party was registered under — omitted, it sends `""` (the untenanted
   * partition), matching the pre-#903 behavior. Unlike {@link verifyPartyAttestation}, whose tenant
   * lives *inside* the attestation message itself, `Anchor` is deliberately tenant-agnostic, so this
   * tenant is a sibling of `partyId`/`anchor` on the request, not a field of the anchor. */
  async verifyPartyAnchor(
    partyId: string,
    anchor: Anchor,
    opts?: { tenant?: string; timeoutMs?: number },
  ): Promise<boolean> {
    return (
      await this.trust.verifyPartyAnchor(
        { partyId, anchor, tenant: opts?.tenant ?? "" },
        call(opts),
      )
    ).valid;
  }

  /** Verify a counterparty's signed chain-head attestation against the registry-pinned key (A14 network
   * mode). Resolves `true` iff the attestation's Ed25519 signature checks out against the pubkey
   * registered for `partyId`; `false` for an unknown party or any tamper (a boolean verdict, never a
   * rejection) — mirroring {@link verifyPartyAnchor}, except that this attestation's own `tenant` field
   * scopes the lookup, whereas {@link verifyPartyAnchor} takes `tenant` as a request-level option since
   * `Anchor` carries no tenant of its own. Since seam-runtime #835 step 4 that `tenant` is SIGNED: a
   * non-empty one verifies under the v2 framing only, so a v1 attestation relabelled to a tenant resolves
   * `false`. */
  async verifyPartyAttestation(
    partyId: string,
    attestation: ChainHeadAttestation,
    opts?: UnaryCallOptions,
  ): Promise<boolean> {
    return (await this.trust.verifyPartyAttestation({ partyId, attestation }, call(opts)))
      .valid;
  }

  /**
   * Fetch a sealed decision's proof and verify its rooted TCT locally — zero server trust.
   * `expectedIssuer` is the issuer AID the caller pinned out of band (or TOFU-cached via `issuerAid()`);
   * the server-supplied `proof.issuerAid` must match, so a malicious server can't substitute its own key.
   *
   * Resolves `true` iff the rooted TCT is cryptographically valid for the pinned issuer, `false` for an
   * ordinary invalid decision. Rejects with {@link IssuerMismatchError} when the proof's issuer AID does
   * not match `expectedIssuer` — a distinct security signal (an attempted key substitution), never
   * downgraded to a bland `false`. Mirrors the Rust reference's distinct `ClientError::Crypto`.
   *
   * `signedArtifact` must decode as UTF-8; a non-UTF-8 artifact throws `TypeError` rather than
   * decoding lossily. Mirrors the Python SDK, where the equivalent `.decode()` raises
   * `UnicodeDecodeError` — both SDKs fail loud on a corrupted artifact instead of silently
   * returning `false`, which would be indistinguishable from an ordinary invalid decision.
   *
   * **Evidence grade needs `opts.sealedAtMs`** (S-4, runtime 0.123.0): the `sealed_at` of this decision's
   * **chained** `DECISION_SEALED` link (e.g. a streamed event `verifyStreamedRecordDigest` accepted), never the
   * served `DecisionRecordView.sealedAt`. Given, the TCT's self-asserted `iat` must equal
   * `floor(sealedAtMs / 1000)` ({@link verifyTct}), which refuses a token backdated with a leaked seal key,
   * and its `jti` must be {@link tctJti} over `decisionId` and `sealedAtMs` (seam-runtime 0.127.0 P4), which
   * refuses another record's genuine seal served for this one. Without it, this proves a certified seal key
   * signed the statement, not when, and under v5 and v6 not for which record.
   *
   * A v7 record is always checked against `decisionId`: without `sealedAtMs`, its `jti` must name that
   * decision at some millisecond of the token's own `iat` second. Its seal kind and a person's decision are
   * then read against that id.
   */
  async verifyDecision(
    decisionId: string,
    expectedIssuer: string,
    opts?: DecisionReadOptions & { sealedAtMs?: bigint | number },
  ): Promise<boolean> {
    const { sealedAtMs, ...readOpts } = opts ?? {};
    const proof = await this.getCommitmentProof(decisionId, readOpts);
    if (proof.issuerAid !== expectedIssuer)
      throw new IssuerMismatchError(proof.issuerAid, expectedIssuer);
    const c = proof.commitment;
    if (!c) return false;
    const tct = new TextDecoder("utf-8", { fatal: true }).decode(c.signedArtifact);
    // #1687: the voter records must come from THIS decision's session — `(tenant, session)` of its id.
    const decision = decisionOf(decisionId);
    if (decision === undefined) return false;
    const served = servedUnder(sealedVersionOf(expectedIssuer, tct), c);
    if (served === null) return false;
    return verifyTctAsked(
      expectedIssuer,
      tct,
      served.view,
      undefined,
      // P4: the evidence grade binds the jti to the record this proof was asked for.
      { decision, sealedAtMs, decisionId: sealedAtMs === undefined ? undefined : decisionId },
      // A v7 record must name that decision even when the caller has no seal time.
      decisionId,
      served.contentComplete,
    );
  }
}


// The lowercase words `seam-explanation-digest:v2` frames, by `ExplanationKind` value. An unknown or
// UNSPECIFIED kind maps to a word the digest refuses, so verification fails closed rather than guessing.
const EXPLANATION_KIND_WORDS: Partial<Record<ExplanationKind, string>> = {
  [ExplanationKind.VOTE]: "vote",
  [ExplanationKind.EVALUATION]: "evaluation",
  [ExplanationKind.OBJECTION]: "objection",
  [ExplanationKind.BALLOT]: "ballot",
  [ExplanationKind.PROPOSAL]: "proposal",
  [ExplanationKind.PERSON_DECISION]: "person_decision",
};

/**
 * The snake_case commitment {@link verifyTct} takes, from a served `Commitment` (seam-commitment-digest:v5).
 *
 * Carries the committer and the sealed explanation — the entries AND the published digest — so
 * verification recomputes the explanation digest from the entries and requires it to equal the published
 * one before binding it. The proto cannot tell "no entries served" from "zero entries" (`explanation` is
 * always an array), so, as in the Python SDK's `commitment_view`, the entries are always treated as
 * supplied: an empty list with a non-empty published digest verifies `false`. An empty
 * `explanationDigest` (unset bytes) is "not published". Explicit presence is preserved: an absent
 * `confidence` / `rationaleRef` stays `null`, never `0` / `""`, and an absent `supersedes` stays
 * `undefined` while a present empty one stays `""` — v4 frames the two differently (a presence byte).
 * Each entry's `voterVerification` (#1687) maps field for field; an UNSPECIFIED or unknown `method`
 * maps to a word the digest refuses, and a `contentDigest` that is not 32 bytes is refused too, so
 * verification fails closed rather than hashing a record the runtime never sealed. Field 9 is framed
 * from the served `selection` (runtime 0.90.0, option selection) with explicit presence: absent is "not a
 * selection decision" (`0x00`), and a present block is projected field for field and re-encoded, so a
 * block the runtime could not have sealed fails verification closed; `verifyTct` then recomputes the
 * winner from the sealed entries (`verifySelection`) and refuses a tampered selection. Field 10 comes from the served
 * Gate block (`gate.body`, the exact `0x05` body) and field 12 from `env`; under v6 `verifyTct` rebuilds the
 * raw trailers from them. A v7 record serves its Gate block as `gateV2` instead. Field 11, `governingDocSha256` (#1711, `optional bytes`), keeps its explicit
 * presence: `undefined` (ungoverned) stays absent, and a present value — even an empty one — is passed
 * through as served, so a wrong length fails closed rather than reading as ungoverned.
 */
/** The version the token's statement selects, or `undefined` when it does not read: {@link verifyTctAsked} then
 * refuses it itself. */
function sealedVersionOf(issuer: string, tct: string): string | undefined {
  try {
    return selectFromStatementObject(tctEnvelope(issuer, tct).statement);
  } catch {
    return undefined;
  }
}

/** The served record as the selected version reads it, or `null` for a record that version refuses. Under v8 the
 * served `items` and `requester` (fields 16 and 17) are read as the proof reader reads its own: each digest must
 * name something ("none" is said by leaving the object out), shown raw bodies must hash to it, an unknown
 * critical type is refused, and the content is complete only when the items are shown and none is held back. A
 * requester shown by its hash alone leaves the content complete. Under any older version a served `items` or
 * `requester` is refused (`public_field_needs_v8`), as the proof reader refuses it. */
function servedUnder(
  version: string | undefined,
  c: Commitment,
): { view: CommitmentView; contentComplete?: boolean } | null {
  const view = commitmentView(c);
  if (version !== "v8") return c.items === undefined && c.requester === undefined ? { view } : null;
  try {
    const { content_state, ...items } = checkPublicItems(
      c.items && {
        digest: c.items.digest,
        critical_types: [...c.items.criticalTypes],
        ...(c.items.raw === undefined ? {} : { raw: c.items.raw }),
      },
    );
    const { requester_hash } = checkPublicRequester(
      c.requester && { digest: c.requester.digest, ...(c.requester.raw === undefined ? {} : { raw: c.requester.raw }) },
    );
    return { view: { ...view, ...items, requester_hash }, contentComplete: content_state === "complete" };
  } catch {
    return null;
  }
}

export function commitmentView(c: Commitment): CommitmentView {
  return {
    id: c.id,
    action: c.action,
    authority: c.authority,
    auth_method: c.authMethod,
    trust_basis: c.trustBasis,
    // v4 frames absent and present-empty differently (a presence byte), so explicit presence must
    // survive: `c.supersedes || ""` turned every unsuperseding commitment into a present-empty one
    // and its TCT would never verify.
    supersedes: c.supersedes,
    committer: c.committer,
    governing_doc_sha256: c.governingDocSha256 ?? null,
    // Flows (#420): the Gate block's exact `0x05` body and the governed env, explicit presence. Under v6
    // verifyTct rebuilds the raw trailers from these and field 11 (servedCommitmentTrailers); v5 refuses either.
    gate_body: c.gate === undefined ? null : c.gate.body,
    // A v7 record's Gate block, the exact Gate body v2 or v3; v5 and v6 refuse it.
    gate_v2: c.gateV2 === undefined ? null : c.gateV2.body,
    env: c.env ?? null,
    // Record format v8 (fields 16 and 17), explicit presence: a served digest is carried as served, an absent
    // one stays absent. A v5 to v7 reader refuses any of the three (public_field_needs_v8); verifyDecision reads
    // the two objects whole under a v8 statement (servedUnder), raw bodies and content state included.
    ...(c.items === undefined ? {} : { items_hash: c.items.digest, critical_types: [...c.items.criticalTypes] }),
    ...(c.requester === undefined ? {} : { requester_hash: c.requester.digest }),
    selection:
      c.selection === undefined
        ? null
        : {
            rule: c.selection.rule,
            rule_version: c.selection.ruleVersion,
            default_weight: c.selection.defaultWeight,
            weights: c.selection.weights.map((w) => ({ participant: w.participant, weight: w.weight })),
            tie: c.selection.tie,
            abstention: c.selection.abstention,
            min_ballots: c.selection.minBallots,
            policy_version: c.selection.policyVersion,
            rules_digest: c.selection.rulesDigest,
            participants: [...c.selection.participants],
            on_behalf_of: [...c.selection.onBehalfOf],
            context: c.selection.context.map((x) => ({ ctx_ref: x.ctxRef, content_hash: x.contentHash })),
            winner_proposal_id: c.selection.winnerProposalId,
            statement_digest: c.selection.statementDigest ?? null,
          },
    explanation_digest: c.explanationDigest,
    explanation: c.explanation.map((e) => ({
      kind: EXPLANATION_KIND_WORDS[e.kind] ?? `<unknown kind ${e.kind}>`,
      participant: e.participant,
      proposal_id: e.proposalId,
      value: e.value,
      reason: e.reason,
      confidence: e.confidence ?? null,
      rationale_ref: e.rationaleRef ?? null,
      voter_verification: e.voterVerification === undefined ? null : voterVerificationView(e.voterVerification),
    })),
  };
}

// The lowercase words `seam-explanation-digest:v2` frames for `VoterVerificationRecord.method`. UNSPECIFIED
// (never sealed) and any unknown value map to a word the digest refuses.
const VOTER_VERIFICATION_WORDS: Partial<Record<VoterVerification, string>> = {
  [VoterVerification.POP]: "pop",
  [VoterVerification.CP_SIGNED]: "cp_signed",
};

function voterVerificationView(v: VoterVerificationRecord): VoterVerificationInput {
  return {
    method: VOTER_VERIFICATION_WORDS[v.method] ?? `<unknown method ${v.method}>`,
    principal: v.principal,
    content_digest: v.contentDigest,
    issued_at_ms: v.issuedAtMs,
    expires_at_ms: v.expiresAtMs,
    signature: v.signature,
    signer_certificate: v.signerCertificate,
    tenant: v.tenant,
    namespace: v.namespace,
    session_id: v.sessionId,
    opened_at_millis: v.openedAtMillis,
    issuer: v.issuer,
    audience: v.audience,
    accepted_at_ms: v.acceptedAtMs,
  };
}

/** The runtime's `ReportOutcome` key rule (#1154), checked before any network call: 1–128 printable
 * ASCII characters (U+0020..U+007E). */
function checkIdempotencyKey(key: string): string {
  if (typeof key !== "string" || key.length < 1 || key.length > 128 || !/^[\x20-\x7e]+$/.test(key)) {
    throw new InvalidArgumentError(
      "reportOutcome: idempotencyKey must be 1-128 printable ASCII characters (U+0020..U+007E); " +
        "the runtime refuses anything else with INVALID_ARGUMENT",
      Code.InvalidArgument,
    );
  }
  return key;
}
