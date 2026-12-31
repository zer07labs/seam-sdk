// Public entry point for @zer07labs/seam-sdk.
//
// `SeamClient` — the data-plane client (admission → decide/seal, sessions & budgets, context, trust,
// local zero-server-trust verification). `SeamAdminClient` — the management-plane client (GDPR erasure +
// governance), which targets a separate endpoint with an optional bearer token.

export * from "./client.js";
export {
  CLEARANCES,
  CLEARANCE_CONFIDENTIAL,
  CLEARANCE_FINANCIAL,
  CLEARANCE_HEADER,
  CLEARANCE_INTERNAL,
  CLEARANCE_PHI,
  CLEARANCE_PII,
  CLEARANCE_PUBLIC,
  type Clearance,
} from "./clearance.js";
export * from "./admin.js";
export * from "./outcome.js";
export * from "./certificate.js";
export { REQUESTER_ID_MAX_BYTES, REQUESTER_ID_MIN_BYTES, validRequesterId } from "./requester.js";
export * from "./crypto.js";
export * from "./gate_answer_v4.js";
export * from "./gate_v2.js";
// person-decision.v1 (Gate seal kind 6): the Gate body v3, the seal-kind cross-check and the reader rule.
export * from "./gate_v3.js";
// A person's decision in an outage of the model (seal kind 7), and the documents a decision names.
export * from "./gate_v4.js";
export * from "./stamp.js";
export * from "./person_decision.js";
export {
  CommitmentProofRefusedError,
  verifyCommitmentProof,
  type CommitmentProofOptions,
  type CommitmentProofReport,
} from "./commitment_proof.js";
export {
  ITEMS_HASH_NONE,
  ITEM_TYPE_HELD,
  REQUESTER_HASH_NONE,
  checkPartProof,
  currencyDecimals,
  decidedAmountOf,
  decodeItemsBody,
  decodeRequesterBody,
  decodeSecretsBody,
  formatAmount,
  isCompleteContent,
  itemsHash,
  partProof,
  requesterHash,
  type Amount,
  type ContentState,
  type DecidedAmount,
  type HeldItem,
  type Item,
  type ItemSecret,
  type ItemsBody,
  type PlainPart,
  type RequesterBody,
} from "./items.js";
// decision-api-gate-deferred.v1 (draft, dark): the deferred ask, its signed acknowledgement, the decided link.
export * from "./gate_deferred.js";
// Flows W2 (A7): the event's flow attribution — attributed, unsealed; absence is normal.
export { flowRefOf, type ExpectedFlow, type FlowRefCarrier } from "./flow.js";
// Stage B (SB-F1): the unsealed log position (chain, flow_seq) and a step's server-assigned position.
export {
  chainKeyRefusal,
  locatorOf,
  MalformedLocatorError,
  stepPosition,
  type ChainKeyError,
  type ChainLocator,
  type StepPosition,
} from "./locator.js";
export * from "./errors.js";
// L0.5c decision lifecycle, the request half (dark until a runtime implements it).
export {
  BUSINESS_EVENT_ID_MAX_BYTES,
  CASE_NUMBER_MAX,
  GateAnswer,
  GateCase,
  GateUnit,
  InvalidGateRequestError,
  type GateCaseValue,
  type GateRequestOptions,
} from "./lifecycle.js";
// TLS by default: `connect` refuses plaintext http:// to a non-loopback host (security-q1).
export { InsecureTransportError } from "./transport_security.js";
// Cell routing (seam-runtime k8s P15, D123): the `x-seam-tenant` hint (Python's `seam_sdk.tenant`).
export * from "./tenant.js";
// Opt-in `SESSION_UNAVAILABLE` retry (Python's `seam_sdk.with_session_retry`).
export * from "./retry.js";
// Opt-in resend of an overloaded decision, same id, inside a deadline (Python's `seam_sdk.resend`).
export { CHALLENGE_FULL_REASON, DEFAULT_RESEND_BASE_DELAY_MS, DEFAULT_RESEND_MAX_ATTEMPTS, DEFAULT_RESEND_MAX_DELAY_MS, OVERLOAD_REASON, isOverloaded, type ResendWhenFull } from "./resend.js";
// Stage B step journal (Python's `seam_sdk.StepJournal`): re-send from `last_step_held` on STEP_GAP.
export * from "./steps.js";

export { type UnsignedVote, orderOneCallVotes } from "./one_shot.js";
// Session / decision ids — the runtime's P4 / P5 rules (Python's `seam_sdk.ids`).
export * from "./ids.js";
// Identity custody (seam-sdk#201, #274): the schema-v1 bootstrap file — the same six names Python's
// `seam_sdk` root exports. Listed, not star-exported, so the layout helper `identityFileBody`, the
// test-only `seedCodec` and the module constants stay internal to `identity.ts` and its tests.
export {
  IdentityFacts,
  IdentityFileError,
  LoadedIdentity,
  createIdentityFile,
  loadIdentityFacts,
  loadIdentityFile,
} from "./identity.js";
// Management-plane DPoP (seam-sdk#290): the operator's Ed25519 proof signer — Python's `seam_sdk.dpop`.
// Listed, not star-exported, so the token-peek helpers stay internal to `dpop.ts` and `admin.ts`.
export {
  DEFAULT_OPERATOR_AUD,
  DpopError,
  DpopKeyError,
  MGMT_DPOP_MAX_BODY_BYTES,
  MGMT_DPOP_MAX_IAT,
  MGMT_DPOP_MAX_JTI_BYTES,
  MGMT_DPOP_MAX_PROOF_BYTES,
  OperatorDpopKey,
  mgmtDpopGrpcHtu,
  mgmtDpopHttpHeaders,
  mgmtDpopHttpHtu,
  mgmtDpopProof,
  newMgmtDpopJti,
} from "./dpop.js";
export type { MgmtDpopProofInput } from "./dpop.js";

// ── Generated protobuf surface ────────────────────────────────────────────────────────────────────
// Every generated message type that appears in a public method signature is reachable from this root
// entry (the package's exports map exposes only "."), so consumers can NAME what the clients accept
// and return — and construct the ones they must pass in, via protobuf-es `create(Schema)`, e.g.
// `create(AnchorSchema, { … })` for `verifyPartyAnchor`.
//
// THIRTEEN generated names are declared on BOTH sides — by a hand-written export here and by the
// generated surface — and at this root the hand-written declaration is the one you get. The
// generated type stays reachable as `pb.X`. Listed one entry per NAME, so the count can be checked
// against the list without decoding a grouping; `python/tests/test_shadowed_names_comment.py`
// computes the set from the code and reddens if this list or its count drifts from it.
//
//   `pb.Commitment`         — the message behind `verifyCommitment`; the root-level `Commitment` is
//                             crypto.ts's snake_case commitment for local `verifyTct`.
//   `pb.BudgetLimits`       — the wire messages behind the root-level DTO interfaces of the same
//   `pb.StepUsage`            names. The clients accept the DTOs, so the wire types are rarely
//                             needed.
//   `pb.CollectiveOutcome`  — the wire message behind the DTO that `collectiveOutcomeOf` returns.
//   `pb.PolicyEnforcement`  — the wire message behind the DTO that `policyEnforcementOf` returns.
//   `pb.SealAttestation`    — the wire message behind the DTO that `sealAttestationOf` returns.
//   `pb.AllocationView`     — the wire messages behind the DTOs that `allocationOf` returns (the
//   `pb.Allocation`           view, and the allocation inside it under RECORDED).
//   `ev.ChainLocator`       — the wire message behind the validated value that `locatorOf` returns
//                             (Stage B SB-F1; `flowSeq` is the same `bigint`).
//   `pb.GateCase`           — the wire messages behind the checked request helpers of the decision
//   `pb.GateUnit`             lifecycle (L0.5c, dark): the clients take the helpers and build the
//   `pb.GateAnswer`           messages; `GateAnswer.fromMessage` checks a received `pb.GateAnswer`.
//   `pb.DecidedAmount`      — the message that sends a decided amount inside `items`; the root-level one is
//                             the amount read back from a proof.
//
// **Why they are `pb.`-only is worth stating precisely, because the obvious explanation is wrong.**
// It is not that a star export beat another star export: this file never star-exports the generated
// module. `export * as pb` exports exactly one name — `pb` — and contributes none of the module's
// inner names at the root. Every generated name that DOES reach the root gets there through an
// explicit list below — a deliberately small subset of what the two modules declare, with the
// rest `pb.`/`ev.`-only and always so. These thirteen are simply not on those lists, which is a
// different thing from being displaced. Ordering has nothing to do with it, and had
// there been two competing star exports, ESM would have EXCLUDED the ambiguous name rather than
// resolving it to the first. **The causality runs the other way from the intuition:** adding one of
// these thirteen to the explicit `export type { … }` list would not "un-hide" it — it would make the
// GENERATED type win the root name and silently displace the hand-written one.
//
// The middle five differ from the first three in a way worth knowing before reaching for `pb.`: the
// root-level `CollectiveOutcome`, `PolicyEnforcement`, `SealAttestation`, `AllocationView` and
// `Allocation` are DECODED forms, not parallel spellings of the wire type.
// `CollectiveOutcome.verdict`, `SealAttestation.availability` and `AllocationView.availability` are
// narrowed string unions where the wire type has an open enum, `PolicyEnforcement` is only ever
// reached through a decoder that returns `undefined` for an absent field, and `Allocation` is only
// ever reached under a RECORDED `AllocationView`. Take the `pb.` type to build or inspect a raw message; take the
// root-level one to read what a client handed you.

// seam.api.v1 — types in public signatures.
export type {
  Anchor,
  AuditEntry,
  CommitmentProof,
  ContextBinding,
  DecisionRecordView,
  DecisionResponse,
  ErasurePreview,
  GrantView,
  RedriveOutcome,
  ReplayView,
  SessionStatusResponse,
  SessionStep,
  TenantView,
  TerminalResponse,
} from "../gen/seam/api/v1/seam_pb.js";
// seam.api.v1 — request-side enums a caller must NAME to build a request.
export { BallotChoice } from "../gen/seam/api/v1/seam_pb.js";
// seam.api.v1 — schemas (constructing / decoding those messages).
export {
  AnchorSchema,
  AuditEntrySchema,
  BudgetLimitsSchema,
  CommitmentProofSchema,
  CommitmentSchema,
  ContextBindingSchema,
  DecisionRecordViewSchema,
  DecisionResponseSchema,
  ErasurePreviewSchema,
  GrantViewSchema,
  RedriveOutcomeSchema,
  ReplayViewSchema,
  SessionStatusResponseSchema,
  SessionStepSchema,
  StepUsageSchema,
  TenantViewSchema,
  TerminalResponseSchema,
} from "../gen/seam/api/v1/seam_pb.js";

// seam.event.v1 — types + schemas in public signatures (`streamEvents`, `eraseSubject`,
// `verifyPartyAttestation`, `verifyStreamedRecordDigest`).
export type {
  ChainHeadAttestation,
  DecisionSealed,
  ErasureCertificate,
  EventRedriven,
  FlowRef,
  SeamEvent,
  SessionLifecycle,
} from "../gen/seam/event/v1/seam_event_pb.js";
export {
  ChainHeadAttestationSchema,
  DecisionSealedSchema,
  ErasureCertificateSchema,
  EventRedrivenSchema,
  FlowRefSchema,
  SeamEventSchema,
  SessionLifecycleSchema,
} from "../gen/seam/event/v1/seam_event_pb.js";

// The complete generated modules, namespaced — the escape hatch for anything not re-exported above
// (service descriptors, request/response messages, enums). Mirrors the Python SDK's `pb` / `ev`
// module re-exports.
export * as pb from "../gen/seam/api/v1/seam_pb.js";
export * as ev from "../gen/seam/event/v1/seam_event_pb.js";
