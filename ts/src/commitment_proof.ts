// Check a commitment proof (seam-runtime `GetCommitmentProof`) offline, from its JSON text or parsed object.
// Everything is recomputed from the record; nothing the server says about the record is trusted. Twin of
// Python `verify_commitment_proof`.

import { JsonReal, U64_MAX, b64DecodeStrict, checkParsedJson, isJsonObject, parseJsonStrict } from "./bytes.js";
import { CommitmentRefusedError, refuse } from "./commitment_refused.js";
import {
  checkContent,
  commitmentExplanationDigest,
  namesDecision,
  selectFromStatementObject,
  tctCommitmentDigest,
  tctEnvelope,
} from "./commitment_reader.js";
import {
  PERSON_DECISION_KIND,
  type Commitment,
  type CommitmentDigestVersion,
  type ExplanationEntryInput,
  type SelectionBlock,
  type VoterVerificationInput,
} from "./crypto.js";
import { gateAnswerWord } from "./gate_facts.js";
import type { SealKind } from "./gate_v3.js";
import type { GateBodyV4 } from "./gate_v4.js";
import { checkPublicItems, checkPublicRequester, isCompleteContent, readPublicObjects, type ContentState, type DecidedAmount } from "./items.js";
import type { PersonRoute } from "./person_decision.js";

/** A commitment proof that does not hold. `rule` names the first check that failed. */
export class CommitmentProofRefusedError extends CommitmentRefusedError {
  constructor(rule: string, detail?: string) {
    super(rule, detail);
    this.name = "CommitmentProofRefusedError";
  }
}

/** Options of {@link verifyCommitmentProof}. */
export interface CommitmentProofOptions {
  /** The decision the proof was fetched for. The token must then name it. Without it the binding is
   * not checked, as in the runtime's public check, but a person's decision is refused (`seal_person_decided_unchecked`). */
  decisionId?: string | null;
  /** The namespace the caller expects a person's decision to be in. The record does not name one, so
   * without this option it is not checked. */
  namespace?: string | null;
  /** The verification time in whole seconds. The token's `iat` and `exp` are each given 30 s. Default: this machine's clock. */
  nowS?: number | null;
}

/** What a verified proof says. */
export interface CommitmentProofReport {
  verified: true;
  /** The decision id the token names, or `null` when the caller gave none. */
  decisionId: string | null;
  /** `"person_decided"` when a named person decided after a route, `"person_decided_in_outage"` when they
   * decided while the model was out, else `null`. */
  route: PersonRoute;
  digestVersion: CommitmentDigestVersion;
  /** How much of the record's content this proof shows. Always `complete` before v8. */
  contentState: ContentState;
  /** The record names a requester, and this proof does not show who. */
  requesterNotShown: boolean;
  /** `true` only when `contentState` is `complete`. A verified record that does not show everything is not a yes. */
  answer: boolean;
  /** The Gate seal kind of a v7 or v8 record, or `null` when it has no answered Gate body. */
  sealKind: SealKind | null;
  /** `"read"` when the sealed answer was read, `"not_read"` when this SDK cannot read it (an older or unknown
   * answer: the seal kind was not checked against it), or `null` for a record without an answer. */
  gateAnswer: "read" | "not_read" | null;
  /** How many explanation entries carry a voter record. Every one was re-checked. */
  votersVerified: number;
  /** One member per explanation entry, in order: `"caller"` for an evaluation or a proposal without a voter
   * record, which the caller stated, and `null` for every other entry. */
  statedBy: ("caller" | null)[];
  /** The person who decided, and what they decided. `null` without a person's decision. */
  participant: string | null;
  personAction: string | null;
  /** The amount the caller stated, from the items shown; `null` when there is none, or they are not shown. */
  decidedAmount: DecidedAmount | null;
  /** What the server states of an outage of the model (`person_decided_in_outage`): its own statement, which
   * nothing here proves. */
  outage: GateBodyV4 | null;
  /** The names of the documents sent with the decision ({@link stampState}); `null` for a decision without a
   * selection, whose contexts only the seal event covers. */
  contexts: string[] | null;
}

const U32_MAX = 4294967295n;

function malformed(what: string): never {
  throw new CommitmentProofRefusedError("proof_malformed", what);
}

const absent = (v: unknown): v is null | undefined => v === undefined || v === null;

/** Bytes as a proof carries them: a byte array, a JSON number array, or canonical padded base64. Never hex:
 * the same text can be both, with different bytes. */
function bytes(v: unknown, what: string): Uint8Array | null {
  if (absent(v)) return null;
  if (v instanceof Uint8Array) return v;
  if (Array.isArray(v) && v.every((x) => Number.isInteger(x) && !Object.is(x, -0) && x >= 0 && x <= 255))
    return Uint8Array.from(v as number[]);
  if (typeof v !== "string") return malformed(what);
  try {
    return b64DecodeStrict(v);
  } catch {
    return malformed(what);
  }
}

/** A Gate body: the byte forms above but text is lowercase hex, or `{"body": <bytes>}`. */
function gateBytes(v: unknown, what: string): Uint8Array | null {
  if (typeof v === "string") return /^([0-9a-f]{2})*$/.test(v) ? new Uint8Array(Buffer.from(v, "hex")) : malformed(what);
  if (isJsonObject(v) && !(v instanceof Uint8Array)) return bytes(v.body, `${what}.body`) ?? new Uint8Array();
  return bytes(v, what);
}

function text(o: Record<string, unknown>, name: string): string {
  const v = o[name];
  return typeof v === "string" ? v : malformed(name);
}

const textOr = <T>(o: Record<string, unknown>, name: string, none: T): string | T => (absent(o[name]) ? none : text(o, name));

/** An unsigned 64-bit member, digit for digit: an integer, or its canonical decimal text. A `number` past the
 * safe integers may already be rounded, so it is refused; the text path keeps such a value as a `bigint`. */
function u64(o: Record<string, unknown>, name: string): bigint {
  const v = o[name];
  if (absent(v)) return 0n;
  let n: bigint;
  if (typeof v === "bigint") n = v;
  else if (typeof v === "number" && Number.isSafeInteger(v) && !Object.is(v, -0)) n = BigInt(v);
  else if (typeof v === "string" && /^(0|[1-9][0-9]{0,19})$/.test(v)) n = BigInt(v);
  else return malformed(name);
  return n >= 0n && n <= U64_MAX ? n : malformed(name);
}

function u32(o: Record<string, unknown>, name: string): number {
  const n = u64(o, name);
  return n <= U32_MAX ? Number(n) : malformed(name);
}

/** An array member whose items all pass `is`. Absent is empty. */
function list<T>(o: Record<string, unknown>, name: string, is: (x: unknown) => x is T): T[] {
  const v = o[name];
  if (absent(v)) return [];
  return Array.isArray(v) && v.every(is) ? v : malformed(name);
}

const isText = (v: unknown): v is string => typeof v === "string";

/** The selection block of a proof: the object only. The canonical body as hex is the evidence bundle's form.
 * Members this reader does not know are ignored, as the Rust verifier does. */
function selection(v: unknown): SelectionBlock | null {
  if (absent(v)) return null;
  if (!isJsonObject(v) || v instanceof Uint8Array) return malformed("selection");
  const rules = bytes(v.rules_digest, "rules_digest");
  if (rules === null || rules.length !== 32) return malformed("rules_digest");
  return {
    rule: textOr(v, "rule", ""),
    rule_version: u32(v, "rule_version"),
    default_weight: u32(v, "default_weight"),
    weights: list(v, "weights", isJsonObject).map((w) => ({
      participant: textOr(w, "participant", ""),
      weight: u32(w, "weight"),
    })),
    tie: textOr(v, "tie", ""),
    abstention: textOr(v, "abstention", ""),
    min_ballots: u32(v, "min_ballots"),
    policy_version: textOr(v, "policy_version", ""),
    rules_digest: rules,
    participants: list(v, "participants", isText),
    on_behalf_of: list(v, "on_behalf_of", isText),
    context: list(v, "context", isJsonObject).map((x) => ({
      ctx_ref: textOr(x, "ctx_ref", ""),
      content_hash: textOr(x, "content_hash", ""),
    })),
    winner_proposal_id: textOr(v, "winner_proposal_id", ""),
    statement_digest: bytes(v.statement_digest, "statement_digest"),
  };
}

/** A confidence is a measure, not an integer, so any JSON number will do. */
function confidence(v: unknown): number | null {
  if (absent(v)) return null;
  if (v instanceof JsonReal) return v.value;
  return typeof v === "number" || typeof v === "bigint" ? Number(v) : malformed("confidence");
}

/** An enum value as the readers name it: `EXPLANATION_KIND_VOTE` and `vote` are the same kind. */
const enumName = (v: string, prefix: string): string => (v.startsWith(prefix) ? v.slice(prefix.length).toLowerCase() : v);

function voterRecord(v: unknown): VoterVerificationInput | null {
  if (absent(v)) return null;
  if (!isJsonObject(v)) return malformed("voter_verification");
  const none = new Uint8Array();
  return {
    method: enumName(text(v, "method"), "VOTER_VERIFICATION_"),
    principal: textOr(v, "principal", ""),
    tenant: textOr(v, "tenant", ""),
    namespace: textOr(v, "namespace", ""),
    session_id: textOr(v, "session_id", ""),
    issuer: textOr(v, "issuer", ""),
    audience: textOr(v, "audience", ""),
    issued_at_ms: u64(v, "issued_at_ms"),
    expires_at_ms: u64(v, "expires_at_ms"),
    opened_at_millis: u64(v, "opened_at_millis"),
    accepted_at_ms: u64(v, "accepted_at_ms"),
    content_digest: bytes(v.content_digest, "content_digest") ?? none,
    signature: bytes(v.signature, "signature") ?? none,
    signer_certificate: bytes(v.signer_certificate, "signer_certificate") ?? none,
  } as VoterVerificationInput;
}

function entry(v: unknown): ExplanationEntryInput {
  if (!isJsonObject(v)) return malformed("explanation entry");
  return {
    kind: enumName(text(v, "kind"), "EXPLANATION_KIND_"),
    participant: textOr(v, "participant", ""),
    proposal_id: textOr(v, "proposal_id", ""),
    value: textOr(v, "value", ""),
    reason: textOr(v, "reason", ""),
    confidence: confidence(v.confidence),
    rationale_ref: textOr(v, "rationale_ref", null),
    voter_verification: voterRecord(v.voter_verification),
  } as ExplanationEntryInput;
}

/** The proof's commitment as the digest reads it. Missing entries read as none, so a record cannot hide an
 * entry by publishing only the digest. The digest must be there too: without it nothing says entries are missing. */
function commitmentFrom(r: Record<string, unknown>): Commitment {
  const entries = r.explanation ?? [];
  if (!Array.isArray(entries)) return malformed("explanation");
  if (!absent(r.env) && typeof r.env !== "string") malformed("env");
  const published = bytes(r.explanation_digest, "explanation_digest");
  if (published === null || published.length === 0) throw new CommitmentProofRefusedError("explanation_digest_missing");
  return {
    id: text(r, "id"),
    action: text(r, "action"),
    authority: text(r, "authority"),
    supersedes: textOr(r, "supersedes", null),
    auth_method: text(r, "auth_method"),
    trust_basis: text(r, "trust_basis"),
    committer: textOr(r, "committer", ""),
    explanation: entries.map(entry),
    explanation_digest: published,
    selection: selection(r.selection),
    governing_doc_sha256: bytes(r.governing_doc_sha256, "governing_doc_sha256"),
    gate_body: gateBytes(r.gate, "gate"),
    gate_v2: gateBytes(r.gate_v2, "gate_v2"),
    env: r.env ?? null,
  } as Commitment;
}

/** The compact token of a proof, from its bytes. */
function tokenOf(v: unknown): string {
  const raw = bytes(v, "signed_artifact");
  if (raw === null || raw.length === 0) throw new CommitmentProofRefusedError("signed_artifact_missing");
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw);
  } catch {
    throw new CommitmentProofRefusedError("tct_not_compact_jws");
  }
}

/** `f()`; a named refusal keeps its rule, anything else is refused as `rule`. */
function step<T>(rule: string, f: () => T): T {
  try {
    return f();
  } catch (e) {
    if (e instanceof CommitmentRefusedError) throw e;
    throw new CommitmentProofRefusedError(rule, e instanceof Error ? e.message : String(e));
  }
}

/** Reads a proof's token: its statement, and the check that binds the token to the decision asked for. */
export type TokenReader = (
  issuerAid: string,
  token: string,
  nowS?: number,
) => { statement: Record<string, unknown>; bind: (decisionId: string | null) => void };

const sealedToken: TokenReader = (issuerAid, token, nowS) => {
  const { statement, iat, jti } = tctEnvelope(issuerAid, token, nowS);
  return {
    statement,
    bind: (decisionId) => {
      // No decision named: nothing to bind to, under every version, as the runtime's public check
      // (`verify_sealed_commitment`). A person's decision is still refused without one, by its own rule.
      if (decisionId === null) return;
      if (!(typeof decisionId === "string" && namesDecision(decisionId, iat, jti)))
        throw new CommitmentProofRefusedError("record_v7_decision_binding");
    },
  };
};

/** The signed half of the check: the digest, the token, and what the proof shows. The rules on the content come
 * after it, in {@link checkProof}. Internal, for the tests, as {@link checkProof} is. */
export function readSigned(issuerAid: string, proof: unknown, opts: CommitmentProofOptions, readToken: TokenReader) {
  // Any failure to parse is `proof_malformed`, as every unnamed error of this reader is.
  if (typeof proof === "string" || proof instanceof Uint8Array) proof = parseJsonStrict(proof);
  else checkParsedJson(proof);
  if (!isJsonObject(proof)) return malformed("the proof is not an object");
  const { decisionId = null, nowS = null } = opts;
  if (nowS !== null && !Number.isInteger(nowS)) malformed("nowS");
  // A single-record export, which this reader does not read.
  if (Object.hasOwn(proof, "record_export")) throw new CommitmentProofRefusedError("record_export");
  let root = proof;
  if (isJsonObject(proof.commitment)) {
    if (!absent(proof.issuer_aid) && proof.issuer_aid !== issuerAid) throw new CommitmentProofRefusedError("issuer_mismatch");
    root = proof.commitment;
  }
  const c = commitmentFrom(root);
  const token = tokenOf(root.signed_artifact);
  step("explanation_digest_mismatch", () => commitmentExplanationDigest(c));
  const { statement, bind } = step("tct_unverified", () => readToken(issuerAid, token, nowS ?? undefined));
  const [digestVersion, digest, shown] = step("commitment_unreadable", () => {
    const version = selectFromStatementObject(statement);
    if (version !== "v8") {
      if (Object.hasOwn(root, "items") || Object.hasOwn(root, "requester")) refuse("public_field_needs_v8");
      return [version, tctCommitmentDigest(version, c, true), { contentState: "complete", requesterNotShown: false, decidedAmount: null }] as const;
    }
    const objects = readPublicObjects("rest", root);
    const { content_state, decided_amount, ...items } = checkPublicItems(objects.items);
    const { not_shown, requester_hash } = checkPublicRequester(objects.requester);
    const digest = tctCommitmentDigest(version, { ...c, ...items, requester_hash }, true);
    return [version, digest, { contentState: content_state, requesterNotShown: not_shown, decidedAmount: decided_amount }] as const;
  });
  if (statement.commitment_digest !== digest) throw new CommitmentProofRefusedError("commitment_digest_mismatch");
  bind(decisionId);
  return { c, decisionId, digestVersion, shown };
}

/** {@link verifyCommitmentProof} with the reading of the token given. Internal, for the tests: the frozen v8
 * cases carry tokens that no `readToken` but theirs accepts. */
export function checkProof(
  issuerAid: string,
  proof: unknown,
  opts: CommitmentProofOptions,
  readToken: TokenReader,
): CommitmentProofReport {
  const { c, decisionId, digestVersion, shown } = readSigned(issuerAid, proof, opts, readToken);
  const { gate, route } = checkContent(digestVersion, c, issuerAid, decisionId, { namespace: opts.namespace });
  const entries = c.explanation ?? [];
  const person = route === null ? undefined : entries.find((e) => e.kind === PERSON_DECISION_KIND);
  return {
    verified: true,
    decisionId,
    route,
    digestVersion,
    ...shown,
    answer: isCompleteContent(shown.contentState),
    sealKind: gate === null ? null : gate.seal_kind,
    gateAnswer: gateAnswerWord(gate),
    votersVerified: entries.filter((e) => !absent(e.voter_verification)).length,
    statedBy: entries.map((e) =>
      (e.kind === "evaluation" || e.kind === "proposal") && absent(e.voter_verification) ? "caller" : null,
    ),
    participant: person?.participant ?? null,
    personAction: person?.value ?? null,
    outage: gate !== null && "case_digest" in gate.body ? gate.body : null,
    contexts: c.selection ? c.selection.context.map((x) => x.ctx_ref) : null,
  };
}

/** Verify a commitment proof offline under the issuer the caller pins, and say what it proves.
 *
 * `proof` is a `GetCommitmentProof` response with the wire's snake_case names, or its `commitment` alone: the
 * JSON text (a string or its UTF-8 bytes), or the parsed object. Prefer the text. It is parsed strictly, and
 * `JSON.parse` hides a doubled member and rounds an integer past 2^53. A byte member is a number array or
 * standard base64, never hex; only a Gate body may be lowercase hex.
 *
 * In order: the published explanation digest is there and the entries match it; the token verifies
 * under `issuerAid` ({@link verifyTct} states those checks); the commitment has the signed digest, under the
 * one version the statement names; with `opts.decisionId` (optional at every version; a person's decision is refused without it), the token names that decision, and
 * a v7 or v8 record's `env` is the one that id's placement names (`env_not_the_placements`); every voter record
 * re-checks; the Gate seal kind agrees with the record; a person's decision follows the person rules
 * ({@link checkPersonRoute}); and a selection's winner recomputes.
 *
 * A v8 record also carries `items` and `requester`: each byte member of these two is a number array. A verified
 * v8 record can still hold content the proof does not show, so act on `answer`, not on `verified`. An item of a
 * type this reader must know and does not is refused (`unknown_item`).
 *
 * Returns a {@link CommitmentProofReport}. Throws {@link CommitmentProofRefusedError}, with the failed `rule`,
 * for anything else, malformed input included. */
export function verifyCommitmentProof(
  issuerAid: string,
  proof: unknown,
  opts: CommitmentProofOptions = {},
): CommitmentProofReport {
  try {
    return checkProof(issuerAid, proof, opts, sealedToken);
  } catch (e) {
    if (e instanceof CommitmentProofRefusedError) throw e;
    if (e instanceof CommitmentRefusedError) throw new CommitmentProofRefusedError(e.rule, e.message === e.rule ? undefined : e.message.slice(e.rule.length + 2));
    return malformed(e instanceof Error ? e.message : String(e));
  }
}
