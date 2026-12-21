// Check a commitment proof (seam-runtime `GetCommitmentProof`) offline, from its parsed JSON.
// Everything is recomputed from the record; nothing the server says about the record is trusted. Twin of
// Python `verify_commitment_proof`.

import { isJsonObject } from "./bytes.js";
import { CommitmentRefusedError } from "./commitment_refused.js";
import {
  checkContent,
  commitmentExplanationDigest,
  namesDecision,
  selectFromStatementObject,
  tctCommitmentDigest,
  tctEnvelope,
} from "./commitment_reader.js";
import {
  COMMITMENT_EXT_KEY,
  PERSON_DECISION_KIND,
  type Commitment,
  type CommitmentDigestVersion,
  type ExplanationEntryInput,
  type VoterVerificationInput,
} from "./crypto.js";
import type { SealKind } from "./gate_v3.js";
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
  /** The decision the proof was fetched for. The token must then name it. A person's decision is refused
   * without it (`seal_person_decided_unchecked`). */
  decisionId?: string | null;
  /** The namespace the caller expects a person's decision to be in. The record does not name one, so
   * without this option it is not checked. */
  namespace?: string | null;
  /** The verification time in whole seconds. Default: this machine's clock. */
  nowS?: number | null;
}

/** What a verified proof says. */
export interface CommitmentProofReport {
  verified: true;
  /** The decision id the token names, or `null` when the caller gave none. */
  decisionId: string | null;
  /** `"person_decided"` when a named person decided after a route, else `null`. */
  route: PersonRoute;
  digestVersion: CommitmentDigestVersion;
  /** The Gate seal kind of a v7 record, or `null`. */
  sealKind: SealKind | null;
  /** How many explanation entries carry a voter record. Every one was re-checked. */
  votersVerified: number;
  /** The person who decided, and what they decided. `null` without a person's decision. */
  participant: string | null;
  personAction: string | null;
}

const U64_MAX = 18446744073709551615n;

function malformed(what: string): never {
  throw new CommitmentProofRefusedError("proof_malformed", what);
}

const absent = (v: unknown): v is null | undefined => v === undefined || v === null;

/** Bytes as a proof carries them: a byte array, a JSON number array or hex. */
function bytes(v: unknown, what: string): Uint8Array | null {
  if (absent(v)) return null;
  if (v instanceof Uint8Array) return v;
  if (Array.isArray(v) && v.every((x) => typeof x === "number" && Number.isInteger(x) && x >= 0 && x <= 255))
    return Uint8Array.from(v as number[]);
  if (typeof v === "string" && /^([0-9a-fA-F]{2})*$/.test(v)) return new Uint8Array(Buffer.from(v, "hex"));
  return malformed(what);
}

function text(o: Record<string, unknown>, name: string): string {
  const v = o[name];
  return typeof v === "string" ? v : malformed(name);
}

const textOr = <T>(o: Record<string, unknown>, name: string, none: T): string | T => (absent(o[name]) ? none : text(o, name));

function u64(o: Record<string, unknown>, name: string): bigint {
  const v = o[name];
  if (absent(v)) return 0n;
  const n = typeof v === "bigint" ? v : typeof v === "number" && Number.isSafeInteger(v) ? BigInt(v) : malformed(name);
  return n >= 0n && n <= U64_MAX ? n : malformed(name);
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
  if (!absent(v.confidence) && typeof v.confidence !== "number") malformed("confidence");
  return {
    kind: enumName(text(v, "kind"), "EXPLANATION_KIND_"),
    participant: textOr(v, "participant", ""),
    proposal_id: textOr(v, "proposal_id", ""),
    value: textOr(v, "value", ""),
    reason: textOr(v, "reason", ""),
    confidence: v.confidence ?? null,
    rationale_ref: textOr(v, "rationale_ref", null),
    voter_verification: voterRecord(v.voter_verification),
  } as ExplanationEntryInput;
}

/** The proof's commitment as the digest reads it. Missing entries read as none, so a record cannot hide an
 * entry by publishing only the digest. */
function commitmentFrom(r: Record<string, unknown>): Commitment {
  const entries = r.explanation ?? [];
  if (!Array.isArray(entries)) return malformed("explanation");
  if (!absent(r.env) && typeof r.env !== "string") malformed("env");
  if (!absent(r.selection) && !(r.selection instanceof Uint8Array) && !isJsonObject(r.selection)) malformed("selection");
  const published = bytes(r.explanation_digest, "explanation_digest");
  return {
    id: text(r, "id"),
    action: text(r, "action"),
    authority: text(r, "authority"),
    supersedes: textOr(r, "supersedes", null),
    auth_method: text(r, "auth_method"),
    trust_basis: text(r, "trust_basis"),
    committer: textOr(r, "committer", ""),
    explanation: entries.map(entry),
    explanation_digest: published === null || published.length === 0 ? null : published,
    selection: r.selection ?? null,
    governing_doc_sha256: bytes(r.governing_doc_sha256, "governing_doc_sha256"),
    gate_body: bytes(r.gate, "gate"),
    gate_v2: bytes(r.gate_v2, "gate_v2"),
    env: r.env ?? null,
  } as Commitment;
}

/** The compact token of a proof: text, or its UTF-8 bytes. */
function tokenOf(v: unknown): string {
  const raw = typeof v === "string" ? v : bytes(v, "signed_artifact");
  if (raw === null || raw.length === 0) throw new CommitmentProofRefusedError("signed_artifact_missing");
  if (typeof raw === "string") return raw;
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

function check(issuerAid: string, proof: unknown, opts: CommitmentProofOptions): CommitmentProofReport {
  if (!isJsonObject(proof)) return malformed("the proof is not an object");
  const { decisionId = null, nowS = null } = opts;
  if (nowS !== null && !Number.isInteger(nowS)) malformed("nowS");
  let root = proof;
  if (isJsonObject(proof.commitment)) {
    if (!absent(proof.issuer_aid) && proof.issuer_aid !== issuerAid) throw new CommitmentProofRefusedError("issuer_mismatch");
    root = proof.commitment;
  }
  const c = commitmentFrom(root);
  const token = tokenOf(root.signed_artifact);
  step("explanation_digest_mismatch", () => commitmentExplanationDigest(c));
  const payload = step("tct_unverified", () => tctEnvelope(issuerAid, token, nowS ?? undefined));
  const statement = (payload.ext as Record<string, unknown>)[COMMITMENT_EXT_KEY] as Record<string, unknown>;
  const [digestVersion, digest] = step("commitment_unreadable", () => {
    const version = selectFromStatementObject(statement);
    return [version, tctCommitmentDigest(version, c, true)] as const;
  });
  if (statement.commitment_digest !== digest) throw new CommitmentProofRefusedError("commitment_digest_mismatch");
  if (decisionId !== null && !(typeof decisionId === "string" && namesDecision(decisionId, payload.iat as number, payload.jti)))
    throw new CommitmentProofRefusedError("record_v7_decision_binding");
  const { gate, route } = checkContent(digestVersion, c, issuerAid, decisionId, { namespace: opts.namespace });
  const entries = c.explanation ?? [];
  const person = entries.find((e) => e.kind === PERSON_DECISION_KIND);
  return {
    verified: true,
    decisionId,
    route,
    digestVersion,
    sealKind: gate === null ? null : gate.seal_kind,
    votersVerified: entries.filter((e) => !absent(e.voter_verification)).length,
    participant: person?.participant ?? null,
    personAction: person?.value ?? null,
  };
}

/** Verify a commitment proof offline under the issuer the caller pins, and say what it proves.
 *
 * `proof` is the parsed JSON of a `GetCommitmentProof` response, with the wire's snake_case names, or of its
 * `commitment` alone. In order: the explanation entries match the published digest; the token verifies
 * under `issuerAid` ({@link verifyTct} states those checks); the commitment has the signed digest, under the
 * one version the statement names; with `opts.decisionId`, the token names that decision; every voter record
 * re-checks; the Gate seal kind agrees with the record; a person's decision follows the person rules
 * ({@link checkPersonRoute}); and a selection's winner recomputes.
 *
 * Returns a {@link CommitmentProofReport}. Throws {@link CommitmentProofRefusedError}, with the failed `rule`,
 * for anything else, malformed input included. */
export function verifyCommitmentProof(
  issuerAid: string,
  proof: unknown,
  opts: CommitmentProofOptions = {},
): CommitmentProofReport {
  try {
    return check(issuerAid, proof, opts);
  } catch (e) {
    if (e instanceof CommitmentProofRefusedError) throw e;
    if (e instanceof CommitmentRefusedError) throw new CommitmentProofRefusedError(e.rule, e.message === e.rule ? undefined : e.message.slice(e.rule.length + 2));
    return malformed(e instanceof Error ? e.message : String(e));
  }
}
