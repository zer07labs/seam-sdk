// How a sealed commitment is read, under each `seam-commitment-digest` version: one row of `ROWS` per version
// (its domain and its fields, in order), the choice of a row from the signed statement, the token around the
// statement, and the checks on the record's own content. {@link verifyTct} and {@link verifyCommitmentProof}
// both read a record through this file. Internal: not exported from the package.
//
// Code that runs at load here uses this file's own values and the leaf modules only; what comes from
// `crypto.ts` is used inside function bodies, because the two modules import each other.

import { ed25519 } from "@noble/curves/ed25519";
import { sha256 } from "@noble/hashes/sha256";
import {
  I64_MAX,
  b64urlDecode,
  b64urlDecodeStrict,
  b64urlNoPad,
  concat,
  digestBytes,
  enc,
  frame,
  isJsonObject,
  parseJsonNoDuplicates,
  utf8Field,
} from "./bytes.js";
import { CommitmentRefusedError, refuse } from "./commitment_refused.js";
import {
  ATTESTATION_GRANT,
  COMMITMENT_DIGEST_DOMAIN_MEMBER,
  COMMITMENT_EXT_KEY,
  FLOW_ENVS,
  SEAL_KEY_CERT_EXT_KEY,
  commitmentDigestUnder,
  commitmentVotersFailure,
  explanationDigest,
  sealAid,
  selectionBody,
  selectionDigest,
  servedCommitmentTrailers,
  tctJti,
  verifyCommitmentVoters,
  verifySealKeyCert,
  verifySelection,
  type Commitment,
  type CommitmentDigestVersion,
  type DigestBytes,
  type FlowEnv,
  type VerifyTctOptions,
} from "./crypto.js";
import { factsOf } from "./gate_facts.js";
import { checkSealKind, decodeGateSealBody, gateSealDigest, type GateSealBody } from "./gate_v3.js";
import { InvalidDecisionIdError, parseDecisionId } from "./ids.js";
import { checkPersonRoute, type PersonRoute } from "./person_decision.js";

/** Domain tag of `seam-commitment-digest:v5` (field 0). */
export const COMMITMENT_DIGEST_DOMAIN_V5 = "seam-commitment-digest:v5";
/** Domain tag of `seam-commitment-digest:v6` (field 0). */
export const COMMITMENT_DIGEST_DOMAIN_V6 = "seam-commitment-digest:v6";
/** Domain tag of `seam-commitment-digest:v7` (field 0). */
export const COMMITMENT_DIGEST_DOMAIN_V7 = "seam-commitment-digest:v7";

const present = <T>(v: T | null | undefined): v is T => v !== undefined && v !== null;

// ── the slots ────────────────────────────────────────────────────────────────────────────────────────

/** `0x00` when absent, else `0x01 ‖ be64(32) ‖ 32 raw bytes` — the v5 fields 9, 10 and 11. */
export function optDigest32(v: DigestBytes | null | undefined, what: string): Uint8Array {
  if (v === undefined || v === null) return new Uint8Array([0]);
  const b = digestBytes(v, what);
  if (b.length !== 32) throw new Error(`${what} must be 32 bytes, got ${b.length}`);
  return concat(new Uint8Array([1]), frame(b));
}

export function publishedExplanationDigest(d: Uint8Array | string | null | undefined): Uint8Array | undefined {
  if (d === undefined || d === null) return undefined;
  let b: Uint8Array;
  if (typeof d === "string") {
    if (!/^([0-9a-fA-F]{2})*$/.test(d)) throw new Error("explanation_digest is not hex");
    b = new Uint8Array(Buffer.from(d, "hex"));
  } else {
    b = d;
  }
  // The proto `bytes explanation_digest` is an empty array when unset; empty = "not published".
  return b.length === 0 ? undefined : b;
}

/** The explanation digest a commitment binds as field 8, checked when the entries are present.
 *
 * Mirrors the Python SDK's `_commitment_explanation_digest`: entries supplied (even `[]`) → recomputed,
 * and a published digest, if also supplied, must equal it (spec §Verification step 1) or this throws;
 * only a published digest → used as published (verifies *who* and *what*, not *why*); neither → the
 * digest of the empty explanation. */
export function commitmentExplanationDigest(c: Commitment): Uint8Array {
  const published = publishedExplanationDigest(c.explanation_digest);
  if (c.explanation === undefined || c.explanation === null) return published ?? explanationDigest([]);
  const computed = explanationDigest(c.explanation);
  if (published !== undefined && Buffer.compare(Buffer.from(published), Buffer.from(computed)) !== 0)
    throw new Error("explanation_digest does not match the explanation entries");
  return computed;
}

export function selectionSlot(c: Commitment): Uint8Array {
  if (c.selection === undefined || c.selection === null) return optDigest32(c.selection_digest, "selection_digest");
  if (c.selection_digest !== undefined && c.selection_digest !== null)
    throw new Error("give selection or selection_digest, not both");
  return optDigest32(selectionDigest(selectionBody(c.selection)), "selection_digest");
}

export function envOfString(env: unknown): FlowEnv {
  if (typeof env === "string" && (FLOW_ENVS as readonly string[]).includes(env)) return env as FlowEnv;
  return refuse("env_not_sandbox_or_live", JSON.stringify(env));
}

/** `0x00` when absent, else `0x01 ‖ be64(32) ‖ 32 bytes`; a present length other than 32 refuses. */
export function slot32(v: DigestBytes | null | undefined, what: string): Uint8Array {
  if (v === undefined || v === null) return new Uint8Array([0]);
  const b = digestBytes(v, what);
  if (b.length !== 32) refuse("slot_length_not_32", `${what} is ${b.length} bytes`);
  return concat(new Uint8Array([1]), frame(b));
}

export function envSlot(env: FlowEnv | null): Uint8Array {
  return env === null ? new Uint8Array([0]) : concat(new Uint8Array([1]), frame(enc.encode(env)));
}

/** RFC 7638 thumbprint of an Ed25519 key, `{"crv":"Ed25519","kty":"OKP","x":…}` — the AITP `cnf.jkt`. */
export function ed25519Jkt(pk: Uint8Array): string {
  return b64urlNoPad(sha256(enc.encode(`{"crv":"Ed25519","kty":"OKP","x":"${b64urlNoPad(pk)}"}`)));
}

/** The `{cert, sig}` member, exactly those two string members, both strict base64url; else throws. */
export function sealKeyCertMember(v: unknown): { cert: Uint8Array; sig: Uint8Array } {
  if (!isJsonObject(v)) throw new Error("seal-key-cert member is not an object");
  const keys = Object.keys(v);
  if (keys.length !== 2 || typeof v.cert !== "string" || typeof v.sig !== "string")
    throw new Error("seal-key-cert member is not exactly {cert, sig}");
  return { cert: b64urlDecodeStrict(v.cert), sig: b64urlDecodeStrict(v.sig) };
}

/** `0 ≤ sealedAtMs ≤ i64::MAX` and `iat == floor(sealedAtMs / 1000)` — the S-4 evidence-grade rule. */
export function iatIsSealSecond(iat: bigint, sealedAtMs: bigint | number): boolean {
  let ms: bigint;
  if (typeof sealedAtMs === "bigint") ms = sealedAtMs;
  else if (typeof sealedAtMs === "number" && Number.isSafeInteger(sealedAtMs)) ms = BigInt(sealedAtMs);
  else return false;
  if (ms < 0n || ms > I64_MAX) return false;
  return iat === ms / 1000n; // bigint division truncates; ms ≥ 0, so this is floor
}

// ── the field encoders ───────────────────────────────────────────────────────────────────────────────

/** What a row hashes: the commitment, and fields 9 to 12 already encoded and checked by the version's own
 * function. */
export interface DigestInput {
  c: Commitment;
  selection: Uint8Array;
  field10: Uint8Array;
  governing: Uint8Array;
  env: Uint8Array;
}

type Field = (x: DigestInput) => Uint8Array;

const ABSENT = new Uint8Array([0]);
const PRESENT = new Uint8Array([1]);
const LOWER_HEX_64 = /^[0-9a-f]{64}$/;

const text =
  (name: "id" | "action" | "authority" | "auth_method"): Field =>
  ({ c }) =>
    frame(utf8Field(c[name], name));

const supersedesText: Field = ({ c }) =>
  present(c.supersedes) ? concat(PRESENT, frame(utf8Field(c.supersedes, "supersedes"))) : ABSENT;

const trustBasisText: Field = ({ c }) => frame(utf8Field(c.trust_basis, "trust_basis"));

/** v7 field 4: `0x00`, or `0x01 ‖ F(session) ‖ digest[32]` of a `{session}/sha256:{hex}` pointer, split at
 * its LAST `/sha256:`. Any other text refuses `v7_supersedes_not_binary`: v7 has no text form for it. */
export function v7Field4(supersedes: string | null | undefined): Uint8Array {
  if (!present(supersedes)) return ABSENT;
  const s = utf8Field(supersedes, "supersedes");
  const at = supersedes.lastIndexOf("/sha256:");
  const digest = supersedes.slice(at + "/sha256:".length);
  if (at < 0 || !LOWER_HEX_64.test(digest)) return refuse("v7_supersedes_not_binary");
  const session = s.subarray(0, enc.encode(supersedes.slice(0, at)).length);
  return concat(PRESENT, frame(session), new Uint8Array(Buffer.from(digest, "hex")));
}

/** v7 field 6: `0x00 ‖ F(level)` when `trust_basis` is `{committer}:{level}` of a non-empty committer, else
 * `0x01 ‖ F(trust_basis)`. */
export function v7Field6(trustBasis: string, committer: string): Uint8Array {
  const whole = utf8Field(trustBasis, "trust_basis");
  const prefix = `${committer}:`;
  if (committer !== "" && trustBasis.startsWith(prefix))
    return concat(ABSENT, frame(utf8Field(trustBasis.slice(prefix.length), "trust_basis")));
  return concat(PRESENT, frame(whole));
}

const V5_FIELDS: readonly Field[] = [
  text("id"),
  text("action"),
  text("authority"),
  supersedesText,
  text("auth_method"),
  trustBasisText,
  ({ c }) => frame(utf8Field(c.committer || "", "committer")),
  ({ c }) => frame(commitmentExplanationDigest(c)),
  (x) => x.selection,
  (x) => x.field10,
  (x) => x.governing,
];

const V6_FIELDS: readonly Field[] = [...V5_FIELDS, (x) => x.env];

const V7_FIELDS: readonly Field[] = V6_FIELDS.map((f) => {
  if (f === supersedesText) return ({ c }) => v7Field4(c.supersedes);
  if (f === trustBasisText) return ({ c }) => v7Field6(c.trust_basis, c.committer || "");
  return f;
});

// ── the versions ─────────────────────────────────────────────────────────────────────────────────────

/** One `seam-commitment-digest` version. A new version is a new row, plus the encoders it changes. */
interface DigestRow {
  /** Field 0, and what a signed statement names. */
  domain: string;
  /** Whether the statement names the domain. A v5 statement has no domain member. */
  namedInStatement: boolean;
  /** Fields 1 and up, in order. */
  fields: readonly Field[];
  /** The digest of a served record. `personReader` is `true` when the caller runs the person rules. */
  served: (c: Commitment, personReader: boolean) => string;
  /** Whether the record carries a Gate seal body (v2 or v3), and with it a seal kind. */
  sealBody: boolean;
}

const ROWS: Readonly<Record<CommitmentDigestVersion, DigestRow>> = {
  v5: {
    domain: COMMITMENT_DIGEST_DOMAIN_V5,
    namedInStatement: false,
    fields: V5_FIELDS,
    served: servedV5,
    sealBody: false,
  },
  v6: {
    domain: COMMITMENT_DIGEST_DOMAIN_V6,
    namedInStatement: true,
    fields: V6_FIELDS,
    served: servedV6,
    sealBody: false,
  },
  v7: {
    domain: COMMITMENT_DIGEST_DOMAIN_V7,
    namedInStatement: true,
    fields: V7_FIELDS,
    served: (c, personReader) => commitmentDigestV7(v7Projected(c, personReader)),
    sealBody: true,
  },
};

export function isDigestVersion(v: unknown): v is CommitmentDigestVersion {
  return typeof v === "string" && Object.prototype.hasOwnProperty.call(ROWS, v);
}

/** The digest (hex) of one row: `sha256(F(domain) ‖ field 1 ‖ field 2 ‖ …)`. */
export function hashRow(version: CommitmentDigestVersion, x: DigestInput): string {
  const row = ROWS[version];
  const parts = [frame(enc.encode(row.domain)), ...row.fields.map((f) => f(x))];
  return Buffer.from(sha256(concat(...parts))).toString("hex");
}

/** v5 seals no Gate block and no env: a served one refuses. */
function servedV5(commitment: Commitment): string {
  const { gate_body, env, ...c } = commitment;
  if (present(gate_body)) refuse("v5_refuses_gate_block");
  if (present(env)) refuse("v5_refuses_env");
  return commitmentDigestUnder("v5", c);
}

/** v6 fields 10-12 come from the raw `trailers` only (VG1). A commitment without them is a served one, whose
 * `gate_body` / `governing_doc_sha256` / `env` projection is rebuilt into the trailers
 * ({@link servedCommitmentTrailers}). */
function servedV6(commitment: Commitment): string {
  const { gate_body, env, ...c } = commitment;
  if (present(c.trailers)) {
    // The raw trailers are the only source: a served projection beside them is refused, never compared.
    if (present(gate_body) || present(env))
      refuse("served_projection_beside_trailers", "gate_body / env beside raw trailers");
    return commitmentDigestUnder("v6", c);
  }
  const trailers = servedCommitmentTrailers(gate_body, c.governing_doc_sha256, env);
  return commitmentDigestUnder("v6", { ...c, trailers, governing_doc_sha256: null });
}

/** The v7 reading of a served record: the exact Gate seal body (`gate_v2`) and the env are both required, a
 * Gate body v1 refuses, and raw trailers are not a v7 input. A `person_decided` body refuses unless the
 * caller runs the person rules. The order of the refusals is part of the contract. */
function v7Projected(c: Commitment, personReader: boolean): Commitment {
  if (present(c.trailers)) refuse("v7_trailers_not_read", "a v7 record is read from gate_v2 and env");
  if (present(c.gate_body)) refuse(present(c.gate_v2) ? "gate_v1_and_v2" : "v7_refuses_gate_body_v1");
  if (!present(c.gate_v2)) return refuse("v7_gate_v2_missing");
  const raw = digestBytes(c.gate_v2, "gate_v2");
  if (decodeGateSealBody(raw).seal_kind === "person_decided" && !personReader) refuse("seal_person_decided_unchecked");
  if (!present(c.env)) return refuse("v7_env_missing");
  envOfString(c.env);
  return { ...c, gate_v2: raw };
}

/** `seam-commitment-digest:v7` (hex). See {@link seamCommitmentDigestV7}. */
export function commitmentDigestV7(c: Commitment): string {
  const env = present(c.env) ? envOfString(c.env) : null;
  let gate: DigestBytes | null | undefined = c.gate_digest_v2;
  if (present(c.gate_v2)) {
    if (present(gate)) throw new Error("gate_v2 and gate_digest_v2 are exclusive");
    const raw = digestBytes(c.gate_v2, "gate_v2");
    if (raw[0] === 0x01) refuse("v7_refuses_gate_body_v1");
    gate = gateSealDigest(raw);
  }
  return hashRow("v7", {
    c,
    selection: present(c.selection) ? selectionSlot(c) : slot32(c.selection_digest, "selection_digest"),
    field10: slot32(gate, "gate_digest_v2"),
    governing: slot32(c.governing_doc_sha256, "governing_doc_sha256"),
    env: envSlot(env),
  });
}

/** The digest a sealed statement is compared with, under the selected version only. `personReader` is `true`
 * for a caller that also runs {@link checkContent}. */
export function tctCommitmentDigest(version: CommitmentDigestVersion, c: Commitment, personReader = false): string {
  const row = ROWS[version];
  if (!row.sealBody && present(c.gate_v2)) refuse("gate_body_v2_outside_v7");
  return row.served(c, personReader);
}

/** The statement object (already parsed, duplicates already refused) names one version, by its exact member
 * set and, with three members, by its domain. */
export function selectFromStatementObject(stmt: unknown): CommitmentDigestVersion {
  if (!isJsonObject(stmt)) refuse("statement_not_object");
  const keys = Object.keys(stmt);
  const has = (k: string) => Object.prototype.hasOwnProperty.call(stmt, k);
  const named = keys.length === 3 && has(COMMITMENT_DIGEST_DOMAIN_MEMBER);
  if (!has("type") || !has("commitment_digest") || (keys.length !== 2 && !named))
    return refuse("statement_member_set", keys.join(","));
  const domain = stmt[COMMITMENT_DIGEST_DOMAIN_MEMBER];
  const version = (Object.keys(ROWS) as CommitmentDigestVersion[]).find(
    (v) => ROWS[v].namedInStatement === named && (!named || ROWS[v].domain === domain),
  );
  // The rule keeps the name it had when v6 was the only named domain.
  if (version === undefined) return refuse("statement_domain_not_v6");
  if (stmt.type !== "seam:commitment") refuse("statement_type");
  const d = stmt.commitment_digest;
  if (typeof d !== "string" || !LOWER_HEX_64.test(d)) refuse("statement_digest_not_lowercase_hex");
  return version;
}

// ── the token around the statement ───────────────────────────────────────────────────────────────────

/** `f()`, with anything it throws refused as `rule`. */
function under<T>(rule: string, f: () => T): T {
  try {
    return f();
  } catch (e) {
    return refuse(rule, e instanceof Error ? e.message : String(e));
  }
}

/** The payload of a sealed commitment's token, once everything but its statement holds: the certificate under
 * the pinned issuer, the signature under the certified seal key, the header, the self-attestation, the
 * window, the expiry, the grant and the exact `ext` members. Throws {@link CommitmentRefusedError}. */
export function tctEnvelope(issuerAid: string, tctJws: string, nowS?: number): Record<string, unknown> {
  const parts = tctJws.split(".");
  if (parts.length !== 3) refuse("tct_not_compact_jws");
  const [h, p, s] = parts;
  const parse = (b64: string) => under("tct_unverified", () => parseJsonNoDuplicates(Buffer.from(b64, "base64url").toString()));
  const payload = parse(p);
  // S-4 (1) + (2): the seal-key certificate, read from the not-yet-verified payload (the signer is
  // only known once the certificate names it), verified under the PINNED issuer it must name.
  if (!isJsonObject(payload) || !isJsonObject(payload.ext)) return refuse("tct_payload_shape");
  const ext = payload.ext;
  const member = under("tct_unverified", () => sealKeyCertMember(ext[SEAL_KEY_CERT_EXT_KEY]));
  const cert = verifySealKeyCert(issuerAid, member.cert, member.sig);
  if (cert === null) return refuse("seal_key_cert_unverified");
  // (3) the token is a self-attestation by the certified seal key.
  // zip215:false → RFC 8032 strictness, matching the Python/Rust verifiers (no non-canonical sigs).
  const signed = under("tct_unverified", () =>
    ed25519.verify(b64urlDecode(s), enc.encode(`${h}.${p}`), cert.sealPk, { zip215: false }),
  );
  if (!signed) refuse("tct_unverified");
  const header = parse(h);
  if (!isJsonObject(header)) return refuse("tct_unverified");
  if (header.alg !== "EdDSA" || header.typ !== "aitp-tct+jwt") refuse("tct_header");
  if (!(payload.iss === payload.sub && payload.sub === payload.aud && payload.aud === sealAid(cert.sealPk)))
    refuse("tct_subject");
  if (!isJsonObject(payload.cnf) || payload.cnf.jkt !== ed25519Jkt(cert.sealPk)) refuse("tct_cnf");
  // (4) `iat` is a JSON integer and `not_before_ms ≤ iat·1000 ≤ not_after_ms`, no grace. A JS number is
  // exact only within ±2^53, so an `iat` beyond `Number.MAX_SAFE_INTEGER` (≈ year 285 million) is
  // refused rather than rounded; the runtime's i64 bound is wider, and no real token gets near either.
  const iat = payload.iat;
  if (typeof iat !== "number" || !Number.isSafeInteger(iat)) return refuse("tct_iat");
  const t = BigInt(iat) * 1000n;
  if (t > I64_MAX || t < -I64_MAX - 1n) refuse("tct_iat");
  if (!(cert.notBeforeMs <= t && t <= cert.notAfterMs)) refuse("tct_iat_outside_cert_window");
  const now = nowS ?? Math.floor(Date.now() / 1000);
  // `exp` must be a JSON NUMBER, and is truncated to whole seconds before the comparison. Both
  // halves are load-bearing, and neither was true here before:
  //
  //   * `now >= payload.exp` let JS coerce. A string `exp` compares by numeric coercion, so
  //     `"1e10"` and `"10000000000"` were both ACCEPTED — Go's `payload["exp"].(float64)` and
  //     Java's `instanceof Number` refuse a string outright. Worse, `true` coerces to `1`: at any
  //     `now` below 1 the token VERIFIED. That last one is invisible at a realistic clock, which
  //     is why the shared vector pins `now = 0`.
  //   * the comparison was float-precise, so `exp = N + 0.5` was still valid at `now = N` while
  //     every other shim had already expired it. Go's comment calls this out by name: a
  //     float-precise compare "would accept it and drift from the shims".
  //
  // Go's rule is normative because Java and Kotlin already implement it, making it the 3-of-5
  // majority; it is the only one with a written rationale; and it is the strictest, which is the
  // safe direction for a token verifier. See DECISIONS.md.
  const exp = payload.exp;
  if (typeof exp !== "number" || !Number.isFinite(exp)) return refuse("tct_exp");
  // Bounded to int64 because the normative rule is: Go's `int64(exp)` is implementation-defined
  // when the value does not fit, and `exp: 1e300` verified on arm64 (saturating to MaxInt64) while
  // amd64 refused the identical token. JavaScript has no such hazard — `Math.trunc` is total — so
  // this bound buys TypeScript nothing alone. It is here so all five SDKs answer the same thing.
  // 2^63 is exactly representable as a double, so the comparison is exact.
  if (exp >= 9223372036854775808 || exp < -9223372036854775808) refuse("tct_exp");
  if (!(now < Math.trunc(exp))) refuse("tct_expired"); // RFC 7519: reject at/after expiry
  const grants = payload.grants;
  if (!Array.isArray(grants) || grants.length !== 1 || grants[0] !== ATTESTATION_GRANT) refuse("tct_grants");
  // Exactly the statement and the certificate member: no other namespace (this verifier's older,
  // stricter rule, kept under S-4).
  if (Object.keys(ext).length !== 2 || !isJsonObject(ext[COMMITMENT_EXT_KEY])) refuse("tct_ext_members");
  return payload;
}

/** Whether `jti` names `decisionId` at some millisecond of the second `iat`. The seal time itself is not in
 * the token, so a reader that holds only the decision id looks for it here. */
export function namesDecision(decisionId: string, iat: number, jti: unknown): boolean {
  for (let k = 0n; k < 1000n; k++) {
    const ms = BigInt(iat) * 1000n + k;
    if (ms >= 0n && ms <= I64_MAX && tctJti(decisionId, ms) === jti) return true;
  }
  return false;
}

// ── the record's own content ─────────────────────────────────────────────────────────────────────────

/** The `[tenant, session]` a v2 decision id names, or `null` for any other id. */
function sessionOf(decisionId: string): readonly [tenant: string, sessionId: string] | null {
  try {
    const p = parseDecisionId(decisionId);
    return "form" in p && p.form === 2 ? [p.tenant, p.sessionId] : null;
  } catch (e) {
    if (e instanceof InvalidDecisionIdError) return null;
    throw e;
  }
}

/** The checks on a record whose digest is already verified: its voter records, its Gate seal kind, the person
 * route and the recomputed selection. `bound` is the decision id the token's `jti` names, or `null`; without
 * it a person's decision refuses. Throws {@link CommitmentRefusedError} with the failed rule. */
export function checkContent(
  version: CommitmentDigestVersion,
  c: Commitment,
  issuerAid: string,
  bound: string | null,
  opts: { decision?: readonly [tenant: string, sessionId: string]; namespace?: string | null } = {},
): { gate: GateSealBody | null; route: PersonRoute } {
  const entries = c.explanation ?? [];
  const named = bound === null ? null : sessionOf(bound);
  const asked = opts.decision;
  // Two names for one decision must agree, or one of them is for another record.
  if (named !== null && asked !== undefined && (named[0] !== asked[0] || named[1] !== asked[1])) refuse("WrongDecision");
  // The person rule names its own session mismatch, so the voter check leaves that entry to it.
  const voters = commitmentVotersFailure(entries, issuerAid, named ?? asked, {
    personReader: true,
    bindPersonToDecision: false,
  });
  if (voters !== null) refuse(voters);
  const gate =
    ROWS[version].sealBody && present(c.gate_v2) ? decodeGateSealBody(digestBytes(c.gate_v2, "gate_v2")) : null;
  if (gate !== null && bound !== null && gate.seal_kind !== null && gate.seal_kind !== "person_decided") {
    const facts = factsOf(gate);
    if (facts !== null) checkSealKind(gate.seal_kind, bound, gate.unit_ref, c.action, facts);
  }
  const route = checkPersonRoute(gate, c, bound, { namespace: opts.namespace });
  if (present(c.selection)) {
    const selection = verifySelection(c.selection, entries, c.action);
    if (!selection.ok) refuse(selection.result);
  }
  return { gate, route };
}

/** {@link verifyTct}, plus `askedDecisionId`: the decision a caller asked for when it holds no seal time. A
 * record with a Gate seal body must then name that decision at some millisecond of the token's second. The
 * public function has no such argument, because half of the seal-time rule must never look like all of it. */
export function verifyTctAsked(
  issuerAid: string,
  tctJws: string,
  commitment: Commitment,
  nowS?: number,
  opts?: VerifyTctOptions,
  askedDecisionId?: string,
): boolean {
  // Any malformed/forged input must fail closed (return false), never throw.
  try {
    const payload = tctEnvelope(issuerAid, tctJws, nowS);
    const iat = payload.iat as number;
    // Evidence grade (S-4 + P4): iat is the chained seal second and jti names the chained record. The
    // two inputs travel together; one without the other is a caller error, refused closed.
    if ((opts?.sealedAtMs === undefined) !== (opts?.decisionId === undefined)) return false;
    if (opts?.sealedAtMs !== undefined) {
      if (!iatIsSealSecond(BigInt(iat), opts.sealedAtMs)) return false;
      if (typeof opts.decisionId !== "string") return false;
      if (payload.jti !== tctJti(opts.decisionId, opts.sealedAtMs)) return false;
    }
    const stmt = (payload.ext as Record<string, unknown>)[COMMITMENT_EXT_KEY] as Record<string, unknown>;
    // Flows W2 (A18): the statement selects ONE version, and the digest is recomputed under that version
    // only, never both and never as a fallback.
    const version = selectFromStatementObject(stmt);
    if (ROWS[version].sealBody) {
      // Missing entries read as none, so a record cannot hide an entry by publishing only the digest.
      const c: Commitment = { ...commitment, explanation: commitment.explanation ?? [] };
      if (stmt.commitment_digest !== tctCommitmentDigest(version, c, true)) return false;
      const bound = opts?.decisionId ?? askedDecisionId;
      if (bound !== undefined && !namesDecision(bound, iat, payload.jti)) return false;
      checkContent(version, c, issuerAid, bound ?? null, { decision: opts?.decision });
      return true;
    }
    // #1687: with the entries given, every sealed voter record is re-checked (verifyCommitmentVoters).
    const entries = commitment.explanation;
    if (present(entries) && !verifyCommitmentVoters(entries, issuerAid, opts?.decision)) return false;
    // Exact string compare: the runtime emits lowercase hex, and an uppercase spelling is a different
    // statement, not a normalization opportunity.
    if (stmt.commitment_digest !== tctCommitmentDigest(version, commitment)) return false;
    // Option selection (runtime 0.90.0, selection-rule.v1 §5 steps 4, 6-9). No block means "not a
    // selection decision" and nothing more. A block without the entries cannot be checked, so it fails
    // closed rather than passing as if the winner had been recomputed.
    if (!present(commitment.selection)) return true;
    return present(entries) && verifySelection(commitment.selection, entries, commitment.action).ok;
  } catch {
    return false;
  }
}
