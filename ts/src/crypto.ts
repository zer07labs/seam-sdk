// Client-side crypto for the Seam SDK — pure stock primitives (Ed25519 + SHA-256), no native binding.
//
// The admission proof-of-possession is Ed25519 over SHA-256 of a documented, domain-separated canonical
// byte layout (RFC-AITP-0002 §3); the seed never leaves the client. Conformance vectors in
// `conformance/vectors.json` (generated from the Rust reference) pin the exact bytes.

import { ed25519 } from "@noble/curves/ed25519";
import { p256 } from "@noble/curves/p256";
import { sha256 } from "@noble/hashes/sha256";

const enc = new TextEncoder();
const PROOF_DOMAIN = enc.encode("aitp-pinned-key-v1\0");
const NUL = new Uint8Array([0]);

function b64urlNoPad(b: Uint8Array): string {
  return Buffer.from(b).toString("base64url");
}
function b64urlDecode(s: string): Uint8Array {
  return new Uint8Array(Buffer.from(s, "base64url"));
}
function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}
/** A UTF-16 string containing an unpaired surrogate — not valid Unicode, and not encodable to UTF-8.
 * `TextEncoder` substitutes U+FFFD rather than failing, so any digest taken over such a string is one
 * that Python (`UnicodeEncodeError`) and Rust (`String` is always well-formed) cannot produce: a
 * cross-language divergence in a value the whole point of which is to be identical everywhere. */
function hasLoneSurrogate(s: string): boolean {
  return /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(s);
}

function uuidFromBytes(b: Uint8Array): string {
  const h = Buffer.from(b.subarray(0, 16)).toString("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`;
}

/** The runtime's derived-UUID rule (seam-runtime `docs/specs/authorize.v1.md`, P9).
 *
 * `h = SHA-256(tag || 0x00 || data)`; the id is `h[0..16]` with the RFC 9562 version-4 and variant bits
 * forced (`h[6] = (h[6] & 0x0f) | 0x40`, `h[8] = (h[8] & 0x3f) | 0x80`), rendered as the lowercase
 * hyphenated form the wire carries. One primitive serves every derived id — the PoP `message_id` and the
 * commitment TCT `jti` — so a new one is a call, not a second transcription. Pinned by
 * `conformance/vectors.json`'s `derived_uuid` block. `tag` must be ASCII. */
export function derivedUuid(tag: string, data: Uint8Array): string {
  if (typeof tag !== "string" || !/^[\x00-\x7f]*$/.test(tag)) throw new TypeError("tag must be ASCII");
  if (!(data instanceof Uint8Array)) throw new TypeError("data must be a Uint8Array");
  const h = sha256(concat(enc.encode(tag), NUL, data)).slice(0, 16);
  h[6] = (h[6] & 0x0f) | 0x40;
  h[8] = (h[8] & 0x3f) | 0x80;
  return uuidFromBytes(h);
}

/** Domain tag of the PoP `message_id` derivation (P9). */
export const POP_MESSAGE_ID_TAG = "seam-pop-mid-v1";
/** Domain tag of the commitment TCT `jti` derivation (P9). */
export const TCT_JTI_TAG = "seam-tct-jti-v1";

/** The TCT `jti` the seal path mints (seam-runtime `deterministic_jti`): `derivedUuid("seam-tct-jti-v1",
 * be32(len decisionId) || decisionId || be64(sealedAtMs))`. `decisionId` is the sealed record's id
 * (`DecisionRecord.decision_id`, UTF-8), never `Commitment.id`; `sealedAtMs` its `sealed_at` in ms, a
 * two's-complement i64 (a `number` must be a safe integer). Throws `RangeError` outside those bounds.
 * Pinned by `conformance/tct_sealed_at_vector.json` (`jti_kat`). */
export function tctJti(decisionId: string, sealedAtMs: bigint | number): string {
  if (typeof decisionId !== "string") throw new TypeError("decisionId must be a string");
  let ms: bigint;
  if (typeof sealedAtMs === "bigint") ms = sealedAtMs;
  else if (typeof sealedAtMs === "number" && Number.isSafeInteger(sealedAtMs)) ms = BigInt(sealedAtMs);
  else throw new RangeError("sealedAtMs must be an integer");
  if (ms < -I64_MAX - 1n || ms > I64_MAX) throw new RangeError("sealedAtMs is outside i64");
  const id = enc.encode(decisionId);
  if (id.length > 0xffffffff) throw new RangeError("the decision id is too long to derive a TCT jti");
  const data = new Uint8Array(4 + id.length + 8);
  const dv = new DataView(data.buffer);
  dv.setUint32(0, id.length);
  data.set(id, 4);
  dv.setBigInt64(4 + id.length, ms);
  return derivedUuid(TCT_JTI_TAG, data);
}

/** The admission `message_id`: `derivedUuid("seam-pop-mid-v1", pop_nonce_ascii)`.
 *
 * The input is the nonce's base64url ASCII text exactly as sent, not its decoded bytes. */
export function popMessageId(popNonce: string): string {
  if (typeof popNonce !== "string" || !/^[\x00-\x7f]*$/.test(popNonce))
    throw new TypeError("pop_nonce must be ASCII");
  return derivedUuid(POP_MESSAGE_ID_TAG, enc.encode(popNonce));
}

export interface Presentation {
  sender_aid: string;
  descriptor: { type: string; subject: string; proof: string; public_key: string };
  message_id: string;
  timestamp: number;
  pop_nonce: string;
}

/** The `kind` words `seam-explanation-digest:v2` frames — lowercase ASCII, exactly; never the proto enum name.
 * `proposal` (runtime 0.90.0, option selection) is one accepted option of a selection session: it never
 * carries a voter record. `person_decision` (person-decision.v1, `ExplanationKind` 6) always does. */
export const EXPLANATION_KINDS = ["vote", "evaluation", "objection", "ballot", "proposal", "person_decision"] as const;

/** One sealed explanation entry, as the digest frames it (snake_case, like {@link Commitment}).
 * `confidence` / `rationale_ref` absent (`undefined` or `null`) is NOT the same as a stated `0.0` /
 * empty string — the two produce different digests, which is the point of the digest. */
export interface ExplanationEntryInput {
  /** One of {@link EXPLANATION_KINDS}; anything else is refused. */
  kind: string;
  participant: string;
  proposal_id: string;
  value: string;
  reason: string;
  confidence?: number | null;
  rationale_ref?: string | null;
  /** The sealed voter verification record (#1687): present on every `vote`, `ballot`, `objection` and
   * `person_decision` the runtime seals, absent (`undefined` or `null`) on evaluations and proposals.
   * Framed as `VV` in `seam-explanation-digest:v2`. */
  voter_verification?: VoterVerificationInput | null;
}

/** The `method` words `seam-explanation-digest:v2` frames — lowercase ASCII, exactly. `cp_signed` is
 * declared by the runtime, not yet served. */
export const VOTER_VERIFICATION_METHODS = ["pop", "cp_signed"] as const;

/** Raw bytes as a digest input: a `Uint8Array`, a JSON number array (the REST projection), or lowercase
 * or uppercase hex. */
export type DigestBytes = Uint8Array | readonly number[] | string;

/** One sealed `VoterVerificationRecord` (#1687, `voter-verification.v1.md` §"The sealed record"), as
 * `seam-explanation-digest:v2` frames it. Every field is framed whatever the method; `content_digest`
 * MUST be 32 bytes. Integers are u64 Unix milliseconds (`number` up to 2^53, or `bigint`). */
export interface VoterVerificationInput {
  /** One of {@link VOTER_VERIFICATION_METHODS}; anything else is refused. */
  method: string;
  principal: string;
  content_digest: DigestBytes;
  issued_at_ms: number | bigint;
  expires_at_ms: number | bigint;
  signature: DigestBytes;
  signer_certificate: DigestBytes;
  tenant: string;
  namespace: string;
  session_id: string;
  opened_at_millis: number | bigint;
  issuer: string;
  audience: string;
  accepted_at_ms: number | bigint;
}

export interface Commitment {
  id: string;
  action: string;
  authority: string;
  auth_method: string;
  trust_basis: string;
  supersedes?: string | null;
  /** The verified AID that committed (#802); absent/empty encodes as the empty field. */
  committer?: string | null;
  /** The sealed explanation entries (#804), in sealed order. When present (even `[]`) they are
   * recomputed into field 8 and, if {@link explanation_digest} is also given, must agree with it. */
  explanation?: ExplanationEntryInput[] | null;
  /** The published `seam-explanation-digest:v2` (32 raw bytes, or 64 hex chars). Used as field 8 only
   * when no `explanation` entries are supplied; an empty value counts as "not published". */
  explanation_digest?: Uint8Array | string | null;
  /** Field 9 (`seam-commitment-digest:v5`): the selection block's 32-byte digest. Absent (`undefined` or
   * `null`) frames `0x00`, which is what every record the runtime seals today carries; any length other
   * than 32 is refused. */
  selection_digest?: DigestBytes | null;
  /** The sealed option-selection block (runtime 0.90.0, `Commitment.selection`), from which field 9 is
   * framed as {@link selectionDigest}`(`{@link selectionBody}`(selection))`. Absent (`undefined` or `null`)
   * means "not a selection decision". Giving both `selection` and {@link selection_digest} throws. */
  selection?: SelectionBlock | null;
  /** Field 10 (`seam-commitment-digest:v5`): the Gate certificate's 32-byte digest. Absent frames `0x00`
   * (every record the runtime seals today); any length other than 32 is refused. */
  certificate_digest?: DigestBytes | null;
  /** Field 11 (`seam-commitment-digest:v5`, #1711): the SHA-256 of the tenant governing document the
   * decision was opened under. Present on every governed record, absent (`undefined` or `null`, framed
   * `0x00`) on an ungoverned one; any length other than 32 is refused — a present empty value is NOT
   * absent. */
  governing_doc_sha256?: DigestBytes | null;
}

/** The agent's `aid:pubkey:ed25519:` identity for a 32-byte Ed25519 public key. */
export function aidFromPubkey(pub: Uint8Array): string {
  return "aid:pubkey:ed25519:" + b64urlNoPad(pub);
}

/** Build the pinned-key admission presentation the Seam server verifies. */
export function buildPresentation(
  agentSeed: Uint8Array,
  receiverAid: string,
  popNonce: string,
  nowMs: number,
): Presentation {
  const pub = ed25519.getPublicKey(agentSeed);
  const senderAid = aidFromPubkey(pub);
  // message_id: derived from the nonce (no RNG) under the P9 rule — see `popMessageId`.
  const messageId = popMessageId(popNonce);
  const timestamp = Math.floor(nowMs / 1000);
  // ASCII-decimal, matching message_id's text encoding
  const ts = enc.encode(String(timestamp));

  const proofInput = concat(
    PROOF_DOMAIN,
    enc.encode(senderAid),
    NUL,
    enc.encode(receiverAid),
    NUL,
    enc.encode(messageId),
    NUL,
    ts,
    NUL,
    b64urlDecode(popNonce),
  );
  const proof = b64urlNoPad(ed25519.sign(sha256(proofInput), agentSeed));

  return {
    sender_aid: senderAid,
    descriptor: { type: "pinned_key", subject: senderAid, proof, public_key: b64urlNoPad(pub) },
    message_id: messageId,
    timestamp,
    pop_nonce: popNonce,
  };
}

function aidToPubkey(aid: string): Uint8Array {
  for (const prefix of ["aid:pubkey:ed25519:", "aid:pubkey:"]) {
    if (aid.startsWith(prefix)) return b64urlDecode(aid.slice(prefix.length));
  }
  throw new Error(`unsupported AID form: ${aid}`);
}

// An 8-byte big-endian length prefix — frames each digest field unambiguously (a `\0` separator would let
// boundary-shifted fields collide, since the fields are arbitrary text that may contain that byte).
function lenPrefix(b: Uint8Array): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(b.length), false);
  return out;
}

function frame(b: Uint8Array): Uint8Array {
  return concat(lenPrefix(b), b);
}

function be64(name: string, n: number | bigint): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, uintSlot(name, n, 64), false);
  return out;
}

/** A {@link DigestBytes} value as raw bytes, refusing anything that is not bytes. */
function digestBytes(v: DigestBytes, what: string): Uint8Array {
  if (v instanceof Uint8Array) return v;
  if (typeof v === "string") {
    if (!/^([0-9a-fA-F]{2})*$/.test(v)) throw new Error(`${what} is not hex`);
    return new Uint8Array(Buffer.from(v, "hex"));
  }
  if (Array.isArray(v)) {
    for (const x of v)
      if (typeof x !== "number" || !Number.isInteger(x) || x < 0 || x > 255) throw new Error(`${what} is not a byte array`);
    return Uint8Array.from(v);
  }
  throw new TypeError(`${what} must be bytes`);
}

/** `0x00` when absent, else `0x01 ‖ be64(32) ‖ 32 raw bytes` — the v5 fields 9, 10 and 11. */
function optDigest32(v: DigestBytes | null | undefined, what: string): Uint8Array {
  if (v === undefined || v === null) return new Uint8Array([0]);
  const b = digestBytes(v, what);
  if (b.length !== 32) throw new Error(`${what} must be 32 bytes, got ${b.length}`);
  return concat(new Uint8Array([1]), frame(b));
}

/** `VV` of `seam-explanation-digest:v2`: `0x00` when absent, else `0x01` and all fifteen fields. */
function voterVerificationBytes(v: VoterVerificationInput | null | undefined): Uint8Array {
  if (v === undefined || v === null) return new Uint8Array([0]);
  if (typeof v !== "object") throw new TypeError("voter_verification must be an object");
  if (!(VOTER_VERIFICATION_METHODS as readonly string[]).includes(v.method))
    throw new Error(`unknown voter verification method ${JSON.stringify(v.method)}`);
  const content = digestBytes(v.content_digest, "voter_verification.content_digest");
  if (content.length !== 32) throw new Error(`voter_verification.content_digest must be 32 bytes, got ${content.length}`);
  return concat(
    new Uint8Array([1]),
    frame(enc.encode(v.method)),
    frame(utf8Field(v.principal, "voter_verification.principal")),
    frame(content),
    be64("voter_verification.issued_at_ms", v.issued_at_ms),
    be64("voter_verification.expires_at_ms", v.expires_at_ms),
    frame(digestBytes(v.signature, "voter_verification.signature")),
    frame(digestBytes(v.signer_certificate, "voter_verification.signer_certificate")),
    frame(utf8Field(v.tenant, "voter_verification.tenant")),
    frame(utf8Field(v.namespace, "voter_verification.namespace")),
    frame(utf8Field(v.session_id, "voter_verification.session_id")),
    be64("voter_verification.opened_at_millis", v.opened_at_millis),
    frame(utf8Field(v.issuer, "voter_verification.issuer")),
    frame(utf8Field(v.audience, "voter_verification.audience")),
    be64("voter_verification.accepted_at_ms", v.accepted_at_ms),
  );
}

/** UTF-8 of a digest field, refusing a string that has no UTF-8 form (see {@link hasLoneSurrogate}). */
function utf8Field(s: string, what: string): Uint8Array {
  if (typeof s !== "string") throw new TypeError(`${what} must be a string`);
  if (hasLoneSurrogate(s)) throw new Error(`${what} contains a lone surrogate`);
  return enc.encode(s);
}

/**
 * `seam-explanation-digest:v2` over a sealed explanation — 32 raw bytes.
 *
 * `SHA-256(F("seam-explanation-digest:v2") ‖ be64(count) ‖ Σ ENTRY)`, where
 * `ENTRY = F(kind) ‖ F(participant) ‖ F(proposal_id) ‖ F(value) ‖ F(reason) ‖ CONF ‖ REF ‖ VV`,
 * `CONF = 0x00 | 0x01 ‖ be64(IEEE-754 bits)`, `REF = 0x00 | 0x01 ‖ F(rationale_ref)`, and `VV = 0x00 |
 * 0x01 ‖ F(method) ‖ F(principal) ‖ F(content_digest) ‖ be64(issued_at_ms) ‖ be64(expires_at_ms) ‖
 * F(signature) ‖ F(signer_certificate) ‖ F(tenant) ‖ F(namespace) ‖ F(session_id) ‖ be64(opened_at_millis)
 * ‖ F(issuer) ‖ F(audience) ‖ be64(accepted_at_ms)` (#1687). Entries are hashed in the given (sealed)
 * order — never sorted or de-duplicated. An absent confidence and a stated `0.0` are different bytes.
 * Throws on an unknown kind or method, a non-canonical confidence (NaN, ±Infinity, outside `[0, 1]`, or
 * `-0.0`) or a `content_digest` that is not 32 bytes rather than hashing it. Normative:
 * `seam-runtime/docs/specs/seam-commitment-digest.v4.md`.
 */
export function explanationDigest(entries: readonly ExplanationEntryInput[]): Uint8Array {
  if (!Array.isArray(entries)) throw new TypeError("explanation must be an array");
  const count = new Uint8Array(8);
  new DataView(count.buffer).setBigUint64(0, BigInt(entries.length), false);
  const parts: Uint8Array[] = [frame(enc.encode("seam-explanation-digest:v2")), count];
  for (const e of entries) {
    if (!(EXPLANATION_KINDS as readonly string[]).includes(e.kind))
      throw new Error(`unknown explanation kind ${JSON.stringify(e.kind)}`);
    parts.push(
      frame(enc.encode(e.kind)),
      frame(utf8Field(e.participant, "participant")),
      frame(utf8Field(e.proposal_id, "proposal_id")),
      frame(utf8Field(e.value, "value")),
      frame(utf8Field(e.reason, "reason")),
    );
    const conf = e.confidence;
    if (conf === undefined || conf === null) {
      parts.push(new Uint8Array([0]));
    } else {
      if (typeof conf !== "number" || !Number.isFinite(conf) || conf < 0 || conf > 1 || Object.is(conf, -0))
        throw new Error(`non-canonical confidence ${String(conf)}`);
      const c = new Uint8Array(9);
      c[0] = 1;
      new DataView(c.buffer).setFloat64(1, conf, false);
      parts.push(c);
    }
    const ref = e.rationale_ref;
    parts.push(
      ref === undefined || ref === null
        ? new Uint8Array([0])
        : concat(new Uint8Array([1]), frame(utf8Field(ref, "rationale_ref"))),
      voterVerificationBytes(e.voter_verification),
    );
  }
  return sha256(concat(...parts));
}

function publishedExplanationDigest(d: Uint8Array | string | null | undefined): Uint8Array | undefined {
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
function commitmentExplanationDigest(c: Commitment): Uint8Array {
  const published = publishedExplanationDigest(c.explanation_digest);
  if (c.explanation === undefined || c.explanation === null) return published ?? explanationDigest([]);
  const computed = explanationDigest(c.explanation);
  if (published !== undefined && Buffer.compare(Buffer.from(published), Buffer.from(computed)) !== 0)
    throw new Error("explanation_digest does not match the explanation entries");
  return computed;
}

/** `seam-commitment-digest:v5` (hex): SHA-256 over the length-prefixed domain tag and fields
 * `(id, action, authority, supersedes, auth_method, trust_basis, committer, explanation_digest,
 * selection_digest, certificate_digest, governing_doc_sha256)`.
 *
 * Every field is `F(x) = be64(len) || x` (no separator), so the digest is injective over the tuple. The
 * length prefixes are load-bearing: with a NUL separator instead, `("a\0b", "c")` and `("a", "b\0c")`
 * would collide — identical preimages, so one Commitment could verify under another's TCT — and these
 * fields are arbitrary text that may itself contain NUL. Never "simplify" them away. `supersedes` alone
 * carries a presence byte: `0x00` when absent (`undefined` or `null`), `0x01 || F(value)` when present —
 * so an absent prior and a present empty one are different digests. Field 8 is the 32 RAW bytes of the
 * explanation digest (`seam-explanation-digest:v2`). Fields 9, 10 and 11 are always framed: `0x00` when
 * absent, `0x01 || F(32 bytes)` when present (a length other than 32 throws); field 11 is the governing
 * document digest (#1711). v1-v4 are deleted, not dual-verified: a v4 TCT does not verify here.
 * Mirrors the runtime byte-for-byte; normative: `seam-runtime/docs/specs/seam-commitment-digest.v5.md`
 * (v4 plus field 11; `.v4.md` holds the framing v5 does not restate). */
export function seamCommitmentDigest(c: Commitment): string {
  const supersedes = c.supersedes;
  const parts = [
    frame(enc.encode("seam-commitment-digest:v5")),
    frame(utf8Field(c.id, "id")),
    frame(utf8Field(c.action, "action")),
    frame(utf8Field(c.authority, "authority")),
    supersedes === undefined || supersedes === null
      ? new Uint8Array([0])
      : concat(new Uint8Array([1]), frame(utf8Field(supersedes, "supersedes"))),
    frame(utf8Field(c.auth_method, "auth_method")),
    frame(utf8Field(c.trust_basis, "trust_basis")),
    frame(utf8Field(c.committer || "", "committer")),
    frame(commitmentExplanationDigest(c)),
    selectionSlot(c),
    optDigest32(c.certificate_digest, "certificate_digest"),
    optDigest32(c.governing_doc_sha256, "governing_doc_sha256"),
  ];
  return Buffer.from(sha256(concat(...parts))).toString("hex");
}

function selectionSlot(c: Commitment): Uint8Array {
  if (c.selection === undefined || c.selection === null) return optDigest32(c.selection_digest, "selection_digest");
  if (c.selection_digest !== undefined && c.selection_digest !== null)
    throw new Error("give selection or selection_digest, not both");
  return optDigest32(selectionDigest(selectionBody(c.selection)), "selection_digest");
}

/** Domain tag of the option-selection block digest (v5 field 9). */
export const SELECTION_DIGEST_DOMAIN = "seam-selection-digest:v1";

/** The sealed `seam.selection.weighted_plurality` block (`selection-rule.v1.md` §4.2), field for field in
 * `body` order. Integers are u32 (`rule_version`, `default_weight`, each weight, `min_ballots`). */
export interface SelectionBlock {
  rule: string;
  rule_version: number;
  default_weight: number;
  /** Overrides, strictly ascending by the participant's UTF-8 bytes (anything else is refused). */
  weights: readonly { participant: string; weight: number }[];
  tie: string;
  abstention: string;
  min_ballots: number;
  policy_version: string;
  /** Exactly 32 bytes: the bound `policy_rules_digest`. */
  rules_digest: DigestBytes;
  participants: readonly string[];
  on_behalf_of: readonly string[];
  /** Sealed context pairs in sealed order; `content_hash` is `""` when the binding carries none. */
  context: readonly { ctx_ref: string; content_hash: string }[];
  /** Never empty: a no-winner session cannot commit. */
  winner_proposal_id: string;
}

function u32be64(name: string, n: number | bigint): Uint8Array {
  return be64(name, uintSlot(name, n, 32));
}

/** The canonical selection block `body` (`selection-rule.v1.md` §4.2): `F` = `be64(len) ‖ x`, `U` = `be64`.
 * Refuses (throws) a block the runtime could not have sealed — weights not strictly ascending by
 * participant UTF-8 bytes (duplicates included), a `rules_digest` that is not 32 bytes, an empty
 * `winner_proposal_id`, or an integer outside u32 — rather than hashing it. The winner recompute
 * (§5 steps 6-9) is {@link verifySelection}, which {@link verifyTct} runs whenever a block is present. */
export function selectionBody(b: SelectionBlock): Uint8Array {
  const keys = b.weights.map((w) => utf8Field(w.participant, "selection.weights.participant"));
  for (let i = 1; i < keys.length; i++)
    if (Buffer.compare(Buffer.from(keys[i - 1]), Buffer.from(keys[i])) >= 0)
      throw new Error("selection.weights are not strictly ascending by participant (weights_not_canonical)");
  const rules = digestBytes(b.rules_digest, "selection.rules_digest");
  if (rules.length !== 32) throw new Error(`selection.rules_digest must be 32 bytes, got ${rules.length}`);
  if (b.winner_proposal_id === "") throw new Error("selection.winner_proposal_id is empty (empty_winner)");
  const parts: Uint8Array[] = [
    frame(utf8Field(b.rule, "selection.rule")),
    u32be64("selection.rule_version", b.rule_version),
    u32be64("selection.default_weight", b.default_weight),
    be64("selection.weights", b.weights.length),
  ];
  b.weights.forEach((w, i) => parts.push(frame(keys[i]), u32be64("selection.weights.weight", w.weight)));
  parts.push(
    frame(utf8Field(b.tie, "selection.tie")),
    frame(utf8Field(b.abstention, "selection.abstention")),
    u32be64("selection.min_ballots", b.min_ballots),
    frame(utf8Field(b.policy_version, "selection.policy_version")),
    frame(rules),
    be64("selection.participants", b.participants.length),
    ...b.participants.map((p) => frame(utf8Field(p, "selection.participants"))),
    be64("selection.on_behalf_of", b.on_behalf_of.length),
    ...b.on_behalf_of.map((o) => frame(utf8Field(o, "selection.on_behalf_of"))),
    be64("selection.context", b.context.length),
  );
  for (const c of b.context)
    parts.push(frame(utf8Field(c.ctx_ref, "selection.context.ctx_ref")), frame(utf8Field(c.content_hash, "selection.context.content_hash")));
  parts.push(frame(utf8Field(b.winner_proposal_id, "selection.winner_proposal_id")));
  return concat(...parts);
}

/** `selection_digest = SHA-256(F("seam-selection-digest:v1") ‖ body)` — the 32 bytes v5 field 9 binds. */
export function selectionDigest(body: Uint8Array): Uint8Array {
  return sha256(concat(frame(enc.encode(SELECTION_DIGEST_DOMAIN)), body));
}

// ── decide() (§3) and the verifier's selection steps (§5 steps 6-9) ──────────────────────────────────
// Ports of the Python SDK's `decide` / `verify_selection` (and `verify/src/selection.rs`), reason strings
// and `at` indices identical. Driven by every `rule_cases` / `sealed_cases` vector.

export const SELECTION_RULE = "seam.selection.weighted_plurality";
export const SELECTION_RULE_VERSION = 1;
export const SELECTION_TIE = "no_winner";
export const SELECTION_ABSTENTION = "excluded_counts_for_quorum";
/** Selection is admitted only on the decision mode, so the vote-content mode is this constant (§4.2). */
export const SELECTION_MODE = "macp.mode.decision.v1";
export const SELECTION_VOTE_VALUES = ["APPROVE", "REJECT", "ABSTAIN"] as const;

/** The selection record `decide` reads: a {@link SelectionBlock} whose winner is ignored (and may be absent). */
export type SelectionRuleRecord = Omit<SelectionBlock, "winner_proposal_id"> & { winner_proposal_id?: string };

export interface SelectionScore {
  proposal_id: string;
  score: number;
}

/** `decide()`'s outcome. `at` is the entry index of a malformed entry, `null` for a record-level check;
 * `scores` lists every proposal in sealed order. */
export type SelectionDecision =
  | { result: "winner"; winner_proposal_id: string; option: string; scores: SelectionScore[]; ballots: number }
  | { result: "no_winner"; reason: string; scores: SelectionScore[]; ballots: number }
  | { result: "malformed"; reason: string; at: number | null };

/** The outcome of {@link verifySelection}. `result` is `"verified"` or one of the spec's verifier result
 * names; `at` is the entry index where the check failed when the spec names one; `reason` is `decide()`'s
 * reason for a malformed or no-winner record; `recomputed` is the winner this verifier computed when it
 * disagrees with the sealed one. */
export interface SelectionResult {
  result:
    | "verified"
    | "selection_malformed"
    | "selection_no_winner_sealed"
    | "selection_winner_mismatch"
    | "selection_action_mismatch"
    | "selection_vote_unverified"
    | "selection_content_link_mismatch"
    | "selection_principal_not_one_to_one";
  ok: boolean;
  winner_proposal_id: string | null;
  votes_linked: number;
  at: number | null;
  reason: string | null;
  recomputed: string | null;
}

function selectionResult(result: SelectionResult["result"], extra: Partial<SelectionResult> = {}): SelectionResult {
  return { result, ok: result === "verified", winner_proposal_id: null, votes_linked: 0, at: null, reason: null, recomputed: null, ...extra };
}

/** Options and actions compare by their UTF-8 bytes, never normalised. */
function utf8Key(s: string): string {
  return Buffer.from(enc.encode(s)).toString("hex");
}

function recordMalformed(b: SelectionRuleRecord): string | null {
  if (b.rule !== SELECTION_RULE) return "unknown_rule";
  if (b.rule_version !== SELECTION_RULE_VERSION) return "unknown_rule_version";
  if (b.tie !== SELECTION_TIE) return "unknown_tie";
  if (b.abstention !== SELECTION_ABSTENTION) return "unknown_abstention";
  const keys = b.weights.map((w) => Buffer.from(enc.encode(w.participant)));
  for (let i = 1; i < keys.length; i++) if (Buffer.compare(keys[i - 1]!, keys[i]!) >= 0) return "weights_not_canonical";
  if (b.default_weight === 0 && b.weights.every((w) => w.weight === 0)) return "zero_electorate";
  if (b.min_ballots === 0) return "min_ballots_zero";
  if (b.participants.length === 0) return "no_participants";
  if (new Set(b.participants).size !== b.participants.length) return "duplicate_participant";
  return null;
}

/** `decide(record, entries)` (`selection-rule.v1.md` §3): a pure function of the selection record (its
 * winner is ignored) and the sealed explanation entries (`kind` as the lowercase digest word). */
export function decide(record: SelectionRuleRecord, entries: readonly ExplanationEntryInput[]): SelectionDecision {
  const bad = recordMalformed(record);
  if (bad !== null) return { result: "malformed", reason: bad, at: null };
  const weights = new Map(record.weights.map((w) => [w.participant, w.weight]));
  const participants = new Set(record.participants);
  const proposals = new Map<string, string>();
  const options = new Set<string>();
  const voted = new Set<string>();
  const approvers = new Set<string>();
  const voters: string[] = [];
  const approvals: [string, string][] = [];
  let seenVote = false;
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i]!;
    const mal = (reason: string): SelectionDecision => ({ result: "malformed", reason, at: i });
    if (e.kind === "proposal") {
      if (seenVote) return mal("proposal_after_vote");
      if (e.voter_verification !== undefined && e.voter_verification !== null) return mal("proposal_has_voter_record");
      if ((e.reason ?? "") !== "" || (e.confidence !== undefined && e.confidence !== null) || (e.rationale_ref !== undefined && e.rationale_ref !== null))
        return mal("proposal_has_extra_fields");
      if (e.proposal_id === "") return mal("empty_proposal_id");
      if (e.value === "") return mal("empty_option");
      if (proposals.has(e.proposal_id)) return mal("duplicate_proposal_id");
      if (options.has(utf8Key(e.value))) return mal("duplicate_option");
      proposals.set(e.proposal_id, e.value);
      options.add(utf8Key(e.value));
    } else if (e.kind === "vote") {
      seenVote = true;
      const who = e.participant;
      const pid = e.proposal_id;
      if (!proposals.has(pid)) return mal("vote_unknown_proposal");
      if (!(SELECTION_VOTE_VALUES as readonly string[]).includes(e.value)) return mal("vote_bad_value");
      if (!participants.has(who)) return mal("vote_not_participant");
      const pair = JSON.stringify([who, pid]);
      if (voted.has(pair)) return mal("duplicate_vote");
      if (e.value === "APPROVE") {
        if (approvers.has(who)) return mal("double_approve");
        approvers.add(who);
        approvals.push([who, pid]);
      }
      voted.add(pair);
      if (!voters.includes(who)) voters.push(who);
    } else if (e.kind === "evaluation" || e.kind === "objection") {
      continue; // sealed, never scored (v1 admits no objection veto)
    } else if (e.kind === "ballot") {
      return mal("ballot_in_selection");
    } else {
      return mal("unknown_kind");
    }
  }
  if (proposals.size === 0) return { result: "malformed", reason: "no_proposals", at: null };
  const scores = new Map<string, number>([...proposals.keys()].map((p) => [p, 0]));
  for (const [who, pid] of approvals) scores.set(pid, scores.get(pid)! + (weights.get(who) ?? record.default_weight));
  const ballots = voters.length;
  const top = Math.max(...scores.values());
  const leaders = [...scores].filter(([, sc]) => sc === top).map(([p]) => p);
  const tally = { scores: [...scores].map(([proposal_id, score]) => ({ proposal_id, score })), ballots };
  if (ballots < record.min_ballots) return { result: "no_winner", reason: "below_min_ballots", ...tally };
  if (top === 0) return { result: "no_winner", reason: "no_positive_score", ...tally };
  if (leaders.length > 1) return { result: "no_winner", reason: "tie", ...tally };
  return { result: "winner", winner_proposal_id: leaders[0]!, option: proposals.get(leaders[0]!)!, ...tally };
}

/** {@link decide} under the Python SDK's public name (`seam_sdk.selection_decide`). */
export const selectionDecide = decide;

function selectionRulesDigest(v: DigestBytes): Uint8Array {
  if (typeof v === "string" && !/^[0-9a-f]{64}$/.test(v))
    throw new Error("selection rules_digest must be 64 lowercase hex characters");
  const b = digestBytes(v, "selection.rules_digest");
  if (b.length !== 32) throw new Error(`selection rules_digest must be 32 bytes, got ${b.length}`);
  return b;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

/** §5 steps 6-9 over a selection block, the sealed entries and `Commitment.action`.
 *
 * Step 6 recomputes the winner ({@link decide}) and checks it is the sealed one; step 7 checks the
 * winner's sealed option is `action` byte for byte; step 8 re-derives every vote's `seam-vote-content-v1`
 * digest from sealed inputs alone and checks it is the one the voter signed (the record's
 * `content_digest`); step 9 checks participant ↔ principal is one-to-one across the votes. It does not
 * re-check signatures or the TCT: that is {@link verifyTct}'s, which calls this when the commitment
 * carries a block. Throws only on an input the codec itself refuses (e.g. a `rules_digest` that is not
 * 32 bytes); `verifyTct` folds that to `false`. */
export function verifySelection(block: SelectionBlock, entries: readonly ExplanationEntryInput[], action: string): SelectionResult {
  const d = decide(block, entries);
  if (d.result === "malformed") return selectionResult("selection_malformed", { reason: d.reason, at: d.at });
  if (d.result === "no_winner") return selectionResult("selection_no_winner_sealed", { reason: d.reason });
  if (d.winner_proposal_id !== block.winner_proposal_id)
    return selectionResult("selection_winner_mismatch", { recomputed: d.winner_proposal_id });
  if (utf8Key(d.option) !== utf8Key(action)) return selectionResult("selection_action_mismatch");
  const proposals = new Map(entries.filter((e) => e.kind === "proposal").map((e) => [e.proposal_id, e.value]));
  const policy = { policyVersion: block.policy_version, rulesDigest: selectionRulesDigest(block.rules_digest) };
  const context = block.context.map((c): [string, string] => [c.ctx_ref, c.content_hash]);
  let linked = 0;
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i]!;
    if (e.kind !== "vote") continue;
    const vv = e.voter_verification;
    if (vv === undefined || vv === null) return selectionResult("selection_vote_unverified", { at: i });
    const want = voteContentDigest(SELECTION_MODE, e.proposal_id, proposals.get(e.proposal_id)!, block.participants, block.on_behalf_of, context, {
      features: [],
      policy,
    });
    if (!bytesEqual(digestBytes(vv.content_digest, "voter_verification.content_digest"), want))
      return selectionResult("selection_content_link_mismatch", { at: i });
    linked++;
  }
  const byParticipant = new Map<string, string>();
  const byPrincipal = new Map<string, string>();
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i]!;
    if (e.kind !== "vote") continue;
    const p = e.participant;
    const a = e.voter_verification!.principal;
    if (!byParticipant.has(p)) byParticipant.set(p, a);
    if (!byPrincipal.has(a)) byPrincipal.set(a, p);
    if (byParticipant.get(p) !== a || byPrincipal.get(a) !== p)
      return selectionResult("selection_principal_not_one_to_one", { at: i });
  }
  return selectionResult("verified", { winner_proposal_id: d.winner_proposal_id, votes_linked: linked });
}

/** The `ext` key a Seam commitment self-attestation carries its statement under (RFC-AITP-0005). */
export const COMMITMENT_EXT_KEY = "com.zer07labs.seam";
/** The only grant a commitment self-attestation TCT may carry. */
export const ATTESTATION_GRANT = "aitp.attestation";

/** True when any JSON object in `text` repeats a key. `JSON.parse` silently keeps the LAST duplicate,
 * so two parsers can read two different statements from one signed payload; this scan is what lets
 * {@link verifyTct} refuse such a payload, as Python's `object_pairs_hook` does. Keys are compared after
 * unescaping (`"a"` and `"a"` are the same key). Assumes `text` is valid JSON — the caller parses
 * it with `JSON.parse` as well, which refuses anything malformed. */
function jsonHasDuplicateKey(text: string): boolean {
  // One entry per open container: the keys seen so far for an object, `null` for an array.
  const stack: (Set<string> | null)[] = [];
  let expectKey = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      if (j >= text.length) throw new SyntaxError("unterminated JSON string");
      const top = stack[stack.length - 1];
      if (expectKey && top) {
        const key = JSON.parse(text.slice(i, j + 1)) as string;
        if (top.has(key)) return true;
        top.add(key);
        expectKey = false;
      }
      i = j;
    } else if (ch === "{") {
      stack.push(new Set());
      expectKey = true;
    } else if (ch === "[") {
      stack.push(null);
      expectKey = false;
    } else if (ch === "}" || ch === "]") {
      stack.pop();
      expectKey = false;
    } else if (ch === ",") {
      expectKey = !!stack[stack.length - 1];
    } else if (ch === ":") {
      expectKey = false;
    }
  }
  return false;
}

/** `JSON.parse` that refuses a duplicate object key anywhere in the document. */
function parseJsonNoDuplicates(text: string): unknown {
  const value: unknown = JSON.parse(text);
  if (jsonHasDuplicateKey(text)) throw new SyntaxError("duplicate JSON key");
  return value;
}

function isJsonObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** The TCT `ext` member that carries the seal-key certificate (seam-runtime #2031, deep-cleanup S-4),
 * beside the commitment statement under {@link COMMITMENT_EXT_KEY}. */
export const SEAL_KEY_CERT_EXT_KEY = "com.zer07labs.seam.seal-key-cert";
/** The seal-key certificate's domain tag, its first frame. */
export const SEAL_KEY_CERT_DOMAIN = "seam.seal-key-cert.v1";
/** The widest certificate window a verifier accepts, `not_after - not_before` in ms: one hour plus the
 * runtime's 30 s backdate skew. A wider certificate does not parse. */
export const SEAL_KEY_MAX_WINDOW_MS = 3_630_000n;
/** The longest issuer AID a certificate carries (the tagged Ed25519 form). */
const SEAL_KEY_ISSUER_AID_MAX = 62;
const I64_MAX = 9223372036854775807n;

/** A parsed seal-key certificate. */
export interface SealKeyCert {
  sealPk: Uint8Array;
  notBeforeMs: bigint;
  notAfterMs: bigint;
  issuerAid: string;
}

/** Strict unpadded base64url (the runtime's `base64url::decode_strict`): the URL-safe alphabet only, no
 * `=`, no impossible length, and canonical trailing bits (the decoded bytes re-encode to the input).
 * `Buffer.from(s, "base64url")` alone skips junk characters silently, so it is never trusted alone. */
function b64urlDecodeStrict(s: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new Error("not strict base64url");
  const b = b64urlDecode(s);
  if (b64urlNoPad(b) !== s) throw new Error("non-canonical base64url");
  return b;
}

/** The runtime's chain framing read: `u32le(len) ‖ bytes`, advancing `pos`; throws on a short read. */
function readFramed(b: Uint8Array, pos: { at: number }): Uint8Array {
  if (pos.at + 4 > b.length) throw new Error("short frame length");
  const n = new DataView(b.buffer, b.byteOffset + pos.at, 4).getUint32(0, true);
  pos.at += 4;
  if (pos.at + n > b.length) throw new Error("short frame body");
  const out = b.subarray(pos.at, pos.at + n);
  pos.at += n;
  return out;
}

/** Parse a seal-key certificate (seam-runtime `parse_seal_key_cert`):
 * `framed("seam.seal-key-cert.v1") ‖ framed(seal_pk[32]) ‖ le64(not_before_ms) ‖ le64(not_after_ms) ‖
 * framed(issuer_aid)`. Refuses (`null`) a wrong tag, a key that is not 32 bytes, trailing bytes, an
 * inverted window, a time beyond `i64::MAX` ms, a window wider than {@link SEAL_KEY_MAX_WINDOW_MS}, and an
 * issuer AID that is longer than 62 bytes or not UTF-8. Never throws. */
export function parseSealKeyCert(bytes: Uint8Array): SealKeyCert | null {
  try {
    const pos = { at: 0 };
    const tag = readFramed(bytes, pos);
    if (Buffer.from(tag).toString("latin1") !== SEAL_KEY_CERT_DOMAIN || tag.length !== SEAL_KEY_CERT_DOMAIN.length)
      return null;
    const sealPk = readFramed(bytes, pos);
    if (sealPk.length !== 32) return null;
    if (pos.at + 16 > bytes.length) return null;
    const dv = new DataView(bytes.buffer, bytes.byteOffset + pos.at, 16);
    const notBeforeMs = dv.getBigUint64(0, true);
    const notAfterMs = dv.getBigUint64(8, true);
    pos.at += 16;
    const aid = readFramed(bytes, pos);
    if (pos.at !== bytes.length || aid.length > SEAL_KEY_ISSUER_AID_MAX) return null;
    if (!(notBeforeMs <= notAfterMs && notAfterMs <= I64_MAX && notAfterMs - notBeforeMs <= SEAL_KEY_MAX_WINDOW_MS))
      return null;
    const issuerAid = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(aid);
    return { sealPk: new Uint8Array(sealPk), notBeforeMs, notAfterMs, issuerAid };
  } catch {
    return null;
  }
}

/** The 32-byte encodings that decode to an Ed25519 point of small order (canonical and non-canonical,
 * both sign bits) — libsodium's blocklist with the sign bit expanded. Refusing them for the key and for a
 * signature's `R` is what ed25519-dalek's `verify_strict` adds over RFC 8032 verification (the runtime
 * verifies the seal-key certificate with `verify_strict`); noble's `zip215: false` already refuses a
 * non-canonical `S` and a non-canonical encoding. */
const SMALL_ORDER_ENCODINGS = new Set([
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0000000000000000000000000000000000000000000000000000000000000080",
  "0100000000000000000000000000000000000000000000000000000000000000",
  "0100000000000000000000000000000000000000000000000000000000000080",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
  "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
]);

/** Ed25519 verification with ed25519-dalek `verify_strict` semantics: a 64-byte signature, RFC 8032
 * strictness (`zip215: false`), and neither the key nor `R` of small order. Never throws. */
function ed25519VerifyStrict(sig: Uint8Array, msg: Uint8Array, pk: Uint8Array): boolean {
  try {
    if (sig.length !== 64 || pk.length !== 32) return false;
    const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
    if (SMALL_ORDER_ENCODINGS.has(hex(pk)) || SMALL_ORDER_ENCODINGS.has(hex(sig.subarray(0, 32)))) return false;
    return ed25519.verify(sig, msg, pk, { zip215: false });
  } catch {
    return false;
  }
}

/** Verify a seal-key certificate under the **pinned** issuer AID (seam-runtime `verify_seal_key_cert`): it
 * must parse ({@link parseSealKeyCert}), name exactly `pinnedIssuerAid`, and carry the issuer's strict
 * Ed25519 signature over `sha256(cert)`. The pin compare is load-bearing: without it a forger certifies
 * their own key under their own AID. `null` on any failure; never throws. */
export function verifySealKeyCert(pinnedIssuerAid: string, cert: Uint8Array, sig: Uint8Array): SealKeyCert | null {
  try {
    const fields = parseSealKeyCert(cert);
    if (fields === null || fields.issuerAid !== pinnedIssuerAid) return null;
    if (!ed25519VerifyStrict(sig, sha256(cert), aidToPubkey(pinnedIssuerAid))) return null;
    return fields;
  } catch {
    return null;
  }
}

/** The seal key's AID — the commitment TCT's `iss == sub == aud`: the untagged `aid:pubkey:<b64url>`. */
export function sealAid(sealPk: Uint8Array): string {
  return "aid:pubkey:" + b64urlNoPad(sealPk);
}

/** RFC 7638 thumbprint of an Ed25519 key, `{"crv":"Ed25519","kty":"OKP","x":…}` — the AITP `cnf.jkt`. */
function ed25519Jkt(pk: Uint8Array): string {
  return b64urlNoPad(sha256(enc.encode(`{"crv":"Ed25519","kty":"OKP","x":"${b64urlNoPad(pk)}"}`)));
}

/** The `{cert, sig}` member, exactly those two string members, both strict base64url; else throws. */
function sealKeyCertMember(v: unknown): { cert: Uint8Array; sig: Uint8Array } {
  if (!isJsonObject(v)) throw new Error("seal-key-cert member is not an object");
  const keys = Object.keys(v);
  if (keys.length !== 2 || typeof v.cert !== "string" || typeof v.sig !== "string")
    throw new Error("seal-key-cert member is not exactly {cert, sig}");
  return { cert: b64urlDecodeStrict(v.cert), sig: b64urlDecodeStrict(v.sig) };
}

/** `0 ≤ sealedAtMs ≤ i64::MAX` and `iat == floor(sealedAtMs / 1000)` — the S-4 evidence-grade rule. */
function iatIsSealSecond(iat: bigint, sealedAtMs: bigint | number): boolean {
  let ms: bigint;
  if (typeof sealedAtMs === "bigint") ms = sealedAtMs;
  else if (typeof sealedAtMs === "number" && Number.isSafeInteger(sealedAtMs)) ms = BigInt(sealedAtMs);
  else return false;
  if (ms < 0n || ms > I64_MAX) return false;
  return iat === ms / 1000n; // bigint division truncates; ms ≥ 0, so this is floor
}

/** Independently verify a sealed commitment's rooted TCT — zero server trust, stock crypto only.
 *
 * **Seal-key shape (seam-runtime #2031, deep-cleanup S-4, runtime 0.123.0+).** The TCT is an RFC-AITP-0005
 * self-attestation by a short-lived **seal key** that the pinned issuer certifies; the issuer signs only the
 * certificate. `ext` carries the certificate as a second member,
 * `"com.zer07labs.seam.seal-key-cert": {"cert", "sig"}`. Verification, each step fail-closed:
 * (1) read that member (exactly `{cert, sig}`, both strict base64url); (2) verify the certificate under the
 * pinned `issuerAid`, which it must name ({@link verifySealKeyCert}: parse rules, the 1 h + 30 s window cap,
 * strict Ed25519 over `sha256(cert)`); (3) verify the JWS under the certified seal key, with
 * `iss == sub == aud ==` the seal AID ({@link sealAid}) and `cnf.jkt` its thumbprint, the verified member
 * equal to the one read; (4) require `not_before_ms ≤ iat·1000 ≤ not_after_ms`, no grace. No backward
 * compatibility: a TCT signed directly by the issuer (every token before runtime 0.123.0) verifies `false`.
 * This proves a certified key signed the statement claiming an `iat` in its window; it does not prove
 * when the token was made (evidence-grade binding to the chained `sealed_at` is the bundle verifier's).
 *
 * Then: `typ`, `exp`, that `grants` is exactly
 * `["aitp.attestation"]`, and that `ext` is exactly
 * `{"com.zer07labs.seam": <statement>, "com.zer07labs.seam.seal-key-cert": …}`, whose exact member set selects v5 or v6 ({@link selectCommitmentVersion}),
 * and whose digest is that one version's digest ({@link commitmentDigestUnder}) of this exact commitment — its decided content, its committer and its
 * sealed explanation. A duplicate JSON key anywhere in the header or payload, a statement carried in
 * `grants` (the retired v2 shape), or an extra grant verifies `false`. Explanation entries that disagree
 * with the published digest, an unknown kind, or a non-canonical confidence verify `false`. When the
 * commitment carries a `selection` block, the winner is recomputed from the sealed entries
 * ({@link verifySelection}): a block without `explanation` entries, or any selection result other than
 * `verified`, verifies `false`. This never throws.
 *
 * **Evidence grade needs `opts.sealedAtMs`.** `iat` is self-asserted, so without it this proves a certified
 * seal key signed the statement claiming an `iat` in its window, not when: a leaked seal key can backdate a
 * token anywhere in that window. With `sealedAtMs` — the `sealed_at` of the record's **chained**
 * `DECISION_SEALED` link (record-digest bound; e.g. a streamed event `verifyStreamedRecordDigest` accepted,
 * for this decision), never a value from the token and never the served `DecisionRecordView.sealedAt` — the
 * token additionally must have `iat == floor(sealedAtMs / 1000)`, and a `sealedAtMs` that is not an integer
 * in `[0, 2^63 - 1]` verifies `false` (a `number` must also be a safe integer; pass the generated `bigint`).
 *
 * **Evidence grade also needs `opts.decisionId`** (seam-runtime 0.127.0 P4, `seam-commitment-digest.v6.md`
 * §Seal key step 7): the `decision_id` of that same chained link, never `Commitment.id`. The token's `jti`
 * must then equal {@link tctJti}`(decisionId, sealedAtMs)` exactly, which refuses a genuine seal replayed
 * onto another record, or with its seal time shifted inside its second (same `iat`). The two travel
 * together: one without the other verifies `false` rather than silently checking half the rule. Same rule
 * as seam-verify `verify_tct_sealed_at` and the runtime's `check_commitment_sealed_for`; pinned by
 * `conformance/tct_sealed_at_vector.json`. */
export function verifyTct(
  issuerAid: string,
  tctJws: string,
  commitment: Commitment,
  nowS?: number,
  opts?: {
    decision?: readonly [tenant: string, sessionId: string];
    sealedAtMs?: bigint | number;
    decisionId?: string;
  },
): boolean {
  // Any malformed/forged input must fail closed (return false), never throw.
  try {
    const parts = tctJws.split(".");
    if (parts.length !== 3) return false;
    const [h, p, s] = parts;
    const header = parseJsonNoDuplicates(Buffer.from(h, "base64url").toString());
    const payload = parseJsonNoDuplicates(Buffer.from(p, "base64url").toString());
    if (!isJsonObject(header) || !isJsonObject(payload)) return false;
    // S-4 (1) + (2): the seal-key certificate, read from the not-yet-verified payload (the signer is
    // only known once the certificate names it), verified under the PINNED issuer it must name.
    const peekedExt = payload.ext;
    if (!isJsonObject(peekedExt)) return false;
    const peeked = peekedExt[SEAL_KEY_CERT_EXT_KEY];
    const member = sealKeyCertMember(peeked);
    const cert = verifySealKeyCert(issuerAid, member.cert, member.sig);
    if (cert === null) return false;
    const sealKeyAid = sealAid(cert.sealPk);
    // (3) the token is a self-attestation by the certified seal key.
    // zip215:false → RFC 8032 strictness, matching the Python/Rust verifiers (no non-canonical sigs).
    if (!ed25519.verify(b64urlDecode(s), enc.encode(`${h}.${p}`), cert.sealPk, { zip215: false })) return false;
    if (header.alg !== "EdDSA" || header.typ !== "aitp-tct+jwt") return false;
    if (!(payload.iss === payload.sub && payload.sub === payload.aud && payload.aud === sealKeyAid))
      return false;
    const cnf = payload.cnf;
    if (!isJsonObject(cnf) || cnf.jkt !== ed25519Jkt(cert.sealPk)) return false;
    // The verified ext must carry the same certificate member that was read (one parse here, so this
    // holds by construction; kept explicit for parity with the runtime's two-parse check).
    if (!isJsonObject(payload.ext) || JSON.stringify(payload.ext[SEAL_KEY_CERT_EXT_KEY]) !== JSON.stringify(peeked))
      return false;
    // (4) `iat` is a JSON integer and `not_before_ms ≤ iat·1000 ≤ not_after_ms`, no grace. A JS number is
    // exact only within ±2^53, so an `iat` beyond `Number.MAX_SAFE_INTEGER` (≈ year 285 million) is
    // refused rather than rounded; the runtime's i64 bound is wider, and no real token gets near either.
    const iat = payload.iat;
    if (typeof iat !== "number" || !Number.isSafeInteger(iat)) return false;
    const t = BigInt(iat) * 1000n;
    if (t > I64_MAX || t < -I64_MAX - 1n) return false;
    if (!(cert.notBeforeMs <= t && t <= cert.notAfterMs)) return false;
    // Evidence grade (S-4 + P4): iat is the chained seal second and jti names the chained record. The
    // two inputs travel together; one without the other is a caller error, refused closed.
    if ((opts?.sealedAtMs === undefined) !== (opts?.decisionId === undefined)) return false;
    if (opts?.sealedAtMs !== undefined) {
      if (!iatIsSealSecond(BigInt(iat), opts.sealedAtMs)) return false;
      if (typeof opts.decisionId !== "string") return false;
      if (payload.jti !== tctJti(opts.decisionId, opts.sealedAtMs)) return false;
    }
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
    if (typeof exp !== "number" || !Number.isFinite(exp)) return false;
    // Bounded to int64 because the normative rule is: Go's `int64(exp)` is implementation-defined
    // when the value does not fit, and `exp: 1e300` verified on arm64 (saturating to MaxInt64) while
    // amd64 refused the identical token. JavaScript has no such hazard — `Math.trunc` is total — so
    // this bound buys TypeScript nothing alone. It is here so all five SDKs answer the same thing.
    // 2^63 is exactly representable as a double, so the comparison is exact.
    if (exp >= 9223372036854775808 || exp < -9223372036854775808) return false;
    if (now >= Math.trunc(exp)) return false; // RFC 7519: reject at/after expiry
    const grants = payload.grants;
    if (!Array.isArray(grants) || grants.length !== 1 || grants[0] !== ATTESTATION_GRANT) return false;
    const ext = payload.ext;
    if (!isJsonObject(ext)) return false;
    // Exactly the statement and the certificate member: no other namespace (this verifier's older,
    // stricter rule, kept under S-4).
    const extKeys = Object.keys(ext);
    if (extKeys.length !== 2 || !(COMMITMENT_EXT_KEY in ext) || !(SEAL_KEY_CERT_EXT_KEY in ext)) return false;
    const stmt = ext[COMMITMENT_EXT_KEY];
    if (!isJsonObject(stmt)) return false;
    // Flows W2 (A18): the exact member set selects ONE version (v6 spec §Verifiers: choosing v5 or v6).
    // A refusal throws, so it fails closed. The digest is recomputed under that version only, never both
    const version = selectFromStatementObject(stmt);
    // and never as a fallback. A v5 statement over a commitment without `trailers` verifies as before.
    // #1687: with the entries given, every sealed voter record is re-checked (verifyCommitmentVoters).
    const entries = commitment.explanation;
    if (entries !== undefined && entries !== null && !verifyCommitmentVoters(entries, issuerAid, opts?.decision))
      return false;
    // Exact string compare: the runtime emits lowercase hex, and an uppercase spelling is a different
    // statement, not a normalization opportunity.
    if (stmt.commitment_digest !== tctCommitmentDigest(version, commitment)) return false;
    // Option selection (runtime 0.90.0, selection-rule.v1 §5 steps 4, 6-9). No block means "not a
    // selection decision" and nothing more. A block without the entries cannot be checked, so it fails
    // closed rather than passing as if the winner had been recomputed.
    const blk = commitment.selection;
    if (blk !== undefined && blk !== null) {
      if (entries === undefined || entries === null) return false;
      return verifySelection(blk, entries, commitment.action).ok;
    }
    return true;
  } catch {
    return false;
  }
}

// ── RFC 8785 (JCS) canonicalization + the Authorize call binding ─────────────────────────────────────
// `toolInputDigest` is what `callSig` signs and what the advisory audit row records — a one-way door
// pinned by the runtime's cross-language vector (`conformance/authorize_jcs_digest_vector.json`), which
// must match the Python SDK byte-for-byte. There is deliberately NO bless mode: a mismatch is a
// CONTRACT BREAK, not a prompt to regenerate.
//
// ES6 is JCS's native habitat: `String(number)` IS the required Number::toString rendering, default
// string sort IS UTF-16 code-unit order, and `JSON.stringify` of a *string* IS the minimal escaping.

const MAX_SAFE = 9007199254740992n; // 2^53 — inside this range a bigint's own decimal form IS its JCS rendering

/** Render a bigint the way JCS renders it, or refuse it — never silently a different number.
 *
 * JCS numbers are IEEE doubles, so the only integers that can appear in canonical output are the
 * ones ES6 `Number::toString` prints as themselves. That is the predicate, stated literally.
 *
 * The obvious alternative — "is it exactly representable as a double" — is wrong, and wrong in the
 * direction that signs a digest over a value nobody supplied: `2n ** 60n` IS exactly representable,
 * and `String(Number(2n ** 60n))` is `"1152921504606847000"`, not `"1152921504606846976"`. The two
 * answers diverge from about 2^55.
 *
 * Returning `rendered` rather than `text` is defence in depth, not load-bearing, and it is worth
 * being precise about which: the guard above already requires the two to be equal, so on every
 * accepted value they are provably the same string. It is written this way so that if the guard is
 * ever weakened, what escapes is still the ES6 rendering — matching Python — rather than the bigint's
 * own decimal form. Byte-identity with Python is what actually holds the line, pinned by
 * `conformance/authorize_jcs_int_extended.json`.
 */
function jcsBigInt(v: bigint): string {
  const text = v.toString();
  if (v <= MAX_SAFE && v >= -MAX_SAFE) return text;
  const asNumber = Number(v);
  if (!Number.isFinite(asNumber))
    throw new Error(`integer ${text} is too large to represent as an IEEE double, so JCS cannot render it`);
  const rendered = String(asNumber);
  if (rendered !== text)
    throw new Error(
      `integer ${text} is not JCS-renderable as itself: canonicalizing it would emit ${rendered}, a different value. ` +
        `JSON numbers are IEEE doubles; this integer is not one a double prints back unchanged, so digesting it ` +
        `would sign a value nobody supplied.`,
    );
  return rendered;
}

/** Is this a plain data object — the thing Python's `isinstance(v, dict)` accepts and nothing else?
 *
 * `typeof v === "object"` is true of `Date`, `Map`, `Set`, `RegExp`, typed arrays, boxed primitives
 * and every class instance, and JCS walked all of them with `Object.keys`. What came out was
 * whatever their own enumerable properties happened to be, which is not what any of them mean —
 * measured, before this guard:
 *
 *     jcsCanonicalize(new Date(0))            -> {}
 *     jcsCanonicalize(new Map([["a", 1]]))    -> {}
 *     jcsCanonicalize(new Set([1, 2]))        -> {}
 *     jcsCanonicalize(new Number(5))          -> {}
 *     jcsCanonicalize(new Uint8Array([1, 2])) -> {"0":1,"1":2}
 *     jcsCanonicalize(new String("x"))        -> {"0":"x"}
 *     jcsCanonicalize(new (class { x = 1 })()) -> {"x":1}
 *
 * The last three matter for being different: they did NOT collapse to `{}`, they serialized their
 * indices or their fields. So "none of these keep state in own enumerable properties" is a
 * generalization the examples themselves refute, and refusing a class instance is a real narrowing
 * of something that worked — not the removal of a meaningless digest. It is refused anyway, because
 * Python refuses the same input and agreement about what has a digest is the property being bought.
 *
 * Which means `{ deadline: new Date("2026-01-01") }` and `{ deadline: new Date("2030-01-01") }` had
 * the SAME `tool_input_digest`, and `call_sig` signed it. That is digest aliasing on an input a
 * TypeScript caller produces without thinking about it — a `Date` in a request object — and it is
 * the same defect class as the u64 wrap and the surrogate key, in the third place the rule lives.
 * Python raises `TypeError: datetime is not JSON-serializable` on the identical input.
 *
 * The test is deliberately a RULE and not a denylist of `Date | Map | Set | ...`: an enumeration is
 * only ever correct until someone passes the exotic type it forgot, and "silently digests an object
 * with none of its contents" is not a failure mode worth leaving one more hole in. An object
 * qualifies iff its prototype is a ROOT — `null`, or something whose own prototype is `null`. A
 * plain `{}` and `Object.create(null)` pass; `Date`, `Map`, `Set`, `Uint8Array`, `new Number(5)` and
 * class instances all sit one link further down the chain and do not.
 *
 * Testing the chain's DEPTH rather than `proto === Object.prototype` is what keeps this correct
 * across realms: an object from a `vm` context or another frame has a different `Object.prototype`,
 * and an identity check would refuse a perfectly ordinary data bag. Its prototype's prototype is
 * still `null`. */
function isPlainObject(v: object): boolean {
  const proto: unknown = Object.getPrototypeOf(v);
  return proto === null || Object.getPrototypeOf(proto as object) === null;
}

/** Name the type that was refused and the one-liner that converts it — an error reading only "not
 * serializable" leaves the caller hunting for which field of a nested request object was the
 * problem, which is the whole reason they reached for a digest library instead of writing one. */
function notPlainObjectMessage(v: object): string {
  const tag = Object.prototype.toString.call(v).slice(8, -1);
  // `||`, not `??`: an anonymous class (`new (class { x = 1 })()`) has `constructor.name === ""` —
  // present, and useless. That produced a message opening " is not JSON-serializable".
  const ctor = (v.constructor as { name?: string } | undefined)?.name || "";
  // A class instance's tag IS "Object", so the tag alone would render the self-contradicting
  // "Object is not JSON-serializable: JCS canonicalizes plain objects". Name what it actually is.
  const [what, fix] =
    tag === "Object"
      ? [
          // `Object.create({ a: 1 })` has a non-root prototype and a `constructor` of `Object`, so
          // naming the constructor produced "an instance of Object is not JSON-serializable: JCS
          // canonicalizes plain objects" — the self-contradiction this branch exists to avoid,
          // one prototype link further out than the case it was written for.
          ctor && ctor !== "Object" ? `an instance of ${ctor}` : "an object with a non-root prototype",
          "spread it: `{ ...value }`",
        ]
      : [
          `a ${ctor || tag}`,
          {
            Date: "pass `date.toISOString()`",
            Map: "pass `Object.fromEntries(map)`",
            Set: "pass `[...set]`",
            RegExp: "pass `regexp.source`",
          }[tag] ?? "convert it to plain JSON data first",
        ];
  return (
    `${what} is not JSON-serializable: JCS canonicalizes plain objects, arrays, strings, numbers, ` +
    `booleans and null, and nothing else. Canonicalizing this would emit only its own enumerable ` +
    `properties — for most such types, none at all — so the digest would not bind its contents. ` +
    `To digest it, ${fix}.`
  );
}

function jcsWrite(v: unknown): string {
  if (v === null) return "null";
  switch (typeof v) {
    case "boolean":
      return v ? "true" : "false";
    case "number":
      if (!Number.isFinite(v)) throw new Error("NaN and Infinity cannot be canonicalized (RFC 8785)");
      return v === 0 ? "0" : String(v); // String(-0) is "0", matching ES6 ToString
    case "bigint":
      return jcsBigInt(v);
    case "string":
      // A lone surrogate cannot encode to UTF-8; Python raises on it (UnicodeEncodeError) and the
      // Rust runtime cannot represent it — silently emitting `\udXXX` here would let TS digest a
      // string no other implementation can, a cross-language divergence in a signed digest.
      if (hasLoneSurrogate(v))
        throw new Error("lone surrogate in string cannot be canonicalized (not valid Unicode)");
      return JSON.stringify(v);
  }
  if (Array.isArray(v)) return "[" + v.map(jcsWrite).join(",") + "]";
  if (typeof v === "object") {
    if (!isPlainObject(v)) throw new TypeError(notPlainObjectMessage(v));
    const o = v as Record<string, unknown>;
    // Default Array.prototype.sort() compares UTF-16 code units — exactly RFC 8785 §3.2.3.
    const keys = Object.keys(o).sort();
    return (
      "{" +
      keys
        .map((k) => {
          // The same refusal as the string case above, in the position it was missing from. A key is
          // as much a part of the canonical bytes as a value: `{"\ud800": 1}` canonicalized here
          // while Python raised `UnicodeEncodeError` on the identical input, so TS could digest an
          // object no other implementation can represent — in a value whose entire purpose is to be
          // identical everywhere. Checked before `JSON.stringify`, which emits the `\udXXX` escape
          // quite happily.
          if (hasLoneSurrogate(k))
            throw new Error(
              `lone surrogate in object key ${JSON.stringify(k)} cannot be canonicalized ` +
                `(not valid Unicode)`,
            );
          return JSON.stringify(k) + ":" + jcsWrite(o[k]);
        })
        .join(",") +
      "}"
    );
  }
  throw new TypeError(`${typeof v} is not JSON-serializable`);
}

/** RFC 8785 (JCS) canonical JSON bytes — sorted keys (UTF-16 code-unit order), ES6 number rendering,
 * minimal string escaping, UTF-8 encoded, no whitespace. */
export function jcsCanonicalize(obj: unknown): Uint8Array {
  return enc.encode(jcsWrite(obj));
}

/** `"sha256:<hex>"` over already-canonical JCS bytes (from {@link jcsCanonicalize}). */
export function toolInputDigest(canonical: Uint8Array): string {
  return "sha256:" + Buffer.from(sha256(canonical)).toString("hex");
}

// ── The per-request credential (`seam-request-call-v1`, #508) ──────────────────────────────────────
// A DIFFERENT domain tag from `seam-authorize-call-v4` (below), deliberately, so a captured Authorize
// callSig is never spendable as a request credential and vice versa. See `plans/archive/request-credential.md`
// for the full contract; pinned by `conformance/request_sig_payload_vector.json`, generated from the
// runtime's Rust reference.
export const REQUEST_SIG_CONTEXT = "seam-request-call-v1";

/** The exact bytes `requestSig` signs — `frame(context) || frame(ticket) || frame(rpcFullName) ||
 * frame(resourceId) || frame(bodyDigest)`, where `frame(x) = u32le(len(x)) || x`. Lengths are BYTE
 * counts, not character counts.
 *
 * `rpcFullName` is the gRPC full method path on BOTH transports (e.g.
 * `"/seam.api.v1.SeamCoordination/GetDecision"`), never the HTTP route pattern — that is what makes
 * one credential valid over either plane for a bodyless verb. For a bodyless read, `resourceId` is
 * the verb's id argument and `bodyDigest` is the empty string. For a bodied verb over gRPC,
 * `resourceId` is the empty string (the id lives inside the message) and `bodyDigest` covers the
 * whole DECODED request message, without the 5-byte gRPC length-prefixed-message header — see
 * {@link toolInputDigest} for the `"sha256:<hex>"` formatting.
 *
 * This function pins the FRAMING only, not the digest computation — see
 * `conformance/request_sig_payload_vector.json`'s `body_input_hex` cases, which separately pin that
 * a digest taken after parse-and-re-encode diverges from one taken over the exact wire bytes. */
export function requestSigPayload(
  ticket: Uint8Array,
  rpcFullName: string,
  resourceId: string,
  bodyDigest: string,
): Uint8Array {
  const parts = [
    enc.encode(REQUEST_SIG_CONTEXT),
    ticket,
    enc.encode(rpcFullName),
    enc.encode(resourceId),
    enc.encode(bodyDigest),
  ];
  const out = new Uint8Array(parts.reduce((n, p) => n + 4 + p.length, 0));
  const view = new DataView(out.buffer);
  let off = 0;
  for (const p of parts) {
    view.setUint32(off, p.length, true); // little-endian
    out.set(p, off + 4);
    off += 4 + p.length;
  }
  return out;
}

/** The per-request credential a caller sends as `x-seam-ticket-bin` + `x-seam-call-sig-bin` (gRPC)
 * or `x-seam-ticket` + `x-seam-call-sig` (base64, HTTP) alongside a request, to prove identity in
 * band on a deployment that strips `x-seam-subject` at its edge (`SEAM_SUBJECT_HEADERS=deny`, #710):
 * Ed25519 by the agent key over {@link requestSigPayload}.
 *
 * Binding `rpcFullName` stops a captured signature for one verb being re-pointed at a more
 * privileged one over the same ticket and resource id (e.g. `GetDecision` → the decrypted
 * `GetCommitmentProof`). Binding `resourceId`/`bodyDigest` stops it being re-pointed at a different
 * resource or request body. Binding the ticket bytes stops replay against a later one. */
export function requestSig(
  agentSeed: Uint8Array,
  ticket: Uint8Array,
  rpcFullName: string,
  resourceId: string,
  bodyDigest: string,
): Uint8Array {
  return ed25519.sign(
    requestSigPayload(ticket, rpcFullName, resourceId, bodyDigest),
    agentSeed,
  );
}

// ── A14 authenticity framing (seam-event.v1) ─────────────────────────────────────────────────────────
// frame(x) = u32le(len) || x ; opt(x) = 0x00 if null else 0x01 || frame(x). Transcribed from
// `seam-event.v1.md`. NOTE the u32 LITTLE-endian length prefix here — distinct from `lenPrefix` above
// (8-byte big-endian, the commitment-digest framing). These let a client verify a chain-head attestation
// or recompute a v4 record digest in-language, from the published spec alone.

function frameLE(b: Uint8Array): Uint8Array {
  const len = new Uint8Array(4);
  new DataView(len.buffer).setUint32(0, b.length, true); // little-endian
  return concat(len, b);
}

function optLE(s: string | null | undefined): Uint8Array {
  if (s === null || s === undefined) return new Uint8Array([0]);
  return concat(new Uint8Array([1]), frameLE(enc.encode(s)));
}

// `name` is the caller's slot, so a refusal says which field was out of range rather than leaving the
// caller to guess which of five integer slots in a preimage it was. See `uintSlot` for why the check
// is here at all: without it `setBigUint64`/`setUint32` wrap silently, and two distinct inputs reach
// one digest — the one thing a digest exists to prevent.
function u64le(name: string, n: number | bigint): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, uintSlot(name, n, 64), true);
  return out;
}
function u32le(name: string, n: number | bigint): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, Number(uintSlot(name, n, 32)), true);
  return out;
}

// ── v4 record digest (P7) ────────────────────────────────────────────────────────────────────────

/** The four v4 sub-digests (tags 11/12/13/15) are fixed-width by the spec. A wrong-length value is
 * refused rather than framed, because framing one would produce a garbage digest that a caller reports
 * as a *rewrite* — mislabelling "this field is malformed" as "someone altered the record". */
const SUB_DIGEST_LEN = 32;

/**
 * A v4 record is missing a field the formula requires (wire tag 11, 12, 14, 15, 16 or 17), or carries
 * a malformed sub-digest.
 *
 * **This is deliberately not a digest mismatch, and must never be reported as one.** The spec
 * (`seam-event.v1.md`, "Strip semantics for tags 11-17") makes those six fields mandatory on every
 * payload and requires a consumer to *refuse* — never to substitute an empty value; there is no older
 * formula to fall back to. Absent-when-required is a strip attack, and an operator has to be able to
 * tell "someone removed a field" from "someone rewrote one", because the two have different responses.
 *
 * Throwing is what makes that distinction structural rather than advisory: a mismatch is an unequal
 * return value, a strip is a thrown error, and no caller can conflate them by accident.
 *
 * Lives here rather than in `errors.ts` for the same reason the Python twin lives in `crypto.py`:
 * this module deliberately imports nothing but the two noble primitives, so a caller can verify a
 * record digest without pulling in `@connectrpc/connect` or the generated protobuf surface. It is
 * still re-exported from the package root via `export *`.
 */
export class RecordDigestStripError extends Error {
  override readonly name: string = "RecordDigestStripError";
  constructor(
    message: string,
    /** The spec's field name, e.g. `context_digest`. */
    readonly field: string,
    /** The `DecisionSealed` wire tag the field occupies — 11 through 17. */
    readonly wireTag: number,
  ) {
    super(message);
  }
}

/** `opt` over raw bytes. Same presence byte as `optLE`, which takes a `string`. */
function optBytesLE(b: Uint8Array | null | undefined): Uint8Array {
  if (b === null || b === undefined) return new Uint8Array([0]);
  return concat(new Uint8Array([1]), frameLE(b));
}

// The %TypedArray%.prototype accessors, captured once. These read INTERNAL SLOTS, so they cannot be
// shadowed by an own property on the instance — which is the whole reason they are used below instead
// of the obvious `value.length` / `value.byteLength`.
const TA_PROTO = Object.getPrototypeOf(Uint8Array.prototype) as object;
const taGet = (name: string) =>
  Object.getOwnPropertyDescriptor(TA_PROTO, name)!.get! as (this: unknown) => never;
const taLength = taGet("length");
const taByteLength = taGet("byteLength");
const taByteOffset = taGet("byteOffset");
const taBuffer = taGet("buffer");

/** Bytes, in the sense the framing needs: a one-byte-per-element view over an `ArrayBuffer`,
 * measured by what it actually holds.
 *
 * **Everything here is read through internal slots, never through properties on the instance.** A
 * real `Uint8Array` can have its `length` shadowed —
 * `Object.defineProperty(new Uint8Array(0), "length", { value: 32 })`, or a subclass with a `length`
 * getter — and the two readers downstream then disagree: `frameLE` writes a length prefix of 32 from
 * the shadowed property, while `concat`'s `set` copies the internal `[[ArrayLength]]` of 0. The
 * result is 32 zero bytes under a prefix that says 32 — byte-identical to a legitimate all-zeros
 * digest. That is the same alias this module refuses everywhere else, arriving through a right-typed
 * object with lying metadata rather than a wrong-typed one, which is why no amount of type-checking
 * would have caught it. Python's twin reaches the same place through `memoryview(...).tobytes()`,
 * which reads the C buffer that no Python method can override — deliberately NOT `bytes(value)`,
 * which honors a `__bytes__` override and would ask the object what it would like to be hashed as.
 *
 * Element size is checked as `byteLength === length` — both internal — rather than
 * `BYTES_PER_ELEMENT`, which is an ordinary property and shadowable like any other. Wide-element
 * views are refused rather than reinterpreted because their backing bytes are in HOST order, so
 * accepting one would make the digest depend on the machine that computed it; every length prefix in
 * this module is explicitly little-endian to prevent exactly that. */
function asBytes(value: unknown): Uint8Array | null {
  if (!ArrayBuffer.isView(value)) return null;
  try {
    const byteLength = taByteLength.call(value) as unknown as number;
    if ((taLength.call(value) as unknown as number) !== byteLength) return null;
    return new Uint8Array(
      taBuffer.call(value) as unknown as ArrayBuffer,
      taByteOffset.call(value) as unknown as number,
      byteLength,
    );
  } catch {
    // Not a TypedArray at all (a `DataView` — the getters reject the receiver), or its buffer has
    // been detached. Either way there are no bytes here to hash.
    return null;
  }
}

/** One of the four v4 sub-digests (wire tags 11/12/13/15), validated as the spec requires: tags 11, 12
 * and 15 are mandatory, tag 13 is genuinely optional, and all four must be exactly 32 bytes when
 * present. `optional` selects which of those two contracts applies.
 *
 * Every refusal here is a `RecordDigestStripError`, whatever the proximate cause — absent, wrong
 * type, wrong length. From the caller's side those are one condition: *this field is not a usable
 * 32-byte digest, so no v4 digest exists*. Splitting them into different error types would push the
 * work of re-joining them onto every caller, for no gain.
 *
 * A mandatory slot read off the wire arrives as an empty array when absent (`length === 0` IS absence
 * on tags 11/12/15), so the empty value is the same strip as `null`, reported as such.
 *
 * The type check is not defensive padding — it is the sharp edge. A 32-CHARACTER STRING has
 * `.length === 32`, so it passes a length-only gate, and `Uint8Array.prototype.set` then coerces each
 * character via ToNumber → NaN → 0. The result is a *well-formed digest over 32 zero bytes*, which
 * collides exactly with a legitimate all-zeros digest: not a mismatch a verifier would catch, but an
 * alias. That is the same class of collision the spec's framing rules exist to prevent. */
function subDigest(
  name: string,
  tag: number,
  value: unknown,
  optional: boolean,
): Uint8Array | null {
  const empty = !optional && asBytes(value)?.length === 0;
  if (value === null || value === undefined || empty) {
    if (optional) return null;
    throw new RecordDigestStripError(
      `a v4 record carries no ${name} (wire tag ${tag}), which the v4 formula requires. This is a ` +
        `STRIP, not a digest mismatch: refuse the record and do not substitute an empty digest.`,
      name,
      tag,
    );
  }
  const bytes = asBytes(value);
  if (bytes === null) {
    throw new RecordDigestStripError(
      `${name} (wire tag ${tag}) is a ${typeof value}, not bytes — malformed. Refused rather than ` +
        `coerced: a non-bytes value of the right length would hash as 32 zero bytes and produce a ` +
        `well-formed digest over a field that was never supplied.`,
      name,
      tag,
    );
  }
  if (bytes.length !== SUB_DIGEST_LEN) {
    throw new RecordDigestStripError(
      `${name} (wire tag ${tag}) is ${bytes.length} bytes, not ${SUB_DIGEST_LEN} — malformed, so no ` +
        `v4 digest can be computed from it. Reported as a refusal rather than hashed, because ` +
        `hashing it would surface a malformed field as though the record had been rewritten.`,
      name,
      tag,
    );
  }
  return bytes;
}

/** A string slot of a digest preimage, validated before it is encoded.
 *
 * Two things `TextEncoder` would otherwise do silently, both of them producing a digest no other
 * Seam implementation can reproduce: encode a non-string (`undefined` → `"undefined"`, `null` →
 * `"null"`, `5` → `"5"`), and substitute U+FFFD for an unpaired surrogate. Python raises on both
 * (`AttributeError`, `UnicodeEncodeError`); Rust cannot represent either. Refusing here is what
 * keeps the three implementations agreeing on which inputs have a digest at all.
 *
 * Was `v3Text`, and guarded only the v3 record digest — so the v2 record digest (since deleted, with
 * v3, by P7) had every one of these holes for as long as it existed. Measured then, on the v2 preimage:
 *
 *     recordDigestV2({… outcome: "\ud800"})  and  recordDigestV2({… outcome: "\ufffd"})
 *       both -> b0bd8fdf…965a56bd        (TextEncoder substitutes U+FFFD: an ALIAS)
 *     recordDigestV2({… decisionId: 5})    -> digested the text "5"
 *     recordDigestV2({… tenant: null})     -> digested the text "null"
 *
 * The argument in this docstring never mentioned v3 — `TextEncoder` does not know which framing it
 * is serving — so the name was the only thing scoping it. Renamed rather than copied, for the same
 * reason `v3Uint` became `uintSlot`: a rule with one copy cannot drift between framings. */
function textSlot(name: string, value: unknown, optional: boolean): string | null {
  if (optional && (value === null || value === undefined)) return null;
  if (typeof value !== "string") {
    throw new TypeError(
      `${name} must be a string${optional ? " (or null/undefined when absent)" : ""}, not ` +
        `${value === null ? "null" : typeof value} — refused rather than coerced, because ` +
        `TextEncoder would encode it as its ToString and produce a digest over text the caller ` +
        `never supplied.`,
    );
  }
  if (hasLoneSurrogate(value)) {
    throw new TypeError(
      `${name} contains a lone surrogate, which is not valid Unicode and has no UTF-8 encoding. ` +
        `Refused rather than encoded as U+FFFD, which would produce a digest no other Seam ` +
        `implementation can reproduce.`,
    );
  }
  return value;
}

/** A mandatory v4 string slot (tags 14/16/17). Empty, `null` or `undefined` is a strip, never data:
 * the spec reads `length === 0` on these tags as absence, and absence is refused. */
function mandatoryText(name: string, tag: number, value: unknown): string {
  if (value === null || value === undefined || value === "") {
    throw new RecordDigestStripError(
      `a v4 record carries no ${name} (wire tag ${tag}), which the v4 formula requires. This is a ` +
        `STRIP, not a digest mismatch: refuse the record.`,
      name,
      tag,
    );
  }
  return textSlot(name, value, false)!;
}

/** A fixed-width unsigned integer slot, range-checked before `DataView` silently wraps it.
 * `setBigUint64`/`setUint32` apply ToBigUint64/ToUint32, so `2n ** 64n + 5n` writes the same eight
 * bytes as `5` — an alias, not an error. A `number` above 2^53 is refused outright: it is already
 * inexact, so the value hashed would be the nearest double rather than the integer the caller meant,
 * and Python (exact ints) would disagree. `bigint` is the way to express those.
 *
 * This was called `v3Uint` and guarded only the v3 record digest. Every one of those arguments is
 * about `DataView` and IEEE doubles, neither of which knows which framing it is serving — so v2 and
 * the chain-head attestation carried the identical aliases, demonstrated byte-for-byte, for as long
 * as they have existed. `u64le`/`u32le` now route through here, which is what makes the reasoning
 * apply where it always did. Renamed rather than duplicated: a rule with only one copy cannot drift
 * between framings, and a name saying "v3" on the function v2 depends on is a lie a reader has to
 * discover for themselves. */
/** The checks on a uint-slot argument that indict the CALLER rather than the value — split out of
 * {@link uintSlot} so `verifyChainHeadAttestation` can ask for them without the rest.
 *
 * The line is drawn at "could this have arrived over the wire?". A string, a boolean, a `null` or a
 * fractional number could not: protobuf decodes a `uint64` into a number or a bigint, always whole.
 * So each of those means the call was built wrong, and each must escape the verifier's blanket catch
 * instead of being reported as a failed attestation.
 *
 * `Number.isSafeInteger` is deliberately NOT here, and the boundary is worth being exact about.
 * `2 ** 60` is a whole number a caller could plausibly hold — it is exactly representable, it is
 * simply past the point where its NEIGHBOURS are — and Python, with exact integers, digests it
 * happily and answers `false` when the signature does not match. Hoisting that check would make
 * TypeScript throw where Python returns `false`: closing one divergence by opening another. It stays
 * inside {@link uintSlot}, where the verifier's catch turns it into the same `false` Python gives.
 *
 * Split rather than copied. Two functions each asserting what a uint slot may hold would be this
 * change's own subject one level up: a rule living in more than one place drifts, and the copies
 * stop agreeing about what a valid input is. */
function requireUintArgument(name: string, value: number | bigint): void {
  if (typeof value !== "number" && typeof value !== "bigint") {
    // `BigInt()` coerces far more than it looks like it does: `BigInt("5")` is `5n`, `BigInt(true)` is
    // `1n`, `BigInt([5])` is `5n`, and `BigInt("")` is `0n`. Each yields a digest that ALIASES the one
    // a legitimate caller produces — and the string case is not exotic: **proto3 JSON renders int64 as
    // a string**, so anyone feeding this from `JSON.parse` of a protobuf-JSON payload lands here on
    // the first record. Refused, and the message says what to pass instead.
    throw new TypeError(
      `${name} must be a number or bigint, not ${value === null ? "null" : typeof value} — refused ` +
        `rather than coerced. Note that proto3 JSON encodes int64 as a STRING: convert it with ` +
        `BigInt(...) at the boundary, where you can see it, rather than here, where it would silently ` +
        `become a digest.`,
    );
  }
  if (typeof value === "number" && !Number.isInteger(value)) {
    throw new RangeError(`${name} must be an integer, got ${value}`);
  }
}

/** The normalized bytes, or a `TypeError` naming what arrived instead.
 *
 * Through {@link asBytes}, which is this module's one definition of "is this a byte sequence" and
 * what `recordDigestV4` uses. The first cut wrote `value instanceof Uint8Array` — in the same change
 * whose `isPlainObject` docstring argues at length that realm-fragile identity checks are the wrong
 * instrument. It was: `vm.runInNewContext("new Uint8Array(32)")` verified before and raised after,
 * because a cross-realm `Uint8Array` is not `instanceof` ours. `asBytes` tests the buffer-protocol
 * shape instead, so a `Buffer`, a subclass, a view with a byte offset and a foreign-realm array all
 * pass, while a plain `number[]` (a `length` and indexes, no buffer) does not.
 *
 * Returns the normalization rather than just validating, so the digest is taken over the same bytes
 * that were checked — the shape Python settled on for the same reason. */
function requireBytes(name: string, value: Uint8Array): Uint8Array {
  const bytes = asBytes(value);
  if (bytes === null) {
    const got = value === null ? "null" : typeof value;
    throw new TypeError(
      `${name} must be a byte sequence, not ${got} — refused rather than coerced. Hex and base64 ` +
        `are strings, not bytes: decode at the boundary, where the encoding is visible.`,
    );
  }
  return bytes;
}

function uintSlot(name: string, value: number | bigint, bits: 32 | 64): bigint {
  requireUintArgument(name, value);
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new RangeError(
        `${name} exceeds 2^53 as a number and can no longer round-trip as an IEEE double — pass a ` +
          `bigint so the digest covers the integer you meant`,
      );
    }
  }
  const v = BigInt(value);
  if (v < 0n || v >= 1n << BigInt(bits)) {
    throw new RangeError(
      `${name} is ${v}, outside [0, 2^${bits}) — refused rather than wrapped, because the wrap is ` +
        `silent and aliases distinct values onto the same digest`,
    );
  }
  return v;
}

/** Domain tag of the v4 participants sub-digest (wire tag 15). */
export const PARTICIPANTS_DIGEST_DOMAIN_V4 = "seam.audit.participants.v4";
/** The only record-digest `schema_version` this SDK recomputes (P7). */
export const RECORD_DIGEST_SCHEMA_VERSION = 4;

/** A record's `schema_version` is not 4, so this SDK cannot verify it — **cannot-verify**, never a
 * pass and never a mismatch.
 *
 * `seam-event.v1.md` §"Record digest" makes v4 the only formula and requires a verifier to *refuse*
 * every other `schema_version` as unknown: it must never skip one and never default to a formula it
 * was not asked for. v1-v3 were retired by the runtime's protocol pass (P7); a record sealed under them
 * is not verifiable by this SDK, by design. `schemaVersion` carries the value refused. */
export class UnsupportedRecordDigestVersion extends Error {
  override readonly name: string = "UnsupportedRecordDigestVersion";
  constructor(
    /** The `schema_version` that was refused. */
    readonly schemaVersion: unknown,
  ) {
    super(
      `record digest schema_version ${String(schemaVersion)} cannot be verified: this SDK ` +
        `recomputes v${RECORD_DIGEST_SCHEMA_VERSION} only (v1-v3 were retired by P7)`,
    );
  }
}

/** `participants_digest` (wire tag 15) — `seam.audit.participants.v4`.
 *
 * `SHA256(frame(domain) || le32(count) || frame(id) for each id in STORED order)`: no sorting, no
 * de-duplication, and the count is a bare `le32`. The empty roster is a real 32-byte digest, never an
 * absent slot. Spec: `seam-event.v1.md` §"participants_digest". */
export function participantsDigestV4(participants: readonly string[]): Uint8Array {
  if (!Array.isArray(participants)) throw new TypeError("participants must be an array of strings");
  const ids = participants.map((x, i) => textSlot(`participants[${i}]`, x, false)!);
  return sha256(
    concat(
      frameLE(enc.encode(PARTICIPANTS_DIGEST_DOMAIN_V4)),
      u32le("participants.length", ids.length),
      ...ids.map((x) => frameLE(enc.encode(x))),
    ),
  );
}

/** Recompute a `DECISION_SEALED` record digest (`seam.audit.record-digest.v4`) — the only formula.
 *
 * Transcribed from `seam-event.v1.md` §"Record digest (v4)":
 *
 *     SHA256( frame(domain) ‖ frame(decision_id) ‖ frame(tenant) ‖ frame(namespace)
 *           ‖ frame(ciphertext_digest) ‖ frame(le64(sealed_at)) ‖ frame(outcome)
 *           ‖ opt(mode) ‖ opt(policy_version) ‖ opt(supersedes)
 *           ‖ frame(context_digest) ‖ frame(participation_digest) ‖ opt(policy_rules_digest)
 *           ‖ frame(classification) ‖ frame(participants_digest)
 *           ‖ frame(trust_basis_commitment) ‖ frame(auth_method) ‖ frame(le32(schema_version)) )
 *
 * The sub-digests (tags 11/12/13/15) arrive as **opaque 32-byte wire inputs**; their internal formulas
 * belong to the runtime and to auditors (except `participantsDigestV4`, which is public). This is a
 * wire-input recompute.
 *
 * Three things the spec singles out as easy to get wrong, all of them load-bearing:
 *
 * - **Digest slots are offset by one from the proto tags**, and new slots sit before `schemaVersion`,
 *   which is always last — a verifier selects the whole formula by `schema_version`, so position is
 *   fixed by the spec rather than by append order.
 * - **Tags 11, 12, 14, 15, 16 and 17 are framed and mandatory; tag 13 is opted.** Framing the
 *   mandatory digests is precisely what stops "no participants" from aliasing with "field stripped".
 *   `policyRulesDigest` is genuinely optional — absent means no policy was bound.
 * - **`null` is not an empty `Uint8Array`.** The empty digest is outside these slots' value domain
 *   ({absent} ∪ {32 bytes}), so this function never hashes it. Absence of tag 13 is spelled `null`
 *   here; a **wire** consumer maps `length === 0` to `null` first (`seam-event.v1` §"Presence on the
 *   wire") — that is `verifyStreamedRecordDigest`'s job. On a mandatory tag, empty is a strip. (The
 *   "present-but-empty is data" rule belongs to the opt STRING slots — `mode`, `policyVersion`,
 *   `supersedes` — where the empty string IS in the domain.)
 *
 * Strings hash as their **raw UTF-8 bytes with no normalization of any kind** — the spec names
 * normalization as the step "three of four implementations would implement differently, or skip".
 * `TextEncoder` is correct here precisely because it does not normalize; never call `.normalize()`
 * on an input.
 *
 * Throws {@link UnsupportedRecordDigestVersion} for any `schemaVersion` other than 4 (checked first),
 * and {@link RecordDigestStripError} when a mandatory field is absent or empty, or a sub-digest is not
 * 32 bytes. */
export function recordDigestV4(d: {
  decisionId: string;
  tenant: string;
  namespace: string;
  ciphertextDigest: Uint8Array;
  sealedAt: number | bigint;
  outcome: string;
  mode: string | null;
  policyVersion: string | null;
  supersedes: string | null;
  contextDigest: Uint8Array;
  participationDigest: Uint8Array;
  policyRulesDigest: Uint8Array | null;
  classification: string;
  participantsDigest: Uint8Array;
  trustBasisCommitment: string;
  authMethod: string;
  schemaVersion?: number | bigint;
}): Uint8Array {
  // The version gate comes first: a record of another version has no v4 digest at all, so nothing
  // below (including a strip check) is meaningful for it.
  const version = d.schemaVersion === undefined ? RECORD_DIGEST_SCHEMA_VERSION : d.schemaVersion;
  if (version !== RECORD_DIGEST_SCHEMA_VERSION && version !== BigInt(RECORD_DIGEST_SCHEMA_VERSION))
    throw new UnsupportedRecordDigestVersion(version);
  // Every slot is validated before a single byte is hashed. The rule is one sentence: **this
  // function refuses any input it cannot faithfully represent, rather than coercing it.** JavaScript
  // will happily turn a 32-character string into 32 zero bytes, `undefined` into `"undefined"`, and
  // 2^64+5 into 5 — each of which yields a perfectly well-formed digest over a value nobody supplied,
  // and two of which ALIAS onto digests a legitimate input could also produce. An alias is worse than
  // a mismatch: a mismatch is caught downstream, an alias is not caught at all.
  const contextDigest = subDigest("context_digest", 11, d.contextDigest, false)!;
  const participationDigest = subDigest("participation_digest", 12, d.participationDigest, false)!;
  const policyRulesDigest = subDigest("policy_rules_digest", 13, d.policyRulesDigest, true);
  const participantsDigest = subDigest("participants_digest", 15, d.participantsDigest, false)!;
  const classification = mandatoryText("classification", 14, d.classification);
  const trustBasisCommitment = mandatoryText("trust_basis_commitment", 16, d.trustBasisCommitment);
  const authMethod = mandatoryText("auth_method", 17, d.authMethod);
  const ciphertextDigest = asBytes(d.ciphertextDigest);
  if (ciphertextDigest === null) {
    throw new TypeError(
      `ciphertextDigest (wire tag 10) must be bytes, not a ${typeof d.ciphertextDigest} — refused ` +
        `rather than coerced to zero bytes`,
    );
  }
  const decisionId = textSlot("decisionId", d.decisionId, false)!;
  const tenant = textSlot("tenant", d.tenant, false)!;
  const namespace = textSlot("namespace", d.namespace, false)!;
  const outcome = textSlot("outcome", d.outcome, false)!;
  const mode = textSlot("mode", d.mode, true);
  const policyVersion = textSlot("policyVersion", d.policyVersion, true);
  const supersedes = textSlot("supersedes", d.supersedes, true);
  const sealedAt = uintSlot("sealedAt", d.sealedAt, 64);

  const pre = concat(
    frameLE(enc.encode("seam.audit.record-digest.v4")),
    frameLE(enc.encode(decisionId)),
    frameLE(enc.encode(tenant)),
    frameLE(enc.encode(namespace)),
    frameLE(ciphertextDigest),
    frameLE(u64le("sealedAt", sealedAt)),
    frameLE(enc.encode(outcome)),
    optLE(mode),
    optLE(policyVersion),
    optLE(supersedes),
    frameLE(contextDigest),
    frameLE(participationDigest),
    optBytesLE(policyRulesDigest),
    frameLE(enc.encode(classification)),
    frameLE(participantsDigest),
    frameLE(enc.encode(trustBasisCommitment)),
    frameLE(enc.encode(authMethod)),
    frameLE(u32le("schemaVersion", RECORD_DIGEST_SCHEMA_VERSION)),
  );
  return sha256(pre);
}

export const CHAIN_HEAD_ATTESTATION_DOMAIN_V1 = "seam.audit.chain-head-attestation.v1";
/** seam-runtime #835: the v1 frames under a new domain tag, then `frame(tenant)`. Pinned by
 * `conformance/chain_head_attestation_v2_vector.json`. */
export const CHAIN_HEAD_ATTESTATION_DOMAIN_V2 = "seam.audit.chain-head-attestation.v2";

/** `tenant === undefined` is the **v1** framing; a string is **v2** (`…v2`, then `frame(tenant)`). */
function chainHeadAttestationDigest(
  a: {
    attestedLen: number | bigint;
    attestedHead: Uint8Array;
    attestedAt: number | bigint;
    digestSchema: number;
    issuerAid: string;
  },
  tenant?: string,
): Uint8Array {
  const pre = concat(
    frameLE(enc.encode(tenant === undefined ? CHAIN_HEAD_ATTESTATION_DOMAIN_V1 : CHAIN_HEAD_ATTESTATION_DOMAIN_V2)),
    frameLE(u64le("attestedLen", a.attestedLen)),
    frameLE(a.attestedHead),
    frameLE(u64le("attestedAt", a.attestedAt)),
    frameLE(u32le("digestSchema", a.digestSchema)),
    frameLE(enc.encode(a.issuerAid)),
    ...(tenant === undefined ? [] : [frameLE(enc.encode(tenant))]),
  );
  return sha256(pre);
}

/** Verify a chain-head attestation's Ed25519 signature against the PINNED issuer AID (A14). `true` iff the
 * signature checks out over the recomputed digest; `false` on any tamper. The key comes from `issuerAid`
 * (pinned out of band), never from the attestation itself.
 *
 * `tenant` is the attestation's own payload tenant and selects exactly one signed framing, mirroring
 * seam-runtime #835 step 4 (strict, no fallback): empty verifies under **v1 only** (the system
 * partition; a v2 signature over `""` is refused), and non-empty under **v2 only**, so the tenant is always
 * inside the signature and relabelling it breaks verification. A v1 attestation carrying a non-empty tenant
 * — what the runtime minted before #835 step 3 — returns `false`; there is no grace period and no toggle.
 *
 * `tenant` is **required** — in the type, and at runtime for JavaScript callers, who bypass the type: an
 * attestation object without a string `tenant` throws `TypeError`. Pass the attestation's own tenant; the
 * generated `ChainHeadAttestation` message (`seam_event_pb`) satisfies this parameter and always carries it.
 * `tenant: ""` is still a valid, explicit answer: the system partition, v1. There is deliberately no
 * default, because a defaulted `""` let a caller who left `tenant` off verify the v1 signature alone and
 * never look at the tenant the attestation carries on the wire, so a v1 attestation relabelled to a tenant
 * came back `true`. */
export function verifyChainHeadAttestation(
  issuerAid: string,
  a: {
    attestedLen: number | bigint;
    attestedHead: Uint8Array;
    attestedAt: number | bigint;
    digestSchema: number;
    signature: Uint8Array;
    tenant: string;
  },
): boolean {
  // TYPES first, OUTSIDE the try — the same rule, and for the same reason, as Python's twin.
  //
  // This function's contract is "false on any tamper", and a blanket catch delivered it by
  // answering `false` to everything, including questions it was never asked. Measured against the
  // runtime's own KAT, before this block: a string `attestedLen`, a boolean one, a `null` one, a
  // string `digestSchema`, a string `attestedHead` and a non-string `issuerAid` all returned
  // `false` — while Python raised `TypeError` on every one of them.
  //
  // `false` is the wrong answer to a caller bug, and wrong in the expensive direction: it does not
  // say "you called this wrong", it says "this attestation did not verify". An operator handed that
  // goes looking for a compromised audit chain.
  //
  // `signature` is the deliberate exception, and it is a NARROWING rather than a repair. A hex
  // string worked here: `@noble/curves` types its signature parameter as `Hex = Uint8Array | string`
  // and decodes it, so `signature: "<64 bytes of hex>"` VERIFIED correctly before this block, and
  // now throws. Python has never accepted it. The choice is between one language coercing a string
  // that the other refuses, and both refusing — and the whole argument of this phase is that the
  // SDKs must agree on which inputs are accepted, so both refuse. Recorded in COMPATIBILITY.md §10
  // as a removal of working behaviour, because that is what it is.
  //
  // A wrong type cannot arrive from an attacker: attacker-controlled bytes decode, through protobuf,
  // into correctly-typed values with hostile CONTENTS. So raising here never converts an attack into
  // a crash. It converts a programming error into a visible programming error, and leaves every
  // genuinely untrusted input — out-of-range integers, a malformed AID, a wrong-length or forged
  // signature — answering `false` exactly as before.
  if (typeof issuerAid !== "string") {
    throw new TypeError(`issuerAid must be a string, not ${issuerAid === null ? "null" : typeof issuerAid}`);
  }
  // Checked before the property reads below, so a missing attestation is a named refusal rather than
  // `Cannot read properties of null (reading 'attestedLen')` — which is a caller bug reported as an
  // internal one, the same complaint this whole guard exists to answer.
  if (a === null || typeof a !== "object") {
    throw new TypeError(`the attestation must be an object, not ${a === null ? "null" : typeof a}`);
  }
  requireUintArgument("attestedLen", a.attestedLen);
  requireUintArgument("attestedAt", a.attestedAt);
  requireUintArgument("digestSchema", a.digestSchema);
  const attestedHead = requireBytes("attestedHead", a.attestedHead);
  const signature = requireBytes("signature", a.signature);
  // Required, and refused when absent rather than read as "": a defaulted "" was the v1 bypass (#835
  // step 4), and a JavaScript caller does not see the type that makes it required.
  const tenant = a.tenant;
  if (typeof tenant !== "string") {
    throw new TypeError(`tenant must be a string, not ${tenant === null ? "null" : typeof tenant}`);
  }
  const under = (framingTenant?: string): boolean => {
    try {
      const digest = chainHeadAttestationDigest({ ...a, attestedHead, issuerAid }, framingTenant);
      return ed25519.verify(signature, digest, aidToPubkey(issuerAid), { zip215: false });
    } catch {
      return false;
    }
  };
  return tenant !== "" ? under(tenant) : under();
}

// ── call_sig v4 (`seam-authorize-call-v4`, seam-runtime #2076, R5a) ───────────────────────────────
// v4 replaces v3 outright: no v3 path is kept (owner rule, 2026-11-28: no compatibility). It is the v3
// body under its own tag WITHOUT v3's retired `subject` slot, followed by two frames binding the
// recorded decision (`AuthorizeRequest.decision`). Spec: seam-runtime `docs/specs/authorize.v1.md`,
// "`call_sig` v4"; reference builder `seam_api::call_sig::call_sig_payload_v4`. Pinned by
// `conformance/call_sig_v4_payload_vector.json`, a byte-identical copy of the runtime's fixture.
export const CALL_SIG_V4_CONTEXT = "seam-authorize-call-v4";

/** `AuthorizeRequest.decision` as `callSig` v4 signs it. `outcome` is signed as its UTF-8 bytes; `data`
 * never is, only its raw 32-byte SHA-256. Validity (outcome 1–64 bytes of `[a-z0-9_.-]`, data at most
 * 65536 bytes) is the request builder's and the runtime's check, not the framing's. */
export interface CallSigDecision {
  outcome: string;
  data: Uint8Array;
}

/** The inputs {@link callSigV4Payload} frames — each the exact WIRE value of the `AuthorizeRequest`. */
export interface CallSigV4Fields {
  ticket: Uint8Array;
  toolInputDigest: string;
  toolName: string;
  agentId: string;
  /** Signed in the order SENT: never deduped, never sorted. */
  subjects: readonly string[];
  clientRequestId: string;
  sessionId: string;
  /** Signed sorted by (key bytes, value bytes), because a protobuf map has no order on the wire. */
  features: Readonly<Record<string, string>>;
  /** PRESENCE is this field being set, never an empty `outcome`: `undefined` frames two empty frames, a
   * decision frames its outcome and the 32-byte SHA-256 of its data. Required (not optional) on
   * purpose, so no caller can drop it by omission. */
  decision: CallSigDecision | undefined;
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
}

/** The exact bytes {@link callSigV4} signs:
 *
 * `frame(context) | frame(ticket) | frame(toolInputDigest) | frame(toolName) | frame(agentId) |
 * frame(u32le(n)) | frame(subjects[i])... | frame(clientRequestId) | frame(sessionId) |
 * frame(u32le(m)) | (frame(key) | frame(value))... | frame(outcome) | frame(dataDigest)`, with
 * `frame(x) = u32le(len(x)) | x` over UTF-8, lengths in BYTES. The counts are framed too.
 *
 * Features sort on their UTF-8 **bytes**, not with `<` on strings: JavaScript compares strings by
 * UTF-16 code unit, which disagrees with byte order once a key mixes high-BMP and astral characters. */
export function callSigV4Payload(f: CallSigV4Fields): Uint8Array {
  const features = Object.entries(f.features)
    .map(([k, v]) => [enc.encode(k), enc.encode(v)] as const)
    .sort((a, b) => compareBytes(a[0], b[0]) || compareBytes(a[1], b[1]));
  const decision =
    f.decision === undefined
      ? [frameLE(new Uint8Array(0)), frameLE(new Uint8Array(0))]
      : [frameLE(enc.encode(f.decision.outcome)), frameLE(sha256(f.decision.data))];
  return concat(
    frameLE(enc.encode(CALL_SIG_V4_CONTEXT)),
    frameLE(f.ticket),
    frameLE(enc.encode(f.toolInputDigest)),
    frameLE(enc.encode(f.toolName)),
    frameLE(enc.encode(f.agentId)),
    frameLE(u32le("subjects.length", f.subjects.length)),
    ...f.subjects.map((s) => frameLE(enc.encode(s))),
    frameLE(enc.encode(f.clientRequestId)),
    frameLE(enc.encode(f.sessionId)),
    frameLE(u32le("features.length", features.length)),
    ...features.flatMap(([k, v]) => [frameLE(k), frameLE(v)]),
    ...decision,
  );
}

/** The v4 per-call proof-of-possession for `authorize()`: Ed25519 by the agent key over
 * {@link callSigV4Payload}. It stops a captured signature being re-pointed at another input, tool,
 * agent or ticket, replayed with a different subject set, session, client request id or feature set,
 * or carried over to a swapped, added or stripped decision. Every field is required: a defaulted
 * field would be a silent mismatch the runtime reports as a bad ticket. */
export function callSigV4(agentSeed: Uint8Array, f: CallSigV4Fields): Uint8Array {
  return ed25519.sign(callSigV4Payload(f), agentSeed);
}

// ── Enrolment proof-of-possession (`seam-enroll-pop-v2`, seam-runtime #1157 / #1164 / #1687, SDK #205) ──
// `EnrollTenantRequest.pop` is the subject AID's own consent to ONE enrolment: an Ed25519 signature, by
// the key the AID embeds, over the tenant and namespace it is being bound to. Without it a tenant-scoped
// operator could enrol any AID it has merely seen. v2 (#1687) also signs the `participant_id` a `voter`
// enrolment binds ("" for every other kind); v1 is refused by runtime 0.87.0 and gone here. Pinned by
// `conformance/enroll_pop_v2_payload_vector.json`, generated by an independent implementation.
export const ENROLL_POP_V2_CONTEXT = "seam-enroll-pop-v2";
export const ENROLL_POP_NONCE_MAX_LEN = 128;
const ENROLL_POP_NONCE = /^[A-Za-z0-9_-]{1,128}$/;

/** The inputs {@link enrollPopPayload} frames — each exactly what goes on the wire. */
export interface EnrollPopFields {
  subjectAid: string;
  tenant: string;
  namespace: string;
  /** The participant a `voter` enrolment binds (#1687); `""` (the default) for every other kind. It must
   * equal the `participantId` sent on the enrolment. */
  participantId?: string;
  /** Unix epoch MILLISECONDS; signed as 8 raw little-endian bytes. */
  issuedAtMs: number | bigint;
  nonce: string;
}

/** The parts of `EnrollTenantRequest.pop` (`EnrollPop`), produced by the AGENT being enrolled and
 * handed to the operator who calls `SeamAdminClient.enrollTenant(..., pop)`. Shaped like the generated
 * `EnrollPop`, so it can be passed where one is expected. `signature` is the RAW 64-byte Ed25519
 * signature, as gRPC carries it; {@link enrollProofToRest} gives the `POST /v1/tenants` form. The
 * runtime accepts a proof at most 5 minutes old and at most 60 s in the future. */
export interface EnrollProof {
  issuedAtMs: bigint;
  nonce: string;
  signature: Uint8Array;
}

/** Refuse a nonce the runtime would refuse: 1..=128 characters of `[A-Za-z0-9_-]`. Returns it unchanged;
 * throws a `RangeError` naming the rule otherwise (a `TypeError` for a non-string). */
export function validateEnrollPopNonce(nonce: string): string {
  if (typeof nonce !== "string") {
    throw new TypeError(`enrol pop nonce must be a string, got ${typeof nonce}`);
  }
  if (!ENROLL_POP_NONCE.test(nonce)) {
    throw new RangeError(
      `enrol pop nonce must be 1..=${ENROLL_POP_NONCE_MAX_LEN} characters of [A-Za-z0-9_-] (got ${nonce.length} characters)`,
    );
  }
  return nonce;
}

/** A fresh nonce: 16 random bytes as unpadded base64url — 22 characters, inside the contract. */
export function newEnrollPopNonce(): string {
  return b64urlNoPad(globalThis.crypto.getRandomValues(new Uint8Array(16)));
}

/** The exact bytes an enrolment proof signs:
 *
 * `frame("seam-enroll-pop-v2") | frame(subjectAid) | frame(tenant) | frame(namespace) |
 * frame(participantId) | frame(u64le(issuedAtMs)) | frame(nonce)`, with `frame(x) = u32le(len(x)) | x` over UTF-8, lengths in
 * BYTES. The runtime rebuilds this from the request it received, so every field must be the wire value. */
export function enrollPopPayload(f: EnrollPopFields): Uint8Array {
  return concat(
    frameLE(enc.encode(ENROLL_POP_V2_CONTEXT)),
    frameLE(enc.encode(f.subjectAid)),
    frameLE(enc.encode(f.tenant)),
    frameLE(enc.encode(f.namespace)),
    frameLE(enc.encode(f.participantId ?? "")),
    frameLE(u64le("issuedAtMs", f.issuedAtMs)),
    frameLE(enc.encode(f.nonce)),
  );
}

/** Sign an enrolment proof with the agent's own key. The subject AID is DERIVED from the seed — a proof
 * can only ever speak for the key that signs it — and the nonce is validated first. Prefer
 * `Agent.enrolmentProof`, which defaults `issuedAtMs` to now and `nonce` to a fresh random one. */
export function enrollPop(
  agentSeed: Uint8Array,
  f: { tenant: string; namespace: string; participantId?: string; issuedAtMs: number | bigint; nonce: string },
): EnrollProof {
  validateEnrollPopNonce(f.nonce);
  if (f.participantId !== undefined && typeof f.participantId !== "string")
    throw new TypeError(`participantId must be a string, got ${typeof f.participantId}`);
  const issuedAtMs = uintSlot("issuedAtMs", f.issuedAtMs, 64);
  const subjectAid = aidFromPubkey(ed25519.getPublicKey(agentSeed));
  const payload = enrollPopPayload({ ...f, subjectAid, issuedAtMs });
  return { issuedAtMs, nonce: f.nonce, signature: ed25519.sign(payload, agentSeed) };
}

/** `true` iff `signature` is `subjectAid`'s Ed25519 signature over {@link enrollPopPayload} of these
 * exact fields. Checks the binding only — freshness is the runtime's call, on its clock. */
export function verifyEnrollPop(f: EnrollPopFields, signature: Uint8Array): boolean {
  try {
    return ed25519.verify(signature, enrollPopPayload(f), aidToPubkey(f.subjectAid), { zip215: false });
  } catch {
    return false;
  }
}

/** The REST body's `pop` object: the signature as unpadded base64url. `issued_at_ms` is a JSON number,
 * so a value past 2^53 is refused rather than silently rounded. */
export function enrollProofToRest(p: EnrollProof): { issued_at_ms: number; nonce: string; signature: string } {
  if (p.issuedAtMs > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new RangeError("issuedAtMs exceeds 2^53 and cannot be carried as a JSON number");
  }
  return { issued_at_ms: Number(p.issuedAtMs), nonce: p.nonce, signature: b64urlNoPad(p.signature) };
}

// ── Voter proofs — seam-voter-pop-v1 / seam-vote-content-v1 (seam-runtime #1687, runtime 0.87.0) ─────
//
// Every binding vote, quorum ballot and objection is accepted only with a proof signed by the participant's
// own enrolled `voter` key (`docs/specs/voter-verification.v1.md`). Byte-exact against
// `conformance/voter_pop_v1_payload_vector.json`; the Python twin is `seam_sdk.crypto`'s voter section.

export const VOTER_POP_V1_DOMAIN = "seam-voter-pop-v1";
export const VOTE_CONTENT_V1_DOMAIN = "seam-vote-content-v1";
/** The lifetime and skew the runtime enforces: `expires - issued <= 15 min`, `issued <= now + 60 s`,
 * `now <= expires`. */
export const VOTER_POP_MAX_LIFETIME_MS = 15 * 60 * 1000;
export const VOTER_POP_MAX_SKEW_MS = 60 * 1000;
/** The default lifetime of a freshly signed proof (5 minutes). */
export const VOTER_POP_DEFAULT_LIFETIME_MS = 5 * 60 * 1000;

/** Where a vote is cast: the runtime (`issuer` AID and `audience`, default `seam-runtime`) and the
 * session's tenant/namespace and open identity (`sessionId`, `openedAtMillis` =
 * `SessionStep.openedAtMillis` from the open; `0` on the one-shot `runDecision` path). */
export interface VoterPopTarget {
  issuer: string;
  tenant: string;
  namespace: string;
  sessionId: string;
  openedAtMillis?: number | bigint;
  audience?: string;
}

/** A signed voter proof — the parts of `VoterProof.pop`. Named `VoterPopProof` (not `VoterPop`) so it
 * does not take the root name of the generated `pb.VoterPop`. `signature` is the raw 64 bytes. */
export interface VoterPopProof {
  voterAid: string;
  issuedAtMs: bigint;
  expiresAtMs: bigint;
  signature: Uint8Array;
}

/** The entry the runtime will seal, as the voter signs it. `kind` is `vote`, `ballot` or `objection`;
 * `proposalId` is the ballot's `requestId` for a ballot; `value` is the vote value, ballot choice, or
 * objection severity (`""` when omitted). */
export interface VoteEntryInput {
  kind: string;
  participant: string;
  proposalId: string;
  value: string;
  reason?: string;
  confidence?: number | null;
  rationaleRef?: string | null;
}

/** One sealed context binding the content digest frames: `[ctxRef, contentHash]` or an object. */
export type VoteContextInput = readonly [ctxRef: string, contentHash: string] | { ctxRef: string; contentHash?: string | null };

function countFrame(n: number): Uint8Array {
  return frameLE(u32le("count", n));
}

/** `seam-vote-content-v1`: what the vote is about (32 raw bytes). `content` is the accepted proposal's
 * `option` (vote, objection), the approval request's `action` (ballot), or `votes[0].value` (one-shot);
 * participants / onBehalfOf as opened, in request order; `context` the sealed provenance in sealed
 * order (`contentHash` `""` when the binding carries none). */
export function voteContentDigest(
  mode: string,
  proposalId: string,
  content: string,
  participants: readonly string[] = [],
  onBehalfOf: readonly string[] = [],
  context: readonly VoteContextInput[] = [],
  opts: VoteContentExtras = {},
): Uint8Array {
  const ctx = context.map((c): [string, string] =>
    Array.isArray(c) ? [c[0] as string, (c[1] as string) ?? ""] : [(c as { ctxRef: string }).ctxRef, (c as { contentHash?: string | null }).contentHash ?? ""],
  );
  const parts: Uint8Array[] = [
    frameLE(enc.encode(VOTE_CONTENT_V1_DOMAIN)),
    frameLE(enc.encode(mode)),
    frameLE(enc.encode(proposalId)),
    frameLE(enc.encode(content)),
    countFrame(participants.length),
    ...participants.map((p) => frameLE(enc.encode(p))),
    countFrame(onBehalfOf.length),
    ...onBehalfOf.map((o) => frameLE(enc.encode(o))),
    countFrame(ctx.length),
  ];
  for (const [ref, h] of ctx) parts.push(frameLE(enc.encode(ref)), frameLE(enc.encode(h)));
  const feats = canonicalFeatures(opts.features ?? []);
  parts.push(countFrame(feats.length));
  for (const [k, v] of feats) parts.push(frameLE(k), frameLE(v));
  parts.push(votePolicySlot(opts.policy ?? null));
  return sha256(concat(...parts));
}

/** The vote-content inputs added by #1713's BIND commit. `features` is the one-shot
 * `RunDecisionRequest.features` (a record or `[key, value]` pairs). They are framed sorted by UTF-8 key
 * bytes, and a repeated key is refused, never deduplicated; a session vote has none. `policy` is the
 * session's `SessionStep.votePolicy` from open (`{ policyVersion, rulesDigest }`, 32 raw bytes), framed
 * `0x01‖F(policyVersion)‖F(rulesDigest)`. Absent or null frames `0x00`, which is the one-shot,
 * server-resolved. */
export interface VoteContentExtras {
  features?: Readonly<Record<string, string>> | readonly (readonly [string, string])[];
  policy?: { policyVersion: string; rulesDigest: Uint8Array } | null;
}

function canonicalFeatures(f: NonNullable<VoteContentExtras["features"]>): [Uint8Array, Uint8Array][] {
  const pairs: readonly (readonly [string, string])[] = Array.isArray(f)
    ? (f as readonly (readonly [string, string])[])
    : Object.entries(f as Record<string, string>);
  const out = pairs.map(([k, v]): [Uint8Array, Uint8Array] => {
    if (typeof k !== "string" || typeof v !== "string") throw new TypeError("a feature is a [string, string] pair");
    return [enc.encode(k), enc.encode(v)];
  });
  const cmp = (a: Uint8Array, b: Uint8Array): number => {
    for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i]! - b[i]!;
    return a.length - b.length;
  };
  out.sort((x, y) => cmp(x[0], y[0]));
  for (let i = 1; i < out.length; i++)
    if (cmp(out[i - 1]![0], out[i]![0]) === 0)
      throw new Error(`feature key ${JSON.stringify(new TextDecoder().decode(out[i]![0]))} is given twice (refused, never deduplicated)`);
  return out;
}

function votePolicySlot(p: VoteContentExtras["policy"]): Uint8Array {
  if (p === null || p === undefined) return new Uint8Array([0]);
  if (typeof p.policyVersion !== "string") throw new TypeError("policyVersion must be a string");
  if (!(p.rulesDigest instanceof Uint8Array) || p.rulesDigest.length !== 32)
    throw new Error(`rulesDigest must be 32 bytes, got ${p.rulesDigest?.length}`);
  return concat(new Uint8Array([1]), frameLE(enc.encode(p.policyVersion)), frameLE(p.rulesDigest));
}

/** The frozen `entry_bytes` a voter signs (`F(x) = be64(len) || x`). A stated `-0` confidence folds to
 * `+0`. Frozen: an explanation-digest bump never changes it. */
export function voteEntryBytes(e: VoteEntryInput): Uint8Array {
  if (!(EXPLANATION_KINDS as readonly string[]).includes(e.kind)) throw new Error(`unknown explanation kind ${JSON.stringify(e.kind)}`);
  const parts: Uint8Array[] = [
    frame(enc.encode(e.kind)),
    frame(enc.encode(e.participant)),
    frame(enc.encode(e.proposalId)),
    frame(enc.encode(e.value)),
    frame(enc.encode(e.reason ?? "")),
  ];
  if (e.confidence === null || e.confidence === undefined) {
    parts.push(new Uint8Array([0]));
  } else {
    if (typeof e.confidence !== "number" || !Number.isFinite(e.confidence))
      throw new RangeError(`non-finite confidence ${String(e.confidence)}`);
    const d = new Uint8Array(9);
    d[0] = 1;
    new DataView(d.buffer).setFloat64(1, e.confidence + 0, false); // -0 + 0 === +0
    parts.push(d);
  }
  parts.push(
    e.rationaleRef === null || e.rationaleRef === undefined
      ? new Uint8Array([0])
      : concat(new Uint8Array([1]), frame(enc.encode(e.rationaleRef))),
  );
  return concat(...parts);
}

function entryBytesOf(entry: VoteEntryInput | Uint8Array): Uint8Array {
  return entry instanceof Uint8Array ? entry : voteEntryBytes(entry);
}

/** The exact bytes a voter proof signs (`framed(x) = u32le(len) || x`): domain, issuer, audience,
 * tenant, namespace, sessionId, u64le(openedAtMillis), voterAid, contentDigest[32], u64le(issuedAtMs),
 * u64le(expiresAtMs), entryBytes. */
export function voterPopPayload(
  target: VoterPopTarget,
  voterAid: string,
  contentDigest: Uint8Array,
  issuedAtMs: number | bigint,
  expiresAtMs: number | bigint,
  entryBytes: Uint8Array,
): Uint8Array {
  const digest = requireBytes("contentDigest", contentDigest);
  if (digest.length !== 32) throw new RangeError(`contentDigest must be 32 bytes, got ${digest.length}`);
  return concat(
    frameLE(enc.encode(VOTER_POP_V1_DOMAIN)),
    frameLE(enc.encode(target.issuer)),
    frameLE(enc.encode(target.audience ?? "seam-runtime")),
    frameLE(enc.encode(target.tenant)),
    frameLE(enc.encode(target.namespace)),
    frameLE(enc.encode(target.sessionId)),
    frameLE(u64le("openedAtMillis", target.openedAtMillis ?? 0)),
    frameLE(enc.encode(voterAid)),
    frameLE(digest),
    frameLE(u64le("issuedAtMs", issuedAtMs)),
    frameLE(u64le("expiresAtMs", expiresAtMs)),
    frameLE(requireBytes("entryBytes", entryBytes)),
  );
}

/** Sign a `seam-voter-pop-v1` proof with the voter's OWN enrolled `voter` key (Ed25519 seed). `issuedAtMs`
 * defaults to now and `expiresAtMs` to five minutes later; a window the runtime must refuse
 * (`issued > expires`, or longer than 15 min) is never signed. The voter AID is DERIVED from the seed. */
export function signVoterPop(
  voterSeed: Uint8Array,
  target: VoterPopTarget,
  contentDigest: Uint8Array,
  entry: VoteEntryInput | Uint8Array,
  opts?: { issuedAtMs?: number | bigint; expiresAtMs?: number | bigint },
): VoterPopProof {
  const issued = uintSlot("issuedAtMs", opts?.issuedAtMs ?? Date.now(), 64);
  const expires = uintSlot("expiresAtMs", opts?.expiresAtMs ?? issued + BigInt(VOTER_POP_DEFAULT_LIFETIME_MS), 64);
  if (issued > expires || expires - issued > BigInt(VOTER_POP_MAX_LIFETIME_MS))
    throw new RangeError("voter proof window must satisfy issuedAtMs <= expiresAtMs <= issuedAtMs + 15 min");
  const voterAid = aidFromPubkey(ed25519.getPublicKey(voterSeed));
  const payload = voterPopPayload(target, voterAid, contentDigest, issued, expires, entryBytesOf(entry));
  return { voterAid, issuedAtMs: issued, expiresAtMs: expires, signature: ed25519.sign(payload, voterSeed) };
}

/** `true` iff `signature` is `voterAid`'s Ed25519 signature over {@link voterPopPayload}. The binding
 * only; the window is the runtime's (and a re-verifier's) to check. */
export function verifyVoterPop(
  target: VoterPopTarget,
  voterAid: string,
  contentDigest: Uint8Array,
  issuedAtMs: number | bigint,
  expiresAtMs: number | bigint,
  entry: VoteEntryInput | Uint8Array,
  signature: Uint8Array,
): boolean {
  try {
    return ed25519.verify(
      signature,
      voterPopPayload(target, voterAid, contentDigest, issuedAtMs, expiresAtMs, entryBytesOf(entry)),
      aidToPubkey(voterAid),
      { zip215: false },
    );
  } catch {
    return false;
  }
}

/** The REST/JSON `proof` object: `{ pop: { ..., signature: <unpadded base64url> } }`. The window is a
 * JSON number, so a value past 2^53 is refused rather than rounded. */
export function voterPopToRest(p: VoterPopProof): {
  pop: { voter_aid: string; issued_at_ms: number; expires_at_ms: number; signature: string };
} {
  for (const [n, v] of [["issuedAtMs", p.issuedAtMs], ["expiresAtMs", p.expiresAtMs]] as const)
    if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new RangeError(`${n} exceeds 2^53 and cannot be carried as a JSON number`);
  return {
    pop: {
      voter_aid: p.voterAid,
      issued_at_ms: Number(p.issuedAtMs),
      expires_at_ms: Number(p.expiresAtMs),
      signature: b64urlNoPad(p.signature),
    },
  };
}

/** The explanation kinds a voter must sign: every one of them carries a sealed voter record, and an
 * evaluation never does. */
export const VOTER_VERIFIED_KINDS = ["vote", "ballot", "objection"] as const;

function asU64(v: number | bigint): bigint {
  return uintSlot("voter record integer", v, 64);
}

/** Why one sealed entry's voter record does not re-check offline, or `null` when it does. The names are the
 * runtime's `VoterRecordFailure` variants: `Missing`, `UnsupportedMethod`, `Malformed` (the window does not
 * hold at `accepted_at_ms`, or a POP carries a signer certificate) and `BadSignature`.
 *
 * The kind branch (person-decision.v1): a `person_decision` entry is signed under `seam-person-decision-v1`
 * (its own framing, over the participant and reason as sealed) and holds under the frozen offline rule
 * with no maximum lifetime; `vote`, `ballot` and `objection` keep `seam-voter-pop-v1` and its 15-minute
 * window. Twin of Python `_voter_record_failure`. */
export function voterRecordFailure(entry: ExplanationEntryInput): VoterRecordFailure | null {
  const vv = entry.voter_verification;
  if (vv === undefined || vv === null) return "Missing";
  if (vv.method !== "pop") return "UnsupportedMethod";
  try {
    const issued = asU64(vv.issued_at_ms);
    const expires = asU64(vv.expires_at_ms);
    const accepted = asU64(vv.accepted_at_ms);
    const cert = vv.signer_certificate === undefined ? new Uint8Array(0) : digestBytes(vv.signer_certificate, "signer_certificate");
    if (entry.kind === PERSON_DECISION_KIND) {
      if (cert.length !== 0 || !personDecisionOfflineWindowHolds(issued, expires, accepted)) return "Malformed";
      const signed = personDecisionSigned(
        vv.issuer,
        vv.audience,
        vv.principal,
        entry.participant,
        digestBytes(vv.content_digest, "content_digest"),
        issued,
        expires,
        entry.reason ?? "",
      );
      return personDecisionSignatureOk(vv.principal, signed, digestBytes(vv.signature, "signature")) ? null : "BadSignature";
    }
    if (
      cert.length !== 0 ||
      !(
        issued <= expires &&
        expires - issued <= BigInt(VOTER_POP_MAX_LIFETIME_MS) &&
        issued <= accepted + BigInt(VOTER_POP_MAX_SKEW_MS) &&
        accepted <= expires
      )
    )
      return "Malformed";
    const target: VoterPopTarget = {
      issuer: vv.issuer,
      tenant: vv.tenant,
      namespace: vv.namespace,
      sessionId: vv.session_id,
      openedAtMillis: asU64(vv.opened_at_millis),
      audience: vv.audience,
    };
    const ok = verifyVoterPop(
      target,
      vv.principal,
      digestBytes(vv.content_digest, "content_digest"),
      issued,
      expires,
      {
        kind: entry.kind,
        participant: entry.participant,
        proposalId: entry.proposal_id,
        value: entry.value,
        reason: entry.reason,
        confidence: entry.confidence ?? null,
        rationaleRef: entry.rationale_ref ?? null,
      },
      digestBytes(vv.signature, "signature"),
    );
    return ok ? null : "BadSignature";
  } catch {
    return "BadSignature";
  }
}

/** A sealed record's re-check failure, named as the runtime's `VoterRecordFailure`. */
export type VoterRecordFailure = "Missing" | "UnsupportedMethod" | "Malformed" | "BadSignature";
/** The commitment-level voter check's failure, named as the runtime's `CommitmentVoterFailure` or its
 * record failure ({@link VoterRecordFailure}). */
export type CommitmentVoterFailure =
  | VoterRecordFailure
  | "PersonDecisionUnchecked"
  | "UnexpectedRecord"
  | "WrongIssuer"
  | "MixedSession"
  | "WrongDecision";

/** Re-check one sealed entry's `voter_verification` offline, from the record alone: rebuild the signed
 * input from the record's own addressing fields and the entry, check the window at `accepted_at_ms`, and
 * verify the signature with the key `principal` embeds. `false` for a missing record, a non-`pop` method,
 * a signer certificate, or anything that does not verify.
 *
 * Branches on the entry's kind: a `person_decision` entry is re-checked under `seam-person-decision-v1`
 * (Ed25519 or P-256 by the AID, the offline rule with no maximum lifetime); every other kind under
 * `seam-voter-pop-v1`. Whether a person decision's `content_digest` is this record's is the reader rule's
 * ({@link checkPersonRoute}), not this check's. Twin of Python `verify_voter_record`. */
export function verifyVoterRecord(entry: ExplanationEntryInput): boolean {
  return voterRecordFailure(entry) === null;
}

/** Options of the commitment-level voter check. */
export interface CommitmentVotersOptions {
  /** Accept a `person_decision` entry (re-checked under its own framing). Default `false`: refused
   * (`PersonDecisionUnchecked`), because only the reader rule ({@link checkPersonRoute}) rebuilds its
   * `content_digest`. A caller that passes `true` MUST also run that rule under the bound decision id. */
  personReader?: boolean;
  /** Bind a `person_decision` record's tenant and session to `decision` here (default `true`). `false`
   * leaves it to the reader rule, which names it `person_decision_content_mismatch`. */
  bindPersonToDecision?: boolean;
}

/** The first failure of {@link verifyCommitmentVoters}, or `null`. Twin of Python
 * `_commitment_voters_failure`. */
export function commitmentVotersFailure(
  entries: readonly ExplanationEntryInput[],
  issuer: string,
  decision?: readonly [tenant: string, sessionId: string] | null,
  opts: CommitmentVotersOptions = {},
): CommitmentVoterFailure | null {
  const personReader = opts.personReader === true;
  const bindPerson = opts.bindPersonToDecision !== false;
  let addressing: string | undefined;
  for (const e of entries) {
    const kind = e.kind;
    const person = kind === PERSON_DECISION_KIND;
    if (person && !personReader) return "PersonDecisionUnchecked";
    const vv = e.voter_verification;
    const binds = person || (VOTER_VERIFIED_KINDS as readonly string[]).includes(kind);
    if (vv === undefined || vv === null) {
      if (binds) return "Missing";
      continue;
    }
    if (!binds) return "UnexpectedRecord";
    if (vv.issuer !== issuer) return "WrongIssuer";
    let a: string;
    try {
      a = JSON.stringify([vv.tenant, vv.namespace, vv.session_id, String(asU64(vv.opened_at_millis)), vv.audience]);
    } catch {
      return "BadSignature";
    }
    if (addressing === undefined) addressing = a;
    else if (a !== addressing) return "MixedSession";
    if (
      decision !== undefined &&
      decision !== null &&
      (!person || bindPerson) &&
      (vv.tenant !== decision[0] || vv.session_id !== decision[1])
    )
      return "WrongDecision";
    const failure = voterRecordFailure(e);
    if (failure !== null) return failure;
  }
  return null;
}

/** The commitment-level voter check (`voter-verification.v1.md` §"The sealed record"). `true` iff every
 * `vote`, `ballot`, `objection` and `person_decision` carries a record and no `evaluation` or `proposal`
 * does; every record's `issuer` is `issuer` (the one the verifier pinned); all records share one `(tenant,
 * namespace, session_id, opened_at_millis, audience)`; when `decision` = `[tenant, sessionId]` is known,
 * that is the records' own; and each record re-checks ({@link verifyVoterRecord}, which branches on the
 * kind). An explanation with no voter-kind entries passes. `content_digest` is not re-derived: what it
 * covers is not in the commitment.
 *
 * **Fail closed on a person's decision.** A `person_decision` entry is refused unless
 * `opts.personReader` is `true`: only person-decision.v1's reader rule ({@link checkPersonRoute}) rebuilds
 * its `content_digest`, and without it the entry would verify on any record. Twin of Python
 * `verify_commitment_voters`. */
export function verifyCommitmentVoters(
  entries: readonly ExplanationEntryInput[],
  issuer: string,
  decision?: readonly [tenant: string, sessionId: string],
  opts: { personReader?: boolean } = {},
): boolean {
  return commitmentVotersFailure(entries, issuer, decision, { personReader: opts.personReader === true }) === null;
}

// ── person-decision.v1 (seam-person-decision-v1): the byte constructions and the offline check ────────
//
// Here, not in `person_decision.ts`, because the voter check ({@link voterRecordFailure}) branches on the
// entry's kind. Spec (seam-runtime, frozen): `docs/specs/person-decision.v1.md`; vector
// `conformance/person_decision_v1_vector.json`. An independent reading, sharing no code with the runtime:
//
//     F(x)    = u32_LE(len(x)) ‖ x
//     content = SHA-256( F("seam-person-decision-v1") ‖ F(tenant) ‖ F(namespace) ‖ F(decision_id)
//                      ‖ case_digest[32] ‖ F(action) )
//     signed  = F("seam-person-decision-v1") ‖ F(issuer) ‖ F(audience) ‖ F(voter_aid) ‖ F(participant)
//             ‖ content[32] ‖ be64(issued_at_ms) ‖ be64(expires_at_ms) ‖ F(reason)
//
// The signature is exactly 64 bytes, by the algorithm the voter AID pins: Ed25519 (strict) for
// `aid:pubkey:[ed25519:]<b64url 32 B>`, or P-256 ES256 (one SHA-256 of `signed`, raw `R ‖ S`, low-S only)
// for `aid:pubkey:p256:<b64url 33-byte compressed point>`.

/** The explanation kind word of a person's decision: its voter record is signed under
 * `seam-person-decision-v1`, and only a reader that runs the reader rule may accept it. */
export const PERSON_DECISION_KIND = "person_decision";
/** The domain tag, framed first in both `content` and `signed` (FROZEN: a change is a `-v2` tag). */
export const PERSON_DECISION_DOMAIN = "seam-person-decision-v1";
/** The runtime's admission default for `expires_at_ms - issued_at_ms` (`SEAM_PERSON_DECISION_MAX_LIFETIME_MS`).
 * Admission only: no reader applies it. */
export const PERSON_DECISION_MAX_LIFETIME_MS_DEFAULT = 15 * 60 * 1000;
/** {@link signPersonDecision}'s default lifetime (5 minutes). */
export const PERSON_DECISION_DEFAULT_LIFETIME_MS = 5 * 60 * 1000;
/** The voter AID prefix that pins P-256 ES256 (33-byte compressed SEC1 point, unpadded base64url). */
export const P256_AID_PREFIX = "aid:pubkey:p256:";

const U64_MAX = (1n << 64n) - 1n;
// The P-256 group order, for the explicit low-S rule.
const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const ED25519_AID_PREFIXES = ["aid:pubkey:ed25519:", "aid:pubkey:"] as const;

/** `sha256:<64 lowercase hex>` (an answer's `inputs_hash`) or its 32 raw bytes. */
function caseDigestBytes(caseDigest: string | Uint8Array): Uint8Array {
  if (typeof caseDigest === "string") {
    const m = /^sha256:([0-9a-f]{64})$/.exec(caseDigest);
    if (m === null) throw new Error("case_digest must be 'sha256:<64 lowercase hex>' or 32 raw bytes");
    return new Uint8Array(Buffer.from(m[1]!, "hex"));
  }
  if (!(caseDigest instanceof Uint8Array) || caseDigest.length !== 32)
    throw new Error(`case_digest must be 32 bytes, got ${(caseDigest as Uint8Array)?.length}`);
  return caseDigest;
}

function pdText(s: string, what: string): Uint8Array {
  return frameLE(utf8Field(s, what));
}

/** `content` (32 raw bytes): what the person decided. `caseDigest` is the answer's `inputs_hash`
 * (`sha256:<hex>` or its raw 32 bytes); it is hashed raw, never framed. */
export function personDecisionContent(
  tenant: string,
  namespace: string,
  decisionId: string,
  caseDigest: string | Uint8Array,
  action: string,
): Uint8Array {
  return sha256(
    concat(
      frameLE(enc.encode(PERSON_DECISION_DOMAIN)),
      pdText(tenant, "tenant"),
      pdText(namespace, "namespace"),
      pdText(decisionId, "decision_id"),
      caseDigestBytes(caseDigest),
      pdText(action, "action"),
    ),
  );
}

/** `signed`: the exact bytes the person's key signs. `content` is {@link personDecisionContent} (32 raw
 * bytes, never framed); the times are `be64`. */
export function personDecisionSigned(
  issuer: string,
  audience: string,
  voterAid: string,
  participant: string,
  content: Uint8Array,
  issuedAtMs: number | bigint,
  expiresAtMs: number | bigint,
  reason = "",
): Uint8Array {
  const c = requireBytes("content", content);
  if (c.length !== 32) throw new RangeError(`content must be 32 bytes, got ${c.length}`);
  return concat(
    frameLE(enc.encode(PERSON_DECISION_DOMAIN)),
    pdText(issuer, "issuer"),
    pdText(audience, "audience"),
    pdText(voterAid, "voter_aid"),
    pdText(participant, "participant"),
    c,
    be64("issued_at_ms", issuedAtMs),
    be64("expires_at_ms", expiresAtMs),
    pdText(reason, "reason"),
  );
}

function p256PublicKey(aid: string): Uint8Array | null {
  try {
    const raw = b64urlDecodeStrict(aid.slice(P256_AID_PREFIX.length));
    if (raw.length !== 33 || (raw[0] !== 2 && raw[0] !== 3)) return null;
    p256.ProjectivePoint.fromHex(raw).assertValidity();
    return raw;
  } catch {
    return null;
  }
}

function bigFromBytes(b: Uint8Array): bigint {
  return b.length === 0 ? 0n : BigInt("0x" + Buffer.from(b).toString("hex"));
}

/** Whether `signature` is `voterAid`'s over `signed`, by the algorithm the AID pins: exactly 64 bytes;
 * Ed25519 strict (a non-canonical `S` or a small-order key or `R` refuses), or P-256 ES256 over one
 * SHA-256 of `signed`, raw `R ‖ S`, with `0 < R < n` and `0 < S <= n/2` (a high-S twin refuses). An AID
 * of any other form, or one that does not decode, is `false`. Never throws. */
export function personDecisionSignatureOk(voterAid: string, signed: Uint8Array, signature: Uint8Array): boolean {
  try {
    if (typeof voterAid !== "string" || !(signature instanceof Uint8Array) || !(signed instanceof Uint8Array)) return false;
    if (signature.length !== 64) return false;
    if (voterAid.startsWith(P256_AID_PREFIX)) {
      const pk = p256PublicKey(voterAid);
      if (pk === null) return false;
      const r = bigFromBytes(signature.subarray(0, 32));
      const s = bigFromBytes(signature.subarray(32));
      if (!(r > 0n && r < P256_N && s > 0n && s <= P256_N / 2n)) return false;
      // The parsed (r, s) as a Signature object, never the raw bytes: noble tries DER first on bytes, and
      // a 64-byte string that also parses as DER must not be read as DER. (Typed as bytes; noble accepts
      // a Signature at runtime on every 1.x.)
      const sig = new p256.Signature(r, s) as unknown as Uint8Array;
      return p256.verify(sig, sha256(signed), pk, { lowS: true });
    }
    for (const prefix of ED25519_AID_PREFIXES) {
      if (voterAid.startsWith(prefix)) {
        const rest = voterAid.slice(prefix.length);
        if (rest.includes(":")) return false;
        return ed25519VerifyStrict(signature, signed, b64urlDecodeStrict(rest));
      }
    }
    return false;
  } catch {
    return false;
  }
}

/** The frozen offline rule every reader applies: `issued <= expires`, `issued <= accepted + 60 s` (in u64,
 * saturating) and `accepted <= expires`. There is no maximum lifetime offline. A value that is not a u64
 * is `false`. */
export function personDecisionOfflineWindowHolds(
  issuedAtMs: number | bigint,
  expiresAtMs: number | bigint,
  acceptedAtMs: number | bigint,
): boolean {
  let i: bigint, e: bigint, a: bigint;
  try {
    i = uintSlot("issued_at_ms", issuedAtMs, 64);
    e = uintSlot("expires_at_ms", expiresAtMs, 64);
    a = uintSlot("accepted_at_ms", acceptedAtMs, 64);
  } catch {
    return false;
  }
  const skewed = a + BigInt(VOTER_POP_MAX_SKEW_MS);
  return i <= e && i <= (skewed > U64_MAX ? U64_MAX : skewed) && a <= e;
}

// ── context_digest (wire tag 11) — seam.audit.context-provenance.v4 ──────────────────────────────

/** Domain tag of the v4 context-provenance sub-digest. `.v4` is the only formula: `.v1`-`.v3` are not
 * dispatched (`seam-event.v1.md` §"Sub-digest domain tags"). */
export const CONTEXT_PROVENANCE_DOMAIN_V4 = "seam.audit.context-provenance.v4";
/** The closed, PascalCase `receiptKeyStatus` vocabulary (`ContextBinding` tag 14). ACDP's own JSON
 * form is lowercase; Seam seals the variant name, so `"historical"` is refused, not case-folded. */
export const RECEIPT_KEY_STATUSES = ["Current", "Historical"] as const;

/** A binding cannot enter the `context-provenance.v4` preimage — refused **before** hashing.
 *
 * Thrown when `receiptKeyStatus` and `receiptHash` are not paired (the first is present *exactly
 * when* the second is) or when `receiptKeyStatus` is outside {@link RECEIPT_KEY_STATUSES}. The runtime
 * refuses such a record at seal, so hashing it as given would return a digest for a record that cannot
 * exist. `index` is the binding's position in stored order; `field` names the slot. The Python twin is
 * `ContextProvenanceError`, with the same two fields. */
export class ContextProvenanceError extends Error {
  constructor(
    message: string,
    readonly index: number,
    readonly field: string,
  ) {
    super(message);
    this.name = "ContextProvenanceError";
  }
}

/** The slots of one binding, in the generated `ContextBinding`'s camelCase — a resolved binding is
 * accepted as-is. An absent optional is `undefined` or `null`, never `""` (which is data). */
export interface ContextProvenanceBinding {
  ctxRef: string;
  fidelity: string;
  classification: string;
  lineageId?: string | null;
  version: number;
  derivedFrom?: readonly string[];
  contentHash?: string | null;
  receiptHash?: string | null;
  keyStatus?: string | null;
  resolvedStatus?: string | null;
  receiptKeyStatus?: string | null;
}

/** `context_digest` (wire tag 11) — `seam.audit.context-provenance.v4`.
 *
 * Transcribed from `seam-event.v1.md` §"context_digest":
 *
 *     SHA256( frame(domain) ‖ le32(len(bindings))
 *           ‖ per binding, STORED order:
 *                 frame(ctx_ref) ‖ frame(fidelity) ‖ frame(classification)
 *               ‖ opt(lineage_id) ‖ frame(le32(version))
 *               ‖ le32(len(derived_from)) ‖ frame(each)
 *               ‖ opt(content_hash) ‖ opt(receipt_hash) ‖ opt(key_status) ‖ opt(resolved_status)
 *               ‖ opt(receipt_key_status) )
 *
 * Stored order is hashed as given — nothing is sorted, de-duplicated or case-folded. `retraction` and
 * the revocation pair are not in the preimage. Throws {@link ContextProvenanceError} on an unpaired or
 * out-of-vocabulary `receiptKeyStatus`; every binding is checked before any byte is hashed. */
export function contextDigestV4(bindings: readonly ContextProvenanceBinding[]): Uint8Array {
  if (!Array.isArray(bindings)) throw new TypeError("bindings must be an array of ContextBinding");
  const parts: Uint8Array[] = [
    frameLE(enc.encode(CONTEXT_PROVENANCE_DOMAIN_V4)),
    u32le("bindings.length", bindings.length),
  ];
  bindings.forEach((bd, i) => {
    const at = (n: string) => `bindings[${i}].${n}`;
    const text = [
      textSlot(at("ctxRef"), bd.ctxRef, false)!,
      textSlot(at("fidelity"), bd.fidelity, false)!,
      textSlot(at("classification"), bd.classification, false)!,
    ];
    const lineage = textSlot(at("lineageId"), bd.lineageId, true);
    const version = u32le(at("version"), bd.version);
    const derivedIn: unknown = bd.derivedFrom ?? [];
    if (!Array.isArray(derivedIn)) throw new TypeError(`${at("derivedFrom")} must be an array`);
    const derived = derivedIn.map((d, j) => textSlot(`${at("derivedFrom")}[${j}]`, d, false)!);
    const tail = [
      textSlot(at("contentHash"), bd.contentHash, true),
      textSlot(at("receiptHash"), bd.receiptHash, true),
      textSlot(at("keyStatus"), bd.keyStatus, true),
      textSlot(at("resolvedStatus"), bd.resolvedStatus, true),
      textSlot(at("receiptKeyStatus"), bd.receiptKeyStatus, true),
    ];
    const receiptHash = tail[1];
    const receiptKeyStatus = tail[4];
    if ((receiptKeyStatus === null) !== (receiptHash === null)) {
      throw new ContextProvenanceError(
        `bindings[${i}]: receiptKeyStatus is present exactly when receiptHash is, and here ` +
          `${receiptKeyStatus === null ? "receiptHash" : "receiptKeyStatus"} stands alone. The ` +
          `runtime refuses this at seal; refuse it rather than hash it.`,
        i,
        "receipt_key_status",
      );
    }
    if (
      receiptKeyStatus !== null &&
      !(RECEIPT_KEY_STATUSES as readonly string[]).includes(receiptKeyStatus)
    ) {
      throw new ContextProvenanceError(
        `bindings[${i}]: receiptKeyStatus ${JSON.stringify(receiptKeyStatus)} is outside the closed ` +
          `vocabulary ${RECEIPT_KEY_STATUSES.join(" | ")} (PascalCase; ACDP's lowercase form is not it)`,
        i,
        "receipt_key_status",
      );
    }
    parts.push(
      ...text.map((t) => frameLE(enc.encode(t))),
      optLE(lineage),
      frameLE(version),
      u32le(at("derivedFrom.length"), derived.length),
      ...derived.map((d) => frameLE(enc.encode(d))),
      ...tail.map((t) => optLE(t)),
    );
  });
  return sha256(concat(...parts));
}

// ── seam-commitment-digest:v6 + the Gate block v1 (Flows W2, A18) ─────────────────────────────────────
// Readers only. Normative: seam-runtime `docs/specs/seam-commitment-digest.v6.md` and
// `docs/specs/seam-gate-block.v1.md`; pinned by `conformance/commitment_digest_v6_vector.json`,
// `commitment_digest_v6_signed_vector.json` and `gate_block_vector.json`. v5 above is byte-unchanged and
// stays verify-only until W9: nothing here touches its framing.
//
// Every `be64` (a frame length, `timeout_ms`, `requested_at_ms`, `given_up_at_ms`) is read and compared as a
// `bigint`, never a `number`: they range over 0..2^64-1, past `Number.MAX_SAFE_INTEGER`, and a frame length
// of 2^64-1 must refuse as truncated rather than wrap or round.

/** Domain tag of `seam-commitment-digest:v6` (field 0). */
export const COMMITMENT_DIGEST_DOMAIN_V6 = "seam-commitment-digest:v6";
/** Domain tag of the Gate digest, v6 field 10: `SHA-256(be64(19) ‖ "seam-gate-digest:v1" ‖ gate_body)`. */
export const GATE_DIGEST_DOMAIN = "seam-gate-digest:v1";
/** The statement member that names the digest version, REQUIRED from v6 on. */
export const COMMITMENT_DIGEST_DOMAIN_MEMBER = "commitment_digest_domain";
/** The Gate block's trailer marker. */
export const GATE_TRAILER = 0x05;
/** The governing-document trailer's marker (field 11, and under v6 field 12). */
export const GOVERNING_TRAILER = 0x06;
/** The two envs a v6 record may be sealed in, matched byte for byte (case-sensitive, ASCII). */
export const FLOW_ENVS = ["sandbox", "live"] as const;
export type FlowEnv = (typeof FLOW_ENVS)[number];

/** Which commitment digest a record is recomputed under. */
export type CommitmentDigestVersion = "v5" | "v6";
/** The scheme a trailer reader applies: a version, or `null` for the scheme-free decode (both `0x06` body
 * versions accepted and reported; the caller applies the scheme rules once it knows the scheme). */
export type TrailerScheme = CommitmentDigestVersion | null;

/** A refusal under the v6 / Gate-block specs. It refuses the whole commitment, before anything is hashed.
 * `rule` names the spec rule this implementation hit first; it is ADVISORY (spec §Refusal rules): where an
 * input breaks several rules, another conforming port may name a different one. Only the refusal is
 * normative. */
export class CommitmentRefusedError extends Error {
  readonly rule: string;
  constructor(rule: string, detail?: string) {
    super(detail ? `${rule}: ${detail}` : rule);
    this.name = "CommitmentRefusedError";
    this.rule = rule;
  }
}

// Interface merging (same module): a commitment may now carry its raw trailers. Declared here, beside the
// v6 code, rather than in the interface above, so the v5 half of this file keeps its line numbers.
export interface Commitment {
  /** The raw `0x05` (Gate block) and `0x06` (governing document) trailer bytes the sealed commitment
   * appends, in sequence order — bytes, a number array or hex. When present, a verifier derives fields
   * 10-12 from these bytes only (VG1), under the scheme statement selection chose; `""` means a record with
   * neither trailer. Absent (`undefined` or `null`) keeps the pre-W2 behaviour: v5 frames fields 10 and 11
   * from `certificate_digest` / `governing_doc_sha256`; the v6 digest functions take field 11 from
   * `governing_doc_sha256` (the digest-only path), but `verifyTct` reads absent as `""` under v6, so fields
   * 10-12 come from the trailers only. No other marker is carried: `0x01`-`0x04` and `0x07` are refused. */
  trailers?: DigestBytes | null;
  /** The served Gate block (`Commitment.gate = 13`, `GateRecord.body`): the exact `0x05` body, never a
   * digest of it. A served projection: with no `trailers`, {@link verifyTct} rebuilds the v6 trailer run
   * from it, `governing_doc_sha256` and `env` ({@link servedCommitmentTrailers}, #420). v5 refuses it. */
  gate_body?: DigestBytes | null;
  /** The served env (`Commitment.env = 14`): exactly `"sandbox"` or `"live"`, or absent. A served
   * projection, read like `gate_body`; v5 refuses it (`v5_refuses_env`). */
  env?: string | null;
}

/** The raw v6 `0x05` / `0x06` trailer run a served `seam.api.v1.Commitment` projects (#420).
 *
 * `Commitment` carries no raw trailers. It carries `gate = 13` (`GateRecord.body`, the exact `0x05` body),
 * `governing_doc_sha256 = 11` and `env = 14`, and that projection is lossless under v6: the `0x06` body v2
 * is exactly `0x02 ‖ doc ‖ env slot`. This rebuilds the run (empty when the record has neither trailer); a
 * verifier then decodes it under every v6 rule ({@link decodeCommitmentTrailers}), so field 10 is still its
 * own `seam-gate-digest:v1` over the body (VG1) and a Gate block must match the governing env. Nothing served
 * is trusted: every value is hashed into the digest the TCT signs. v6 only. Refuses an env without a doc
 * (`env_without_governing_doc`), an env other than `sandbox`/`live`, and a doc that is not 32 bytes. */
export function servedCommitmentTrailers(
  gateBody: DigestBytes | null | undefined,
  governingDocSha256: DigestBytes | null | undefined,
  env: string | null | undefined,
): Uint8Array {
  const parts: Uint8Array[] = [];
  const run = (marker: number, body: Uint8Array) => {
    const head = new Uint8Array(5);
    head[0] = marker;
    new DataView(head.buffer).setUint32(1, body.length, true);
    parts.push(head, body);
  };
  if (gateBody !== undefined && gateBody !== null) run(GATE_TRAILER, digestBytes(gateBody, "gate_body"));
  const e = env === undefined || env === null ? null : envOfString(env);
  if (governingDocSha256 === undefined || governingDocSha256 === null) {
    if (e !== null) refuse("env_without_governing_doc");
    return concat(...parts);
  }
  const doc = digestBytes(governingDocSha256, "governing_doc_sha256");
  if (doc.length !== 32) refuse("slot_length_not_32", `governing_doc_sha256 is ${doc.length} bytes`);
  run(GOVERNING_TRAILER, concat(new Uint8Array([2]), doc, envSlot(e)));
  return concat(...parts);
}

/** The digest {@link verifyTct} compares, under the selected version only. Under v6 fields 10-12 come from
 * the raw `trailers` only (VG1); a commitment without them is a served one, whose `gate_body` /
 * `governing_doc_sha256` / `env` projection is rebuilt into the trailers ({@link servedCommitmentTrailers}).
 * Under v5 a served Gate block or env refuses. */
function tctCommitmentDigest(version: CommitmentDigestVersion, commitment: Commitment): string {
  const { gate_body, env, ...c } = commitment;
  const hasGate = gate_body !== undefined && gate_body !== null;
  const hasEnv = env !== undefined && env !== null;
  if (version === "v6") {
    if (c.trailers !== undefined && c.trailers !== null) {
      // The raw trailers are the only source: a served projection beside them is refused, never compared.
      if (hasGate || hasEnv) refuse("served_projection_beside_trailers", "gate_body / env beside raw trailers");
      return commitmentDigestUnder(version, c);
    }
    const trailers = servedCommitmentTrailers(gate_body, c.governing_doc_sha256, env);
    return commitmentDigestUnder(version, { ...c, trailers, governing_doc_sha256: null });
  }
  if (hasGate) refuse("v5_refuses_gate_block");
  if (hasEnv) refuse("v5_refuses_env");
  return commitmentDigestUnder(version, c);
}

function refuse(rule: string, detail?: string): never {
  throw new CommitmentRefusedError(rule, detail);
}

const STRICT_UTF8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** A strict cursor over one body; every overrun refuses with `truncated`. */
class StrictReader {
  pos = 0;
  constructor(
    private readonly b: Uint8Array,
    private readonly truncated: string,
  ) {}
  get remaining(): number {
    return this.b.length - this.pos;
  }
  take(n: bigint | number): Uint8Array {
    // Compared as bigint: a be64 length of 2^64-1 is past the body, never a wrapped small number.
    if (BigInt(n) > BigInt(this.remaining)) refuse(this.truncated);
    const k = Number(n);
    const out = this.b.subarray(this.pos, this.pos + k);
    this.pos += k;
    return out;
  }
  u8(): number {
    return this.take(1)[0];
  }
  be64(): bigint {
    const b = this.take(8);
    return new DataView(b.buffer, b.byteOffset, 8).getBigUint64(0, false);
  }
  framed(): Uint8Array {
    return this.take(this.be64());
  }
  done(rule: string): void {
    if (this.remaining !== 0) refuse(rule);
  }
}

/** The env rule on raw bytes: exactly `sandbox` or `live`. Non-ASCII and non-UTF-8 bytes fail it too. */
function envOfBytes(raw: Uint8Array): FlowEnv {
  for (const e of FLOW_ENVS) if (raw.length === e.length && Buffer.from(raw).toString("latin1") === e) return e;
  return refuse("env_not_sandbox_or_live");
}

function envOfString(env: unknown): FlowEnv {
  if (typeof env === "string" && (FLOW_ENVS as readonly string[]).includes(env)) return env as FlowEnv;
  return refuse("env_not_sandbox_or_live", JSON.stringify(env));
}

/** `0x00` when absent, else `0x01 ‖ be64(32) ‖ 32 bytes`; a present length other than 32 refuses. */
function slot32(v: DigestBytes | null | undefined, what: string): Uint8Array {
  if (v === undefined || v === null) return new Uint8Array([0]);
  const b = digestBytes(v, what);
  if (b.length !== 32) refuse("slot_length_not_32", `${what} is ${b.length} bytes`);
  return concat(new Uint8Array([1]), frame(b));
}

function envSlot(env: FlowEnv | null): Uint8Array {
  return env === null ? new Uint8Array([0]) : concat(new Uint8Array([1]), frame(enc.encode(env)));
}

// ── The Gate block v1 (`0x05`) ──

export type GateStatus = "answered" | "unavailable";
export type GateOnOutage = "refuse_seal" | "seal_gate_unavailable";
/** Byte 4 (`invalid_response`) is reserved and refused: an unverifiable answer is never sealed. */
export type GateUnavailableReason = "timeout" | "connect" | "http_5xx" | "circuit_open" | "token_mint";

const GATE_STATUS: Record<number, GateStatus> = { 1: "answered", 2: "unavailable" };
const GATE_ON_OUTAGE: Record<number, GateOnOutage> = { 1: "refuse_seal", 2: "seal_gate_unavailable" };
const GATE_REASON: Record<number, GateUnavailableReason> = {
  1: "timeout",
  2: "connect",
  3: "http_5xx",
  5: "circuit_open",
  6: "token_mint",
};

interface GateBlockCommon {
  attempt_id: string;
  domain: string;
  flow_id: string;
  env: FlowEnv;
  timeout_ms: bigint;
  on_outage: GateOnOutage;
  requested_at_ms: bigint;
}
/** decision-api answered: its signed receipt, verbatim. `certificate_jcs` is `null` iff the sealed
 * certificate frame is empty (route). The receipt is framed, never parsed (VG2 is a W5 check). */
export interface GateBlockAnswered extends GateBlockCommon {
  status: "answered";
  receipt_jcs: string;
  key_id: string;
  /** The raw 64-byte Ed25519 signature, never the base64url text. */
  signature: Uint8Array;
  certificate_jcs: string | null;
}
/** Gate was unavailable, under the `seal_gate_unavailable` policy. */
export interface GateBlockUnavailable extends GateBlockCommon {
  status: "unavailable";
  reason: GateUnavailableReason;
  given_up_at_ms: bigint;
}
/** A decoded Gate body v1. Every `be64` field is a `bigint`. */
export type GateBlock = GateBlockAnswered | GateBlockUnavailable;

function gateText(r: StrictReader): string {
  const raw = r.framed();
  let out: string;
  try {
    out = STRICT_UTF8.decode(raw);
  } catch {
    return refuse("gate_text_not_utf8");
  }
  if (out.length === 0) refuse("gate_text_empty");
  return out;
}

/** Strictly decode a Gate body v1 (the `0x05` trailer's body), applying every `gate_*` rule of
 * `seam-gate-block.v1.md`. Throws {@link CommitmentRefusedError}; never returns a partial block. */
export function decodeGateBody(body: DigestBytes): GateBlock {
  const b = digestBytes(body, "gate_body");
  if (b.length === 0) refuse("gate_body_empty");
  const r = new StrictReader(b, "gate_body_truncated");
  if (r.u8() !== 0x01) refuse("gate_body_unknown_version");
  const status = GATE_STATUS[r.u8()] ?? refuse("gate_status_invalid");
  const attempt_id = gateText(r);
  const domain = gateText(r);
  const flow_id = gateText(r);
  const env = envOfBytes(r.framed());
  const timeout_ms = r.be64();
  const onOutageByte = r.u8();
  const on_outage = GATE_ON_OUTAGE[onOutageByte] ?? refuse("gate_on_outage_invalid");
  const requested_at_ms = r.be64();
  const common: GateBlockCommon = { attempt_id, domain, flow_id, env, timeout_ms, on_outage, requested_at_ms };
  let block: GateBlock;
  if (status === "answered") {
    const receipt_jcs = gateText(r);
    const key_id = gateText(r);
    const signature = r.framed();
    if (signature.length !== 64) refuse("gate_signature_length", `${signature.length} bytes`);
    const cert = r.framed();
    let certificate_jcs: string | null = null;
    if (cert.length > 0) {
      try {
        certificate_jcs = STRICT_UTF8.decode(cert);
      } catch {
        refuse("gate_text_not_utf8");
      }
    }
    block = { ...common, status, receipt_jcs, key_id, signature: Uint8Array.from(signature), certificate_jcs };
  } else {
    if (onOutageByte === 1) refuse("gate_unavailable_under_refuse_seal");
    const reasonByte = r.u8();
    if (reasonByte === 4) refuse("gate_reason_reserved");
    const reason = GATE_REASON[reasonByte] ?? refuse("gate_reason_invalid");
    block = { ...common, status, reason, given_up_at_ms: r.be64() };
  }
  r.done("gate_body_trailing_bytes");
  return block;
}

/** `seam-gate-digest:v1` — `SHA-256(be64(19) ‖ "seam-gate-digest:v1" ‖ gate_body)`, the body hashed whole
 * (its version byte included; the trailer's marker and `u32le` length are not). It hashes, it does not
 * decode: a verifier decodes the body first ({@link decodeGateBody}, which {@link decodeCommitmentTrailers}
 * does) and frames field 10 only from this recomputation (VG1). */
export function gateDigest(body: DigestBytes): Uint8Array {
  return sha256(concat(frame(enc.encode(GATE_DIGEST_DOMAIN)), digestBytes(body, "gate_body")));
}

// ── The `0x06` body and the trailer sequence ──

/** The `0x05` / `0x06` part of a commitment's trailer sequence, decoded. `field_10`/`field_11`/`field_12`
 * are the encoded digest fields (`0x00`, or `0x01 ‖ F(value)`). `field_12` is present under v6, and in a
 * scheme-free decode of a `0x06` body v2; v5 has no field 12. */
export interface CommitmentTrailers {
  field_10: Uint8Array;
  field_11: Uint8Array;
  field_12?: Uint8Array;
  /** The `0x06` body version read (`1` or `2`), `null` with no `0x06` trailer. */
  governing_body_version: 1 | 2 | null;
  gate_block: GateBlock | null;
  /** `seam-gate-digest:v1` recomputed over the `0x05` body; `null` with no Gate block. */
  gate_digest: Uint8Array | null;
  governing_doc_sha256: Uint8Array | null;
  env: FlowEnv | null;
}

function decodeGoverningBody(
  body: Uint8Array,
  scheme: TrailerScheme,
): { version: 1 | 2; doc: Uint8Array; env: FlowEnv | null } {
  if (body.length === 0) refuse("governing_body_empty");
  const version = body[0];
  if (version !== 1 && version !== 2) refuse("governing_body_unknown_version", `0x${version.toString(16)}`);
  if (scheme === "v5" && version === 2) refuse("v5_refuses_governing_body_v2");
  if (scheme === "v6" && version === 1) refuse("v6_refuses_governing_body_v1");
  if (version === 1) {
    if (body.length !== 33) refuse("governing_body_length", `${body.length} bytes`);
    return { version, doc: Uint8Array.from(body.subarray(1)), env: null };
  }
  const r = new StrictReader(body.subarray(1), "governing_body_truncated");
  const doc = Uint8Array.from(r.take(32));
  if (r.remaining === 0) refuse("env_presence_missing");
  const presence = r.u8();
  let env: FlowEnv | null = null;
  if (presence === 0x01) env = envOfBytes(r.framed());
  else if (presence !== 0x00) refuse("env_presence_invalid");
  r.done("governing_body_trailing_bytes");
  return { version, doc, env };
}

/** Decode the `0x05` / `0x06` trailer run of a commitment under `scheme`.
 *
 * Applies the trailer-sequence rules (markers strictly increasing, an unknown marker refused, nothing after
 * the last trailer), the strict Gate decoder ({@link decodeGateBody}) for `0x05`, the `0x06` body v1/v2
 * rules, and `gate_env_binding` (a `0x05` only beside a `0x06` v2 env equal to the Gate body's env). On top
 * come the scheme's rules: `v5` refuses a `0x05` and a body v2; `v6` refuses a body v1; `null` is the
 * scheme-free decode, which accepts both body versions and reports which it read. `0x01`-`0x04` and `0x07`
 * are legal commitment trailers but are not carried in this input, so they refuse here
 * (`marker_not_carried`); the selection trailer stays the `selection` / `selection_digest` input, as in v5.
 * Throws {@link CommitmentRefusedError}. */
export function decodeCommitmentTrailers(trailers: DigestBytes, scheme: TrailerScheme): CommitmentTrailers {
  if (scheme !== "v5" && scheme !== "v6" && scheme !== null) throw new TypeError(`unknown scheme ${String(scheme)}`);
  const tail = digestBytes(trailers, "trailers");
  let pos = 0;
  let last = 0;
  let gateBody: Uint8Array | null = null;
  let gate_block: GateBlock | null = null;
  let governing: { version: 1 | 2; doc: Uint8Array; env: FlowEnv | null } | null = null;
  while (pos < tail.length) {
    const marker = tail[pos];
    if (marker <= last) refuse("marker_order", `0x${marker.toString(16)} after 0x${last.toString(16)}`);
    last = marker;
    if (marker !== GATE_TRAILER && marker !== GOVERNING_TRAILER) {
      if (marker >= 0x01 && marker <= 0x07) refuse("marker_not_carried", `0x0${marker}`);
      refuse("unknown_marker", `0x${marker.toString(16)}`);
    }
    if (marker === GATE_TRAILER && scheme === "v5") refuse("v5_refuses_gate_block");
    const truncated = marker === GATE_TRAILER ? "gate_trailer_truncated" : "governing_trailer_truncated";
    if (pos + 5 > tail.length) refuse(truncated);
    const n = new DataView(tail.buffer, tail.byteOffset + pos + 1, 4).getUint32(0, true);
    if (pos + 5 + n > tail.length) refuse(truncated);
    const body = tail.subarray(pos + 5, pos + 5 + n);
    pos += 5 + n;
    if (marker === GATE_TRAILER) {
      gateBody = Uint8Array.from(body);
      gate_block = decodeGateBody(gateBody);
    } else {
      governing = decodeGoverningBody(body, scheme);
    }
  }
  if (gate_block !== null && (governing === null || governing.env === null || governing.env !== gate_block.env))
    refuse("gate_env_binding");
  const gate_digest = gateBody === null ? null : gateDigest(gateBody);
  const out: CommitmentTrailers = {
    field_10: slot32(gate_digest, "gate_digest"),
    field_11: slot32(governing?.doc ?? null, "governing_doc_sha256"),
    governing_body_version: governing?.version ?? null,
    gate_block,
    gate_digest,
    governing_doc_sha256: governing?.doc ?? null,
    env: governing?.env ?? null,
  };
  if (scheme === "v6" || (scheme === null && governing?.version === 2)) out.field_12 = envSlot(out.env);
  return out;
}

// ── The digest ──

/** Fields 10 and 12 of a v6 digest, given directly (the digest-only path, for a caller that already holds
 * them; a verifier derives them from {@link Commitment.trailers} instead). */
export interface CommitmentDigestV6Fields {
  /** Field 10: `seam-gate-digest:v1` of the `0x05` body (32 bytes), or absent for no Gate. */
  gate_digest?: DigestBytes | null;
  /** Field 12: exactly `"sandbox"` or `"live"`, or absent. The empty string is a refusal, not absence. */
  env?: string | null;
}

/** `seam-commitment-digest:v6` (hex): v5's fields 0-11 under the `:v6` tag, field 10 defined as the Gate
 * digest, plus field 12, the env: `ENC(12) = 0x00 | 0x01 ‖ F(env)`.
 *
 * Fields 0-9 and 11 come from `c` exactly as {@link seamCommitmentDigest} frames them (field 9 from
 * `selection` / `selection_digest`, field 11 from `governing_doc_sha256`); fields 10 and 12 come from
 * `fields`. Refuses before hashing ({@link CommitmentRefusedError}): a present slot that is not 32 bytes
 * (`slot_length_not_32`), an env other than exactly `sandbox`/`live` (`env_not_sandbox_or_live`), an env
 * without a governing doc (`env_without_governing_doc`), a `certificate_digest` (v5's opaque field 10,
 * which v6 replaces with `gate_digest`), and a commitment carrying `trailers` (derive those with
 * {@link commitmentDigestUnder}, never beside them). */
export function seamCommitmentDigestV6(c: Commitment, fields: CommitmentDigestV6Fields = {}): string {
  if (c.trailers !== undefined && c.trailers !== null)
    throw new TypeError("a commitment carrying trailers is digested by commitmentDigestUnder, which derives fields 10-12 from them");
  if (c.certificate_digest !== undefined && c.certificate_digest !== null)
    refuse("certificate_digest_under_v6", "v6 field 10 is the Gate digest: pass fields.gate_digest");
  const env = fields.env === undefined || fields.env === null ? null : envOfString(fields.env);
  if (env !== null && (c.governing_doc_sha256 === undefined || c.governing_doc_sha256 === null))
    refuse("env_without_governing_doc");
  // Slots first, so every refusal lands before anything is hashed.
  const f9 = c.selection === undefined || c.selection === null ? slot32(c.selection_digest, "selection_digest") : selectionSlot(c);
  const f10 = slot32(fields.gate_digest, "gate_digest");
  const f11 = slot32(c.governing_doc_sha256, "governing_doc_sha256");
  const supersedes = c.supersedes;
  const parts = [
    frame(enc.encode(COMMITMENT_DIGEST_DOMAIN_V6)),
    frame(utf8Field(c.id, "id")),
    frame(utf8Field(c.action, "action")),
    frame(utf8Field(c.authority, "authority")),
    supersedes === undefined || supersedes === null
      ? new Uint8Array([0])
      : concat(new Uint8Array([1]), frame(utf8Field(supersedes, "supersedes"))),
    frame(utf8Field(c.auth_method, "auth_method")),
    frame(utf8Field(c.trust_basis, "trust_basis")),
    frame(utf8Field(c.committer || "", "committer")),
    frame(commitmentExplanationDigest(c)),
    f9,
    f10,
    f11,
    envSlot(env),
  ];
  return Buffer.from(sha256(concat(...parts))).toString("hex");
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
}

/** The commitment digest (hex) under ONE selected version — never both, never a fallback.
 *
 * With `c.trailers` present, fields 10-12 are derived from those bytes only, under that version's trailer
 * rules ({@link decodeCommitmentTrailers}); a `governing_doc_sha256` given beside them must equal the
 * trailer's (or it refuses), and `certificate_digest` must be absent under v6. Without trailers, `fields`
 * may give fields 10 and 12 directly (the digest-only path). Under v5, an env refuses (`v5_refuses_env`) and
 * so does a Gate digest (`v5_refuses_gate_block`); a v5 commitment without trailers is exactly
 * {@link seamCommitmentDigest}. Throws {@link CommitmentRefusedError}. */
export function commitmentDigestUnder(
  version: CommitmentDigestVersion,
  c: Commitment,
  fields: CommitmentDigestV6Fields = {},
): string {
  if (version !== "v5" && version !== "v6") throw new TypeError(`unknown commitment digest version ${String(version)}`);
  const hasFields =
    (fields.env !== undefined && fields.env !== null) || (fields.gate_digest !== undefined && fields.gate_digest !== null);
  if (c.trailers === undefined || c.trailers === null) {
    if (version === "v6") return seamCommitmentDigestV6(c, fields);
    if (fields.env !== undefined && fields.env !== null) refuse("v5_refuses_env");
    if (fields.gate_digest !== undefined && fields.gate_digest !== null) refuse("v5_refuses_gate_block");
    return seamCommitmentDigest(c);
  }
  if (hasFields) throw new TypeError("fields 10 and 12 come from trailers when the commitment carries them, never beside them");
  const t = decodeCommitmentTrailers(c.trailers, version);
  const given = c.governing_doc_sha256;
  if (given !== undefined && given !== null) {
    const b = digestBytes(given, "governing_doc_sha256");
    if (t.governing_doc_sha256 === null || !sameBytes(b, t.governing_doc_sha256))
      refuse("governing_doc_mismatch", "governing_doc_sha256 differs from the 0x06 trailer's");
  }
  const { trailers: _trailers, ...rest } = c;
  const base: Commitment = { ...rest, governing_doc_sha256: t.governing_doc_sha256 };
  if (version === "v5") return seamCommitmentDigest(base);
  return seamCommitmentDigestV6(base, {
    gate_digest: t.gate_digest,
    env: t.env,
  });
}

// ── Statement selection ──

const LOWER_HEX_64 = /^[0-9a-f]{64}$/;

/** The statement object (already parsed, duplicates already refused) → v5 or v6, by exact member set. */
function selectFromStatementObject(stmt: unknown): CommitmentDigestVersion {
  if (!isJsonObject(stmt)) refuse("statement_not_object");
  const keys = Object.keys(stmt);
  const has = (k: string) => Object.prototype.hasOwnProperty.call(stmt, k);
  let version: CommitmentDigestVersion;
  if (keys.length === 2 && has("type") && has("commitment_digest")) {
    version = "v5";
  } else if (keys.length === 3 && has("type") && has("commitment_digest") && has(COMMITMENT_DIGEST_DOMAIN_MEMBER)) {
    if (stmt[COMMITMENT_DIGEST_DOMAIN_MEMBER] !== COMMITMENT_DIGEST_DOMAIN_V6) refuse("statement_domain_not_v6");
    version = "v6";
  } else {
    return refuse("statement_member_set", keys.join(","));
  }
  if (stmt.type !== "seam:commitment") refuse("statement_type");
  const d = stmt.commitment_digest;
  if (typeof d !== "string" || !LOWER_HEX_64.test(d)) refuse("statement_digest_not_lowercase_hex");
  return version;
}

/** Parse raw JSON, refusing malformed text and a duplicate member name at ANY depth. Duplicates are found
 * on the raw text (`JSON.parse` keeps the last of two), names compared after unescaping. */
function parseStatementJson(raw: string): unknown {
  if (typeof raw !== "string") throw new TypeError("the statement must be raw JSON text");
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    return refuse("statement_not_json");
  }
  if (jsonHasDuplicateKey(raw)) refuse("statement_duplicate_member");
  return value;
}

/** Select the commitment digest version from a TCT's raw `ext` JSON text (v6 spec §Verifiers: choosing v5
 * or v6). The statement is `ext["com.zer07labs.seam"]`; members exactly `{type, commitment_digest}` select
 * v5, exactly `{type, commitment_digest, commitment_digest_domain}` with the domain the string
 * `seam-commitment-digest:v6` select v6. A duplicate member anywhere in `ext` (found on the raw text,
 * compared after unescaping), any other member set or domain value, a `type` other than `seam:commitment`,
 * or a digest that is not 64 lowercase hex refuses ({@link CommitmentRefusedError}). */
export function selectCommitmentVersion(extRawJson: string): CommitmentDigestVersion {
  const ext = parseStatementJson(extRawJson);
  if (!isJsonObject(ext)) refuse("statement_not_object");
  if (!Object.prototype.hasOwnProperty.call(ext, COMMITMENT_EXT_KEY)) refuse("statement_missing");
  return selectFromStatementObject(ext[COMMITMENT_EXT_KEY]);
}

/** {@link selectCommitmentVersion} entered from the raw statement object text itself. */
export function selectCommitmentVersionFromStatement(statementRawJson: string): CommitmentDigestVersion {
  return selectFromStatementObject(parseStatementJson(statementRawJson));
}
