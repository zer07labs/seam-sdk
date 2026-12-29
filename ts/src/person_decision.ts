// `seam-person-decision-v1`: a person's signed decision on a routed case, and the reader rule for a record
// sealed `person_decided` (Gate seal kind 6; person-decision-runtime T2/T3).
//
// Spec (seam-runtime, frozen): `docs/specs/person-decision.v1.md`. Vectors:
// `conformance/person_decision_v1_vector.json` (the byte constructions, both signature algorithms and the
// offline window) and `conformance/v7/person_decision_records.json` (runtime-minted records). Python twin:
// `seam_sdk._person_decision`. The byte constructions and the signature check live in `crypto.ts`
// (`personDecisionContent`, `personDecisionSigned`, `personDecisionSignatureOk`,
// `personDecisionOfflineWindowHolds`), because the voter check branches on the entry's kind.

import { ed25519 } from "@noble/curves/ed25519";
import { p256 } from "@noble/curves/p256";
import { sha256 } from "@noble/hashes/sha256";
import { CommitmentRefusedError } from "./commitment_refused.js";
import {
  P256_AID_PREFIX,
  PERSON_DECISION_DEFAULT_LIFETIME_MS,
  PERSON_DECISION_KIND,
  PERSON_DECISION_MAX_LIFETIME_MS_DEFAULT,
  aidFromPubkey,
  personDecisionContent,
  personDecisionSigned,
  type ExplanationEntryInput,
  type VoterPopProof,
} from "./crypto.js";
import { factsOf } from "./gate_facts.js";
import {
  checkSealKind,
  decodeGateSealBody,
  isPersonSealKind,
  type GateSealBody,
  type PersonSealKind,
} from "./gate_v3.js";
import { InvalidDecisionIdError, formatDecisionId, parseDecisionId, type DecisionIdV2 } from "./ids.js";

// ── the sign helper ──────────────────────────────────────────────────────────────────────────────────

/** A signed person decision, ready for `submitCommit(..., { prepareId, decisionId, personDecisions: [p] })`.
 * The `VoterProof.pop` parts ({@link VoterPopProof}) plus the `PersonDecision` fields; `contentDigest` is the
 * `content` signed (the runtime rebuilds it from its own state and refuses a mismatch). */
export interface PersonDecisionProof extends VoterPopProof {
  participant: string;
  reason: string;
  contentDigest: Uint8Array;
}

/** The person's own enrolled `voter` key: a 32-byte Ed25519 seed (bare or `{ ed25519 }`), or a 32-byte
 * P-256 private scalar (`{ p256 }`, ES256, low-S). */
export type PersonDecisionKey = Uint8Array | { ed25519: Uint8Array } | { p256: Uint8Array };

/** What a person decides on, and where: see {@link signPersonDecision}. */
export interface PersonDecisionFields {
  tenant: string;
  namespace: string;
  decisionId: string;
  caseDigest: string | Uint8Array;
  action: string;
  issuer: string;
  participant: string;
  reason?: string;
  issuedAtMs?: number | bigint;
  expiresAtMs?: number | bigint;
  audience?: string;
}

function isV2(id: ReturnType<typeof parseDecisionId>): id is DecisionIdV2 {
  return "form" in id && id.form === 2;
}

function u64(name: string, v: number | bigint): bigint {
  if (typeof v === "number" && !Number.isSafeInteger(v)) throw new RangeError(`${name} must be a safe integer or a bigint`);
  if (typeof v !== "number" && typeof v !== "bigint") throw new TypeError(`${name} must be a number or bigint`);
  const b = BigInt(v);
  if (b < 0n || b >= 1n << 64n) throw new RangeError(`${name} must be in [0, 2^64 - 1]`);
  return b;
}

function to32(n: bigint): Uint8Array {
  return new Uint8Array(Buffer.from(n.toString(16).padStart(64, "0"), "hex"));
}

/** Sign a `seam-person-decision-v1` decision with the person's OWN enrolled `voter` key.
 *
 * `key` is the Ed25519 seed or the P-256 scalar ({@link PersonDecisionKey}); the voter AID is derived from it
 * (`aid:pubkey:ed25519:…` / `aid:pubkey:p256:<compressed point>`). `tenant` / `namespace` are the session's;
 * `decisionId` the canonical v2 decision id the commit seals under (`dec:{tenant}:{flow}:{l|s<v>}:{uuidv7}`);
 * `caseDigest` the routed answer's `inputs_hash` (`sha256:<hex>` or 32 raw bytes); `action` the action
 * committed; `issuer` the runtime's issuer AID; `participant` the deciding participant whose active `voter`
 * enrolment is this key. `audience` defaults to `seam-runtime`.
 *
 * `issuedAtMs` defaults to now and `expiresAtMs` to five minutes later. A window the runtime's default
 * admission would refuse is refused here (`RangeError`): `issued > expires`, or a lifetime over 15 minutes
 * ({@link PERSON_DECISION_MAX_LIFETIME_MS_DEFAULT}). Twin of Python `sign_person_decision`. */
export function signPersonDecision(key: PersonDecisionKey, f: PersonDecisionFields): PersonDecisionProof {
  let parsed: ReturnType<typeof parseDecisionId> | null = null;
  try {
    parsed = parseDecisionId(f.decisionId);
  } catch {
    parsed = null;
  }
  if (parsed === null || !isV2(parsed) || formatDecisionId(parsed) !== f.decisionId)
    throw new InvalidDecisionIdError(
      "a person decision names a canonical v2 decision id (dec:{tenant}:{flow}:{l|s<v>}:{uuidv7})",
    );
  const issued = u64("issuedAtMs", f.issuedAtMs ?? Date.now());
  const expires = u64("expiresAtMs", f.expiresAtMs ?? issued + BigInt(PERSON_DECISION_DEFAULT_LIFETIME_MS));
  if (issued > expires || expires - issued > BigInt(PERSON_DECISION_MAX_LIFETIME_MS_DEFAULT))
    throw new RangeError("person decision window must satisfy issuedAtMs <= expiresAtMs <= issuedAtMs + 15 min");
  const reason = f.reason ?? "";
  if (typeof key !== "object" || key === null)
    throw new TypeError("key must be an Ed25519 seed (Uint8Array or { ed25519 }) or { p256 } (a 32-byte scalar)");
  let sign: (msg: Uint8Array) => Uint8Array;
  let voterAid: string;
  if (key instanceof Uint8Array || "ed25519" in key) {
    const seed = key instanceof Uint8Array ? key : key.ed25519;
    if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new RangeError("an Ed25519 seed is 32 bytes");
    voterAid = aidFromPubkey(ed25519.getPublicKey(seed));
    sign = (msg) => ed25519.sign(msg, seed);
  } else if ("p256" in key) {
    const scalar = key.p256;
    if (!(scalar instanceof Uint8Array) || scalar.length !== 32) throw new RangeError("a P-256 private key is 32 bytes");
    voterAid = P256_AID_PREFIX + Buffer.from(p256.getPublicKey(scalar, true)).toString("base64url");
    // ES256 over one SHA-256 of `signed`, low-S (the runtime refuses the high-S twin), raw R ‖ S.
    sign = (msg) => {
      const sig = p256.sign(sha256(msg), scalar, { lowS: true });
      return new Uint8Array([...to32(sig.r), ...to32(sig.s)]);
    };
  } else {
    throw new TypeError("key must be an Ed25519 seed (Uint8Array or { ed25519 }) or { p256 } (a 32-byte scalar)");
  }
  const content = personDecisionContent(f.tenant, f.namespace, f.decisionId, f.caseDigest, f.action);
  const signed = personDecisionSigned(
    f.issuer,
    f.audience ?? "seam-runtime",
    voterAid,
    f.participant,
    content,
    issued,
    expires,
    reason,
  );
  return {
    participant: f.participant,
    reason,
    voterAid,
    issuedAtMs: issued,
    expiresAtMs: expires,
    signature: sign(signed),
    contentDigest: content,
  };
}

/** The HTTP `person_decisions` entry: `{ participant, proof: { pop: {...} }, reason }` (`signature` unpadded
 * base64url; the window a JSON number, refused past 2^53). */
export function personDecisionToRest(p: PersonDecisionProof): {
  participant: string;
  proof: { pop: { voter_aid: string; issued_at_ms: number; expires_at_ms: number; signature: string } };
  reason: string;
} {
  for (const [n, v] of [
    ["issuedAtMs", p.issuedAtMs],
    ["expiresAtMs", p.expiresAtMs],
  ] as const)
    if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new RangeError(`${n} exceeds 2^53 and cannot be carried as a JSON number`);
  return {
    participant: p.participant,
    proof: {
      pop: {
        voter_aid: p.voterAid,
        issued_at_ms: Number(p.issuedAtMs),
        expires_at_ms: Number(p.expiresAtMs),
        signature: Buffer.from(p.signature).toString("base64url"),
      },
    },
    reason: p.reason,
  };
}

// ── the reader rule ──────────────────────────────────────────────────────────────────────────────────

/** A record that breaks person-decision.v1's reader rule. `rule` is the spec's rule name:
 * `seal_person_decided_unchecked`, a {@link checkSealKind} rule, `route_without_person`,
 * `person_decisions_too_many`, `person_decision_without_route`, `person_decision_malformed` or
 * `person_decision_content_mismatch`. */
export class PersonRouteRefusedError extends CommitmentRefusedError {
  constructor(rule: string, detail?: string) {
    super(rule, detail);
    this.name = "PersonRouteRefusedError";
  }
}

/** The route of a record: `"person_decided"` for a valid kind 6, `"person_decided_in_outage"` for a valid kind
 * 7, `null` for any other record. */
export type PersonRoute = PersonSealKind | null;

/** The part of a sealed commitment the reader rule reads: the action and the explanation entries (kind
 * words, snake_case, as {@link ExplanationEntryInput}). */
export interface PersonRouteCommitment {
  action: string;
  explanation?: readonly ExplanationEntryInput[] | null;
}

/** What {@link checkPersonRoute} reads as a record's Gate seal body: the exact bytes (a `Uint8Array`, an
 * `ArrayBuffer`, or a list of byte values, the form a JSON fixture carries) or a body
 * {@link decodeGateSealBody} decoded. */
export type GateSealBodyInput = Uint8Array | ArrayBuffer | readonly number[] | GateSealBody;

const NOT_A_GATE_BODY =
  "gateBody must be the Gate seal body bytes (Uint8Array, ArrayBuffer or number[]) or a decoded GateSealBody";

/** The record's Gate seal body, strictly decoded. Bytes in any accepted form are decoded; a decoded body is
 * re-decoded from its own `raw` (the bytes the TCT binds) and must agree with it, so a hand-built object
 * cannot claim another seal kind. Anything else throws: a value this reader cannot read is never read as an
 * ungated record (`null`), which would leave a `person_decided` seal unchecked. */
function gateOf(gateBody: GateSealBodyInput | null | undefined): GateSealBody | null {
  if (gateBody === null || gateBody === undefined) return null;
  if (gateBody instanceof Uint8Array) return decodeGateSealBody(gateBody);
  if (gateBody instanceof ArrayBuffer) return decodeGateSealBody(new Uint8Array(gateBody));
  if (Array.isArray(gateBody)) {
    if (!gateBody.every((x) => typeof x === "number" && Number.isInteger(x) && x >= 0 && x <= 255))
      throw new TypeError(NOT_A_GATE_BODY);
    return decodeGateSealBody(Uint8Array.from(gateBody));
  }
  const claimed = gateBody as Partial<GateSealBody>;
  if (typeof claimed !== "object" || !(claimed.raw instanceof Uint8Array)) throw new TypeError(NOT_A_GATE_BODY);
  const gate = decodeGateSealBody(claimed.raw);
  if (
    claimed.version !== gate.version ||
    claimed.seal_kind !== gate.seal_kind ||
    claimed.unit_ref !== gate.unit_ref ||
    claimed.answered !== gate.answered
  )
    throw new TypeError("gateBody disagrees with its own raw bytes: not a decoded GateSealBody");
  return gate;
}

function recordBytes(v: unknown): Uint8Array | null {
  if (v instanceof Uint8Array) return v;
  if (typeof v === "string") return /^([0-9a-fA-F]{2})*$/.test(v) ? new Uint8Array(Buffer.from(v, "hex")) : null;
  if (Array.isArray(v) && v.every((x) => typeof x === "number" && Number.isInteger(x) && x >= 0 && x <= 255))
    return Uint8Array.from(v as number[]);
  return null;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => b[i] === x);
}

/** person-decision.v1's reader rule over a record (seam-runtime `person_reader::check_person_route`, same
 * rules, same order). Returns `"person_decided"` for a valid kind 6, `null` for any other record; throws
 * {@link PersonRouteRefusedError} naming the first rule broken.
 *
 * A record sealed in an outage of the model (seal kind 7, a Gate body v4) has the same rule, over the body's own
 * `case_digest`, and returns `"person_decided_in_outage"`. The person's choice is proven; that the model was out
 * is the server's statement.
 *
 * `gateBody` is the record's Gate seal body (v2/v3 bytes as a `Uint8Array`, `ArrayBuffer` or `number[]`, or
 * a decoded {@link GateSealBody}, re-decoded from its `raw`; `null` for an ungated record). Undecodable bytes
 * throw {@link GateBlockRefusedError}; any other value throws `TypeError`, never reads as ungated. `commitment` is the sealed
 * commitment (`action` and the `explanation` entries). `decisionId` is the decision id the record is BOUND
 * to (a verified TCT's `jti` names it), never `Commitment.id`; `null` when there is none, and then every
 * kind 6 is `seal_person_decided_unchecked`.
 *
 * SDK addition: with `opts.namespace` (the caller's expected namespace), the entry's record must name it,
 * else `person_decision_content_mismatch`: a record header carries no namespace, so only the caller can
 * bind it.
 *
 * This is the rule only: the entry's signature and offline window are the voter check's
 * ({@link commitmentVotersFailure} / {@link verifyCommitmentVoters} with `personReader: true`); run both.
 * Twin of Python `check_person_route`. */
export function checkPersonRoute(
  gateBody: GateSealBodyInput | null | undefined,
  commitment: PersonRouteCommitment,
  decisionId: string | null | undefined,
  opts: { namespace?: string | null } = {},
): PersonRoute {
  const gate = gateOf(gateBody);
  const action = commitment.action;
  const entries = (commitment.explanation ?? []).filter((e) => e.kind === PERSON_DECISION_KIND);
  const kind = gate === null ? null : gate.seal_kind;
  if (gate === null || !isPersonSealKind(kind)) {
    if (entries.length > 0) throw new PersonRouteRefusedError("person_decision_without_route");
    // An answered `answer` seal over a route. A block this reader cannot read is left to the readers that
    // already bind it (the TCT binds its bytes).
    if (kind === "answer" && gate !== null) {
      const f = factsOf(gate);
      if (f !== null && f.instruction === "escalate") throw new PersonRouteRefusedError("seal_answer_on_escalate");
    }
    return null;
  }
  let bound: DecisionIdV2 | null = null;
  if (typeof decisionId === "string") {
    try {
      const p = parseDecisionId(decisionId);
      bound = isV2(p) ? p : null;
    } catch {
      bound = null;
    }
  }
  if (bound === null) throw new PersonRouteRefusedError("seal_person_decided_unchecked");
  const decisionText = formatDecisionId(bound);
  let caseDigest: Uint8Array;
  if ("case_digest" in gate.body) {
    caseDigest = gate.body.case_digest;
    if (action === "") throw new PersonRouteRefusedError("seal_empty_action");
  } else {
    const facts = factsOf(gate);
    if (facts === null) throw new PersonRouteRefusedError("seal_person_decided_unchecked");
    caseDigest = facts.inputs_hash;
    try {
      checkSealKind("person_decided", decisionText, gate.unit_ref, action, facts);
    } catch (e) {
      if (e instanceof CommitmentRefusedError) throw new PersonRouteRefusedError(e.rule);
      throw e;
    }
  }
  if (entries.length === 0) throw new PersonRouteRefusedError("route_without_person");
  if (entries.length > 1) throw new PersonRouteRefusedError("person_decisions_too_many");
  const e = entries[0]!;
  const r = e.voter_verification;
  if (r === undefined || r === null) throw new PersonRouteRefusedError("person_decision_malformed");
  if (
    e.value !== action ||
    (e.proposal_id ?? "") !== "" ||
    (e.confidence !== undefined && e.confidence !== null) ||
    (e.rationale_ref !== undefined && e.rationale_ref !== null)
  )
    throw new PersonRouteRefusedError("person_decision_malformed");
  let content: Uint8Array | null;
  try {
    content = personDecisionContent(r.tenant, r.namespace, decisionText, caseDigest, action);
  } catch {
    content = null;
  }
  const sealed = recordBytes(r.content_digest);
  // The session fields are outside the person's signature: the record's session must be the bound
  // decision's, whatever voter check the caller runs.
  if (
    content === null ||
    sealed === null ||
    r.tenant !== bound.tenant ||
    r.session_id !== bound.sessionId ||
    !bytesEqual(sealed, content) ||
    (opts.namespace !== undefined && opts.namespace !== null && r.namespace !== opts.namespace)
  )
    throw new PersonRouteRefusedError("person_decision_content_mismatch");
  return kind;
}
