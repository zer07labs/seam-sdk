// The Gate body v2 and its tag-0x02 block (decision lifecycle L1-R: readers only).
//
// Specs (seam-runtime): `docs/specs/seam-gate-block.v2.md` (the body, `seam-gate-digest:v2`, the tag
// registry and the L0.5c Q1 prefix bytes) and `docs/specs/decision-lifecycle-rules.v1.md` §2 "Answer
// binding". Vectors: `conformance/v7/gate_block_tag02_vectors.json` (hub group `gate_block_tag02_vectors`)
// and `conformance/v7/gate_block_v2_vector.json` (the 0xFF framing vector). An independent reading, sharing
// no code with the runtime:
//
//     gate_body (v2) = u8(0x02) ‖ u8(status) ‖ be64(timeout_ms) ‖ u8(on_outage) ‖ be64(requested_at_ms)
//       answered:    ‖ u8(tag) ‖ payload                 (to the end of the body, 1..=65536 B)
//       unavailable: ‖ u8(reason) ‖ be64(given_up_at_ms) (the body ends here)
//     gate_digest_v2 = SHA-256(be64(19) ‖ "seam-gate-digest:v2" ‖ gate_body)
//
// Compact only: tag `0x02` carries decision-api's compact answer verbatim (it starts `0xD2 0x02`);
// `0x03..=0xFE` are unassigned and `0xFF` is test-only, and the sealable-block rule refuses all of them.
//
// Reader scope. `compactAnswerFacts` walks the compact answer only as far as `policy_digest`, which is all
// the answer-binding rule and the seal-kind cross-check (`checkSealKind`, `gate_v3.ts`) read. It does not
// verify decision-api's signature or anchor, and does not check the answer for canonical form: that is the
// answer verifier, not this reader.
//
// Every `be64` is a `bigint` (0..2^64-1 is legal), as in the Gate body v1 reader.

import { sha256 } from "@noble/hashes/sha256";
import { CommitmentRefusedError } from "./commitment_refused.js";

/** The version byte leading a Gate body v2 (inside the hashed body). */
export const GATE_BODY_V2 = 0x02;
/** The Gate body v2 digest's domain tag (19 ASCII bytes). */
export const GATE_DIGEST_DOMAIN_V2 = "seam-gate-digest:v2";
/** The largest answered block payload (the bytes after the tag). */
export const GATE_BLOCK_MAX_LEN = 65536;
/** Tag `0x02`: decision-api gate-response v2, the payload is its compact answer. */
export const GATE_BLOCK_TAG_DECISION_API_V2 = 0x02;
/** Tag `0xFF`: test and fixture blocks only; never sealable. */
export const GATE_BLOCK_TAG_TEST = 0xff;
/** decision-api's compact answer prefix (gate-response v2 §5.2). */
export const GATE_COMPACT_PREFIX: Uint8Array = Uint8Array.of(0xd2, 0x02);

/** A Gate body v2, sealable-block or answer-binding refusal. `rule` is the spec's rule name: `gate_v2_*` /
 * `gate_block_*` (decode and tag rule) or `answer_*` (binding). */
export class GateBlockRefusedError extends CommitmentRefusedError {
  constructor(rule: string, detail?: string) {
    super(rule, detail);
    this.name = "GateBlockRefusedError";
  }
}

function refuse(rule: string): never {
  throw new GateBlockRefusedError(rule);
}

export type GateV2Status = "answered" | "unavailable";
export type GateV2OnOutage = "refuse_seal" | "seal_gate_unavailable" | "escalate";
export type GateV2UnavailableReason =
  | "timeout"
  | "connect"
  | "http_5xx"
  | "circuit_open"
  | "token_mint"
  | "clock_fault"
  | "window_violation"
  | "stale_answer";

const STATUS: Record<number, GateV2Status> = { 1: "answered", 2: "unavailable" };
// v2 adds 3 (escalate) to v1's two values (L0.5c Q1). Gate body v1 still refuses it.
const ON_OUTAGE: Record<number, GateV2OnOutage> = { 1: "refuse_seal", 2: "seal_gate_unavailable", 3: "escalate" };
// v1's reasons plus, v2 only (L0.5c Q1), 7/8/10. 4 is reserved; 9 and 11+ are unassigned.
const REASON: Record<number, GateV2UnavailableReason> = {
  1: "timeout",
  2: "connect",
  3: "http_5xx",
  5: "circuit_open",
  6: "token_mint",
  7: "clock_fault",
  8: "window_violation",
  10: "stale_answer",
};
const REASON_RESERVED = 4;

interface GateBodyV2Common {
  timeout_ms: bigint;
  on_outage: GateV2OnOutage;
  requested_at_ms: bigint;
}
/** An answered body: one opaque block. {@link sealableAnswer} applies the tag rule. */
export interface GateBodyV2Answered extends GateBodyV2Common {
  status: "answered";
  tag: number;
  payload: Uint8Array;
}
/** An unavailable body (never under `refuse_seal`). */
export interface GateBodyV2Unavailable extends GateBodyV2Common {
  status: "unavailable";
  reason: GateV2UnavailableReason;
  given_up_at_ms: bigint;
}
/** One strictly decoded Gate body v2. */
export type GateBodyV2 = GateBodyV2Answered | GateBodyV2Unavailable;

/** A strict cursor; every overrun refuses with `refusal`. */
class Reader {
  pos = 0;
  constructor(
    readonly b: Uint8Array,
    readonly refusal: string,
  ) {}
  take(n: bigint | number): Uint8Array {
    if (BigInt(n) > BigInt(this.b.length - this.pos)) refuse(this.refusal);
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
}

function asBytes(b: Uint8Array, what: string): Uint8Array {
  if (!(b instanceof Uint8Array)) throw new TypeError(`${what} must be a Uint8Array`);
  return b;
}

/** Strictly decode a Gate body v2 (the `0x05` trailer's body, version byte included).
 *
 * Checks run in the runtime's order (`seam_types::gate::GateBodyV2::decode`): any overrun is
 * `gate_v2_truncated`; version, status and `on_outage` are checked as read; an answered block runs to the
 * end of the body; an outage under `refuse_seal` is refused before its reason is read. Throws
 * {@link GateBlockRefusedError}. */
export function decodeGateBodyV2(body: Uint8Array): GateBodyV2 {
  const b = asBytes(body, "gate_body");
  const r = new Reader(b, "gate_v2_truncated");
  if (r.u8() !== GATE_BODY_V2) refuse("gate_v2_unknown_version");
  const statusByte = r.u8();
  const status = STATUS[statusByte] ?? refuse("gate_v2_status_invalid");
  const timeout_ms = r.be64();
  const onOutageByte = r.u8();
  const on_outage = ON_OUTAGE[onOutageByte] ?? refuse("gate_v2_on_outage_invalid");
  const requested_at_ms = r.be64();
  if (status === "answered") {
    const tag = r.u8();
    const payload = b.subarray(r.pos);
    if (tag < 0x02) refuse("gate_block_tag_reserved");
    if (payload.length === 0) refuse("gate_block_payload_empty");
    if (payload.length > GATE_BLOCK_MAX_LEN) refuse("gate_block_payload_too_long");
    return { status, timeout_ms, on_outage, requested_at_ms, tag, payload: Uint8Array.from(payload) };
  }
  if (onOutageByte === 1) refuse("gate_v2_unavailable_under_refuse_seal");
  const reasonByte = r.u8();
  if (reasonByte === REASON_RESERVED) refuse("gate_v2_reason_reserved");
  const reason = REASON[reasonByte] ?? refuse("gate_v2_reason_invalid");
  const given_up_at_ms = r.be64();
  if (r.pos !== b.length) refuse("gate_v2_trailing_bytes");
  return { status, timeout_ms, on_outage, requested_at_ms, reason, given_up_at_ms };
}

/** `seam-gate-digest:v2` (32 raw bytes) over the WHOLE body, prefix and block:
 * `SHA-256(be64(19) ‖ "seam-gate-digest:v2" ‖ gate_body)`. The body is strictly decoded first, so a body the
 * runtime could not have sealed is refused, never hashed. */
export function gateDigestV2(body: Uint8Array): Uint8Array {
  const b = asBytes(body, "gate_body");
  decodeGateBodyV2(b);
  const domain = new TextEncoder().encode(GATE_DIGEST_DOMAIN_V2);
  const pre = new Uint8Array(8 + domain.length + b.length);
  new DataView(pre.buffer).setBigUint64(0, BigInt(domain.length), false);
  pre.set(domain, 8);
  pre.set(b, 8 + domain.length);
  return sha256(pre);
}

function startsWith(b: Uint8Array, prefix: Uint8Array): boolean {
  return b.length >= prefix.length && prefix.every((x, i) => b[i] === x);
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => b[i] === x);
}

/** The runtime boundary's tag rule (L0.5c Q2): return the compact answer of an answered tag-`0x02` block
 * whose payload starts `0xD2 0x02`. Refuses `gate_block_not_answered` (an unavailable body),
 * `gate_block_tag02_prefix` (tag 2, no prefix), `gate_block_tag_test` (`0xFF`) and
 * `gate_block_tag_unassigned` (`0x03..=0xFE`). A Gate body v3 (`gate_v3.ts`) reads the same way. */
export function sealableAnswer(
  gate: GateBodyV2 | { readonly status: "answered"; readonly tag: number; readonly payload: Uint8Array },
): Uint8Array {
  if (gate.status !== "answered") return refuse("gate_block_not_answered");
  if (gate.tag === GATE_BLOCK_TAG_DECISION_API_V2) {
    if (!startsWith(gate.payload, GATE_COMPACT_PREFIX)) refuse("gate_block_tag02_prefix");
    return gate.payload;
  }
  if (gate.tag === GATE_BLOCK_TAG_TEST) refuse("gate_block_tag_test");
  return refuse("gate_block_tag_unassigned");
}

export type GateUnitSource = "decision_id" | "business_event_id";

/** decision-api's closed `instruction.kind` table (gate-response v2 §5.2): the compact byte indexes it. */
export const INSTRUCTION_KINDS = ["delegate", "option", "escalate", "refuse"] as const;
/** The closed `explore.arm` table (gate-response v2 §2.4): the compact byte indexes it. */
export const EXPLORE_ARMS = ["explore", "control"] as const;
export type GateInstructionKind = (typeof INSTRUCTION_KINDS)[number];
export type GateExploreArm = (typeof EXPLORE_ARMS)[number];
// AUTHORITIES[1] in decision-api's compact symbol table: the `exploration` authority.
const AUTHORITY_EXPLORATION = 1;

/** The answer fields the binding rule and the seal-kind cross-check read, from a compact answer.
 * `unit_key_id` is set only for a `business_event_id` unit. A compact answer carries no domain (it is
 * decode context, v2 §5.2).
 *
 * `instruction` is the signed `instruction.kind` word ({@link INSTRUCTION_KINDS}); `explore_arm` is
 * `"explore"` / `"control"`, or `null` when the answer carries no `explore`. `revealed_draw` is
 * decision-lifecycle-rules.v1 §2 step 2's draw: action `automate`, authority `exploration` and arm
 * `explore` (an `advise` with `explore_skipped` also has arm `explore`, and is not one). */
export interface GateAnswerFacts {
  inputs_hash: Uint8Array;
  unit_source: GateUnitSource;
  unit_digest: Uint8Array;
  unit_key_id: string | null;
  policy_digest: Uint8Array;
  /** Lowercase hyphenated UUID text, or `null`. */
  prepare_id: string | null;
  explore: boolean;
  instruction: GateInstructionKind;
  explore_arm: GateExploreArm | null;
  /** The answer's authority is `exploration`, whether or not it carries `explore`. */
  by_exploration: boolean;
  revealed_draw: boolean;
  /** The answer's authority is exploration, with or without an `explore` block. */
  by_exploration: boolean;
}

/** What a seal binds the answer to (the request and the runtime's own state). Digests are 32 raw bytes.
 * `exploration` is an exploration seal (`explore_refused` / `explore_prepared`). */
export interface GateSealFacts {
  case_digest: Uint8Array;
  unit_source: string;
  unit_digest: Uint8Array;
  policy_digest: Uint8Array;
  domain: string;
  unit_key_id?: string | null;
  prepare_id?: string | null;
  exploration?: boolean;
}

const STRICT_UTF8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

class Walk extends Reader {
  /** Unsigned LEB128, at most 8 bytes (v2 §5.2). Canonical form is the answer verifier's check. */
  varint(): bigint {
    let v = 0n;
    for (let k = 0n; k < 8n; k++) {
      const c = this.u8();
      v |= BigInt(c & 0x7f) << (7n * k);
      if (!(c & 0x80)) return v;
    }
    return refuse(this.refusal);
  }
  text(): Uint8Array {
    const n = this.varint();
    if (n === 0n) refuse(this.refusal);
    return this.take(n);
  }
  /** A `sym`: its table index, or `null` for an out-of-table string (`0xFF ‖ str`). */
  sym(): number | null {
    const i = this.u8();
    if (i === 0xff) {
      this.text();
      return null;
    }
    return i;
  }
}

function uuidText(b: Uint8Array): string {
  const h = Buffer.from(b).toString("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`;
}

/** Walk decision-api's compact answer (gate-response v2 §5.2) in layout order up to `policy_digest`. Any
 * overrun, a wrong prefix, an unknown unit source, an over-long varint, an empty string, a non-UTF-8 key
 * id, an `instruction.kind` byte outside 0..=3 or an `explore.arm` byte outside 0..=1 is
 * `answer_unreadable` (both tables are closed; seam-runtime `gate_answer::compact_facts`). */
export function compactAnswerFacts(payload: Uint8Array): GateAnswerFacts {
  const w = new Walk(asBytes(payload, "payload"), "answer_unreadable");
  if (!bytesEqual(w.take(2), GATE_COMPACT_PREFIX)) refuse("answer_unreadable");
  const p = w.take(2);
  const presence = (p[0] << 8) | p[1];
  const bit = (n: number) => (presence & (1 << n)) !== 0;

  w.take(16); // ask_id
  const prepare_id = bit(0) ? uuidText(w.take(16)) : null;
  const inputs_hash = Uint8Array.from(w.take(32));
  const source = w.u8();
  let unit_source: GateUnitSource;
  let unit_key_id: string | null = null;
  let unit_digest: Uint8Array;
  if (source === 0) {
    unit_source = "decision_id";
    unit_digest = Uint8Array.from(w.take(32));
  } else if (source === 1) {
    unit_source = "business_event_id";
    unit_digest = Uint8Array.from(w.take(32));
    const raw = w.text();
    try {
      unit_key_id = STRICT_UTF8.decode(raw);
    } catch {
      refuse("answer_unreadable");
    }
  } else {
    return refuse("answer_unreadable");
  }
  const automate = w.u8() === 0; // action: 0 automate
  if (bit(1)) w.text(); // outcome
  if (bit(2)) w.sym(); // route_reason
  if (bit(3) && w.u8() === 2) w.sym(); // path: interim rule
  const kind = w.u8(); // instruction.kind
  const instruction = INSTRUCTION_KINDS[kind] ?? refuse("answer_unreadable");
  if (bit(11)) w.text(); // instruction.option
  const byExploration = w.sym() === AUTHORITY_EXPLORATION; // authority
  w.sym(); // status
  let explore_arm: GateExploreArm | null = null;
  if (bit(4)) {
    explore_arm = EXPLORE_ARMS[w.u8()] ?? refuse("answer_unreadable"); // explore.arm
    w.take(2); // propensity_bp
    w.text(); // experiment_id
  }
  if (bit(5)) {
    w.text(); // score.option
    w.take(8); // probability
    if (bit(6)) w.take(8);
    if (bit(7)) w.text();
    w.take(64); // model_release, manifest_hash
    if (bit(12)) w.text();
    w.sym(); // identity_binding
  } else if (bit(13)) {
    w.take(32);
    w.sym();
  }
  if (bit(8)) w.take(32); // certificate_id
  w.varint(); // config.rev
  w.take(32); // config.doc_sha256
  const policy_digest = Uint8Array.from(w.take(32));
  return {
    inputs_hash,
    unit_source,
    unit_digest,
    unit_key_id,
    policy_digest,
    prepare_id,
    explore: bit(4),
    instruction,
    explore_arm,
    by_exploration: byExploration,
    revealed_draw: automate && byExploration && explore_arm === "explore",
    by_exploration: byExploration,
  };
}

/** The answer-binding rule (decision-lifecycle-rules.v1 §2) over a compact answer: `case_digest` =
 * `inputs_hash`; the unit (source, digest, key id) equal; `policy_digest` equal; `prepare_id` equal (both
 * absent or the same id); an exploration seal only over an answer carrying `explore`. Returns the facts on
 * success; throws {@link GateBlockRefusedError} with an `answer_*` rule. */
export function checkAnswerBinding(payload: Uint8Array, seal: GateSealFacts): GateAnswerFacts {
  const f = compactAnswerFacts(payload);
  if (!bytesEqual(f.inputs_hash, seal.case_digest)) refuse("answer_case_digest_mismatch");
  if (
    f.unit_source !== seal.unit_source ||
    !bytesEqual(f.unit_digest, seal.unit_digest) ||
    f.unit_key_id !== (seal.unit_key_id ?? null)
  )
    refuse("answer_unit_mismatch");
  if (!bytesEqual(f.policy_digest, seal.policy_digest)) refuse("answer_policy_digest_mismatch");
  if (f.prepare_id !== (seal.prepare_id ?? null)) refuse("answer_prepare_id_mismatch");
  if (seal.exploration === true && !f.explore) refuse("answer_explore_missing");
  return f;
}
