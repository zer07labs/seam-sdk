// The Gate body v2 (readers only).
//
// Spec (seam-runtime): `docs/specs/seam-gate-block.v2.md` (the body and `seam-gate-digest:v2`). Vectors:
// `conformance/v7/gate_block_v2_vector.json` (the 0xFF framing vector) and `conformance/v8/vectors.json`. An
// independent reading, sharing no code with the runtime:
//
//     gate_body (v2) = u8(0x02) ‖ u8(status) ‖ be64(timeout_ms) ‖ u8(on_outage) ‖ be64(requested_at_ms)
//       answered:    ‖ u8(tag) ‖ payload                 (to the end of the body, 1..=65536 B)
//       unavailable: ‖ u8(reason) ‖ be64(given_up_at_ms) (the body ends here)
//     gate_digest_v2 = SHA-256(be64(19) ‖ "seam-gate-digest:v2" ‖ gate_body)
//
// The block is opaque here: `sealableAnswer` and `compactAnswerFacts` (`gate_answer_v4.ts`) read it.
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
/** A refusal of a Gate body or its block. `rule` is the rule name: `gate_v2_*` / `gate_block_*` (decode and
 * tag rule) or `answer_unreadable`. */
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
