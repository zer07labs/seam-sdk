// The Gate body v3 (`seal_kind` and `unit_ref`), the v2/v3/v4 seal-body dispatch, and the seal-kind
// cross-check (decision lifecycle L1-rt-P2 P5a/P5b; person-decision-runtime T2/T3: readers only).
//
// Specs (seam-runtime): `docs/specs/seam-gate-block.v3.md` (layout, refusals, cross-checks) and
// `docs/specs/person-decision.v1.md` (seal kind 6, `person_decided`). Vector:
// `conformance/v7/gate_block_v3_vector.json`. Python twin: `seam_sdk._gate_v3`. An independent reading,
// sharing no code with the runtime:
//
//     gate_body (v3) = u8(0x03) ‖ u8(1) ‖ be64(timeout_ms) ‖ u8(on_outage) ‖ be64(requested_at_ms)
//                    ‖ u8(seal_kind) ‖ u8(len) ‖ unit_ref[len] ‖ u8(tag) ‖ payload   (to the end of the body)
//     gate_digest_v2 = SHA-256(be64(19) ‖ "seam-gate-digest:v2" ‖ gate_body)        (unchanged domain)
//
// `seal_kind` is numbered like `seam.api.v1` `SealStatus`: 1 `answer`, 3 `explore_refused`,
// 4 `explore_prepared`, 5 `gate_disagrees`, 6 `person_decided`. 2 (`GATE_UNAVAILABLE`) is not a kind (an
// unavailable seal is always a v2 body); 0 and 7-255 are refused.

import { sha256 } from "@noble/hashes/sha256";
import {
  GATE_BLOCK_MAX_LEN,
  GATE_BODY_V2,
  GATE_DIGEST_DOMAIN_V2,
  GateBlockRefusedError,
  decodeGateBodyV2,
  type GateBodyV2,
  type GateV2OnOutage,
} from "./gate_v2.js";
import type { GateAnswerFacts } from "./gate_answer_v4.js";
import { GATE_BODY_V4, decodeGateBodyV4, type GateBodyV4 } from "./gate_v4.js";
import { InvalidDecisionIdError, formatDecisionId, parseDecisionId, type DecisionIdV2 } from "./ids.js";

/** The version byte leading a Gate body v3 (inside the hashed body). */
export const GATE_BODY_V3 = 0x03;

/** A seal kind word. `person_decided_in_outage` (wire byte 7) is only in a Gate body v4, never in a v3 one. */
export type SealKind =
  | "answer"
  | "explore_refused"
  | "explore_prepared"
  | "gate_disagrees"
  | "person_decided"
  | "person_decided_in_outage";

/** The seal kinds a v3 body may carry, by wire byte (= `seam.api.v1` `SealStatus` number). */
export const SEAL_KINDS: Readonly<Record<number, SealKind>> = Object.freeze({
  1: "answer",
  3: "explore_refused",
  4: "explore_prepared",
  5: "gate_disagrees",
  6: "person_decided",
});
/** `seam.api.v1` `SealStatus` → its word, `GATE_UNAVAILABLE` (2) included (`DecisionSealed.gate`). */
export const SEAL_STATUS_WORDS: Readonly<Record<number, SealKind | "gate_unavailable">> = Object.freeze({
  ...SEAL_KINDS,
  2: "gate_unavailable",
});

/** The seal kinds of a person's decision: 6, and 7 in an outage of the model. */
export type PersonSealKind = Extract<SealKind, `person_decided${string}`>;
export const isPersonSealKind = (kind: string | null): kind is PersonSealKind =>
  kind === "person_decided" || kind === "person_decided_in_outage";

const ON_OUTAGE: Record<number, GateV2OnOutage> = { 1: "refuse_seal", 2: "seal_gate_unavailable", 3: "escalate" };
// A decision id is at most this many bytes (decision-api's attempt_id cap).
const DECISION_ID_MAX = 128;
const STRICT_UTF8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function refuse(rule: string): never {
  throw new GateBlockRefusedError(rule);
}

/** One strictly decoded Gate body v3: always answered. `seal_kind` is a {@link SEAL_KINDS} word;
 * `unit_ref` the canonical decision id the seal names (`null` for none). `tag` / `payload` are
 * decision-api's opaque block, exactly as in v2, so {@link sealableAnswer} reads either body. */
export interface GateBodyV3 {
  status: "answered";
  timeout_ms: bigint;
  on_outage: GateV2OnOutage;
  requested_at_ms: bigint;
  seal_kind: SealKind;
  unit_ref: string | null;
  tag: number;
  payload: Uint8Array;
}

function canonicalUnitRef(raw: Uint8Array): string {
  if (raw.length > DECISION_ID_MAX) refuse("gate_v3_unit_ref_invalid");
  let s: string;
  let parsed: ReturnType<typeof parseDecisionId>;
  try {
    s = STRICT_UTF8.decode(raw);
    parsed = parseDecisionId(s);
  } catch {
    return refuse("gate_v3_unit_ref_invalid");
  }
  if (!isV2(parsed) || formatDecisionId(parsed) !== s) refuse("gate_v3_unit_ref_invalid");
  return s;
}

function isV2(id: ReturnType<typeof parseDecisionId>): id is DecisionIdV2 {
  return "form" in id && id.form === 2;
}

function shape(kind: SealKind, unitRef: string | null): void {
  // The codec's three meaningless shapes (seam-gate-block.v3 §Cross-checks).
  if (kind === "answer" && unitRef === null) refuse("gate_v3_not_canonical");
  if (kind === "explore_prepared" && unitRef !== null) refuse("gate_v3_prepared_unit_ref");
  if (kind === "person_decided" && unitRef !== null) refuse("gate_v3_person_decided_unit_ref");
}

function asBytes(b: Uint8Array, what: string): Uint8Array {
  if (!(b instanceof Uint8Array)) throw new TypeError(`${what} must be a Uint8Array`);
  return b;
}

/** Strictly decode a Gate body v3 (version byte included), in layout order, refusing at the first field
 * that fails (`seam_types::gate_v3::GateBodyV3::decode`): `gate_v3_unknown_version`,
 * `gate_v3_status_invalid` (any status but 1), `gate_v3_on_outage_invalid`, `gate_v3_seal_kind_invalid`,
 * `gate_v3_unit_ref_invalid` (not a canonical v2 decision id, or over 128 bytes), the three shape rules
 * (`gate_v3_not_canonical`, `gate_v3_prepared_unit_ref`, `gate_v3_person_decided_unit_ref`), then the
 * block (`gate_block_tag_reserved`, `gate_block_payload_empty`, `gate_block_payload_too_long`). Any
 * overrun, an absent block included, is `gate_v3_truncated`. Throws {@link GateBlockRefusedError}. */
export function decodeGateBodyV3(body: Uint8Array): GateBodyV3 {
  const b = asBytes(body, "gate_body");
  let i = 0;
  const take = (n: number): Uint8Array => {
    if (n > b.length - i) refuse("gate_v3_truncated");
    const out = b.subarray(i, i + n);
    i += n;
    return out;
  };
  const u8 = () => take(1)[0]!;
  const be64 = (): bigint => {
    const x = take(8);
    return new DataView(x.buffer, x.byteOffset, 8).getBigUint64(0, false);
  };
  if (u8() !== GATE_BODY_V3) refuse("gate_v3_unknown_version");
  if (u8() !== 1) refuse("gate_v3_status_invalid");
  const timeout_ms = be64();
  const on_outage = ON_OUTAGE[u8()] ?? refuse("gate_v3_on_outage_invalid");
  const requested_at_ms = be64();
  const seal_kind = SEAL_KINDS[u8()] ?? refuse("gate_v3_seal_kind_invalid");
  const n = u8();
  const unit_ref = n === 0 ? null : canonicalUnitRef(take(n));
  shape(seal_kind, unit_ref);
  const tag = u8();
  const payload = b.subarray(i);
  if (tag < 0x02) refuse("gate_block_tag_reserved");
  if (payload.length === 0) refuse("gate_block_payload_empty");
  if (payload.length > GATE_BLOCK_MAX_LEN) refuse("gate_block_payload_too_long");
  return {
    status: "answered",
    timeout_ms,
    on_outage,
    requested_at_ms,
    seal_kind,
    unit_ref,
    tag,
    payload: Uint8Array.from(payload),
  };
}

function digestV2(b: Uint8Array): Uint8Array {
  const domain = new TextEncoder().encode(GATE_DIGEST_DOMAIN_V2);
  const pre = new Uint8Array(8 + domain.length + b.length);
  new DataView(pre.buffer).setBigUint64(0, BigInt(domain.length), false);
  pre.set(domain, 8);
  pre.set(b, 8 + domain.length);
  return sha256(pre);
}

/** The Gate body a v7 or v8 record seals: `version` 2 (`body` a {@link GateBodyV2}), 3 (a {@link GateBodyV3})
 * or, under v8 only, 4 (a {@link GateBodyV4}, whose `seal_kind` is `person_decided_in_outage`).
 * `raw` is the exact body bytes (the `seam-gate-digest:v2` input). `seal_kind` is `answer` for an
 * answered v2 body, `null` for an unavailable one, else the v3 kind; `unit_ref` is v3's (`null` on v2);
 * `digest` is `seam-gate-digest:v2` over `raw` (32 raw bytes). */
export interface GateSealBody {
  version: 2 | 3 | 4;
  body: GateBodyV2 | GateBodyV3 | GateBodyV4;
  raw: Uint8Array;
  seal_kind: SealKind | null;
  unit_ref: string | null;
  answered: boolean;
  digest: Uint8Array;
}

/** Decode a record's Gate seal body by its first byte: `0x02` a v2 body, `0x03` a v3 body, `0x04` a v4
 * body. An empty body, any other first byte, or an older body with a `0x04` in front is `gate_seal_body_unknown_version` (`seam_types::gate_v3::GateSealBody::decode`).
 * Throws {@link GateBlockRefusedError}. */
export function decodeGateSealBody(body: Uint8Array): GateSealBody {
  const raw = Uint8Array.from(asBytes(body, "gate_body"));
  if (raw[0] === GATE_BODY_V2) {
    const v2 = decodeGateBodyV2(raw);
    const answered = v2.status === "answered";
    return {
      version: 2,
      body: v2,
      raw,
      seal_kind: answered ? "answer" : null,
      unit_ref: null,
      answered,
      digest: digestV2(raw),
    };
  }
  if (raw[0] === GATE_BODY_V3) {
    const v3 = decodeGateBodyV3(raw);
    return {
      version: 3,
      body: v3,
      raw,
      seal_kind: v3.seal_kind,
      unit_ref: v3.unit_ref,
      answered: true,
      digest: digestV2(raw),
    };
  }
  if (raw[0] === GATE_BODY_V4 && raw[1] !== 1 && raw[1] !== 2) {
    return {
      version: 4,
      body: decodeGateBodyV4(raw),
      raw,
      seal_kind: "person_decided_in_outage",
      unit_ref: null,
      answered: false,
      digest: digestV2(raw),
    };
  }
  return refuse("gate_seal_body_unknown_version");
}

/** `seam-gate-digest:v2` (32 raw bytes) over a whole v2, v3 or v4 body, strictly decoded first: the
 * domain string is the same for each, and the version byte is inside the hashed body. */
export function gateSealDigest(body: Uint8Array): Uint8Array {
  return decodeGateSealBody(body).digest;
}

function v2Id(text: string): DecisionIdV2 {
  const parsed = parseDecisionId(text);
  if (!isV2(parsed)) throw new InvalidDecisionIdError("not a v2 decision id");
  return parsed;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => b[i] === x);
}

/** The reader's cross-check of a Gate seal against its record and answer (seam-runtime
 * `gate_answer::check_seal_kind`), in the runtime's order and with its rule names:
 *
 * - `person_decided`: an action (`seal_empty_action`), an `escalate` answer
 *   (`seal_person_decided_not_escalate`), no `explore` (`seal_person_decided_with_explore`), no `unit_ref`
 *   (`gate_v3_person_decided_unit_ref`);
 * - `answer` over an `escalate` answer: `seal_answer_on_escalate`;
 * - `explore_prepared`: an empty action (`seal_prepared_with_action`), over a revealed draw
 *   (`seal_prepared_not_drawn`), no `unit_ref` (`seal_prepared_with_unit_ref`);
 * - every other kind needs an action (`seal_empty_action`); `explore_refused` needs `explore`
 *   (`seal_refused_without_explore`) and `gate_disagrees` its absence (`seal_disagrees_with_explore`);
 * - a `unit_ref` names another record (`seal_unit_ref_self`) of the same tenant (`seal_unit_ref_tenant`)
 *   and, on a `decision_id` unit, SHA-256 of its text is the answer's unit digest (`seal_unit_ref_mismatch`).
 *
 * `recordId` is the decision id the record is bound to (canonical v2 text), or `null` when it is not known: then
 * only the two rules that compare `unitRef` with it are left out. Throws
 * {@link GateBlockRefusedError} (or {@link InvalidDecisionIdError} when `recordId` / `unitRef` is not a v2 id). */
export function checkSealKind(
  kind: SealKind,
  recordId: string | null,
  unitRef: string | null,
  sealedAction: string,
  answer: GateAnswerFacts,
): void {
  // A record sealed in an outage has no answer to check against.
  if (kind === "person_decided_in_outage") refuse("seal_person_decided_not_escalate");
  const empty = sealedAction === "";
  if (kind === "person_decided") {
    if (empty) refuse("seal_empty_action");
    if (answer.instruction !== "escalate") refuse("seal_person_decided_not_escalate");
    if (answer.explore_arm !== null || answer.by_exploration)
      refuse("seal_person_decided_with_explore");
    if (unitRef !== null) refuse("gate_v3_person_decided_unit_ref");
  } else if (kind === "answer" && !empty && answer.instruction === "escalate") {
    refuse("seal_answer_on_escalate");
  } else if (kind === "explore_prepared") {
    if (!empty) refuse("seal_prepared_with_action");
    if (!answer.revealed_draw) refuse("seal_prepared_not_drawn");
    if (unitRef !== null) refuse("seal_prepared_with_unit_ref");
  } else if (empty) {
    refuse("seal_empty_action");
  } else if (kind === "explore_refused" && answer.explore_arm === null) {
    refuse("seal_refused_without_explore");
  } else if (kind === "gate_disagrees" && answer.explore_arm !== null) {
    refuse("seal_disagrees_with_explore");
  }
  if (unitRef !== null) {
    const ref = v2Id(unitRef);
    if (recordId !== null) {
      const rec = v2Id(recordId);
      if (formatDecisionId(ref) === formatDecisionId(rec)) refuse("seal_unit_ref_self");
      if (ref.tenant !== rec.tenant) refuse("seal_unit_ref_tenant");
    }
    if (
      answer.unit_source === "decision_id" &&
      !bytesEqual(sha256(new TextEncoder().encode(formatDecisionId(ref))), answer.unit_digest)
    )
      refuse("seal_unit_ref_mismatch");
  }
}
