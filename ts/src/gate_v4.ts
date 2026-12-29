// The Gate body v4 (`0x04`): a person decided while the model was out (seal kind 7). Sealed under
// `seam-commitment-digest:v8` only. Vectors: `conformance/gate-v4/vectors.json`. Big-endian:
//
//     gate_body (v4) = u8(0x04) ‖ u8(7) ‖ u8(reason) ‖ be64(outage_since_ms) ‖ be64(given_up_at_ms)
//                    ‖ be64(settings_confirmed_at_ms) ‖ be64(terms_rev) ‖ settings_digest[32]
//                    ‖ case_digest[32] ‖ expired_answer_digest[32] ‖ u8(len) ‖ domain[len]
//
// It has no answer of the model. That the model was out is what the sealing server states under its own
// signature, and no reader can prove it: show it as such, and never as `person_decided`.

import { GateBlockRefusedError } from "./gate_v2.js";

/** The version byte leading a Gate body v4 (inside the hashed body). */
export const GATE_BODY_V4 = 0x04;

/** Why there is no answer of the model, by wire byte. */
export const OUTAGE_REASONS: Readonly<Record<number, string>> = Object.freeze({
  1: "no answer in time",
  2: "no connection",
  3: "a server error",
  5: "calls paused after failures in a row",
  11: "closed after a restore",
  12: "the model is not available",
});

/** One strictly decoded Gate body v4: what the sealing server states of the outage, and the case. `reason` is
 * a key of {@link OUTAGE_REASONS}; `case_digest` is what the person signed for; `expired_answer_digest` is the
 * last signed answer about this case that ran out, if there was one. */
export interface GateBodyV4 {
  status: "unavailable";
  reason: number;
  outage_since_ms: bigint;
  given_up_at_ms: bigint;
  settings_confirmed_at_ms: bigint;
  terms_rev: bigint;
  settings_digest: Uint8Array;
  case_digest: Uint8Array;
  expired_answer_digest: Uint8Array | null;
  domain: string;
}

function refuse(rule: string): never {
  throw new GateBlockRefusedError(rule);
}

const isZero = (b: Uint8Array): boolean => b.every((x) => x === 0);

/** Strictly decode a Gate body v4 (version byte included), in layout order. Throws
 * {@link GateBlockRefusedError}: `gate_body_version`, `seal_kind`, `reason`, `time_order`, `digest_missing`,
 * `domain`, `bytes_left_over` or `cut_off`. */
export function decodeGateBodyV4(body: Uint8Array): GateBodyV4 {
  if (!(body instanceof Uint8Array)) throw new TypeError("gate_body must be a Uint8Array");
  let i = 0;
  const take = (n: number): Uint8Array => {
    if (n > body.length - i) refuse("cut_off");
    return Uint8Array.from(body.subarray(i, (i += n)));
  };
  const u8 = () => take(1)[0]!;
  const be64 = () => new DataView(take(8).buffer).getBigUint64(0, false);
  if (u8() !== GATE_BODY_V4) refuse("gate_body_version");
  const kind = u8();
  // 1 and 2 are the status byte of an older body that got the new number.
  if (kind !== 7) refuse(kind === 1 || kind === 2 ? "gate_body_version" : "seal_kind");
  const reason = u8();
  if (!Object.hasOwn(OUTAGE_REASONS, reason)) refuse("reason");
  const outage_since_ms = be64();
  const given_up_at_ms = be64();
  const settings_confirmed_at_ms = be64();
  if (given_up_at_ms < outage_since_ms || settings_confirmed_at_ms <= outage_since_ms) refuse("time_order");
  const terms_rev = be64();
  const settings_digest = take(32);
  const case_digest = take(32);
  const expired = take(32);
  if (isZero(settings_digest) || isZero(case_digest)) refuse("digest_missing");
  const n = u8();
  if (n < 1 || n > 128) refuse("domain");
  const domain = Buffer.from(take(n)).toString("latin1");
  if (!/^[A-Za-z0-9._:-]+$/.test(domain)) refuse("domain");
  if (i !== body.length) refuse("bytes_left_over");
  return {
    status: "unavailable",
    reason,
    outage_since_ms,
    given_up_at_ms,
    settings_confirmed_at_ms,
    terms_rev,
    settings_digest,
    case_digest,
    expired_answer_digest: isZero(expired) ? null : expired,
    domain,
  };
}
