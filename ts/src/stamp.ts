// The contexts of a decision and the rights stamp among them. Vectors: `conformance/v8/stamp-vectors.json`.
//
// A document sent with a decision is sealed by name only. Whoever holds the document can compare: the answer
// says whether the decision names exactly these bytes, never whether the stamp is good.

import { sha256 } from "@noble/hashes/sha256";
import { enc, fields } from "./bytes.js";
import { refuse } from "./commitment_refused.js";

/** The `doc_type` of a rights stamp. */
export const RIGHTS_STAMP_DOC_TYPE = "loop.rights_stamp.v1";

/** What {@link stampState} answers. */
export type StampState = "sealed_here" | "not_in_record" | "not_shown" | "none" | "look_elsewhere";

/** The name (`ctx_ref`) a decision seals for a document whose bytes came with the request. */
export function contextName(document: Uint8Array): string {
  return "sha256:" + Buffer.from(sha256(enc.encode(`{"content":[${document.join()}]}`))).toString("hex");
}

/** The text and byte fields of one protobuf message, the last of each; every other field is passed over. */
function read(message: Uint8Array, texts: number[], others: number[]): Map<number, string | Uint8Array> {
  const out = new Map<number, string | Uint8Array>();
  for (const { num, wt, v } of fields(message)) {
    if (num < 1 || num >= 2 ** 29) throw new RangeError("field number");
    if (!texts.includes(num) && !others.includes(num)) continue;
    if (wt !== 2 || !(v instanceof Uint8Array)) throw new RangeError("wire type");
    out.set(num, texts.includes(num) ? new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(v) : v);
    if (num === 4) read(v, [1], [2]);
  }
  return out;
}

function isStamp(envelope: Uint8Array): boolean {
  try {
    // SignedDocument: 1 signed_bytes, 2 doc_type, 3 digest, 4 signatures {1 key_id, 2 signature}.
    return read(envelope, [2, 3], [1, 4]).get(2) === RIGHTS_STAMP_DOC_TYPE;
  } catch {
    return false;
  }
}

/** Compare the names a decision seals (`CommitmentProofReport.contexts`) with a rights stamp, given as the
 * exact bytes that were sent (`null`: none to compare):
 *
 * - `sealed_here`: the decision names exactly these bytes;
 * - `not_in_record`: it names its contexts, and this stamp is not one of them;
 * - `not_shown`: it has contexts, and no stamp was given;
 * - `none`: it has no context, so no stamp;
 * - `look_elsewhere`: `contexts` is `null`, this form does not list them; the seal event covers them.
 *
 * No answer changes whether the decision is verified, and none says that the stamp gives the right. Bytes that
 * are no rights stamp throw {@link CommitmentRefusedError} (`not_a_stamp`). */
export function stampState(contexts: readonly string[] | null, stamp: Uint8Array | null): StampState {
  if (stamp !== null && !isStamp(stamp)) refuse("not_a_stamp");
  if (contexts === null) return "look_elsewhere";
  if (stamp !== null) return contexts.includes(contextName(stamp)) ? "sealed_here" : "not_in_record";
  return contexts.length > 0 ? "not_shown" : "none";
}
