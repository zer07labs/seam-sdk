// Byte, frame and strict-JSON helpers shared by the readers. Internal: not exported from the package.

import type { DigestBytes } from "./crypto.js";

export const enc = new TextEncoder();

export const NUL = new Uint8Array([0]);

export function b64urlNoPad(b: Uint8Array): string {
  return Buffer.from(b).toString("base64url");
}

export function b64urlDecode(s: string): Uint8Array {
  return new Uint8Array(Buffer.from(s, "base64url"));
}

export function concat(...parts: Uint8Array[]): Uint8Array {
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
export function hasLoneSurrogate(s: string): boolean {
  return /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(s);
}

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
export function requireUintArgument(name: string, value: number | bigint): void {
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

export function uintSlot(name: string, value: number | bigint, bits: 32 | 64): bigint {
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

// An 8-byte big-endian length prefix — frames each digest field unambiguously (a `\0` separator would let
// boundary-shifted fields collide, since the fields are arbitrary text that may contain that byte).
export function lenPrefix(b: Uint8Array): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(b.length), false);
  return out;
}

export function frame(b: Uint8Array): Uint8Array {
  return concat(lenPrefix(b), b);
}

export function be64(name: string, n: number | bigint): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, uintSlot(name, n, 64), false);
  return out;
}

/** A {@link DigestBytes} value as raw bytes, refusing anything that is not bytes. */
export function digestBytes(v: DigestBytes, what: string): Uint8Array {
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

/** UTF-8 of a digest field, refusing a string that has no UTF-8 form (see {@link hasLoneSurrogate}). */
export function utf8Field(s: string, what: string): Uint8Array {
  if (typeof s !== "string") throw new TypeError(`${what} must be a string`);
  if (hasLoneSurrogate(s)) throw new Error(`${what} contains a lone surrogate`);
  return enc.encode(s);
}

export function isJsonObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** True when any JSON object in `text` repeats a key. `JSON.parse` silently keeps the LAST duplicate,
 * so two parsers can read two different statements from one signed payload; this scan is what lets
 * {@link verifyTct} refuse such a payload, as Python's `object_pairs_hook` does. Keys are compared after
 * unescaping (`"a"` and `"a"` are the same key). Assumes `text` is valid JSON — the caller parses
 * it with `JSON.parse` as well, which refuses anything malformed. */
export function jsonHasDuplicateKey(text: string): boolean {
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
export function parseJsonNoDuplicates(text: string): unknown {
  const value: unknown = JSON.parse(text);
  if (jsonHasDuplicateKey(text)) throw new SyntaxError("duplicate JSON key");
  return value;
}

export const I64_MAX = 9223372036854775807n;

/** Strict unpadded base64url (the runtime's `base64url::decode_strict`): the URL-safe alphabet only, no
 * `=`, no impossible length, and canonical trailing bits (the decoded bytes re-encode to the input).
 * `Buffer.from(s, "base64url")` alone skips junk characters silently, so it is never trusted alone. */
export function b64urlDecodeStrict(s: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new Error("not strict base64url");
  const b = b64urlDecode(s);
  if (b64urlNoPad(b) !== s) throw new Error("non-canonical base64url");
  return b;
}
