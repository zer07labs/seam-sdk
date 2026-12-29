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
  return typeof v === "object" && v !== null && !Array.isArray(v) && !(v instanceof JsonReal);
}

/** True when any JSON object in `text` repeats a key. `JSON.parse` silently keeps the LAST duplicate,
 * so two parsers can read two different statements from one signed text; this scan is what lets
 * {@link selectCommitmentVersion} name the duplicate as its own rule. Keys are compared after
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

/** A JSON number that is not an integer literal: `1.0`, `1e3`, `-0`, or an integer past 64 bits. It is its
 * own type so that no integer member can take it for a whole number. */
export class JsonReal {
  constructor(readonly value: number) {}
}

/** The deepest nesting {@link parseJsonStrict} reads. The runtime's parser stops at the same level. */
const MAX_JSON_DEPTH = 127;

const JSON_NUMBER = /(-?(?:0|[1-9][0-9]*))((?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)/y;
const JSON_SPACE = /[ \t\n\r]*/y;

/** Parse JSON as the runtime's parser does, and stricter where that one picks silently: UTF-8 only, no
 * doubled member name, no number past a double, no lone surrogate, at most 127 levels. Throws otherwise.
 *
 * An integer literal within 64 bits becomes a `number` when that is exact and a `bigint` when it is not. Every
 * other number becomes a {@link JsonReal}. `JSON.parse` loses all three facts. */
export function parseJsonStrict(raw: string | Uint8Array): unknown {
  const text = typeof raw === "string" ? raw : new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw);
  let at = 0;
  const fail = (why: string): never => {
    throw new SyntaxError(`${why} at ${at}`);
  };
  const space = () => {
    JSON_SPACE.lastIndex = at;
    JSON_SPACE.exec(text);
    at = JSON_SPACE.lastIndex;
  };
  /** Step over `ch` and the space after it, when `ch` is next. */
  const take = (ch: string): boolean => {
    if (text[at] !== ch) return false;
    at++;
    space();
    return true;
  };

  const string = (): string => {
    if (text[at] !== '"') return fail("expected a string");
    let end = at + 1;
    while (end < text.length && text[end] !== '"') end += text[end] === "\\" ? 2 : 1;
    if (end >= text.length) return fail("unterminated string");
    // One string literal has a single reading, so the built-in parser unescapes and checks it.
    const s = JSON.parse(text.slice(at, end + 1)) as string;
    if (hasLoneSurrogate(s)) return fail("lone surrogate");
    at = end + 1;
    return s;
  };

  const number = (): number | bigint | JsonReal => {
    JSON_NUMBER.lastIndex = at;
    const m = JSON_NUMBER.exec(text);
    if (m === null) return fail("unexpected character");
    at = JSON_NUMBER.lastIndex;
    const [literal, whole, rest] = m;
    // No 64-bit integer is longer than 20 characters.
    if (rest === "" && whole !== "-0" && whole.length <= 20) {
      const n = BigInt(whole);
      if (n >= -I64_MAX - 1n && n <= U64_MAX) return Number.isSafeInteger(Number(n)) ? Number(n) : n;
    }
    const value = Number(literal);
    return Number.isFinite(value) ? new JsonReal(value) : fail("number out of range");
  };

  const value = (depth: number): unknown => {
    const ch = text[at];
    if (ch === '"') return string();
    if (ch === "{" || ch === "[") {
      if (depth === MAX_JSON_DEPTH) return fail(`nested deeper than ${MAX_JSON_DEPTH} levels`);
      return ch === "{" ? object(depth) : array(depth);
    }
    for (const [word, v] of [["true", true], ["false", false], ["null", null]] as const)
      if (text.startsWith(word, at)) {
        at += word.length;
        return v;
      }
    return number();
  };

  const object = (depth: number): Record<string, unknown> => {
    const out: Record<string, unknown> = {};
    take("{");
    if (text[at] === "}") {
      at++;
      return out;
    }
    do {
      const name = string();
      if (Object.prototype.hasOwnProperty.call(out, name)) return fail("duplicate member name");
      space();
      if (!take(":")) return fail("expected ':'");
      // A plain assignment to `__proto__` would set the prototype instead of a member.
      Object.defineProperty(out, name, { value: value(depth + 1), writable: true, enumerable: true, configurable: true });
      space();
    } while (take(","));
    if (text[at] !== "}") return fail("expected '}'");
    at++;
    return out;
  };

  const array = (depth: number): unknown[] => {
    const out: unknown[] = [];
    take("[");
    if (text[at] === "]") {
      at++;
      return out;
    }
    do {
      out.push(value(depth + 1));
      space();
    } while (take(","));
    if (text[at] !== "]") return fail("expected ']'");
    at++;
    return out;
  };

  space();
  const out = value(0);
  space();
  return at === text.length ? out : fail("trailing data");
}

/** Hold an already parsed document to what {@link parseJsonStrict} holds text to, so that both forms of one
 * document get one answer: JSON values only, finite numbers, no lone surrogate, at most 127 levels. */
export function checkParsedJson(v: unknown, depth = 0): void {
  if (v === null || typeof v === "boolean" || typeof v === "bigint" || v instanceof JsonReal) return;
  if (typeof v === "number") {
    if (!Number.isFinite(v)) throw new SyntaxError("number out of range");
    return;
  }
  if (typeof v === "string") {
    if (hasLoneSurrogate(v)) throw new SyntaxError("lone surrogate");
    return;
  }
  if (typeof v !== "object") throw new SyntaxError("not a JSON value");
  if (depth === MAX_JSON_DEPTH) throw new SyntaxError(`nested deeper than ${MAX_JSON_DEPTH} levels`);
  for (const [name, member] of Object.entries(v)) {
    if (hasLoneSurrogate(name)) throw new SyntaxError("lone surrogate");
    checkParsedJson(member, depth + 1);
  }
}

export const U64_MAX = 18446744073709551615n;
export const I64_MAX = 9223372036854775807n;

/** Strict standard base64: the `+/` alphabet, `=` padding, zero trailing bits, no whitespace. */
export function b64DecodeStrict(s: string): Uint8Array {
  const b = Buffer.from(s, "base64");
  if (b.toString("base64") !== s) throw new Error("not canonical base64");
  return new Uint8Array(b);
}

/** Strict unpadded base64url (the runtime's `base64url::decode_strict`): the URL-safe alphabet only, no
 * `=`, no impossible length, and canonical trailing bits (the decoded bytes re-encode to the input).
 * `Buffer.from(s, "base64url")` alone skips junk characters silently, so it is never trusted alone. */
export function b64urlDecodeStrict(s: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new Error("not strict base64url");
  const b = b64urlDecode(s);
  if (b64urlNoPad(b) !== s) throw new Error("non-canonical base64url");
  return b;
}

type Field = { num: number; wt: number; v: bigint | Uint8Array | undefined };

function varint(buf: Uint8Array, i: number): [bigint, number] {
  let out = 0n;
  let shift = 0n;
  for (;;) {
    if (i >= buf.length || shift > 63n) throw new RangeError("truncated varint");
    const b = buf[i++];
    out |= BigInt(b & 0x7f) << shift;
    if (!(b & 0x80)) return [out, i];
    shift += 7n;
  }
}

/** The `(field_number, wire_type, value)` triples of one protobuf message. Length-delimited values are
 * bytes, varints are bigints; fixed32/fixed64 are skipped. Throws on a malformed buffer.
 *
 * Hand-rolled on purpose, as in the Python twin: decoding `google.rpc.Status` with real classes needs
 * the googleapis protos, and three tiny shapes are all that is read — `Status`/`Any`, `ErrorInfo`,
 * `RetryInfo` — with nothing trusted beyond "a string the server sent". */
export function fields(buf: Uint8Array): Field[] {
  const out: Field[] = [];
  let i = 0;
  while (i < buf.length) {
    const [key, j] = varint(buf, i);
    i = j;
    const num = Number(key >> 3n);
    const wt = Number(key & 7n);
    let v: bigint | Uint8Array | undefined;
    if (wt === 0) {
      [v, i] = varint(buf, i);
    } else if (wt === 2) {
      const [n, k] = varint(buf, i);
      if (BigInt(k) + n > BigInt(buf.length)) throw new RangeError("truncated field");
      v = buf.subarray(k, k + Number(n));
      i = k + Number(n);
    } else if (wt === 1) {
      i += 8;
    } else if (wt === 5) {
      i += 4;
    } else {
      throw new RangeError(`unsupported wire type ${wt}`);
    }
    if (i > buf.length) throw new RangeError("truncated field");
    out.push({ num, wt, v });
  }
  return out;
}
