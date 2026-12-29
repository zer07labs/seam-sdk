// The items, secrets and requester bodies of a v8 record, the proof of one part, and the two objects a
// commitment proof carries for them. Every reader is strict: a body that breaks a rule is refused whole.
// `readPublicObjects`, `checkPublicItems` and `checkPublicRequester` are internal: not exported from the package.

import { hmac } from "@noble/hashes/hmac";
import { sha256 } from "@noble/hashes/sha256";
import { concat, enc, frame, isJsonObject } from "./bytes.js";
import { refuse } from "./commitment_refused.js";

/** The item type of content that is held beside the record. */
export const ITEM_TYPE_HELD = 0x8001;
/** From this type up, a reader that does not know the type must refuse the record. */
const FIRST_CRITICAL_TYPE = 0x8000;
const ITEMS_MAX_LEN = 4096;
const MAX_ITEMS = 16;
/** What the stored form of a part adds: a nonce, a tag and at least two bytes. */
const MIN_STORED_LENGTH = 42;

const DECIDED_AMOUNT = 0x0003;
/** The decimals of each currency (ISO 4217 list one, published 2026-09-17). The table only grows, and the
 * decimals of a code never change. */
const CURRENCIES = new Map(
  ([
  [0, "BIF CLP DJF GNF ISK JPY KMF KRW PYG RWF UGX UYI VND VUV XAF XOF XPF"],
    [2, "AED AFN ALL AMD AOA ARS AUD AWG AZN BAM BBD BDT BMD BND BOB BOV BRL BSD BTN BWP BYN BZD CAD CDF CHE " +
      "CHF CHW CNY COP COU CRC CUP CVE CZK DKK DOP DZD EGP ERN ETB EUR FJD FKP GBP GEL GHS GIP GMD GTQ GYD " +
      "HKD HNL HTG HUF IDR ILS INR IRR JMD KES KGS KHR KPW KYD KZT LAK LBP LKR LRD LSL MAD MDL MGA MKD MMK " +
      "MNT MOP MRU MUR MVR MWK MXN MXV MYR MZN NAD NGN NIO NOK NPR NZD PAB PEN PGK PHP PKR PLN QAR RON RSD " +
      "RUB SAR SBD SCR SDG SEK SGD SHP SLE SOS SRD SSP STN SVC SYP SZL THB TJS TMT TOP TRY TTD TWD TZS UAH " +
      "USD USN UYU UZS VED VES WST XAD XCD XCG YER ZAR ZMW ZWG"],
    [3, "BHD IQD JOD KWD LYD OMR TND"],
    [4, "CLF UYW"],
  ] as const).flatMap(([decimals, codes]) => codes.split(" ").map((code) => [code, decimals] as const)),
);

const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const same = (a: Uint8Array, b: Uint8Array): boolean => Buffer.compare(a, b) === 0;

/** Content held beside the record: what it is, its length, its proof and the hash of its stored form. */
export interface HeldItem {
  type: typeof ITEM_TYPE_HELD;
  kind: "held";
  role: number;
  media: number;
  message_number: number;
  plain_length: number;
  stored_length: number;
  proof: Uint8Array;
  stored_hash: Uint8Array;
}

/** `number / 10^decimals` of `unit`. `number` is never negative: a direction is part of the action. `money` is
 * whether the unit is a currency (three capitals). */
export interface Amount {
  number: bigint;
  decimals: number;
  unit: string;
  money: boolean;
}

/** What the caller stated the amount of the decision to be. `action` says what the amount is of; it is not
 * compared with the action of the record. `amount` is `null` for "no amount", which is not 0. */
export interface DecidedAmount {
  type: number;
  kind: "decided_amount";
  action: string;
  amount: Amount | null;
}

/** One item of an items body. `must_refuse` is a type this reader does not know and may not skip. */
export type Item =
  | HeldItem
  | DecidedAmount
  | { type: number; kind: "reference"; system: string; id: string; hash: Uint8Array | null }
  | { type: number; kind: "decision"; relation: number; id: string; hash: Uint8Array | null }
  | { type: number; kind: "customer_box" | "unknown" | "must_refuse"; value: Uint8Array };

export interface ItemsBody {
  items: Item[];
  /** Whether an item has a type this reader must refuse the record for. Check it before any use of `items`. */
  unknown_item: boolean;
  /** `seam-items:v1` over the body (hex). */
  items_hash: string;
  /** The item types from 0x8000 up, each once, rising. */
  critical_types: number[];
}

/** The key and the salt of one held item, by its position in the items body. */
export interface ItemSecret {
  position: number;
  key: Uint8Array;
  salt: Uint8Array;
}

export interface RequesterBody {
  kind: number;
  id: string;
  /** `seam-requester:v1` over the body (hex). */
  requester_hash: string;
}

/** Big-endian reads from a body. A read past its end refuses as `rule`. */
class Reader {
  #at = 0;
  readonly #body: Uint8Array;
  readonly #rule: string;
  constructor(body: Uint8Array, rule: string) {
    this.#body = body;
    this.#rule = rule;
  }
  get left(): number {
    return this.#body.length - this.#at;
  }
  take(n: number): Uint8Array {
    if (n > this.left) refuse(this.#rule);
    // A copy with its own memory: `slice` of a Node Buffer is a view into the caller's.
    return new Uint8Array(this.#body.subarray(this.#at, (this.#at += n)));
  }
  uint(bytes: 1 | 2 | 4): number {
    return this.take(bytes).reduce((n, b) => n * 256 + b, 0);
  }
  /** Non-empty UTF-8 of `n` bytes. */
  text(n: number): string {
    const b = this.take(n);
    if (b.length === 0) refuse(this.#rule);
    try {
      return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(b);
    } catch {
      return refuse(this.#rule);
    }
  }
  be64(): bigint {
    return new DataView(this.take(8).buffer).getBigUint64(0, false);
  }
  /** `0`, or `1`, be64 number, decimals and unit, in the one form of each value. A currency that is not in
   * the table is refused last, by `decodeItemsBody`. */
  optionalAmount(): Amount | null {
    const present = this.uint(1);
    if (present > 1) refuse(this.#rule);
    if (present === 0) return null;
    const [number, decimals, unit] = [this.be64(), this.uint(1), this.text(this.uint(1))];
    const money = /^[A-Z]{3}$/.test(unit);
    const good = money
      ? (currencyDecimals(unit) ?? decimals) === decimals
      : /^[a-z][a-z0-9_]{0,31}$/.test(unit) && (decimals === 0 || number % 10n > 0n);
    if (!good || number > 2n ** 63n - 1n || decimals > 18) refuse(this.#rule);
    return { number, decimals, unit, money };
  }
  /** `0`, or `1` and 32 bytes. */
  optionalHash(): Uint8Array | null {
    const present = this.uint(1);
    if (present > 1) refuse(this.#rule);
    return present === 1 ? this.take(32) : null;
  }
  end(rule = this.#rule): void {
    if (this.left > 0) refuse(rule);
  }
}

/** The decimals of a currency, `null` for a code that is not in this SDK's table. */
export const currencyDecimals = (code: string): number | null => CURRENCIES.get(code) ?? null;

/** The value with all its decimals, then the unit: `1250.00 EUR`. */
export function formatAmount({ number, decimals, unit }: Amount): string {
  const digits = number.toString().padStart(decimals + 1, "0");
  const cut = digits.length - decimals;
  return `${digits.slice(0, cut)}${decimals > 0 ? "." : ""}${digits.slice(cut)} ${unit}`;
}

/** The decided amount of a record, or `null` when it states none. */
export const decidedAmountOf = (body: ItemsBody): DecidedAmount | null =>
  body.items.find((i): i is DecidedAmount => i.kind === "decided_amount") ?? null;

function item(type: number, value: Uint8Array): Item {
  const r = new Reader(value, "item_value");
  if (type === ITEM_TYPE_HELD) {
    const held: HeldItem = {
      type,
      kind: "held",
      role: r.uint(1),
      media: r.uint(2),
      message_number: r.uint(4),
      plain_length: r.uint(4),
      stored_length: r.uint(4),
      proof: r.take(32),
      stored_hash: r.take(32),
    };
    r.end();
    if (!held.role || !held.media || !held.plain_length || held.stored_length < MIN_STORED_LENGTH) refuse("item_value");
    return held;
  }
  if (type === 0x0001) {
    const reference: Item = { type, kind: "reference", system: r.text(r.uint(1)), id: r.text(r.uint(1)), hash: r.optionalHash() };
    r.end();
    return reference;
  }
  if (type === 0x0002) {
    const decision: Item = { type, kind: "decision", relation: r.uint(1), id: r.text(r.uint(1)), hash: r.optionalHash() };
    r.end();
    return decision.relation === 0 ? refuse("item_value") : decision;
  }
  if (type === DECIDED_AMOUNT) {
    const decided: Item = { type, kind: "decided_amount", action: r.text(r.uint(1)), amount: r.optionalAmount() };
    r.end();
    return decided;
  }
  return { type, kind: type >= FIRST_CRITICAL_TYPE ? "must_refuse" : type >> 12 === 4 ? "customer_box" : "unknown", value };
}

/** Read an items body (field 0x08 of a v8 record). A type from 0x8000 up that this reader does not know sets
 * `unknown_item`: the body is well formed, but the record must be refused. Throws
 * {@link CommitmentRefusedError}: `items_too_long`, `items_version`, `items_truncated`, `items_count`,
 * `item_value`, `items_order`, `items_trailing`, `amount_twice` or `amount_currency_unknown`. The last one says
 * nothing against the record: its currency may be younger than this SDK. Show it as "not verified", never as
 * forged. */
export function decodeItemsBody(body: Uint8Array): ItemsBody {
  if (body.length > ITEMS_MAX_LEN) refuse("items_too_long");
  const r = new Reader(body, "items_truncated");
  if (r.uint(1) !== 1) refuse("items_version");
  r.take(32); // the salt: it keeps the hash of a short body from being guessed
  const count = r.uint(1);
  if (count < 1 || count > MAX_ITEMS) refuse("items_count");
  const items: Item[] = [];
  let before: Uint8Array | null = null;
  for (let i = 0; i < count; i++) {
    const type = r.take(2);
    const value = r.take(r.uint(2));
    items.push(item(type[0]! * 256 + type[1]!, value));
    const key = concat(type, value);
    if (before !== null && Buffer.compare(before, key) >= 0) refuse("items_order");
    before = key;
  }
  r.end("items_trailing");
  const [decided, second] = items.filter((i) => i.kind === "decided_amount");
  if (second !== undefined) refuse("amount_twice");
  // Last, so that it is only said of a body without any other fault.
  if (decided?.amount?.money && currencyDecimals(decided.amount.unit) === null)
    refuse("amount_currency_unknown", decided.amount.unit);
  const critical_types = [...new Set(items.map((i) => i.type))].filter((t) => t >= FIRST_CRITICAL_TYPE);
  return { items, unknown_item: critical_types.some(isUnknownType), items_hash: itemsHash(body), critical_types };
}

const isUnknownType = (criticalType: number): boolean => criticalType !== ITEM_TYPE_HELD;

/** Read a secrets body (field 0x09): one key and salt for each held item of `items`, and for no other. Throws
 * {@link CommitmentRefusedError}: `secrets_version`, `secrets_truncated`, `secrets_count`, `secrets_trailing`
 * or `secrets_positions`. */
export function decodeSecretsBody(body: Uint8Array, items: ItemsBody): ItemSecret[] {
  const r = new Reader(body, "secrets_truncated");
  if (r.uint(1) !== 1) refuse("secrets_version");
  const count = r.uint(1);
  if (count < 1 || count > MAX_ITEMS) refuse("secrets_count");
  const secrets = Array.from({ length: count }, () => ({ position: r.uint(1), key: r.take(32), salt: r.take(32) }));
  r.end("secrets_trailing");
  const held = items.items.flatMap((it, i) => (it.kind === "held" ? [i] : []));
  if (held.length !== count || held.some((at, i) => at !== secrets[i]!.position)) refuse("secrets_positions");
  return secrets;
}

/** Read a requester body (field 0x0A). Throws {@link CommitmentRefusedError}: `requester_version` or
 * `requester_value`. */
export function decodeRequesterBody(body: Uint8Array): RequesterBody {
  const r = new Reader(body, "requester_value");
  if (r.uint(1) !== 1) refuse("requester_version");
  r.take(32); // the salt
  const kind = r.uint(1);
  if (kind === 0) refuse("requester_value");
  return { kind, id: r.text(r.left), requester_hash: requesterHash(body) };
}

/** `seam-items:v1` over an items body (hex). */
export function itemsHash(body: Uint8Array): string {
  return hex(sha256(concat(frame(enc.encode("seam-items:v1")), body)));
}

/** `seam-requester:v1` over a requester body (hex). */
export function requesterHash(body: Uint8Array): string {
  return hex(sha256(concat(frame(enc.encode("seam-requester:v1")), body)));
}

/** What a v8 record without items seals in their place: the hash of an empty body. */
export const ITEMS_HASH_NONE = itemsHash(new Uint8Array());
/** What a v8 record without a requester seals in its place. */
export const REQUESTER_HASH_NONE = requesterHash(new Uint8Array());

/** One part as its owner holds it: its role, its media type and its plain bytes. */
export interface PlainPart {
  role: number;
  media: number;
  plain: Uint8Array;
}

/** The most plain bytes one part holds (16 MiB), as the runtime bounds it. */
export const PART_PLAIN_MAX = 16_777_216;

/** The proof of a part: `HMAC-SHA256(salt, "seam.part.v1" ‖ role ‖ be16(media) ‖ be32(length) ‖ plain)`. */
export function partProof(salt: Uint8Array, { role, media, plain }: PlainPart): Uint8Array {
  if (salt.length !== 32) throw new RangeError("a part salt is 32 bytes");
  const head = new Uint8Array(7);
  const view = new DataView(head.buffer);
  for (const [name, n, max] of [["role", role, 0xff], ["media", media, 0xffff], ["plain", plain.length, PART_PLAIN_MAX]] as const)
    if (!Number.isInteger(n) || n < 0 || n > max) throw new RangeError(`${name} is out of range`);
  if (plain.length < 1) throw new RangeError("a part holds at least one plain byte");
  view.setUint8(0, role);
  view.setUint16(1, media, false);
  view.setUint32(3, plain.length, false);
  return hmac(sha256, salt, concat(enc.encode("seam.part.v1"), head, plain));
}

/** Whether `plain` is the content `item` was sealed with: its length is the item's and so is its proof. */
export function checkPartProof(salt: Uint8Array, item: HeldItem, plain: Uint8Array): boolean {
  if (salt.length !== 32 || plain.length !== item.plain_length) return false;
  if (plain.length < 1 || plain.length > PART_PLAIN_MAX) return false;
  let made: Uint8Array;
  try {
    made = partProof(salt, { role: item.role, media: item.media, plain });
  } catch {
    return false; // a role or media type out of range is no part a seal holds: a check answers, never throws
  }
  if (item.proof.length !== made.length) return false;
  let diff = 0; // constant time, as the other languages compare a proof
  for (let i = 0; i < made.length; i++) diff |= made[i] ^ item.proof[i];
  return diff === 0;
}

// ── the two objects of a commitment proof ────────────────────────────────────────────────────────────

/** How much of the content a reader holds. A verified record is an answer only when it is `complete`. */
export type ContentState = "erased" | "unknown_item" | "not_shown" | "missing" | "not_available_now" | "complete";

/** Whether a content state is `complete`. A state from a later version is not. */
export const isCompleteContent = (state: string): boolean => state === "complete";

/** How bytes are written: REST has lists of numbers, an evidence bundle has lowercase hex. */
export type PublicForm = "rest" | "bundle";

export interface PublicItems {
  digest: Uint8Array;
  critical_types: number[];
  raw?: Uint8Array;
}
export interface PublicRequester {
  digest: Uint8Array;
  raw?: Uint8Array;
}

function wholeNumbers(v: unknown, max: number): number[] {
  if (Array.isArray(v) && v.every((n) => Number.isInteger(n) && !Object.is(n, -0) && n >= 0 && n <= max)) return v;
  return refuse("json_field");
}

/** The `items` and `requester` members of a proof's commitment. One left out is left out; `null` is refused.
 * A member these objects do not define is ignored, as an unknown protobuf field is. */
export function readPublicObjects(
  form: PublicForm,
  fields: Record<string, unknown>,
): { items?: PublicItems; requester?: PublicRequester } {
  const bytes = (v: unknown): Uint8Array => {
    if (form === "rest") return Uint8Array.from(wholeNumbers(v, 255));
    return typeof v === "string" && /^([0-9a-f]{2})*$/.test(v) ? new Uint8Array(Buffer.from(v, "hex")) : refuse("json_field");
  };
  const object = (name: string): Record<string, unknown> | null => {
    if (fields[name] === undefined) return null;
    return isJsonObject(fields[name]) ? fields[name] : refuse("json_field");
  };
  const hashed = (o: Record<string, unknown>) => ({
    digest: bytes(o.digest),
    ...(o.raw === undefined ? {} : { raw: bytes(o.raw) }),
  });
  const items = object("items");
  const requester = object("requester");
  return {
    ...(items && { items: { ...hashed(items), critical_types: wholeNumbers(items.critical_types, 0xffffffff) } }),
    ...(requester && { requester: hashed(requester) }),
  };
}

/** The 32 bytes a v8 commitment must name in slot 13 or 15, never taken as "none" when they are missing. */
export function requiredHash(v: Uint8Array | null, what: "items" | "requester"): Uint8Array {
  if (v === null || v.length === 0) return refuse(`${what}_hash_missing`);
  return v.length === 32 ? v : refuse("digest_length", `${what}_hash is ${v.length} bytes`);
}

/** The critical types a v8 commitment names: each from 0x8000 to 0xffff, strictly rising. */
export function criticalTypes(types: readonly number[]): readonly number[] {
  const good = types.every(
    (t, i) => Number.isInteger(t) && t >= FIRST_CRITICAL_TYPE && t <= 0xffff && (i === 0 || types[i - 1]! < t),
  );
  return good ? types : refuse("critical_types_form");
}

/** An object that is there must say something: "none" is said by leaving it out. */
function publishedHash(digest: Uint8Array, what: "items" | "requester", none: string): string {
  const h = hex(requiredHash(digest, what));
  return h === none ? refuse("public_empty_field", what) : h;
}

/** What the `items` object of a proof gives the digest, and how much of the content the proof shows. An item
 * this reader must refuse is refused also when the items themselves are not shown. */
export function checkPublicItems(o: PublicItems | undefined): {
  items_hash: string;
  critical_types: readonly number[];
  content_state: ContentState;
  decided_amount: DecidedAmount | null;
} {
  let decided_amount: DecidedAmount | null = null;
  if (o === undefined) return { items_hash: ITEMS_HASH_NONE, critical_types: [], content_state: "complete", decided_amount };
  const items_hash = publishedHash(o.digest, "items", ITEMS_HASH_NONE);
  const critical_types = criticalTypes(o.critical_types);
  if (o.raw !== undefined) {
    const shown = decodeItemsBody(o.raw);
    if (shown.items_hash !== items_hash) refuse("items_hash_mismatch");
    if (shown.critical_types.join() !== critical_types.join()) refuse("critical_types_mismatch");
    decided_amount = decidedAmountOf(shown);
  }
  if (critical_types.some(isUnknownType)) refuse("unknown_item");
  // A proof never carries the held content itself.
  const complete = o.raw !== undefined && critical_types.length === 0;
  return { items_hash, critical_types, content_state: complete ? "complete" : "not_shown", decided_amount };
}

/** What the `requester` object of a proof gives the digest, and whether the requester is named but not shown. */
export function checkPublicRequester(o: PublicRequester | undefined): { requester_hash: string; not_shown: boolean } {
  if (o === undefined) return { requester_hash: REQUESTER_HASH_NONE, not_shown: false };
  const requester_hash = publishedHash(o.digest, "requester", REQUESTER_HASH_NONE);
  if (o.raw !== undefined && decodeRequesterBody(o.raw).requester_hash !== requester_hash) refuse("requester_hash_mismatch");
  return { requester_hash, not_shown: o.raw === undefined };
}
