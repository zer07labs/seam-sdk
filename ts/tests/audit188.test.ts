// Audit 188 (seam-sdk #576): the TypeScript repairs. F1 a Gate digest without its body, F2 v8 fields on an older
// token, F4 the last second of i64, F5 the exact v8 header, F7 the exact final-refusal triple, F8 the part proof's
// bounds.

import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { ed25519 } from "@noble/curves/ed25519";
import { Code, ConnectError } from "@connectrpc/connect";

import { readSigned } from "../src/commitment_proof.js";
import * as reader from "../src/commitment_reader.js";
import { toSeamError } from "../src/errors.js";
import * as seam from "../src/index.js";
import { ITEMS_HASH_NONE, REQUESTER_HASH_NONE } from "../src/items.js";
import { commitmentOf, NOW_S as V7_NOW_S, proofOf, SEAL_MS as V7_SEAL_MS, DECISION as V7_DECISION, ISSUER as V7_ISSUER, tokenOf } from "./person_records.js";
import { mintSealKeyTct, seededSealSeed, signWith, untaggedAid } from "./seal_key_mint.js";

type Row = Record<string, any>;

const VEC: Row = JSON.parse(readFileSync(new URL("../../conformance/v8/vectors.json", import.meta.url), "utf8"));
const SEED = new Uint8Array(32).fill(7);
const ISSUER = untaggedAid(ed25519.getPublicKey(SEED));
const NOW_S = 100;

/** The frozen v8 commitment with nothing optional: no Gate, no items, no requester. */
function v8Base(): seam.Commitment {
  const { gate_body: _g, doc_sha256, ...rest } = VEC.digest_v8.find((c: Row) => c.name === "nothing_optional").commitment;
  return { ...rest, gate_v2: null, governing_doc_sha256: doc_sha256 };
}

/** The same record as an older version reads it: no v8 field, no env. */
function olderBase(): seam.Commitment {
  const { items_hash: _i, critical_types: _c, requester_hash: _r, env: _e, gate_v2: _g, ...rest } = v8Base();
  return rest;
}

const statement = (digest: string, domain?: string) =>
  domain === undefined
    ? { type: "seam:commitment", commitment_digest: digest }
    : { type: "seam:commitment", commitment_digest: digest, commitment_digest_domain: domain };

const v8Token = (c: seam.Commitment) =>
  mintSealKeyTct({ issuerSeed: SEED, statement: statement(seam.seamCommitmentDigestV8(c), seam.COMMITMENT_DIGEST_DOMAIN_V8) });

function ruleOf(f: () => unknown): string | undefined {
  try {
    f();
    return undefined;
  } catch (e) {
    return e instanceof seam.CommitmentRefusedError ? e.rule : `not a refusal: ${String(e)}`;
  }
}

// ── F1 ───────────────────────────────────────────────────────────────────────────────────────────────

test("F1: a v8 Gate digest without its Gate body is refused (gate_digest_without_body)", () => {
  const good = v8Base();
  assert.equal(seam.verifyTct(ISSUER, v8Token(good), good, NOW_S), true);
  // A digest nobody can check, signed into slot 10.
  const hidden = { ...good, gate_digest_v2: new Uint8Array(32).fill(0xab) };
  const token = v8Token(hidden);
  assert.equal(seam.verifyTct(ISSUER, token, hidden, NOW_S), false);
  assert.equal(ruleOf(() => seam.commitmentDigestUnder("v8", hidden)), "gate_digest_without_body");
  // The digest alone, as the vectors give it, is still a digest.
  assert.equal(typeof seam.seamCommitmentDigestV8(hidden), "string");
});

// ── F2 ───────────────────────────────────────────────────────────────────────────────────────────────

const V8_FIELDS: [string, Partial<seam.Commitment>][] = [
  ["items_hash", { items_hash: ITEMS_HASH_NONE }],
  ["critical_types (empty)", { critical_types: [] }],
  ["critical_types 0xFFFF", { critical_types: [0xffff] }],
  ["critical_types 0x8001", { critical_types: [0x8001] }],
  ["requester_hash", { requester_hash: REQUESTER_HASH_NONE }],
];

test("F2: v8 fields on a v5 or v6 token are refused (public_field_needs_v8)", () => {
  const c = olderBase();
  const v5 = mintSealKeyTct({ issuerSeed: SEED, statement: statement(seam.seamCommitmentDigest(c)) });
  const v6 = mintSealKeyTct({
    issuerSeed: SEED,
    statement: statement(seam.seamCommitmentDigestV6(c), seam.COMMITMENT_DIGEST_DOMAIN_V6),
  });
  assert.equal(seam.verifyTct(ISSUER, v5, c, NOW_S), true);
  assert.equal(seam.verifyTct(ISSUER, v6, c, NOW_S), true);
  for (const [name, extra] of V8_FIELDS) {
    const given = { ...c, ...extra };
    assert.equal(seam.verifyTct(ISSUER, v5, given, NOW_S), false, `v5 ${name}`);
    assert.equal(seam.verifyTct(ISSUER, v6, given, NOW_S), false, `v6 ${name}`);
    for (const v of ["v5", "v6"] as const)
      assert.equal(ruleOf(() => seam.commitmentDigestUnder(v, given)), "public_field_needs_v8", `${v} ${name}`);
    assert.equal(ruleOf(() => seam.seamCommitmentDigest(given)), "public_field_needs_v8", `digest v5 ${name}`);
    assert.equal(ruleOf(() => seam.seamCommitmentDigestV6(given)), "public_field_needs_v8", `digest v6 ${name}`);
  }
});

test("F2: v8 fields on a v7 token are refused (public_field_needs_v8)", () => {
  const proof = proofOf("valid");
  const opts = { decisionId: V7_DECISION, sealedAtMs: V7_SEAL_MS };
  const c = commitmentOf(proof);
  assert.equal(seam.verifyTct(V7_ISSUER, tokenOf(proof), c, V7_NOW_S, opts), true);
  for (const [name, extra] of V8_FIELDS) {
    const given = { ...c, ...extra };
    assert.equal(seam.verifyTct(V7_ISSUER, tokenOf(proof), given, V7_NOW_S, opts), false, name);
    assert.equal(ruleOf(() => reader.tctCommitmentDigest("v7", given, true)), "public_field_needs_v8", name);
    // Audit 192 N1: the plain v7 digest refuses it too (commitment_reader.ts digestInput).
    assert.equal(ruleOf(() => seam.seamCommitmentDigestV7(given)), "public_field_needs_v8", `digest v7 ${name}`);
  }
});

test("F2 sweep: a field of another version is refused, never ignored", () => {
  const older = olderBase();
  const digest = new Uint8Array(32).fill(0xcd);
  // v7 and v8 field 10 is the Gate digest; v5's opaque certificate digest is not read there.
  for (const v of ["v5", "v6"] as const)
    assert.equal(ruleOf(() => seam.commitmentDigestUnder(v, { ...older, gate_digest_v2: digest })), "gate_body_v2_outside_v7", v);
  const v8 = v8Base();
  assert.equal(ruleOf(() => seam.seamCommitmentDigestV8({ ...v8, certificate_digest: digest })), "certificate_digest_outside_v5");
  assert.equal(ruleOf(() => seam.seamCommitmentDigestV7({ ...older, env: "live", certificate_digest: digest })), "certificate_digest_outside_v5");
  const token = mintSealKeyTct({
    issuerSeed: SEED,
    statement: statement(seam.seamCommitmentDigestV8(v8), seam.COMMITMENT_DIGEST_DOMAIN_V8),
  });
  assert.equal(seam.verifyTct(ISSUER, token, { ...v8, certificate_digest: digest }, NOW_S), false);
});

// ── F4 ───────────────────────────────────────────────────────────────────────────────────────────────

test("F4: the last 808 ms of i64 are a seal time", () => {
  const id = "dec:acme:flow_1:l:019b0c4e-8f00-7abc-8def-0123456789ab";
  const sealMs = 9223372036854775807n;
  const jti = seam.tctJti(id, sealMs);
  assert.equal(reader.sealTimeOf(id, 9223372036854775n, jti), sealMs);
  assert.equal(reader.namesDecision(id, 9223372036854775n, jti), true);
});

// ── F5 ───────────────────────────────────────────────────────────────────────────────────────────────

/** The token with another protected header, signed again by its own seal key. */
function reheader(token: string, header: string): string {
  const payload = Buffer.from(token.split(".")[1]!, "base64url").toString("utf8");
  return signWith(seededSealSeed(SEED), header, payload);
}

const HEADERS = [
  '{"typ":"aitp-tct+jwt","alg":"EdDSA"}',
  '{"alg":"EdDSA","typ":"aitp-tct+jwt","crit":["x"]}',
  '{"alg":"EdDSA", "typ":"aitp-tct+jwt"}',
];

test("F5: a v8 token's protected header is exactly the one text (tct_header)", () => {
  const c = v8Base();
  const token = v8Token(c);
  assert.equal(seam.verifyTct(ISSUER, reheader(token, '{"alg":"EdDSA","typ":"aitp-tct+jwt"}'), c, NOW_S), true);
  for (const h of HEADERS) {
    const t = reheader(token, h);
    assert.equal(seam.verifyTct(ISSUER, t, c, NOW_S), false, h);
    assert.equal(ruleOf(() => reader.tctEnvelope(ISSUER, t, NOW_S)), "tct_header", h);
  }
});

test("F5: an older token's header reads as before", () => {
  const c = olderBase();
  for (const [digest, domain] of [
    [seam.seamCommitmentDigest(c), undefined],
    [seam.seamCommitmentDigestV6(c), seam.COMMITMENT_DIGEST_DOMAIN_V6],
  ] as const) {
    const token = mintSealKeyTct({ issuerSeed: SEED, statement: statement(digest, domain) });
    for (const h of HEADERS) assert.equal(seam.verifyTct(ISSUER, reheader(token, h), c, NOW_S), true, `${domain} ${h}`);
    assert.equal(seam.verifyTct(ISSUER, reheader(token, '{"alg":"none","typ":"aitp-tct+jwt"}'), c, NOW_S), false);
  }
  // v7: a Gate body v2 the vectors seal, with no decision named.
  const { gate_body, doc_sha256: _d, ...rest } = VEC.digest_v8.find((x: Row) => x.name === "gate_v2").commitment;
  const { items_hash: _i, critical_types: _c, requester_hash: _r, ...v7 } = { ...rest, gate_v2: gate_body } as Row;
  const v7Token = mintSealKeyTct({
    issuerSeed: SEED,
    statement: statement(seam.seamCommitmentDigestV7(v7 as seam.Commitment), seam.COMMITMENT_DIGEST_DOMAIN_V7),
  });
  assert.equal(seam.verifyTct(ISSUER, v7Token, v7 as seam.Commitment, NOW_S), true);
  for (const h of HEADERS) assert.equal(seam.verifyTct(ISSUER, reheader(v7Token, h), v7 as seam.Commitment, NOW_S), true, `v7 ${h}`);
});

test("F5: the proof reader refuses the reordered header of a v8 token too", () => {
  const c = v8Base();
  const token = reheader(v8Token(c), HEADERS[0]!);
  const proof = {
    ...c,
    explanation_digest: Array.from(Buffer.from(c.explanation_digest as string, "hex")),
    signed_artifact: Array.from(Buffer.from(token)),
  };
  assert.throws(() => readSigned(ISSUER, JSON.stringify(proof), { nowS: NOW_S }, (i, t, n) => {
    const { statement: s } = reader.tctEnvelope(i, t, n);
    return { statement: s, bind: () => {} };
  }), (e: any) => e.rule === "tct_header");
});

// ── F7 ───────────────────────────────────────────────────────────────────────────────────────────────

const field = (n: number, b: Uint8Array | string): Buffer => {
  const v = Buffer.from(b);
  return Buffer.concat([Buffer.from([(n << 3) | 2, v.length]), v]);
};

function refusal(code: Code, reason: string, reasonCode: string): seam.SeamRpcError {
  const entry = Buffer.concat([field(1, "reason_code"), field(2, reasonCode)]);
  const info = Buffer.concat([field(1, reason), field(2, "seam.zer07labs.com"), field(3, entry)]);
  const any = Buffer.concat([field(1, "type.googleapis.com/google.rpc.ErrorInfo"), field(2, info)]);
  const blob = Buffer.concat([Buffer.from([8, code]), field(3, any)]).toString("base64");
  return toSeamError(new ConnectError("refused", code, { "grpc-status-details-bin": blob })) as seam.SeamRpcError;
}

test("F7: a final refusal is the exact (status, reason, reason_code) triple", () => {
  // The two that are final.
  assert.equal(seam.finalRefusal(refusal(Code.InvalidArgument, "TOO_LARGE", "entry_too_large")), "entry_too_large");
  assert.equal(
    seam.finalRefusal(refusal(Code.FailedPrecondition, "NO_CONTENT_STORE", "no_content_store")),
    "no_content_store",
  );
  // (a) another status.
  for (const code of [Code.ResourceExhausted, Code.Unavailable])
    assert.equal(seam.finalRefusal(refusal(code, "TOO_LARGE", "entry_too_large")), undefined, Code[code]);
  // (b) TOO_LARGE with a code that is not one of its own.
  for (const rc of ["no_content_store", "added_later"])
    assert.equal(seam.finalRefusal(refusal(Code.InvalidArgument, "TOO_LARGE", rc)), undefined, rc);
  // NO_CONTENT_STORE pairs only with its own code.
  assert.equal(seam.finalRefusal(refusal(Code.FailedPrecondition, "NO_CONTENT_STORE", "entry_too_large")), undefined);
});

// ── F8 ───────────────────────────────────────────────────────────────────────────────────────────────

test("F8: a part proof is for 1 to 16,777,216 plain bytes, and a check never throws", () => {
  const salt = new Uint8Array(32).fill(1);
  const part = (n: number) => ({ role: 1, media: 1, plain: new Uint8Array(n) });
  assert.throws(() => seam.partProof(salt, part(0)), RangeError);
  assert.throws(() => seam.partProof(salt, part(16_777_217)), RangeError);
  assert.equal(seam.partProof(salt, part(16_777_216)).length, 32);
  const held = {
    type: seam.ITEM_TYPE_HELD, kind: "held", role: 1, media: 1, message_number: 0,
    plain_length: 16_777_217, stored_length: 0, proof: new Uint8Array(32), stored_hash: new Uint8Array(32),
  } as const;
  assert.equal(seam.checkPartProof(salt, held, new Uint8Array(16_777_217)), false);
  assert.equal(seam.checkPartProof(salt, { ...held, plain_length: 0 }, new Uint8Array(0)), false);
  for (const n of [0, 31, 33]) assert.equal(seam.checkPartProof(new Uint8Array(n), { ...held, plain_length: 4 }, new Uint8Array(4)), false);
  assert.equal(seam.checkPartProof(salt, { ...held, plain_length: 4, role: 0x100 }, new Uint8Array(4)), false);
});
