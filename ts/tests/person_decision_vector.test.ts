// person-decision.v1: every row of `conformance/person_decision_v1_vector.json` (seam-runtime's frozen
// vector), and the sign helper. Mirrors `python/tests/test_person_decision_vector.py`.
//
// Each case rebuilds `content` and `signed` byte for byte, then reads the offline verdict in the spec's
// order: the signature first (`bad_signature`), then the offline window (`lifetime`). The admission default
// (a 15-minute maximum lifetime) is the runtime's alone; the sign helper refuses what it would.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { p256 } from "@noble/curves/p256";
import {
  InvalidDecisionIdError,
  PERSON_DECISION_DEFAULT_LIFETIME_MS,
  PERSON_DECISION_DOMAIN,
  PERSON_DECISION_MAX_LIFETIME_MS_DEFAULT,
  personDecisionContent,
  personDecisionOfflineWindowHolds,
  personDecisionSignatureOk,
  personDecisionSigned,
  personDecisionToRest,
  signPersonDecision,
  type PersonDecisionKey,
} from "../src/index.js";

type Row = Record<string, any>;
// The u64_max_times row carries 2^64 - 1: read every integer past 2^53 as a decimal string, never a double.
const VECTOR = JSON.parse(
  readFileSync(new URL("../../conformance/person_decision_v1_vector.json", import.meta.url), "utf8").replace(
    /([:\[,]\s*)(\d{16,})(?=\s*[,\]}])/g,
    '$1"$2"',
  ),
);
const CASES: Record<string, Row> = Object.fromEntries((VECTOR.cases as Row[]).map((c) => [c.name, c]));
// RFC 8032 §7.1 test 1: the vector's `ed25519` voter key.
const RFC8032_SEED = new Uint8Array(Buffer.from("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "hex"));
const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const unhex = (s: string) => new Uint8Array(Buffer.from(s, "hex"));
const ms = (v: number | string): bigint => BigInt(v);

function built(f: Row): [Uint8Array, Uint8Array] {
  const content = personDecisionContent(f.tenant, f.namespace, f.decision_id, f.case_digest, f.action);
  const signed = personDecisionSigned(
    f.issuer,
    f.audience,
    f.voter_aid,
    f.participant,
    content,
    ms(f.issued_at_ms),
    ms(f.expires_at_ms),
    f.reason,
  );
  return [content, signed];
}

function offline(c: Row): string {
  const f = c.fields;
  const [, signed] = built(f);
  if (!personDecisionSignatureOk(f.voter_aid, signed, unhex(c.signature_hex))) return "bad_signature";
  if (!personDecisionOfflineWindowHolds(ms(f.issued_at_ms), ms(f.expires_at_ms), ms(f.accepted_at_ms))) return "lifetime";
  return "ok";
}

test("the vector is the one this reader knows", () => {
  assert.equal(VECTOR.domain, PERSON_DECISION_DOMAIN);
  assert.equal(VECTOR.skew_ms, 60_000);
  assert.equal(VECTOR.admission_max_lifetime_ms_default, PERSON_DECISION_MAX_LIFETIME_MS_DEFAULT);
  assert.equal(Object.keys(CASES).length, 32);
  assert.equal(VECTOR.cases.length, 32);
  assert.equal(CASES.u64_max_times!.fields.issued_at_ms, "18446744073709551615");
});

for (const c of VECTOR.cases as Row[]) {
  test(`person decision ${c.name}: bytes and offline verdict ${c.expect.offline}`, () => {
    const [content, signed] = built(c.fields);
    assert.equal(hex(content), c.content_hex);
    assert.equal(hex(signed), c.signed_hex);
    assert.equal(offline(c), c.expect.offline);
  });
}

test("the case digest reads as text or raw bytes", () => {
  const f = CASES.ed25519!.fields;
  const raw = unhex(f.case_digest.slice("sha256:".length));
  assert.equal(hex(personDecisionContent(f.tenant, f.namespace, f.decision_id, raw, f.action)), CASES.ed25519!.content_hex);
  for (const bad of ["sha256:" + "A".repeat(64), "sha256:" + "a".repeat(63), "a".repeat(64), new Uint8Array(31)])
    assert.throws(() => personDecisionContent("t", "n", "d", bad, "a"));
});

test("the offline window has no maximum", () => {
  const MAX = (1n << 64n) - 1n;
  assert.ok(personDecisionOfflineWindowHolds(0, MAX, 5));
  assert.ok(!personDecisionOfflineWindowHolds(10, 9, 9));
  assert.ok(personDecisionOfflineWindowHolds(60_000, 70_000, 0));
  assert.ok(!personDecisionOfflineWindowHolds(60_001, 70_000, 0));
  assert.ok(!personDecisionOfflineWindowHolds(0, 10, 11));
  assert.ok(personDecisionOfflineWindowHolds(MAX, MAX, MAX));
  assert.ok(!personDecisionOfflineWindowHolds(true as unknown as number, 1, 1));
  assert.ok(!personDecisionOfflineWindowHolds(-1, 1, 1));
  assert.ok(!personDecisionOfflineWindowHolds(MAX + 1n, MAX + 1n, 0));
});

test("an AID of another form never verifies", () => {
  const c = CASES.ed25519!;
  const [, signed] = built(c.fields);
  const sig = unhex(c.signature_hex);
  const aid: string = c.fields.voter_aid;
  assert.ok(personDecisionSignatureOk(aid, signed, sig));
  const bare = "aid:pubkey:" + aid.slice("aid:pubkey:ed25519:".length);
  assert.ok(personDecisionSignatureOk(bare, signed, sig));
  for (const other of ["aid:pubkey:p256:" + aid.slice(19), "aid:key:x", aid + "=", ""])
    assert.ok(!personDecisionSignatureOk(other, signed, sig), other);
});

test("the P-256 row's high-S twin is refused, and its low-S original verifies", () => {
  const c = CASES.p256!;
  const [, signed] = built(c.fields);
  const sig = unhex(c.signature_hex);
  assert.ok(personDecisionSignatureOk(c.fields.voter_aid, signed, sig));
  const s = BigInt("0x" + hex(sig.subarray(32)));
  const twin = new Uint8Array([...sig.subarray(0, 32), ...unhex((P256_N - s).toString(16).padStart(64, "0"))]);
  assert.ok(!personDecisionSignatureOk(c.fields.voter_aid, signed, twin));
  assert.ok(!personDecisionSignatureOk(c.fields.voter_aid, signed, new Uint8Array([...sig, 0])));
});

// ── the sign helper ──────────────────────────────────────────────────────────────────────────────────

function signFields(f: Row, key: PersonDecisionKey, extra: { issuedAtMs?: number | bigint; expiresAtMs?: number | bigint } = {}) {
  return signPersonDecision(key, {
    tenant: f.tenant,
    namespace: f.namespace,
    decisionId: f.decision_id,
    caseDigest: f.case_digest,
    action: f.action,
    issuer: f.issuer,
    participant: f.participant,
    reason: f.reason,
    audience: f.audience,
    ...extra,
  });
}

test("the sign helper reproduces the ed25519 row", () => {
  const c = CASES.ed25519!;
  const f = c.fields;
  const p = signFields(f, RFC8032_SEED, { issuedAtMs: ms(f.issued_at_ms), expiresAtMs: ms(f.expires_at_ms) });
  assert.equal(p.voterAid, f.voter_aid);
  assert.equal(hex(p.contentDigest), c.content_hex);
  assert.equal(hex(p.signature), c.signature_hex); // Ed25519 is deterministic
  assert.deepEqual(signFields(f, { ed25519: RFC8032_SEED }, { issuedAtMs: ms(f.issued_at_ms), expiresAtMs: ms(f.expires_at_ms) }), p);
});

test("a P-256 signature round-trips low-S", () => {
  const f = CASES.p256!.fields;
  for (let k = 0; k < 8; k++) {
    const scalar = p256.utils.randomPrivateKey();
    const p = signFields(f, { p256: scalar }, { issuedAtMs: 1000, expiresAtMs: 2000 });
    assert.ok(p.voterAid.startsWith("aid:pubkey:p256:"));
    assert.equal(p.signature.length, 64);
    assert.ok(BigInt("0x" + hex(p.signature.subarray(32))) <= P256_N / 2n);
    const signed = personDecisionSigned(f.issuer, f.audience, p.voterAid, f.participant, p.contentDigest, 1000, 2000, f.reason);
    assert.ok(personDecisionSignatureOk(p.voterAid, signed, p.signature));
  }
});

test("the default window is five minutes from now", () => {
  const f = CASES.ed25519!.fields;
  const p = signFields(f, RFC8032_SEED);
  assert.equal(p.expiresAtMs - p.issuedAtMs, BigInt(PERSON_DECISION_DEFAULT_LIFETIME_MS));
  const p2 = signFields(f, RFC8032_SEED, { issuedAtMs: 5 });
  assert.deepEqual([p2.issuedAtMs, p2.expiresAtMs], [5n, 5n + 300_000n]);
});

test("the sign helper refuses a window admission would", () => {
  const f = CASES.ed25519!.fields;
  for (const w of [
    { issuedAtMs: 10, expiresAtMs: 9 },
    { issuedAtMs: 0, expiresAtMs: PERSON_DECISION_MAX_LIFETIME_MS_DEFAULT + 1 },
    { issuedAtMs: -1, expiresAtMs: 5 },
  ])
    assert.throws(() => signFields(f, RFC8032_SEED, w), RangeError);
});

test("the sign helper refuses a non-canonical decision id", () => {
  const f = { ...CASES.ed25519!.fields };
  for (const bad of ["dec:acme:s1", String(f.decision_id).toUpperCase(), "x"]) {
    f.decision_id = bad;
    assert.throws(() => signFields(f, RFC8032_SEED), InvalidDecisionIdError);
  }
});

test("the sign helper refuses another key type", () => {
  const f = CASES.ed25519!.fields;
  assert.throws(() => signFields(f, "seed" as unknown as PersonDecisionKey), TypeError);
  assert.throws(() => signFields(f, new Uint8Array(31)), RangeError);
  assert.throws(() => signFields(f, { p256: new Uint8Array(48) }), RangeError);
});

test("personDecisionToRest", () => {
  const f = CASES.ed25519!.fields;
  const p = signFields(f, RFC8032_SEED, { issuedAtMs: 1, expiresAtMs: 2 });
  assert.deepEqual(personDecisionToRest(p), {
    participant: f.participant,
    proof: { pop: { voter_aid: p.voterAid, issued_at_ms: 1, expires_at_ms: 2, signature: Buffer.from(p.signature).toString("base64url") } },
    reason: f.reason,
  });
});
