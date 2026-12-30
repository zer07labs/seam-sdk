// `conformance/gate_deferred_v1_vectors.json` (decision-api bundle `decision_api_gate_deferred_v1`, a byte copy;
// draft, not pinned) replayed against the TS value layer. The same file is replayed by Python. Every case is
// replayed, and a case of a shape this file does not know fails the suite.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { ed25519 } from "@noble/curves/ed25519";
import { sha256 } from "@noble/hashes/sha256";

import {
  GATE_DEFERRED_ACK_KEYS,
  GATE_DEFERRED_FALLBACKS,
  GATE_DEFERRED_FORMAT,
  GATE_DEFERRED_KIND,
  GATE_DEFERRED_MAX_WINDOW_MS,
  GATE_DEFERRED_MESSAGE_LEN,
  GATE_DEFERRED_MIN_WINDOW_MS,
  GATE_DEFERRED_MODE,
  GateDeferredRefusedError,
  GateDeferredRequestRefusedError,
  checkDecidedLink,
  checkDeferredAck,
  checkDeferredRequest,
  deferredSigningMessage,
  verifyDeferredAck,
} from "../src/index.js";

type Json = Record<string, any>;
const RAW = readFileSync(new URL("../../conformance/gate_deferred_v1_vectors.json", import.meta.url), "utf8");
const BUNDLE: Json = JSON.parse(RAW);
const CASES: Record<string, Json> = BUNDLE.cases;
const C = CASES.constants;

// decision-api's published test key 1: seed = SHA-256("decision-api-gate-response.v1 TEST KEY 1"). A test key,
// not a secret; the vectors are signed with it.
const SEED = sha256(new TextEncoder().encode("decision-api-gate-response.v1 TEST KEY 1"));
const PK = ed25519.getPublicKey(SEED);
const KEY_ID = "ed25519:" + Buffer.from(sha256(PK)).toString("hex").slice(0, 16);
const KEYS = new Map([[KEY_ID, PK]]);

function kind(name: string, c: Json): "constants" | "link" | "request" | "ack" {
  if (name === "constants") return "constants";
  if (name.startsWith("link_")) return "link";
  if (name.startsWith("request_")) return "request";
  if ("envelope" in c) return "ack";
  throw new Error(`case ${name} has a shape this test does not replay`);
}

function refusedClass(fn: () => unknown): string {
  try {
    fn();
  } catch (e) {
    if (e instanceof GateDeferredRefusedError) return e.rule;
    throw e;
  }
  return "ok";
}

test("bundle identity and constants", () => {
  assert.equal(BUNDLE.bundle, "decision_api_gate_deferred_v1");
  assert.equal(BUNDLE.bundle_version, 1);
  assert.ok(RAW.endsWith("\n"));
  assert.equal(Object.keys(CASES).length, 36);
  assert.equal(C.format, GATE_DEFERRED_FORMAT);
  assert.equal(C.mode, GATE_DEFERRED_MODE);
  assert.equal(C.kind, GATE_DEFERRED_KIND);
  assert.equal(C.message_len, GATE_DEFERRED_MESSAGE_LEN);
  assert.equal(GATE_DEFERRED_MESSAGE_LEN, 70);
  assert.equal(C.min_decide_window_ms, GATE_DEFERRED_MIN_WINDOW_MS);
  assert.equal(C.max_decide_window_ms, GATE_DEFERRED_MAX_WINDOW_MS);
  assert.deepEqual(C.fallbacks, GATE_DEFERRED_FALLBACKS);
  assert.deepEqual(C.ack_keys, GATE_DEFERRED_ACK_KEYS);
  assert.equal(C.trusted_test_key, KEY_ID);
});

/** The bundle's decided answers still say version 2. The link is only read with an answer v4 now, so they are
 * given its name; a bundle that already has it is left as it is. */
const decided = (c: Json): Json =>
  c.decided_answer.format === "decision-api-gate-response.v2"
    ? { ...c.decided_answer, format: "decision-api-gate-response.v4" }
    : c.decided_answer;

test("a decided answer v2 never links", () => {
  const c = CASES.link_decided;
  const old = { ...decided(c), format: "decision-api-gate-response.v2" };
  assert.equal(refusedClass(() => checkDecidedLink(checkDeferredAck(c.ack), old)), "binding");
});

test("every vector replays", () => {
  let replayed = 0;
  for (const [name, c] of Object.entries(CASES)) {
    const k = kind(name, c);
    if (k === "constants") continue;
    replayed++;
    const expect = c.expect;
    if (k === "request") {
      if (expect.result === "ok") {
        checkDeferredRequest(c.request);
      } else {
        assert.throws(
          () => checkDeferredRequest(c.request),
          (e: unknown) =>
            e instanceof GateDeferredRequestRefusedError && e.status === expect.status && e.code === expect.code,
          name,
        );
      }
    } else if (k === "ack") {
      if (expect.result === "ok") {
        const v = verifyDeferredAck(c.envelope, KEYS);
        assert.deepEqual(v.ack, checkDeferredAck(c.ack), name);
        assert.equal(v.ackJcs, c.envelope.ack_jcs, name);
        checkDeferredRequest(c.request);
        assert.equal(v.ack.attemptId, c.request.attempt_id, name);
        assert.equal(v.ack.askId, c.request.ask_id, name);
        assert.equal(v.ack.policyDigest, c.request.expected_policy.digest, name);
      } else {
        assert.equal(refusedClass(() => verifyDeferredAck(c.envelope, KEYS)), expect.check, name);
      }
    } else {
      const ack = checkDeferredAck(c.ack);
      const want = expect.result === "ok" ? "ok" : expect.check;
      assert.equal(refusedClass(() => checkDecidedLink(ack, decided(c))), want, name);
      if (c.decided_full) assert.deepEqual(JSON.parse(c.decided_full.answer_jcs), c.decided_answer, name);
    }
  }
  assert.equal(replayed, 35);
});

test("a v2-prefixed signature never verifies as an acknowledgement", () => {
  assert.equal(refusedClass(() => verifyDeferredAck(CASES.signed_under_v2_prefix.envelope, KEYS)), "signature");

  const good = CASES.requested_certified.envelope;
  const leaf = sha256(new TextEncoder().encode(good.ack_jcs));
  const at: number = good.signature.signed_at_ms;
  const prefix = new TextEncoder().encode("decision-api-gate-response.v2\n");
  const v2 = new Uint8Array(prefix.length + 32 + 1 + 8);
  v2.set(prefix, 0);
  v2.set(leaf, prefix.length);
  v2[prefix.length + 32] = 1;
  new DataView(v2.buffer).setBigUint64(prefix.length + 33, BigInt(at), false);
  assert.equal(v2.length, 71);
  const signed = (msg: Uint8Array) => ({
    ack_jcs: good.ack_jcs,
    signature: { ...good.signature, sig: Buffer.from(ed25519.sign(msg, SEED)).toString("base64url") },
  });
  assert.equal(refusedClass(() => verifyDeferredAck(signed(v2), KEYS)), "signature");
  const ours = deferredSigningMessage(leaf, at);
  assert.equal(ours.length, 70);
  assert.equal(signed(ours).signature.sig, good.signature.sig);
  verifyDeferredAck(signed(ours), KEYS);
});

test("envelope text, bytes and a key record verify alike", () => {
  const e = CASES.requested_settling_explore.envelope;
  const text = JSON.stringify(e);
  const want = verifyDeferredAck(e, KEYS);
  assert.deepEqual(verifyDeferredAck(text, KEYS), want);
  assert.deepEqual(verifyDeferredAck(new TextEncoder().encode(text), KEYS), want);
  assert.deepEqual(verifyDeferredAck(e, { [KEY_ID]: PK }), want);
  assert.equal(refusedClass(() => verifyDeferredAck(e, {})), "signature");
});

test("signed_at_ms in envelope text must be spelled as plain digits, as the reference reads a u64", () => {
  const good = CASES.requested_certified.envelope;
  const text = JSON.stringify(good);
  const at = String(good.signature.signed_at_ms);
  verifyDeferredAck(text, KEYS);
  for (const spelling of [`${at}.0`, `${Number(at) / 1000}e3`, `${at}E0`]) {
    const bad = text.replace(`"signed_at_ms":${at}`, `"signed_at_ms":${spelling}`);
    assert.notEqual(bad, text);
    assert.equal(refusedClass(() => verifyDeferredAck(bad, KEYS)), "signature", spelling);
  }
});
