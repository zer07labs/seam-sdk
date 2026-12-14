// The error classes seal-tier verbs answer since seam-runtime#2761 (c4e0ab0eb), read by the retry
// tables — the twin of `python/tests/test_client_error_remap.py`.
//
// A full nonce store is RESOURCE_EXHAUSTED QUOTA_EXCEEDED (was UNAVAILABLE CHALLENGE_REFUSED); a store
// fault, or any fail-open fault of a seal verb, is FAILED_PRECONDITION REFUSAL_UNRECORDED (1s); a stale
// directory is FAILED_PRECONDITION CONFIG_STALE (5s); a session id in use is INVALID_ARGUMENT
// COORDINATION with no RetryInfo (was ALREADY_EXISTS SESSION_ALREADY_EXISTS) and is never retried.

import { test } from "node:test";
import assert from "node:assert/strict";
import { Code } from "@connectrpc/connect";
import {
  CONFIG_STALE_REASON,
  isConfigStale,
  isNotGoverned,
  isOverloaded,
  isRefusalUnrecorded,
  isRetryable,
  loadShedRetryClassifier,
  withSessionRetry,
} from "../src/index.js";
import { refusal } from "./session_unavailable.js";

const storeFull = () => refusal(Code.ResourceExhausted, "QUOTA_EXCEEDED", 3);
const storeFault = () => refusal(Code.FailedPrecondition, "REFUSAL_UNRECORDED", 1);
const configStale = () => refusal(Code.FailedPrecondition, "CONFIG_STALE", 5);
const idInUse = () => refusal(Code.InvalidArgument, "COORDINATION");

test("a full nonce store is QUOTA_EXCEEDED and backs off by its hint", () => {
  assert.ok(isOverloaded(storeFull()));
  assert.deepEqual(loadShedRetryClassifier(storeFull()), { delayMs: 3000 });
});

test("a nonce store fault is REFUSAL_UNRECORDED and retried unchanged", () => {
  const err = storeFault();
  assert.ok(isRefusalUnrecorded(err) && isRetryable(err));
  assert.equal(isOverloaded(err), false);
  assert.deepEqual(loadShedRetryClassifier(err), { delayMs: 1000 });
});

test("a stale directory is CONFIG_STALE and backs off by its hint", () => {
  const err = configStale();
  assert.equal(CONFIG_STALE_REASON, "CONFIG_STALE");
  assert.ok(isConfigStale(err));
  assert.equal(isRetryable(err), false);
  assert.equal(isOverloaded(err), false);
  assert.deepEqual(loadShedRetryClassifier(err), { delayMs: 5000 });
});

test("CONFIG_STALE is recognised on status and reason only", () => {
  assert.equal(isConfigStale(refusal(Code.Unavailable, "CONFIG_STALE", 5)), false);
  assert.equal(isConfigStale(storeFault()), false);
  assert.equal(isConfigStale(new Error("CONFIG_STALE")), false);
});

test("a session id in use is COORDINATION and never retried", () => {
  const err = idInUse();
  assert.equal(isRetryable(err), false);
  assert.equal(isOverloaded(err), false);
  assert.equal(isNotGoverned(err), false);
  assert.equal(loadShedRetryClassifier(err), undefined);
});

for (const [name, make, delayMs] of [
  ["store-full", storeFull, 3000],
  ["store-fault", storeFault, 1000],
  ["config-stale", configStale, 5000],
] as const) {
  test(`the load-shed classifier re-sends the same call without a fresh challenge (${name})`, async () => {
    let calls = 0;
    let refreshed = 0;
    const slept: number[] = [];
    const out = await withSessionRetry(
      async () => {
        calls++;
        if (calls === 1) throw make();
        return "sealed";
      },
      {
        classifier: loadShedRetryClassifier,
        refreshChallenge: async () => {
          refreshed++;
        },
        sleep: async (ms) => {
          slept.push(ms);
        },
        random: () => 0,
        budgetMs: 30_000,
      },
    );
    assert.equal(out, "sealed");
    assert.equal(calls, 2);
    assert.equal(refreshed, 0);
    assert.deepEqual(slept, [delayMs]);
  });
}

test("the load-shed classifier does not re-send an id in use", async () => {
  let calls = 0;
  await assert.rejects(
    withSessionRetry(
      async () => {
        calls++;
        throw idInUse();
      },
      { classifier: loadShedRetryClassifier, sleep: async () => {} },
    ),
  );
  assert.equal(calls, 1);
});
