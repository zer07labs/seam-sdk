// `verifyTct` reads `exp` as the runtime does, pinned by a vector every SDK shares.
//
// `exp` must be a JSON integer in the i64 range. JavaScript's `>=` would coerce the string "10000000000",
// `true` and `[2000000000]` to a number, and an object to NaN, which never compares as expired. A fraction
// is refused too, `2000000000.0` included: `JSON.parse` cannot tell that one from an integer.
//
// A token is expired only when `exp < now - 30`, the clock difference the runtime allows.
//
// The vector is SDK-owned and machine-emitted by `scripts/emit_tct_exp_vectors.py`, which derives
// each `expect` from the RULE rather than from any implementation. `go/crypto/tct_exp_vector_test.go`
// and `python/tests/test_tct_exp_vector.py` read the same file, so the three languages are held to
// one artifact instead of three opinions.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

import { type Commitment, verifyTct } from "../src/crypto.js";

type ExpCase = {
  name: string;
  why: string;
  now_s: number;
  jws: string;
  expect: boolean;
};

const vector = JSON.parse(
  readFileSync(
    join(dirname(fileURLToPath(import.meta.url)), "..", "..", "conformance", "tct_exp_extended.json"),
    "utf8",
  ),
) as {
  issuer_aid: string;
  // The emitter writes JSON, where an absent `supersedes` is `null`; `Commitment` spells the same
  // thing as an optional field. Normalized once, below, rather than cast away at each call.
  commitment: Omit<Commitment, "supersedes"> & { supersedes: string | null };
  cases: ExpCase[];
};

const commitment: Commitment = {
  ...vector.commitment,
  supersedes: vector.commitment.supersedes ?? undefined,
};

test("the vector can actually fail", () => {
  // A vector of nothing-but-refusals is free to satisfy: `return false` would pass all of it. At
  // least one case must be a token that genuinely verifies, so a regression in the signature check,
  // the AID parse or the commitment framing reddens here rather than quietly turning every refusal
  // below into a pass for the wrong reason.
  assert.ok(vector.cases.length > 0, "empty vector");
  assert.ok(
    vector.cases.some((c) => c.expect),
    "no case expects acceptance; a verifyTct stuck at false would pass this whole file",
  );
});

for (const c of vector.cases) {
  test(`exp shape: ${c.name}`, () => {
    const got = verifyTct(vector.issuer_aid, c.jws, commitment, c.now_s);
    assert.equal(got, c.expect, `verifyTct(now_s=${c.now_s}) disagrees with the vector.\n  ${c.why}`);
  });
}

test("the boolean case runs at a clock where the bug is visible", () => {
  // `ToNumber(true)` is 1, which reads as expired at any clock above 31. The case tests the type rule only
  // at an earlier clock.
  const boolean = vector.cases.find((c) => c.name === "boolean_true");
  assert.ok(boolean, "the vector must carry a boolean exp case");
  assert.equal(boolean.now_s, 0, "at any clock above 31 this case passes whether or not the rule exists");
  assert.equal(boolean.expect, false);
});

test("a number with a fraction is refused, even a zero one, where its integer verifies", () => {
  const at = (name: string) => vector.cases.find((c) => c.name === name)!;
  const [whole, zero, half] = ["integer_future", "float_integral", "fractional"].map(at);
  assert.deepEqual([whole.expect, zero.expect, half.expect], [true, false, false]);
  assert.deepEqual([zero.now_s, half.now_s], [whole.now_s, whole.now_s]);
  const payload = Buffer.from(zero.jws.split(".")[1], "base64url").toString("utf8");
  assert.match(payload, /"exp":2000000000\.0[,}]/, "the literal must keep its fraction");
});

test("a clock that is not a number verifies no token", () => {
  const whole = vector.cases.find((c) => c.name === "integer_future")!;
  const at = (nowS: number) => verifyTct(vector.issuer_aid, whole.jws, vector.commitment, nowS);
  assert.equal(at(whole.now_s), true);
  for (const nowS of [NaN, Infinity, -Infinity]) assert.equal(at(nowS), false);
});
