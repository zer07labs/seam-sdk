// Stage B log positions (`src/locator.ts`) over `conformance/sdk_id_vectors.json`. Mirrors
// `python/tests/test_locator.py`.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { create } from "@bufbuild/protobuf";

import { SessionStepSchema, WhoAmIResponseSchema } from "../gen/seam/api/v1/seam_pb.js";
import { ChainLocatorSchema, SeamEventSchema } from "../gen/seam/event/v1/seam_event_pb.js";
import { MalformedLocatorError, chainKeyRefusal, locatorOf, stepPosition } from "../src/locator.js";

interface Chain {
  tenant: string;
  flow_id: string;
  env: string;
  version: number;
  stripe: number;
  error?: string;
}
const V = JSON.parse(
  readFileSync(new URL("../../conformance/sdk_id_vectors.json", import.meta.url), "utf8"),
) as { chain_locators: { valid: Chain[]; invalid: Chain[] } };

function msg(c: Chain, flowSeq = 42n) {
  return create(ChainLocatorSchema, {
    tenant: c.tenant,
    flowId: c.flow_id,
    env: c.env,
    version: c.version,
    stripe: c.stripe,
    flowSeq,
  });
}
const carriers = (c: Chain, flowSeq?: bigint) => [
  create(SessionStepSchema, { locator: msg(c, flowSeq) }),
  create(SeamEventSchema, { chainLocator: msg(c, flowSeq) }),
];

test("valid locators read back on both carriers", () => {
  for (const c of V.chain_locators.valid) {
    assert.equal(chainKeyRefusal(c.tenant, c.flow_id, c.env, c.version, c.stripe), null);
    for (const m of carriers(c)) {
      assert.deepEqual(locatorOf(m), {
        tenant: c.tenant,
        flowId: c.flow_id,
        env: c.env,
        version: c.version,
        stripe: c.stripe,
        flowSeq: 42n,
      });
    }
  }
});

test("flow_seq 0 is a position, not absence", () => {
  const c = V.chain_locators.valid[0] as Chain;
  for (const m of carriers(c, 0n)) assert.equal(locatorOf(m)?.flowSeq, 0n);
});

test("invalid locators name the ChainKeyError variant", () => {
  for (const c of V.chain_locators.invalid) {
    assert.equal(chainKeyRefusal(c.tenant, c.flow_id, c.env, c.version, c.stripe), c.error);
    for (const m of carriers(c)) {
      assert.throws(
        () => locatorOf(m),
        (e: unknown) => e instanceof MalformedLocatorError && e.error === c.error,
        JSON.stringify(c),
      );
    }
  }
});

test("an absent locator is undefined", () => {
  assert.equal(locatorOf(create(SessionStepSchema, {})), undefined);
  assert.equal(locatorOf(create(SeamEventSchema, {})), undefined);
});

test("the wrong carrier is a TypeError, never 'no locator'", () => {
  const who = create(WhoAmIResponseSchema, {});
  assert.throws(() => locatorOf(who as never), TypeError);
  assert.throws(() => stepPosition(who as never), TypeError);
});

test("step position maps 0 to undefined", () => {
  assert.deepEqual(stepPosition(create(SessionStepSchema, {})), {
    stepNo: undefined,
    lastStepHeld: undefined,
  });
  assert.deepEqual(stepPosition(create(SessionStepSchema, { stepNo: 3, lastStepHeld: 2 })), {
    stepNo: 3,
    lastStepHeld: 2,
  });
});
