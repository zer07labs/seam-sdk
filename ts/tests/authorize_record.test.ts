// `getAuthorizeRecord` (`SeamAuthorization/GetAuthorizeRecord`, runtime 0.153.0, seam-runtime R5b).
//
// Mirrors python/tests/test_authorize_record.py. The credential wiring is pinned with the other
// subject-scoped verbs in unit_plumbing.test.ts; this file pins the typed results: the view decodes
// whole, every NOT_FOUND is ONE AuthorizeRecordNotFoundError whatever its message, and every UNAVAILABLE
// is the bounded-retryable AuthorizeRecordUnavailableError. The runtime ships no record-view fixture
// (seam-runtime 4ee4d273a), so the decode test pins a view built from the generated schema here.
import { test } from "node:test";
import assert from "node:assert/strict";
import { create, fromBinary, toBinary, type DescMessage, type MessageInitShape } from "@bufbuild/protobuf";
import type { DescMethodUnary } from "@bufbuild/protobuf";
import { Code, ConnectError } from "@connectrpc/connect";
import type { Transport, UnaryResponse } from "@connectrpc/connect";
import {
  AuthorizeRecordViewSchema,
  AuthorizeVerdict,
  Proof,
} from "../gen/seam/api/v1/seam_pb.js";
import { SeamClient } from "../src/client.js";
import {
  AuthorizeRecordNotFoundError,
  AuthorizeRecordUnavailableError,
  NotFoundError,
  PermissionDeniedError,
  UnavailableError,
  isAuthorizeRecordUnavailable,
  isRetryable,
  toSeamError,
} from "../src/errors.js";
import { WIRE_FEATURE_AUTHORIZE_RECORDS } from "../src/outcome.js";
import { withSessionRetry } from "../src/retry.js";

const ID = "01JDZ8N0K3AUTHZREC0000000A";
const DATA = new Uint8Array([0x00, 0x01, ...new TextEncoder().encode('{"amount":42}'), 0xff]);

function view(over: Record<string, unknown> = {}) {
  return {
    authorizeId: ID,
    tenant: "acme",
    namespace: "payments",
    verdict: AuthorizeVerdict.ALLOW,
    outcome: "refund.approved",
    data: DATA,
    flowId: "flow-7",
    occurredAt: 1_764_400_000_000n,
    proof: Proof.NONE,
    ...over,
  };
}

/** A transport whose GetAuthorizeRecord answers from `handle` (throw to refuse). */
function transport(handle: () => Record<string, unknown>, seen: { calls: number }): Transport {
  return {
    async unary<I extends DescMessage, O extends DescMessage>(
      method: DescMethodUnary<I, O>,
      _signal: AbortSignal | undefined,
      _timeoutMs: number | undefined,
      _headers: HeadersInit | undefined,
      input: MessageInitShape<I>,
    ): Promise<UnaryResponse<I, O>> {
      assert.equal(method.name, "GetAuthorizeRecord");
      assert.equal((input as { authorizeId: string }).authorizeId, ID);
      seen.calls++;
      const out = handle();
      return {
        stream: false,
        service: method.parent,
        method,
        header: new Headers(),
        trailer: new Headers(),
        message: create(method.output, out as MessageInitShape<O>),
      };
    },
    async stream() {
      throw new Error("no streams here");
    },
  };
}

function client(handle: () => Record<string, unknown>) {
  const seen = { calls: 0 };
  return { c: new SeamClient(transport(handle, seen)), seen };
}

const refuse = (code: Code, msg: string) => () => {
  // Mapped as the real client's interceptor maps it, so the retype is exercised on a typed error.
  throw toSeamError(new ConnectError(msg, code));
};

test("the view decodes whole and is never evidence", async () => {
  const { c } = client(() => view());
  const got = await c.getAuthorizeRecord(ID);
  assert.equal(got.authorizeId, ID);
  assert.equal(got.verdict, AuthorizeVerdict.ALLOW);
  assert.equal(got.outcome, "refund.approved");
  assert.deepEqual(Array.from(got.data), Array.from(DATA));
  assert.equal(got.flowId, "flow-7");
  assert.equal(got.occurredAt, 1_764_400_000_000n);
  assert.equal(got.proof, Proof.NONE);
  const back = fromBinary(AuthorizeRecordViewSchema, toBinary(AuthorizeRecordViewSchema, got));
  assert.deepEqual(Array.from(back.data), Array.from(DATA));
  assert.equal(back.occurredAt, 1_764_400_000_000n);
});

test("the view's field numbers match the contract", () => {
  const nums = Object.fromEntries(AuthorizeRecordViewSchema.fields.map((f) => [f.name, f.number]));
  assert.deepEqual(nums, {
    authorize_id: 1,
    tenant: 2,
    namespace: 3,
    verdict: 4,
    outcome: 5,
    data: 6,
    flow_id: 7,
    occurred_at: 8,
    proof: 9,
  });
  assert.equal(Proof.NONE, 1);
});

test("an absent flow_id decodes as absent", async () => {
  const { c } = client(() => view({ flowId: undefined }));
  assert.equal((await c.getAuthorizeRecord(ID)).flowId, undefined);
});

for (const msg of ["no such authorize record", "", "something the runtime might say one day"]) {
  test(`every NOT_FOUND is one typed miss whatever the message (${JSON.stringify(msg)})`, async () => {
    const { c, seen } = client(refuse(Code.NotFound, msg));
    const e = await c.getAuthorizeRecord(ID).then(
      () => assert.fail("resolved"),
      (x: unknown) => x,
    );
    assert.ok(e instanceof AuthorizeRecordNotFoundError);
    assert.ok(e instanceof NotFoundError);
    assert.equal(isRetryable(e), false);
    assert.equal(seen.calls, 1);
  });
}

test("a raw (unmapped) NOT_FOUND is retyped too", async () => {
  const { c } = client(() => {
    throw new ConnectError("x", Code.NotFound);
  });
  await assert.rejects(c.getAuthorizeRecord(ID), AuthorizeRecordNotFoundError);
});

test("UNAVAILABLE is the bounded-retryable class, and the SDK itself never retries", async () => {
  const { c, seen } = client(refuse(Code.Unavailable, "key access denied"));
  const e = await c.getAuthorizeRecord(ID).then(
    () => assert.fail("resolved"),
    (x: unknown) => x,
  );
  assert.ok(e instanceof AuthorizeRecordUnavailableError);
  assert.ok(e instanceof UnavailableError);
  assert.ok(isAuthorizeRecordUnavailable(e));
  assert.ok(isRetryable(e));
  assert.equal(seen.calls, 1);
});

test("retry of an unavailable read stops at the attempt cap (a revoked key may never clear)", async () => {
  const { c, seen } = client(refuse(Code.Unavailable, "key access denied"));
  await assert.rejects(
    withSessionRetry(() => c.getAuthorizeRecord(ID), { maxAttempts: 3, sleep: async () => {} }),
    AuthorizeRecordUnavailableError,
  );
  assert.equal(seen.calls, 3);
});

test("retry of an unavailable read returns once it clears", async () => {
  let n = 0;
  const { c, seen } = client(() => (n++ === 0 ? refuse(Code.Unavailable, "x")() : view()));
  const got = await withSessionRetry(() => c.getAuthorizeRecord(ID), { sleep: async () => {} });
  assert.equal(got.authorizeId, ID);
  assert.equal(seen.calls, 2);
});

test("a plain UNAVAILABLE elsewhere is still not retryable", () => {
  const e = toSeamError(new ConnectError("down", Code.Unavailable));
  assert.ok(e instanceof UnavailableError && !(e instanceof AuthorizeRecordUnavailableError));
  assert.equal(isRetryable(e), false);
});

test("other statuses keep their class", async () => {
  const { c } = client(refuse(Code.PermissionDenied, "confined"));
  const e = await c.getAuthorizeRecord(ID).then(
    () => assert.fail("resolved"),
    (x: unknown) => x,
  );
  assert.ok(e instanceof PermissionDeniedError);
  assert.ok(!(e instanceof AuthorizeRecordNotFoundError));
});

test("the advert name is the runtime registry name", () => {
  assert.equal(WIRE_FEATURE_AUTHORIZE_RECORDS, "feature_flag.authorize_records");
});
