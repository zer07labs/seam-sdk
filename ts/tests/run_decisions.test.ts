// `runDecisions`: the `RunDecisions` batch stream over a real HTTP/2 server. Mirrors
// `python/tests/test_run_decisions.py`: a refused frame is an answer, the stream's own failure is typed, no
// deadline is set unless asked for, and ending the iteration ends the call.

import { test } from "node:test";
import assert from "node:assert/strict";
import * as http2 from "node:http2";
import type { AddressInfo } from "node:net";
import { create, type MessageInitShape } from "@bufbuild/protobuf";
import { Code, ConnectError, type HandlerContext } from "@connectrpc/connect";
import { connectNodeAdapter } from "@connectrpc/connect-node";

import {
  DecisionStreamRequestSchema,
  DecisionStreamResponseSchema,
  SeamCoordination,
  type DecisionStreamRequest,
} from "../gen/seam/api/v1/seam_pb.js";
import { SeamClient } from "../src/client.js";
import { SeamRpcError, UnavailableError } from "../src/errors.js";
import { TENANT_HEADER } from "../src/tenant.js";

const frame = (init: MessageInitShape<typeof DecisionStreamRequestSchema>) => create(DecisionStreamRequestSchema, init);
const nonces = (id: bigint, count: number) => frame({ id, kind: { case: "nonces", value: { count } } });
const decision = (id: bigint, sessionId: string) => frame({ id, kind: { case: "decision", value: { sessionId } } });
const FRAMES = [nonces(1n, 2), decision(2n, "slow"), decision(3n, "refuse"), decision(4n, "fast")];

async function* feed(frames: DecisionStreamRequest[]) {
  yield* frames;
}

interface Seen {
  context?: HandlerContext;
  abortAfter?: number;
  /** Resolves when the server sees the call end. */
  ended: Promise<void>;
}

/** Answers a nonce frame with a block, a decision named `refuse` with a refusal, any other with its
 * decision, and holds the first decision back until the next one. */
async function withServer(run: (client: SeamClient, seen: Seen) => Promise<void>) {
  let end!: () => void;
  const seen: Seen = { ended: new Promise<void>((r) => (end = r)) };
  const handler = connectNodeAdapter({
    routes: (router) => {
      router.service(SeamCoordination, {
        async *runDecisions(requests: AsyncIterable<DecisionStreamRequest>, context: HandlerContext) {
          seen.context = context;
          context.signal.addEventListener("abort", () => end());
          let held;
          let n = 0;
          for await (const { id, kind } of requests) {
            n++;
            if (kind.case === "nonces") {
              const block = Array.from({ length: kind.value.count }, (_, i) => `n${i}`);
              yield create(DecisionStreamResponseSchema, {
                id,
                kind: { case: "nonces", value: { nonces: block, receiverAid: "aid:pubkey:receiver" } },
              });
            } else if (kind.case === "decision" && kind.value.sessionId === "refuse") {
              yield create(DecisionStreamResponseSchema, {
                id,
                kind: { case: "refusal", value: { code: 8, message: "over budget", details: new Uint8Array([8, 8]) } },
              });
            } else if (kind.case === "decision") {
              const answer = create(DecisionStreamResponseSchema, {
                id,
                kind: { case: "decision", value: { decisionId: kind.value.sessionId } },
              });
              if (held === undefined) held = answer;
              else yield answer;
            }
            if (seen.abortAfter === n) throw new ConnectError("draining", Code.Unavailable);
          }
          if (held !== undefined) yield held;
        },
      });
    },
  });
  const server = http2.createServer(handler);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const client = SeamClient.connect(url, { tenant: "acme" });
  try {
    await run(client, seen);
  } finally {
    client.close();
    await new Promise<void>((r) => server.close(() => r()));
  }
}

test("every frame is answered by id, and a refused frame is an answer", async () => {
  await withServer(async (client, seen) => {
    const got = [];
    for await (const a of client.runDecisions(feed(FRAMES))) got.push(a);
    assert.deepEqual(
      got.map((a) => [a.id, a.kind.case]),
      [
        [1n, "nonces"],
        [3n, "refusal"],
        [4n, "decision"],
        [2n, "decision"],
      ],
    );
    const refusal = got[1].kind;
    assert.ok(refusal.case === "refusal");
    assert.equal(refusal.value.code, 8);
    assert.deepEqual([...refusal.value.details], [8, 8]);
    assert.equal(seen.context?.requestHeader.get(TENANT_HEADER), "acme");
  });
});

test("no deadline by default, and the caller's when given", async () => {
  await withServer(async (client, seen) => {
    for await (const _ of client.runDecisions(feed([nonces(1n, 1)]))) void _;
    assert.equal(seen.context?.timeoutMs(), undefined);
    for await (const _ of client.runDecisions(feed([nonces(1n, 1)]), { timeoutMs: 30_000 })) void _;
    const left = seen.context?.timeoutMs();
    assert.ok(left !== undefined && left <= 30_000, `timeout ${left}`);
  });
});

test("the stream's own failure is typed, after the answers that came first", async () => {
  await withServer(async (client, seen) => {
    seen.abortAfter = 1;
    const ids: bigint[] = [];
    await assert.rejects(async () => {
      for await (const a of client.runDecisions(feed(FRAMES))) ids.push(a.id);
    }, UnavailableError);
    assert.deepEqual(ids, [1n]);
  });
});

/** A feed that sends one nonce frame and then stays open, as a long batch does. */
async function* openFeed(release: Promise<void>) {
  yield nonces(1n, 1);
  await release;
}

test("an answer can feed the next frame", async () => {
  await withServer(async (client) => {
    let give!: (nonce: string) => void;
    const nonce = new Promise<string>((r) => (give = r));
    async function* frames() {
      yield nonces(1n, 1);
      yield decision(2n, await nonce);
    }
    const got: string[] = [];
    for await (const a of client.runDecisions(frames())) {
      if (a.kind.case === "nonces") give(a.kind.value.nonces[0]);
      if (a.kind.case === "decision") got.push(a.kind.value.decisionId);
    }
    assert.deepEqual(got, ["n0"]);
  });
});

for (const how of ["leaving the loop", "aborting the signal"]) {
  test(`${how} ends the call`, { timeout: 5_000 }, async () => {
    await withServer(async (client, seen) => {
      let release!: () => void;
      const open = openFeed(new Promise<void>((r) => (release = r)));
      const abort = new AbortController();
      let cut: ReturnType<typeof setTimeout> | undefined;
      try {
        const loop = async () => {
          for await (const _ of client.runDecisions(open, { signal: abort.signal })) {
            if (how === "leaving the loop") break;
            abort.abort();
          }
        };
        if (how === "leaving the loop") await loop();
        else await assert.rejects(loop, (e: SeamRpcError) => e instanceof SeamRpcError && e.code === Code.Canceled);
        const late = new Promise<never>((_, no) => {
          cut = setTimeout(() => no(new Error("the server still holds the call")), 2_000);
        });
        await Promise.race([seen.ended, late]);
      } finally {
        clearTimeout(cut);
        release();
      }
    });
  });
}
