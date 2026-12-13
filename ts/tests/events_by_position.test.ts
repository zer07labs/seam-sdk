// Resume and redrive by position (runtime SB-U1): the per-chain `flowSeq` cursor of a Raft cell, which
// refuses the old outbox `seq` (`offset_cursor_on_raft_cell`). Server-free, through the real codec.
// Mirrors python/tests/test_events_by_position.py.

import assert from "node:assert/strict";
import { test } from "node:test";
import { create } from "@bufbuild/protobuf";
import { Code, ConnectError, createRouterTransport } from "@connectrpc/connect";

import { SeamAdminClient } from "../src/admin.js";
import { InvalidArgumentError } from "../src/errors.js";
import { locatorOf, MalformedLocatorError, type ChainLocator } from "../src/locator.js";
import { SeamEvents, type RedriveEventsRequest, type StreamEventsRequest } from "../gen/seam/api/v1/seam_pb.js";
import { ChainLocatorSchema } from "../gen/seam/event/v1/seam_event_pb.js";

const A: ChainLocator = { tenant: "acme", flowId: "loans", env: "live", version: 0, stripe: 0, flowSeq: 3n };
const B: ChainLocator = { tenant: "acme", flowId: "cards", env: "sandbox", version: 2, stripe: 1, flowSeq: 0n };
const CONTROL: ChainLocator = { tenant: "acme", flowId: "_control", env: "", version: 0, stripe: 0, flowSeq: 0n };
const HEADS: [ChainLocator, bigint][] = [[A, 6n], [B, 2n]];

const chainOf = (l: ChainLocator) => [l.tenant, l.flowId, l.env, l.version, l.stripe].join("/");
const plain = (l: ChainLocator): ChainLocator => ({
  tenant: l.tenant, flowId: l.flowId, env: l.env, version: l.version, stripe: l.stripe, flowSeq: l.flowSeq,
});

/** The runtime's SB-U1 rules: each listed chain from its `flowSeq` (inclusive), an unlisted one from 0,
 * and no outbox seq. */
function raftCell() {
  const streams: StreamEventsRequest[] = [];
  const redrives: RedriveEventsRequest[] = [];
  const refuse = () => new ConnectError("offset_cursor_on_raft_cell", Code.FailedPrecondition);
  const transport = createRouterTransport(({ service }) => {
    service(SeamEvents, {
      async *streamEvents(req) {
        streams.push(req);
        if (req.fromSeq > 0n) throw refuse();
        const start = new Map(req.fromLocators.map((l) => [chainOf(l), l.flowSeq]));
        for (const [chain, head] of HEADS) {
          for (let n = start.get(chainOf(chain)) ?? 0n; n < head; n++) {
            yield {
              eventId: `${chain.flowId}-${n}`,
              kind: "DECISION_SEALED",
              chainLocator: { ...chain, flowSeq: n },
            };
          }
        }
      },
      redriveEvents(req) {
        redrives.push(req);
        const from = req.fromLocator;
        if (!from) throw refuse();
        const outcomes = [];
        for (let n = from.flowSeq; n <= (req.toFlowSeq ?? from.flowSeq); n++) {
          outcomes.push({ status: "redriven", locator: { ...plain(from), flowSeq: n } });
        }
        return { outcomes };
      },
    });
  });
  return { admin: new SeamAdminClient(transport), streams, redrives };
}

test("a stream resumes by position with no gap and no repeat", async () => {
  const { admin, streams } = raftCell();
  const cursor = new Map<string, ChainLocator>();
  const seen: string[] = [];
  for await (const event of admin.streamEvents({ streamId: "s1", fromLocators: [] })) {
    const at = locatorOf(event)!;
    cursor.set(chainOf(at), { ...at, flowSeq: at.flowSeq + 1n });
    seen.push(event.eventId);
    if (seen.length === 4) break; // the consumer dies part way through the first chain
  }
  for await (const event of admin.streamEvents({ streamId: "s1", fromLocators: cursor.values() })) {
    seen.push(event.eventId);
  }
  assert.deepEqual(seen, [...[0, 1, 2, 3, 4, 5].map((n) => `loans-${n}`), "cards-0", "cards-1"]);
  assert.deepEqual(streams[1]!.fromLocators.map(plain), [{ ...A, flowSeq: 4n }]);
  assert.equal(streams[1]!.fromSeq, 0n);
  assert.equal(streams[1]!.streamId, "s1");
});

test("follow and several chains reach the wire", async () => {
  const { admin, streams } = raftCell();
  const fromLocators = [A, create(ChainLocatorSchema, B)];
  for await (const _ of admin.streamEvents({ streamId: "s1", fromLocators, follow: true })) void _;
  assert.deepEqual(streams[0]!.fromLocators.map(plain), [A, B]);
  assert.equal(streams[0]!.follow, true);
});

test("redrive by position: one, and a range", async () => {
  const { admin, redrives } = raftCell();
  const [one] = await admin.redriveEventsAt("acme", A, { eventId: "ev-1" });
  assert.deepEqual(plain(one!.locator!), A);
  // An outcome's own wire locator names the next redrive as it stands.
  const out = await admin.redriveEventsAt("acme", one!.locator!, { toFlowSeq: 5n });
  assert.deepEqual(out.map((o) => o.locator!.flowSeq), [3n, 4n, 5n]);
  assert.equal(redrives[0]!.eventId, "ev-1");
  assert.equal(redrives[0]!.toFlowSeq, undefined);
  assert.equal(redrives[1]!.toFlowSeq, 5n);
  assert.equal(redrives[1]!.eventId, undefined);
  for (const req of redrives) {
    assert.equal(req.fromSeq, 0n);
    assert.equal(req.toSeq, undefined);
  }
  await admin.redriveEventsAt("acme", B, { toFlowSeq: 0n });
  assert.equal(redrives[2]!.toFlowSeq, 0n);
});

test("a bad stream cursor is refused before the wire", () => {
  const { admin, streams } = raftCell();
  const bad: [object, new (...a: never[]) => Error][] = [
    [{ fromLocators: [A], fromSeq: 1n }, InvalidArgumentError], // one cursor, not two
    [{ fromLocators: [A], ack: true }, InvalidArgumentError], // a position never acks
    [{ fromLocators: [], ack: true }, InvalidArgumentError],
    [{ fromLocators: [A, { ...A, flowSeq: 9n }] }, InvalidArgumentError], // same chain twice
    [{ fromLocators: [CONTROL] }, InvalidArgumentError], // carries no sealed decisions
    [{ fromLocators: [{ ...A, env: "prod" }] }, MalformedLocatorError],
    [{ fromLocators: [{ ...A, flowSeq: -1n }] }, InvalidArgumentError],
    [{ fromLocators: [{ ...A, flowSeq: 3 }] }, InvalidArgumentError], // a number is not a bigint
    [{ fromLocators: [{ ...B, version: 2 ** 32 }] }, InvalidArgumentError],
    [{ fromLocators: [7] }, InvalidArgumentError],
  ];
  for (const [opts, kind] of bad) {
    assert.throws(() => admin.streamEvents({ streamId: "s1", ...opts } as never), kind);
  }
  assert.equal(streams.length, 0);
});

test("a bad redrive position is refused before the wire", async () => {
  const { admin, redrives } = raftCell();
  const bad: [unknown, object, new (...a: never[]) => Error][] = [
    [undefined, {}, InvalidArgumentError], // names no event
    [7n, {}, InvalidArgumentError], // an outbox seq is not a position
    [A, { toFlowSeq: 2n }, InvalidArgumentError], // ends before it starts
    [A, { toFlowSeq: 1n << 64n }, InvalidArgumentError],
    [{ ...A, tenant: "other" }, {}, InvalidArgumentError],
    [{ ...A, flowId: "" }, {}, MalformedLocatorError],
    ["loans", {}, InvalidArgumentError],
  ];
  for (const [from, opts, kind] of bad) {
    await assert.rejects(admin.redriveEventsAt("acme", from as never, opts as never), kind);
  }
  await assert.rejects(admin.redriveEventsAt("", A), InvalidArgumentError);
  assert.equal(redrives.length, 0);
});
