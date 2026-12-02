// security-q1 P3: the Agent seed lives in a `#private` field — absent from JSON.stringify, util.inspect,
// Object.keys and spread, for the Agent itself and for the objects that hold one.

import { test } from "node:test";
import assert from "node:assert/strict";
import { inspect } from "node:util";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { Agent, SeamClient } from "../src/client.js";
import { createIdentityFile, loadIdentityFile } from "../src/identity.js";

const SEED = new Uint8Array(32).fill(0xa5);
const HEX = "a5a5a5a5";
const DEC = "165";

function assertNoSeed(label: string, text: string, hexNeedle = HEX, decNeedle = DEC): void {
  assert.ok(!text.toLowerCase().includes(hexNeedle), `${label} leaks seed hex: ${text}`);
  assert.ok(!text.includes(decNeedle), `${label} leaks seed bytes: ${text}`);
}

function inspections(x: unknown): string[] {
  return [inspect(x), inspect(x, { showHidden: true, depth: Infinity }), String(x)];
}

test("Agent: JSON.stringify, inspect, keys and spread carry no seed", () => {
  const agent = new Agent(SEED);
  assertNoSeed("JSON.stringify(agent)", JSON.stringify(agent));
  assert.deepEqual(JSON.parse(JSON.stringify(agent)), { aid: agent.aid });
  for (const s of inspections(agent)) assertNoSeed("inspect(agent)", s);
  assert.deepEqual(Object.keys(agent), []);
  assertNoSeed("spread", JSON.stringify({ ...agent }));
  assertNoSeed("nested", JSON.stringify({ wrapper: { agent } }));
  for (const s of inspections({ wrapper: { agent } })) assertNoSeed("inspect(nested)", s);
});

test("Agent.seed() returns a defensive copy", () => {
  const input = Uint8Array.from(SEED);
  const agent = new Agent(input);
  const aid = agent.aid;
  input.fill(0); // mutating the constructor input changes nothing
  assert.deepEqual(agent.seed(), SEED);
  const out = agent.seed();
  out.fill(1); // mutating a returned copy changes nothing
  assert.deepEqual(agent.seed(), SEED);
  assert.equal(agent.aid, aid);
});

test("a bound SeamClient never exposes the seed", () => {
  const client = SeamClient.connect("http://127.0.0.1:1", { agent: new Agent(SEED) });
  try {
    for (const s of inspections(client)) assertNoSeed("inspect(client)", s);
    let json: string | undefined;
    try {
      json = JSON.stringify(client);
    } catch {
      json = undefined; // a circular transport graph throws — that leaks nothing either
    }
    if (json !== undefined) assertNoSeed("JSON.stringify(client)", json);
  } finally {
    client.close();
  }
});

test("LoadedIdentity (regression guard) never exposes the seed", () => {
  const dir = mkdtempSync(join(tmpdir(), "seam-seed-privacy-"));
  try {
    const path = join(dir, "agent.json");
    createIdentityFile(path, { agentId: "a1", tenant: "t1", endpoint: "https://seam.example.com" });
    const loaded = loadIdentityFile(path);
    const hex = Buffer.from(loaded.agent.seed()).toString("hex").slice(0, 16);
    assert.equal(hex.length, 16);
    assertNoSeed("JSON.stringify(loaded)", JSON.stringify(loaded), hex, "\u0000never");
    for (const s of inspections(loaded)) assertNoSeed("inspect(loaded)", s, hex, "\u0000never");
    for (const s of inspections(loaded.agent)) assertNoSeed("inspect(loaded.agent)", s, hex, "\u0000never");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
