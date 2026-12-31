import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { connect as tcpConnect, createServer, type AddressInfo } from "node:net";
import { Code, ConnectError, createClient } from "@connectrpc/connect";
import { createGrpcTransport } from "@connectrpc/connect-node";
import {
  Agent,
  IssuerMismatchError,
  SeamClient,
  type RunDecisionOptions,
  collectiveOutcomeOf,
  policyEnforcementOf,
  sealAttestationOf,
  allocationOf,
} from "../src/client.js";
import { SeamAdminClient } from "../src/admin.js";
import { requestSig, signVoterPop, voteContentDigest } from "../src/crypto.js";
import {
  AuthorizeRecordNotFoundError,
  InvalidArgumentError,
  PermissionDeniedError,
  FLOW_ASSERTION_UNSIGNED,
  FLOW_MISMATCH,
  UnauthenticatedError,
  flowRefusal,
  gateRefusalField,
  gateRetryClass,
  isLifecycleNotBuilt,
} from "../src/errors.js";
import { GateCase, GateUnit } from "../src/lifecycle.js";
import {
  WIRE_FEATURE_AUTHORIZE_RECORDS,
  WIRE_FEATURE_ENROLL_KIND,
  WIRE_FEATURE_OUTCOME_OBSERVED_AT,
  WIRE_FEATURE_OUTCOME_REWARD_METRICS,
} from "../src/outcome.js";
import { SeamCoordination } from "../gen/seam/api/v1/seam_pb.js";
import { DECISION_MODE, DEMO_NAMESPACE, DEMO_TENANT, demoVoterSeed, demoVoting } from "./demo_voters.js";
import { governanceEnv, mintOperatorToken } from "./operator_token.js";
import { sid as mintSid } from "./_sids.js";

const BIN = process.env.SEAM_GRPC_BIN;
const SKIP = !BIN && !process.env.SEAM_GRPC_ADDR;

/** Boot seam-grpc with BOTH planes (dev-open) on distinct ports; run `fn`, then tear down. Needs
 * SEAM_GRPC_BIN (a spawned binary) — used by the budget-resume loop, whose R9 resume is on the mgmt plane. */
async function withPlanes(
  dataPort: number,
  mgmtPort: number,
  fn: (dataAddr: string, mgmtUrl: string) => Promise<void>,
): Promise<void> {
  const proc = spawn(BIN!, {
    env: {
      ...process.env,
      ...governanceEnv(),
      SEAM_LISTEN: "127.0.0.1:0", // seam-server also binds HTTP; an ephemeral port per spawn
      SEAM_GRPC_LISTEN: `127.0.0.1:${dataPort}`,
      SEAM_GRPC_MGMT_LISTEN: `127.0.0.1:${mgmtPort}`,
      SEAM_DEV_INSECURE: "1",
      SEAM_ENFORCE_SUBJECT: "0", // explicit loopback off switch: unset enforces since seam-runtime deep-cleanup D10
    },
    stdio: "ignore",
  });
  try {
    await waitPort(dataPort);
    await waitPort(mgmtPort);
    await fn(`127.0.0.1:${dataPort}`, `http://127.0.0.1:${mgmtPort}`);
  } finally {
    proc.kill();
  }
}

function waitPort(port: number, timeoutMs = 5000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  return new Promise((resolve, reject) => {
    const tryOnce = () => {
      const s = tcpConnect(port, "127.0.0.1");
      s.once("connect", () => { s.destroy(); resolve(); });
      s.once("error", () => { s.destroy(); Date.now() > deadline ? reject(new Error("no server")) : setTimeout(tryOnce, 50); });
    };
    tryOnce();
  });
}

/** Run `fn` against a server: an already-running `SEAM_GRPC_ADDR`, or a spawned `SEAM_GRPC_BIN`.
 * SEAM_DEV_INSECURE lets the dev binary boot with the public dev seed AND enrol the demo tenant
 * (the [42;32] agent these tests admit as) — both required since the server refuses a public
 * identity by default (runtime security hardening). Distinct ports avoid cross-test collisions. */
async function withServer(port: number, fn: (addr: string) => Promise<void>, sections?: Record<string, unknown>): Promise<void> {
  const addr = process.env.SEAM_GRPC_ADDR ?? `127.0.0.1:${port}`;
  let proc: ReturnType<typeof spawn> | undefined;
  if (BIN && !process.env.SEAM_GRPC_ADDR) {
    proc = spawn(BIN, {
      env: { ...process.env, ...governanceEnv(sections), SEAM_LISTEN: "127.0.0.1:0", SEAM_GRPC_LISTEN: addr, SEAM_DEV_INSECURE: "1", SEAM_ENFORCE_SUBJECT: "0" },
      stdio: "ignore",
    });
    await waitPort(Number(addr.split(":")[1]));
  }
  try {
    await fn(addr);
  } finally {
    proc?.kill();
  }
}

const demoAgent = () => new Agent(new Uint8Array(32).fill(42));

test("full round trip: admit → decide → seal → read → verify", { skip: SKIP }, async () => {
  await withServer(8098, async (addr) => {
    const client = demoVoting(SeamClient.connect(`http://${addr}`));
    const agent = demoAgent();
    const dec = await client.runDecision(agent, mintSid("ts-1"), ["fraud-v3", "risk-v2"], [["fraud-v3", "APPROVE"], ["risk-v2", "APPROVE"]]);
    // #1687: a one-shot vote value is exactly APPROVE/REJECT/ABSTAIN (the voter signs it as sealed).
    assert.equal(dec.decidedValue, "APPROVE");
    assert.equal(dec.outcome, "Resolved");
    const record = await client.getDecision(dec.decisionId);
    assert.equal(record.outcome, "Resolved");
    assert.equal((await client.replayDecision(dec.decisionId)).chainVerified, true);
    // Runtime 0.61.0+ (seam-runtime#1361): derived policy enforcement and a seal attestation on the
    // record. Holds on 0.61.x (NOT_RECORDED) and on train-B runtimes (RECORDED) alike.
    const enforcement = policyEnforcementOf(record);
    assert.notEqual(enforcement, undefined);
    const immediateEnforcement = policyEnforcementOf(dec);
    if (immediateEnforcement !== undefined)
      assert.equal(enforcement?.enforced, immediateEnforcement.enforced);
    const attestation = sealAttestationOf(record);
    assert.ok(attestation);
    assert.notEqual(attestation.availability, "UNRECOGNIZED");
    if (attestation.availability === "RECORDED") {
      assert.equal(attestation.sealReason, "COMMIT");
      const immediateCollective = collectiveOutcomeOf(dec);
      if (immediateCollective !== undefined && attestation.collectiveOutcome !== undefined)
        assert.equal(attestation.collectiveOutcome.verdict, immediateCollective.verdict);
    }
    // Runtime 0.76.0+ (Branchpoint BP-8): an always-present allocation view. A runtime after
    // 0.247.0 writes an allocation on every decision. Nothing here runs an experiment or a router and the
    // call names no unit, so nothing chose: mode "none", the whole share, no unit.
    const allocation = allocationOf(record);
    assert.ok(allocation);
    assert.equal(allocation.availability, "RECORDED");
    assert.equal(allocation.allocation?.mode, "none");
    assert.equal(allocation.allocation?.allocationPropensity, 1);
    assert.ok(allocation.allocation?.optionVersion);
    assert.equal(allocation.allocation?.noUnit, true);
    assert.equal(allocation.allocation?.unitTag, "");
    // Runtime 0.63.0+ (seam-sdk#307): the runtime's version, credential-free. Always a semver string;
    // an exact match only when the run says which runtime it built (SEAM_EXPECTED_RUNTIME_VERSION).
    const version = await client.serverInfo();
    assert.match(version, /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/);
    const expected = process.env.SEAM_EXPECTED_RUNTIME_VERSION;
    if (expected) assert.equal(version, expected);
    const issuer = await client.issuerAid();
    assert.equal(await client.verifyDecision(dec.decisionId, issuer), true);
    // A wrong pinned issuer is a key-substitution signal — a DISTINCT error, not a bland false.
    await assert.rejects(
      client.verifyDecision(dec.decisionId, "aid:pubkey:ed25519:" + "A".repeat(43)),
      IssuerMismatchError,
    );
  });
});

test("H4: request features never affect the sealed record", { skip: SKIP }, async () => {
  await withServer(8095, async (addr) => {
    const client = demoVoting(SeamClient.connect(`http://${addr}`));
    const votes: [string, string][] = [["fraud-v3", "APPROVE"], ["risk-v2", "APPROVE"]];
    const plain = await client.runDecision(demoAgent(), mintSid("ts-feat-off"), ["fraud-v3", "risk-v2"], votes);
    const feat = await client.runDecision(demoAgent(), mintSid("ts-feat-on"), ["fraud-v3", "risk-v2"], votes, {
      amount_band: "high",
      channel: "card-present",
    });
    assert.equal(feat.decidedValue, plain.decidedValue);
    assert.equal(feat.outcome, plain.outcome);
    assert.ok(feat.policyVersion.length > 0); // the serving read routed a policy
    const recPlain = await client.getDecision(plain.decisionId);
    const recFeat = await client.getDecision(feat.decisionId);
    assert.equal(recFeat.outcome, recPlain.outcome);
    assert.equal(recFeat.classification, recPlain.classification);
  });
});

// BP-2 / OI-R6 end to end: reward/metrics/observedAt are accepted exactly while the replica advertises
// them, and refused INVALID_ARGUMENT (never dropped) while it does not. Holds on either side of BP-2c.
test("BP-2: outcome fields follow the advertised gate", { skip: SKIP }, async () => {
  await withServer(8094, async (addr) => {
    const client = demoVoting(SeamClient.connect(`http://${addr}`));
    const votes: [string, string][] = [["fraud-v3", "APPROVE"], ["risk-v2", "APPROVE"]];
    const dec = await client.runDecision(demoAgent(), mintSid("ts-bp2"), ["fraud-v3", "risk-v2"], votes);
    const features = await client.serverWireFeatures();
    // Every runtime this lane runs (seamd:main) is 0.71.0+; below that the fields would be dropped.
    assert.ok(features.includes(WIRE_FEATURE_ENROLL_KIND), String(features));
    assert.deepEqual(features, [...features].sort());
    const fields = { reward: 0.75, metrics: { latency_ms: 12.5 }, observedAt: new Date() };
    if (features.includes(WIRE_FEATURE_OUTCOME_REWARD_METRICS)) {
      assert.ok(features.includes(WIRE_FEATURE_OUTCOME_OBSERVED_AT));
      const opts = { idempotencyKey: "ts-bp2-outcome-1", verifiedBy: "qa", ...fields };
      assert.equal(await client.reportOutcome(dec.decisionId, true, opts), true);
      // A replay of the same outcome is a no-op; the same key with a different reward is refused.
      assert.equal(await client.reportOutcome(dec.decisionId, true, opts), true);
      await assert.rejects(client.reportOutcome(dec.decisionId, true, { ...opts, reward: 0.5 }), InvalidArgumentError);
    } else {
      assert.equal(features.includes(WIRE_FEATURE_OUTCOME_OBSERVED_AT), false);
      for (const one of [{ reward: 0.75 }, { metrics: { n: 1 } }, { observedAt: fields.observedAt }]) {
        await assert.rejects(
          client.reportOutcome(dec.decisionId, true, { idempotencyKey: "ts-bp2-refused", ...one }),
          InvalidArgumentError,
        );
      }
    }
    // A report with none of the fields is unaffected either way.
    assert.equal(await client.reportOutcome(dec.decisionId, true, { idempotencyKey: "ts-bp2-plain" }), true);
  });
});

test("R5b: a getAuthorizeRecord miss is the one typed NOT_FOUND, and the advert is listed", { skip: SKIP }, async () => {
  await withServer(8099, async (addr) => {
    const client = demoVoting(SeamClient.connect(`http://${addr}`));
    const agent = demoAgent();
    // Enrol (admit) the caller, so the miss is the record's and not the caller's.
    const votes: [string, string][] = [["fraud-v3", "APPROVE"], ["risk-v2", "APPROVE"]];
    await client.runDecision(agent, mintSid("ts-r5b"), ["fraud-v3", "risk-v2"], votes);
    assert.ok((await client.serverWireFeatures()).includes(WIRE_FEATURE_AUTHORIZE_RECORDS));
    const unknown = "01JDZ8N0K3TSR5BUNKNOWN0000";
    const e = await client.getAuthorizeRecord(unknown, { credential: agent }).then(
      () => assert.fail("resolved"),
      (x: unknown) => x,
    );
    assert.ok(e instanceof AuthorizeRecordNotFoundError, String(e));
    assert.ok(!e.rawMessage.includes(unknown));
  });
});

test("#1687: an unsigned vote is refused; a signed one-shot seals a record that verifies", { skip: SKIP }, async () => {
  await withServer(8093, async (addr) => {
    // The runtime refuses a vote without its voter's proof — no flag, no dev bypass.
    const plain = SeamClient.connect(`http://${addr}`);
    const sid = mintSid("ts-unsigned");
    await plain.openSession(demoAgent(), { sessionId: sid, participants: ["lead", "peer"] });
    await plain.submitProposal(sid, "lead", "p1", "BLOCK");
    await assert.rejects(plain.submitVote(sid, "peer", "p1", "APPROVE"), (e: unknown) => {
      assert.ok(e instanceof PermissionDeniedError, String(e));
      assert.match(`${(e as PermissionDeniedError).reason ?? ""} ${(e as Error).message}`, /voter_proof_required/);
      return true;
    });
    await assert.rejects(
      plain.runDecision(demoAgent(), mintSid("ts-unsigned-1s"), ["fraud-v3"], [["fraud-v3", "APPROVE"]]),
      PermissionDeniedError,
    );
    // The same one-shot signed with the voters' enrolled (demo) keys seals, and verifyDecision re-checks it.
    const signed = demoVoting(SeamClient.connect(`http://${addr}`));
    const dec = await signed.runDecision(demoAgent(), mintSid("ts-signed-1s"), ["fraud-v3", "risk-v2"], [
      ["fraud-v3", "APPROVE"],
      ["risk-v2", "APPROVE", "looks fine"],
    ]);
    assert.equal(dec.outcome, "Resolved");
    const proof = await signed.getCommitmentProof(dec.decisionId);
    const voters = (proof.commitment?.explanation ?? []).filter((e) => e.voterVerification !== undefined);
    assert.equal(voters.length, 2);
    assert.equal(await signed.verifyDecision(dec.decisionId, await signed.issuerAid()), true);
  });
});

test("one event is decided once, and the rest of the Gate request half is refused", { skip: SKIP }, async () => {
  // What a runtime after 0.246.0 does in a flow without a Gate: `runDecision` takes `gateCase` and `unit`, and a second
  // call about the same business event names the first decision. The prepare verb, `prepareId`, and every field on a commit
  // are refused while the runtime has them switched off, never ignored. This checks the real error metadata.
  await withServer(8092, async (addr) => {
    const client = demoVoting(SeamClient.connect(`http://${addr}`));
    const gateCase = new GateCase("payments.refund", { amount: 120, vip: true });
    const run = (name: string, vote: string, event: string, more: { prepareId?: string; decisionId?: string } = {}) =>
      client.runDecision(demoAgent(), mintSid(name), ["fraud-v3"], [["fraud-v3", vote]], undefined, undefined, {
        gateCase,
        unit: GateUnit.businessEvent(event),
        splitUnit: "customer-1",
        ...more,
      });

    const first = await run("ts-event-1", "APPROVE", "ts-evt-42");
    assert.ok(first.decisionId);
    assert.ok(!first.earlierDecision, first.earlierDecision);
    const again = await run("ts-event-2", "REJECT", "ts-evt-42");
    assert.equal(again.earlierDecision, first.decisionId);
    assert.equal(again.decidedValue, first.decidedValue);
    const other = await run("ts-event-3", "APPROVE", "ts-evt-43");
    assert.ok(!other.earlierDecision && other.decisionId !== first.decisionId);

    const notBuilt = (field: string | undefined) => (e: unknown) => {
      assert.ok(e instanceof InvalidArgumentError, String(e));
      assert.equal(isLifecycleNotBuilt(e), true, String(e));
      assert.equal(gateRetryClass(e), "upgrade");
      assert.equal(gateRefusalField(e), field);
      return true;
    };
    await assert.rejects(
      client.prepareDecision(mintSid("ts-l1-prepare"), gateCase, { credential: demoAgent() }),
      notBuilt(undefined),
    );
    await assert.rejects(
      run("ts-event-4", "APPROVE", "ts-evt-44", { prepareId: mintSid("ts-prepare-id"), decisionId: first.decisionId }),
      notBuilt("prepare_id"),
    );
    const sid = mintSid("ts-l1-commit");
    await client.openSession(demoAgent(), { sessionId: sid, participants: ["lead"] });
    await assert.rejects(client.submitCommit(sid, "c1", "approve", undefined, { gateCase }), notBuilt("gate_case"));
  });
});

test("session lifecycle: open → propose → vote → commit seals", { skip: SKIP }, async () => {
  await withServer(8097, async (addr) => {
    const client = demoVoting(SeamClient.connect(`http://${addr}`));
    await client.openSession(demoAgent(), { sessionId: mintSid("ts-sess"), participants: ["lead", "peer"], splitUnit: "customer-1" });
    await client.submitProposal(mintSid("ts-sess"), "lead", "p1", "BLOCK");
    await client.submitVote(mintSid("ts-sess"), "peer", "p1", "APPROVE");
    const step = await client.submitCommit(mintSid("ts-sess"), "c1", "BLOCK");
    assert.equal(step.state, "Resolved");
    assert.ok(step.decisionId);
    // The unit given at the open is in the record as a keyed tag, never as the value.
    const allocation = allocationOf(await client.getDecision(step.decisionId))?.allocation;
    assert.equal(allocation?.noUnit, false);
    assert.match(allocation?.unitTag ?? "", /^[0-9a-f]{32}$/);
  });
});

test("a vote counts only for the case it is given for", { skip: SKIP }, async () => {
  await withServer(8096, async (addr) => {
    const client = demoVoting(SeamClient.connect(`http://${addr}`));
    const gateCase = new GateCase("payments.refund", { amount: 120 });
    const unit = GateUnit.businessEvent("ts-evt-case");
    const sessionId = mintSid("ts-case-sess");
    const participants = ["lead", "peer"];
    const open = await client.openSession(demoAgent(), { sessionId, participants, gateCase, unit });
    await client.submitProposal(sessionId, "lead", "p1", "BLOCK");
    const target = {
      issuer: await client.issuerAid(),
      tenant: DEMO_TENANT,
      namespace: DEMO_NAMESPACE,
      sessionId,
      openedAtMillis: open.openedAtMillis!,
    };
    const vote = { kind: "vote", participant: "peer", proposalId: "p1", value: "APPROVE", reason: "" } as const;
    for (const stated of [{ gateCase: new GateCase("payments.refund", { amount: 9000 }), unit }, { gateCase }, {}]) {
      const content = voteContentDigest(DECISION_MODE, "p1", "BLOCK", participants, [], [], { policy: open.votePolicy ?? null, ...stated });
      const proof = signVoterPop(demoVoterSeed("peer"), target, content, vote);
      await assert.rejects(client.submitVote(sessionId, "peer", "p1", "APPROVE", undefined, { proof }), (e: unknown) => {
        assert.ok(e instanceof PermissionDeniedError, String(e));
        assert.match(`${e.reason ?? ""} ${e.message}`, /voter_proof_invalid/);
        return true;
      });
    }
    await client.submitVote(sessionId, "peer", "p1", "APPROVE");
    const step = await client.submitCommit(sessionId, "c1", "BLOCK");
    assert.equal(step.state, "Resolved");
    assert.equal(await client.verifyDecision(step.decisionId!, await client.issuerAid()), true);
  });
});

test("6.2 budget loop: hard breach suspends, mgmt-plane resume continues and seals", { skip: !BIN }, async () => {
  // Resume moved to the management plane (rt-D; the data-plane SeamCoordination.ResumeSession is removed), so
  // this needs both planes; since seam-runtime #1156 there is no dev-open mgmt plane, so the R9
  // approver presents an operator token.
  await withPlanes(8217, 8218, async (dataAddr, mgmtUrl) => {
    const client = demoVoting(SeamClient.connect(`http://${dataAddr}`));
    const admin = SeamAdminClient.connect(mgmtUrl, { token: mintOperatorToken(["session:resume"]) });
    await client.openSession(demoAgent(), {
      sessionId: mintSid("ts-budget"),
      participants: ["lead", "peer"],
      limits: { tokens: 1000n },
    });
    // The proposal reports the full allowance — applied, ledger now exhausted.
    await client.submitProposal(mintSid("ts-budget"), "lead", "p1", "BLOCK", { tokens: 1000n, costMicros: 40n });
    // The next step breaches the hard token limit: Suspended (a resolved step, not a thrown error).
    let step = await client.submitVote(mintSid("ts-budget"), "peer", "p1", "APPROVE");
    assert.equal(step.state, "Suspended");
    // The R9 approver raises the token dimension and resumes — now via SeamAdmin (mgmt plane), named.
    await admin.resumeSession(mintSid("ts-budget"), "op:approver", { raise: { tokens: 5000n } });
    // Re-submit (the breached vote was never applied): now within budget → continues, then seals.
    step = await client.submitVote(mintSid("ts-budget"), "peer", "p1", "APPROVE");
    assert.notEqual(step.state, "Suspended");
    step = await client.submitCommit(mintSid("ts-budget"), "c1", "BLOCK");
    assert.equal(step.state, "Resolved");
    assert.ok(step.decisionId);
  });
});

// ── The per-request credential against a deny plane (request-credential plan step 4, #264) ───────
//
// `SEAM_ENFORCE_SUBJECT=1` + `SEAM_GRPC_SUBJECT_HEADERS=deny` is the credential-only posture (#710,
// #508): the gRPC plane strips `x-seam-subject` at its edge, so a subject-scoped read proves its caller
// in band (`x-seam-ticket-bin` + `x-seam-call-sig-bin`) or has no subject at all. The runtime's own
// end-to-end shape is `seam-runtime/integration/tests/subject_headers_deny.rs`. The refused cases are
// the anti-vacuity control: without them this would keep passing against a plane that trusted the
// header again. Always spawned (needs SEAM_GRPC_BIN): the posture is the thing under test.

const GET_DECISION = "/seam.api.v1.SeamCoordination/GetDecision";
const REPLAY_DECISION = "/seam.api.v1.SeamCoordination/ReplayDecision";

/** An OS-allocated port — not a fixed one (see python/tests/live_server.py, #85). */
function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = createServer();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address() as AddressInfo;
      srv.close(() => resolve(port));
    });
  });
}

async function withDenyPlane(fn: (baseUrl: string) => Promise<void>): Promise<void> {
  const port = await freePort();
  // The port must be OURS: if anything already accepts there, readiness below could not tell that
  // stranger from this server (the #85 defect live_server.py closes for Python).
  await assert.rejects(waitPort(port, 0), "port was already accepting before spawn");
  let output = "";
  const proc = spawn(BIN!, {
    env: {
      ...process.env,
      ...governanceEnv(),
      SEAM_LISTEN: "127.0.0.1:0", // seam-server also binds HTTP; an ephemeral port per spawn
      SEAM_GRPC_LISTEN: `127.0.0.1:${port}`,
      SEAM_DEV_INSECURE: "1",
      SEAM_ENFORCE_SUBJECT: "1",
      SEAM_GRPC_SUBJECT_HEADERS: "deny",
      SEAM_SUBJECT_HEADERS: "deny", // seam-server judges its HTTP plane too (default since seam-runtime SEC1-P2)
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  // Keep the server's own output (bounded), so a boot refusal names its cause instead of timing out.
  const keep = (b: Buffer) => { output = (output + b.toString()).slice(-4000); };
  proc.stdout!.on("data", keep);
  proc.stderr!.on("data", keep);
  try {
    try {
      await waitPort(port, 15000);
    } catch {
      throw new Error(`seam-grpc did not serve on ${port} (exit ${proc.exitCode}). Its output:\n${output}`);
    }
    await fn(`http://127.0.0.1:${port}`);
  } finally {
    proc.kill();
  }
}

async function seal(client: SeamClient, agent: Agent, tag: string): Promise<string> {
  // RunDecision proves identity from its body presentation, so it seals on a deny plane unaided.
  const dec = await client.runDecision(agent, tag, ["fraud-v3", "risk-v2"], [["fraud-v3", "APPROVE"], ["risk-v2", "APPROVE"]]);
  assert.equal(dec.outcome, "Resolved");
  return dec.decisionId;
}

test("deny plane: a credentialed read succeeds, the same read without one is refused", { skip: !BIN }, async () => {
  await withDenyPlane(async (baseUrl) => {
    const client = demoVoting(SeamClient.connect(baseUrl));
    const agent = demoAgent();
    try {
      const id = await seal(client, agent, mintSid("ts-deny-cred"));
      // WITH the credential: the reads succeed.
      assert.equal((await client.getDecision(id, { credential: agent })).decisionId, id);
      assert.equal((await client.replayDecision(id, { credential: agent })).chainVerified, true);
      // WITHOUT it — same client, same calls: refused as an identity failure, typed.
      await assert.rejects(client.getDecision(id), UnauthenticatedError);
      await assert.rejects(client.replayDecision(id), UnauthenticatedError);
      // A client bound to the agent (#202) attaches the credential without a per-call option.
      const bound = demoVoting(SeamClient.connect(baseUrl, { agent }));
      try {
        assert.equal((await bound.getDecision(id)).decisionId, id);
      } finally {
        bound.close();
      }
    } finally {
      client.close();
    }
  });
});

test("deny plane: a header subject and a wrong-context signature are both refused", { skip: !BIN }, async () => {
  // Built by hand, because the client always signs the call it is making: an asserted
  // `x-seam-subject` header (stripped at the edge), and an honest signature — right key, right
  // ticket — re-pointed at another resource or another verb.
  await withDenyPlane(async (baseUrl) => {
    const client = demoVoting(SeamClient.connect(baseUrl));
    const agent = demoAgent();
    try {
      const first = await seal(client, agent, mintSid("ts-deny-a"));
      const second = await seal(client, agent, mintSid("ts-deny-b"));
      const ticket = await client.admit(agent);
      const coord = createClient(SeamCoordination, createGrpcTransport({ baseUrl }));
      const cred = (rpcName: string, resourceId: string) => ({
        "x-seam-ticket-bin": Buffer.from(ticket).toString("base64"),
        "x-seam-call-sig-bin": Buffer.from(requestSig(agent.seed(), ticket, rpcName, resourceId, "")).toString("base64"),
      });
      const unauthenticated = (e: unknown) => e instanceof ConnectError && e.code === Code.Unauthenticated;

      // Control: the hand-built credential is accepted when it names exactly this call — so the
      // refusals below are about the binding, not about how the headers were assembled.
      assert.equal((await coord.getDecision({ decisionId: first }, { headers: cred(GET_DECISION, first) })).decisionId, first);
      assert.equal(
        (await coord.replayDecision({ decisionId: first }, { headers: cred(REPLAY_DECISION, first) })).chainVerified,
        true,
      );

      // The pre-#508 client: the subject asserted as a header and nothing else.
      await assert.rejects(coord.getDecision({ decisionId: first }, { headers: { "x-seam-subject": agent.aid } }), unauthenticated);
      // A signature for decision `second`, presented against `first`.
      await assert.rejects(coord.getDecision({ decisionId: first }, { headers: cred(GET_DECISION, second) }), unauthenticated);
      // A signature for GetDecision on `first`, presented on ReplayDecision of `first`.
      await assert.rejects(coord.replayDecision({ decisionId: first }, { headers: cred(GET_DECISION, first) }), unauthenticated);
    } finally {
      client.close();
    }
  });
});

// ── #275 Phase 2 (D-SUBMIT-RETRY): a submit* refreshed and resent, against the real engine ──────
// Mirrors python/tests/test_integration.py. sessionStatus exposes neither tally nor budget, so the
// tally is read from the resolving commit's collectiveOutcome.approveCount, and the debit from the
// hard budget gate (a step at/over a hard limit is refused + Suspended).

const VOTE_TOKENS = 600n;
type TicketMap = Map<string, { ticket: Uint8Array; refreshAtMs: number }>;
const ticketsOf = (c: SeamClient) => (c as unknown as { tickets: TicketMap }).tickets;
// A ticket's claims carry only expires_at_ms (no nonce) and its issuer signature is deterministic, so a
// re-admit inside the millisecond the cached ticket was minted in mints the SAME bytes, and an identical
// resend under it is refused as a replay again. Loopback is fast enough for that; a real network is not.
// Awaited before each deliberate identical resend.
const pastTheMintMs = () => new Promise((resolve) => setTimeout(resolve, 2));

async function voteThenResendTwice(client: SeamClient, agent: Agent, sid: string, tokens: bigint) {
  const credential = { credential: agent };
  await client.openSession(agent, {
    sessionId: sid,
    participants: ["lead", "peer"],
    limits: { tokens },
    credential: agent,
  });
  await client.submitProposal(sid, "lead", "p1", "BLOCK", undefined, credential);

  // 4(a): corrupt the cached live ticket's last byte; the vote is refused, refreshed, resent.
  const entry = ticketsOf(client).get(agent.aid)!;
  const corrupted = Uint8Array.from(entry.ticket);
  corrupted[corrupted.length - 1]! ^= 0xff;
  entry.ticket = corrupted;
  const usage = { tokens: VOTE_TOKENS, costMicros: 10n };
  const first = await client.submitVote(sid, "peer", "p1", "APPROVE", usage, credential);
  const afterA = ticketsOf(client).get(agent.aid)!.ticket;
  assert.notDeepEqual([...afterA], [...corrupted], "4(a): the refresh re-admitted");
  // 4(b): the same vote resent under the same ticket — refused as a replay, refreshed, deduped.
  await pastTheMintMs();
  const same = await client.submitVote(sid, "peer", "p1", "APPROVE", usage, credential);
  const afterB = ticketsOf(client).get(agent.aid)!.ticket;
  assert.notDeepEqual([...afterB], [...afterA], "4(b) anti-vacuity: the identical resend was refreshed");
  // 4(c): a different usage — a different body, so no replay; the engine dedupes it alone.
  const other = await client.submitVote(sid, "peer", "p1", "APPROVE", { tokens: VOTE_TOKENS * 3n, costMicros: 99n }, credential);
  assert.deepEqual([...ticketsOf(client).get(agent.aid)!.ticket], [...afterB]);
  return [first, same, other];
}

test("#275 P2 deny plane: a refreshed submitVote lands once; resends are deduped; a resolving resend returns the sealed id", { skip: !BIN }, async () => {
  await withDenyPlane(async (baseUrl) => {
    const client = demoVoting(SeamClient.connect(baseUrl));
    const agent = demoAgent();
    const sid = mintSid("ts-submit-retry");
    try {
      for (const step of await voteThenResendTwice(client, agent, sid, 1000n)) {
        assert.ok(!["Resolved", "Suspended", "Cancelled", "Expired"].includes(step.state), step.state);
        assert.equal(step.decisionId ?? "", "");
        assert.equal(step.collectiveOutcome, undefined);
        assert.equal(step.policyEnforcement, undefined);
      }
      const commit = await client.submitCommit(sid, "c1", "BLOCK", undefined, { credential: agent });
      assert.equal(commit.state, "Resolved", "the vote was debited more than once");
      assert.ok(commit.decisionId && commit.collectiveOutcome);
      assert.equal(commit.collectiveOutcome.approveCount, 1, "three sends of one vote tally once");

      // 4(d): the resolving step resent.
      const beforeD = Uint8Array.from(ticketsOf(client).get(agent.aid)!.ticket);
      await pastTheMintMs();
      const resent = await client.submitCommit(sid, "c1", "BLOCK", undefined, { credential: agent });
      assert.notDeepEqual(
        [...ticketsOf(client).get(agent.aid)!.ticket],
        [...beforeD],
        "4(d) anti-vacuity: the identical commit was refused as a replay and refreshed",
      );
      assert.equal(resent.decisionId, commit.decisionId);
      assert.equal(resent.collectiveOutcome, undefined);
      if (resent.policyEnforcement) assert.deepEqual(resent.policyEnforcement, commit.policyEnforcement);
      else if (!commit.policyEnforcement) assert.equal(resent.policyEnforcement, undefined);
      assert.equal((await client.getDecision(commit.decisionId!, { credential: agent })).decisionId, commit.decisionId);
    } finally {
      client.close();
    }
  });
});

test("#275 P2 deny plane: the refreshed vote is debited (exactly once, with the test above)", { skip: !BIN }, async () => {
  await withDenyPlane(async (baseUrl) => {
    const client = demoVoting(SeamClient.connect(baseUrl));
    const agent = demoAgent();
    const sid = mintSid("ts-submit-debit");
    try {
      await voteThenResendTwice(client, agent, sid, VOTE_TOKENS);
      const commit = await client.submitCommit(sid, "c1", "BLOCK", undefined, { credential: agent });
      assert.equal(commit.state, "Suspended", "the vote was never debited");
    } finally {
      client.close();
    }
  });
});

// Needs a server with the flow below, so a running SEAM_GRPC_ADDR does not do.
test("a signed one-shot call names its flow, and another one is refused by name", { skip: !BIN || !!process.env.SEAM_GRPC_ADDR }, async () => {
  const flows = { v: 1, namespaces: [{ namespace: "design-partner/fraud", flow_id: "fraud", env: "live", rev: 1, version: 1 }] };
  await withServer(8067, async (addr) => {
    const client = demoVoting(SeamClient.connect(`http://${addr}`));
    const decide = (name: string, opts: RunDecisionOptions) =>
      client.runDecision(demoAgent(), mintSid(name), ["a", "b"], [["a", "APPROVE"]], { amount_band: "high", region: "eu" }, undefined, opts);
    const right = { flowId: "fraud", env: "live" } as const;
    const first = await decide("flow-right", { expectedFlow: right });
    assert.equal(first.outcome, "Resolved");
    assert.equal((await decide("flow-right", { expectedFlow: right })).decisionId, first.decisionId);
    const refused = (name: string, opts: RunDecisionOptions, want: string) =>
      assert.rejects(decide(name, opts), (e) => e instanceof PermissionDeniedError && flowRefusal(e) === want);
    await refused("flow-id", { expectedFlow: { flowId: "other", env: "live" } }, FLOW_MISMATCH);
    await refused("flow-env", { expectedFlow: { flowId: "fraud", env: "sandbox" } }, FLOW_MISMATCH);
    await refused("flow-signer", { expectedFlow: right, credential: new Agent(new Uint8Array(32).fill(9)) }, FLOW_ASSERTION_UNSIGNED);
  }, { flows });
});
