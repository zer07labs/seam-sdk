// Read format v8, replayed from the frozen cases of `conformance/v8/vectors.json`. Accept or refuse, and the
// whole result, must agree on every case. A refusal name is advisory: where this SDK already had another name
// for the rule, or meets another broken rule first, the pair is listed below, and the list is exact.

import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { ed25519 } from "@noble/curves/ed25519";
import { Code, ConnectError } from "@connectrpc/connect";

import { isJsonObject, parseJsonStrict } from "../src/bytes.js";
import { checkProof, readSigned, type TokenReader } from "../src/commitment_proof.js";
import * as reader from "../src/commitment_reader.js";
import { toSeamError } from "../src/errors.js";
import * as seam from "../src/index.js";
import { readPublicObjects } from "../src/items.js";
import { mintSealKeyTct, untaggedAid } from "./seal_key_mint.js";

type Row = Record<string, any>;

const RAW = readFileSync(new URL("../../conformance/v8/vectors.json", import.meta.url), "utf8");
const VEC: Row = JSON.parse(RAW);

const bin = (h: string): Uint8Array => new Uint8Array(Buffer.from(h, "hex"));
/** A result as the vectors write it: bytes as hex, and no member that is undefined. */
const plain = (v: unknown): unknown =>
  JSON.parse(JSON.stringify(v, (_k, x) => (x instanceof Uint8Array ? Buffer.from(x).toString("hex") : x)));

type Outcome = { result: unknown } | { rule: string };

function outcome(f: () => unknown): Outcome {
  try {
    return { result: plain(f()) };
  } catch (e) {
    if (e instanceof seam.CommitmentRefusedError) return { rule: e.rule };
    throw e;
  }
}

const named = (rule: string, cases: string[]): Record<string, string> => Object.fromEntries(cases.map((c) => [c, rule]));

/** Replay a section. `names` is every refusal this SDK names in another way: case → its own name. */
function replay(section: string, cases: Row[], count: number, names: Record<string, string>, run: (c: any) => unknown): void {
  test(`${section}: ${count} cases`, () => {
    assert.equal(cases.length, count);
    const other: Record<string, string> = {};
    for (const c of cases) {
      const got = outcome(() => run(c));
      if (c.accept) {
        assert.deepEqual(got, { result: c.result }, c.name);
      } else {
        assert.ok("rule" in got, `${c.name} must be refused (${c.rule})`);
        if (got.rule !== c.rule) other[c.name] = got.rule;
      }
    }
    assert.deepEqual(other, names);
  });
}

// ── the bodies ───────────────────────────────────────────────────────────────────────────────────────

replay("items", VEC.items, 77, {}, (c) => seam.decodeItemsBody(bin(c.body)));

replay("secrets", VEC.secrets, 17, {}, (c) =>
  seam.decodeSecretsBody(bin(c.body), seam.decodeItemsBody(bin(c.items_body))),
);

replay("requester", VEC.requester, 13, {}, (c) => seam.decodeRequesterBody(bin(c.body)));

test("part_proof: 6 cases", () => {
  assert.equal(VEC.part_proof.length, 6);
  for (const c of VEC.part_proof) {
    const part = { role: c.role, media: c.media, plain: bin(c.plain) };
    const proof = seam.partProof(bin(c.salt), part);
    assert.equal(Buffer.from(proof).toString("hex"), c.proof, c.name);
    const held = {
      type: seam.ITEM_TYPE_HELD, kind: "held", role: c.role, media: c.media, message_number: 0,
      plain_length: part.plain.length, stored_length: 0, proof: bin(c.proof), stored_hash: new Uint8Array(32),
    } as const;
    assert.equal(seam.checkPartProof(bin(c.salt), held, part.plain), true, c.name);
    proof[31] ^= 1;
    assert.equal(seam.checkPartProof(bin(c.salt), { ...held, proof }, part.plain), false, c.name);
    assert.equal(seam.checkPartProof(bin(c.salt), { ...held, role: c.role ^ 1 }, part.plain), false, c.name);
    // A proof made over more bytes than the item states is not this item's, whatever the HMAC says.
    const longer = new Uint8Array([...part.plain, 0]);
    const over = seam.partProof(bin(c.salt), { ...part, plain: longer });
    assert.equal(seam.checkPartProof(bin(c.salt), { ...held, proof: over }, longer), false, c.name);
  }
});

test("constants: the hashes of nothing, the domain, and the keys no signature may use", () => {
  const k = VEC.constants;
  assert.equal(seam.ITEMS_HASH_NONE, k.items_hash_none);
  assert.equal(seam.REQUESTER_HASH_NONE, k.requester_hash_none);
  assert.equal(seam.COMMITMENT_DIGEST_DOMAIN_V8, k.digest_domain);
  const nothing = {
    ...VEC.digest_v8.find((c: Row) => c.name === "nothing_optional").commitment,
    gate_body: null,
    critical_types: [],
  };
  assert.equal(Buffer.from(reader.rowSlots("v8", reader.digestInput("v8", nothing))[14]).toString("hex"), k.critical_types_none);
  assert.equal(k.ed25519_small_order_y.length, 5);
  for (const y of k.ed25519_small_order_y) {
    for (const sign of [0, 0x80]) {
      const key = bin(y);
      key[31] |= sign;
      // With a key of small order, R = the neutral point and S = 0 can hold for any message.
      const sig = new Uint8Array(64);
      sig[0] = 1;
      assert.equal(seam.ed25519VerifyStrict(sig, new Uint8Array([1]), key), false, y);
    }
  }
});

// ── the digest and the token ─────────────────────────────────────────────────────────────────────────

const commitmentOfCase = (c: Row): seam.Commitment => {
  const { gate_body, doc_sha256, ...rest } = c.commitment;
  return { ...rest, gate_v2: gate_body, governing_doc_sha256: doc_sha256 };
};

// v7 already names these rules, and v8 shares its slots.
const DIGEST_NAMES = {
  ...named("v7_supersedes_not_binary", [
    "supersedes_no_hash",
    "supersedes_short",
    "supersedes_upper_case",
  ]),
};
replay("digest_v8", VEC.digest_v8, 30, DIGEST_NAMES, (c) => {
  const commitment = commitmentOfCase(c);
  return {
    slots: reader.rowSlots("v8", reader.digestInput("v8", commitment)),
    commitment_digest: seam.seamCommitmentDigestV8(commitment),
  };
});

const STATEMENT_NAMES = {
  // The names v6 and v7 already refuse with.
  ...named("statement_domain_not_v6", [
    "domain_v5",
    "v9",
    "domain_upper_case",
    "domain_with_space",
    "domain_not_a_string",
  ]),
  ...named("statement_digest_not_lowercase_hex", [
    "digest_upper_case",
    "digest_63",
  ]),
  ...named("statement_duplicate_member", [
    "doubled_member",
    "doubled_member_escaped",
    "doubled_member_elsewhere_in_ext",
    "doubled_member_deep_in_ext",
  ]),
  ...named("statement_missing", [
    "statement_absent",
  ]),
  ...named("statement_not_object", [
    "statement_not_an_object",
  ]),
  ...named("statement_not_json", [
    "not_json",
  ]),
};
replay("statement_selection", VEC.statement_selection, 23, STATEMENT_NAMES, (c) => {
  const version = seam.selectCommitmentVersion(c.ext);
  return {
    version: Number(version.slice(1)),
    commitment_digest: JSON.parse(c.ext)[seam.COMMITMENT_EXT_KEY].commitment_digest,
  };
});

test("token_binding: 19 cases, 14 refused", () => {
  assert.equal(VEC.token_binding.length, 19);
  assert.equal(VEC.token_binding.filter((c: Row) => !c.accept).length, 14);
  // Read again without rounding: an iat can be past 2^53.
  const exact = (parseJsonStrict(RAW) as Row).token_binding as Row[];
  exact.forEach((c) => {
    const ms = reader.sealTimeOf(c.decision_id, BigInt(c.iat), c.jti);
    assert.equal(ms, c.accept ? BigInt(c.result.sealed_at_ms) : null, c.name);
    assert.equal(reader.namesDecision(c.decision_id, BigInt(c.iat), c.jti), c.accept, c.name);
  });
});

// ── the public form ──────────────────────────────────────────────────────────────────────────────────

replay("public_json", (parseJsonStrict(RAW) as Row).public_json, 39, {}, (c) => readPublicObjects(c.form, c.fields));

/** The cases that are wire bytes only, which JSON cannot carry. The Rust verifier replays them. */
const WIRE_ONLY = [
  "token_not_ascii",
  "token_not_ascii_but_utf8",
  "wire_explanation_kind_0",
  "wire_explanation_kind_7",
  "wire_confidence_above_1",
  "wire_text_not_utf8",
  "wire_cut_off",
  "wire_group_not_closed",
  "wire_group_closed_with_another_number",
  "wire_field_number_0",
];
const PUBLIC = VEC.public_form.filter((c: Row) => c.fields !== undefined) as Row[];

const numbers = (h: string): number[] => [...bin(h)];

/** The proof as REST serves it: every byte member a list of numbers. */
function restProof(c: Row): Row {
  const { items: _items, requester: _requester, ...f } = structuredClone(c.fields);
  f.signed_artifact = [...Buffer.from(f.signed_artifact, "utf8")];
  for (const k of ["explanation_digest", "governing_doc_sha256", "gate", "gate_v2"])
    if (typeof f[k] === "string") f[k] = numbers(f[k]);
  if (typeof f.selection?.rules_digest === "string") f.selection.rules_digest = numbers(f.selection.rules_digest);
  for (const e of f.explanation ?? []) {
    const v = e.voter_verification;
    for (const k of ["content_digest", "signature", "signer_certificate"]) if (typeof v?.[k] === "string") v[k] = numbers(v[k]);
  }
  return { ...f, ...c.new_fields_rest };
}

const issuerOf = (c: Row): string =>
  c.fields.explanation?.find((e: Row) => e.voter_verification)?.voter_verification.issuer ??
  "aid:pubkey:ed25519:uNEyOotsIKSxAh_tkgQ605ROUAvELIjJarKH6_gLZek";

/** The token as the cases sign it: under the key of the case, with no certificate and a fixed `jti`. */
const caseToken =
  (key: string): TokenReader =>
  (_issuer, token) => {
    const [h, p, s] = token.split(".");
    const message = new TextEncoder().encode(`${h}.${p}`);
    assert.ok(seam.ed25519VerifyStrict(new Uint8Array(Buffer.from(s, "base64url")), message, bin(key)));
    const payload = parseJsonStrict(Buffer.from(p, "base64url").toString("utf8")) as Row;
    const statement = payload.ext[seam.COMMITMENT_EXT_KEY];
    assert.ok(isJsonObject(statement));
    return { statement, bind: () => {} };
  };

const PUBLIC_NAMES = {
  // The digest is one check here, whichever slot differs.
  ...named("commitment_digest_mismatch", [
    "hidden_unknown_item_type_left_out",
    "hidden_held_content_left_out",
    "items_cut_out",
    "requester_cut_out",
    "items_hash_changed",
    "requester_hash_changed",
    "explanation_and_digest_changed",
    "gate_cut_out",
    "selection_cut_out",
    "selection_added",
    "selection_other_winner",
    "selection_other_weight",
    "selection_other_minimum",
    "selection_participants_in_another_order",
    "selection_context_hash_left_out",
    "wire_last_value_counts_and_is_wrong",
    "wire_last_value_counts_in_a_piece",
    "wire_selection_second_piece_adds",
  ]),
  // A value of the wrong shape is named by the step that reads it, as under v7.
  ...named("slot_length_not_32", [
    "document_hash_31_bytes",
    "document_hash_empty",
  ]),
  ...named("commitment_unreadable", [
    "selection_weights_not_rising",
    "selection_weight_twice",
    "selection_without_a_winner",
  ]),
  ...named("proof_malformed", [
    "selection_rules_digest_31_bytes",
    "selection_rules_digest_empty",
    "selection_empty_message",
  ]),
  ...named("gate_v2_truncated", [
    "gate_body_one_byte",
    "gate_body_cut_off",
  ]),
  ...named("gate_v3_truncated", [
    "gate_body_one_byte_v3",
  ]),
  ...named("gate_v2_trailing_bytes", [
    "gate_body_one_byte_more",
  ]),
  ...named("gate_v3_not_canonical", [
    "gate_body_answer_v3_without_a_unit",
  ]),
  // Two rules are broken, and this reader meets the other one first.
  ...named("unknown_item", [
    "order_selection_before_items",
    "person_order_route_before_items",
  ]),
  ...named("explanation_digest_mismatch", [
    "order_gate_body_before_explanation",
  ]),
  ...named("seal_unit_ref_mismatch", [
    "person_entry_on_a_delegate_answer",
  ]),
  // The voter check runs before the person rules and has its own names.
  ...named("Missing", [
    "person_entry_without_a_voter_record",
  ]),
  ...named("UnsupportedMethod", [
    "person_not_signed_by_the_person",
  ]),
  ...named("Malformed", [
    "person_accepted_after_the_end",
  ]),
  ...named("BadSignature", [
    "person_reason_changed",
    "person_signed_with_another_key",
  ]),
};

/** Cases the page accepts and this SDK refuses, by rules it already applies to every version: the page leaves
 * voter records on votes, the winner of a selection and the unit of a Gate answer to their own pages. */
const STRICTER: Record<string, string> = {
  // A vote is shown without the voter record.
  ...named("Missing", ["explanation", "selection_with_everything", "person_decided_with_everything"]),
  // The winner cannot be recomputed, because the votes are not shown.
  ...named("selection_malformed", [
    "selection",
    "selection_defaults_left_out",
    "selection_two_weights",
    "selection_context_without_hash",
    "wire_selection_in_two_pieces",
  ]),
  // The unit digest in the answer is not the hash of the unit the seal names.
  ...named("seal_unit_ref_mismatch", ["person_not_asked"]),
};

test("public_form: the cases JSON cannot carry are exactly the wire-only ones", () => {
  assert.equal(VEC.public_form.length, 128);
  assert.deepEqual(VEC.public_form.filter((c: Row) => c.fields === undefined).map((c: Row) => c.name).sort(), [...WIRE_ONLY].sort());
});

replay("public_form", PUBLIC, 118, PUBLIC_NAMES, (c) => {
  const args = [issuerOf(c), JSON.stringify(restProof(c)), { decisionId: c.decision_id }, caseToken(c.signing_key)] as const;
  const signed = JSON.parse(Buffer.from(c.fields.signed_artifact.split(".")[1], "base64url").toString("utf8"));
  const stricter = STRICTER[c.name];
  if (stricter !== undefined) assert.deepEqual(outcome(() => checkProof(...args)), { rule: stricter }, c.name);
  // Past the digest check, so the digest is the signed one.
  const r = stricter === undefined ? checkProof(...args) : readSigned(...args).shown;
  return {
    commitment_digest: signed.ext[seam.COMMITMENT_EXT_KEY].commitment_digest,
    content_state: r.contentState,
    answer: seam.isCompleteContent(r.contentState) ? "yes" : "no",
    requester_not_shown: r.requesterNotShown,
  };
});

const DECISION = "dec:acme:flow_1:l:019b0c4e-8f00-7abc-8def-0123456789ab";
const SEAL_MS = 1767225600123n;
const NOW_S = 1767225600;
const SEED = new Uint8Array(32).fill(7);
const ISSUER = untaggedAid(ed25519.getPublicKey(SEED));

/** The proof of a case with a token that passes section 7.1, but for what `edit` changes. */
function sealed(c: Row, edit: (p: Row) => void = () => {}, sealMs = SEAL_MS): Row {
  const statement = JSON.parse(Buffer.from(c.fields.signed_artifact.split(".")[1], "base64url").toString("utf8")).ext[
    seam.COMMITMENT_EXT_KEY
  ];
  const token = mintSealKeyTct({
    issuerSeed: SEED,
    notBeforeMs: sealMs - 1_000_000n,
    notAfterMs: sealMs + 1_000_000n,
    iat: Number(sealMs / 1000n),
    statement,
    edit: (p) => {
      p.jti = seam.tctJti(DECISION, sealMs);
      edit(p);
    },
  });
  return { ...restProof(c), signed_artifact: [...Buffer.from(token)] };
}

const verify = (proof: Row, decisionId: string | null = DECISION) =>
  seam.verifyCommitmentProof(ISSUER, JSON.stringify(proof), { decisionId, nowS: NOW_S });

test("the public function never skips section 7.1", () => {
  const accepted = PUBLIC.filter((c) => c.accept);
  for (const c of accepted) {
    // As the case is: the certificate rule already refuses it.
    assert.deepEqual(
      outcome(() => seam.verifyCommitmentProof(issuerOf(c), JSON.stringify(restProof(c)), { decisionId: DECISION, nowS: NOW_S })),
      { rule: "tct_unverified" },
      c.name,
    );
    // With a good certificate and the fixed `jti` of the cases, the binding to the decision refuses it.
    const fixed = sealed(c, (p) => (p.jti = "00000000-0000-4000-8000-000000000008"));
    assert.deepEqual(outcome(() => verify(fixed)), { rule: "record_v7_decision_binding" }, c.name);
    // Without a named decision there is nothing to bind to: as the runtime's public check, it is not refused for that.
    assert.notDeepEqual(outcome(() => verify(fixed, null)), { rule: "record_v7_decision_binding" }, c.name);
  }
});

test("a whole v8 proof verifies, and says what it does not show", () => {
  const live = PUBLIC.filter((c) => c.accept && !(c.name in STRICTER) && c.fields.env === "live" && !c.fields.explanation?.some((e: Row) => e.voter_verification));
  assert.ok(live.length > 15);
  for (const c of live) {
    const r = verify(sealed(c));
    assert.deepEqual([r.verified, r.digestVersion, r.decisionId], [true, "v8", DECISION], c.name);
    assert.deepEqual([r.contentState, r.answer], [c.result.content_state, c.result.answer === "yes"], c.name);
    // The runtime's public check reads a commitment with no decision named; so does this one.
    const n = verify(sealed(c), null);
    assert.deepEqual([n.verified, n.digestVersion, n.decisionId], [true, "v8", null], c.name);
    assert.deepEqual([n.contentState, n.answer], [r.contentState, r.answer], c.name);
  }
});

test("an unknown content state is not complete", () => {
  assert.equal(VEC.unknown_state.client_reads_it_as, "not complete");
  assert.equal(seam.isCompleteContent(VEC.unknown_state.state), false);
  assert.equal(seam.isCompleteContent("complete"), true);
});

test("a doubled member in the new objects is refused, also one this reader does not know", () => {
  const c = PUBLIC.find((x) => x.name === "raw_items_only")!;
  const json = JSON.stringify(sealed(c));
  for (const twice of [json.replace('"items":{', '"items":{"later":1,"later":2,'), json.replace('"items":{', '"items":{},"items":{')]) {
    assert.notEqual(twice, json);
    assert.deepEqual(
      outcome(() => seam.verifyCommitmentProof(ISSUER, twice, { decisionId: DECISION, nowS: NOW_S })),
      { rule: "proof_malformed" },
    );
  }
});

test("verifyTct on v8 says yes only when nothing is held back: it has the hashes, never the items", () => {
  // SPEC.md "Content states": a yes is a verified record whose content is complete. A Commitment carries the
  // items' hash and not their body, so here only a record with no items can be complete. The runtime also
  // says yes to items shown whole (raw_items_only); this reader cannot see them, so it says no: the stricter.
  const expected: Record<string, boolean> = {
    nothing: true,
    hash_only_requester: true,
    hashes_only: false,
    hashes_only_held_content: false,
    raw_items_only: false,
    raw_items_with_held_content: false,
  };
  for (const [name, yes] of Object.entries(expected)) {
    const proof = sealed(PUBLIC.find((x) => x.name === name)!);
    const token = Buffer.from(proof.signed_artifact).toString("utf8");
    const view = { ...proof, explanation: [] } as unknown as seam.Commitment;
    // Without the hashes the v8 digest cannot be computed: a no.
    assert.equal(seam.verifyTct(ISSUER, token, view, NOW_S), false, name);
    const items = proof.items as { digest: string; critical_types: number[] } | undefined;
    const requester = proof.requester as { digest: string } | undefined;
    const hashes = {
      ...view,
      items_hash: items?.digest ?? seam.ITEMS_HASH_NONE,
      critical_types: items?.critical_types ?? [],
      requester_hash: requester?.digest ?? seam.REQUESTER_HASH_NONE,
    };
    assert.equal(seam.verifyTct(ISSUER, token, hashes, NOW_S), yes, name);
  }
});

test("verifyDecision is a yes on a good v8 decision with no items, as in Python", async () => {
  const sealMs = BigInt(Date.now());
  const c = PUBLIC.find((x) => x.name === "nothing")!;
  const proof = sealed(c, undefined, sealMs);
  // The token itself is good: the proof verifies where its content state can be told.
  assert.equal(seam.verifyCommitmentProof(ISSUER, JSON.stringify(proof), { decisionId: DECISION }).answer, true);
  const f = c.fields;
  const commitment = {
    id: f.id,
    action: f.action,
    authority: f.authority,
    authMethod: f.auth_method,
    trustBasis: f.trust_basis,
    supersedes: f.supersedes ?? undefined,
    committer: f.committer,
    env: f.env,
    signedArtifact: new Uint8Array(proof.signed_artifact),
    explanationDigest: bin(f.explanation_digest),
    explanation: [],
  };
  const client = seam.SeamClient.connect("http://127.0.0.1:1", { allowInsecure: true });
  (client as any).getCommitmentProof = async () => ({ issuerAid: ISSUER, commitment });
  // The stubs carry no items or requester (fields 16 and 17), so a served record is read as having none: the
  // digest then holds only for a record that sealed none, and only that record is a yes.
  assert.equal(await client.verifyDecision(DECISION, ISSUER), true);
  assert.equal(await client.verifyDecision(DECISION, ISSUER, { sealedAtMs: sealMs }), true);
  const other = sealed(PUBLIC.find((x) => x.name === "hashes_only")!, undefined, sealMs);
  (client as any).getCommitmentProof = async () => ({
    issuerAid: ISSUER,
    commitment: { ...commitment, signedArtifact: new Uint8Array(other.signed_artifact) },
  });
  assert.equal(await client.verifyDecision(DECISION, ISSUER, { sealedAtMs: sealMs }), false);
});

// ── the final refusals ───────────────────────────────────────────────────────────────────────────────

const field = (n: number, b: Uint8Array | string): Buffer => {
  const v = Buffer.from(b);
  assert.ok(v.length < 128 * 128);
  return Buffer.concat([Buffer.from([(n << 3) | 2]), Buffer.from(v.length < 128 ? [v.length] : [(v.length & 127) | 128, v.length >> 7]), v]);
};

function refusal(c: Row): seam.SeamRpcError {
  const code = { INVALID_ARGUMENT: Code.InvalidArgument, FAILED_PRECONDITION: Code.FailedPrecondition, RESOURCE_EXHAUSTED: Code.ResourceExhausted }[
    c.grpc as string
  ]!;
  // The budget refusal has no ErrorInfo.
  if (c.reason === null) return toSeamError(new ConnectError("refused", code)) as seam.SeamRpcError;
  const entry = Buffer.concat([field(1, "reason_code"), field(2, c.reason_code)]);
  const info = Buffer.concat([field(1, c.reason), field(2, "seam.zer07labs.com"), field(3, entry)]);
  const any = Buffer.concat([field(1, "type.googleapis.com/google.rpc.ErrorInfo"), field(2, info)]);
  const blob = Buffer.concat([Buffer.from([8, code]), field(3, any)]).toString("base64");
  return toSeamError(new ConnectError("refused", code, { "grpc-status-details-bin": blob })) as seam.SeamRpcError;
}

test("errors: 7 cases; a final refusal is typed, and no retry helper sends it again", async () => {
  assert.equal(VEC.errors.length, 7);
  for (const c of VEC.errors) {
    const e = refusal(c);
    assert.equal(e.reason ?? null, c.reason);
    assert.equal(seam.finalRefusal(e), c.client_may_retry ? undefined : c.reason_code);
    assert.equal(e instanceof seam.UnavailableError, c.means_seam_is_away);
    let calls = 0;
    const always: seam.RetryClassifier = () => ({ delayMs: 0 });
    await assert.rejects(
      seam.withSessionRetry(
        async () => {
          calls++;
          throw e;
        },
        { classifier: always, maxAttempts: 3, sleep: async () => {}, random: () => 0 },
      ),
      (x) => x === e,
    );
    assert.equal(calls, c.client_may_retry ? 3 : 1, c.reason_code);
  }
});
