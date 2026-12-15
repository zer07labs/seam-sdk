# Decisions — `seam-verify`

Trust claims this tool makes are one-way doors: once shipped, third parties rely on them. Each is recorded
here, earned before it is stated, and reversible only by retraction.

## D-034 — `verify/` moves from INTEGRITY to AUTHENTICITY

**Decision.** `seam-verify chain` gains `--issuer <AID>`, and the README's claim moves from *integrity*
(the chain links) to *authenticity* (Seam signed it). The plain `chain` behaviour is unchanged and remains
the integrity-only check; `--issuer` is strictly stronger.

**Why.** Integrity over an unkeyed SHA-256 chain with a public genesis proves only internal consistency — a
transport-controlling adversary can rebuild a self-consistent chain from any fork point, and integrity
passes it. Authenticity closes two holes an honest-looking chain can hide:

1. a **fabricated chain** — valid triples, no issuer-signed head;
2. a **payload rewrite** — a structural column changed after sealing, the `(prev, digest, checksum)` triple
   left intact so the chain still links.

`--issuer` verifies every `CHAIN_HEAD_ATTESTATION` against the **pinned** issuer key (signature +
head-at-position, refusing a stream with none), and recomputes every v2 `DECISION_SEALED`'s digest from its
payload — refusing a mismatch or a stripped `ciphertext_digest`.

**The claim is EARNED, not asserted (the protocol).** The README wording changed only after:

1. **The repro was watched fail.** The `payload_rewrite` golden — a genuine attested chain with one
   `outcome` flipped, the triple intact — was run both ways and the inversion observed:

   ```
   $ seam-verify chain tests/goldens/payload_rewrite.jsonl
   CHAIN VERIFIED                    → exit 0   (integrity is fooled — this is the hole)

   $ seam-verify chain tests/goldens/payload_rewrite.jsonl --issuer <AID>
   AUTHENTICITY VERIFICATION FAILED  → exit 2   (the recomputed v2 digest ≠ the wire digest)
   ```

   Pinned by `tests/authenticity.rs::a_payload_rewrite_is_caught_under_issuer_but_not_by_integrity`.

2. **Parity was proven.** The runtime's differential harness
   (`seam-runtime/crates/seam-verify/tests/differential.rs`) drives BOTH verifiers — this public one and the
   runtime's own — over the same streams and requires identical verdicts on the authenticity cases
   (attested → PASS, fabricated → FAIL, payload-rewrite → FAIL, spliced → FAIL). It runs in the runtime's CI
   (`differential-parity` job) against this repo's `main`, so a drift on the authenticity surface is caught
   at the source. Without that, a hand-transcribed verifier that quietly stopped checking `--issuer` would
   be a rubber stamp telling third parties forged chains are fine.

3. **The framing is KAT-pinned.** `chain_head_attestation` and `record_digest_v2` are checked byte-for-byte
   against the runtime's committed conformance vectors — in the Rust verifier
   (`src/verify.rs` unit tests) and in the Python + TS crypto shims (`conformance/vectors.json` +
   `test_conformance.py` / `conformance.test.ts`).

**Independence is untouched.** `--issuer` adds `ed25519-dalek` signature verification and a SHA-256 digest
recompute — both already-present, non-Seam crates. `cargo tree` still shows zero Seam crates; that gate is
what the entire claim rests on.

**Blast radius / reversal.** This is a public trust claim. Retracting it (reverting the README to INTEGRITY)
is expensive precisely because third parties will have relied on it. It is guarded by the three gates above:
if any regresses (the repro stops failing, the harness diverges, a KAT drifts), the claim is no longer
earned and the tests go red before a release can ship.

---

## D-035 — the verifier implements `record_digest_v3`, and refuses a strip rather than guessing

> Superseded in part by D-038: P7 retired v1-v3, so the v3 formula and the v1 DOWNGRADE guard are
> gone. The strip-is-not-a-mismatch rule below stands, extended to tags 14-17.

**Decision.** `seam-verify` recomputes v3 `DECISION_SEALED` digests as well as v2, and gains two
refusals it did not have: a v3 record missing `context_digest` (tag 11) or `participation_digest`
(tag 12) is refused as a **STRIP**, reported distinctly from a digest mismatch; and a record
declaring `schema_version = 1` while carrying any digest-covered column (tags 10–13) is refused as a
**DOWNGRADE**.

**Why a strip is not a mismatch.** The two failures look the same from the outside — exit 2 — but
they mean different things to whoever is holding the stream, and collapsing them loses the more
serious one. A mismatch says *these bytes were altered*. A strip says *a field was removed*, and the
tempting handling of a removed field is what makes it dangerous: default it to an empty digest and
"nobody participated" becomes indistinguishable from "somebody deleted the participation record";
fall back to the v2 formula and you have implemented the downgrade the attacker wanted. So the
record is refused, and the wording says which of the two happened.

**Why the v1 refusal exists at all.** Records below `schema_version = 2` have no stream-recomputable
digest, so the recompute skips them. That skip is correct and it is also the one downgrade direction
the recompute cannot catch by construction: relabel a v3 record as v1 and there is no comparison
left to fail. The spec closes it — tag 10 is absent *only* on v1 payloads — so a v1 record carrying
any covered column is refusing an impossible shape, not a legitimate old one. Genuine v1 records
still verify.

**Earned, not asserted.** The repro was watched to fail before the fix and watched to be caught
after, through the shipped binary, against a stream built outside the Rust test harness (generated
from the Python implementation, so the fixture and the code under test have no common ancestor):

```
   $ seam-verify chain v3_stripped.jsonl
   CHAIN VERIFIED                    → exit 0   (integrity is fooled — this is the hole)

   $ seam-verify chain v3_stripped.jsonl --issuer <AID>
   AUTHENTICITY VERIFICATION FAILED  → exit 2

   a v3 DECISION_SEALED (dec:conformance) carries NO context_digest (wire tag 11).
     The v3 record-digest formula requires it. This is a STRIP, not a digest mismatch: the record
     is REFUSED — not defaulted to an empty digest, and not recomputed under the v2 formula.

   $ seam-verify chain v3_ok.jsonl --issuer <AID>
   CHAIN AUTHENTICATED               → exit 0   (records recomputed: 1)
```

Note the first line: the stripped stream and the intact one have the **same head**, because the
payload is not in the checksum. Integrity verification cannot see this attack at all, which is
exactly why the recompute has to.

Pinned by `tests/authenticity.rs` (strip-is-not-mismatch, and the downgrade guard parametrized per
column — a decoy guarding only tag 10 survived the first version of that test) and by
`tests/conformance.rs`, which drives every committed v3 vector through the real CLI.

**The transcription is clean-room, and that is the claim.** All three of this repo's implementations
— `verify/src/verify.rs`, `python/seam_sdk/crypto.py`, `ts/src/crypto.ts` — were written from the
published spec (`docs/seam-event.v1.md`, vendored verbatim from `seam-runtime`), never from the
runtime's Rust. Four independent implementations now agree on every committed vector, and agreement
between implementations that read each other would not have been evidence of anything.

**Independence is untouched.** v3 adds SHA-256 framing over bytes already in the wire types; no new
dependency. `cargo tree -e normal` still shows zero Seam crates.

**Blast radius / reversal.** The refusals are the risky half: a false STRIP or DOWNGRADE turns a good
stream red in an auditor's hands. Both are narrow — a v3 record with no tag 11/12 is unrepresentable
by a conforming producer, and a v1 record with a tag-10 column contradicts the spec — and both are
pinned by tests that were driven red before they were trusted. Reversal is a code change with no
data migration; nothing persisted depends on either refusal.

## D-036 — `bundle` verifies `seam-evidence-bundle.v1`, and is stricter than the runtime oracle in three places

**Decision.** `seam-verify bundle <DIR> --issuer <AID>` implements `docs/evidence-bundle.v1.md` §
Verifying, steps 1–6 in order, through the same library calls `chain --from-anchor --strict` makes. To
reach step 4 the crate now implements `seam-commitment-digest:v2`, `seam-explanation-digest:v1` and the
self-issued TCT check (`src/commitment.rs`), written from the runtime's spec text and held to the shared
`conformance/` vectors. No dependency was added.

**Where it differs from the runtime's internal oracle (`seam-verify-internal bundle`), on purpose:**

1. *A member the manifest lists but the directory lacks* is exit **2** (step 1 refuses), where the oracle
   exits 1 (an IO error). The spec puts "every listed file exists" inside step 1, which "refuses (exit 2)".
   Only an unreadable directory or `manifest.json` is exit 1: then nothing was read to refuse.
2. *A malformed `events.jsonl` or `anchor.json`* is exit **2**. The oracle passes `chain`'s exit 1 through.
   In a bundle these bytes are already hash-matched to the manifest, so a member that does not parse is a
   bundle that fails, not a caller's usage mistake.
3. *Two manifest claims the oracle does not read are checked:* `issuer.ed25519_public_key` must be the
   pinned AID's key, and `inclusion.anchor_attested_len` must be `anchor.json`'s `attested_len`. The spec
   says a verifier MUST refuse a manifest that disagrees with the other files. The `window_*` counts and
   offsets are not checked: their counting rules are the exporter's, not written in the spec, and a
   guessed rule would refuse genuine bundles.

Everything else matches the oracle exit code for exit code: a differential run over the four runtime-exported
fixtures and seventeen single-edit tampers agreed on all thirteen tampers these three do not cover.

**The TCT check is the runtime's, not the SDKs' looser one.** `grants` must be exactly
`["seam:commitment", "seam-commitment-digest:<hex>"]` (the spec's "exactly two grants, in this order";
the runtime compares the list), and `ver`, `cnf.jkt`, `iat` are checked as `aitp_tct::verify_tct` does.
The Python/TS shims check only that the digest grant is present.

**Not done.** `seam-event.v1.md` says a verifier that sees a sealed `resolved_status: retracted` should
raise an anomaly. `context.json` now makes that visible, but neither the spec's six steps nor the oracle
act on it, so this build does not either.

## D-037 — strict chain-head attestation dispatch (seam-runtime #835 step 4), and four calls it forced

The attestation's own `tenant` selects exactly one signed framing: empty → v1 only, non-empty → v2 only.
This mirrors seam-runtime #1303 (`seam-trust-aitp::verify_chain_head_attestation` and
`crates/seam-verify`). The owner principle is no backward compatibility, so there is no grace flag and
no toggle. `tenant_unbound` and the untenanted anchor's sole-tenant fallback are removed, as in the
runtime. Four choices went beyond a line-for-line mirror:

1. *The payload==envelope tenant check moved ahead of the pin and the signature.* It used to run after
   the signature, "so a mismatch is reported about a proven-genuine artifact". Under step 4 the payload
   tenant is signed, so a relabelled or stripped tenant would otherwise surface as a generic signature
   refusal. The runtime checks agreement first and reports `ATTESTATION TENANT MISMATCH`, so this build
   now does too. Both orders exit 2; only the stated reason differed.
2. *An anchor whose tenant has no chained event in the window is exit 2 (`NO VALID ATTESTATION`), not
   exit 1 (usage).* Before step 4 this was unreachable through the CLI, because the anchor was always
   attributed to a tenant present in the window. Now an untenanted anchor over a tenant window reaches
   it. The runtime fails it closed with exit 2, and so does this build.
3. *`--from-anchor` over a multi-tenant window is no longer a usage error.* The refusal existed only
   because an untenanted anchor could not be attributed. Every anchor now names the tenant it seeds,
   so the named tenant starts at its anchor and the others start at genesis, as in the runtime's
   `a_tenant_with_no_anchor_verifies_from_genesis_while_another_is_anchored`. `seam_verify::chain_anchored`
   takes the anchor's tenant for this. `bundle` still requires a window of exactly one tenant, because
   an evidence bundle is scoped to one.
4. *`--expect-anchor` follows the same attribution rule.* The runtime has no `--expect-anchor`; its
   sole-tenant fallback existed here only to match `--from-anchor`'s, and goes with it. An untenanted
   expect-anchor stands for `""`, and over a window with no `""` chain it reports TRUNCATED, the same
   folding an absent tenant already got.

A full-event `--from-anchor` now refuses a payload tenant that differs from its envelope
(`ANCHOR SELF-CONTRADICTS`, exit 2), as the runtime's `to_trust_attestation_from_envelope` does. Before
this, the SDK dropped the envelope tenant without checking it.

`fixtures/evidence-bundle/` was re-exported by the runtime's exporter at the #1303 commit, because the
0.44.0 export carried v1 tenant anchors that a step-4 verifier refuses. The runtime's internal oracle
verifies every re-exported directory, and the runtime's `differential` test passes against this build
(`SEAM_SDK_DIR` pointing at it).

## D-038 — record digest v4 only, and commitment digest v3 through a self-attestation TCT (seam-sdk#265)

**Decision.** `seam-verify` recomputes `DECISION_SEALED` digests under `seam.audit.record-digest.v4`
only, the runtime's P7 formula (tags 10-17). Every other `schema_version` is cannot-verify: 1-3 as
RETIRED, anything above 4 as NEWER THAN THIS VERIFIER. Tags 11, 12, 14, 15, 16 and 17 are mandatory;
absent or zero-length is a STRIP, reported apart from a mismatch, while a zero-length tag 13 is
`opt(None)`. Step 4 of `bundle` recomputes `seam-commitment-digest:v3` (the `supersedes` presence
byte) and accepts only the self-attestation TCT form: `typ` `aitp-tct+jwt`, EdDSA under the pinned
key, `iss == sub == aud`, grants exactly `["aitp.attestation"]`, and `ext` exactly
`{"com.zer07labs.seam":{"type":"seam:commitment","commitment_digest":<hex>}}`. A duplicate JSON
key anywhere in the header or claims is refused.

**Why no dual-verify.** The runtime retired v1-v3 with no compatibility window. Keeping the old
arms here would let this verifier pass records the runtime itself no longer accepts. It would also
keep D-035's relabel-to-v1 DOWNGRADE guard alive, and that guard existed only because v1 was
skipped. With one formula, a relabel lands on the same refusal as a genuine old record.

**Why duplicate keys are refused.** `serde_json::Value` keeps the last of two equal keys without
saying so. A token carrying `commitment_digest` twice would then verify under whichever value the
parser happened to keep, which may not be the value another verifier reads.

**Consequence.** Streams and evidence bundles sealed before P7 do not verify under this build.

**Fixtures.** `fixtures/evidence-bundle/` was re-exported at the runtime pin 1ac5de5 (the contract
freeze; first exported at e4c01ad, whose context-provenance.v3 digests no longer verify).
`full/`, `minimal/` and `shredded/` were captured from the temp directories of the runtime's own
`seam-verify-internal --test bundle`. That test never discloses the policy, so `full/` adds the policy
bytes recovered from the previous fixture (`schema_version` 1 → 3). Their SHA-256 equals the
chained `policy_rules_digest`. The manifest gains the matching `files` entry and `disclosed` item;
it is unsigned, so this edit forges nothing. `other-issuer/` is a real export from a postgres-backed
`seam-grpc` under issuer seed 9×32, made with `seam-ops export-evidence`. Its policy is withheld, with
the exporter's reason. All four verify under the runtime's internal oracle as well as here.

## D-039 — context-provenance.v4 only, and unpaired or unknown receipt key status is refused (seam-sdk#265)

**Decision.** Step 6 of `bundle` recomputes `context_digest` under `seam.audit.context-provenance.v4`
only (`src/bundle.rs` `context_digest`): the v3 grammar plus a fifth optional per-binding slot,
`receipt_key_status`, after `resolved_status`. v1-v3 are not dispatched, for the same reason D-038
has no dual-verify: record digest v4 seals only `.v4` at the contract freeze (runtime 1ac5de5).
Before anything is hashed, every binding is checked: `receipt_key_status` must be present exactly when
`receipt_hash` is, and must be `Current` or `Historical` (closed, PascalCase, never ACDP's lowercase
JSON form). A binding that breaks either rule is refused with its index, never hashed as given.

**Why refuse rather than hash.** `docs/evidence-bundle.v1.md` § `context.json` requires it, and the
runtime refuses the same record at seal and on read. Hashing an unpaired binding would only ever
produce a mismatch, which reports the wrong thing: a malformed disclosure, not a tampered one.

**Pinned by** the spec's vector (`8e87a93f…`, five receipt slots absent) and the runtime's
`V4_RECEIPT_CONTEXT` (`3475464e…`, all five populated) as unit tests in `src/bundle.rs`, and by the
re-exported fixtures, which the runtime's oracle and this verifier both accept.

## D-040 — the commitment TCT's `ver` is `aitp/0.3` only (AITP 0.17.0)

**Decision.** `verify_tct` accepts `ver == "aitp/0.3"` and nothing else (`src/commitment.rs`
`TCT_VER`). AITP 0.17.0 (spec bf00e75, fixture env-011) moved the literal from `aitp/0.2` with no
dual-accept, and the runtime mints `aitp/0.3` from that release on. Every commitment digest is
byte-identical; only the signed TCT changes. Same owner principle as D-037 and D-038: no backward
compatibility, so no grace flag.

**Consequence.** An evidence bundle or record whose commitment TCT was signed before the runtime's
AITP 0.17.0 deploy does not verify under this build. That is a history boundary by design.

**Fixtures.** Everything that carries a runtime-signed TCT was re-taken at seam-runtime a853f89
(branch `aitp-0.17.0`), byte-vendored, nothing hand-signed:
`conformance/commitment_digest_v3_vector.json` (only `cases[2].signed_artifact` changed),
`conformance/vectors.json` (only `tct.signed_artifact_jws`), and `fixtures/evidence-bundle/`.
In the bundles the DECISION_SEALED events embed the TCT, so `events.jsonl`, `anchor.json`,
`binding.json` and `manifest.json` move with it, while `context.json` is byte-identical.
`full/`, `minimal/` and `shredded/` come from the runtime's `fixture()`/`export()` in
`crates/seam-verify/tests/bundle.rs`, and `full/` re-applies D-038's `--disclose context,policy`
manifest edit over the unchanged `policy.json`. `other-issuer/` changed provenance: it is no longer a
postgres-backed `seam-grpc` + `seam-ops export-evidence` run, but the runtime's own export path
(`Seam::export_evidence_bundle` → `write_to_dir`) run in-process over the same `fixture()` under seed
9×32 (same AID). Its governing document carries the policy, so policy is now disclosed rather than
withheld. No test depended on that withholding. All four verify under the runtime's internal oracle at
a853f89.

## D-041 — payload binds to kind, in integrity mode too (seam-sdk#316, runtime A4)

**Decision.** `chain` (plain, `--strict` and `--issuer`) and `bundle` refuse, with exit 2, an event
carrying another kind's payload or a known kind without its own (`KIND/PAYLOAD MISMATCH`), and an
advisory event or the `chain_anchor` that carries `digest`/`checksum` (`ADVISORY EVENT WITH CHAIN
FIELDS`), never linking it. `erasure-cert` checks only the certificate. An unknown kind is still a link,
disclosed as `unverified content`, as before.

**Why in integrity mode, not only under `--issuer`.** The spec's "Payload binds to kind" clause carries no
mode qualifier, and the runtime's verifier applies it to plain `chain`. A payload filed under the wrong
kind is a malformed event whatever the caller asked for. Linking an advisory event that carries chain
fields would also let a producer make "chained" a property of a kind the spec says never chains, which
is the opposite of the field-presence rule the integrity check rests on.

**Consequence.** Presence of an unmodelled payload slot is now part of event identity on both transports
(the dedup re-encode carries it as an empty sub-message), so one event has one identity over JSON and
protobuf. Genuine streams, the runtime goldens and the shipped evidence bundles are unaffected.

## D-042 — the (b′) entry recompute, and an uncovered entry is refused in the library (seam-sdk#316)

**Decision.** Under `--issuer`, every chained `AUDIT_ENTRY` recomputes under the domain its action selects,
every `CHAIN_HEAD_ATTESTATION` under `seam.audit.chain-attest-entry.v1`, and every `ERASURE_CERTIFICATE`
under `seam.audit.erasure-cert.v2`, and the envelope classification is bound to the action or kind. A
mismatch is `ENTRY REWRITE`, exit 2. An entry with no preimage in this build (an unknown action,
`fact_appended`, a chained link of an unmodelled kind) is **uncovered** and refused (spec `:293`,
"uncovered and REFUSED under `--issuer`"). `IssuerReport` gains `entries_recomputed` and `uncovered`;
the human report prints `entries recomputed` and `uncovered` on every `--issuer` run, zero included. The
`--json` shape is unchanged.

**Where it differs from the runtime's verifier, on purpose:**

1. *The refusal is in the library*, after the `covering == 0` check, so the runtime's precedence holds
   (attestation failures first, then uncovered). The runtime refuses in its CLI only. Here the library is
   a supported surface, and a CLI-only gate would hand an embedder and `bundle` an `Ok` over unchecked
   content. The strict entry points keep their signatures; the opt-in is
   `AuthOptions::allow_uncovered` on the `_with` variants, and `bundle` never opts in.
2. *`--allow-uncovered` exits 2* under the banner `AUTHENTICITY NOT ESTABLISHED: N uncovered chained
   entr{y|ies} (--allow-uncovered diagnostic report)`, which contains neither VERIFIED nor
   AUTHENTICATED. The runtime prints its AUTHENTICATED banner and exits 0, a green claim over content
   nobody checked, which spec `:1679-1683` forbids ("MUST NOT fold them into a green claim"); the
   runtime defect is seam-runtime#1561. This crate's README defines exit 0 as verified. The flag is
   accepted only on `chain`, only with `--issuer`, never with `--json` (usage error, exit 1; the runtime
   rejects `--json` and non-`chain` use too, and only treats a missing `--issuer` as a no-op).
3. *The `DECISION_SEALED` arm is not narrowed to links.* An unchained seal whose `schema_version` is not 4,
   or that lacks `ciphertext_digest`, is still refused, as it was before #316. The runtime keys on
   payload + digest + checksum and skips it. Narrowing would be a relaxation the spec does not ask for:
   clause (c) (`:293-295`) and §Versioning (`:1661`) refuse such a record with no link qualifier.
4. *The first defect named may differ.* Every entry is recomputed (loop 1) before any attestation is
   checked (loop 2); the runtime does both per event in sequence order. A multi-defect stream exits 2 in
   both, but may name a different defect. Single-defect streams agree.

**Earned, not asserted.** Every genuine chained non-seal link of the runtime-produced
`tests/goldens/entry_domains.jsonl` recomputes; each single-field mutation (action, domain move, actor
`None` vs `Some("")`, session, subject, reason, attested head, erased id, classification relabel) is
green under plain `chain` and refused under `--issuer` (an envelope tenant change breaks plain `chain`
first, so it is pinned at library level); an unknown action, `fact_appended` and an unknown chained
kind are refused, and under `--allow-uncovered` still exit 2. Removing the library refusal turns the
embedder test red, not only the CLI test. Pinned by `tests/entry_recompute.rs`, `tests/verifier.rs`,
`tests/bundle.rs`, `tests/multi_tenant.rs` and `tests/erasure_cert.rs`.

**Not covered.** The `--from-anchor` / `--expect-anchor` document and `erasure-cert` are not window links
and are not entry-recomputed. There is no `chain --bridge` here, so the runtime's bridge-mode A4
obligations have nothing to attach to. A future entry-domain bump reads as `ENTRY REWRITE` here, not as
uncovered: no domain is on the wire, and the runtime plans no discriminator.

**Blast radius / reversal.** The new refusals can turn a genuine stream red if a runtime writer ever
digests an envelope value other than the one it emits (the runtime traced every writer it found; not
every `audit_action` caller). Reversal is a code change; nothing persisted depends on it. `IssuerReport`'s
new public fields make this a breaking library change, hence 0.5.0.

## D-043 — scoped carve-out from D-035's clean-room claim: the (b′) preimages are transcribed (seam-sdk#316)

**Decision.** D-035 says this crate's implementations were written from the published spec, never from the
runtime's Rust. For the (b′) entry recompute that is not possible today: the vendored spec (`docs/seam-event.v1.md`
@ `4f70c2c`) states the rule at `:293` but points at the runtime's `crates/seam-verify/src/entry.rs` for the
preimages, and spells only three domains. So these are **transcribed** from seam-runtime `entry.rs` at
`37576658`, read through `git show` and never linked:

* the action-entry preimage: seven `u32le`-length-framed strings `domain, action, tenant, namespace,
  session_id, subject, reason`, then unframed `u64le occurred_at`, then `frame(actor)` only when present;
* the `seam.audit.chain-attest-entry.v1` and `seam.audit.erasure-cert.v2` framings;
* the closed action→domain table (eight domains; `fact_appended` has none);
* the action→classification map and the per-kind fixed labels.

It is modelled on the README's named exception for `seam-commitment-digest.v2.md`, and the README names it
the same way.

**Code over spec, where they disagree.** Two readings follow the code, and the runtime confirmed both are
spec gaps or errors (seam-runtime#1561): an absent `session_id` frames as `""` (the spec is silent), and
`context_recalled`'s actor is absent, not "empty" as spec `:139` says. `Some("")` stays distinct from
`None` (a four-zero-byte frame), as in the code.

**Validation is against the runtime, not against a second reading of it.** The transcription is checked
against vectors the runtime's own code produced (`tests/goldens/entry_domains*.jsonl`, sha256-pinned in
`tests/entry_vectors.rs`), so a shared misreading cannot pass on agreement alone.

**Expiry.** The carve-out ends when the vendored spec carries the tables (seam-runtime#1561 is the spec
fix). `tests/entry_recompute.rs::the_vendored_spec_does_not_yet_carry_the_entry_tables` fails with
"retire the D-043 carve-out" at the re-pin that brings them in; then `src/entry.rs` is re-derived from
the spec and this entry and the README's exception are retired with it.

**Independence is untouched.** No dependency was added; `cargo tree -e normal` still shows zero Seam
crates. What this concedes is narrower: for these five things, a reimplementer needs the runtime's source
or this crate's, not only `docs/`.

## D-044 — D-043 retired: the (b′) preimages are read from the vendored spec (re-pin @ `b4d1366`)

**Decision.** D-043's carve-out expired as it said it would. seam-runtime#1699 (closing #1561) put the (b′)
preimages into `seam-event.v1.md`, in §"(b′) preimages: the closed entry tables", and this repo's vendored
copy was re-pinned to `b4d1366`. The tripwire `the_vendored_spec_does_not_yet_carry_the_entry_tables` went
red, which was its job, and is removed. `src/entry.rs` is re-derived from the spec: its 26 action→domain→
classification rows and its three framings were compared to the spec text and are **identical** to the D-043
transcription, so no digest, refusal or vector changed. Only the source it cites changed.

* **Pinned to the spec, not to a comment.** `entry::tests::the_tables_are_the_vendored_spec_tables` parses
  the vendored table and fails if `src/entry.rs` adds, drops or relabels a row. The runtime vectors still
  prove the same tables against the runtime's own output, so both directions are checked.
* **The per-kind contract shrinks to what the spec states.** D-043 carried the store's whole eleven-row
  `KIND_CLASSIFICATION_CONTRACT`, but only the `CHAIN_HEAD_ATTESTATION` (`Internal`) and
  `ERASURE_CERTIFICATE` (`Pii`) rows were ever read. Those are the two the spec fixes, and the only two kept.
* **D-043's "code over spec" readings are now the spec's text**: `context_recalled`'s actor is "absent,
  never `""`", and an absent `session_id` is "absent ≡ `""`".
* **D-042's runtime divergence closed too.** #1699 also makes the runtime's `--allow-uncovered` report NOT
  VERIFIED and exit 2 over an uncovered entry, which is what this crate already did. The README says so.

D-035's clean-room claim now holds without exception for this crate's own code. D-043 stays above unedited,
as the record of why the transcription existed.

## D-045 — verified voters: commitment digest v4, explanation digest v2, and the offline voter check (seam-runtime#1687)

**Decision.** This crate follows seam-runtime PR #1713 (head `8f4e30ee`, branch `feat/1687-verified-voters`,
not yet on main) for the seam-sdk 0.87.0 pre-releases, written from `seam-commitment-digest.v4.md` and
`voter-verification.v1.md` and never from the runtime's Rust:

* **Digests.** `seam-explanation-digest:v2` appends `VV` per entry (a presence byte, then fifteen always-framed
  fields); `seam-commitment-digest:v4` frames field 8 as that digest and appends fields 9 (selection) and 10
  (Gate certificate) as `0x00 | 0x01 ‖ be64(32) ‖ digest`. A slot digest of any other length, an unknown
  method word or a content digest that is not 32 bytes is refused, never hashed. The v3/v1 framings are deleted,
  not dual-verified, as the runtime deleted them (a history boundary: a pre-#1687 record does not verify here).
* **The voter check** (`src/voter.rs`, `verify_commitment_voters`) runs in `bundle` step 4, **before** the TCT,
  with the decision bound from the manifest's `dec:{tenant}:{session}`. It mirrors the runtime's commitment-level
  check and its shared tamper table (`voter_verifier_agreement.rs`), which `src/voter.rs` reproduces as a unit
  test that ships with the crate.
* **The pinned issuer is compared by key**, not by string, as everywhere else in this crate (the two AID
  spellings name one key). The runtime compares strings; both accept every record the runtime seals, since it
  writes its own issuer AID verbatim. The issuer string is still signed, so it cannot be swapped.
* **Ed25519 only.** A P-256 voter AID fails the check (`BadSignature`): this crate carries no P-256 primitive,
  and adding one is a dependency decision, not a port. It fails closed. `cp_signed` is refused the same way.
* **No `commitment` subcommand.** The runtime's `seam-verify commitment` (a standalone proof file) has no
  counterpart here; `bundle` is this crate's only Commitment surface, and its JSON carries `voters_verified`.
* **Fixtures re-exported** from the runtime's own exporter at `8f4e30ee` (provenance in `tests/bundle.rs`).
  `full/` is now a genuine runtime export with policy disclosed, so the old manifest edit is gone. The
  `allocated/` commitment digest now differs from `full/`'s, because each voter record binds its own session;
  the test asserts that this is the only difference.
* **Vendored docs** `seam-event.v1.md` and `evidence-bundle.v1.md` are pinned `@ 8f4e30e tracking
  feat/1687-verified-voters`. The tracking pin is self-terminating (`scripts/check_vendored_spec.py`); re-pin
  to main when #1713 lands (seam-sdk#352).

## D-046 — commitment digest v5: field 11, the governing document (seam-runtime#1711)

**Decision.** This crate follows seam-runtime PR #1727 (head `c2817d8d`, branch `feat/1711-commitment-v5-p1`,
stacked on #1713, not yet on main) for the seam-sdk 0.88.0 train, written from `seam-commitment-digest.v5.md`
and never from the runtime's Rust:

* **Digest.** `seam-commitment-digest:v5` is v4 plus field 11, `governing_doc_sha256`: `0x00` when the
  decision is ungoverned, else `0x01 ‖ be64(32) ‖ 32 raw bytes`, with the same refusal as fields 9 and 10 (a
  present value of any other length is refused, never hashed). v4 is deleted, not dual-verified: a v4 TCT does
  not verify here, and an absent field 11 is never permission to try v4.
* **Bundle.** `commitment.json`'s `governing_doc_sha256` is 64 lowercase hex or `null`/absent. Uppercase, a
  wrong length or a non-string is refused at parse time, never read as "ungoverned" (absent and malformed are
  different records). Fields 9 and 10 stay refused, as the bundle spec still projects neither.
* **No trailer decoder.** The sealed `0x06` trailer is runtime-internal; this crate reads field 11 only from the
  commitment, so the vector file's `governing_trailer_refusals` are not exercised (noted in the test).
* **`commitment_digest_with_explanation`** is public so the spec vector's cases, which publish only the
  explanation digest, run through the one framing implementation. A real record goes through
  `commitment_digest`, which binds the entries.
* **Fixtures re-exported** from the runtime's own exporter at `c2817d8d`, same method as D-045. Every export is
  governed, so there is no ungoverned bundle fixture; the ungoverned v5 framing is pinned by the signed vector's
  `populated_signed_ungoverned` real TCT.
* **Vendored doc** `evidence-bundle.v1.md` was pinned `@ c2817d8 tracking feat/1711-commitment-v5-p1`, and is re-pinned
  `@ 83e691d` (runtime 0.88.0, #1740) now that #1727 has landed; the doc is unchanged between the two.

## D-047 — option selection: the `selection` block reader (seam-runtime 0.90.0, option selection S1)

**Decision.** This crate reads option selection from seam-runtime 0.90.0 (`780b1b70`, #1748), written from
`selection-rule.v1.md` §3-§5 and `seam-commitment-digest.v5.md` § Field 9, never from the runtime's Rust
(`src/selection.rs`):

* **Absent is "not a selection decision", and nothing else.** `commitment.json`'s `selection` absent or `null`
  frames field 9 = `0x00` and is reported as `selection : not a selection decision` (JSON `"selection": null`).
  It is never reported as a passed selection, and never as a failed read.
* **Present and malformed fails closed.** The value must be a non-empty, even-length, LOWERCASE hex string of
  the canonical `body` (§4.2); uppercase, a non-string, or a body that fails the strict decode (`truncated`,
  `u32_overflow`, `weights_not_canonical`, `rules_digest_not_32`, `invalid_utf8`, `empty_winner`,
  `trailing_bytes`) refuses the bundle at step 4. It is never downgraded to absent.
* **Field 9 comes only from the recomputation.** `selection_digest = SHA-256(F("seam-selection-digest:v1") ‖
  body)` is framed into v5 field 9; a stated `selection_digest` key stays refused.
* **Steps 6-9 after the TCT and the voters.** `decide()` recomputes the winner; the action must be its option
  byte for byte; every vote's `content_digest` must equal `seam-vote-content-v1` over the sealed PROPOSAL
  value and the block's participants, `on_behalf_of`, context pairs and policy (mode `macp.mode.decision.v1`,
  no features); participants and principals pair one-to-one. Failures carry the spec's result names.
* **`proposal` is an explanation kind word** (additive under `seam-explanation-digest:v2`); a proposal with a
  voter record is `UnexpectedRecord`.
* **No trailer list is opened.** The bundle carries the body itself; `decode_trailer` exists to pin the spec's
  twelve `0x04` trailer refusals. The fixtures were not re-exported: none is a selection decision, and the
  selection paths are pinned by `conformance/selection_rule_v1_vectors.json` (`tests/selection_vectors.rs`)
  and by fail-closed edits of the `full` fixture (`tests/bundle.rs`).
* **Vendored doc** `evidence-bundle.v1.md` is re-pinned `@ 780b1b7`; `selection-rule.v1.md` is not vendored.

## D-048 — an unchained non-advisory event fails every run; `--strict` is gone (seam-runtime deep-cleanup S9-O7)

**Decision.** `chain` refuses, with exit 2 and `UNCHAINED EVENT`, any non-advisory event that carries no
`digest`/`checksum`, in every mode. The `--strict` flag is removed (passing it is a usage error, exit 1),
the `unverifiable` count leaves the human report, the `--json` shape and `ChainReport`, and `bundle` keeps
the same refusal through the shared walk.

* **Why.** The lenient default existed for history written before the chain fields. Seam carries no such
  history any more (owner constraint: prd/partner data is test data, no old formats are preserved), so
  the only remaining source of such an event is a strip, and a strip of the LAST link has no next link
  to catch it. A green over it is a claim about a link nobody checked.
* **Lockstep.** seam-runtime's `seam-verify` makes the same change in the same train; its
  `tests/differential.rs` pins both tools to exit 2 on `unchained-tail` and `stripped-last` with no flag.
* **Vendored doc** `evidence-bundle.v1.md` is re-pinned to the seam-runtime branch carrying the step 2
  wording change (no `--strict`).

## D-049 — S-3 Merkle batch links with a per-chain history boundary (seam-runtime#2039)

**Decision.** The link rule is chosen by the wire shape, exactly as the runtime's `seam-verify`
(`crates/seam-verify/src/batch.rs` @ `64ec782c4`) chooses it: `leaf_count` 0 is a pre-S-3 link over the event's
own digest (tags 31 and 33 absent), anything else a member of a Merkle batch whose proof must fold to the entry
its checksum links. The switch is one-way per chain: a pre-S-3 link after the chain's first batch is
`PRE_S3_ABOVE_BOUNDARY`. A walk from genesis needs no boundary input; an artifact that states one is held to the
walk — a v3 `CHAIN_MANIFEST` (`MANIFEST_BOUNDARY_MISMATCH`, per listed chain and for the tenant chain; v2 is
verify-only, `MANIFEST_DOWNGRADE` after a v3, `MANIFEST_VERSION` for boundary fields off v3) and a
`seam-evidence-bundle.v2` manifest (`inclusion.chain_index` / `batch_boundary`, every window link on its side).

* **Not a compatibility path.** Existing chains keep their history below the boundary; each side is strict.
* **Lockstep.** Lands with seam-runtime #2039 (0.124.0 train); the differential and the `seamd`
  evidence-bundle tests run against this verifier (`SEAM_SDK_DIR`).

## D-050 — Gate body v2 reads the L0.5c Q1 bytes; the tag-0x02 block's tag rule and binding walk (seam-runtime#2236)

**Decision.** `gate::decode_gate_body_v2` accepts `on_outage` 3 (`escalate`) and the unavailable reasons 7
(`clock_fault`), 8 (`window_violation`) and 10 (`stale_answer`), as the runtime's `GateBodyV2::decode` does since
0.165.0 (`docs/specs/seam-gate-block.v2.md` "v2-only prefix bytes"). The check order and every other refusal are
unchanged. A new `gate_answer` module holds the runtime boundary's tag rule (only tag `0x02` with the `0xD2 0x02`
prefix) and the compact answer-binding walk (`decision-lifecycle-rules.v1.md` §2), as reader functions.

* **Not on the record path.** `verify_record_v7` and `stage_b::verify_record_entry_v7` still never read a block's
  payload, and still report the block's contents as not checked (seam-gate-block.v2 "What a verifier checks
  offline"). The module exists so that this crate replays the same `gate_block_tag02_vectors` rows as the five
  SDK ports.
* **Independence is untouched.** No new dependency.
* **Version 0.15.0.** A v7 record whose Gate body carries a Q1 byte is refused by 0.14.0 and decodes under 0.15.0.

## D-051 — The decision id v2 length cap (seam-runtime#2236, L0.5c)

**Decision.** `DecisionIdV2::parse` refuses an id whose tenant, flow id and placement together pass
`DECISION_ID_V2_PARTS_MAX` (85) bytes, as the runtime's `seam-types` parse does since 0.165.0. The whole id then
stays within `DECISION_ID_V2_MAX` (128), decision-api's limit. The check runs last, after the reserved-flow check, in
the runtime's order. The refusal is the new variant `DecisionIdV2Error::TooLong`, whose `code()` and `Display`
carry `decision_id_too_long`. The hub's `conformance/v7/decision_ref_vectors.json` `decision_id_cap` vectors are
replayed in `tests/stage_b_vectors.rs`.

* **An API change.** `DecisionIdV2Error` was not `#[non_exhaustive]`, so an exhaustive `match` downstream stops
  compiling. At 0.x a minor version may break, so this ships as **0.16.0**. The enum becomes `#[non_exhaustive]`
  in the same release, as `verify.rs`'s refusal enums are, so the next refusal is additive rather than another
  break. A downstream `match` needs a wildcard arm from 0.16.0 on.
* **Independence is untouched.** No new dependency.

## D-052 — Reading seam-event.v1 without `seq`/`tenant_seq`: tag 34 is identity, nothing reorders (Stage B T2)

**Decision.** At T2, seam-event.v1 retires envelope `seq` (tag 3) and `tenant_seq` (tag 25) and carries
the Stage B position in `chain_locator` (tag 34). This crate (0.17.0):

* decodes tag 34 on both transports;
* re-encodes it in the dedup identity (`with_identity`);
* refuses a locator that is malformed (`stage_b::ChainKey::new` over its chain part, an unknown `env`
  included), sits on `LEARNING_DECISION`/`LEARNING_OUTCOME`, or names a tenant other than the event's
  (`verify::check_locator`, run by the walk beside `check_kind_payload`).

It also finds a bundle's decision link in its window by reference rather than by `seq`, and names the
locator in a refusal message when `seq` is 0.

* **Identity, not attribution.** Tag 34 names a chain and a position on it, as tag 29 does. Two copies at
  different positions are two claims on one `event_id`, and dedup refuses them. Tag 28 stays outside the
  identity because a redrive may restamp it, and nothing restamps a position.
* **No seq-free reordering.** An earlier draft re-sorted each window by tag-29 chain position, so that a
  seq-free window would order itself. The leader's ruling (W52-632) ends the reason for it:
  * T2 deletes tag 29 along with tags 3/25;
  * the P9 cut-over wipes all data, so no window ever has tag 29 but no `seq`.

  Ordering a post-T2 stream is the Stage B chain-link walk's job, which lands with the hard removals in the
  next release. Until then `chain` and `bundle` still sort by `seq` (all 0 post-T2, a stable no-op), and a
  post-T2 window must arrive in chain order.
* **An API change.** `wire::Event` gains a public field, so an `Event` struct literal downstream stops
  compiling. At 0.x a minor version may break: **0.17.0**.
* **Independence is untouched.** No new dependency.

## D-053 — Tags 3, 25 and 29 are gone; the chain-keyed walk and the manifest walk go with them (seam-runtime#2821)

**Decision.** seam-runtime#2821 (1a98cc4e0) deleted envelope `seq` (tag 3), `tenant_seq` (tag 25) and `chain`
(tag 29, `ChainRef`), and `EventRedriven.original_seq`, and reserved them. This crate (0.18.0) follows the
runtime's own verifier in that commit:

* the wire model drops all three, on both transports and in the dedup identity. A stray one is an unknown
  field: ignored, never identity. Identity is `event_id` and `chain_locator` plus the rest of the content;
* nothing sorts. `chain` and `bundle` walk the file's order, and a file out of its chain's order fails as
  `BROKEN CHAIN`, as D-052 foresaw;
* the chain-keyed walk (`ChainReport::chains`, keyed by tag 29) is deleted, with `--chain <SELECTOR>`
  (`ChainSelector`), `chain_selected` and the `FLOW_REF_CONFLICT` comparison against tag 29;
* a `CHAIN_MANIFEST` event is refused, by its payload or its kind (`OLD CHAIN SIGNING`,
  `verify::refuse_old_chain_signing`, run first in every walk), as spec §Chain artifacts v2 says. The old
  chain signing is deleted (seam-runtime#2817), so the manifest walk (`ChainReport::manifests`, D-163's
  tenant-head check, V7, `boundary_agrees`) goes too. The manifest format stays in `manifest`, pinned by the
  runtime's vectors;
* a refusal names an event as `event <event_id>`, plus its locator when it has one; `Uncovered` carries
  `event_id`, not `seq`.

* **No compatibility path.** Owner rule: no old-format reader. A stream that still carries tag 29 verifies
  per tenant from the zero genesis, so a real chain-keyed export now fails `NON-GENESIS FIRST LINK`. None
  exists past the P9 wipe.
* **`conformance/chain/chain_link_vectors.json` has no reader here.** Its rows are chain-keyed chains; the
  runtime re-cut them at 1a98cc4e0 with the key outside the events, and its own verifier walks none. The S-3
  batch rules they exercised stay covered on the per-tenant walk by the unit tests in `src/verify.rs`. It is
  still re-copied at 1a98cc4e0, with `chain_manifest_vectors.json`, `flow_ref_unsealed_vectors.json` and
  `proto/seam/event/v1/seam_event.proto`, so no vendored copy here holds bytes the runtime no longer publishes.
* **An API change.** `wire::Event` and `ChainReport` lose public fields, `Uncovered::seq` becomes
  `event_id`, and `ChainSelector`, `ChainRefPb`, `chain_selected` and `boundary_agrees` are gone: **0.18.0**.
* **Independence is untouched.** No new dependency.

## D-054 — A person's decision (Gate seal kind 6) is read as the runtime reads it; `commitment` verifies one record

**Decision.** `gate_v3` decodes Gate body v3 (`seam-gate-block.v3.md`), and `GateSealBody` dispatches v2/v3. A record
v7 `0x05` trailer accepts both versions. `gate_answer::check_seal_kind` ports the runtime's seal-kind rule. The voter
check reads the `person_decision` kind and checks its `person-decision.v1` record: u32le framing, Ed25519
`verify_strict` or P-256 ES256 low-S (chosen by the voter AID), and the offline window. `person::check_person_route`
is the runtime's route rule, with its rule names in its order. The new `commitment` subcommand (`proof` module)
verifies one record, either seamd's REST proof bound by `--decision` or a single-record export bound by its header.
Pinned by `conformance/v7/gate_block_v3_vector.json`, `conformance/person_decision_v1_vector.json` and
`conformance/v7/person_decision_records.json`.

* **One new dependency: `p256` 0.13** (RustCrypto, `ecdsa` + `std`, no default features). A person may hold an
  `aid:pubkey:p256:` key, and an ES256 signature cannot be checked without a P-256 implementation. It is not a
  Seam crate (`scripts/check-independence.sh` passes). 0.13 is chosen, not 0.14, because 0.14's `ecdsa` 0.17
  would raise the derived MSRV to 1.87.
* **Route before voters, on both paths.** The runtime checks the proof path's voters before its route, and the
  export path's route first. This crate checks the route first on both paths, so a proof with
  `an_entry_from_another_decision` fails as `person_decision_content_mismatch` on either input. Both outcomes
  refuse the record; only the reported rule can differ.
* **A bundle carries no Gate body**, so a `person_decision` entry in a bundle's `commitment.json` is refused as
  `person_decision_without_route` (the route rule with no Gate body), never passed.
* **An API change.** `RecordV7::gate_v2` is now `Option<(GateSealBody, Vec<u8>)>`, and `gate_answer::AnswerFacts`
  and `voter::VoterFailure` gain members. At 0.x a minor version may break: **0.19.0**.
