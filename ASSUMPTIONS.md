# Assumptions — seam-sdk adopts the seam-runtime backlog-closeout landing (2026-07)

Working assumptions taken during `/implement` of `plans/archive/adopt-runtime-2026-07.md`, to
reconcile later. Each is the strongest option given what the code showed; none is a one-way door.
Reconciled 2026-08-16 — see `DECISIONS.md` for the full record.

## check-contract default mode is RPC-only; streamed-payload fields gate under STREAM=1
- **Assumed:** the SDK's CI must stay green against the **currently published BSR**, which carries
  `VerifyPartyAttestation` (A4) but not yet the four streamed-payload mirror fields (they land only after
  the runtime proto-mirror's user-gated BSR push).
- **Chose:** `make check-contract` hard-gates on `VerifyPartyAttestation` (always) and only **reports** the
  streamed-payload fields by default, becoming a hard gate under `STREAM=1`. CI runs the default mode. When
  the Phase-0 push lands on the BSR, flip the CI step (or a Phase-6 job) to `STREAM=1` to lock the streamed
  surface in too.
- **Alternatives:** (a) hard-gate everything now — would turn CI red until the BSR push, coupling the SDK's
  green build to a runtime-side user-gated action; (b) gate nothing — loses the freshness guarantee that is
  the phase's whole point.
- **Blast radius if wrong:** low/reversible — one env flag on one CI step. If the streamed fields must be
  enforced sooner, set `STREAM=1`; if the RPC gate is too strict, it is a one-line probe change.
- **Status:** CONFIRMED (2026-08-16). The escalation this entry named as the eventual target already
  happened: `.github/workflows/ci.yml` now runs `STREAM=1 EVENTS=1` as permanent hard gates on both
  check-contract steps, and `README.md` states the BSR carries the full surface. (This entry originally
  said "CI runs the default mode" — that clause is now stale; the env-flag split itself — lenient default
  for local mid-regeneration trees, hard gate in CI — is unchanged and correct.) See DECISIONS.md.

## generate-local is the development baseline; the BSR is the release source
- **Assumed:** SDK development should not be blocked waiting on the (user-gated, immutable) BSR push, while
  releases must still come from the published contract of record.
- **Chose:** documented + tooled `make generate-local RUNTIME=../seam-runtime` as the iteration baseline
  (always current with the runtime tree) and `make generate` (BSR) as the release source. All later phases
  (2–6) develop against `generate-local`.
- **Alternatives:** assume the BSR is always fresh — the runtime's A13 history (a `buf push` that used to
  silent-skip) says it may not be, and a stale contract would pass locally and break on release.
- **Blast radius if wrong:** none structural — it is a documented workflow, not a code contract.
- **Status:** CONFIRMED (2026-08-16). Verified: the `Makefile` still has both targets exactly as
  described; `ci.yml`/`publish.yml` only ever call `make generate` (BSR); `README.md` documents
  `generate-local` for iteration; and `python/tests/test_workflows_generate_through_the_makefile.py`
  enforces that no workflow calls raw `buf generate`. Nothing drifted. See DECISIONS.md.

## The live attestation valid-case pins the runtime's chain_head_attestation KAT
- **Assumed:** the Phase-2 live test needs a genuinely-valid attestation for the "verifies" case, and the
  SDK must stay Seam-crate-free and not re-implement the chain-head signature framing.
- **Chose:** pin the runtime's committed `chain_head_attestation` KAT (issuer seed + precomputed signature)
  directly in the test — derive the party pubkey from the seed with the standard `cryptography`/`@noble`
  ed25519, register it via the admin plane, and submit the KAT attestation verbatim (its `issuer_aid` is
  part of the signed preimage, so it is passed exactly). A known-good signature from the runtime is the
  gold standard; the SDK never re-derives the framing (that is Phase 4's `verify/` job, kept independent).
- **Alternatives:** (a) add a client-side chain-head signer to the crypto shim — new product crypto surface
  the plan explicitly rejected for Phase 2; (b) read the vector from a sibling runtime checkout — a fragile
  path that differs between local and CI. Phase 5 will formalize this KAT into `conformance/vectors.json`.
- **Blast radius if wrong:** low — a test-only fixture. If the runtime regenerates the KAT, the pinned
  constants must be refreshed (a deliberate, reviewable update, flagged by the test going red).
- **Status:** CONFIRMED (amended) (2026-08-16). The decision to pin a runtime-signed KAT rather than
  re-derive the framing client-side is correct and unchanged. The *mechanism* was amended, scoped to the
  two Python/TS attestation tests this entry was originally about: Phase 5 had since added this same KAT
  to `conformance/vectors.json`, but `python/tests/test_verify_attestation.py` and
  `ts/tests/verify_attestation.test.ts` still carried their own hand-copied literal. Both now load the KAT
  from `conformance/vectors.json` (matching the loader pattern `test_conformance.py` / `conformance.test.ts`
  already use) and the duplicated literals are deleted, so a runtime KAT regen reddens both of these
  instead of silently diverging. **Not closed by this pass:** `verify/src/verify.rs` (the Rust crate, a
  different test — payload-framing, not attestation registration) carries two more independent hardcoded
  copies of the same KAT (`attested_len: 1000` etc. at ~line 488 and ~515) that a regen still wouldn't
  catch; out of scope here since it's a separate assumption's territory (Rust crate hygiene), not this
  Python/TS entry — worth its own follow-up if it's ever worth the churn. See DECISIONS.md.

## The verify/ authenticity goldens are pinned to a runtime commit
- **Assumed:** the independent verifier must be tested against the SAME golden streams the runtime tests
  its own verifier with, or "the two verifiers agree" (Phase 5) is unprovable — but the goldens are
  generated in the runtime and can be regenerated (`REGEN_GOLDENS=1`).
- **Chose:** copy the runtime goldens verbatim into `verify/tests/goldens/` and pin the source commit in the
  test-module doc (seam-runtime @ fd633c9). A runtime golden regen becomes a deliberate, reviewable SDK
  update (the copied fixture drifts → a test fails), never a silent divergence. Phase 3 copies only the two
  it uses (attested, fabricated); Phase 4 adds `payload_rewrite`.
- **Alternatives:** read the goldens from a sibling runtime checkout at test time — a fragile path that
  differs local vs CI, and couples the SDK's green build to a runtime checkout being present.
- **Blast radius if wrong:** low — test fixtures. A drift is caught by a failing test, and the fix is a
  re-copy from the named commit.
- **Status:** CONFIRMED (2026-08-16). Verified: `verify/tests/goldens/` exists and is populated
  (`attested_chain.jsonl`, `fabricated_chain.jsonl`, `payload_rewrite.jsonl`), the pin (seam-runtime
  commit `fd633c9`) is a real, reachable commit in the sibling checkout, the SDK's goldens are
  byte-for-byte identical (SHA-256) to that commit's fixtures, and there has been no runtime-side drift
  since (`git log fd633c9..HEAD -- crates/seam-verify/tests/goldens/` is empty). See DECISIONS.md.

## The streamed digest-recompute helper lives on the admin module, keyed to a single record
- **Assumed:** Phase 6 (the plan marks it optional; implemented per the "do it fully" decision) needs an
  in-client counterpart to `verify/`'s design-a, but the client already has the full authenticity story via
  the standalone `verify/` tool over exported streams — so the in-client helper should be minimal.
- **Chose:** `verify_streamed_record_digest(event)` / `verifyStreamedRecordDigest(event)` verifies ONE
  streamed v2 `DECISION_SEALED` (recompute + compare to the wire digest), placed next to `stream_events` on
  the admin module and re-exported. It reuses Phase 5b's `record_digest_v2` framing (no third impl). A
  full streamed *chain* walk (attestation verification over a live feed) is deliberately left to `verify/`
  on an exported stream — porting the whole `--issuer` pass into Py+TS would be a second maintenance
  surface for the authenticity logic with no consumer asking for it yet.
- **Alternatives:** (a) a full in-client `verify_streamed_chain` — heavier, duplicates the attestation
  logic; (b) no in-client helper at all — but acceptance 2 wants a client-side recompute that matches the
  runtime.
- **Blast radius if wrong:** low — additive API. If a full streamed-chain verify is later wanted, it builds
  on the same `record_digest_v2` + `verify_chain_head_attestation` primitives already shipped.
- **Status:** CONFIRMED (2026-08-16). Verified: `verify_streamed_record_digest`/`verifyStreamedRecordDigest`
  are behaviorally equivalent in both languages, both tested (genuine/rewrite/strip/v1/v3-plus), and
  documented in `README.md`. No consumer has asked for the broader `verify_streamed_chain` since — the
  minimal scope holds. See DECISIONS.md.

## `timeout` means per-RPC, not an overall call budget

- **Assumed:** callers who need a hard overall bound already impose their own outer clock.
  True of the one consumer we know: `seam-agent-core`'s `Gate` wraps every call in
  `asyncio.wait_for`, and `SessionBinder` does the same per step.
- **Chose:** keep per-RPC and **document it explicitly** (`client.py`, above `DEFAULT_TIMEOUT_S`).
  Most methods make one wire call, so the distinction is invisible; it bites on `authorize`,
  which can make up to six (a cold/stale admit is 2 RTT, then Authorize, then on
  `UNAUTHENTICATED` a refresh of 2 RTT plus the retried Authorize), and on `run_decision` /
  `open_session`, which each begin with the challenge→Admit handshake.
- **Alternatives:** an overall budget — the semantics most callers would assume from the name.
  Rejected for now, not forever: it means threading a deadline through the ticket lifecycle and
  deciding what a partially-spent budget means for a refresh, which is a contract change for
  every existing caller in exchange for a bound the only consumer that needs it already has.
- **Blast radius if wrong:** a caller sizing an outer deadline as `1x timeout` sees spurious
  cancellations on the refresh path, where the SDK legitimately needs more. That is the failure
  the documentation above is meant to prevent; the adapters' `Gate` already sizes for it.
- **Status:** CONFIRMED (2026-08-16). Verified: `client.py`'s doc comment is still accurate to the
  code (the six-call worst case above), TS carries the mirrored doc, and Go/Java/Kotlin have no
  client (crypto-shim only) so no gap there. No second consumer wanting an overall budget has
  surfaced — `seam-aegis` calls `seam_sdk` directly but only from a diagnostic check harness with
  no hard-bound requirement; its production path goes through `seam-agent-core`, which already
  imposes `timeout_s`. Revisit if that changes; an overall budget stays addable later as a distinct
  parameter rather than a redefinition of `timeout`. See DECISIONS.md.

## The `protobuf` floor is derived from the generated stubs, not chosen

- **Assumed:** consumers can move to protobuf 7.x. `_gen` is emitted by buf's remote
  `protocolbuffers/python` plugin, which tracks latest, so this is not really optional — every
  wheel we build already contains gencode that demands it.
- **Chose:** `protobuf>=7.35.1,<8`, matching the gencode currently emitted, plus
  `tests/test_protobuf_floor.py`, which DERIVES the required version from the emitted stubs and
  fails when a regenerate outruns the declared floor. The number will move; the guard is what
  keeps it correct without anyone remembering. `requires-python` also moves to `>=3.10`, because
  protobuf 7.x requires it — 3.9 was already broken in practice, just at import time rather than
  at resolve time.
- **Alternatives:** pin the buf plugin version to freeze the gencode (buf remote plugins do
  support version pinning, and this would trade "the floor moves" for "the stubs go stale" —
  worth revisiting if the floor churns); leave `>=5` and document the hazard (it is what shipped,
  and it broke a consumer's entire suite with an error that named protobuf rather than us).
- **Blast radius if wrong:** a consumer pinned to protobuf 5.x or 6.x can no longer resolve
  seam-sdk. That is the correct outcome — the alternative is resolving successfully and failing
  at `import seam_sdk` — but it IS a breaking change for such a consumer and wants a minor bump
  and a release note.
- **Status:** CONFIRMED (2026-08-16). The floors shipped in 0.7.13 (2026-08-03) exactly as chosen
  (`protobuf>=7.35.1,<8`, `requires-python>=3.10`), with the release-framing concern this entry
  raised already addressed: `CHANGELOG.md`'s 0.7.13 section carries an explicit warning block
  stating the version number can't signal the break (seam-sdk follows the runtime's version; a
  minor bump was structurally impossible under "one version everywhere"), a table of what each old
  floor allowed, and confirmation that resolvers still do the safe thing. `test_protobuf_floor.py`
  still derives and enforces the floor from the emitted stubs. See DECISIONS.md.

## The `grpcio` floor is derived the same way, and needs the LATER of two versions
- **Assumed:** consumers can move to grpcio 1.64+. Same reasoning as protobuf above, and found by
  the verification pass on that very change — the identical defect was sitting three lines away in
  the same dependency list.
- **Chose:** `grpcio>=1.64`, plus `tests/test_grpcio_floor.py`, which derives the requirement from
  the calling-convention markers present in `_gen` rather than pinning a number (buf's remote grpc
  plugin tracks latest, and unlike `seam_pb2.py` the grpc stub carries no version constant to read).
  1.64 rather than 1.63 because the stubs need BOTH halves of the registered-method convention:
  `_registered_method=True` on the client (1.63) and `server.add_registered_method_handlers`, emitted
  unguarded, on the server (1.64). Verified by installing 1.60/1.62/1.63/1.64 and calling both.
- **Alternatives:** rejected `>=1.63`, which is what checking only the client half yields — it
  installs, connects, and then raises `AttributeError` from every `add_*Servicer_to_server`, so it
  moves the failure later and makes it look like the consumer's fixture bug. Rejected pinning
  without a guard, for the same reason as protobuf: the number moves on a regenerate.
- **Blast radius if wrong:** a consumer pinned below grpcio 1.64 can no longer resolve seam-sdk.
  As above, that is the correct outcome — the old `>=1.60` let a resolver pick a grpcio where
  `SeamClient.connect()` dies with an opaque `TypeError` — but it is breaking for such a consumer.
- **Status:** CONFIRMED (2026-08-16). Same resolution as the protobuf floor above — shipped in
  0.7.13 with the same framing. `test_grpcio_floor.py` still derives and enforces `grpcio>=1.64`
  from the calling-convention markers present in `_gen`. See DECISIONS.md.

## Testing (not just building) `verify/` at its declared MSRV
- **Plan:** `plans/archive/close-out-w1-w7-loose-ends.md` (Phase 1)
- **Assumed:** running the *test* profile at the MSRV does not overstate the promise made to
  consumers, who never build the tests.
- **Chose:** run both `cargo build --locked` and `cargo test --locked` in the `verify-msrv` job.
  Verified rather than assumed at the time of writing: `verify/`'s direct dev-dependencies are a
  strict subset of its normal dependencies and declare a strictly lower MSRV, so the test profile
  cannot raise the floor above what a consumer needs. Testing is the stronger check and catches a
  dependency that requires more than it declares — the whole point of the job.
- **Alternatives:** build-only at MSRV (weaker — misses anything only the tests exercise); a
  separate build-at-MSRV and test-at-MSRV pair (correct if the two ever diverge, but two jobs today
  for a condition that does not exist).
- **Blast radius if wrong:** if a dev-dependency ever declares a higher MSRV than the normal
  dependencies, this job would force `rust-version` upward to satisfy something consumers never
  compile — an MSRV that is *too high*, i.e. an unnecessarily narrow promise rather than a broken
  one. Reversible in one commit by splitting the job. The `verify-msrv` job comment records the
  condition and the correct response.
- **Status:** CONFIRMED (2026-09-01). Re-measured, not assumed: `verify/Cargo.toml`'s
  `[dev-dependencies]` are `sha2`, `base64` and `serde_json` — a strict subset of
  `[dependencies]` (`prost`, `sha2`, `ed25519-dalek`, `base64`, `serde`, `serde_json`), so the test
  profile resolves nothing a consumer does not already compile and cannot raise the floor. The
  declared `rust-version = "1.85"` still comes from normal deps only (`prost` / `base64ct` /
  `zeroize`), and `verify/tests/msrv.rs` derives it from `cargo metadata` on every run, so the
  divergence this entry guards against would fail a test rather than wait to be noticed. The
  single-job choice stands. See DECISIONS.md.

## v3 validates every input; v2 deliberately still does not

- **Plan:** `plans/archive/record-digest-v3.md` (Phase 3)
- **Assumed:** `record_digest_v3` / `recordDigestV3` should refuse any input it cannot faithfully
  represent, rather than coerce it — and `record_digest_v2` should keep its current lenient
  behaviour, leaving the two versions with different opinions about what a valid call is.
- **Chose:** Validate every v3 slot, inside `recordDigestV3`'s own body, touching no helper v2
  shares. Bytes slots must be a one-byte-per-element buffer of the right length; string slots must be
  actual strings with no unpaired surrogates; integer slots must be in range and exactly
  representable. Every refusal happens before a single byte is hashed.

  The trigger is not tidiness — it is that some of these coercions produce an **alias**, not a
  mismatch. **In TypeScript**, a 32-character string passed as a sub-digest hashes as 32 zero bytes,
  which is a digest a legitimate all-zeros sub-digest also produces; `2**64 + 5` hashes as `5`. A
  mismatch is caught downstream by the comparison the function exists to feed. An alias is caught
  nowhere. That is the same class of collision the spec's own framing rules exist to prevent
  (`seam-event.v1.md`, "The outer count, and the collision it prevents"), so refusing is the
  version-consistent answer, not extra strictness.

  **Scoping corrected at reconcile (2026-08-24):** those two inputs *raise* in Python rather than
  aliasing, so the alias argument is TypeScript-specific and was originally stated too broadly.
  Python's validation earns its place by a different route — v2 accepts a
  `memoryview(array("I", [0]*32))` and frames a length prefix claiming 32 while hashing 128 bytes,
  which is the same injectivity break arriving through a different door.

  v2 keeps the coercions. Issue #56 requires `record_digest_v2` to stay byte-identical forever and
  the v2 vectors untouched in the diff; adding guards there would not change a single digest byte,
  but it would put v2's frozen function back under review, which is precisely what that requirement
  is protecting against.
- **Alternatives:** (a) Leave v3 lenient too, for symmetry — rejected once the alias was demonstrated
  rather than theorised: symmetry is not worth a silent collision. (b) Harden v2 in the same change —
  rejected as out of scope for a phase whose contract is "v2 is untouched"; it is a decision about
  the v2/v3 pair and belongs to whoever revisits v2 next.
- **Blast radius if wrong:** A caller relying on one of the coercions (passing a `number` above 2^53
  for `sealedAt`, say, or a plain object with a `length`) now gets an exception where it previously
  got a digest. **Corrected at reconcile:** "every such digest was wrong, so no correct caller
  breaks" is too strong. A proto3-JSON int64-as-string (`sealedAt: "123"`) coerced *correctly*
  through `BigInt` before and is now refused — loudly, at the first record, with the fix named in the
  message. Accepting strings is what reopens `BigInt("")→0n` and `BigInt([5])→5n`, so the trade is
  still right; the justification simply does not extend to "nothing that used to work stops working."
  Cheap to reverse: the validators are a contiguous block at the top of one function in each
  language.
- **Status:** CONFIRMED (2026-08-24) — see `DECISIONS.md`, "reconcile `plans/record-digest-v3.md`'s ASSUMPTIONS.md (4 entries)".

## The v1 skip is a downgrade hole, closed structurally rather than documented

- **Plan:** `plans/archive/record-digest-v3.md` (Phase 4)
- **Assumed:** `seam-verify` should REFUSE a `DECISION_SEALED` that declares `schema_version < 2`
  while carrying `ciphertext_digest` (tag 10) or any of tags 11/12/13, rather than skipping it as the
  link-only v1 record it claims to be.
- **Chose:** Refuse. `schema_version < 2` exempts a record from the digest recompute, because a v1
  record's historical digest genuinely is not stream-recomputable. That exemption is reachable by an
  attacker: rewrite a structural column, relabel the version to 1, and no recompute ever runs. It is
  the one downgrade direction the recompute cannot catch by construction — every other version is
  dispatched to a formula and fails the comparison; a downgrade *into the skip* means there is no
  comparison to fail. The spec supplies the discriminator: `ciphertext_digest` "is absent (no wire
  bytes) only on `schema_version = 1` payloads", and tags 11/12/13 arrived with v3, so a payload
  declaring v1 while carrying any of them is a covered record wearing v1's exemption. Each of the four
  columns is decoy-proven independently (a decoy guarding only on tag 10 initially passed the test,
  which is how the per-column parametrization got written).
- **Alternatives:** (a) Document it as a residual in `COMPATIBILITY.md`, as the Phase 4 verifier
  suggested — rejected: a verifier's entire job is catching downgrades, and this is one, with a cheap
  spec-grounded test for it. (b) Refuse every v1 record — rejected outright: real pre-A14 records
  exist in real chains, and refusing them would make the verifier unrunnable over an archive. The
  guard therefore keys on the COLUMNS, never on the version alone, and a genuine v1 record still
  verifies and is still counted as not-recomputed.
- **Blast radius if wrong:** A producer that emits `schema_version = 1` alongside a `ciphertext_digest`
  — i.e. one contradicting the spec — would now be refused where it previously passed. No conforming
  producer is affected, and the existing v1 golden still verifies green. Cheap to reverse: one
  contiguous block in `verify_authenticity`.
- **Status:** CONFIRMED (2026-08-24) — see `DECISIONS.md`, "reconcile `plans/record-digest-v3.md`'s ASSUMPTIONS.md (4 entries)".

## `frame`'s `len() as u32` truncates above 4 GiB, in Rust only

- **Plan:** `plans/archive/record-digest-v3.md` (Phase 4)
- **Assumed:** It is acceptable that `record_digest_v3`'s `frame` closure casts `part.len() as u32`,
  which truncates silently for a single field of 4 GiB or more. Python raises there and TypeScript
  wraps.
- **Chose:** Mirror `record_digest_v2` exactly. The cast is v2's, byte-for-byte, and the phase's
  contract is that v3's framing is v2's framing plus three slots — introducing a divergence in the
  shared closure would be a worse defect than the one it fixes. Reaching it also requires a
  multi-gigabyte single field already parsed into memory, at which point the stream has other problems.
- **Alternatives:** Check the length and refuse. Worth doing for BOTH versions at once, as its own
  change, not asymmetrically inside a v3 transcription.
- **Blast radius if wrong:** A >4 GiB field would frame with a truncated length prefix and produce a
  digest that disagrees with every other implementation — reported as a mismatch, never as a pass.
- **Status:** CONFIRMED (2026-08-24) — see `DECISIONS.md`, "reconcile `plans/record-digest-v3.md`'s ASSUMPTIONS.md (4 entries)".

## The v3 conformance cases this repo designed live in a second file, not in `conformance/vectors.json`

- **Plan:** `plans/archive/record-digest-v3.md` (Phase 4.5)
- **Assumed:** that `conformance/vectors.json` has exactly one author — seam-runtime's emitter —
  because `sdk-digest-parity` byte-diffs the whole file, and that adding this repo's five extra
  cases to it would therefore turn seam-runtime's CI red for a reason that is not drift.
- **Chose:** take the runtime's bytes verbatim, and put the five extra cases in
  `conformance/record_digest_v3_extended.json`, loaded alongside by all three SDK conformance suites.
  Strongest option because it keeps coverage the shared file cannot carry (`mode: ""` vs
  `mode: null`; decomposed non-ASCII) without either side losing byte-identity, and because adopting
  those cases upstream later is then a copy rather than a re-render — the extended file uses the same
  `indent=2` / `ensure_ascii=True` rendering.
- **Alternatives:** (a) push this repo's `cases`-array shape upstream — rejected: reopens a landed
  runtime PR to make the file cosmetically different and no more correct, and the array shape was the
  outlier among that file's blocks; (b) drop the five cases — rejected: they are the only vectors
  covering the two traps the spec singles out; (c) keep them as unit tests only — rejected: they are
  cross-language contracts, and a unit test in one language cannot pin a distinction a TS or Rust
  transcription is liable to collapse.
- **Blast radius if wrong:** low and local. If seam-runtime adopts the cases, the extended file is
  deleted and its cases move into the shared one; nothing else changes. If it declines, the file
  stays and the SDK keeps coverage the runtime does not. Neither outcome touches the wire, the
  formula, or any published digest.
- **Status:** CONFIRMED (2026-08-24) — see `DECISIONS.md`, "reconcile `plans/record-digest-v3.md`'s ASSUMPTIONS.md (4 entries)". — proposed to seam-runtime; their call.

## A tag-10 strip stays `False`, while a tag-11/12 strip raises
- **Plan:** `plans/archive/record-digest-v3.md` (Phase 6a/6b)
- **Assumed:** the spec's per-tag table (`seam-event.v1.md` §"Presence on the wire") saying a tag-10
  strip on `schema_version >= 2` must **refuse** means the same thing our helper's `False` already
  means — a failing verdict — and not that it must become an exception.
- **Chose:** kept tag 10's long-standing boolean and gave only tags 11/12 the typed raise. The
  distinct-reporting requirement ("reported distinctly from a digest mismatch") is attached in the
  spec to 11/12 and to nothing else; §Ordering & integrity Verification (c), which the table cites,
  is written for the chain verifier, where REFUSE is a *fail* verdict rather than an error channel.
  A boolean helper answering "does this verify?" expresses that fail as `False`.
- **Alternatives:** raising on a tag-10 strip too. Rejected because it would change shipped v2
  behaviour, which the standing "`record_digest_v2` must stay byte-identical forever" constraint
  covers behaviourally as well as byte-wise, and because it would invent a distinctness the spec
  does not ask for.
- **Blast radius if wrong:** a v3 record stripped of tag 10 reports `False` where an operator might
  have wanted a raise. The record fails either way, so no record verifies that should not — the cost
  is diagnostic richness, not integrity. Reversible in one line.
- **Status:** CONFIRMED (2026-08-25, /reconcile — see DECISIONS.md)

## The runtime accepts an `AuthorizeRequest.tool_input` whose canonical bytes were derived by the caller
- **Plan:** `plans/archive/authorize-single-canonicalization.md` (Phase 4, issue #60)
- **Assumed:** the runtime re-derives `tool_input_digest` from the `tool_input` bytes it receives and
  compares it to the digest on the request, but does **not** independently assert that those bytes
  are canonical JCS.
- **Chose:** `authorize(canonical=…)` accepts the caller's bytes without re-canonicalizing them.
  Re-deriving to validate would reinstate the second derivation the parameter exists to remove, so
  there is no version of this feature that also checks its input.
- **Alternatives:** re-canonicalize and compare (self-defeating — that IS the second derivation);
  refuse to add the parameter at all and leave every consumer to reimplement the `seam-adapters`
  normalization workaround (rejected: the workaround is what #60 asked us to make unnecessary).
- **Blast radius if wrong:** if the runtime *does* validate canonicality, a caller passing
  non-canonical bytes gets a clean server-side rejection rather than silent acceptance — which is a
  better outcome than the one assumed here, not a worse one. The genuinely unbounded case is the
  reverse: the runtime accepts them and an advisory audit row carries bytes a third-party auditor
  cannot re-derive the digest from. Not reversible after the fact for rows already written.
  **Cannot be answered from this repo** — answering it needs the runtime's **Rust**, and the
  clean-room constraint is that this repo's crypto/digest implementations are written from the
  published spec and never from that Rust. (The constraint targets the implementation, not the
  contract: `../seam-runtime/crates/seam-api/proto/**` *is* read — `Makefile:31`'s `generate-local`
  runs `buf generate ../seam-runtime` against exactly that path. An earlier wording of this line
  said `crates/**` was unreadable outright, which forbade the proto and contradicted the build.)
  Filed as a question upstream.
- **Owner / re-open trigger:** whoever next changes `AuthorizeRequest` handling in `seam-runtime`,
  or the first consumer to report an `authorize(canonical=…)` call refused for a reason other than
  policy. Added 2026-09-04 — this entry had no trigger, which is how an assumption becomes scenery.
- **Status:** CONFIRMED (2026-10-29, Opus). seam-runtime origin/main `11ec62cb` settles it: `crates/seamd/src/authorize.rs` `validate_input` checks the digest pair, the size cap and UTF-8, and deliberately not canonicalization (its own comment says so). See DECISIONS.md, 2026-10-29 /reconcile.

## The runtime's JCS renders an integer ≥ `10**21` the way ES6 does
- **Plan:** `plans/archive/authorize-single-canonicalization.md` (Phase 3, issue #60)
- **Assumed:** unknown, and deliberately not relied on.
- **Chose:** refuse the whole range. The committed predicate — accept an integer iff JCS renders it
  as itself — refuses everything at or above `10**21` for free, because a plain decimal form can
  never equal an exponential rendering. So the SDK never emits a byte string in that range that the
  float arm could not already have emitted, and the question does not gate anything.
- **Alternatives:** accept exactly-representable integers ≥ `10**21` and emit `1e+21` (correct per
  RFC 8785, but it is the one range where a naive integer-preserving runtime could disagree, and
  guessing there is a signed-digest interop break); ask upstream first and block on the answer
  (rejected — it blocks a fix for a live defect on a question that changes nothing today).
- **Blast radius if wrong:** none today. Being wrong means only that the SDK is stricter than it
  needs to be for values essentially nobody sends. Widening later is additive; the reverse would not
  be. Filed as a question upstream.
- **Owner / re-open trigger:** the first caller to canonicalize a tool input containing an integer
  at or above `10**21`. Until one exists this cannot be settled and does not need to be. Added
  2026-09-04 — this entry had no trigger.
- **Status:** CONFIRMED (2026-10-29, Opus). The runtime test `jcs_integer_faithfulness_table` pins `10^21 -> 1e+21`, and `docs/specs/authorize.v1.md` endorses refusing unfaithful integers as the safe direction. See DECISIONS.md, 2026-10-29 /reconcile.

## The field manifest spells an entry `<Message>/<field_name>`, names only

- **Plan:** `plans/post-adoption-hardening-and-acdp-readiness.md` (Phase 5)
- **Logged retroactively at reconcile time.** The plan's Open questions named this as an entry
  `/implement` should write while implementing the phase, and it did not. Recording the miss rather
  than back-dating it: an assumptions log that only contains the assumptions someone remembered is
  the same defect as a citation that only looks checked.
- **Assumed:** that the manifest should declare **names**, not types, tag numbers, cardinality or
  `optional`-ness — and that `<Message>/<field_name>` (message unqualified, field lowercased) is the
  right spelling for both extractors to agree on.
- **Chose:** names only. A tag number would be strictly more information, but the manifest is
  extracted from two independently generated stub sets and the two languages do not agree on how to
  render a type; names are the largest surface both can produce identically. The lowercasing is
  forced rather than chosen: protoc emits `MYFIELD_FIELD_NUMBER` for a `myField` proto field, so the
  Python side can only ever produce `myfield`, and the TS side must fold to match.
- **Alternatives:** include tag numbers (catches a *renumbering*, which names miss — but no extractor
  can read them from the `.pyi` without parsing the value, and a renumber is already a breaking
  change `buf breaking` catches); include types (the two languages disagree on spelling, so it
  would produce a permanently red gate the documented escape cannot clear).
- **Blast radius if wrong:** low and reversible. The gate would miss a same-name field changing type
  or tag — both of which `buf breaking` catches at the contract, which is where they originate. The
  header states the limit explicitly under "WHAT THIS FILE DOES **NOT** CHECK", so a reader is not
  left to infer coverage the file does not have. Changing the spelling is one extractor edit plus
  `--write-manifest`.
- **Status:** CONFIRMED (2026-08-31). Held in practice across the phase: both extractors agreed at
  223 on local stubs and at 228 in CI with zero diff in either direction, and the two keyword-named
  fields (`ResumeRequest/raise`, `AdminResumeRequest/raise`) — the case that breaks a `__slots__`
  reading — are declared and matched under this spelling.

## Phase 8 converts the vendored citation rather than grandfathering it

- **Plan:** `plans/post-adoption-hardening-and-acdp-readiness.md` (Phase 8, issue #73)
- **Logged retroactively at reconcile time**, same miss as the entry above.
- **Assumed:** that converting the one pre-existing `ANCHORED` citation into the vendored spec was
  better than grandfathering it with a `#73` comment. The phase permitted either explicitly.
- **Chose:** convert — though the reason recorded at the time was **wrong**, and is corrected here
  rather than restated. It read "Phase 9's regeneration half refreshes that same vendored file";
  measured afterwards, the last refresh (`c7331b6`, PR #80) preceded Phase 8 by about two hours and
  the regeneration commit never touched the file. The decision holds on the durable reason instead:
  the copy is refreshed whole-file on upstream's cadence, so the *next* refresh drifts any line
  anchor into it, whenever that is.
- **Alternatives:** grandfather with a comment (cheaper, and leaves the drift to fire once more);
  convert every `ANCHORED` entry to needle-based (a larger change with its own risk, explicitly out
  of scope, and wrong for files this repo edits itself, where a drifting line number is real signal).
- **Blast radius if wrong:** low. Converting drops the line-position assertion for one claim and
  replaces it with three line-number-free ones. If the trade proves wrong, `ANCHORED` still exists
  and re-adding an entry is a one-line change.
- **Status:** CONFIRMED (2026-08-31; evidence upgraded 2026-09-05 — the prediction was TESTED and
  held). Phase 8 refreshed the vendored spec whole-file to `ac325d7`: 69 insertions, 5 deletions,
  so every line number below the first insertion moved. Nothing broke, because the citation had
  been converted rather than grandfathered — the exact case the two alternatives differ on. The
  original wording is kept below because how a status was reached matters as much as the status.
  Recorded as **on the durable reason, not on in-run evidence**: An earlier
  version of this line claimed the choice was "vindicated within the same run" because the converted
  citation did not move while the `CHANGELOG.md` one drifted. That is vacuous: the converted citation
  did not move because nothing refreshed the vendored file, and a *grandfathered* anchor would
  equally not have moved. The `CHANGELOG.md` comparison is a different file with a different cause,
  which this very rule says it does not reach. **The choice is not yet exercised**; the first upstream
  refresh after this will be the test. See `DECISIONS.md`, "Citations into vendored files are quoted,
  never line-anchored".

## Cloudsmith quarantine is not wanted for the 0.7.39-0.7.43 band
- **Plan:** `plans/post-adoption-hardening-and-acdp-readiness.md` (Phase 10, issue #52)
- **Assumed:** that nobody wants installs of the band *blocked* — only documented. Issue #52
  recommended yanking; Phase 10 decided to document instead, and quarantine is the reversible
  middle path between the two (Cloudsmith blocks download while retaining the artifact).
- **Chose:** do nothing beyond documenting. Quarantine costs a working consumer exactly what
  deletion costs them — their next install fails — while buying back only reversibility, and the
  no-yank reasoning in `DECISIONS.md` turns on the harm to that consumer rather than on whether
  the act can be undone.
- **Alternatives:** quarantine the five versions (blocks the affected *and* the unaffected, but is
  reversible); yank as #52 asked (same harm, permanent); do nothing at all and skip the row
  (rejected outright — nothing was yanked, so the document is the only barrier).
- **Blast radius if wrong:** low and reversible in the direction that matters. If blocking installs
  turns out to be wanted, quarantine is still available and `yank.yml` now actually authenticates.
  Being wrong the other way — quarantining when it was not wanted — breaks builds that work today
  and cannot be undone for anyone whose CI ran in the interim.
- **Owner / re-open trigger:** whoever holds a Cloudsmith credential, on issue #43, where both
  known-bad bands are consolidated for one decision. Added 2026-09-04 — this entry had no trigger.
- **Status:** CONFIRMED (2026-10-29, owner, after Fable analysis). Issue #43 closed on 2026-09-05 without deciding this band, so the trigger moves from #43 to the one in DECISIONS.md's 2026-08-31 /reconcile entry: evidence that a consumer has newly arrived on one of the five versions. partner never held the band, and no consumer pin resolves into it.

## The enum manifest carries names only, not numeric tags

- **Plan:** `plans/gate-blindness-hardening.md`, Open Question 1
- **Logged retroactively**, same miss `plans/post-adoption-hardening-and-acdp-readiness.md`'s Phase
  8/10 entries above were: the plan's own Open Questions section said this was "recorded as a
  deliberate scope line in the manifest header, and as an `UNCONFIRMED` assumption" — neither half
  happened. `git diff b064e07..HEAD -- ASSUMPTIONS.md` was empty before this entry, and
  `contract/field-manifest.txt`'s header has no such line (verified by reading it; not edited here —
  this manifest is generated from the stubs by `--write-manifest` and is off-limits to hand-edit).
  The plan's own Open Q1 wording is corrected in the same change that adds this entry.
- **Assumed:** the enum section of `contract/field-manifest.txt` only needs to catch a VALUE being
  added or removed — not a value keeping its name but changing its underlying protobuf tag.
- **Chose:** `<Enum>#<VALUE>` (name only, no tag number). The tag is what `buf breaking` already
  protects upstream at the proto source; duplicating it here would create a second copy that must be
  kept in sync on every regeneration, for a case the BSR module's own breaking-change gate already
  covers.
- **Alternatives:** `<Enum>#<VALUE>=<tag>` — would also catch a value silently renumbered without
  its name changing (a real gap this SDK cannot itself detect today), at the cost of a manifest line
  that changes shape on every proto-side renumber, not just on an added/removed value.
- **Blast radius if wrong:** low, but not zero — a renumbered enum value with the same name would
  pass this SDK's own gate silently (the name-only comparison sees no change) and rely entirely on
  `buf breaking` catching it upstream, before the SDK ever regenerates against it. If that upstream
  gate is ever bypassed or misses this case, wire protocol values could shift underneath a client
  that never noticed.
- **Owner / re-open trigger:** whoever next adds or reviews `buf breaking` config for
  `seam.api.v1`'s enums (in `seam-runtime`) — if that gate is ever found not to cover a same-name
  renumber, this assumption needs revisiting before the next enum-touching regeneration lands.
- **Status:** CONFIRMED (2026-09-04) — **on measured behaviour, not on the config's name.** The
  re-open trigger ("whoever next reviews `buf breaking` config for `seam.api.v1`'s enums") came due
  this cycle and was worked rather than deferred. `../seam-runtime/buf.yaml:23-25` sets
  `breaking: use: [WIRE_JSON]`, and `../seam-runtime/.github/workflows/ci.yml:173-181` runs
  `buf breaking --against` a materialised `main`. Reading that config is not evidence that it covers
  the case, so both forms of the gap were executed against `buf` 1.66.0 rather than reasoned about:
  - a **renumber** (name kept, tag 1 -> 3) is refused twice, for the deleted *name* and the deleted
    *number*;
  - a **swap** (`FOO_A`/`FOO_B` exchange tags, so no name and no number is deleted — the form that
    defeats a delete-only rule) is refused as `Enum value "2" ... changed name from "FOO_B" to
    "FOO_A"`.
  So the name<->number binding is protected in both directions, and the entry's "if that upstream
  gate ... misses this case" clause is now measured false rather than merely hoped against.
  **The residual risk is narrower and worth stating precisely:** that step carries
  `if: github.ref != 'refs/heads/main'`, so it compares PR heads only. A change reaching `main`
  without a PR is never compared, and the same push publishes the BSR module this SDK generates
  from. That is a bypass question about the runtime's branch protection, not a coverage question
  about `WIRE_JSON` — a different risk from the one this entry logged, and out of this repo's
  reach. See DECISIONS.md.

## `plans/` stays outside the citation guard; `PROGRESS.md` does not

- **Plan:** `plans/gate-blindness-hardening.md`, Open Question 2
- **Logged retroactively**, same miss as the entry above — the plan said this was "logged as an
  assumption so the distinction is explicit rather than incidental," and it was not, until now.
- **Assumed:** a historical plan document and a live, resumed-run-facing document need different
  citation rules, even though both live under `plans/`-adjacent tooling and both carry `file:line`
  citations.
- **Chose:** `python/tests/test_compatibility_citations_resolve.py`'s `DOCS` covers
  `COMPATIBILITY.md`, `DECISIONS.md` and `PROGRESS.md`, never anything under `plans/`. A plan
  document records what was true when it was written; forcing its citations to keep resolving
  against current code would either freeze the code those citations touch or falsify the historical
  record by silently repointing it. `PROGRESS.md` is different in kind, not degree: it is what
  `/implement` reads *instead of re-scanning the repo* on a resumed run, so a stale anchor there
  misdirects the next run's actions rather than merely misleading a reader.
- **Alternatives:** guard `plans/` too, exempting only closed/archived plans — rejected as needing a
  closed/open distinction the tooling does not otherwise track, for a document class this repo
  already treats as append-only history (`plans/archive/`).
- **Blast radius if wrong:** low. If a still-open, actively-executing plan's citations are found to
  rot in a way that matters (misdirecting execution the same way a stale `PROGRESS.md` anchor
  would), the fix is adding one entry to `DOCS` — the guard's shape already supports it.
- **Owner / re-open trigger:** whoever next finds a citation drift inside an OPEN (not archived) plan
  document causing a real misdirection during `/implement` — that would be evidence the open/archived
  line, not the `plans/`-vs-`PROGRESS.md` line, is where this guard should actually cut.
- **Status:** CONFIRMED (2026-10-29, Opus). The re-open trigger never fired. `plans/` now holds only archived plans, and guarding it would turn every archive move into citation churn. The pathless-ref gap was closed separately by the unbound-citation ratchet.

## `contract/expected-local-lag.txt` is a window, not a permanent excuse

- **Plan:** `plans/gate-blindness-hardening.md`, Open Question 3
- **Logged retroactively**, same miss as the two entries above — the plan said this was "Logged
  `UNCONFIRMED` with a re-open trigger," and until now the trigger existed only in the plan text,
  nowhere this file's own reconcile process would surface it.
- **Assumed:** the five-field gap between the committed field manifest and a freshly regenerated
  local stub tree is temporary — it closes once the runtime's ACDP BSR module republishes the
  `ContextBinding` receipt-slot and `retraction` fields — not a standing feature of local
  development.
- **Chose:** record the known gap in `contract/expected-local-lag.txt` (with an `EXPECTED-FROM` date
  stamp and an age printed on every match) so `check-contract.sh` can downgrade the refusal to a
  short NOTE for exactly this recorded set, while CI — which always regenerates fresh from the BSR —
  stays the sole authority and still exits 6 regardless. `--write-manifest` deletes the file on
  every rewrite, so a stale recorded lag cannot silently outlive the manifest state it described.
- **Alternatives:** do not record the lag at all (every local `check-contract` run reads as a full,
  undowngraded regression, training developers to stop reading the refusal text carefully); make the
  downgrade permanent/unconditional for these five fields (would hide a REAL future regression that
  happened to touch the same five field names).
- **Blast radius if wrong:** low structurally (worst case is a NOTE where a plain pass would do), but
  the honest failure mode is social, not technical: if the BSR republish never lands, the file
  becomes permanent scenery nobody looks at twice, and the NOTE's "not a new regression" framing
  stops being true without anyone deciding that on purpose.
- **Owner / re-open trigger:** whoever is running `/implement` or reviewing this repo's contract gate
  60 days from `EXPECTED-FROM` (see the file's own header) — if `contract/expected-local-lag.txt` is
  still present and its five fields still match the local/BSR gap at that point, the split recorded
  here is not a window and this assumption needs to be revisited, per the plan's own Open Q3 text.
- **Status (SUPERSEDED 2026-09-07 — the RESOLVED line at the end of this entry is the current one;
  both are kept because how a status was reached matters as much as the status, and deleting the
  first would erase the record of a window that was real while it lasted):** was UNCONFIRMED
  (reviewed 2026-09-04, and the window this entry names has started to close on its own). `EXPECTED-FROM` is 2026-08-31, so the 60-day trigger is still far off — but the
  *contents* are no longer merely stale, they are now actively wrong in CI: seam-runtime merged its
  ACDP P3 key-revocation work and pushed the BSR, so a CI regeneration emits two `ContextBinding`
  fields (tags 12-13) the manifest does not declare. Note the direction, because an earlier
  wording here had it backwards: CI fails on the gate's NOT-IN-THE-MANIFEST branch — a two-field
  **surplus** — and never consults this file at all. Seven is the local-stub-vs-BSR delta, and it
  becomes a recorded *gap* only once tags 12-13 are declared. Local checkouts still show exactly
  the recorded five, so this repo stays green while `main` does not — and the file's own NOTE now
  teaches a **wrong cause** on every local run: it explains the lag as "a BSR module that has not
  yet republished these", when the BSR has republished and gone two fields further. The local
  stubs are simply old. Re-recording it is Phase 8's, not a hand-edit here — which is exactly the divergence the entry warned the window would
  produce. Resolving it needs the BSR regeneration credentials this workstation lacks, so the entry
  stays open and the fix stays interlocked with Phase 8. Recorded rather than papered over.
  This cycle also produced the first hard evidence for the **social** failure mode this entry names
  rather than the technical one: the NOTE's own closing sentence claimed "so this STILL exits 6
  below" unconditionally, which is false whenever the event surface also disagrees, and it survived
  a full phase plus four verification rounds precisely because that block is the one every local run
  prints and nobody re-reads. Fixed (the sentence is now conditional, with both branches pinned by
  tests), but the mechanism it demonstrates is the one to watch at day 60. See DECISIONS.md.
- **Status: RESOLVED (2026-09-07). It was a window, and the window closed** — not by waiting, and
  not at day 60. The premise the entry rested on was that resolving it "needs the BSR regeneration
  credentials this workstation lacks". That was false by the time it mattered: `buf registry
  whoami` answers, `make generate` pulls `buf.build/zer07labs/seam` clean, and the regeneration
  emitted all seven recorded fields plus the two that CI was failing on. The recorded gap is
  therefore zero, `contract/expected-local-lag.txt` is DELETED, and
  `STREAM=1 EVENTS=1 ./scripts/check-contract.sh` exits 0 on this checkout for the first time.
  Take the lesson the entry was pointing at, which is not about ACDP: **a standing local/CI split
  was load-bearing on an unverified claim about this workstation, and nobody re-checked the claim
  for four days.** The blast radius the entry called "low structurally, social in practice" is
  exactly what happened — the file became scenery, and while it was scenery the gate it downgraded
  went red in CI for a different reason and the local NOTE kept reporting the old one.
  The absence is now asserted rather than merely true:
  `python/tests/test_field_manifest_gate.py`'s `test_this_repo_records_no_standing_local_lag`
  refuses a silent re-record, per the deleted file's own escalation clause. The downgrade mechanism
  itself is untouched and still fully tested against scratch fixtures — what was removed is this
  repo's standing use of it, not the capability.

## `seam.event.v1` gets its own manifest file, not a partition of the api one

- **Plan:** `plans/consumer-decoders-and-event-surface.md`, Phase 5
- **Assumed:** the two contract surfaces this SDK generates from are better served by two manifest
  files with two exit codes than by one file with a third partition — even though everything else in
  the field gate (extractors, comparison, write escape) is shared.
- **Chose:** `contract/event-field-manifest.txt`, exit 8, precedence over exit 6. The decisive reason
  is mechanical rather than aesthetic: `manifest_fields`' stripper is a NEGATIVE filter,
  "everything that is not an enum line", so a third partition is unreachable *whatever* delimiter it
  picks — `%`, `@` and `!` are all free in a proto identifier and all still land in its set. Sharing
  the file means rewriting the api gate's filter for the event gate's benefit. Second reason:
  `--write-manifest` deletes `contract/expected-local-lag.txt` on every api field write, and the api
  surface has a recorded lag while the event surface has none.
- **Alternatives:** one file with a `seam.event.v1/` line prefix (still `#`-free, so
  `manifest_fields` still claims it — trades a file boundary for a convention the stripper cannot
  see); reuse exit 6 (makes a real event regression indistinguishable at the exit status from the
  recorded api lag that CI and `CLAUDE.md` both say to read past).
- **Blast radius if wrong:** low and cheap to reverse. Merging the two files later is a stripper
  rewrite plus a manifest concatenation; nothing outside `scripts/check-contract.sh` and its two test
  files reads either manifest.
- **Owner / re-open trigger:** whoever next needs an ENUM partition on the event side. That is the
  moment the "no enums" precondition is deliberately retired, and it is also the moment the
  one-file-with-two-partitions question is worth re-asking, since the event file would then need the
  same negative-filter problem solved anyway.
- **Status:** CONFIRMED (2026-09-01). The decisive mechanical reason was independently re-derived
  during Phase 5's verification round, and it came back **stronger** than this entry claimed:
  `manifest_event_fields` deliberately omits the second `grep -v '#'` that `manifest_fields` needs,
  and a `#`-bearing field line is therefore reported MISSING (exit 8) on the event side where the
  api stripper would silently DROP it — measured, 90 against 91. The shared-file alternative would
  have inherited that silent drop for the event surface. Exit 8's precedence over 6 was also
  reproduced end-to-end, including against the real recorded lag. See DECISIONS.md.

## `PolicyEnforcement` and `CollectiveOutcome` stay off `ts/src/index.ts`'s named export list

- **Plan:** `plans/consumer-decoders-and-event-surface.md`, Open question 1
- **Assumed:** consumers reach the decoded DTO types through inference from
  `policyEnforcementOf`/`collectiveOutcomeOf`'s return types and reach the generated schemas through
  `pb.`, so neither hand-written DTO type needs promoting to a root named export.
- **Chose:** leave both off. Phase 4 did not need them there — `ts/tests/policy_enforcement.test.ts`
  imports `PolicyEnforcementSchema` straight from the generated module, exactly as
  `collective_outcome.test.ts` does — and the public surface is easier to widen later than to narrow.
- **Alternatives:** add both to the named type list now. Rejected as an unforced public-surface
  decision, and it carries a hazard that runs OPPOSITE to the intuition: both names are also declared
  by the generated module, so adding the *generated* name to the explicit list makes the generated
  type win the root name and silently displace the hand-written DTO. Proven — `tsc --noEmit` exits 0
  and a `$typeName` probe compiles. The dual-declaration comment at `ts/src/index.ts:28` records it.
- **Blast radius if wrong:** low. Adding a named export later is additive; removing one is breaking.
  The failure mode of the current choice is ergonomic (a consumer writes `ReturnType<typeof …>`),
  not correctness.
- **Owner / re-open trigger:** whoever next has a consumer that genuinely cannot name the type — or
  the next time a third decoder of this shape lands, since three is when a pattern is worth exporting
  deliberately rather than case by case.
- **Status:** CONFIRMED (2026-10-29, Opus), with a correction. The premise was stale: both DTOs are hand-written in `ts/src/client.ts` and already reach the root through `export * from "./client.js"` in `ts/src/index.ts`, so no consumer needs a `ReturnType<…>` workaround. Keeping them off the explicit list stays right, because a name there would let the generated type take over the root name. The third-decoder trigger fired with `SealAttestation`, handled the same way.

## `policy_enforcement_of`'s presence enumeration is orientation, not contract

- **Plan:** `plans/consumer-decoders-and-event-surface.md`, Phase 3 / Open question 2
- **Assumed:** the three sites that carry `policy_enforcement` on a `SessionStep` (commit-terminal,
  sealed-idempotent replay, pending-commitment seal retry) are stable enough to document, and the
  runtime will not quietly add a fourth.
- **Chose:** enumerate the three rather than state a general rule, and say in the docstring that the
  list describes the runtime as measured rather than a guarantee to branch on. Every short general
  rule anyone has written for this field has been wrong, including both in the proto's own comment
  and one in the issue that measured them.
- **Alternatives:** state a rule ("populated on any step that reports a seal") — self-contradictory,
  since the expiry seal reports a seal and carries no `policy_enforcement`. Or say nothing — leaves a
  reader to infer presence from `decision_id`, which the proto comment's analogy actively encourages
  and which is exactly backwards.
- **Blast radius if wrong:** low for correctness (`None` is returned either way and the decoder does
  not branch on the list), medium for trust: a docstring that enumerates and is wrong is worse than
  one that declines to enumerate.
- **Owner / re-open trigger:** seam-runtime#526. If `freshly_sealed` lands — a client currently
  cannot tell whether *this* call performed the seal or re-reported one — this docstring is the first
  thing that goes stale.
- **Status:** CONFIRMED (2026-10-29, Opus). seam-runtime#526 closed on 2026-09-06 (fixed in #564). The proto comment now names the presence sites, and `policy_enforcement_presence_matches_what_the_proto_comment_claims` pins them. The "orientation, not contract" wording stays right, because #561 narrowed the rule again.


## Appending a new workstream to `PROGRESS.md` rather than starting a fresh one

- **Plan:** `plans/digest-correctness-and-gate-repair.md`, Phase 1 / Open question 6
- **Assumed:** `PROGRESS.md` can carry a fourth workstream section appended at the bottom without a
  reader mistaking the earlier three for current state.
- **Chose:** append. A fresh `PROGRESS.md` was written first and turned **25 guard tests red** at
  once: `python/tests/test_compatibility_citations_resolve.py` binds 44 anchored claims and 39
  quoted line-bindings
  plus a 30-citation floor to this document's *content*, and the document cites itself by line in
  three places, at least two of which are live and accurate. Replacing it destroys the evidence those
  assertions are made of. The appended section opens by saying so, so the next person meets the
  constraint before they meet the temptation.
- **Alternatives:** (a) a fresh `PROGRESS.md` with the old one moved to `progress/archive/` — clean
  to read, but every anchored claim would need re-pointing at a path that is no longer the one the
  guard scans, and the self-citations would have to be recomputed by hand. (b) Relax the guard to
  span both files — widens the blast radius of the mechanism that has caught four real drifts this
  workstream alone, to buy tidiness. (c) Lower the citation floor — removes the ratchet's whole point.
- **Blast radius if wrong:** low and slow. The file grows monotonically (2123 → ~2310 lines this
  phase) and eventually someone reads a stale workstream as current. It costs a confused reader, not
  a bad publish. The failure mode of the alternative is a guard that no longer guards.
- **Owner / re-open trigger:** the next workstream after this one. If a fifth section is needed, that
  is the point to solve it properly rather than append a fourth time — likely by teaching the guard
  to scan a directory rather than a file, so archiving stops costing 25 assertions.
- **Status:** CONFIRMED (2026-10-29, Opus). The fifth-section trigger fired six times (10 workstreams, ~5,200 lines) with no harm: the guard held across 103 commits, and each section opens with its plan, issue and anchor commit. New trigger: the first time a stale workstream is read as current state on a resumed run.

## Refusing duck-typed integers (`numpy.int64`, `gmpy2.mpz`) in the Python digest slots

- **Plan:** `plans/digest-correctness-and-gate-repair.md`, Phase 2 (found by verification, not planned)
- **Assumed:** no caller passes a non-`int` integer type — one implementing `__index__` without
  subclassing `int` — to `record_digest_v2`, `record_digest_v3` or `verify_chain_head_attestation`.
- **Chose:** `isinstance(value, int)` in the shared `_uint_slot`, which refuses `numpy.int64` and
  `gmpy2.mpz` where they previously produced a digest. This is the rule `record_digest_v3` has
  enforced since it was written; the alternative would have made v2 and the attestation verifier
  *more* permissive than v3, which is a new asymmetry in a phase about closing them.
- **Alternatives:** accept anything with `__index__` (excluding `bool` explicitly, since
  `True.__index__()` is `1`). Strictly more permissive and restores the pre-phase behaviour for
  numeric-stack callers — but it would then need applying to v3 too, widening a validator that has
  been narrow and uncontested for its whole life, to serve a caller nobody has reported.
- **Blast radius if wrong:** a caller doing `record_digest_v2(sealed_at=np.int64(...))` gets a
  `TypeError` where they previously got a correct digest. Loud, at the first record, with a message
  naming the type — not a silent wrong answer. `enum.IntEnum` and ordinary `int` subclasses are
  unaffected. Protobuf `uint64`/`uint32` fields return `type(v) is int` under both the `upb` and
  pure-Python implementations, verified end-to-end, so the SDK's own decode path is clear.
- **Owner / re-open trigger:** the first report of a `TypeError` from a numeric-stack caller. The
  fix is one `hasattr(value, "__index__")` in `_uint_slot`, applied to all three framings at once.
- **Status:** CONFIRMED (2026-10-29, Opus). No caller in seam-adapters, seam-mcp or seam-aegis reaches these digest slots, and seam-adapters refuses numpy scalars the same way.

## `toJSON` is not honoured by `jcsCanonicalize`

- **Plan:** `plans/digest-correctness-and-gate-repair.md`, Phase 3
- **Assumed:** no caller relies on `toJSON()` being called during canonicalization. An object
  carrying one raises today (the walk reaches the function value and refuses it), and this phase's
  plain-object guard does not change that — it was checked, not inherited by accident.
- **Chose:** keep refusing. `JSON.stringify` would call `toJSON`, so this is a deliberate divergence
  from the function JCS is usually explained in terms of. The reason is that honouring it makes the
  canonical bytes depend on a method the digest cannot see: a `toJSON` that changed between releases
  would silently change a signed digest, in TypeScript only, since Python has no equivalent hook.
- **Alternatives:** call `toJSON()` before the type test, matching `JSON.stringify`. Friendlier for
  callers with domain objects, and the natural expectation for anyone who has used `stringify`. It
  loses the cross-language property that both SDKs agree on which inputs have a digest at all — the
  property §9 and §10 of `COMPATIBILITY.md` exist to defend — so it was not taken to be convenient.
- **Blast radius if wrong:** a caller with `toJSON` on a request object gets a `TypeError` instead of
  a digest. Loud and at the first call, not a silent wrong answer. They convert explicitly at the
  boundary, which is the same fix the `Date` case asks for.
- **Owner / re-open trigger:** the first report of a caller whose request objects carry `toJSON`. If
  it is taken up, it must be taken up in Python too — as an explicit protocol, not a JS-only hook —
  or the divergence it creates is worse than the inconvenience it removes.
- **Status:** CONFIRMED (2026-10-29, Opus). The only in-SDK caller is `ts/src/client.ts`. No consumer reaches `jcsCanonicalize` with a `toJSON` value, and refusing keeps the two languages agreeing.

## `engines.node` is `>=20` because that is what CI verifies, not because 20 is the true floor

- **Plan:** `plans/digest-correctness-and-gate-repair.md`, Phase 3
- **Assumed:** Node 20 is the oldest runtime this SDK should claim. It is the version all four
  workflow jobs pin, so it is the oldest one anything has actually been proven on.
- **Chose:** `">=20"`, with `python/tests/test_node_engines_floor.py` binding it to the CI pins so
  the two cannot drift apart. The real floor is probably lower — nothing in `ts/src/` obviously needs
  20 — but "probably lower" is not a number to publish in a manifest consumers install against.
- **Alternatives:** derive the true floor by testing on 18 and 16 in CI. That is the correct answer
  and it costs two more CI legs on every PR, for a runtime nobody has asked for. Declaring `>=18`
  without a leg to prove it would be exactly the unverified-number defect this test exists to stop.
- **Blast radius if wrong:** a consumer on Node 18 gets an `npm` engine warning (or an error under
  `engine-strict`) for a runtime that might have worked. Visible at install time, not at verify time,
  which is the direction that matters here.
- **Owner / re-open trigger:** the first consumer who needs Node 18. The fix is a CI leg on 18 and
  then lowering the floor — in that order, never the reverse.
- **Status:** CONFIRMED (2026-10-29, Opus). `ts/package.json` matches the four CI Node pins in `ci.yml` and `publish.yml`. The Node 18 trigger is moot (end-of-life).

## Java and Kotlin implement the `exp` rule but do not yet read the shared vector

- **Plan:** `plans/digest-correctness-and-gate-repair.md`, Phase 3
- **Assumed:** `SeamCrypto.java` and `SeamCrypto.kt` genuinely implement the normative `exp` rule.
  This is read from the source (`instanceof Number` + `longValue()`; `as? Number` + `toLong()`) and
  is the reason Go's rule was adopted as the 3-of-5 majority — but it is **read, not measured.**
- **Chose:** ship the vector with Go, Python and TypeScript consumers, and leave Java and Kotlin as
  follow-up. This workstation has no JDK, so a consumer written for them could not be executed before
  being committed. CI does run `./gradlew test`, so it would have been verified there — but writing
  an unrunnable test and letting CI be its first execution is how a vacuous test lands, and this run
  has already spent four verification rounds on exactly that failure mode.
- **Alternatives:** write both consumers blind and let CI adjudicate. Faster, and probably fine —
  they are short JSON-reading tests against implementations already believed correct. Rejected
  because "probably fine, CI will tell us" is the reasoning that produced the placeholder-AID test in
  Phase 2, which passed while asserting nothing.
- **Blast radius if wrong:** if Java or Kotlin in fact diverges, the vector says three languages agree
  and implies five. The claim is scoped in the vector's own header and in `COMPATIBILITY.md` §10 to
  the three that read it, so the document does not overstate what is checked.
- **Owner / re-open trigger:** the next session with a JDK available, or the next change to either
  file's `exp` handling. The work is ~40 lines per language, mirroring
  `go/crypto/tct_exp_vector_test.go`.
- **Status:** UNCONFIRMED (deferred 2026-10-29, Opus). The "next session with a JDK" trigger is moot: JDK 17 is available, and CI runs both JVM legs on JDK 17. The test is still unwritten, and nothing shows a divergence. `SeamCrypto.java`/`.kt` still implement the rule the entry describes. The remaining trigger: the next change to either file's `exp` handling.

## `contract/rpc-manifest.txt` covers one package, and Phase 5 shipped a tripwire rather than extending it

- **Assumed:** `seam.event.v1` declares zero services today. This is **measured**, not assumed —
  `python/seam_sdk/_gen/seam/event/v1/seam_event_pb2_grpc.py` is a 159-byte scaffold with no service
  block, and a test asserts it against the real committed stub rather than the fixture's copy.
- **Chose:** refuse a non-empty event verb surface with exit 7 (structural precondition), instead of
  extending `contract/rpc-manifest.txt` to a second package. The manifest's entries are bare
  `Service/Method` names with no package qualifier, so covering two packages needs a format decision:
  package-qualify every line in one file, or add a second file. Both are defensible and the choice
  changes `--write-manifest`, `manifest_rpcs`, and every existing line.
- **Alternatives:** pick a format now and extend the manifest. Rejected because the manifest would
  have zero event entries, so the format would be chosen against an empty set and discovered wrong by
  the first real verb — and because a tripwire converts "a verb arrived unnoticed" from silent to
  loud, which is the whole failure mode, without committing to a shape.
- **Blast radius if wrong:** if a verb lands on `seam.event.v1`, CI goes red with exit 7 and a message
  naming the verb and the decision to make. That is the intended behaviour, not a defect — but it
  *will* block the branch that lands it until the format decision is made, so whoever lands the first
  event RPC pays for this deferral in the same PR.
- **Owner / re-open trigger:** the first `seam.event.v1` service. The gate's own message states the
  decision and the two candidate shapes.
- **Status:** CONFIRMED (2026-10-29, Opus). `STREAM=1 EVENTS=1 ./scripts/check-contract.sh` exits 0, and `seam.event.v1` still declares no services. The exit-7 tripwire is the trigger.

## 0.7.39–0.7.43 stays installable now that the harder-failing band has been deleted
- **Plan:** none — arose from executing [#43](https://github.com/zer07labs/seam-sdk/issues/43) on 2026-09-05
- **Assumed:** that deleting 0.7.13–0.7.19 does not, by itself, change the right disposition for
  0.7.39–0.7.43 — the two bands are being judged on their own defects rather than on parity.
- **Chose:** delete only what #43 named, and leave 0.7.39–0.7.43 installable. #43's scope is the
  0.7.7 release and the 0.7.13–0.7.19 window; the third band was never in it, and widening a
  destructive action beyond its authorization because the neighbouring case moved is precisely the
  reasoning that should require a fresh decision rather than inherit one.
- **What actually changed:** `DECISIONS.md`'s recorded disposition for 0.7.39–0.7.43 rested on four
  arguments, and the deletion **removed one of them outright** — "the precedent already covers
  worse" is now false, because the worse band is gone and the asymmetry it appealed to is inverted.
  The other three still stand on their own: the defect is conditional (it bites only where
  something else caps `protobuf` below 7.36.0), it is self-detecting at first import via protobuf's
  own runtime-version check, and a consumer who resolved `protobuf` freely is working today. So the
  conclusion survives its lost premise — but it is now a three-legged argument that used to have
  four, and nobody has re-weighed it since the leg came off.
- **Alternatives:** (a) delete 0.7.39–0.7.43 too, restoring parity — rejected as unauthorized and,
  more importantly, as the one action that would break something that currently works, which none
  of the 0.7.13–0.7.19 deletions did; (b) declare the question settled by the deletion — rejected,
  since that would let a destructive action silently re-decide an adjacent case it was never scoped
  to touch.
- **Blast radius if wrong:** low and asymmetric. If the band should have gone too, the cost is that
  an installable-but-conditionally-broken wheel stays reachable, mitigated by an advisory in three
  documents. If it should NOT go and someone deletes it for parity, the cost is a hard resolution
  failure for consumers who are working fine today — irreversible per registry.
- **Owner / re-open trigger:** whoever next touches the advisory, or the first consumer report of a
  `VersionError` from 0.7.39–0.7.43. Re-open immediately if anyone proposes deleting the band *for
  consistency with #43* — that is the specific reasoning this entry exists to interrupt.
- **Status:** CONFIRMED (2026-10-29, owner, after Fable analysis). The band stays installable: consumers are 55 minors past it, partner never held it, and no lockfile mentions it. The trigger is the same as the sibling entry above (a consumer newly arrived on the band). Quarantine is reversible; deletion via `yank.yml` is not.


## The blind-spot citation must fit on one line

- **Plan:** `plans/registry-drift-check.md` (Phase 1)
- **Assumed:** the `publish.yml` blind-spot paragraph will never need its citation to wrap onto a
  second comment line.
- **Chose:** `_pointer_window` in `scripts/test_release_notice_gate.py` returns the promise LINE
  only. Three earlier drafts drew a wider boundary and each was defeated by a decoy placed inside
  it; the last used `endswith((".", "!", "?"))` to decide whether a sentence was finished, which
  made the guard's verdict depend on the promise line's final character. Deleting the heuristic
  removes the whole defeat class rather than the latest instance of it.
- **Alternatives:** (a) widen the terminal-punctuation set — rejected, it is the same argument one
  round later and still platform- and prose-sensitive; (b) allow an explicit continuation marker
  (a trailing `\`) — rejected as inventing syntax for a comment; (c) drop the guard and keep only
  the comment fix — rejected, it is the pointer rotting unnoticed that #100 is about.
- **Blast radius if wrong:** low and immediate, but the message was wrong about itself. The suite
  goes red on the PR that writes a wrapping citation — that part holds. The message did **not** say
  to join it onto the promise line; it said to name the issue "in that sentence", while the guard's
  unit is the **line**. An author whose citation is in the promise sentence but wrapped onto line 2
  would read that and conclude they had complied, and the natural fix for a confused author is to
  widen `_pointer_window` back to the sentence — which is defeat #3, re-run. Corrected 2026-09-06.
- **Owner / re-open trigger:** whoever next rewrites that paragraph. Re-open if the citation
  genuinely cannot fit — at which point the answer is to shorten the prose, not to widen the guard.
- **Status:** CONFIRMED (2026-09-06) on the window, with the failure message corrected in the same
  pass (`scripts/test_release_notice_gate.py:414-421`). Two properties settle the one-line rule and
  neither is about convenience. It is **fail-safe in one direction only**: narrowing the window can
  produce more "no pointer found" verdicts, never fewer, and there is no input where it green-lights
  a missing citation — the right shape for a guard whose entire failure history is under-reporting.
  And the boundary is **not editable from the file under test**: the paragraph boundary was (defeat
  #3), the sentence boundary was (defeat #4, punctuation), but a line is a property of the text the
  guard receives, not one a prose author can renegotiate.

  One factual correction to this entry's own premise: the wrap it says nobody has needed has
  already happened. `.github/workflows/publish.yml:769` carries the promise and the issue pointer at
  100 characters, and `.github/workflows/publish.yml:770` carries the *workflow* pointer — outside
  the window, invisible to the guard. The guard passes today only because a second, redundant
  pointer shares the promise line, which means the `_WORKFLOW_POINTER` arm is currently exercised by
  fixtures alone. Not a defect (the issue pointer is valid, and `zer07labs/seam-sdk#100` is open),
  but if #100 closes and the citation is re-pointed at the workflow alone, that line must absorb a
  36-character path. Nothing enforces YAML line length here, so "shorten the prose" stays available.


## The offline positive control is "the response mentions seam-sdk at all"

- **Plan:** `plans/registry-drift-check.md` (Phase 3, acceptance criteria 2 and 9)
- **Assumed:** a `--packages-json` file containing no `seam-sdk` row at any version is always a
  broken instrument, never a true report that the registry has nothing.
- **Chose:** `assert_offline_instrument_healthy()` refuses (exit 2) unless the injected response
  carries at least one `seam-sdk` row at some version. The plan's criteria required this without
  saying so: criterion 9 makes an empty list exit 2, criterion 2 makes "the response lacks it"
  exit 1, and those are only compatible if non-emptiness is what proves the query ran. Offline
  there is no canary, so the response is the only evidence available.
- **Alternatives:** (a) treat an empty response as drift — rejected, it makes a broken query
  indistinguishable from a real lag, which is the named failure class #100 documents; (b) require
  the caller to pass a separate proof-of-life file — rejected as inventing an interface for a
  transitional flag Phase 4 makes optional; (c) no offline check at all, defer everything to
  Phase 4's canary — rejected, it leaves the offline path (which CI runs on every PR) with no
  positive control whatsoever.
- **Blast radius if wrong:** contained to the offline path. If a legitimate response can be empty,
  the check exits 2 and says why, which is noisy but never a wrong verdict. The live path is
  deliberately governed by the opposite rule — an empty TARGET response is trusted as drift
  because a canary answered on the same credential in the same run — so this does not constrain
  Phase 4.
- **Owner / re-open trigger:** whoever implements Phase 4. Re-open if the two rules ever need to
  become one; they are different on purpose and the reason is written at both sites.
- **Status:** CONFIRMED (2026-09-06). Two things settle it. First, `--packages-json` is provably
  not a production path: the scheduled job never passes it, and
  `scripts/test_registry_drift_gate.py` pins that the scheduled run never passes a saved response —
  a saved file cannot go stale in a way the check can see, so a workflow pointed at one would print
  OK forever about a registry it never contacted. CI exercises the offline path only as test
  fixtures, never for a verdict; one correction to this entry's own wording, which said CI "runs"
  the offline path on every PR. Second, the one case where this rule could be accused of refusing a
  true report — every `seam-sdk` version genuinely gone — is answered the *same* way by the live
  path, where no canary returns both formats and `assert_live_instrument_healthy`
  (`scripts/check_registry_drift.py:651`) also exits 2. The two rules are opposite in mechanism and
  identical in that outcome, which is a stronger defence than this entry originally gave itself.
- **Residual, fixed rather than deferred (2026-09-06):** the flag's real contract is "an UNSCOPED
  `?query=seam-sdk` dump", and nothing said so anywhere. A human capturing the check's *own*
  version-scoped response during a live incident gets refused — correctly, since for a genuinely
  absent version that response is legitimately `[]` and offline it cannot be told apart from a
  failed query — but with a message blaming the query shape, the credential or the file, never the
  actual mistake. The refusal stays. The help string, the refusal text
  (`scripts/check_registry_drift.py:514`) and the module Usage block now name the required shape.


## Five minutes is the boundary between clock skew and a broken clock

- **Plan:** `plans/registry-drift-check.md` (Phase 3 — not in the section as written)
- **Assumed:** a release attempt dated up to five minutes after `now` is NTP jitter and means
  "brand new"; more than that means the clock or the input is wrong.
- **Chose:** `CLOCK_SKEW_TOLERANCE_MINUTES = 5`, clamping inside it and `InfraError` outside.
  Found by running the script rather than reading it: a negative age is below every grace
  threshold, so an unguarded one defers silently and indefinitely — the exact skip path the phase
  forbids, created by the mechanism meant to enforce it.
- **Alternatives:** (a) refuse any negative age — rejected, a tag creator date a few seconds ahead
  of the checker would fail a scheduled run for nothing; (b) clamp every negative age to zero —
  rejected, it silently accepts a genuinely wrong clock and hides the condition; (c) compare
  against the runner's clock only — rejected, the dates come from the clone, not the runner.
- **Blast radius if wrong:** low in both directions. Too tight and a scheduled run exits 2 with a
  message naming the skew; too loose and a badly-skewed clock buys at most five extra minutes of
  silence on a check whose soft window is ninety.
- **Blast radius, corrected 2026-09-06:** asymmetric, and the too-tight direction is much larger
  than "a scheduled run". `started` comes from git objects in the clone — a committer date and an
  annotated tag's creator date — so a single bad date is a *persistent property of the repository*.
  It exits 2 on **every** run, every two hours, until a human edits or deletes the offending tag or
  commit. The cost is not one red job; it is a watcher that produces no verdict at all for an
  unbounded period, which is one step removed from the invisibility this check exists to catch.
  That does not change the disposition — see the status — but it is the sharper re-open trigger.
- **Owner / re-open trigger:** the first exit 2 naming skew on a real scheduled run. Re-open if
  Cloudsmith or GitHub tag dates turn out to be routinely ahead by more than a few seconds. Note
  the asymmetry it will land on: `started = max(landed, tag_date)` lets the *tag* creator date —
  arbitrary, author-settable metadata that feeds the clock and never the verdict — override the
  content-derived commit date the check is actually keyed on, so one absurd tag date wedges the
  check into permanent exit 2 even when `landed` is sane. If this fires, the fix is to clamp
  `tag_date` into `[landed, now + tolerance]` with a `::warning::` and continue on `landed`, so a
  bad tag degrades the clock instead of disabling the watcher. It is **not** to raise the
  tolerance, and it is **not** the clamp-everything alternative this entry already rejected.
- **Status:** CONFIRMED (2026-09-06). Five minutes holds in both directions.
  `CLOCK_SKEW_TOLERANCE_MINUTES` (`scripts/check_registry_drift.py:119`) is not too tight: the only
  sub-five-minute source of future-dating in the real pipeline is inter-runner NTP delta, which is
  milliseconds-to-seconds on GitHub-hosted runners — three orders of magnitude of headroom — and
  both dates are written by runners on the same NTP discipline as the checker. It is not too loose:
  a `started` up to five minutes ahead clamps to age 0, buying at most five extra minutes on a
  ninety-minute soft window. And exit 2 is the only defensible response to a future-dated release.
  Tag dates are author-controllable in principle (`git tag -a` takes the tagger's clock;
  `GIT_COMMITTER_DATE` overrides both), so enumerate what a hostile or broken future date can
  force: under exit 1 it forces a permanent false DRIFT and an auto-filed issue per version, until
  the check is muted; under a clamp it forces permanent silence, renewable every ninety minutes —
  exactly the outcome this file exists to prevent. Exit 2 is the only option that neither lies nor
  goes quiet.


## The three canary versions are actually published

- **Plan:** `plans/registry-drift-check.md` (Phase 4)
- **Assumed:** `0.7.50`, `0.7.65` and `0.7.75` are each served by the registry in both the `python`
  and `npm` formats. (Recorded first as `0.7.50`/`0.7.60`/`0.7.65`; the roster moved during Phase 4
  and this entry did not follow it until Phase 6 noticed. The constant in
  `scripts/check_registry_drift.py` is the authority, not this line.)
- **Chose:** ship them as `CANARY_VERSIONS` unconfirmed, with the uncertainty written into the
  constant, the plan and this file. The plan requires one `curl` with the real credential before
  merge; this session had neither the credential nor authorisation to query a registry, and
  guessing quietly would have been worse than shipping a labelled gap.
- **Alternatives:** (a) block Phase 4 until the confirmation happens — rejected, everything else in
  the phase is verifiable now and the roster is one constant to edit; (b) pick versions with a
  weaker rule (any tag) — rejected, `publish.yml:748-749` records three tagged-but-refused versions,
  so a tag is not evidence of publication and that is the whole selection rule; (c) probe without a
  version filter as the instrument check — rejected in the plan, because it exercises a different
  query than the target and so cannot prove the `version:` qualifier works.
- **Blast radius if wrong:** contained and loud. Every scheduled run exits 2 naming all three
  candidates tried and both possible causes. It never produces a wrong verdict; it produces no
  verdict, visibly. The cost is that the check is not actually watching anything until the roster
  is corrected — which is a real cost, just not a silent one.
- **Owner / re-open trigger:** the first scheduled run that exits 2 naming the canaries. The prior
  on that is now much lower than when this entry was written.
- **Status:** CONFIRMED (2026-09-06, from recorded evidence — no live query made), and the roster
  CHANGED in the same pass to `("0.7.71", "0.7.50", "0.7.65", "0.7.75")`
  (`scripts/check_registry_drift.py:185`). Publication is proven for all four by their publish
  runs' `registry-smoke` job, which `.github/workflows/publish.yml:795-799` calls "the ONLY job
  whose success proves the release landed: it installs the published artifact back OUT of Cloudsmith
  and runs the conformance vectors against it." Green for 0.7.50 (run 32933376474), 0.7.65
  (33267190153), 0.7.75 (33986357361) and 0.7.71 (33479578480).

  0.7.71 was added, and put **first**, because it is the only version in this repo's history
  observed through the canary's *own* endpoint, query shape and credential: yank run 33969742508
  (2026-09-05, `dry_run=true`) printed `python seam-sdk 0.7.71` twice and
  `npm @zer07labs/seam-sdk 0.7.71`, then deleted nothing. That is `assert_live_instrument_healthy`
  passing for real. Every other candidate rests on `dl.cloudsmith.io` / `npm.cloudsmith.io` — a
  different surface from the list API the canary queries. Order is free and load-bearing: the loop
  returns on the first healthy candidate, so first place is the entry the normal path exercises.

  What is still inferred rather than observed is only "and nobody has deleted them since". Against
  that: `yank.yml` has 27 runs and the only versions ever deleted are 0.7.7 and 0.7.13–0.7.19 — the
  exact scope of issue #43, closed sixteen minutes after the final run, and corroborated
  independently by `CHANGELOG.md:1233-1234` in the repo's own words.
- **Correction to this entry's stated rationale (2026-09-06):** the code comment justified the age
  spread as a hedge against a *retention* sweep aging all entries out at once. No retention sweep
  has ever run here, and the real yank predicate is "named in an advisory as unconditionally
  broken", not "old" — `CHANGELOG.md:1280` records that 0.7.39–0.7.43 was deliberately **not**
  deleted despite being older than every roster entry. A wrong reason in that comment is how the
  next editor re-points the roster badly, dropping a safe old version in favour of one sitting
  inside an advisory band; the comment now states the real predicate. None of the four roster
  versions appears in either advisory band.


## The `deliberately-unpublished` label exists in the repository

- **Plan:** `plans/registry-drift-check.md` (Phase 6)
- **Assumed:** when someone follows the filed issue's instructions — close it AND label it
  `deliberately-unpublished` — that label is available to apply in `zer07labs/seam-sdk`.
- **Chose:** ship the suppression path without creating the label. Creating one is a repository
  settings change rather than a code change, it is not in this PR's diff, and this session has no
  authorisation to make writes against the repository's configuration. The issue body names the
  exact label string, so a person creating it on the spot gets it right.
- **Alternatives:** (a) have the check create the label itself on first use — rejected: it needs a
  wider grant than `issues: write`, and a reporter that can create labels can also create the one
  that silences it; (b) suppress on the closed state alone with no label — rejected in the plan,
  because closing is the ordinary "this is fixed" gesture and would suppress every recurrence;
  (c) key suppression off a curated file in the repo — rejected in the plan, at length.
- **Blast radius if wrong:** small and self-announcing. Nothing breaks: the check keeps reporting,
  which is the safe direction. The person trying to suppress hits a missing label in the GitHub UI
  and creates it — GitHub offers exactly that from the label picker — at the cost of one moment of
  confusion.
- **Owner / re-open trigger:** the first person who needs to suppress a version. Re-open if the
  label turns out to need org-level permissions this repository's maintainers do not hold.
- **Status:** SETTLED-FALSE, then CONFIRMED and RESOLVED (2026-09-06). Checked directly:
  `gh label list -R zer07labs/seam-sdk` returned exactly GitHub's nine untouched default labels, and
  `deliberately-unpublished` was **not** among them. The assumption as written was false.

  The *code* decision it justified needs no change, and the code is built for exactly this absence:
  nothing is filtered server-side by label (`gh issue list` is called with no `--label` flag and the
  labels are compared client-side), the script never passes `--label` to `gh` at all — which is the
  failure that would actually have hurt, since `gh issue create --label <nonexistent>` errors and an
  InfraError on every filing would have taken the whole reporter down — and an absent label makes
  suppression simply unreachable, so the reporter can only fail toward speaking.

  Rather than leave a provisioning fact recorded as an open judgement call, the label was created
  in this pass, coloured and described so its reader is named:
  `On a CLOSED drift issue: never publishing this version. Read by scripts/check_registry_drift.py`.
  Two reasons it was worth doing rather than deferring. There is a permission wall this entry did
  not account for: *applying* an existing label needs GitHub **triage**, but *creating* one needs
  **write** — so a triage-level collaborator following the issue's own instructions could not have
  completed them. And with no label to autocomplete against, the next person would hand-type it
  from the issue body; `Deliberately-Unpublished`, `deliberately_unpublished` or a trailing space
  all fail the exact, case-sensitive membership test. That near-miss is self-correcting within one
  cron period — an unlabelled closed issue takes the reopen branch, which re-renders the body
  carrying the exact string and reopens — but it is better not to run the loop at all. Do **not**
  "fix" the near-miss by loosening the match: that would widen the set of strings able to silence a
  reporter, inverting this file's own principle that a reporter which can silence itself is a
  larger authority than one which can only speak.


## The Cloudsmith `?query=` shape returns the rows it is asked for

- **Plan:** `plans/registry-drift-check.md` (Phase 4)
- **Assumed:** `GET /packages/zer07labs/internal/?query=seam-sdk+version:X` returns the `seam-sdk`
  rows at version X, in each published format.
- **Chose:** ship it, inherited verbatim from `.github/workflows/yank.yml`, which has used this
  query shape in production. No test in this repo executes it — `scripts/test_yank_gate.py`
  truncates before the call — so "it works in yank.yml" is the whole of the evidence.
- **Evidence, upgraded 2026-09-06:** that evidence is much stronger than it was written as. The
  call at `.github/workflows/yank.yml:69-71` runs `curl -sf` under `set -euo pipefail`
  (`.github/workflows/yank.yml:37`), so any HTTP status at or above 400 aborts the step and fails
  the run; and it sits *before* the `dry_run` early-exit, so it is unconditional. The workflow is a
  single step, and it has **27 runs, all successful, none failed**. Every one of them therefore
  executed this exact query shape against the live registry and got a 2xx that `jq` then parsed.
  That is production observation, not inference from a file. It also disposes of the credential
  question underneath it: `CLOUDSMITH_API_KEY` is a working **API key** for the `api.cloudsmith.io`
  host — see the entry below, which exists because those two credentials are not interchangeable.
- **Blast radius if wrong:** bounded by the canary, and deliberately so. If the query shape were
  wrong the canary versions would come back empty too, and an empty canary is exit 2 ("the
  instrument is broken") rather than exit 1 ("the registry lags"). The failure is loud and names
  the canaries.
- **Owner / re-open trigger:** the first scheduled run after merge, read out of the run log.
- **Status:** CONFIRMED (2026-09-06) as reworded, on production evidence — acceptance, array shape,
  both-format inclusion, and version-responsiveness are all observed in `yank.yml` run logs.

  Stronger than "27 green runs". The green runs prove the request is accepted (host, path,
  `X-Api-Key`, the `?query=` parameter and the `+version:` fragment all return 2xx — under `curl -sf`
  with `set -euo pipefail`, any status at or above 400 would abort the step) and that the body is a
  parseable JSON array of objects. Read out of the logs, a matched version comes back as
  `npm @zer07labs/seam-sdk` plus two `python seam-sdk` rows — wheel and sdist, i.e. both required
  formats in one response (runs 30716657744, 30717020127, 33969742508). Eight runs then took the
  returned `slug_perm` straight into a DELETE and got 2xx, so the rows are real, addressable
  packages. And the response tracks registry state: a query for 0.7.7 returned three rows on
  2026-08-01 and nothing on 2026-09-05, after the deletion in between.

  The qualifier is demonstrably **doing work**, which I had recorded as unprovable from this
  evidence and was wrong about. My earlier caveat was that `yank.yml` re-filters client-side too, so
  an EMPTY result cannot distinguish "server filtered" from "server ignored the filter". That holds
  for the empty results — but the **non-empty** ones discriminate. At 13:43:56 on 2026-09-05 a query
  for 0.7.71 returned rows at 0.7.71 (run 33969742508); two minutes later, queries for 0.7.13 and
  0.7.19 each returned rows at their own version (runs 33969836323, 33969859516). The registry holds
  67 `v*`-tagged versions at roughly three rows each and `page_size=50` caps any response at 50, so a
  silently-ignored qualifier would have handed every one of those runs the *same* fixed window — and
  no window can contain both the 0.7.1x group and 0.7.71 under any ordering monotone in version or
  in upload date. The response varied with the version asked for. Verified directly from the run
  logs, not taken from the analysis.
- **What is still NOT proven, and why it is safe:** that the array contains *only* those rows. The
  evidence above excludes a fixed window but not relevance ranking over a superset. It does not need
  to be excluded: `registry_formats` (`scripts/check_registry_drift.py:499`) applies the same
  three-clause filter, so a superset can never make a missing version read as present, and the one
  way over-inclusion could bite — the target pushed out of a truncated page — is exit 2 at
  `scripts/check_registry_drift.py:614`, never exit 1.
- **This entry is NOT evidence for its sibling below.** Under `curl -sf`, "qualifier honoured" and
  "qualifier silently ignored" both return 2xx, so 27 green runs are consistent with either. The
  sibling was settled by a code change instead — see its own status.
- **Note on durability:** the run IDs above are cited deliberately, because GitHub retains run logs
  for a limited window and all 27 runs are from 2026-08-01 and 2026-09-05. If the logs expire, the
  argument survives in the IDs and in this paragraph; it cannot be re-derived from the workflow file
  alone.


## Cloudsmith ERRORS on an unrecognised `version:` qualifier rather than ignoring it

- **Plan:** `plans/registry-drift-check.md` (Phase 4)
- **Assumed:** if `version:` were not a supported qualifier, the registry would reject the query
  rather than silently drop it and return every `seam-sdk` row at every version.
- **Chose:** ship it, with a structural backstop rather than a test. This is the assumption that
  matters more than its sibling above, because it is the one that could produce a false **exit 1**
  rather than a false exit 2: a silently-ignored qualifier returns rows for the wrong versions, and
  a target that looks absent among them would be reported as drift that is not real. That is the
  direction this whole check must never fail in.
- **Alternatives:** verifying it live — impossible in this session, which has neither the
  credential nor authorisation to query a registry.
- **Blast radius if wrong:** one wrongly-filed issue, self-correcting on the next run once the
  query is fixed. Phase 4's truncation check exists for exactly this: a response at exactly the
  page limit is reported as possibly-a-window rather than read as the whole set.
- **Owner / re-open trigger:** the first scheduled run after merge. If it files a drift issue for a
  version the registry demonstrably serves, this is the assumption that broke.
- **Status:** CHANGED — the code now checks this at runtime, so it is no longer an assumption
  (2026-09-06). `fetch_registry` gained a server-side positive control
  (`scripts/check_registry_drift.py:637`): if a response carries `seam-sdk` rows but **none** at the
  version asked for, it raises `InfraError` naming the versions that did come back. "Rows came back,
  none at the version I asked for" is a statement about the server that no client-side filter can
  restate — and it costs zero extra requests, firing on the first canary query before the target is
  ever fetched.

  Why a code change rather than a confirm: this entry's stated mechanism is **unreachable**, and its
  real risk lay somewhere else. `registry_formats` (`scripts/check_registry_drift.py:499`)
  re-applies `.version == version` client-side, so rows for the wrong versions are inert — they
  cannot make a published target look absent. Only a **truncated** response can do that. With
  `page_size=50` honoured, truncation is already caught: three registry rows per release across 67
  `v*` tags puts the unfiltered set near 200, so an unqualified query returns exactly the page size
  and the guard at `scripts/check_registry_drift.py:614` refuses with exit 2. The residual exposure
  was a server-side page cap **below** 50, at which point that equality is permanently blind, a
  canary inside the window certifies the instrument, and a target outside it exits 1 for a published
  version. The new control fires under every configuration of that: any page size, any sort order,
  any row count.

  The canary could not have covered this, and it is worth recording why: it judges health through
  `registry_formats`, so the certificate would have been earned by the very client-side filter that
  masks the server-side failure. The roster is also spread old-to-recent and returns on first match,
  so the oldest entry certifies exactly the ascending window that excludes the newest target.
- **Blast radius, corrected 2026-09-06:** this entry claimed "Phase 4's truncation check exists for
  exactly this". It covers only the page-size-honoured half. It also said the first symptom would be
  a wrongly-filed drift issue; on the row arithmetic above the overwhelmingly likely first symptom
  is an unexplained exit 2 at exactly 50 rows. And "self-correcting on the next run" overstates it —
  a clean run only emits a `::notice::`, so a person must close the issue.


## `api.cloudsmith.io` and `dl.cloudsmith.io` take DIFFERENT credentials

- **Plan:** `plans/registry-drift-check.md` (Phase 4)
- **Assumed:** the token this check sends is the kind of token the host it sends it to accepts.
- **Chose:** `X-Api-Key` against `api.cloudsmith.io`, matching `.github/workflows/yank.yml:69-71`
  rather than the `registry-smoke` step in `publish.yml`, which reads a *different* host. This
  looks like a detail and is not: Cloudsmith has two credential types and they are not
  interchangeable. An **entitlement token** authenticates basic-auth reads of the download host
  `dl.cloudsmith.io` and is scoped to a subset of packages; an **API key** authenticates
  `X-Api-Key` calls to the management API `api.cloudsmith.io`. This was established the hard way
  during this run: a token supplied for verification returned 200 from `dl` and **401 from `api`**,
  and its entitlement covered 3,285 packages of which none matched `seam-sdk` at all.
- **Why it is recorded rather than merely fixed:** an entitlement token pointed at `api` fails
  *closed and loudly* (401 → exit 2), which is the safe direction. But the reverse mistake — reading
  a *narrower* entitlement's package list and concluding a version is absent — would produce a false
  **exit 1**, a drift report for a version the registry serves perfectly well. The check must never
  fail in that direction, so the host/credential pairing is load-bearing, not incidental.
- **Alternatives:** (a) probe `dl.cloudsmith.io/basic/.../simple/` like `registry-smoke` does —
  rejected: the simple index is per-format and entitlement-scoped, so an absence there is
  ambiguous between "not published" and "not in this entitlement", which is exactly the ambiguity
  this check exists to remove; (b) accept either credential and pick the host from its shape —
  rejected as guessing at a third party's token format.
- **Blast radius if wrong:** contained. A wrong-type credential 401s, the canary roster comes back
  empty, and the run exits 2 naming the instrument. No verdict is produced.
- **Owner / re-open trigger:** whoever rotates the Cloudsmith secrets. Re-open if
  `CLOUDSMITH_API_KEY` is ever repointed at an entitlement token — the drift check and
  `.github/workflows/yank.yml` would both start 401ing, and yank's 27-for-27 record is the canary
  for that.
- **Status:** CONFIRMED (2026-09-06) for the half that matters — that the two hosts take different
  credentials, and that `CLOUDSMITH_API_KEY` is an API key accepted by `api.cloudsmith.io`, is
  observed, not assumed. What stays UNCONFIRMED is whether that key's *own* scope covers every
  `seam-sdk` row the check will ask about; yank's successful queries are evidence it does.

## `SeamRpcError` carries trailing metadata as normalized pairs, not the grpc object

*Plan: none — driven by seam-sdk#119, filed by `seam-adapters`. Recorded 2026-09-07.*

- **Assumed:** a consumer that wants `google.rpc.Status` details wants the bytes, not a decoded
  object, and wants them on the typed error rather than at the end of a `__cause__` walk.
- **Chose:** store `tuple[tuple[str, str | bytes], ...] | None`, normalized at construction from
  whatever the raw error's accessor returns. `None` is reserved for "never observed" and is
  deliberately distinct from `()`.
- **Alternatives:** (a) store the `grpc.aio.Metadata` / `_Metadatum` object as handed over — rejected
  because `__reduce__` would then carry a grpc internal, making unpickling depend on that class
  living at the same import path in the receiving interpreter; it pickles on grpcio 1.83 but the
  declared floor is `grpcio>=1.64` and nothing promises it there, so the property would be true by
  observation. (b) decode to `google.rpc.Status` here — rejected outright: this module may import the
  standard library and `grpc` and nothing else, and `seam-adapters` loads the single file with no SDK
  install. (c) document the `__cause__` guarantee and stop there — the issue offered this and called
  it nearly free; it was done as well, but alone it leaves every consumer walking a chain and
  distinguishing "the chain did not reach the wire" from "the wire carried nothing" by hand.
- **Blast radius if wrong:** this is a **public API addition on a published SDK**. Additive today —
  the third parameter defaults, older pickles load, `except grpc.RpcError` is untouched — but once
  consumers read `trailing_metadata()`, removing or reshaping it breaks them. The shape is the
  commitment, not the feature.
- **Owner / re-open trigger:** if a consumer asks for the *decoded* `google.rpc.Status` rather than
  the raw pairs, that is a new decision and belongs in a module that may import `grpc_status` — not a
  widening of this one. Revisit if `seam-adapters` reports the pairs are insufficient in practice.
- **Status:** CONFIRMED (2026-10-29, owner, after Fable analysis). The trigger fired: seam-adapters consumes exactly the pairs shape (`transport_grpc.py` `_wire_trailers`/`_seam_error_info`), including the `None`/`()` distinction, and the SDK's own `reason`/`macp_code`/`retry_after` accessors are built on it.

## `DECISIONS.md`'s new entry placement is by topical adjacency, not strict chronology

- **Plan:** `plans/verify-anchor-tenant.md`
- **Assumed:** that `DECISIONS.md` has a single settled insertion convention (either strict
  reverse-chronological at the top, or append-only at the bottom) that this plan's Phase 3 should
  follow for its new 2026-10-05 entry.
- **Chose:** neither, because the file itself doesn't have one — `grep -n "^## 2026-"` shows dates
  out of order throughout (e.g. `2026-09-30` appears both before AND after `2026-10-04`'s entry;
  six `2026-09-04` entries in a row are internally ordered by session, not merged into date order
  with older material). Placed the new entry immediately after the 2026-10-04 entry it follows up
  on and cross-references, keeping topically-related content adjacent for a reader — which the
  plan's own Approach section already named as the goal ("a reader ... should be able to tell why
  ... without re-deriving it").
- **Alternatives:** (a) insert at the very top of the file (mirroring the newest-looking cluster
  near the header) — rejected: that cluster's dates (2026-09-13 etc.) are actually *older* than
  2026-10-04's entry further down, so "top = newest" isn't this file's real rule either, and topic
  adjacency serves the reader better than a chronological position the file doesn't consistently
  keep anyway. (b) append at the absolute end of the file — rejected: would separate the new entry
  from the entry it amends and cross-references, forcing a reader to jump the whole file's length.
- **Blast radius if wrong:** purely cosmetic/organizational — no code or test depends on this
  entry's position in the file. **Corrected on reconcile:** the claim that a future pass "would
  only need to move this entry, not rewrite it" was false — the entry's own prose carries three
  positional references to its neighbors ("the deferral above", "following up directly on the
  entry immediately above", "amended in place (above, ...)"), so relocating it means rewriting
  it. Likewise "no citation depends on position" was too broad: the entry line-cites
  `DECISIONS.md:1220-1221`, `DECISIONS.md:1551`, and `DECISIONS.md:1952` — and `1551` is itself
  the record of an anchor that already broke once when an earlier insertion moved it.
- **Owner / re-open trigger:** resolved by `/reconcile` on 2026-10-05 — see `DECISIONS.md`'s
  matching entry for the full analysis. The convention is now narrower than bare "topical
  adjacency": default append at true EOF; in-place insertion after an existing entry is the one
  exception, allowed only when that entry sits below `DECISIONS.md:1980` (the separator between
  the frozen, truly-reverse-chronological older block and the append-growing newer one). Whoever
  next touches `DECISIONS.md` structurally should keep following that narrower rule rather than
  the originally-recorded, more permissive one.
- **Status:** CONFIRMED (2026-10-05). Placement unchanged — it already satisfied the narrower
  rule above. Decided by Opus per `/reconcile`'s Autonomy ladder (low blast radius, auto-settled,
  not escalated); full reasoning logged in `DECISIONS.md`'s 2026-10-05 reconcile entry.

## Offline runs check partner only when given a partner dump
- **Plan:** plans/partner-registry-drift.md
- **Assumed:** offline mode (`--packages-json`) is a local and test tool; the scheduled workflow never uses it, and a test pins that.
- **Chose:** without `--partner-packages-json`, an offline run does not check partner and says so on two lines. The clean line never claims partner. This keeps 200+ existing offline tests meaningful without each one needing a partner fixture.
- **Alternatives:** require both dumps offline. That is stricter, but it rewrites every offline test for no gain on the scheduled path.
- **Blast radius if wrong:** low. A local run could be read as covering partner when it says it doesn't. Making the flag required is a one-line change.
- **Status:** CONFIRMED (2026-10-18). Decided by Opus (`/reconcile`, low blast radius); see `DECISIONS.md`, 2026-10-18 entry.

## A partner fault never hides an internal finding
- **Plan:** plans/partner-registry-drift.md
- **Assumed:** partner is promoted from internal, so internal's state is the bigger finding.
- **Chose:** internal is answered first and partner faults are captured.
  - Internal drift with a partner fault: exit 1, with the fault printed beside it.
  - Internal in grace with a partner fault: exit 2.
  - Internal clean with a partner fault: exit 2.
  - Internal drift suppressed, with a partner fault: exit 2.
- **Alternatives:** any fault means exit 2, which the original plan had. That lets a revoked partner scope mute a real internal drift.
- **Blast radius if wrong:** low. The exit-code mapping sits in one block of `main()`.
- **Status:** CONFIRMED (2026-10-18). Decided by Opus (`/reconcile`, low blast radius); see `DECISIONS.md`, 2026-10-18 entry.

## One credential reads both registries
- **Plan:** plans/partner-registry-drift.md
- **Assumed:** `CLOUDSMITH_API_KEY` reads `zer07labs/partner`. Observed 2026-10-12: HTTP 200 with rows for every canary and for 0.45.0.
- **Chose:** no new secret. The workflow's existing resolution serves both registries.
- **Found, out of scope, and CORRECTED 2026-10-12:** this entry first said `CARGO_REGISTRIES_ZER07LABS_TOKEN`, the workflow's fallback, was dead (401 on both repositories). That was measured with **Doppler's** copy (`shared-ci/prd`), and it was wrong about the GitHub org secret the workflows use: that secret published `seam-verify v0.3.0` on 2026-10-09 (run 37966348242). The GitHub fallback is live. Only Doppler's copy was stale (#251). It was refreshed on 2026-10-12 at 20:58Z and verified read-only: HTTP 200 on internal, partner and the cargo index. Lesson: a Doppler copy is not evidence about a GitHub secret.
- **Blast radius if wrong:** if the key lost partner read, every scheduled run would exit 2 naming partner. That is loud, never silent.
- **Status:** CONFIRMED (2026-10-18). Decided by Opus (`/reconcile`, low blast radius); see `DECISIONS.md`, 2026-10-18 entry.

## When both registries are short, one issue is filed: the internal one
- **Plan:** plans/partner-registry-drift.md
- **Assumed:** a version missing from internal is necessarily missing from partner, because promotion copies from internal. So internal is the root cause.
- **Chose:**
  - One internal issue, whose table records partner's observed state.
  - A partner issue only when internal is complete.
  - A partner-lag run notes that an open internal issue for the same version can be closed.
  - Partner issues have their own title and their own suppression scope.
- **Alternatives:** file both issues. That gives two reports of one fault, and suppressing one would be confused with suppressing the other.
- **Blast radius if wrong:** low. Once internal is fixed, the next run files the partner issue if partner is still short.
- **Status:** CONFIRMED (2026-10-18). Decided by Opus (`/reconcile`, low blast radius); see `DECISIONS.md`, 2026-10-18 entry.

## Partner is judged on main's declared version only
- **Plan:** plans/partner-registry-drift.md
- **Assumed:** this coverage is enough, the same as internal's: the check asks about the version `main` declares now and nothing older.
- **Chose:** to keep that scope and state its limits:
  - While the declared version is a suppressed internal drift (0.45.1 under #250 today), partner's copy of the last published release (0.45.0) is not checked.
  - A promotion that fails once on a version `main` replaces within the 6-hour hard window is never filed.
  - A promotion failure that keeps happening is still caught on the next version that stays on `main`.
- **Alternatives:** check partner against the newest version on internal, or against every version of at least 0.7.47. That would be a different question from "is main's version installable", with its own grace and suppression rules. Worth a follow-up if partners report gaps.
- **Blast radius if wrong:** a one-off missed promotion of a short-lived version goes unreported. Partners install the newest release, which is still checked once it settles on `main`.
- **Status:** CHANGED (2026-10-12, seam-sdk#253, plans/partner-newest-release.md). The first limit is closed: partner is now also judged on internal's newest complete release, so a suppressed declared drift no longer hides it. The second limit stands; see "Newest only, not every version" below.
  - **Corrected example.** This entry first cited 0.40.0 → 0.40.1 and 0.43.2 → 0.43.3 as short-lived versions whose promotion could go unfiled. That was wrong. 0.40.0, 0.41.0, 0.42.0, 0.43.0 and 0.43.2 never reached `internal` at all: they were internal publish refusals, not promotion failures, so no partner check could see them. That was observed live on 2026-10-12, when the internal listing carried none of them.

## Internal's `sort=-version` ordering is checked, never trusted
- **Plan:** plans/partner-newest-release.md (D1)
- **Assumed:** Cloudsmith's `sort=-version` orders numerically, newest first. Observed live on 2026-10-12 over 231 internal rows in 3 pages; `sort=version` reverses it. A wrong VALUE is refused (`sort=-bogus` → HTTP 400), but a wrong NAME is silently ignored (`ordering=…` falls back to `-date`).
- **Chose:**
  - `NEWEST_QUERY` is a constant, pinned word for word by a test.
  - The client re-checks that plain versions are non-increasing across every row, refuses the lowest version on a full page (it may be cut), and requires the answer to be at least the proving canary and a served declared version.
  - Any failure exits 2.
- **Alternatives:** trust the sort, which a silently ignored parameter would turn into a confident wrong answer; or page through every row, which costs more GETs for no extra answer.
- **Blast radius if wrong:** exit 2 (a loud infrastructure fault), never a wrong verdict.
- **Status:** CONFIRMED (2026-10-18). Decided by Opus (`/reconcile`, low blast radius); see `DECISIONS.md`, 2026-10-18 entry.

## The newest question's clock is internal's `uploaded_at`
- **Plan:** plans/partner-newest-release.md (D2)
- **Assumed:** the latest `uploaded_at` among internal's required-format rows at the newest version is when promotion could first start. Partner rows carry their own `uploaded_at` about 60 s after internal's, observed 2026-10-12. The git clock belongs to main's declared version, not to the newest release.
- **Chose:** that clock, on the same soft/hard minutes and the same skew guard. The stamp is parsed strictly and is never printed.
- **Alternatives:** the git tag date of the newest version. That needs the tag in this checkout, and it measures the release, not the upload promotion waits on.
- **Blast radius if wrong:** a lag is filed early or late within one grace window.
- **Status:** CONFIRMED (2026-10-18). Decided by Opus (`/reconcile`, low blast radius); see `DECISIONS.md`, 2026-10-18 entry.

## A newest-version lag shares the partner issue title
- **Plan:** plans/partner-newest-release.md (D4). Owner decision, 2026-10-12.
- **Assumed:** one issue per missing version is what an operator wants, whichever question found it.
- **Chose:** `PARTNER_DRIFT_TITLE.format(V)`. The body says which question found it ("found by"), and every partner issue body now carries that row. Suppression is per version and title.
- **Alternatives:** a separate title for the newest question, which gives two issues for one fault.
- **Blast radius if wrong:** cosmetic; the body still names the question.
- **Status:** CONFIRMED (owner)

## A newest-version finding is never filed from a broken run
- **Plan:** plans/partner-newest-release.md (Phase 2, as built)
- **Assumed:** a run whose instrument is partly broken must not write to GitHub, even when one question has a real answer.
- **Chose:**
  - A git-clock fault prints the newest answer and exits by the D3 table, but files nothing. The newest issue's tag row would need that checkout, and no write comes from a broken run.
  - A newest drift beside a GitHub outage exits 2, the rule #203 already applies to a declared drift: a finding that was not delivered is infrastructure.
- **Alternatives:** file the newest drift anyway, with a partial body.
- **Blast radius if wrong:** a newest lag is filed one run (2 h) later, once the fault clears.
- **Status:** CONFIRMED (2026-10-18). Decided by Opus (`/reconcile`, low blast radius); see `DECISIONS.md`, 2026-10-18 entry.

## Newest only, not every version
- **Plan:** plans/partner-newest-release.md (D6). Owner decision, 2026-10-12.
- **Assumed:** partners install the newest release, so the newest version is the one worth guarding.
- **Chose:** check only internal's newest complete release.
- **Residual, recorded and not covered:** a failed promotion of a version that is superseded within the hard window (about 6 h) is never seen, because it stops being newest before its grace ends.
- **Alternatives:** check every version of at least 0.7.47. That means many GETs and per-version grace for a case that has not happened.
- **Blast radius if wrong:** a short-lived version is missing on partner; the next version is still checked.
- **Status:** CONFIRMED (owner)

## A load-shed is surfaced, never retried, and that satisfies item 6a's backoff
- **Plan:** plans/protocol-pass-2026-10.md (Phase 5, item 6a)
- **Assumed:** the scoped plan's "handshake helpers handle RESOURCE_EXHAUSTED / 429 with `Retry-After`
  by backing off, never by tight retry" is met by an SDK that never retries at all.
- **Chose:** no retry loop. `ResourceExhaustedError` carries `retry_after` (TS `retryAfter`) from
  `RetryInfo`, and the caller decides when to come back.
- **Alternatives:** an in-SDK bounded backoff on the admission handshake honouring `retry_after`.
- **Blast radius if wrong:** a caller that expected the SDK to wait and retry sees the error instead;
  additive to fix later.
- **Status:** CONFIRMED (2026-10-18, /reconcile; see DECISIONS.md, protocol pass reconcile).

## Opt-in id helpers, not client-side refusal
- **Plan:** plans/protocol-pass-2026-10.md (Phase 5, items 4-5)
- **Assumed:** the session-id rule is the runtime's to enforce; the SDK offers it rather than imposes it.
- **Chose:** `validate_session_id` and friends are exported helpers; `run_decision` / `open_session`
  send whatever they are given, and the runtime's `INVALID_SESSION_ID` arrives as `InvalidArgumentError`
  with `macp_code`.
- **Alternatives:** validate before every call, which duplicates the rule on the hot path and drifts
  if the runtime widens it.
- **Blast radius if wrong:** a bad id costs one round trip instead of zero.
- **Status:** CONFIRMED (2026-10-18, /reconcile; see DECISIONS.md, protocol pass reconcile).

## Supersedes "an SDK that never retries at all" (`ASSUMPTIONS.md:1423`)
- **Plan:** plans/post-onboarding-sdk-asks.md (Phase 1, #275)
- **Assumed:** the item-6a backoff assumption still holds for what it was about, the **load-shed**: the SDK never
  retries `RESOURCE_EXHAUSTED` or `UNAVAILABLE`, including when either one fails the refresh's own admission.
  Its wording "never retries at all" no longer does. `authorize`, the five credentialed reads and
  `report_outcome` refresh a rejected ticket once and resend once (DECISIONS.md, 2026-10-19 #275 entry).
- **Chose:** a new entry; the old one is left as written.
- **Alternatives:** edit the old entry, which this file does not do.
- **Blast radius if wrong:** none in code; the risk is a reader who stops at the old wording.
- **Status:** CONFIRMED (follows from D-READ-RETRY, which the plan records as DECIDED).

## A coalesced refresh can hand a caller a ticket that is already dead, and it fails typed rather than refreshing again
- **Plan:** plans/post-onboarding-sdk-asks.md (Phase 1, #275)
- **Assumed:** when a read adopts a ticket that another caller has just refreshed in, and that ticket is also
  revoked, failing the single resend with `UnauthenticatedError` is acceptable. The read does not refresh a
  second time. This is the same trade `authorize` makes (`refreshTicket`'s docstring). It relies on the runtime
  not revoking a ticket again within one refresh round trip, except in a real revocation storm. In that case
  surfacing the failure is the correct outcome.
- **Chose:** one refresh per call, never two; the coalescing is shared with `authorize`.
- **Alternatives:** allow a second refresh when the adopted ticket fails. That reopens the stampede on the same
  failure that causes it.
- **Blast radius if wrong:** under repeated revocation, some reads fail typed where a second refresh would have
  succeeded. The caller can retry.
- **Status:** CONFIRMED (2026-10-19, /reconcile; see DECISIONS.md, post-onboarding reconcile).

## The pre-`aid` loader check runs in CI from a vendored copy, not `git show`
- **Plan:** plans/post-onboarding-sdk-asks.md (Phase 3, #274, criterion 4)
- **Assumed (first draft):** the `git show f1d112d:…` route was enough, skipping where history is absent. It
  was not: the `python (ruff · pytest)` job checks out with the default `fetch-depth: 1`, so it would always
  have skipped in CI.
- **Chose:** vendor the f1d112d loader byte-exact as `python/tests/fixtures/identity_f1d112d.py.txt` (`.txt`
  keeps ruff and pytest off it). `test_a_file_that_records_aid_loads_in_the_pre_aid_release` pins it by its
  git blob id (`37998824140deb805190a8e4328876b7cc0f9eac`, computed without git) and loads it as
  `seam_sdk._identity_f1d112d`. There is no skip path. `ci.yml` is unchanged.
- **Alternatives:** (a) `fetch-depth: 0` on the python job (a CI-file change outside the phase). (b) a pinned
  0.48.1 wheel in a throwaway venv, which needs the network.
- **Blast radius if wrong:** none for Python, which is now checked on every CI run. The other four languages
  are not run against their f1d112d loaders. They rely on reading the parser, which ignores unknown keys at
  f1d112d (verified by the Phase 3 verifier: Java/Kotlin `data.get`, Go `map[string]any`, TS `obj[k]`).
- **Status:** CONFIRMED (2026-10-19). Resolved by vendoring.

## Patching `Agent` is a Python-only proof; the other four languages prove "no Agent" structurally
- **Plan:** plans/post-onboarding-sdk-asks.md (Phase 4, #274, criterion 1)
- **Assumed:** criterion 1's "with `Agent` patched to raise, the facts loader still succeeds" is checked in
  Python only (`test_identity_facts_never_construct_an_agent`). TS's ESM bindings, Go's `crypto.NewAgent` and
  the JVM `Agent` constructor cannot be swapped from a test without a production seam added just for the test.
  In those languages the proof is that the facts type has exactly four string fields, nothing in its rendering
  contains a 64-hex run, and the hooked decoder is never called on a file that records `aid` (no seed bytes,
  so no `Agent`).
- **Blast radius if wrong:** a future edit could build an `Agent` inside a non-Python facts loader on a legacy
  file without a test failing. It still could not return one, because the return type has no field to hold it.
- **Status:** CONFIRMED (2026-10-19). The plan's AC1 itself scopes the `Agent` patch to Python; the Phase 4
  verifier accepted the structural proof for the other four.

## TS's no-decode spy is `node:test`'s `mock.method`, not `vi.spyOn`
- **Plan:** plans/post-onboarding-sdk-asks.md (Phase 4, #274, criterion 2)
- **Assumed:** the plan names `vi.spyOn`, but `ts/` runs `node:test`, not vitest. The decoder is reached
  through an exported, `@internal` object (`seedCodec`, not re-exported from the package root) so
  `mock.method(seedCodec, "decodeSeed")` can observe it. An ESM function binding cannot be spied.
- **Blast radius if wrong:** none at runtime. `seedCodec` is not reachable by package consumers: the package
  `exports` map has only `"."`, and the root export list does not name it. It is documented as internal.
- **Status:** CONFIRMED (2026-10-19). `ts/package.json:46` runs `node --test`, so `vi.spyOn` was a plan
  misnomer; `seedCodec` is unreachable (exports map is `"."` only, `ts/src/index.ts` omits it).


## DPoP proof inputs are restricted to printable ASCII
- **Plan:** plans/archive/operator-dpop-signer.md (Phase 1)
- **Assumed:** no real management call needs a non-ASCII `htu`, `jti` or `aud`. gRPC method paths and audiences are ASCII, an HTTP URL on the wire is percent-encoded ASCII, and the SDK's own `jti` is base64url.
- **Chose:** every SDK refuses a non-printable-ASCII `htu`/`jti`/`aud` locally, and a token with spaces or non-ASCII characters. Then the JSON each SDK signs is byte-identical by construction: JSON encoders differ in how they escape non-ASCII and U+2028/2029 (Go always escapes them, JavaScript never does), and the `derived` vector group can pin five-way agreement.
- **Alternatives:** allow UTF-8 and pin one escaping rule in all five encoders (fragile: Go's `encoding/json` cannot be told not to escape U+2028); or allow it and accept cross-SDK byte differences (the runtime verifies any valid JSON, but the shared vector could no longer prove agreement).
- **Blast radius if wrong:** a caller with a genuinely non-ASCII `jti` or `aud` gets a local `DpopError`. Loosening the rule later is additive.
- **Status:** CONFIRMED (2026-10-27), by Opus at /reconcile; see DECISIONS.md

## A `DpopError` base under `ValueError`, with `DpopKeyError` for key and binding faults
- **Plan:** plans/archive/operator-dpop-signer.md (Phase 1; the plan named only `DpopKeyError`)
- **Assumed:** callers want to tell "this key or token can never work" apart from "this one call's input is out of range".
- **Chose:** `DpopError(ValueError)` for every local refusal, and `DpopKeyError(DpopError)` for a malformed JWK, a JWK whose `x` mismatches its `d`, a malformed token, or a `cnf` mismatch. Both live in `dpop.py`, not `errors.py`: they are local input faults, never wire errors. The other SDKs mirror this split in their own idiom.
- **Alternatives:** a single `DpopKeyError` for everything (it would misname an oversized body as a key fault); or `TypeError` for wrong types (callers would need to catch two unrelated types).
- **Blast radius if wrong:** renaming a public exception is breaking, so this should be settled before release.
- **Status:** CONFIRMED (2026-10-27), by the owner at /reconcile; see DECISIONS.md

## An unknown `CollectiveVerdict` inside a recorded seal attestation raises
- **Plan:** plans/archive/record-explain.md (Phase 1, open question Q1, decision D3)
- **Assumed:** the sealed collective inside `DecisionRecordView.seal_attestation` keeps `CollectiveVerdict`'s own fail-closed growth policy; the `SealAttestation` doc defers to it rather than overriding it.
- **Chose:** `seal_attestation_of` raises `UnknownCollectiveVerdictError` (with `view.decision_id`) on an UNSPECIFIED or unknown verdict under RECORDED + COMMIT — the same as `collective_outcome_of` on the immediate response. Unknown availability and seal reason never raise (they read `"UNRECOGNIZED"`, per `SealAttestation`'s WITHHELD growth policy). `get_decision` itself never raises: it returns the raw view.
- **Alternatives:** degrade to `collective_outcome=None` so an explain tool still shows availability and reason. Rejected as the default because it silently drops a fail-closed signal the proto calls normative.
- **Blast radius if wrong:** an explain tool hitting a newer verdict on a recorded attestation must catch the error to show the rest. Loosening later (raise → None) is additive for callers; tightening would not be.
- **Status:** CONFIRMED (2026-10-28) — /reconcile, decided by Opus; see DECISIONS.md

## The SDK's record reads send no `x-seam-clearance`
- **Plan:** plans/archive/record-explain.md (Phase 1, open question Q2)
- **Assumed:** no consumer needs to read a restricted record's seal attestation yet; the runtime decides what a clearance claim is worth.
- **Chose:** no clearance option on `get_decision` / `getDecision`. Every read is at the default PUBLIC clearance, so a record whose handling rule needs more reads `"CLEARANCE_DENIED"` — documented in `_seal.py` and the TS twin, never an error.
- **Alternatives:** add a `clearance=` keyword now (new public surface with no consumer asking for it).
- **Blast radius if wrong:** a consumer that needs restricted attestations gets `CLEARANCE_DENIED` until an option is added; adding one later is additive. The deferral is recorded in `DEFERRED.md`.
- **Status:** CONFIRMED (2026-10-28) — /reconcile, decided by Opus; see DECISIONS.md **SUPERSEDED 2026-11-20 by #384** (opt-in clearance on the decision reads; DECISIONS.md "#384").

## `server_info` returns a plain string
- **Plan:** plans/archive/server-info.md (Phase 1, open question Q1)
- **Assumed:** `ServerInfoResponse` stays single-field for long enough that a scalar return is the right public shape.
- **Chose:** `server_info() -> str` / `serverInfo(): Promise<string>`, unwrapping `runtime_version`, the same as `issuer_aid` and every single-scalar verb. The proto's "Nothing else about the build is carried" is a comment, not a freeze, so this is a one-way door; growth would get a new verb or an additive keyword.
- **Alternatives:** return the raw `pb.ServerInfoResponse` (breaks the unwrap convention and needs a TS root type export, for no consumer).
- **Blast radius if wrong:** if the runtime adds a field that callers need, it arrives through a new method, and `server_info` keeps its shape.
- **Status:** CONFIRMED (2026-10-29), by the owner on Fable's analysis (see DECISIONS.md)

## No version-comparison helper beside `server_info`
- **Plan:** plans/archive/server-info.md (Phase 1, open question Q2)
- **Assumed:** the one consumer (seam-mcp B-RTVER) already parses versions with its own `compat.resolve`.
- **Chose:** no `runtime_at_least(...)`-style helper; the SDK returns the string verbatim and validates nothing.
- **Alternatives:** an SDK-side semver comparison (a second, divergent parser with no consumer asking for it).
- **Blast radius if wrong:** a consumer without its own parser writes one, or a helper is added later; additive either way.
- **Status:** CONFIRMED (2026-10-29), by Opus (see DECISIONS.md)

## CI's integration lane does not pass an expected runtime version
- **Plan:** plans/archive/server-info.md (Q3, decision D4)
- **Assumed:** CI's integration job lifts `seam-grpc` from `seamd:main`, whose version the job cannot know, so only the local live run can assert exact equality.
- **Chose:** the live tests always assert the semver shape and assert equality only when `SEAM_EXPECTED_RUNTIME_VERSION` is set. CI does not set it.
- **Alternatives:** set it in the integration job's from-source branch (used only for lockstep trains), or compare against the SDK's own version (wrong exactly at 0.63.1 ↔ 0.63.0).
- **Blast radius if wrong:** CI misses a runtime that reports the wrong version string; the local release-time run still catches it. Reversible in one workflow line.
- **Status:** CONFIRMED (2026-10-29), by Opus (see DECISIONS.md)

## verify/ test helpers build real v4 seals from the spec, not via the library digest
- **Plan:** plans/verify-a4-parity.md (Phase 1)
- **Assumed:** chained `DECISION_SEALED` test links must carry a genuine v4 payload once payload binds to kind; a test helper that derives `record-digest.v4` from the spec keeps the D-035 clean-room boundary, where calling the crate's own `record_digest_v4` would make the tests circular.
- **Chose:** one shared `verify/tests/support/mod.rs` written from the spec, used by anchored/truncation/multi_tenant/bundle and the authenticity rotation test. The attestation ceilings those helpers sign rose from 2 to 4 to match the v4 records.
- **Alternatives:** relabel those links as `AUDIT_ENTRY` (Phase 2 recompute would break them again); call the library digest (circular); four per-file copies (drift).
- **Blast radius if wrong:** tests only; cheap to redo.
- **Status:** CONFIRMED (2026-10-31), see DECISIONS.md "seam-sdk#316 reconcile"

## verify/ keeps the entry recompute module private
- **Plan:** plans/verify-a4-parity.md (Phase 2)
- **Assumed:** embedders need the verdicts (`IssuerReport`, the uncovered list), not the per-domain preimage functions.
- **Chose:** `mod entry` stays private; only `Uncovered` is re-exported. A classification relabel gets its own error text.
- **Alternatives:** a public `entry` module (widens the 0.5.0 API surface before anyone asks for it).
- **Blast radius if wrong:** making it public later is additive; no verdict changes.
- **Status:** CONFIRMED (2026-10-31), see DECISIONS.md "seam-sdk#316 reconcile"

## verify/ attestation test digests come from one shared spec-written helper
- **Plan:** plans/verify-a4-parity.md (Phase 3)
- **Assumed:** the plan's "computed locally" rule for test digests is met by a test-only helper independent of `src/`.
- **Chose:** `support::attest_entry_digest` (own framing, no `seam_verify::entry` import), shared by five test files.
- **Alternatives:** a copy per test file (drift risk).
- **Blast radius if wrong:** tests only.
- **Status:** CONFIRMED (2026-10-31), see DECISIONS.md "seam-sdk#316 reconcile"

## seam-verify 0.5.0 public API additions for the uncovered refusal
- **Plan:** plans/verify-a4-parity.md (Phase 4)
- **Assumed:** embedders need a multi-tenant diagnostic entry point and a stable marker to name the refusal, since errors are plain `String`.
- **Chose:** `verify_authenticity_by_tenant_with`, `UNCOVERED_ENTRY`, `Uncovered::describe()`, and `#[non_exhaustive] AuthOptions` + `AuthOptions::allow_uncovered(bool)`. Per-tenant precedence matches the runtime: every tenant's attestation checks run first, then one refusal lists all uncovered entries (runtime `main.rs:1412-1429`).
- **Alternatives:** keep the diagnostic CLI-only (the binary links the library as a separate crate, so `pub(crate)` is not available); a typed error enum (larger API change).
- **Blast radius if wrong:** public items of a published 0.x crate; removal needs a minor bump. `non_exhaustive` keeps adding options non-breaking.
- **Status:** CONFIRMED (2026-10-31), see DECISIONS.md "seam-sdk#316 reconcile"

## A-BP8S-1 — RECORDED without the inner Allocation reads `allocation=None` (plan bp8-allocation-view, P1)
- **Assumed:** the proto says the inner message is "present iff RECORDED", so a RECORDED view whose inner message is absent breaks the server's own invariant.
- **Chose:** decode it as `AllocationView(availability="RECORDED", allocation=None)`, without raising. Absence makes no claim (the fail-closed direction), and this matches `seal_attestation_of`'s absent collective under RECORDED+COMMIT.
- **Alternatives:** raise (but the proto states a reading rule, not a FailPolicy, and no raising path exists anywhere else in this decoder); read it as UNRECOGNIZED (that would misreport an availability the server stated).
- **Blast radius if wrong:** one documented branch in two decoders, so changing it would be a minor behaviour change.
- **Status:** CONFIRMED (2026-11-08), see DECISIONS.md "BP-8 reconcile"

## A-BP8S-2 — no CI path filter (plan bp8-allocation-view, P5)
- **Assumed:** with no merge queue, a path filter can only live on `pull_request`, inside the `ci-ok` gate the release workflows read by SHA.
- **Chose:** no filter (D-CI-PATHS). The saving is about 145 min per 30 days (≈$1/mo after D-CI-RUNNER).
- **Alternatives:** a fail-closed `changes` job gating go, java, kotlin, verify and verify-msrv, with `ci-ok` accepting their skips.
- **Blast radius if wrong:** about $1 a month. Adding the filter later is one PR.
- **Status:** CONFIRMED (2026-11-08), see DECISIONS.md "BP-8 reconcile"

## L1-sdk-req: a known Gate code's retry class comes from the frozen table, not the wire
- **Plan:** plans/l1-sdk-req.md
- **Assumed:** the runtime's code → retry_class table is frozen (error-model.md "Gate refusals": "codes are added, never renamed or re-classed").
- **Chose:** `gate_retry_class` answers a known code from the client table. An unknown `GATE_*` code takes the wire `retry_class` only if it is in the 8-word vocabulary, otherwise `None`. A trailer therefore cannot re-class a known code.
- **Alternatives:** always reading the wire value. Rejected: that adds a second source of truth for a frozen contract, and a mismatched value would be honoured.
- **Blast radius if wrong:** if the runtime ever re-classed a code, the client would keep the old class until it is updated. Reversible in a release.
- **Status:** CONFIRMED (2026-12-03, /reconcile, Opus). error-model.md's "codes are added, never renamed or re-classed" makes the table frozen, so the client's copy cannot drift from it. Reversible in a release. Recorded in DECISIONS.md 2026-12-03 (D-REQ-4).

## L1-sdk-req: the request-half shape calls D-REQ-1, 2, 3, 5, 6, 7, 8
- **Plan:** plans/l1-sdk-req.md
- **Assumed:**
  - `ask_id` is minted when absent (D-REQ-1).
  - Only wire-pinned shapes are checked client-side (D-REQ-2).
  - There is no `expected_flow` (D-REQ-3).
  - The response half is out of scope (D-REQ-5).
  - `decision_id` and `unit_ref` are v2-only (D-REQ-6).
  - There is no client-side no-signer refusal (D-REQ-7).
  - The request half is wired dark ahead of L1-D (D-REQ-8).
- **Chose:** as listed. The reasoning is in DECISIONS.md 2026-12-03.
- **Alternatives:**
  - Wait for L1-D before wiring. Rejected: L1-adapters-req is sequenced on this release.
  - Mirror the server's case schema. Rejected: that would be a second source of truth.
  - Accept v1 ids. Rejected: the runtime's lifecycle unit names a v2 id.
- **Blast radius if wrong:** all of it is additive and dark. A refusal or a parameter can be loosened or added in a
  later release. The two narrowings (v2-only ids and the cap) match what the runtime refuses.
- **Status:** CONFIRMED (2026-12-03, /reconcile, Opus). Every item is reversible, and none is a one-way door.


## Tag 34 (`chain_locator`) is part of the dedup identity
- **Plan:** plans/w12-stage-b-t2.md (P1)
- **Assumed:** two copies of one event at different Stage B positions are two claims, not one event relabelled — the same reasoning that puts tag 29 inside the identity, and the reverse of tag 28 (a re-stampable attribution).
- **Chose:** `with_identity` re-encodes tag 34, so copies differing only in `flow_seq` hit dedup's impostor refusal. Once tags 3/25 retire, tag 34 is the only position the identity carries.
- **Alternatives:** keep it out of identity like tag 28. Rejected: a forged second position on one `event_id` would then collapse silently into the first.
- **Blast radius if wrong:** a runtime that re-stamps tag 34 on redelivery would see a valid retry refused as an impostor. The fix is a one-line change in `with_identity` plus a crate patch release.
- **Status:** CONFIRMED (2026-12-05, Opus — see DECISIONS.md)
