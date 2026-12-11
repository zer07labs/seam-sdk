# w12-stage-b-t1 — Stage B train T1, contract-train step 3 (seam-sdk 0.162.0)

Waves `scale-retention-authorize` wave 12. Brief: `.waves/scale-retention-authorize/briefs/w12-seam-sdk.md`.
Spec: seam-runtime `plans/write-path-stage-b.md` §7 (train step 3) at tag `seamd-v0.162.0` (`f78d4e03c`, #2233
SB-F1). Runtime anchors below are at that tag; SDK anchors at `729c7dc` (origin/main, v0.159.0).

## Context

The runtime froze the Stage B F1 contract head as 0.162.0. The BSR module `buf.build/zer07labs/seam:main` is
byte-identical to the tag's `crates/seam-api/proto` (diffed 2026-11-30). The proto delta since 0.153 is additive:
`SessionStep.locator = 10` (`seam.event.v1.ChainLocator`), `step_no = 11`, `last_step_held = 12`,
`seam.event.v1.ChainLocator`, `SeamEvent.chain_locator = 34`, plus RETIRED-at-T2 comments on the seq cursors.

**What is live in 0.162.0 and what is not.** Code is ground truth here, and the brief over-states liveness:
- LIVE: the `_`-prefixed flow-id refusal (seamd `governing/flows.rs:456`).
- NOT LIVE until SB-F3:
  - UUIDv7-only session ids. 0.162.0 still accepts v4, v7 or a ≥22-character token (`facade.rs:290-309`, `seam.proto:1003-1007`).
  - The v2 decision id. The writer still emits `dec:{tenant}:{session}` (`seam-types/src/ids.rs:307`, `:366`).
  - The locator writer.
  - `GATE_ANSWER_EXPIRED` and `GATE_ANSWER_LOST` (no production raiser; `error-model.md:239-240`).
  - Record v7 (`seam-commitment-digest.v7.md:3-5`).
- NOT LIVE until SB-F6: `step_no` and `last_step_held` (both stay 0), and `STEP_GAP` (`error-model.md:262-263`).

No "re-order" refusal reason exists anywhere (plan text only, `plans/sbf1-stage-b-f1-contract.md:739`).

The SDK is therefore building **forward-compatible** client behaviour, tested against fakes, so that F3 and F6 land
with no SDK change.

**SDK today:**
- Only Python (`client.py`, `aio.py`) and TS (`client.ts`) have session clients.
  - Go, Java and Kotlin have crypto, routing and identity helpers but no session builders (`README.md:458`).
  - Session ids are always caller-supplied, and the clients never validate them.
  - `ids.py:49-51` and `ids.ts:28` accept v4, v7 or a token.
- Decision-id parsing assumes the old two-part shape: `ids.py:124-147`, `ids.ts:101-116`, and the private `_decision_of` (`client.py:147-154`) and `decisionOf` (`client.ts:2314-2320`). The `_decision_of` result feeds the voter-record session binding.
- There is no gRPC `ABORTED` error class (`errors.py:676-688`, `errors.ts:436-448` fall back to `InternalError`).
- No Gate refusal classification exists.
- There is no sent-step buffer.
- Re-challenge exists only as the opt-in `CHALLENGE_REFUSED` path in `retry.py:56-70` and `retry.ts:36-41`.

**Release state.** Releases 0.160, 0.161 and 0.162 were all refused (issues #490 and #491 on vendored specs, #492 on
the fresh contract gate). Two causes:
- The contract gate exits 8 on the new `ChainLocator` event fields. The api gate also lists the three new
  `SessionStep` fields.
- `verify/docs/seam-event.v1.md` is stale: it pins `4ee4d27`, and upstream added the tag-34 section.

`release-refire.yml` re-dispatches 0.162.0 once main is green. `wire-framing.json` `supported: 4` already matches
the dispatch (`WIRE_FRAMING_VERSION: "4"`, runtime `publish.yml:164`), so there is no framing bump.

**Verify crate on record v7 is OUT of this PR** (waves leader ruling (A), 2026-11-30).
- The v7 vectors are only checksums in the hub, and seam-sdk holds no slice.
- The leader dispatched wave 30 (seam hub). It adds seam-sdk as a copies holder for the nine v7/sbf1 files at
  `conformance/v7/<basename>`, plus a seam-sdk slice.
- A second seam-sdk PR, based on the hub's re-vendor PR, does verify v7. It also adapts `verify/src/bundle.rs:881-892`
  (it strips `dec:{tenant}:` and treats the remainder as the session) to the v2 id.
- Nothing writes v7 or v2 ids until F3, so this ordering breaks no live record.

## Phases

### P1 — Regenerate, carry the new contract surface, re-pin the vendored spec
- **Status:** DONE (verify crate 0.13.0 carries the epoch_commit field; vendored spec re-pinned)
- **Delivers:** stubs from BSR `main` (0.162.0); the SDK carries the locator and the step position in Python and TS; the manifests list the new fields; the vendored `seam-event.v1.md` is current. After this phase, `STREAM=1 EVENTS=1 ./scripts/check-contract.sh` exits 0.
- **Depends on:** nothing.
- **Files:**
  - `python/seam_sdk/_flow.py`, or a new `python/seam_sdk/_locator.py`
  - `python/seam_sdk/__init__.py`
  - `ts/src/flow.ts`, or a new `ts/src/locator.ts`
  - `ts/src/index.ts`
  - `contract/field-manifest.txt`
  - `contract/event-field-manifest.txt`
  - `verify/docs/seam-event.v1.md`, `verify/proto/seam/event/v1/seam_event.proto` (re-vendored doc copy)
  - `verify/src/entry.rs` (the `epoch_commit` DOMAINS row + raw-preimage arm, which the re-pin forces: `the_tables_are_the_vendored_spec_tables`), `verify/Cargo.toml`/`Cargo.lock` (seam-verify 0.12.0 → 0.13.0, precedent #474/#480)
  - tests
  - `CHANGELOG.md`
- **Approach:**
  - Add `locator_of(step)` / `locatorOf(step)`. It returns a typed `ChainLocator` value (tenant, flow_id, env, version, stripe, flow_seq), or None when absent. Model it on `flow_ref_of` (`_flow.py:23-43`).
  - Add `step_position(step)` / `stepPosition(step)`. It returns `(step_no, last_step_held)`, with `0` mapped to None ("not reported", per `seam.proto:1255-1266`).
  - Validate the locator check for check against `ChainKey::new` (`chain_key.rs:133-173`), one vector per `ChainKeyError` variant:
    - tenant and flow id each `^[A-Za-z0-9_-]{1,128}$`;
    - env is one of `sandbox`, `live` or `""`;
    - a leading-`_` flow id is only `_control` or `_default` (every other `_x` refused);
    - `_control` exactly when env is `""`; `_default` Live only; both reserved flows stripe 0;
    - Sandbox version ≥ 1; Live and `""` version exactly 0.
  - `locator_of` accepts both carriers: `SessionStep.locator` and `SeamEvent.chain_locator` (tag 34), as `flow_ref_of` takes several (`_flow.py:25-28`). TS `flow_seq` is `bigint` (uint64).
  - A malformed locator raises a typed `MalformedLocatorError`, not a silent None. The runtime says a reader refuses a malformed one from F3.
  - Only after that carry decision, write the manifests: run `--write-manifest` and review the diff (CLAUDE.md gotcha: decide first, then write).
  - Re-pin the vendored spec by a manual copy at the 0.162.0 tag plus a header edit (`check_vendored_spec.py` has no write mode), verified with `--from gh`. The new spec carries #2200's `epoch_commit` audit row, so the verifier gains its raw-preimage digest arm (`SHA-256("seam.audit.epoch-commit.v1" ‖ closure)`, shape-checked: 64-hex subject, empty reason, no actor, empty tenant).
  - **Rejected:** exposing the raw proto fields only. They give no grammar check, and there is no None for "not reported", so a 0 would be read as a real step number.
- **Edge cases:**
  - A locator on a non-seal step (the runtime says seal-ack only): return it anyway, since it is the server's statement.
  - `step_no` is 0: return None.
  - A locator with an unknown env string: raise.
  - The stub carries `chain_locator` on events, but no hand-written stream decoder exists. The STREAM=1 mirror list stays at four fields (`check-contract.sh:775-778`).
- **Acceptance:**
  - `STREAM=1 EVENTS=1 ./scripts/check-contract.sh`: exit 0.
  - `scripts/check_vendored_spec.py --from gh`: CURRENT.
  - `locator_of` and `step_position` are exported in Python (sync and aio share them) and in TS.
  - The tests cover present, absent, zero and malformed cases.
  - `test_event_field_manifest_gate.py` and `test_field_manifest_gate.py` are green.
- **Tests:** `python/tests/test_locator.py`, `ts/tests/locator.test.ts`; `verify` `an_epoch_commit_recomputes_under_the_raw_preimage` (known answer computed independently) and `an_epoch_commit_of_any_other_shape_is_a_rewrite`.
- **Docs:** README step section (the seal-ack locator); CHANGELOG Unreleased.

### P2 — Ids: UUIDv7 minting, v7-only session ids, decision id v2, reserved flow ids (all five languages)
- **Status:** DONE (TS `decisionOf` moved to private `_decision.ts` so `export *` keeps it internal; Env refused before Tenant in the locator, as the runtime parses env first)
- **Delivers:**
  - Every language exposes `new_session_id()`, a CSPRNG UUIDv7 per RFC 9562: a 48-bit unix-ms timestamp, version 7, variant `10`, and 74 random bits.
  - `validate_session_id` is v7-only: canonical lowercase, version 7, variant 10.
  - The v1 decision-id parse and builder keep the legacy P4 session rule (v4, v7 or token), so records of pre-Stage-B sessions stay addressable (runtime 0.162 still writes `dec:{t}:{session}` for them, `ids.rs:300-307`). Vectors include v1 ids with v4 and token session halves.
  - `validate_flow_id` checks the grammar `^[A-Za-z0-9_-]{1,128}$` and refuses any leading `_` for client-supplied ids.
  - `parse_decision_id` accepts v1 `dec:{tenant}:{session}` and v2 `dec:{tenant}:{flow_id}:{l|s<version>}:{uuidv7}` and returns a typed result. The v2 rules mirror `seam-types/src/ids.rs:391-455` and `chain_key.rs:241-259`:
    - reserved flow ids are allowed only as `_default` with `l`;
    - `s0`, a leading zero, and a value above u32::MAX are refused.
  - The Python and TS clients run `validate_session_id` in `open_session`/`openSession` and `run_decision`/`runDecision` **before any RPC**, so a refused id spends no nonce (`ids.py:5-6`).
  - `_decision_of` and `decisionOf` become v2-aware. They return the uuid part as the session, so the voter-record binding is right once F3 emits v2.
- **Depends on:** nothing. It is independent of P1.
- **Files:**
  - `python/seam_sdk/ids.py`, `client.py`, `aio.py`, `__init__.py`
  - `ts/src/ids.ts`, `client.ts`, `index.ts`
  - new `go/ids/ids.go` (+ test)
  - new `java/src/main/java/com/zer07labs/seam/SeamIds.java` (+ test) — one flat package, no subpackage
  - new `kotlin/src/main/kotlin/com/zer07labs/seam/SeamIds.kt` (+ test)
  - new `conformance/sdk_id_vectors.json`, authored here from the runtime grammar. It is not a copy of the hub/runtime sbf1 files; those arrive in PR 2.
  - `python/tests/test_ids.py`, `ts/tests/ids.test.ts`
  - CHANGELOG, COMPATIBILITY, README
- **Approach:**
  - Hand-write UUIDv7 in each language (about 15 lines), with the OS CSPRNG for the random bits.
    - No new dependency. Stdlib `uuid.uuid7` is 3.14+ only, `requires-python >=3.10`; Node `crypto.randomUUID` is v4; and Java/Kotlin have no v7.
    - Go could use `google/uuid` `NewV7`, but it is transitive only today. One hand-written construction in every language keeps the five byte-for-byte comparable under the shared vectors.
  - Shared vectors (`conformance/sdk_id_vectors.json`):
    - valid and invalid session ids: v4, an uppercase v7, a bad variant, the token form, a wrong length;
    - decision ids v1 and v2, valid and invalid;
    - flow ids.
    - Each language's test loads this file, as `test_conformance.py:16` does.
  - Do not check the ±5-minute open window client-side. The window is measured against the chain leader's clock (`session_id.rs:133-134`), and a client clock check would refuse valid ids under skew or let skewed ones through anyway. Document that the runtime enforces it from F3.
  - Pick the form by part count: 3 parts is v1 (`DecisionId`, unchanged), 5 is v2 (a distinct `DecisionIdV2{tenant, flow_id, env, version, session_id}`, not a tuple, so v1 unpacking fails loudly on it), anything else — including the 4-part D2-original form (`ids.rs:330-331`) — is refused.
  - `validate_flow_id` runs only on caller-supplied values; never on read paths or server-returned values (FlowRef and `AuthorizeRecordView.flow_id` carry `_default` legitimately). The live `_` refusal is on the CP tenant document (`flows.rs:452-457`); the only client-sent flow id, `FlowAssertion`, is parsed but not enforced (`seam.proto:100-107`).
  - `session_id` stays a required positional argument of `open_session`/`run_decision` (`client.py:766-770`, `:816-820`). **Rejected:** defaulting it to `new_session_id()`, which would break positional callers.
  - `decision_id_for_session` (the v1 builder) stays and is documented as the T1-era form. The client never builds v2: the server mints it.
- **BREAKING (SDK surface):** a v4 or token session id is now refused client-side.
  - The runtime still accepts both until F3, but the spec requires the SDK to refuse them now (§7 step 3; D2 approved).
  - CHANGELOG calls this out at the top of `## Unreleased` (retitled at release), as `CHANGELOG.md:9-12` requires.
  - seam-adapters and aegis must move to `new_session_id()` before raising their SDK pin (wave 13, adapters). COMPATIBILITY states the requirement without quoting adapter behaviour (the sibling-quotes job, `ci.yml:702`, checks such claims).
- **Edge cases:**
  - Two ids minted in the same millisecond differ only in the random bits. That is fine, because the runtime needs no monotonicity.
  - A clock before 1970, or at or beyond 2^48 ms: refuse to mint.
  - Mixed-case hex: refused (the runtime requires canonical lowercase).
  - `dec:t:_default:l:<v7>` is valid; `dec:t:_control:l:<v7>` and `dec:t:_x:s1:<v7>` are refused.
  - A 4-part id (D2-original form) is refused, with a vector.
- **Acceptance:**
  - All five languages pass the same `sdk_id_vectors.json` cases.
  - A minted id parses as v7, and its timestamp is within ±1 s of the test clock.
  - Python and TS `open_session`/`run_decision` with a v4 id raise the typed id error, and the fake records zero RPCs.
  - `_decision_of("dec:t:f:l:<v7>")` returns the `<v7>`.
  - Existing v1 tests still pass.
- **Tests:**
  - per-language id tests over the vectors;
  - client "no RPC on bad id" tests in Python (sync and aio) and TS;
  - `_decision_of` v2 tests.
- **Docs:**
  - `ids.py` and `ids.ts` docstrings (`ids.py:1-15`, `:106`; `ids.ts:8-16`, `:81` say uuid4 / randomUUID passes);
  - README session section;
  - COMPATIBILITY: the session-id rule row and the parity table;
  - `client.py:1053`, `aio.py:734`, `client.ts:176-177` (supersedes docstrings).

### P3 — Refusal classification: ABORTED, Gate EXPIRED/LOST, STEP_GAP, refused nonce (all five languages)
- **Status:** DONE (ABORTED → new AbortedError in Python + TS; Go/Java/Kotlin classify via status code + ErrorInfo, no new error type there)
- **Delivers:**
  - Python and TS get an `AbortedError` status class in `_BY_CODE`/`BY_CODE`.
  - Typed predicates, in Python and TS plus the Go, Java and Kotlin classifier modules (where `routing` classifies today):
    - `gate_refusal(err)` returns the Gate code (`GATE_DISAGREES` … `GATE_ANSWER_LOST`) or None;
    - `is_gate_outage(err)` is true **only** for `GATE_UNAVAILABLE`;
    - `gate_retry(err)` returns `RESEAL` for `GATE_ANSWER_EXPIRED`, `NEW_ATTEMPT` for `GATE_ANSWER_LOST`, and NONE otherwise;
    - `step_gap(err)` returns `last_step_held` (a decimal u32 from `ErrorInfo.metadata["last_step_held"]`, via the existing accessors `errors.py:262`, `errors.ts:63-73`) or None. No HTTP path: Python is gRPC-only and TS uses `createGrpcTransport` (`client.ts:6`);
    - `is_refused_challenge(err)` is keyed on `UNAUTHENTICATED` from a call that carried a presentation; the two texts (`unknown or already-used admission challenge`, `admission challenge expired`; bare literals at `seam-trust-aitp/src/lib.rs:1373,1392`, not test-pinned) are a secondary hint only. `REFUSAL_UNRECORDED` is NOT included: it is already `is_retryable` (`errors.py:607-616`).
- **Depends on:** nothing.
- **Files:**
  - `python/seam_sdk/errors.py`, `__init__.py`
  - `ts/src/errors.ts`, `index.ts`
  - new `go/refusal` package beside `go/routing`
  - new `java/src/main/java/com/zer07labs/seam/Refusals.java`
  - new `kotlin/src/main/kotlin/com/zer07labs/seam/Refusals.kt`
  - tests, COMPATIBILITY
- **Approach:**
  - Key everything on `ErrorInfo.reason` with the domain `seam.zer07labs.com`, never on the status alone.
    - The same Gate reason under ABORTED and under FAILED_PRECONDITION classifies identically.
    - An ABORTED without a Gate reason is not a Gate refusal.
  - `is_retryable` is unchanged for Gate codes. Gate retries are not the generic transport retry: they are a re-seal or a new attempt, decided by the retry helper (P4) with a bounded count.
  - The nonce texts are not test-pinned runtime-side, so they are a hint, never the key; drift risk recorded in COMPATIBILITY.
  - A malformed `last_step_held` (non-decimal, or over u32) raises nothing; `step_gap` returns None and keeps the raw error. Never guess a resend point.
- **Edge cases:**
  - `GATE_UNAVAILABLE` with any status is the outage class; `EXPIRED` and `LOST` are never the outage class, under any status.
  - An unknown `GATE_*` reason is a Gate refusal, not the outage class, and not retryable.
  - `STEP_GAP` without metadata: None.
- **Acceptance:**
  - A table-driven test per language covers each Gate code, `STEP_GAP` with valid, missing and malformed metadata, and both nonce texts, as well as an ABORTED without a reason.
  - `is_gate_outage` is false for `GATE_ANSWER_EXPIRED` and `GATE_ANSWER_LOST` in all five languages.
  - Python and TS: an ABORTED gRPC status maps to `AbortedError`.
- **Tests:** `python/tests/test_refusals.py`, `ts/tests/refusals.test.ts`, Go/Java/Kotlin unit tests.
- **Docs:** COMPATIBILITY error rows (`:510-516`, `:546-551`).

### P4 — Step journal + retry helper: resend from `last_step_held`, re-challenge, Gate re-seal / new attempt (Python, TS)
- **Status:** DONE (tests live in `test_steps.py` / `steps.test.ts`, not `test_retry.py`; the challenge arm stays once-only, outside `arm_budget`)
- **Delivers:**
  - A `StepJournal` (Python `seam_sdk.steps`, TS `steps.ts`) that a caller (the adapters core) attaches per session.
    - `journal.record(call, reply)` keeps this participant's sent step calls as re-invokable thunks, with the reply's `step_no` (None when 0). It records only OK replies and ambiguous transport failures (DEADLINE_EXCEEDED, or UNAVAILABLE with no reason) — never a definitive refusal (INVALID_ARGUMENT, PERMISSION_DENIED, …).
    - It clears when the reply carries the seal-ack `locator`, when the commit step reaches a terminal state (needed before F3, when no locator exists), or when the session is terminal (cancel, expire). An `AlreadySealed` answer on a re-seal (it carries the first locator) is success.
    - `journal.resend_after(last_step_held)` yields, in send order, the calls whose `step_no > last_step_held` or that have no recorded step_no.
  - `with_session_retry` / `withSessionRetry` gain these arms through the P3 predicates:
    - **STEP_GAP**: when a journal is attached, resend `resend_after(n)` (idempotent: content-addressed message id, `error-model.md:258-261`), then retry the failed call.
    - **Refused challenge**: invalidate the cached ticket, then re-invoke — built on the existing `RetryDecision(fresh_challenge=True)` + `refresh_challenge` mechanism (`retry.py:130-160`), not a parallel path. Only `open_session`/`run_decision` fetch a challenge (`client.py:416-420`); step calls reuse a ticket refreshed at most once in `_credentialed_call` (`client.py:700-715`).
    - **GATE_ANSWER_EXPIRED** (RESEAL) and **GATE_ANSWER_LOST** (NEW_ATTEMPT): the same client action — re-issue the commit step; `ask_id` is runtime-chosen and no request carries it (`seam.proto:1711-1713`). Both labels exist only for `on_retry` logging. Scoped to commit on incremental sessions; `RunDecision` re-invoked with the same `session_id` after a Gate refusal is unspecified at the tag, so it is not retried (noted for wave 13).
    - **Never** the outage path for EXPIRED or LOST.
    - Each arm has its own bounded budget (default 1 resend round, 1 re-challenge, 1 Gate retry), so a persistent refusal surfaces the original typed error.
- **Depends on:** P3, for the predicates.
- **Files:** `python/seam_sdk/steps.py` (new), `retry.py`, `__init__.py`; `ts/src/steps.ts` (new), `retry.ts`, `index.ts`; tests.
- **Approach:**
  - **Default behaviour unchanged.** The new arms ship as an opt-in classifier plus a `journal=` keyword; with neither, `with_session_retry` retries exactly what `is_retryable` says today (`retry.py:130-137`, the "SDK never retries on its own" promise). A test pins the default.
  - Journal opt-in, explicit and caller-owned. **Rejected:** an implicit journal inside the client. Implicitly keeping every signed step across calls adds unbounded state to a stateless client, hides resends from the adapter that owns the protocol choreography (seam-adapters' core owns re-send and re-challenge per §7), and would re-send another participant's step, which the runtime forbids ("A participant can only resend its own messages").
  - Thunks re-invoke the original client method, so a resend re-signs with a fresh challenge and a fresh ticket. The message id is over the payload, so the resend is idempotent.
  - The journal is bounded by session lifetime and holds no secrets beyond what the caller already passed. Document it as not thread-safe across sessions: one journal per session.
- **Edge cases:**
  - A resend itself gets STEP_GAP again: only one round is allowed, then the original error is raised.
  - A resend gets `Duplicate`/OK: that is success, keep going.
  - The journal is empty when STEP_GAP arrives: just retry the call once.
  - A seal call that refuses with EXPIRED after a resend round: the budgets are independent.
  - `last_step_held` larger than every recorded `step_no`: resend only the unacked (no step_no) entries.
  - The async helper (`with_session_retry_async`) must behave identically.
- **Acceptance:** a fake-server test per arm (Python sync, Python async and TS). Each asserts the exact call sequence: the resent calls in order, then the retried call. There is also a budget-exhaustion test per arm that raises the original typed error, and a test that EXPIRED and LOST never invoke an outage callback.
- **Tests:** `python/tests/test_steps.py`, `test_retry.py` additions; `ts/tests/steps.test.ts`, `retry.test.ts` additions.
- **Docs:**
  - README retry section (`:656`, `:777-800`);
  - `retry.py:1-22` docstring;
  - COMPATIBILITY retry rows.

### P5 — Docs, CHANGELOG, release readiness
- **Status:** DONE (citation anchors in COMPATIBILITY / DECISIONS / PROGRESS shifted with the new CHANGELOG and client.py lines)
- **Delivers:**
  - CHANGELOG `## Unreleased`, with the BREAKING session-id refusal at the top, the locator, the step position, the journal, the refusal classification, and the note that verify v7 follows in a second PR.
  - COMPATIBILITY: a runtime 0.162.0 section, with what is live and what is forward-compatible until F3/F6.
  - README.
  - `plans/README.md` index.
  - No version stamp: the release workflow stamps 0.162.0.
- **Depends on:** P1 to P4.
- **Acceptance:** all local gates are green.
  - Python: ruff check + format, then pytest.
  - TS: typecheck, build, test.
  - `go test ./...`
  - Java and Kotlin: `./gradlew test`.
  - `cargo test`, clippy `-D warnings`, `fmt --check` in verify (it changes in P1: `epoch_commit`).
  - The contract gate exits 0, and the vendored spec is CURRENT.
  - `test_compatibility_citations_resolve.py` is green.

## Long-term posture
- **One-way door: SDK refuses non-v7 ids.** This was approved upstream (D2, owner 2026-11-29) and is frozen at T1, so it is not re-litigated. It is reversible in the SDK itself (a release), but downstream adapters move with it.
- **Decision id v2 parser accepting v1.** This is a T1 bridge. v1 retires when the runtime stops emitting it (F3 or later). Removing v1 acceptance is a T2-era SDK change; it is not a task now.
- **No new dependency in any language.** The UUIDv7 construction is about 15 lines and fixed by RFC 9562, and the vectors keep the five languages honest.
- **Debt avoided:** the implicit client journal (see P4).

## Enterprise concerns
- **Failure domain.** Gate EXPIRED and LOST must never reach a FAIL_OPEN path. This is enforced by the P3 predicate plus the P4 test, in every language that classifies.
- **Observability.** The typed errors keep the original `ErrorInfo`. The retry helper exposes `on_retry(kind, attempt)`, so the adapters can log RESEAL, NEW_ATTEMPT, RESEND and RECHALLENGE.
- **Rollback.** Pin SDK 0.159.0. Runtime 0.162.0 still accepts v4 ids, so a rollback is safe until F3.

## Open questions (decided, Opus; logged at implement)
1. Is the client-side ±5-minute window check left out? **Yes**: it is measured on the leader's clock. UNCONFIRMED-reversible.
2. Is the journal opt-in or implicit? **Opt-in** (P4 rationale). UNCONFIRMED-reversible.
3. Do Go, Java and Kotlin get id primitives and refusal predicates, but not session clients? **Yes**. "All five" is read at the primitive level, because the three languages have no session client (`README.md:458`), and building three session clients is out of the brief. UNCONFIRMED-reversible.
4. Is the "re-order" refusal not modelled, because no reason exists? **Yes**. `STEP_GAP` is the only step refusal defined; there is no invented name. Noted for wave 13.
5. Does verify v7 ship in PR 2? **Yes**: leader ruling (A), 2026-11-30, settled.

## Plan review
- **Round 1** (fresh Opus, 2026-11-30): **REVISE**, 15 items, all applied:
  1. v1 decision ids keep the legacy P4 session rule (P2);
  2. the re-pin forces verify-crate edits — `epoch_commit` arm + seam-verify 0.13.0 moved into P1, P5's "verify untouched" corrected;
  3. Java/Kotlin flat-package paths;
  4. locator validation mirrors `ChainKey::new` check for check;
  5. re-challenge rebuilt on `RetryDecision(fresh_challenge=True)`;
  6. nonce texts demoted to a hint, `REFUSAL_UNRECORDED` dropped from refused-challenge;
  7. HTTP path dropped;
  8. retry default pinned unchanged;
  9. journal records OK + ambiguous only, clears on commit terminal;
  10. RESEAL/NEW_ATTEMPT one action, commit-only;
  11. `validate_flow_id` never on read paths;
  12. part-count dispatch + 4-part vector;
  13. CHANGELOG Unreleased everywhere;
  14. downstream pin-raise requirement in COMPATIBILITY;
  15. both locator carriers, TS bigint.
- **Round 2:** not run — every round-1 item was a concrete, anchored correction applied verbatim; no structural change to phase boundaries.
