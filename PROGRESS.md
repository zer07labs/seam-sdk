# PROGRESS — finish-raft/sdk-ci-green (goal finish-raft, task sdk-readers)

Branch off main `148e485`, with #571's commit `7192a76` merged in.
- 2026-12-21 built: `RunDecisions` wrappers (Python sync + aio, TS) and manifests; the aio tenant header on
  streams; the seam-event.v1 pin moved on to seam-runtime#2973; COMPATIBILITY.md quotes seam-adapters' real range.
  Next: one Opus review, CI, then #572 on top. Drafts until the leader has read them.

# PROGRESS — plans/sdk-six-readers.md (goal person-after-route, task T5)

Branch `person-after-route/sdk-six-readers` off main `abb240c`; runtime a7241af (#2816), BSR 02bbefa8.
- 2026-12-15 PR 1 built: regen + field manifest (6 additive lines), Python reader + sign helper + submit_commit
  person_decisions + v7 proof verifier, verify/ 0.19.0 (Gate v3, person rule, `commitment` subcommand). Vectors
  byte-identical (4ba7e272…, 8a7776cc…); G10 records minted by the runtime's own person.rs. Python 4611 pass;
  verify 423 pass, clippy/fmt clean. Next: adversarial review → PR 1 → merge → release follows runtime 0.243.0.
- PR 2 (Go/Java/Kotlin/TS + Go sign helper) after PR 1 merges.

# PROGRESS — plans/w12-stage-b-t2.md (Stage B train T2, PR 1 tolerance; PR 2 removals draft)

Branch `t2/write-path-removals` off main `983e361` (v0.197.0), worktree `/Users/Shared/zer07labs/seam-sdk-t2`. Rust only for PR 1.

## Repo map (w12-stage-b-t2)
(Function names, not line numbers: this PR moves the lines.)
- verify/src/wire.rs — SeamEventPb (tags 3, 25, 34), ChainLocatorPb/Json, ChainRefPb/Json, SeamEventJson, Event + its two parse arms, with_identity, Event::at.
- verify/src/verify.rs — check_kind_payload, check_locator, require_streams, dedup, walk (tag-29 keyed and legacy tenant arms).
- verify/src/main.rs and verify/src/bundle.rs — the two sort_by_key(seq) sites (PR 2); bundle.rs batch_inclusion (sealed link by reference) and verify_bundle (sealed selection).
- verify/src/stage_b.rs — ChainKey::new (locator validity), ChainEnv::parse.
- verify/tests/ — integration tests; verify/tests/goldens/, verify/fixtures/evidence-bundle/ corpora.
- PR 2 only: python/seam_sdk/admin.py and ts/src/admin.ts StreamEvents/ReportEventsConsumed/RedriveEvents request shapes.

## Checkpoints (w12-stage-b-t2)
- 2026-12-05 plan written; Opus review round 1 REVISE (8 items) applied — see plan §Plan review. Phases P1-P4, one PR.
- 2026-12-05 Finalization: whole-PR Opus review PASS (2 minor gaps fixed in a778c8d); reconcile: tag-34 identity CONFIRMED (Opus). Shipping PR 1.
- 2026-12-05 P4 DONE: seam-verify 0.17.0, CHANGELOG Unreleased, D-052, README tag-34 section. Python suite 4221 passed (after citation shift), ruff clean, verify/ cargo all green. Next: finalization (whole-PR Opus review) → reconcile → ship-it.
- 2026-12-05 P3 DONE (inline gate green). Files: verify/src/wire.rs (Event::at + At Display), verify/src/verify.rs, verify/src/bundle.rs. Next: P4 version 0.17.0, CHANGELOG, D-052, full Python suite.
- 2026-12-05 P2 DONE (inline gate green; test proven red on old code). Files: verify/src/bundle.rs. No new assumptions. Next: P3 diagnostics.
- 2026-12-05 P1 DONE (inline gate: verify/ cargo test all green, clippy -D warnings, fmt). Files: verify/src/wire.rs (ChainLocatorPb/Json, tag 34, Event.chain_locator, identity), verify/src/verify.rs (check_locator + walk call + 6 tests). 1 assumption (tag 34 = identity). Next: P2 bundle ptr::eq.
- 2026-12-05 Leader ruling (W52-632): T2 deletes tag 29 too; P9 wipes data. P2 slot-refill dropped (never runs on real data); P2 = bundle ptr::eq only; P3 suffix on tag 34 only.
- PR strategy: one PR (P1-P4); all reversible reader-side changes in one versioned crate.
- 2026-12-05 Report recipient is now `seam-runtime-27` (rt-leader-4), replacing seam-runtime-be. Rules unchanged.

---

# PROGRESS — plans/l1-sdk-req.md (decision-lifecycle-2026-12, L1-sdk-req)

Branch `dl-sdk-req` off main `0ba2cc1` (v0.180.0), worktree `/Users/Shared/zer07labs/seam-sdk-dl-req`. One PR. Stubs: `make generate` (BSR) done.

## Repo map (l1-sdk-req)
- `python/seam_sdk/client.py:706-775` `_credentialed_call`; `:783-829` `run_decision` (presentation, no call-sig); `:1064-1111` `submit_commit` (credentialed, retry=True).
- `python/seam_sdk/aio.py` async twins; `python/tests/test_client_parity.py:28,64` verb + param-name parity.
- `python/seam_sdk/errors.py:669-760` Gate refusal constants, `GateRetry`, `gate_refusal` (prefix rule), `is_gate_outage`, `gate_retry`; `:242-270` `SeamRpcError.reason`/`error_metadata` (Seam domain only). Import-light: no new SeamError subclass.
- `python/seam_sdk/ids.py:58-80` constants/regex; `:150-163` `_v7_refusal`; `:275-324` `_parse_v2`/`parse_decision_id`.
- `python/seam_sdk/__init__.py:252` `__all__`.
- `conformance/v7/decision_ref_vectors.json` `decision_id_cap` (parts_max 85, id_max 128, 4 cases).
- TS: `ts/src/client.ts` `credentialedCall` ~:1460, `runDecision` ~:1557, `submitCommit` ~:1871; `ts/src/errors.ts:434-500`; `ts/src/ids.ts`; `ts/src/index.ts`.
- Go `go/ids/ids.go`, `go/refusal/refusal.go:23-95`; Java `java/src/main/java/com/zer07labs/seam/{SeamIds,Refusals}.java`; Kotlin `kotlin/src/main/kotlin/com/zer07labs/seam/{SeamIds,Refusals}.kt`.
- Contract gate: `scripts/check-contract.sh` (stubs vs manifest only; already lists PrepareDecision + fields).
- Runtime sources (read via `git show origin/main:` in seam-runtime, never its working tree): seam.proto (Decision lifecycle section, RunDecisionRequest, CommitRequest, PrepareDecision); seam-traits lib.rs `GateRefusalCode`/`GateRetryClass`/`GateMetaKey`; seam-types ids.rs `DecisionIdV2::new`; docs/specs decision-lifecycle-api.v1.md, error-model.md "Gate refusals".
- Docs: `COMPATIBILITY.md:171` adapters row; `CHANGELOG.md:17` Unreleased; `DECISIONS.md:3641-3655` "not wired"; `README.md`.

## Checkpoints (l1-sdk-req)
- 2026-12-03 plan written (2 review rounds).
- PR strategy: one PR (brief: one PR; phases share one release and one consumer, L1-adapters-req).
- Risk: P1-P3 complex (public SDK surface), P4+P5 simple (batched gate).
- 2026-12-03 P1 DONE: PASS round 1 (Opus; complex, solo). The v2 cap is in `ids.py`. `errors.py` has the 11-code table, `GateRetryClass`, `gate_retry_class`, `gate_refusal_field` and `is_lifecycle_not_built`, all exported. The COMPATIBILITY adapters row is now `>=0.179.0,<0.180` (moved from P5). Files: ids.py, errors.py, __init__.py, test_refusals.py, test_decision_id_cap_vectors.py, test_compatibility_citations_resolve.py, COMPATIBILITY.md. Next: P2.
- 2026-12-03 P2 DONE: PASS round 3 (Opus; complex, solo). Round 1 GAPS: the nonce order was untested, ValueError/RecursionError escaped on case bytes, NOT_BUILT on run_decision was untested, GateCase eq held the caller's mutable dict, and drift was unflagged. Round 2 GAPS: the mappingproxy broke deepcopy/pickle/asdict. `_lifecycle.py` is new; `prepare_decision` and the five Gate params are in client.py and aio.py; PrepareDecision is in `_REPLAY_GUARDED`; GateCase, GateUnit, GateAnswer, InvalidGateRequestError, CASE_NUMBER_MAX and BUSINESS_EVENT_ID_MAX_BYTES are exported. Tests: test_lifecycle_request.py, plus PrepareDecision in the CALLS/refresh/unrecorded tables. Next: P3 (TS).
- 2026-12-03 P3 DONE: PASS round 3 (Opus; complex, solo). Round 1 GAPS: Node `Buffer.slice` aliased the case/answer bytes; `caseJson` was a mutable array on a frozen object; symbol/non-enumerable keys were dropped silently; JS-only shapes were untested; null options were not treated as absent. Round 2 GAPS: the escaped-duplicate test resolved its escape in the JS literal. Files: ts/src/{lifecycle,client,errors,ids,index}.ts, ts/tests/{lifecycle_request,decision_id_cap,refusals,unit_plumbing}.test.ts, COMPATIBILITY.md and PROGRESS.md citations re-anchored. Next: P4+P5 (simple, batched).
- 2026-12-03 P4 DONE: PASS round 2 (Opus; simple, batched with P5). Round 1 GAPS: a dropped PAUSED row passed, because the table test's wire word was `wait`; "v1 is uncapped" was untested; a Kotlin comment was stale. Files: go/{ids,refusal}, java and kotlin SeamIds/Refusals plus tests, verify/src/stage_b.rs, verify/tests/stage_b_vectors.rs, verify/DECISIONS.md D-051, seam-verify 0.16.0.
- 2026-12-03 P5 DONE: PASS round 2 (Opus; simple, batched with P4). Round 1 GAPS: the CHANGELOG named a non-existent `AsyncSeamClient`; the §2 placement was unrecorded; a DECISIONS quote had no referent; the +47 citation shift rewrote past PROGRESS narrative. Round 2 left one off-by-one citation (3617→3618), fixed and checked by hand. /reconcile: both L1-sdk-req ASSUMPTIONS entries CONFIRMED by Opus, none is a one-way door. Files: CHANGELOG, COMPATIBILITY, README, DECISIONS, DEFERRED, ASSUMPTIONS, PROGRESS. Next: finalization.
- 2026-12-03 Finalization: Fable public-API review CHANGE-BEFORE-SHIP (4 items, all applied: Python `GateRetryClass.__str__` = wire word; `GateUnit`/`GateAnswer` keyword-only; Go constants `RetryClass*`; Rust `DecisionIdV2Error` `#[non_exhaustive]`). Final Opus verify round 1 GAPS: (A) these checkpoints sat outside this block; (B) no test that a signed commit's call signature covers the Gate fields; (C) no live NOT_BUILT test. Fixed: moved here; `test_the_commit_signature_covers_the_gate_fields_on_both_attempts`, `test_a_prepared_answer_flows_from_prepare_decision_into_the_commit`; live `test_the_gate_request_half_is_refused_not_built_by_a_runtime_before_l1` (Python) + TS twin in `integration.test.ts`, run by the CI integration lane against seamd:main.
- 2026-12-03 Ship gate: Opus GAPS round 1 (Go/Java/Kotlin told callers to take the fallback themselves; fixed df11322), PASS round 2. pushed dl-sdk-req df11322. PR #518 opened: https://github.com/zer07labs/seam-sdk/pull/518

## Checkpoint — VERSION_DRAINED port (seam-sdk#451 rebased; paired with runtime 0.185.0)
- 2026-12-03 Re-implemented 9c9bf63 (`dc2/version-drained`, built on 0.124.0) on main 0.181.0 as branch `dc2/version-drained-v2`, worktree `/Users/Shared/zer07labs/seam-sdk-dc2-drained-v2`. Same wire, same behaviour; the reopen wraps only the request build (session-id and Gate-field checks stay before the first challenge). Held: do not merge until the successor of seam-runtime#2093 (DC2 S5) merges and its version is on the BSR. DECISIONS D-VERSION-DRAINED (2026-12-03).
- 2026-12-04 Armed: seam-runtime#2382 (DC2 S5) merged as 508f2babc, released 0.185.0, module on the BSR (proto comment-only). Wire and same-id reopen re-checked against 508f2babc (`grpc.rs`, `live_fence.rs` drain-floor tests). Merged main (0.184.0) in; "held" wording now names 0.185.0. Gates green: Python 4085, TS 931, Go, Java, Kotlin, contract exit 0. Ship gate: Opus, code PASS (gaps were push/PR-body/this checkpoint).

---

# PROGRESS — plans/security-q1.md (security-hardening W0, Q1)

Branch `security-q1-tls-seed-keyperms` off main `44e1373`. One PR. Plan: `plans/security-q1.md`.

## Repo map (security-q1)
- `python/seam_sdk/client.py:387-411` `SeamClient.connect` (channel choice); `:241-262` `Agent` (seed attr, repr seed-free).
- `python/seam_sdk/aio.py:189-207` async `connect` (`grpc.aio.*_channel(..., interceptors=)`).
- `python/seam_sdk/admin.py:435-478` `SeamAdminClient.connect` (bearer/DPoP interceptor over channel).
- `python/seam_sdk/identity.py:164-191` `_read_and_validate` (shared by `load_identity_file` :93 / `load_identity_facts` :112); `:54` `IdentityFileError`.
- `python/seam_sdk/errors.py` — import-light, roster-diffed by seam-adapters: add NO SeamError subclass.
- `ts/src/client.ts:292-348` `Agent`; seed readers :213, :285, :1173, :1265; `connect` :1140; `SeamClientOptions`.
- `ts/src/admin.ts:343` `SeamAdminClient.connect`, `AdminConnectOptions`.
- `ts/src/identity.ts:218-247` `readAndValidate`; `:304` `identityFileBody(agent.seed…)`.
- `ts/src/index.ts` public exports.
- `go/identity/identity.go:219-230` `readAndValidate`; Java `java/src/main/java/com/zer07labs/seam/IdentityFile.java:282-303`; Kotlin `kotlin/src/main/kotlin/com/zer07labs/seam/IdentityFile.kt:171-226`.
- Fixture-loading tests (need 0600 temp copies): `go/identity/identity_test.go`, `java/.../IdentityFileTest.java`, `ConformanceTest.java`, `kotlin/.../IdentityFileTest.kt`, `ConformanceTest.kt`, `ts/tests/identity_file.test.ts`, `python/tests/test_identity_file.py`.
- Docs: `README.md:752-754` TLS bullet; `go/README.md:41-42`; `CHANGELOG.md` Unreleased; `COMPATIBILITY.md`; `CLAUDE.md` rollback floor.

## Checkpoints (security-q1)
- 2026-12-01 plan written; consumer sweep done (Q-3/Q-4 decided).
- 2026-12-01 P1 DONE 28ee16b: Python TLS by default (`_transport.py`, allow_insecure in client/aio/admin).
- 2026-12-01 P2 DONE f5f1aec: TS InsecureTransportError + assertTransportSecurity in SeamClient/SeamAdminClient.connect.
- 2026-12-01 P3 DONE 21a34da: TS Agent `#seed` + `seed()` copy; toJSON/inspect AID-only.
- 2026-12-01 P4 DONE 1dda7df: key-file mode refusal (libpq rule) in Python/TS/Go/Java/Kotlin; fixtures 0600.
- 2026-12-01 P5 DONE 62b2a2b: CHANGELOG/README/COMPATIBILITY/CLAUDE.md rollback floor; 46 citations remapped.
- Gates: pytest 3764 pass/79 skip, ruff clean; TS 861 pass/0 fail, typecheck clean; go vet+test ok; java+kotlin gradle ok; contract exit 0. Tier: Opus throughout; no Fable needed (all reversible by pin).
- 2026-12-01 Final verify (Opus) FAIL x1: `dns://[::1]/evil.com` classified loopback (authority = DNS server only). Fixed: only empty-authority `dns:///` qualifies; 4 remote cases added. Stale P4/Q-3 plan text aligned to the libpq rule as built. pytest 3768 pass.

---

# PROGRESS — plans/post-onboarding-sdk-asks.md

Checkpoint trail and repo map for #275 (B-SDK-REFRESH) and #274 (B-CORE-FACTS). The plan is
`plans/post-onboarding-sdk-asks.md`. Anchors were taken at `f1d112d`.

## Repo map

- `python/seam_sdk/client.py`: sync client.
  - `authorize` refresh-once retry is at :389-392, `_refresh_ticket` at :416, `_ticket_for` at :450, `_credential_md` at :458.
  - The credentialed verbs run from :396 to :1110.
  - The `DEFAULT_TIMEOUT_S` note at :85-107 claims "never retries".
- `python/seam_sdk/aio.py`: async twin.
  - Retry at :273-276, `_refresh_ticket` at :297, `_credential_md` at :326.
  - The docstring at :3-4 claims "never retries".
- `python/seam_sdk/_authorize.py`: `TicketCache` at :73-99, `credential_metadata` at :250-271 (the `x-seam-ticket-bin` / `x-seam-call-sig-bin` headers).
- `python/seam_sdk/errors.py`: `UnauthenticatedError` at :444, the status mapping at :487, and the "never retries" docstring at :467.
- `ts/src/errors.ts`: the "never retries" docstring at :282.
- `python/seam_sdk/identity.py`:
  - `LoadedIdentity` at :37-54.
  - `load_identity_file` at :57-105. It decodes the seed at :87.
  - `create_identity_file` at :108-187.
  - Schema v1 has no `aid`.
- `python/seam_sdk/__init__.py`: public exports, identity at :65-98.
- `python/tests/test_credential_wiring.py`: `_Recorder` / `_AioRecorder` at :47/:65, every-verb credential tests.
- `python/tests/test_authorize.py`: real-gRPC `FakeSeam` at :46 (Admission and Authorization only), `fail_next_unauthenticated`, refresh tests at :295 and :307.
- `python/tests/test_ticket_lifecycle.py`: coalescing and `busy_server` at :38 (Admission and Authorization servicers only, :46-47), mass revocation at :78 and :122.
- `python/tests/test_identity_file.py`: round trip, 0600, symlink, env pointer, malformed parametrize at :155.
- `python/tests/test_client_parity.py`: checks that sync and aio expose the same public verb set.
- `python/tests/test_integration.py`: live deny-plane credentialed read at :326.
- `ts/src/client.ts`:
  - `authorize` retry at :770-776, `refreshTicket` at :817, `credentialHeaders` at :841-862.
  - The verbs run from :869 to :1385.
  - The note at :60-75 claims "never retries".
- `ts/src/identity.ts`: `loadIdentityFile` at :84, `createIdentityFile` at :173.
- `ts/src/index.ts`: TS public exports.
- `ts/tests/unit_plumbing.test.ts`: refresh tests at :549/:581, the fake's `UnauthenticatedError` at :244, `deferRejections` at :248.
- `ts/tests/identity_file.test.ts` plus `ts/tests/fixtures/identity_v1_python.json`: the exact key list is at :103, the cross-language byte test at :226.
- `go/identity/identity.go` plus `identity_test.go`: `LoadIdentityFile` at :66, `CreateIdentityFile` at :128. No client exists (`go/crypto/agent.go:111`).
- `java/src/main/java/com/zer07labs/seam/IdentityFile.java` plus `IdentityFileTest.java`: `load` at :84, `loadResolved` at :94, `create` at :176.
- `kotlin/src/main/kotlin/com/zer07labs/seam/IdentityFile.kt` plus `IdentityFileTest.kt`: `load` at :67, `create` at :138.
- `README.md`:
  - :502-504 is the `authorize` refresh note.
  - :544-545 are the shim rows.
- `COMPATIBILITY.md`: :206-224 holds the shims-not-clients note and the identity/credential table.
- `CHANGELOG.md`: `## Unreleased` at :17.
- `DECISIONS.md`: :2660 is the 2026-10-18 entry "SDK never retries" / "Go/Java/Kotlin have no retry logic".
- `ASSUMPTIONS.md`: :1423 says "never retries at all".

PR strategy: one PR for all four phases, closing #275 and #274 — the org's Actions-budget rule asks for one PR per change set, every phase is reversible, and the phases still land as separate commits for review.
Risk tiers: all four phases are complex (P1 lays the helper P2 builds on; P2 retries network writes; P3 changes the on-disk format; P4 adds public API), so each one gates alone.
Execution: each phase is written by a dedicated Opus executor agent on `feat/post-onboarding-sdk-asks`, keeping the main thread lean; a separate fresh Opus agent verifies each phase.

## Phase log

### Authorize D2 verifier row · 2026-11-26 (plans/archive/authorize-d2-verify-policy-deny.md)

- Phase 1: DONE (local). `commit.policy_deny` in the denial domain (Confidential). Spec copies re-vendored @
  `08503f90e`. Runtime vector `entry_domains.d2.jsonl` re-captured from a git-archive export. seam-verify 0.8.0.
  Without the row, the D2 stream is REFUSED under `--issuer` (UNCOVERED ENTRY). With it, the stream
  authenticates: 20 entries recomputed, 0 uncovered.
- Gates: verify `cargo test`/clippy/fmt green; Python 3291 passed; contract exit 0 (after `make generate`);
  vendored spec OK; independence OK.

### Flows W5 clients · 2026-11-23 (plans/archive/flows-w5-clients.md)
- P1-P4 executed on `feat/flows-w5-clients`. Gate:
  - pytest 3238 passed / 73 skipped; ruff clean;
  - TS 738 passed;
  - Go vet/test clean;
  - Java and Kotlin `CommitmentDigestV6Test` 14/14 each, full suites green (JDK 17 at /opt/homebrew/opt/openjdk@17);
  - verify 296 passed, clippy and fmt clean, independence OK, publish dry run 0.6.0 OK;
  - check_vendored_spec OK.
- Independent Opus review: PASS, no blockers. Took all 4 should-fix items:
  - projection-beside-trailers refuses under one rule name in every port;
  - `--chain` keeps invalid-key entries, so they fail the run;
  - refusal-path tests in TS, Go, Java, Kotlin, Python and Rust;
  - docstring and leading-zero nits.
  Re-gated: pytest 3243 passed / 73 skipped, TS 738 passed, Go ok, Java 148 / Kotlin 149 tests 0 failed, verify 296 passed (clippy and fmt clean).

### Finalization · 2026-10-19
- **Gate (clean, after `make generate`):** pytest 1985 passed / 30 skipped (3 of the skips are `test_packaging`, which errors under `SEAM_REQUIRE_WHEEL_BUILD=1` locally only: the project venv has no pip, so the builder falls back to the system pip3 and builds `UNKNOWN-0.0.0`; in a pip-equipped venv with `SEAM_REQUIRE_WHEEL_BUILD=1` all 10 pass); ruff clean; TS 362 passed / 15 skipped; Go vet/test/gofmt clean; Java and Kotlin green; check-contract exit 0; sibling quotes 3/3; scripts/test_*.py guards all green.
- **Wheel smoke:** built `seam_sdk-0.48.0` wheel, installed in a fresh venv, imports, derives, and `load_identity_facts` reads `identity_v1_aid_python.json`.
- **verify/:** fmt and clippy clean; `cargo test` cannot link on this workstation (macOS SDK 27 tapi), untouched by this branch.
- **Seam tests added:** create → facts → full loader → bound client's refresh admits as and re-caches under the file's AID (`test_credential_refresh.py`, sync + aio, a read and a submit; `unit_plumbing.test.ts`, the same).
- **Docs:** plan status DONE; README Java/Kotlin rows name `loadFacts`.

### Phase 4 — Seed-free identity-facts loader (5 languages) · 2026-10-19
- **Verdict:** PASS in 1 round. Verifier: **Fable**, because the phase is critical: it adds public API in five languages.
- **Follow-ups closed before commit:** both assumptions CONFIRMED; Go `0x` seed case added; seedDecoder hook made volatile; the derive path zeroes the seed.
- **Gate:** pytest 1981 passed; ruff clean; TS 361 passed; Go, Java and Kotlin green; check-contract exit 0.
- **Next:** finalization (§4).

### Phase 3 — Record the AID in the bootstrap file and verify it on load (5 languages) · 2026-10-19
- **Verdict:** PASS in 2 rounds. Verifier: Opus (fresh agent each round).
  - Round 1, GAPS: the criterion-4 test would skip in CI's shallow clone (fixed by vendoring the f1d112d loader with a blob-hash pin); no #262 notice yet (deferred to after merge); Go/Java/Kotlin did not load the shared fixture (added).
  - Round 2: PASS.
- **Gate:** Python 1951 passed / 30 skipped; ruff clean; TS 337 passed; Go vet/test/gofmt clean; Java 55/55; Kotlin 54/54; check-contract exit 0; citations 608 passed.
- **AWAITING:** after merge, the main loop posts a comment on seam-adapters#262 about the optional `aid` key. That is an issue comment, not a code write.
- **Next:** Phase 4.

### Phase 1 — Refresh-once on credentialed reads and `report_outcome` · 2026-10-19
- **Verdict:** PASS in 1 round. Verifier: Opus (a fresh agent; the phase is complex but has no one-way door).
- **Files:** python/seam_sdk/{client,aio,errors}.py, ts/src/{client,errors}.ts, python/tests/{test_credential_refresh (new),test_authorize,test_ticket_lifecycle,test_integration}.py, ts/tests/unit_plumbing.test.ts, README, COMPATIBILITY, CHANGELOG, DECISIONS, ASSUMPTIONS.
- **Gate:** pytest 1842 passed / 26 skipped; ruff clean; TS 317 passed; check-contract exit 0; sibling quotes 3/3.
- **Minor verifier notes, folded into Phase 2:** TS tests for an explicit credential on a bound client and for retry:false; the aio mixed-coalescing test should assert each result.
- **Next:** Phase 2.

### Phase 2 — Refresh-once on the seven `submit_*` steps · 2026-10-19
- **Verdict:** PASS in 1 round. Verifier: Opus (fresh agent). Four follow-ups closed before commit: a ticket-changed check in 4(d), DECISIONS wording on the evidence, historical PROGRESS citations restored, and a FAILED_PRECONDITION docstring line. Next: Phase 3.
- **Files:** python/seam_sdk/{client,aio}.py, ts/src/client.ts, python/tests/{test_credential_refresh,test_authorize,test_ticket_lifecycle,test_integration}.py, ts/tests/{unit_plumbing,integration}.test.ts, README, COMPATIBILITY, CHANGELOG, DECISIONS (D-SUBMIT-RETRY), PROGRESS (citations remapped into the shifted sources).
- **Live:** criterion 4 run against a `seam-grpc` built from seam-runtime `origin/main` in the credential-only posture (Python 12 passed / 1 skipped; TS 8 passed). The sweeper case is skipped with its reason: the 30 min session TTL has no override.
- **Phase 1 verifier notes:** closed (TS explicit-credential and retry:false tests; aio mixed test asserts each result).
- **Next:** Phase 3.

---

# PROGRESS — `plans/post-adoption-hardening-and-acdp-readiness.md`

Checkpoint trail and repo map for the post-adoption hardening / ACDP P1a readiness workstream.
`/implement` writes a block per phase; a resumed run reads this instead of re-scanning the repo.

**Plan:** [`plans/post-adoption-hardening-and-acdp-readiness.md`](plans/archive/post-adoption-hardening-and-acdp-readiness.md)
— 10 phases. (Phase 9 was BLOCKED on `seam-runtime` ACDP P1a Phases 4 and 6 when this plan was written; both merged 2026-08-31 and it is now DONE.)

**Execution order ≠ numbering:** 1 → 6 → 7 → 10 → 3 → 4 → 5 → 2 → 8. **Phase 6 runs immediately after
Phase 1** per its own Sequencing block: it depends on nothing and is the only phase guarding a hazard that
fires on every release — and releases follow the runtime, five in the three days to 2026-08-31, with zero
floor/gencode headroom. Phase 1 cannot yield to it because it syncs the checkout and establishes this file.
Phase 9 was not attemptable when this was written; the upstream merges on 2026-08-31 unblocked it and it is DONE.

**PR strategy — 3 PRs.** Chosen over one big PR because the phases have genuinely different review
audiences, and over one-PR-per-phase because several phases are too small to review alone.
1. **Phases 1, 6, 7, 10** — publish integrity + tracking state. Ships first: it carries the only
   actively-firing hazard.
2. **Phases 3, 4, 5** — the unwired field, closing #50, and the gate that missed it. One story;
   splitting the instance from the class would make each half look smaller than it is.
3. **Phases 2, 8** — the cross-repo asks (drafted unfiled, filed once the restriction below was
   lifted mid-run — see Phase 2's log entry) and the vendored-citation guard.

**Scope restriction (user-set, 2026-08-31):** seam-sdk only, at plan time. No writes and no issue
actions in any sibling repo. Under this restriction, Phase 2 wrote its asks and would have left them
**UNFILED** — recorded again in that phase's log entry so the gap would stay visible. **The
restriction was lifted mid-run by the user**, and both asks were filed:
[seam-runtime#525](https://github.com/zer07labs/seam-runtime/issues/525) and
[seam#26](https://github.com/zer07labs/seam/issues/26) — see Phase 2's log entry below for the full
filing record. This line is corrected, not deleted, because the disagreement already cost something
real: the audit brief that produced `plans/gate-blindness-hardening.md` asserted the asks were left
unfiled, reading it from this header rather than from Phase 2's log.

**Hard constraint — clean-room, stated precisely.** This repo's digest implementations
(`python/seam_sdk/crypto.py`, `ts/src/crypto.ts`, `verify/src/verify.rs`) are transcribed from the
**published spec only, never from the runtime's Rust** — that is the claim at `verify/DECISIONS.md:113-117`,
and four independent implementations agreeing is only evidence because none read the others. So:
`../seam-runtime/crates/**` **Rust sources are never read**. `crates/seam-api/proto/**` is the *published
contract* and **is** read — `Makefile:27`'s `generate-local` target does exactly that via `buf`. Permitted
sibling reads: the protos via `buf`, `../seam-runtime/docs/**`, `../seam-runtime/plans/**`,
`../seam-runtime/scripts/**`, `../seam/docs/**`.
> The previous wording of this line ("`../seam-runtime/crates/**` is NEVER read") was over-broad and
> contradicted `Makefile:27`. Phase 1 corrects it wherever else it appears.

> The previous occupant of this file tracked `plans/record-digest-v3.md`, which is **delivered** —
> Phases 1-8 complete, the Phase 6 blocker explicitly cleared at `plans/archive/record-digest-v3.md:666-669`,
> and issue [#56](https://github.com/zer07labs/seam-sdk/issues/56) closed 2026-08-25. That file's own
> header here still said "Phase 6 BLOCKED", which was stale. **Phase 1 of this plan verifies that
> delivery against code — not against its status table — and completes the archive.** The previous
> checkpoint trail lives in git history (`git log -p -- PROGRESS.md`); nothing here carries over.
>
> **Done in Phase 1 (2026-08-31).** Delivery was verified against this tree — `record_digest_v3` (since the
> protocol pass, `record_digest_v4`) at `python/seam_sdk/crypto.py:1199`, `ts/src/crypto.ts:1434`, `verify/src/verify.rs:648`; the 6a/6b
> streamed arms live at `python/seam_sdk/admin.py:141` and `ts/src/admin.ts:163`; KATs at
> `conformance/vectors.json:70` — and the plan is now `plans/archive/record-digest-v3.md`.
> `plans/authorize-single-canonicalization.md` turned out to be delivered too (issue #60, closed
> 2026-08-25) and had **no index row at all**, so it was archived in the same pass. Delivery PRs:
> [#58](https://github.com/zer07labs/seam-sdk/pull/58) and [#63](https://github.com/zer07labs/seam-sdk/pull/63)
> for record-digest-v3, [#68](https://github.com/zer07labs/seam-sdk/pull/68) for authorize.

## Repo map

| Path | Purpose / relevance |
|---|---|
| `python/seam_sdk/_collective.py:99` | `collective_outcome_of(resp: Union["pb.DecisionResponse", "pb.SessionStep"])` — fail-closed decode. **Phase 3 DONE**: widened to the union. `:1-30` documents why raw field access is unsafe (optional presence + `UNSPECIFIED` == 0 ⇒ a naive negative test allows on every unknown value). |
| `ts/src/client.ts:544` | `collectiveOutcomeOf(resp: DecisionResponse | SessionStep)` — the TS twin. **Phase 3 DONE.** It needed a real union: protobuf-es brands messages, so passing a `SessionStep` is a *compile error* today (reproduced: `TS2345`, `$typeName` mismatch). `:169-174` `UnknownCollectiveVerdictError(rawValue, decisionId: string)` — **required** `string`, so `:229`'s `resp.decisionId` became `resp.decisionId ?? ""`; a verifier mutation removing that coalesce reddens a test, so it is load-bearing, not decoration. |
| `ts/gen/seam/api/v1/seam_pb.ts` | Branded `SessionStep = Message<"seam.api.v1.SessionStep"> & {…}` — the reason Phase 3's TS half is a hard block, not a typing nicety. Also carries `collectiveOutcome?` on the same branded type. Cited by symbol, not by line: this is a generated, gitignored file, and a line number into it is correct only until the next `make generate`. |
| `python/seam_sdk/_gen/seam/api/v1/seam_pb2.pyi` | `SessionStep.collective_outcome` in the Python stubs — generated, never surfaced. Cited by symbol for the same reason as the row above; it carried `:289,297` until round 3, in direct violation of that rule and of `test_no_document_line_anchors_into_a_generated_file`, which it evaded **only** because a comma-list matches `CITATION` not at all. The rule was stated one row up and broken the next. |
| `python/seam_sdk/client.py:1109`, `ts/src/client.ts:2135` | `submit_commit` / `submitCommit` return a `SessionStep` — the caller Phase 3 exists for. |
| `python/tests/test_collective_outcome.py`, `ts/tests/collective_outcome.test.ts` | `DecisionResponse` cases only. **Phase 3** adds the `SessionStep` cases (absent ⇒ none; `UNSPECIFIED` ⇒ raise; unknown ⇒ raise; non-commit step ⇒ none). Drive red first. |
| `python/seam_sdk/client.py:1009` + `python/seam_sdk/client.py:1064` · `python/seam_sdk/aio.py:733` + `python/seam_sdk/aio.py:788` · `ts/src/client.ts:1983` + `ts/src/client.ts:2044` | `submit_evaluation` / `submit_objection` — **already delivered** by `c49d005`. Do not re-plan. Written as six separate citations rather than three comma-lists, because a comma-list matches `CITATION` **not at all**: `` `…:723,759` `` was wrong twice in a row — once before this phase and once *inside the commit whose message claims it shifted every citation below `:239`* — and nothing ever said so. |
| `python/seam_sdk/client.py:1045-1046` · `python/seam_sdk/aio.py:771-772` · `ts/src/client.ts:1896` | `confidence` presence mapping — `None` ⇒ field-absent, never `0.0`. Correct in both languages; pinned by `python/tests/test_evaluation_confidence.py:55,64,87,100` and `ts/tests/evaluation.test.ts:59,70,85,93`. |
> **Read every row below as *as at plan time*, 2026-08-31, unless the row says otherwise.** Some
> were updated mid-run and some were not, which is worse than either — an unstamped map invites a
> reader to treat a stale row as current. The rows known to have moved since are corrected inline.

| `python/seam_sdk/_authorize.py:179,223` | `AuthorizeRequest.subjects` — one shared builder feeds sync + aio + TS. Delivered; tests at `python/tests/test_authorize.py:639,646`. |
| `scripts/check-contract.sh` | The contract-freshness gate. `:192` probe 1 (one named RPC) · `:196-210` probe 1b and `:212-226` probe 1c (hardcoded names; 1b includes **two `seam.api.v1` field names**, `call_sig` and `on_behalf_of`, at `:205-206`) · `:228-241` probe 2 (**exactly four hardcoded field names, all on `seam.event.v1`**; `STREAM=1` hardens) · `:242-247` probe 3 (`EVENTS=1`) · `:249-275` probe 4 (RPC set comparison, both directions). Every field probe names a *pre-existing* field, so **a new message field is invisible to all of them — that is the hole Phase 5 closes.** Extractors to mirror: `:158-161` `rpcs_python` (greps `_pb2_grpc.py`), `:163-166` `rpcs_ts` (greps `@generated from rpc`), `:173-188` `--write-manifest` (**writes from Python only**, preserves the header verbatim), `:88-97` the exit-3 no-stubs guard. |
| `contract/rpc-manifest.txt:62-63` | Declares `SubmitEvaluation`/`SubmitObjection`. The model Phase 5 mirrors one level down. |
| `contract/field-manifest.txt` | **Phase 5 creates.** Whole-surface `seam.api.v1` field declaration (measured: **223 fields over 65 messages** — both extractors agree exactly, given the `_FIELD_NUMBER` rule in the row below), set-compared per language both directions, `--write-manifest` escape. Also the ACDP tags-7-10 tripwire. **As shipped: 228, not 223** — the plan measured the surface before ACDP reached the BSR. |
| `python/seam_sdk/_gen/seam/api/v1/seam_pb2.pyi` | `AuthorizeRequest.FeaturesEntry` / `RunDecisionRequest.FeaturesEntry` — **synthetic map-entry messages Python emits and protobuf-es does not**. Phase 5's extractors must exclude them **by nesting, not by the `*Entry` name** — `AuditEntry` is a real top-level message (cited by symbol: this tree regenerates). `.pyi` carries **no `oneof` grouping at all** (and `seam.api.v1` has zero `oneof`s). |
| `python/seam_sdk/_gen/seam/api/v1/seam_pb2.pyi` | **`__slots__` is NOT the field list.** `ResumeRequest`/`AdminResumeRequest` carry a proto field named `raise`; the `.pyi` generator cannot emit a Python keyword, so `__slots__` omits it and only `RAISE_FIELD_NUMBER` survives. Measured: `__slots__` = 221 fields, protobuf-es = 223. **Phase 5 must extract from `<NAME>_FIELD_NUMBER: _ClassVar[int]` lowercased** — that reconciles both sides at 223 with zero diff. |
| `contract/wire-framing.json:31-33` | `_comment`: a bump is **NOT** for an additive proto field or a new RPC verb. Do not touch it for ACDP. |
| `.github/workflows/publish.yml:321` | `make generate` **again at publish time**, against unpinned plugins — the open half of #52. `:390-401` pre-upload smoke installs protobuf *unconstrained*, so the skew is invisible to it; `registry-smoke` (`:519`) likewise. Measured at planning: `grep -rn protobuf .github/workflows/` yielded **one** hit, a prose comment — no workflow pinned protobuf anywhere, so nothing caught the skew. **Phase 6 closed that** (DONE 2026-08-31): the same grep now yields 17, and `.github/workflows/publish.yml:428` installs the built wheel with `protobuf==$FLOOR`. The declared floor and the emitted gencode are both **7.36.0** (`python/pyproject.toml:50`, `python/seam_sdk/_gen/seam/api/v1/seam_pb2.py`'s `Protobuf Python Version` header — cited by symbol, not by line, since it is a generated, gitignored file) — zero headroom, which is why this phase ran first. |
| `.github/workflows/publish.yml:63-148` | `ci-green` — resolves every `ci-ok` conclusion for the tagged commit. Sound: `:107` still-running ⇒ `pending`, `:117-126` one-green-cannot-mask-one-red, `:143-148` timeout is a refusal. `:192`/`:285` gate both npm and python. **Must not regress.** |
| `.github/workflows/publish.yml:150-188` | `version-check` — tag vs in-tree versions. It had **no branch-ancestry check** (`.github/workflows/ci.yml:19` runs on every branch push, so a tag at a green feature-branch commit published cleanly); **Phase 6 added one at `:176`**, which is inside this row's own range. Read the range as the job, not as evidence of the gap — it was widened in round 1 until it contained the very step it is cited for lacking. |
| `buf.gen.yaml:29,31,33` | Unpinned remote plugins — `protocolbuffers/python`, `pyi`, `grpc/python`. The reason the floors are *derived*. Pinning them is **rejected**: `DECISIONS.md:1334`. |
| `python/tests/test_protobuf_floor.py:72,88` | The two pure-file-read assertions Phase 6 runs at publish time. `:29-31` reads only `_gen/seam/api/v1/seam_pb2.py`; `:47-51` **skips** when `_gen` is absent. `:88-99` forces `cap == gencode_major + 1` — this is why "widen the floor" is not a metadata edit. |
| `python/tests/test_grpcio_floor.py:38` | Module-level `import grpc` — matters if Phase 6 runs it in the publish job. |
| `.github/workflows/yank.yml` | `workflow_dispatch`, `dry_run` default `"true"`. A hard **DELETE** (`:91-92`), not a PyPI-style yank. Its token line did **not** strip the cargo token's `"Bearer "` prefix (`.github/workflows/publish.yml:388-390` does) — **Phase 10 fixed it** (DONE 2026-08-31) at `.github/workflows/yank.yml:55-60`, and left the version/format/name filters (`:73-76`) byte-unchanged. `scripts/test_yank_gate.py` now executes the resolution and pins those filters. |
| `COMPATIBILITY.md:187-224` | §3 known-bad table + the "Nothing was yanked" preamble. **Phase 7 added the `0.7.39 – 0.7.43` row** (DONE 2026-08-31) — *not* the hedged `≥ 0.7.40` this row first planned: both edges are proven from CI history, so the hedge was deleted rather than softened. `:181-188` dependency floors · `:203-262` §4a co-installability (`:221-223` machine-read `PROBE-TABLE` marker — columns and order load-bearing; `:227` crewai row, whose Tracking cell linked **#48 and not crewAI#7103** — **Phase 7 fixed this; the cell now links the PR**) · `:328-364` §7 cross-repo coupling, incl. `:337-355` vector origination. **§7 documents `seam-sdk` main → `seam-runtime` CI, *not* a spec-side merge-order courtesy — do not cite it for one.** |
| `python/tests/test_retracted_claims.py:170-184` | Parametrized presence check over `COMPATIBILITY.md`. **Phase 7 added `"0.7.39"`** — the *lower* edge, which is the one a reader is most likely to assume they are outside of — plus two real row guards (`python/tests/test_retracted_claims.py:194-256`), because this parametrize is a substring check and could not fail for a deleted row. `python/tests/test_retracted_claims.py:27-30` globs **every `*.md` in the repo including `plans/` and this file**; `python/tests/test_retracted_claims.py:39-48` are the qualifier markers that make a paragraph "discussing, not claiming". |
| `python/tests/test_compatibility_citations_resolve.py` | Every backticked `file:line` in `COMPATIBILITY.md`/`DECISIONS.md` must resolve; `:61-64,:92` ≥10 each; `:76` sibling paths need a `seam-runtime/` prefix; `:141-172` `ANCHORED` needles must hit **exactly once** within `CITATION_SLACK` (`:176`). **Phase 8** adds the vendored-file rule. |
| `verify/docs/seam-event.v1.md` | Byte-verbatim vendored spec, pinned in its header. **Phase 9** refreshes it whole-file. Source of #73's citation drift. |
| `scripts/check_vendored_spec.py:22-38` | Integrity (`:24-26`) / reachability (`:28-32`) / **currency** (`:34-38`) — fails on staleness by explicit decision. This is what will announce runtime P1a Phase 6 by reddening `spec-pin` (`.github/workflows/ci.yml:646-647`) on every PR. |
| `python/seam_sdk/crypto.py:929-933` | `record_digest_v3` takes `context_digest` as an **opaque 32-byte sub-digest**, deliberately not reimplemented. **This is why ACDP P1a costs the digest layer nothing** — verified: `context_digest` appears only as an input (`:624,668,702`, `python/seam_sdk/admin.py:153`), and no context-provenance formula exists in `python/`, `ts/` or `verify/`. `:386` `_frame` · `:390` `_opt` · `:609` `_opt_bytes` · `:394` `record_digest_v2`. |
| `verify/src/verify.rs:869-875` | `schema_version` dispatch (2 ⇒ v2, 3 ⇒ v3, else refuse); `:837-845` ceiling refusal. P1a keeps `schema_version = 3`, so **no new arm**. |
| `python/tests/test_errors_is_import_light.py:87-100` | `crypto.py` may import only `cryptography`; `errors.py` only `grpc`. seam-runtime's `sdk-digest-parity` gate loads `crypto.py` standalone. **No phase may add an import to either.** |
| `scripts/test_ci_gate.py:79,98,141` | `ci-ok`'s `needs:` must equal the full job set both ways; `ALLOWED_ADVISORY` (the literal is at `:52`, asserted by the test at `:98`) may hold only `{integration, spec-pin}`; `workflow-guards` must stay free of `BUF_TOKEN`/`buf-setup-action`/`make generate` (banned triple at `:191-195`). **Any new CI job must be added to `needs:`.** |
| `scripts/test_publish_gate.py` | Executes `publish.yml`'s extracted `run:` blocks against a stubbed `gh`. **Phase 6** extends it in the same style. |
| `python/tests/test_workflows_generate_through_the_makefile.py:43,72` | No workflow may call `buf generate` directly; the `generate:` target must keep both `buf generate` and `root_gen.py` (without which the wheel is unimportable). |
| `Makefile:22,29,57-58` | `generate` (BSR) · `generate-local RUNTIME=../seam-runtime` (reads `crates/seam-api/proto` via `buf`) · **`clean` `rm -rf`s all three stub trees — never run it; recovery needs a BSR login.** |
| `plans/README.md:1-6` | Archive convention: delivered plans move to `plans/archive/` with a dated verification note, verified **against code, never a status table**. `:13` **carried** the stale `record-digest-v3` Active row (*"Phases 1–5 delivered … Phase 6 remains BLOCKED"*) and the index was **missing a row entirely** for `plans/authorize-single-canonicalization.md` — both corrected in Phase 1, which archived each plan against code. `:13` now holds this plan's own Active row. The cross-repo *table* lives in `plans/cross-repo/README.md`, not here — **Phase 2** edits that file. |
| `CHANGELOG.md:3-7` | The SDK does not choose its own version; entries accumulate under `## Unreleased`. `:778-781` is the hedging style Phase 7 *was* to mirror — it did not, the band being provable, and the citation was removed as it sat within `CITATION_SLACK` of the `"No yank"` needle; `:783-787` the no-yank decision of record. **Both re-measured 2026-09-07** and they had NOT merely drifted by that day's +29: they were already pointing at unrelated prose (a `gh`-stub paragraph and the `recommendation` parameter note), so shifting them by the delta would have moved a broken pointer to a differently-broken place while looking like maintenance. They were re-found by their described content instead. Both re-measured in Phase 4, which pushed them 28 lines down and found them already stale by ~115 before that; **re-measured again in Phase 1 of this workstream**, which had shifted them a further 3 and repointed the two sibling copies in `COMPATIBILITY.md`/`DECISIONS.md` while leaving this one — the same omission `PROGRESS.md:2092-2097` records, one file over. Neither citation is anchored, so nothing went red; that is the point. **This advisory still names only 0.7.13-0.7.19** — see the Phase 7 checkpoint. |

### Sibling repos (read-only — referenced, never written)

> **Superseded in one respect that matters:** the rows below describe the P1a work as committed
> on an unpushed branch, with nothing on `origin/main` and nothing on the BSR. Both merged on
> 2026-08-31 (`7c1d16d` proto, `3b3d4ae` spec), which is precisely what unblocked Phase 9 — see
> its checkpoint. Read the anchors below as historical.

| Path | Why it matters |
|---|---|
| `../seam-runtime/plans/acdp-p1a-receipt-slots.md` | The P1a plan. **Anchors below are stamped to `533f218`; this file moved twice on 2026-08-31 — re-verify before citing.** `:111-117` the four slots · `:276-301` Phase 4 = proto tags 7-10 · **`:289-291` "the seam-sdk regeneration … must be filed, not forgotten"** (Phase 2's mandate) · `:358-359` Phase 6 = the spec rewrite, now marked **`Status: DONE` (`533f218`)** · `:402-404` not a one-way door · `:103-109` bindings pinned all-`None` so `sdk-digest-parity` stays green (⇒ no populated-slot vector will ever reach `vectors.json`). |
| `../seam-runtime/docs/specs/seam-event.v1.md` | **Two sets of anchors, and they differ — re-verify before citing.** At the runtime's `origin/main`: `:568` still asserts the slots are reserved and absent, and `:581-587` still says the four payload encodings *"are D3's to pin, and one of them is a trap"* (describes what must be stated without stating it). At `533f218` on the unpushed branch, the rewrite has landed: `:534-544` the `context_digest` = `seam.audit.context-provenance.v3` formula the four slots enter · `:569-572` the slots are **filled**, populated on remote `acdp://`, absent on local `sha256:` · `:574-578` the `schema_version`-stays-3 rule · **`:586-593` all four payload encodings pinned in a table, naming the trap** — **this is the clean-room precondition, written but unpublished.** |
| `../seam-runtime/scripts/sdk-digest-parity.sh` | The cross-repo gate. Byte-diffs the whole `conformance/vectors.json` against the runtime's emitter, then loads `python/seam_sdk/crypto.py` **standalone** and resolves `record_digest_v*` by exact name. Renaming either function breaks merges upstream. |
| `../seam-runtime` branch `feat/acdp-p1a-receipt-slots` | Where P1a actually lives — **not `main`**. **All six phases are committed** (6 commits ahead of `origin/main` as of 2026-08-31T10:17-07:00): Phase 4 (proto tags 7-10 with real fields) at `cda620a`, and **Phase 6 (the spec rewrite) at `533f218`**, which also carried the `seam-store` edit that used to sit uncommitted beside it. The dirty working tree there is now unrelated Rust (serving-router, serving, integration). **The branch is not pushed** — `git ls-remote --heads origin feat/acdp-p1a-receipt-slots` is empty, so there is no PR, nothing on `origin/main`, and nothing on the BSR. The work is done; the publication is not. That is Phase 2's Ask A. |
| `../seam/docs/sdk/01-base-concepts-and-quickstart.md:110`, `../seam/docs/sdk/04-requesting-access.md:14` | Tell partners `pip install seam-sdk` with no mention of the protobuf co-installability constraint. **Phase 2's Ask B.** |
| `../seam/docs/OPEN-TASKS.md:3-8` | Scopes itself to items with no clean repo home — so #48/#52 stay in this repo's tracker. |

### Baseline at plan time (2026-08-31)

- `cd python && .venv/bin/pytest -q` → **545 passed, 17 skipped**.
- `cd verify && cargo test` → **86 passed** across 8 binaries + 1 doc-test.
- `STREAM=1 EVENTS=1 ./scripts/check-contract.sh` → **exit 0**, all 42 declared RPCs present in both python and ts.
- Generated stubs **present**: `gen/` 246 files · `python/seam_sdk/_gen/` 36 · `ts/gen/` 2. Suites run with **no BSR login**.
- Checkout is 5 releases behind and **diverged**: local `3c37532` ("docs: fill in repo-specific CLAUDE.md") is
  unpushed, `origin/main` = `ed9227e` = v0.7.68. `git log origin/main..HEAD` = 1, `HEAD..origin/main` = 5, and
  `HEAD` is **not** an ancestor of `origin/main` — so Phase 1's sync is a merge/rebase, not a fast-forward.
  `git diff --stat HEAD origin/main` is three files: `CLAUDE.md`, plus version stamps in `python/pyproject.toml`
  and `ts/package.json`. **The sync invalidates no line number cited anywhere in this file or the plan.**
- Untracked `python/uv.lock` — unreferenced by CI. Leave it; do not commit it.

### Follow-ups noted, deliberately not phases

- Live-runtime integration coverage for `submit_evaluation`/`submit_objection` (the `integration` job is advisory).
- `ASSUMPTIONS.md:177` (testing rather than only building `verify/` at its declared MSRV) — the one UNCONFIRMED
  assumption settleable in-repo; unrelated to this plan's strands. The other two are blocked on `seam-runtime`.
- Issue #43's premise that no yank workflow exists is false — worth a one-line correction on that issue.
- `publish.yml`'s npm and python jobs run in parallel with no cross-gate: a half-published version cannot be
  re-cut at that number. Pre-existing structural risk, documented in the plan's Enterprise concerns.

## Phase log

### Phase 1 — Reset the plan-tracking state to the truth · 2026-08-31

- **Verifier:** Opus, fresh agent each round. **Rounds: 3 → PASS.** All findings were
  documentation-precision; none was a correctness risk, and the commit is docs-only.
  - *R1 GAPS (4):* the repo-map cell asserted a staleness this very commit had just fixed;
    the Approach's "add the delivery PR numbers" instruction was silently skipped;
    `ts/src/admin.ts:123` was cited as the streamed v3 arm when it is the version-ceiling refusal
    (`ts/src/admin.ts:162` is the dispatch); and the archive move orphaned citations — two line-anchors plus seven
    `**Plan:**` paths in `ASSUMPTIONS.md`, which no guard covers.
  - *R2 GAPS (3):* the `:109`→`:141` fix reached `PROGRESS.md` but missed
    `plans/archive/record-digest-v3.md:12`; removing a duplicated execution-order block ate the
    blank line and merged two paragraphs; and the path repoint **over-replaced** four quoted
    `DECISIONS.md` section titles, which are lookup keys that must match `DECISIONS.md:1526`
    verbatim, not paths.
  - *R3 PASS:* all three closed, both halves of the over-replacement checked (quoted titles reverted,
    `**Plan:**` paths still archive-pointed), no new breakage, 545/17 green.
- **Why three rounds on a docs-only phase:** this phase exists *because* two in-repo claims had gone
  stale, so citation accuracy is the deliverable rather than a nicety. Two of the three rounds were
  self-inflicted by the fix passes, not by an unclear spec — worth noting rather than hiding.
- **Sync:** `git pull --no-rebase` merged `origin/main` (`ed9227e`, v0.7.68) into the unpushed local
  `3c37532`. As predicted it was a **merge, not a fast-forward**, and it touched only
  `python/pyproject.toml` and `ts/package.json` (version stamps) — no line number cited anywhere in
  the plan moved. Merge commit `68e92c2`; branch `feat/publish-integrity-and-tracking-state`.
- **Delivery verified against code, not status tables** (the whole point of the phase):
  `record_digest_v3` at `python/seam_sdk/crypto.py:933`, `ts/src/crypto.ts:1434`,
  `verify/src/verify.rs:648`; streamed v3 arms at `python/seam_sdk/admin.py:141` (with `:107`
  refusing `schema_version > 3`) and `ts/src/admin.ts:163` (with `:109` the matching ceiling
  refusal); KATs at `conformance/vectors.json:70`;
  issue #56 CLOSED 2026-08-25.
- **Divergence:** `plans/authorize-single-canonicalization.md` was also fully delivered (5/5 phases
  `DONE`, issue #60 closed 2026-08-25) and had **no index row at all**. Archived rather than given
  the planned Active row — an Active row would have been false. Logged inline in the plan's Phase 1.
- **Files:** `plans/record-digest-v3.md` → `plans/archive/` (+ delivery note),
  `plans/authorize-single-canonicalization.md` → `plans/archive/` (+ delivery note),
  `plans/README.md` (Active row replaced; two Archived rows added), `ASSUMPTIONS.md` (clean-room
  wording narrowed to Rust-only, proto explicitly excepted), `PROGRESS.md`,
  `plans/post-adoption-hardening-and-acdp-readiness.md`.
- **Not done here, deliberately:** `plans/README.md`'s cross-repo paragraph still says "six asks" —
  that is Phase 2's acceptance 5, not this phase's.
- **Tests:** `cd python && .venv/bin/pytest -q` → **545 passed, 17 skipped** (baseline held). The
  doc-guards that scan every `*.md` — `test_retracted_claims.py`, `test_compatibility_citations_resolve.py`
  — pass against the two new archive notes and the rewritten index.
- **Next:** Phase 6 (publish-time gencode/floor skew) — the actively-firing hazard.

### Phase 6 — Close the publish-time gencode/floor skew · 2026-08-31

- **Commit:** see below · branch `feat/publish-integrity-and-tracking-state`
- **Delivered:** the publish path now re-derives the dependency floors from the stubs *it* generated
  (`.github/workflows/publish.yml:359`), installs the built wheel with `protobuf` pinned at the floor
  the wheel itself declares and imports the generated module there
  (`.github/workflows/publish.yml:416`), and refuses a tag whose
  commit is not an ancestor of `origin/main` (`.github/workflows/publish.yml:176`). All three
  are executed — not merely
  asserted — by `scripts/test_publish_gate.py`.
- **The hazard was live, and this is the phase that was losing ground while it waited:** the declared
  floor (`python/pyproject.toml:50`, `protobuf>=7.36.0,<8`) and the emitted gencode are **equal**, so
  the next unpinned remote-plugin roll between a green CI run and a publish-time `make generate`
  reproduces the `0.7.43` defect exactly.
- **The falsifiable negative earned its keep twice, on this phase's own code:**
  - `git fetch --no-tags --depth=0` — git rejects it outright (*"depth 0 is not a positive
    number"*). It read fine; it would have failed **every** publish. Found on first execution.
  - The floor step's inner pytest went red and the **step still exited 0**. GitHub's implicit
    `bash -e {0}` would have hidden how fragile that was: a step's status is otherwise just its last
    command's, so a red protobuf-floor test followed by a green grpcio one publishes anyway. Both new
    steps now carry an explicit `set -euo pipefail`, and the harness runs them under a plain
    `bash -c` **on purpose**, so deleting that line goes red.
- **Half-publish trade-off, settled and recorded (not left unstated, as the plan required):** kept
  in-job rather than extracted to a shared gate both `npm` and `python` `needs:`. The `python` job
  already builds, smokes, and uploads the *same* `dist/*.whl` in one step, so extracting validation
  would mean rebuilding the wheel in the gate — a validated-vs-published skew of exactly the kind
  this phase removes. Reasoning in `DECISIONS.md` under "Accepted trade-off".
- **Rejected, consistent with `DECISIONS.md`:** pinning `buf.gen.yaml`'s remote plugins. It converts a
  self-correcting derivation into a number someone must remember to bump, and its failure mode is
  silent.
- **Citations this phase broke, and the guard's blind spot it exposed:** inserting into
  `publish.yml` shifted the needles COMPATIBILITY.md anchors for the npm and PyPI registry URLs —
  `test_compatibility_citations_resolve.py` caught those, twice (the second time after the
  skip-hole fix moved them again). It does **not** scan `PROGRESS.md` or the plan, and the 75-line
  `DECISIONS.md` prepend plus the 11-line `COMPATIBILITY.md` paragraph silently invalidated anchors
  throughout this file's repo map and the plan — among them the `COMPATIBILITY.md` ranges Phase 7
  navigates by, the Bearer-strip line Phase 10 navigates by, and one that had drifted onto a bare
  `fi`. **No count is recorded here, deliberately.** Three verify rounds each produced a different
  one, and for a round the two documents contradicted each other on it because a fix updated one
  copy and not the other — a number that has to be maintained in two places is one more thing that
  rots. **Repointing by hand missed six and re-broke one** (round 2), and round 3 then found four
  survivors of the *mechanical* sweep that replaced it: that sweep read only explicit `path:line`
  citations, not the bare `:line` form that inherits its path from earlier in the sentence, and
  every survivor lived in the form it did not read. It now reads both. Worth carrying forward: `PROGRESS.md` and the plan are the most-cited unguarded
  documents here, and adding them to that test's `DOCS` dict is a real candidate — deliberately not
  done in this phase, which is about the publish path, but the case is now evidence not tidiness.
- **Files:** `.github/workflows/publish.yml`, `scripts/test_publish_gate.py` (+11 tests),
  `COMPATIBILITY.md` (dependency-floors note + two citations), `DECISIONS.md` (new entry),
  `plans/post-adoption-hardening-and-acdp-readiness.md`, `PROGRESS.md`.
- **Tests:** `scripts/test_publish_gate.py` → **24 passed** (13 pre-existing `ci-green` race and
  patience cases, unmodified and byte-identical, plus this phase's 11); `cd python &&
  .venv/bin/pytest -q` → **555 passed, 17 skipped** (up from 545 — the doc guards parametrize per
  citation and this phase added ten); `scripts/test_ci_gate.py` + `scripts/test_release_gate.py` →
  17 passed; ruff clean. *(An earlier note here claimed the pre-existing patience cases take ~an
  hour locally because every exec of a freshly-written stub script cost ~14s. That was a symptom of
  the machine's disk being full, not a property of the tests — with space free the whole file runs
  in under 9 seconds. Recorded because the wrong explanation was the more flattering one.)*
- **Not done here, as the plan directed:** `ci-green` still executes from `publish.yml` *as it exists
  on the tagged ref*, so it stays only as strong as branch protection. The ancestry check narrows
  that materially without closing it.
- **Verify gate (fresh Opus), three rounds:** R1 **GAPS (5)**, R2 **GAPS (7)**, R3 **GAPS (8)** — all closed. The rounds converged on substance and diverged on records: R3 found **no code defect at all**, and every one of its eight findings was a document that no longer described the tree.
  - *G1/G2 (the same class, 13 sites):* citations broken by this phase's own insertions in
    `PROGRESS.md` and the plan — the two documents the citation guard does not scan.
  - *G3, the one that mattered:* `.github/workflows/publish.yml`'s floor step could **exit 0 having
    asserted nothing**. `test_protobuf_floor.py` skips when the generated tree is absent and pytest
    exits 0 when everything skips, so a `make generate` that wrote `_gen` somewhere unimportable —
    the exact defect this job shipped when it ran raw `buf generate` — would have left the guard
    green. The step's own comment claimed this *could not happen*, which made it an assumption
    wearing an assertion's clothes. Now `test -f` before pytest, plus
    `test_stubs_in_the_wrong_place_fail_rather_than_skip_the_guard`.
  - *G4:* the test count here said +9; it is +11.
  - *G5:* `test_compatibility_citations_resolve.py`'s docstring promised a 125-line masking margin
    between duplicate `publish.yml` citations; this phase's fourth citation cut it to 27. Still
    clear of `CITATION_SLACK` 3, but the note was false and is now accurate.
  - *R2's blocking finding — the G3 test was vacuous.* `test_stubs_in_the_wrong_place_…` passed
    **with the guard deleted**: `_stub_repo` created `_gen/` unconditionally and only skipped writing
    the files, so `test_grpcio_floor.py`'s `assert sources` hard-failed and the step exited non-zero
    for an unrelated reason. A test that green-lights the thing it protects being removed is worse
    than none. It now omits the tree entirely and asserts the guard's own `::error::` text; verified
    both ways — guard removed → red (exit 0, `1 skipped, 4 deselected`, the hole exactly), guard
    restored → green. The guard also gained that message, so the failure it catches is diagnosable.
  - *R2's other six:* the hand-repointing above missed six citations and re-broke one (its own +8
    lines moved the Bearer strip it had just fixed). Closed by mechanical sweep, not by eye.
  - *R3 proved the R2 fix rather than reading it.* It deleted `publish.yml`'s `test -f` line and
    confirmed `test_stubs_in_the_wrong_place_…` goes red **on the hole itself** (`1 skipped, 4
    deselected`), then restored it for 24 green. It also re-derived every citation independently
    rather than trusting this record. That is the standard a gate has to meet to be worth running.
  - *R3's eight, all records:* four citations the round-2 "mechanical" sweep had not covered — it
    read only explicit `path:line` and missed the bare `:line` form, which is where all four lived,
    one of them the `python` half of the very sentence whose `npm` half round 2 repointed. Two
    stale claims in the repo map that **this phase itself falsified** ("no workflow pins protobuf
    anywhere" — 17 hits now; and a `version-check` range widened until it contained the ancestry
    step it is cited for lacking). The anchor counts contradicting each other across the two
    records. One overstated docstring claim about the citation margin.
  - *Closing the phase here rather than running a round 4.* R3 found no code defect and confirmed
    the code by experiment; its findings were record hygiene, now fixed and re-verified
    mechanically against the files rather than by eye. Spending the next fresh-Opus gate on
    Phase 7 is worth more than a fourth pass over prose.
- **Next:** Phase 7 (`COMPATIBILITY.md` pass — known-bad band, CrewAI cross-link, #76).

### Phase 7 — `COMPATIBILITY.md` pass: the 0.7.39-0.7.43 band, the upstream link, #76 · 2026-08-31

- **Delivered:** §3 carries a third known-bad band (`COMPATIBILITY.md:222`) with the narrow
  condition, the root cause, 0.7.47 as the fixed release, and **both edges proven**; the crewai row
  (`COMPATIBILITY.md:390`) names the upstream PR that actually ends it; §2 gains a definition of
  what a compatibility-matrix cell asserts (`COMPATIBILITY.md:75-165`), which is #76's ask.
- **The band is 0.7.39-0.7.43, and round 1 of the gate is why.** I first wrote `≥ 0.7.40` with a
  paragraph arguing the lower edge was *unprovable* — "per-tag gencode is not recoverable from this
  repo", since the stubs are gitignored — and picked 0.7.40 from a publication cluster. **That
  premise was false.** The evidence is not in the tree, it is in CI: every tagged commit has a run,
  and `test_the_declared_floor_is_at_least_the_gencode_in_the_generated_stubs` *is* this defect.
  `v0.7.38` is **green**, `v0.7.39` is the first **red** (run `32557539171`, failing on that exact
  test with `protobuf-7.36.0` installed), 0.7.40-0.7.43 red the same way, `f68572f` green for
  0.7.47. Both edges proven; the hedge is deleted, not softened.
- **I searched the repo, found nothing, and concluded the evidence did not exist.** It did — one
  `gh run list` away. The error worth keeping is not the wrong version number; it is answering
  "can this be known?" from the working tree alone when the project's history is a queryable
  system of record.
- **The boundary is the buf *plugin* rolling, not the protobuf runtime.** v0.7.38's own green run
  installed protobuf 7.36.0 as its runtime and stayed green, because the gencode was still 7.35.x.
  Runtime and gencode move independently — which is the mechanism behind the whole defect class and
  is now stated in the document.
- **Five consecutive releases published on red CI** (0.7.39, .40, .41, .42, .43), over four days,
  each red on this test. Issue #52 names only the last. The gate existed and was failing the whole
  time; `publish.yml` never consulted it — which is exactly what Phase 6 closed.
- **The §3 preamble no longer rests on a claim the record contests.** My first amendment argued
  every band "fails loudly rather than quietly". Issue #52 says of this defect: *"the silent-skew
  shape, not a loud one: the install succeeds"* — and recommends a yank on that basis. Resting the
  disposition on loudness made load-bearing the one claim the cited issue disputes. It now
  distinguishes **silent at installation** (true, and why no consumer reported it) from **loud at
  use** (a `VersionError` on first import, so nothing runs against a mismatched gencode), and adds
  the two facts the yank argument did not have.
- **§2's definition was falsified by this document's own table.** It said a `compatible` cell means
  "a live gRPC call ran … in CI", but §4a's only `compatible` cells come from a **uv resolution
  probe** that opens no socket, and the live-gRPC job is *advisory* (`scripts/test_ci_gate.py:52`) —
  so a green pipeline is not evidence the lane ran. Publishing that to #76, to stop three repos
  contradicting each other, while contradicting a table 130 lines below, is the overstatement the
  same section condemns. Now scoped, with §4a explicitly asserting less.
- **The AC2 guard was vacuous, and the experiment is recorded.** Adding `"0.7.43"` to
  `test_retracted_claims.py`'s parametrize guards nothing: it is a substring check and 0.7.43
  already appeared in the file, so **the row could be deleted with all 557 tests still green**.
  Replaced with two real guards — one binding the row's shape plus the fixed release and the
  symptom, one asserting the row is contiguous with the table above it. Both proved falsifiable:
  delete the row → 2 red; insert a blank line before it → 1 red; restored byte-identically
  (`shasum` match) → 10 green.
- **That blank line was a real defect, not a hypothetical.** The row as first committed was
  preceded by an empty line, which terminates a GFM table — GitHub's own renderer (`gh api
  /markdown`) returned 3 `<tr>` and the band as a paragraph of literal pipes. It read fine in the
  diff. Now 4 `<tr>`, no leaked pipes.
- **Other round-1 corrections:** a `CHANGELOG.md` citation I added, at what was then lines 516-518
  (written without backticks: it names a position in a past state of that file, not a current one),
  sat 3 lines from the `"No yank"` anchored needle, so it satisfied that guard on its own and would have masked the
  real citation rotting — removed with the hedge it belonged to. The "retracted one capability
  claim that arose exactly that way" line was `seam-adapters` describing *itself* in #76, quietly
  re-attributed to us; now attributed correctly. `README.md`'s ⚠️ block enumerated two bands and
  told readers "if you are pinned below 0.7.20, upgrade" — under-reporting for anyone on
  0.7.39-0.7.43; it now names the third band.
- **Citations, and the same mistake a third time.** The §2 and §3 rewrites moved everything below
  them, so both records were repointed by computed `difflib` map again. Round 1 of the gate still
  caught one bare `:64-68` the previous pass missed, and this round's remapper then missed a bare
  `:191` — because it scoped path-inheritance *per line* while the citations span a sentence that
  wraps. Explicit-vs-bare, then line-vs-paragraph: the same defect wearing a new hat each time. The
  verifying sweep scopes per paragraph and is what catches them; the remapper is now only trusted
  where the sweep confirms it.
- **Files:** `COMPATIBILITY.md`, `README.md`, `python/tests/test_retracted_claims.py` (+2 real
  guards), `PROGRESS.md`, `plans/post-adoption-hardening-and-acdp-readiness.md`.
- **Tests:** full python suite, `scripts/` gates, ruff — see the commit. The
  `<!-- PROBE-TABLE: -->` contract still parses 4 rows, columns and order unchanged.
- **Verify gate round 2 — GAPS(10), all closed. It confirmed round 1's ten by experiment** (five
  separate mutations of the row, each proving a guard fails for the reason it exists), **and found
  ten more.** Two mattered:
  - **`v0.7.43`'s CI was RED, and three places on this branch said it was green.** Phase 6's
    `DECISIONS.md` entry opened *"CI was green when it did… The green was honest"*, and
    `COMPATIBILITY.md` and `scripts/test_publish_gate.py` repeated it. All three runs at `ff0139a`
    are `failure`, on that exact floor test. `.github/workflows/publish.yml:330-332` had it right the whole time
    ("a red CI at the tagged commit"), so the branch contradicted itself. **Phase 6's conclusion
    survives and its worked example does not:** there are *two* paths to shipping this defect —
    publish past a red gate (what actually happened, five times; `ci-green` closes it) and a
    genuinely green CI followed by a publish-time skew (**no release is known to have taken it**;
    that is what Phase 6's guards close). Conflating them made `ci-green` look insufficient for the
    wrong reason. All three passages now separate them.
  - **The rebuttal to #52 cited reasoning that does not exist.** `COMPATIBILITY.md` said
    "`DECISIONS.md` carries the full reasoning" — `DECISIONS.md` contains zero occurrences of
    "yank"; that is Phase 10's deliverable, still TODO. Present-tense assertion about content never
    checked: the same shape as round 1's critical finding, two commits later.
  - **I also inverted #52's own argument.** It cites "unlikely to be in anyone's lock yet" as a
    reason the blast radius of yanking is *small* — an argument **for** deleting. I presented the
    absence of locks as a no-yank fact. §3 now states #52's case in its own terms, including its
    crux ("untrue metadata is worse than honestly broken"), and answers it: the metadata is
    self-detecting, and the action #52 sized — one hours-old release — is not the action available,
    since the band is five.
  - **Smaller:** "that is how the defect survived five releases" attributed survival to install-time
    silence when the same section says a red gate nobody read is the cause; the probe was described
    as opening "no socket" when it is a live PyPI resolution (it makes no *gRPC* call); the plan's
    heading and AC1/AC2 still demanded the hedge and the `"0.7.43"` literal that round 1 replaced,
    making AC2 literally unsatisfiable; three repo-map rows still described the retracted Phase 7;
    `CHANGELOG.md`'s advisory named two bands while `README.md` now points there for three; and a
    row guard failed with a bare `StopIteration` carrying no message.
- **The bare-citation defect appeared twice more, making four distinct forms.** Round 2 found a
  `COMPATIBILITY.md:189-206` sitting alone in a paragraph, where paragraph-scoped inheritance
  resolves it against the *previous* paragraph's file — and it resolves there structurally, so
  nothing catches it. Then, fixing that, the remapper captured a `:194-256` that pointed at the test
  file, because a bare `COMPATIBILITY.md` appeared earlier in the row; and the parenthetical I wrote
  *explaining that hazard* named `COMPATIBILITY.md` again and re-captured the two citations after
  it. Explicit-vs-bare, line-vs-paragraph, subject-vs-target, and now the explanation capturing its
  own example. **The rule that actually holds: write the path explicitly and never rely on
  inheritance in a row that names another file.** Applied to row 81.
- **AC3/AC4 remain half-done on purpose.** The `COMPATIBILITY.md` half of each is complete; the
  replies on #48 and #76 are drafted and held until the PR exists, so they point at a landed
  paragraph. Carried into ship as an explicit step.
- **Next:** Phase 10 (`DECISIONS.md` yank disposition + the one-line `yank.yml` token-prefix fix),
  which closes PR 1.

### Phase 10 — The no-yank disposition, recorded; and `yank.yml` made to actually authenticate · 2026-08-31

- **Delivered:** a `DECISIONS.md` entry that makes the forward reference Phase 7 left dangling
  true; `yank.yml`'s credential resolution fixed (`.github/workflows/yank.yml:55-60`); and
  `scripts/test_yank_gate.py` (12 tests) wired into `workflow-guards`
  (`.github/workflows/ci.yml:713-714`).
- **Nothing was dispatched and nothing was deleted.** The scoping filters — exact version equality,
  the python+npm allowlist, the exact-name match keeping the org's Cargo crates unreachable — are
  byte-unchanged, and are now pinned by tests so that widening one is deliberate and visible.
- **The decision: document, don't delete.** The rule stated so it stops being re-litigated —
  *delete when a defect corrupts silently or is a security hazard; document when it fails loud* —
  turns on what a consumer can discover for themselves. This band raises `VersionError` at first
  import, naming both versions and the fix.
- **The entry argues with #52 instead of past it, which the plan did not ask for and needed.** The
  plan's four evidence lines all pointed one way, and one of them — "no consumer has it locked" —
  is a fact **#52 deploys in the opposite direction**: nothing locked meant, to it, that deletion
  was cheap. A week on the same fact inverts (anyone who installed it resolved `protobuf` freely
  and is working now), but presenting it as a settled no-yank point, as I first did in Phase 7,
  was wrong. The entry now states #52's case in its own words — including its crux, that untrue
  metadata is worse than an honestly broken wheel — and answers it: the metadata is
  **self-detecting**, caught by the very mechanism it is about, before any call reaches a runtime.
- **And the action #52 sized no longer exists.** It weighed deleting *one* hours-old release; the
  measured band is **five**. Its third option, re-release with a corrected floor, is already
  satisfied — 0.7.47 shipped the fix — so the only live question was whether to destroy the bad
  artifacts.
- **Evidence re-checked, not carried from the plan:** no lockfile anywhere in the workspace pins
  any version in the band (2026-08-31; the only `seam-sdk` entry in `seam-adapters/uv.lock` is
  0.7.9 via an editable path); v0.7.43's npm artifact is **healthy** (`@bufbuild/protobuf ^2.12.1`,
  a caret range with no analogue of Python's gencode gate), yet `yank.yml` deletes python and npm
  together with no format input — so running it as written would break registry lockstep for a
  defect only one language has.
- **The `yank.yml` bug was latent and fails closed, which is the argument for fixing it.** It
  resolved `${CLOUDSMITH_API_KEY:-$CARGO_REGISTRIES_ZER07LABS_TOKEN}` without stripping the
  `"Bearer "` the org Cargo token carries — a strip `.github/workflows/publish.yml:390` has always
  done. Cloudsmith 401s and `curl -sf` aborts before any DELETE, so no wrong deletion was possible;
  neither was the tool working *at all*, dry run included, unless the dedicated secret happened to
  be set. A safety tool that silently does not work is discovered during the incident.
- **The first draft of the fix was wrong, and executing it is what showed that.** Copying
  `publish.yml`'s `[ -z "$TOKEN" ] && TOKEN=…` one-liner into a step that runs under
  `set -euo pipefail` depends on the AND-OR exit-status rule — safe here, but by a rule most
  readers do not hold, and it becomes the step's status if ever moved last. Replaced with an
  explicit `if`, and tested across all eight credential shapes including "token is *only* the
  prefix" (strips to empty → refused, fail-closed preserved) and both variables unset (`set -u`).
- **The guards are falsifiable, proved three ways:** restoring the original one-liner → 5 red;
  widening the format filter → 1 red; flipping the `dry_run` default to `false` → 1 red. Each
  restored byte-identically (`shasum`) → 12 green.
- **Two stale citations found in my own Phase 6 entry while sweeping this one.**
  `scripts/test_publish_gate.py:322` and `:495` still resolved — to the wrong lines, after my
  later edits shifted that file. Resolution is not correctness; only reading the target catches it.
  Repointed to `:330` and `:510`.
- **`ASSUMPTIONS.md`:** Cloudsmith quarantine logged **UNCONFIRMED** — the one option the phase
  said was worth raising rather than settling unilaterally. It costs a working consumer exactly
  what deletion costs them and buys back only reversibility.
- **Files:** `DECISIONS.md` (new entry), `.github/workflows/yank.yml`, `.github/workflows/ci.yml`
  (one step in an existing job — `ci-ok`'s `needs:` unchanged), `scripts/test_yank_gate.py` (new),
  `CHANGELOG.md` + `COMPATIBILITY.md` + `python/tests/test_retracted_claims.py` (the "No yank"
  anchor shifted when Phase 7's advisory row landed), `ASSUMPTIONS.md`, `PROGRESS.md`, the plan. (*Not* `CHANGELOG.md` — an earlier draft of this line
  claimed it; the `"No yank"` anchor moved when Phase 7's advisory row landed in the preceding
  commit, and only the citations pointing *at* it were repaired here.)
- **Verify gate — GAPS(8), all closed. The blocking one was mine, and it is the third of its kind
  this run.** Two of `test_yank_gate.py`'s static assertions matched against the step's **raw**
  text, which includes comments — and the comment I added beside the token fix quotes
  `set -euo pipefail` verbatim. Deleting the real `set -euo pipefail` line left the file **12
  passed**. Deleting all three destructive-scoping filters from the jq chain and leaving them
  behind as comments also left it **12 passed**. The file already computed a comment-stripped
  list for one of its four static assertions and did not use it for the others.
  - Hoisted into `_code()`, with the reason recorded next to it so the next assertion added
    inherits it. The `set -e` check is now an exact **line** match, not a substring of the file.
    Proved both ways: delete the real line → 1 red naming it; comment out the filters → 1 red
    naming which filter moved; restored byte-identically → 12 green.
  - **The pattern across all three vacuous guards this run is one thing:** each matched a string
    against text that included the prose explaining the string. A guard a comment can satisfy is
    a search for a word someone wrote.
- **Second finding: this commit broke three of the plan's own citations** into `yank.yml`, in the
  section it was editing and marking DONE, because its `+19`-line divergence block shifted the file
  under them. Then, fixing those, I repointed them and *afterwards* expanded a `yank.yml` comment —
  shifting them again. Both passes are the same mistake: repoint before the target file is final.
  The rule now applied — **repoint once, last, with the cited file frozen.**
- **Third: a batched-write script silently discarded four fixes.** Three `DECISIONS.md` edits and
  one citation repoint printed `ok` and were never written, because the script wrote once at the
  end and a later match failed first. Re-applied with a write after *every* edit.
- **Fourth: nine literal `'\"'\"'` shell-quoting artifacts had leaked into `DECISIONS.md`** from
  the heredoc that wrote it. Repaired; the one remaining match in the repo (`.github/workflows/ci.yml:365`) is
  legitimate quoting inside a `run:` block.
- **Substantive corrections from the gate, not just hygiene:**
  - *Fail-closed was overstated.* "A token that is only the prefix strips to empty and is refused"
    holds only when it is the **sole** credential; with a usable Cargo token it correctly falls
    through. Verified by executing the real step. Not a regression — the refused set is a strict
    superset of the pre-fix one — but the sentence was wrong, and the untested shape is now a
    parametrized case (13 tests).
  - *The rule's gloss contradicted the entry's own lead precedent.* I wrote that the distinction is
    "what a consumer can discover for themselves"; nineteen lines later the entry cites
    0.7.16-0.7.19, which failed with an *actively misleading* error and was still documented. The
    rule turns on **corruption and security, not diagnosability** — restated, with that precedent
    named as the reason diagnosability cannot be the line.
  - *#52's quote stopped one sentence before its rebuttal of my own lead argument.* It continues
    "That was the stated reason not to yank before, and it does not apply here." Restored in full
    and answered: it is **right** that "a floor already in wide use" does not describe this band —
    which is why `COMPATIBILITY.md:189-216` scopes that limb to the first two — and the precedent
    bullet turns on defect severity, which the objection leaves untouched.
- **What the gate confirmed:** all 12 original guards killed by 14 mutations except the two above;
  the destructive scoping byte-identical to HEAD~1 (it split both revisions at the token block and
  hashed the remainder); no credential shape proceeds with a malformed token where it previously
  refused; `ci-ok`'s `needs:` and `ADVISORY` unchanged; every factual claim in the entry
  independently re-derived, including the workspace-wide lockfile check over 23 lockfiles.
- **Next:** PR 1 (Phases 6, 7, 10) — then the #48/#76 replies, which have waited for it.

---

### PR 1 shipped, and the spec block cleared · 2026-08-31

- **[#79](https://github.com/zer07labs/seam-sdk/pull/79) merged** (Phases 1, 6, 7, 10) after
  [#80](https://github.com/zer07labs/seam-sdk/pull/80) unblocked it.
- **The `spec pin` red was not ours.** It was pre-existing on `main` — runs `33457207859`
  (`fbfff431`) and `33428449877` (`fa32409f`) both failed with exactly `spec pin` + `ci-ok`; the
  green runs on those SHAs are other workflows (Dependabot, release). The `python` failure on
  `33458058107` was a transient BSR outage at `buf generate` ("the server hosted at that remote is
  unavailable"), and the same job passed on `33458028677`; it cleared on re-run.
- **Merging past it was available and was not taken.** `main` is governed by a ruleset, so
  `gh pr merge` refused and offered `--admin`. Overriding a red gate is the precise failure this
  plan's Phase 6 exists to stop, so the gate was fixed instead — even though the red predated the PR.

### Phase 9 (spec half) — the vendored spec refreshed for ACDP P1a and P2 · 2026-08-31

- **The block is gone, and it went quietly.** Phase 9 was written as BLOCKED on runtime work
  "committed at `533f218` on an unpushed branch". That branch has since merged: `7c1d16d` (P1a
  receipt slots, #520, 0.7.69) and `3b3d4ae` (P2 `retraction`, #523, 0.7.70) are on runtime `main`,
  the spec is published, and the BSR serves `ContextBinding` tags 7–11 — verified by decoding the
  module's `FileDescriptorSet` rather than inferred from the commit titles.
- **Delivered:** `verify/docs/seam-event.v1.md` re-pinned `5d8c177` → `3b3d4ae` (+125/−28),
  whole-file and byte-verbatim; `check_vendored_spec.py` passes integrity, reachability and currency
  through **both** backends, including `--from gh`, the one CI uses.
- **Checked rather than assumed:** every `§section` that `verify/src/verify.rs` and `wire.rs` cite by
  name survived the refresh as a heading. `DECISION_SEALED` is not a heading — but it was not one at
  the old pin either, so that loose reference is pre-existing, not a regression.
- **Two citations repointed, one of them twice.** `DECISIONS.md` → the spec moved `:381-382` →
  `:388-389`. `COMPATIBILITY.md` → `CHANGELOG.md` moved `:521-526` → `:538-543` on #80, and the
  merge into #79 — which had independently moved it to `:523-528` — landed it at `:540-545`. Git
  merged the changelog cleanly and left the citation pointing at neither branch's answer; only
  re-deriving it from the merged file gets it right.
- **The regeneration half is deliberately NOT done.** CI regenerates from the BSR on every run, so
  #79 and #80 both went green with all five new fields already in the stubs and no gate noticing.
  That is Phase 5's subject exactly; regenerating before the manifest exists would adopt the fields
  silently and waste the tripwire.

### Finalization + `/reconcile` — the record did not agree with itself · 2026-08-31

The final whole-feature verify found **no defect in code, gates or behaviour** — every phase's
substance shipped, no phase weakened an earlier phase's check, and every mechanical check holds.
What it found was record integrity, which in a plan whose thesis is *"a check that passes because it
never saw the thing"* is in scope rather than a nit.

- **The Phase 8 convert-vs-grandfather justification was counterfactual, and I had asserted it in
  four places.** It read *"Phase 9's regeneration half refreshes that same vendored file again."* It
  does not: the refresh (`c7331b6`, PR #80) landed at 18:26, about two hours **before** Phase 8 at
  20:14, and Phase 9's regeneration commit never touches the file. Worse, the reconcile pass then
  stamped the entry CONFIRMED citing *"the converted citation did not move"* — which is **vacuous**:
  it did not move because nothing refreshed the file, and a grandfathered anchor would equally not
  have moved. The comparison was against a `CHANGELOG.md` citation, a different file with a
  different cause that the rule explicitly does not reach. The decision stands on the durable reason
  (whole-file refresh on upstream's cadence drifts any anchor); the evidence offered for it is
  retracted, and the choice is recorded as **not yet exercised**.
- **The "No yank" chain in `DECISIONS.md` said eleven values and stopped one short** — Phase 9's own
  CHANGELOG entry had added the twelfth after that paragraph was written. So the paragraph had to be
  updated by the very drift it describes.
- **The same claim's thirteenth drift, in two files no guard watches.** `plans/…:524` and
  `python/tests/test_retracted_claims.py:180` both cited what were then lines 523-528 of
  `CHANGELOG.md` (written without backticks, since it names a past position — round 3 caught this as
  the third such case, after the two round 2 rewrote), which is now unrelated prose. `DOCS` covers only COMPATIBILITY.md and DECISIONS.md, so neither resolved nor
  failed. Both repointed; the test's is now needle-based. Widening `DOCS` to the plan and this file
  stays deferred — Phase 6's Divergence 3 predicted this exact cost and declined it deliberately.
- **Two Phase 5 acceptance criteria were false at final state and unmarked**, while Phase 7's
  superseded criterion *was* struck. Both now struck the same way: the gate exits 6 (not 0) in a
  pre-ACDP checkout, and the manifest is 228 (not 223). The surviving invariant is *agreement
  between the extractors*, not a literal count — the count is a property of the contract on the day
  it is read.
- **A decision reversed in two of four places.** Phase 9 corrected "wiring them is Phase 9" in the
  manifest header and DECISIONS.md but left it in this file and in
  `python/tests/test_field_manifest_gate.py:361` — the docstring of the test asserting the slots are declared and
  *not* interpreted. Verbatim the "repaired in one document, left stale in the other" failure the
  same commit claimed to have caught elsewhere.
- **The repo map above is now stamped** *as at plan time*. Some rows were updated mid-run and some
  were not, which is worse than either: an unstamped map invites a reader to treat a stale row as
  current. Rows known to have moved are corrected inline.
- **"Both edges proven from CI history" now names its run ids.** It was asserted in four documents
  with one run id behind one of six data points — not false, but thinner than "proven" implies. The
  table is in `DECISIONS.md`: `v0.7.38` green (`32410597866`), `v0.7.39` red (`32557539171`),
  `v0.7.43` red (`32682442846`), `v0.7.47` green (`32805064452`).
- **The reconcile pass had itself skipped a directive** — the plan told it to look at the three
  pre-existing UNCONFIRMED entries and the first draft said nothing about them. A second instance of
  its own headline finding. All three are now stated and stay UNCONFIRMED, with reasons. The
  Cloudsmith deferral gained the re-open trigger and owner this file's own convention requires.
- **Final state:** python **618 passed / 17 skipped** · TS 112 passed · Go ok · `verify` 87 passed ·
  ruff and `tsc --noEmit` clean · `check-contract` exits **6**, and the verify confirmed the five
  ACDP fields are the *only* reason — every other probe present, all 42 RPCs matching in both
  languages. Citations: COMPATIBILITY.md 27, DECISIONS.md 57.

### Phase 9 — ACDP P1a/P2 adopted: declared, deliberately not interpreted · 2026-08-31

- **One divergence from the plan, stated first because it changes what the evidence is.**
  `make generate` was **not run locally** — the operator forbade it for this session. So the
  regenerated-stub evidence is **CI's, not this checkout's**. That is sound rather than a shortcut:
  the stub trees are gitignored, nothing committed depends on them, and CI runs `make generate` from
  the BSR (`.github/workflows/ci.yml:110`) and *then* the gate (`:122`) on every run — PR #82 was
  green at 228 = 228, which is the regeneration this phase asks for, executed by the machine that
  will execute it on every future PR.
- **AC3, the gate's failing output, in the direction this checkout can actually demonstrate.**
  Phase 5 captured the manifest-behind-stubs direction against temporary copies. Today the *live*
  local state gives the other direction — manifest at 228, this checkout's stubs at 223 — and the
  gate exits **6**, naming all five, independently per language:

```
ERROR: the generated FIELD surface disagrees with contract/field-manifest.txt:
  MISSING from the python stubs (stale/partial generation, or a REMOVED field):
    - ContextBinding/content_hash
    - ContextBinding/key_status
    - ContextBinding/receipt_hash
    - ContextBinding/resolved_status
    - ContextBinding/retraction
  MISSING from the ts stubs (stale/partial generation, or a REMOVED field):
    - ContextBinding/content_hash
    - ContextBinding/key_status
    - ContextBinding/receipt_hash
    - ContextBinding/resolved_status
    - ContextBinding/retraction

ERROR: A field MISSING from the stubs is either a stale generation — rerun 'make generate' (BSR) or
ERROR: 'make generate-local RUNTIME=../seam-runtime' — or a field REMOVED from the contract, which is
ERROR: a breaking change and must be handled, never silently rewritten away.
```

  A developer with pre-ACDP stubs meets exactly this, and it tells them what to do. The tripwire
  fires in both directions and neither is silent.
- **AC4, the manifest diff, was closed in Phase 5** and is recorded there: 228 entries, the 223→228
  divergence explained (the plan measured the surface before ACDP reached the BSR), and every
  `ContextBinding` field present — all eleven, `content_hash` / `receipt_hash` / `key_status` /
  `resolved_status` / `retraction` among them.
- **No wrapper change was needed, exactly as the plan predicted** — verified rather than assumed:
  `resolve_context` (`python/seam_sdk/client.py:1437`) and `resolveContext` (`ts/src/client.ts:1942`)
  return the generated `ContextBinding` straight through, so the five fields reach callers with no
  SDK work. What both *did* carry was a docstring enumerating four of the eleven fields as if that
  were the set; both now say what they actually return, and both carry the vocabulary warning.
- **`README.md`'s ACDP paragraph had gone stale in its second clause** — it said the five fields were
  "absent from this repo's field-level expectations, which is the gap the contract manifest closes".
  Phase 5 closed it. Corrected to what is true: declared in the manifest, present on the generated
  type, deliberately not interpreted, with the reason (`verify/` does not compute `context_digest`,
  so there is nothing here to check a receipt slot against).
- **The two vocabularies are carried verbatim and are now stated in four places** (README, CHANGELOG,
  both client docstrings). `key_status` closed/PascalCase, `resolved_status` open/lowercase, both
  byte-identical to the `context_digest` preimage. A consumer that normalises either breaks
  third-party digest recomputation with **no local symptom** — which is why it is written down
  rather than left to be inferred.
- **The "No yank" citation drifted a twelfth time, by my own hand, minutes after Phase 8 documented
  that it would.** Adding the CHANGELOG entry moved it `:586-591` → `:610-615`, and the README edit
  moved `README.md:147` → `:155`. Both were caught by the anchored check and repointed with content
  verified, not merely resolved. Unplanned, and the best available argument for #73's open half: the
  vendored rule that shipped in Phase 8 does not reach `CHANGELOG.md`, and this is what that costs.
- **Where the exit-0 half of AC3 actually comes from, precisely.** The "green at 228 = 228" run was
  **PR #82's**, on a different branch. This branch's own CI proves it again on push, but until then
  the exit-0 direction is inherited evidence, not this commit's — worth saying, because the exit-6
  output above *is* this checkout's and the two should not be read as the same kind of proof.
- **AC5's floor tests pass here but prove little here.** `python/seam_sdk/_gen/seam/api/v1/seam_pb2.py`'s
  `Protobuf Python Version` header (cited by symbol, not by line, since it is a generated, gitignored
  file) is gencode 7.36.0 and `python/pyproject.toml:50` declares `protobuf>=7.36.0,<8` — exact equality,
  zero headroom, and against *pre-ACDP* stubs. The assertion that matters runs in CI, after
  `make generate`. Recorded rather than reported as a local green.
- **A required gate is flaky, and that is filed rather than re-run away (#85).**
  `integration (live seam-grpc round-trip)` produced both outcomes twice on byte-identical code:
  push-run attempts 1 and 2 red, attempt 3 green, and the concurrent `pull_request` run green — same
  SHA, same `seamd:main` image, minutes apart, and the passing runs executed all 15 steps rather
  than skipping. The same three tests failed each time with `Connection reset by peer` on
  `127.0.0.1` port `8099`, *after* the workflow's smoke step had printed `seam-grpc is serving on 8099` —
  so the server listens and then dies on the session-seal and authorize paths. It cannot be this
  diff: nothing here changes behaviour, and none of the three tests touches `resolve_context`.
  I re-ran three times to establish the pattern, not to obtain a green. The reason it is worth an
  issue: a *required* gate that is red half the time on identical code teaches everyone to reach for
  "re-run" before "investigate", which is how a real failure gets waved through — the same class of
  habit that let #52 publish on red CI. #85 also notes that `/tmp/seam-grpc.log` is only printed
  when the *smoke* step fails, so every re-run destroys the one artifact that would name the crash.
- **Suites:** python 618 passed / 17 skipped (616 at the phase's own commit; the final
  whole-feature verify's fixes added two citations) · TypeScript 112 passed, 0 failed · Go ok ·
  `verify` 87 passed · ruff clean · `tsc --noEmit` clean. **Java and Kotlin were not run here** — no
  JDK in this environment; CI covers them, and this is flagged rather than implied green.
- **The verify gate caught the drift's second copy, which I had missed.** `DECISIONS.md` cites the
  same "No yank" claim as COMPATIBILITY.md. This commit's CHANGELOG entry moved the target; I
  repaired COMPATIBILITY.md's citation (the anchored one, which went red) and wrote a bullet about
  catching it — while DECISIONS.md's copy sat **87 lines stale**, 24 of them added by this very
  commit, passing because `ANCHORED` paired that needle with one document only. `ANCHORED`'s own
  docstring records exactly this for the `ci.yml` needle: *"cited from BOTH documents and drifted in
  both — repaired in COMPATIBILITY.md and left stale here."* The lesson had been written down and
  not wired. Now repointed **and** anchored for both documents.

### Phase 8 — Vendored files are quoted, never line-anchored (issue #73) · 2026-08-31

- **Converted, not grandfathered.** The plan allowed either and flagged that grandfathering leaves
  Phase 9's refresh free to drift the anchor again. Since Phase 9's regeneration half is still ahead
  and refreshes that exact file, converting is the only choice that actually makes the ordering mean
  something.
- **The guard fires on real content, not only on a fixture.** Before converting `DECISIONS.md`, the
  suite went red on the live document —
  `test_no_document_line_anchors_into_a_vendored_file[DECISIONS.md]` plus the new `QUOTED` check —
  so acceptance 1 is demonstrated against the repo's own prose, not just a synthetic string. The
  synthetic red-first test remains, with negative controls proving the rule leaves the two
  sanctioned alternatives (a `seam-runtime/`-prefixed citation, a bare quoted path) alone. A rule
  that rejected those too would leave vendored quotes with nowhere legal to go, which is how a
  check gets deleted under deadline.
- **Coverage is traded, not increased — the verify gate corrected me on this.** My first write-up
  said "strictly more than the line anchor checked", which is false: the line-position claim is
  genuinely dropped. `QUOTED` asserts the needle is unique in the target, that the document quotes
  it verbatim, and that the attribution sits within two lines of the quote. The gain is that the
  document's own words are now checked against the source — which `ANCHORED` never did, it only
  checked where the citation pointed. The trade is worth taking only because the dropped half is
  exactly the half a whole-file refresh makes unkeepable; against a file this repo edits itself,
  `ANCHORED` stays the right mechanism.
- **Citation floors after the conversion:** COMPATIBILITY.md 27, DECISIONS.md 55, floor 10 each.
  Acceptance 4 holds with wide margin. (DECISIONS.md gained four: the registry-consistency test,
  and the three rotted bare-shorthand references made visible — see below.)
- **The adjacent case is recorded, not fixed.** COMPATIBILITY.md's "No yank" citation into
  `CHANGELOG.md` has held **eleven distinct values since 2026-08-23**, the last six on 08-31 alone
  — identical zero-information churn, different cause: an append-only file rather than a refreshed
  one. It took three attempts to state that correctly: the first omitted `:523-528` while still
  calling the chain five repoints; the second said "twelve since 08-24", having counted a
  *different* CHANGELOG citation that a last-match grep swept in. Third measured properly, across
  `git rev-list --all`, matching the citation rather than taking the last one on the line. The plan scopes Phase 8 to vendored files and #73 has not decided whether
  the rule should widen, so it stays the open half rather than being silently converted.

- **Every count in this phase was remembered rather than measured, and every one was wrong** —
  including my corrections of them. Two verify rounds were needed to land the history:
  - "Three times in one session" → **five repoints over six days**, and the introduction was PR
    **#58**, not #63.
  - "One repoint per refresh" → **six refreshes, five repoints**. The missing one is the finding:
    **#63 refreshed the vendored copy, moved the sentence five lines, did not repoint the citation,
    and merged** — `DECISIONS.md` did not come under the citation test until #67. A citation sat on
    `main` pointing at a plausible wrong line, indistinguishable from a correct one. That is the
    actual failure; the churn was only its symptom, and three successive drafts undercounted the
    same evidence.
  - `ANCHORED` had **eight** entries after the conversion, not nine. It now has **twelve**: the
    four repaired references below were added to it.

  The lesson is the phase's subject applied to itself: walk `git log`, never recall. The measured
  table now lives in the `VENDORED` comment, with the merged-stale row called out.

- **A third route to "looks checked", found in the paragraph this phase rewrote.** `DECISIONS.md`
  carried three bare-shorthand references — `` `:878` ``, `` `:843-875` ``, `` `:841` `` —
  continuing a full path given earlier in the same sentence. `CITATION` requires a path, so a bare
  `:N` matches nothing: they were never resolved and never content-checked. **All three had rotted,
  by 5 to 66 lines** — `:878` was cited for an assertion that lives in a different test; `:843-875`
  was cited as a per-column parametrization and is a comment block. The substance was right and
  every pointer was wrong. Repointed with full paths (they are now checked, hence the count rising
  to 55) **and added to `ANCHORED`**, so the content is checked and not merely the range —
  repointing alone would have repaired the instance and left the class. The class itself — a
  citation opting out of checking by being written unusually — is recorded on #73 alongside
  `COMPATIBILITY.md`'s comma-list form.

- **`VENDORED` names a file, not the `verify/docs/` directory** — the first draft used the directory
  prefix, which would have forbidden line anchors into `audit-anchor.md` and
  `erasure-certificate.v1.md`, both **authored here** and deliberately excluded from
  `scripts/check_vendored_spec.py`'s registry. That is the exact case the decision argues should
  stay line-anchored. A new test asserts this file's set equals that registry, on the repo's own
  stated principle that a value stored twice must not be able to disagree with itself.
- **The attribution assertion was too weak on the first pass, and the commit that made the claim
  is what weakened it.** `assert f"`{path}`" in doc_text` searched the whole document, and this
  phase's own decision record added a second backticked mention of the same path — so deleting the
  real attribution line left the test green with an orphaned quote. Now windowed to ±2 lines of the
  quote, and verified by deleting DECISIONS.md's attribution line ("quoted verbatim from
  `verify/docs/seam-event.v1.md`") and watching it go red before restoring the file.

- **Full python suite: 615 passed, 17 skipped** — 606 at first commit; the two verify rounds added
  a registry-consistency test, four newly-visible citations, and four new `ANCHORED` content checks. Run whole, never a subset — the doc
  guards scan every `*.md` including this file.

### Phase 2 — The two cross-repo asks, written and **filed** · 2026-08-31

- **The "do not file" restriction was lifted mid-run** by the user. Both asks are now real issues:
  [seam-runtime#525](https://github.com/zer07labs/seam-runtime/issues/525) and
  [seam#26](https://github.com/zer07labs/seam/issues/26). No file outside `seam-sdk` was written —
  `git -C ../seam-runtime status --short` and `git -C ../seam status --short` are unchanged.
- **Ask A was re-scoped, not transcribed.** As drafted it asked the runtime to publish the encodings
  and push the contract — all of which had already shipped. Filing it verbatim would have asked for
  finished work. What is actually outstanding is three pieces of coordination: (1) the tracking issue
  their own plan says "must be filed, not forgotten" (`../seam-runtime/plans/acdp-p1a-receipt-slots.md:290-291`,
  repeated at `../seam-runtime/plans/acdp-p2-retraction.md:1010`) and which a search of all issue states shows was
  never filed; (2) sequencing the `sdk-digest-parity` un-pin, since `crates/seam-client/examples/*`
  are pinned all-`None` against **our** committed `conformance/vectors.json` and un-pinning turns a
  *required* job in their repo red, fixable only from here; (3) a heads-up when the spec changes.
- **Ask A's third point is evidenced, not hypothetical** — it fired during this run and cost the time
  documented above.
- **The plan's `COMPATIBILITY.md:366-425` anchor for Ask B was fine; my check of it was not.** I
  read it off a branch based on `main` *before* #79 merged, saw commitment-digest text at that line,
  and recorded the anchor as stale. At `20786dc` line 203 is exactly
  `### Agent-framework co-installability` (the section runs `:203-264`). The plan was right.
  Both asks cite the **heading** anyway — a file that moves should not be cited by a number, which is
  Phase 8's whole point, and this is a clean demonstration of why: the error was not in the anchor,
  it was in reading it against the wrong tree. The filed `seam#26` carries no line numbers at all,
  so nothing published needed amending.
- **Every runtime anchor was re-verified before filing**, against `f4e105f` / spec `3b3d4ae`:
  `p1a:103-107`, `:290-291`, `:439-441`, `p2:1009`, runtime `../seam-runtime/.github/workflows/ci.yml:186` (`buf push`), `:299`
  (`sdk-digest-parity`), `sdk-digest-parity.sh:40,51,55`. Ask B's: `seam` `01-…:110`, `04-…:14`.
- **Next:** all ten phases are DONE. Remaining: this phase's PR, the §4 finalization pass, and `/reconcile`.

### Phase 3 — `collective_outcome` readable off a `SessionStep` · 2026-08-31

- **The plan's premise was verified, not assumed.** A probe file calling `collectiveOutcomeOf(step)`
  was compiled *before* any change and produced exactly the predicted
  `TS2345: Argument of type 'SessionStep' is not assignable to parameter of type 'DecisionResponse'`.
  The `resp.decisionId ?? ""` coalesce was also required exactly as predicted, because `decisionId`
  is required on `DecisionResponse` and `optional` on `SessionStep`.
- **Delivered:** a union signature in both languages — `Union["pb.DecisionResponse", "pb.SessionStep"]`
  and `DecisionResponse | SessionStep` — one decoder, not a per-message twin. 6 new Python cases,
  7 new TS cases.
- **The new tests were proven non-vacuous by mutation, not by passing.** Python already accepted a
  `SessionStep` by duck typing, so the new tests pass *without* the change and passing proves nothing.
  Two mutations were run: (a) unknown verdict returns `"APPROVED"` instead of raising → 6 red,
  including 2 of the new SessionStep cases; (b) the absent-field branch made unreachable → 4 red,
  including 2 new ones. In TS the fail-open mutation reddened 6, three of them new. Restored and
  re-verified green after each.
- **A finding for Phase 8.** `COMPATIBILITY.md`'s citation into `CHANGELOG.md` ("No yank") was
  repointed for the **third** time this session — `:521-526` → `:538-543` → `:540-545` → `:563-568`.
  Every changelog entry moves it, so the citation is structurally fragile in the way Phase 8 is about,
  even though the target is not a vendored file. Phase 8 should cover it.
- **Gates:** python 574 passed/17 skipped · ts typecheck + build OK, 112 passed/0 failed ·
  go ok · verify 9 suites ok · scripts 81 passed · `STREAM=1 EVENTS=1 check-contract` exit 0 ·
  ruff clean.

**Fresh-Opus verifier: PASS**, with seven advisories. Five were acted on in a follow-up commit; two
are recorded rather than fixed.

- **Acted: two brand-new cross-repo line anchors, in shipped source.** The same commit that logged
  anchor fragility as a Phase 8 finding introduced `seam.proto` line-anchor citations (`:461-465`) into
  `_collective.py` and `client.ts` — a line range into a sibling repo's file that this repo neither
  tracks nor gates, which is a worse case than the one being logged. Both now cite
  `SessionStep.collective_outcome` **field 4** by name. A field number cannot rot; a line number can.
- **Acted: four docs under-described the widened surface.** Most materially, both error classes
  (`errors.py`, `client.ts`) still said "`DecisionResponse.collective_outcome` carried …" while the
  identical error now raises off a `SessionStep`. The plan scoped Phase 3's docs to `CHANGELOG.md`,
  so this was not a criterion miss — it was true drift, and it is fixed.
- **Acted:** the repo map's own rows still described Phase 3 in the future tense; the TS `step()`
  helper re-spread `state`, making its default dead whenever a caller passed one.
- **Recorded, not fixed — nothing type-checks Python.** There is no `mypy` or `pyright` config
  anywhere in this repo. So the Python half of this phase's contract, the `Union[...]` annotation, is
  enforced by **nothing**; only the runtime tests hold it. TypeScript is genuinely gated by `tsc`.
  The commit message's "the accident is now a declared contract" is therefore true of TS and
  aspirational of Python, and saying so is more useful than quietly leaving the asymmetry implied.
- **Recorded:** one new test per suite is structurally un-reddenable — the
  step-vs-response parity case survives every mutation, because both sides call the same code. That
  is correct for a guard against a *future* per-message branch, but it should not be counted among
  the load-bearing cases. The other five (Python) and six (TS) are proven load-bearing.
- **Correction to the Phase 3 commit message:** it reports the Python unknown-verdict mutation as
  "6 red (2 new)". The verifier measured 6 red with **3** new. Under-counted, not over-claimed.

### Phase 4 — #50 closed against evidence; README and CHANGELOG made true · 2026-08-31

- **The BSR probe was possible, so the fallback was not used.** The phase allowed for
  `buf registry login` being unavailable and for stamping a disclaimer instead. `buf` was
  authenticated: the module commit is re-probed at `4bf014bd5b194010b569ec6bbc006d60`, read
  immediately **before and after** the descriptor build and unchanged both times, so the stamp and
  the surface it describes come from one module state rather than two moments either side of a push.
  The descriptor was byte-identical to an independent pull made earlier in the session.
- **`buf breaking … --config FILE` against the previously recorded probe exits 0** — re-derived, not
  inherited from the line above it in the README.
- **#50's substantive item checked out.** `EvaluationRequest.confidence` is `proto3_optional=True` on
  the live descriptor, and all three client layers map an omitted value to field-absent with an
  explicit *"NEVER default it to 0.0"*. `rationale_ref` (field 7, also optional) is exposed too,
  though the issue never asked for it.
- **A correction recorded in the close comment:** #50 names `EvaluationPayload.confidence`. No
  `EvaluationPayload` message exists in `seam.api.v1`; the field is `EvaluationRequest.confidence`
  (field 5). The behaviour asked for was right, only the name was wrong — and the plan specifically
  warned not to restate that framing in a doc.
- **The `recommendation` vs `evaluation` divergence is recorded as deliberate**, so a future reader
  does not "correct" the SDK into disagreeing with the proto it is generated from.
- **The README now also states what the SDK has *not* adopted** — `ContextBinding` tags 7–11 are on
  the contract and absent from this repo's field-level expectations. Saying so in the surface
  blockquote is what keeps Phase 9's regeneration from looking like an oversight.
- **The `No yank` citation was repointed a fourth and fifth time** (`:563-568` → `:586-591`), and a
  `README.md` citation moved `:128` → `:147`. Every changelog or README edit moves them. Phase 8.
- **Gates:** python 574 passed/17 skipped · ruff clean.

### Phase 5 — the field manifest, and the tripwire firing for real · 2026-08-31

- **Both extractors agree at 223 on the local stubs — exactly as planned.** 65 top-level messages,
  zero diff in either direction, and all four canaries present: `ResumeRequest/raise`,
  `AdminResumeRequest/raise`, `AuditEntry/seq`, `AuditEntry/decision_id`. The plan's two hazards were
  confirmed live before being coded around: `RAISE_FIELD_NUMBER` appears twice in the `.pyi` while
  `"raise"` appears in **no** `__slots__`, and the synthetic `FeaturesEntry` classes are distinguishable
  from the real top-level `AuditEntry` by indentation alone.
- **The committed manifest is 228, not 223 — and that divergence is the phase's main finding.** The
  plan measured the surface before ACDP P1a/P2 reached the BSR. CI runs `make generate` from the BSR
  (`.github/workflows/ci.yml:110`) and *then* the gate (`:122`), so CI sees 228. Committing 223 would
  have meant knowingly-red CI on every job.
- **The tripwire was made to fire on the real fields before they were adopted**, against temporary
  stub copies carrying them. Verbatim, exit **6**:

```
ERROR: the generated FIELD surface disagrees with contract/field-manifest.txt:
  NOT IN THE MANIFEST, present in the python stubs (a new field landed):
    + ContextBinding/content_hash
    + ContextBinding/key_status
    + ContextBinding/receipt_hash
    + ContextBinding/resolved_status
    + ContextBinding/retraction
  NOT IN THE MANIFEST, present in the ts stubs (a new field landed):
    + ContextBinding/content_hash
    + ContextBinding/key_status
    + ContextBinding/receipt_hash
    + ContextBinding/resolved_status
    + ContextBinding/retraction
```

  Each language named it independently, which is the property that makes a stale `ts/gen` beside a
  fresh `python/_gen` visible. Only then were the five adopted, with the decision written into the
  manifest header: **declared, deliberately not interpreted** — carried on the generated type, never
  read, and neither status vocabulary re-spelled. Phase 9 then settled this rather than reversing
  it: the fields are carried and never wired.
- **Known and stated: a bare local `check-contract` now exits 6 on this machine.** The local stub tree
  predates ACDP by exactly those five fields, so the gate reports them as MISSING and says
  "stale/partial generation" — which is **true**, and is the gate working. CI, which regenerates
  first, is the authoritative run. Running `make generate` locally would reconcile it; that was not
  done here because this session is under a standing instruction not to, and the instruction was not
  worth reasoning around when CI verifies the same thing in minutes.
- **The tests do not depend on any of that.** `python/tests/test_field_manifest_gate.py` (14 tests)
  drives the **real** script against manifests it writes itself into `tmp_path`, so it is correct
  whether a developer's stubs are fresh or stale. Four paths became env-overridable
  (`SEAM_PY_GEN`, `SEAM_TS_GEN`, `SEAM_FIELD_MANIFEST`, `SEAM_RPC_MANIFEST`) purely so a test can never
  write to the real manifests or corrupt the **gitignored** stub trees — which git could not restore.
  Verified: with both overridden, `--write-manifest` left both real manifests byte-identical.
- **`--write-manifest` writes both manifests**, so there is one escape command to document rather than
  two, and `contract/rpc-manifest.txt` came back byte-identical (42 RPCs, empty `git diff`).
- **No CI job was added**, so `ci-ok`'s `needs:` is untouched and `scripts/test_ci_gate.py` still
  passes (13 tests) — the gate rides inside the existing `check-contract` step in both language jobs.
- **Gates:** python 594 passed/17 skipped · scripts 81 passed · ts typecheck OK, 112 passed ·
  ruff clean · gate exit 0 against the BSR-shaped surface, exit 6 against the stale local one.

**Fresh-Opus verifier on Phase 5: GAPS** — all 8 acceptance criteria substantively met, both contested
claims independently confirmed (it decoded the BSR descriptor by a third path and got
`IDENTICAL — committed manifest == BSR surface exactly`, with the local tree exactly 5 fields stale).
Seven of eight findings are fixed here; one is informational.

- **G3 — the TS extractor had no nesting exclusion at all; it MISATTRIBUTED.** The header and the
  `DECISIONS.md` entry both claimed the exclusion was "structural". That was true of the Python awk
  only. `Message<"seam.api.v1.[A-Za-z0-9_]+">` cannot match a nested `...Outer.Inner` (the dot), so
  `cls` silently retained the **previous top-level message** and the nested type's fields were
  attributed to it. Python drops them, TS invents them on the wrong owner — red in both directions and
  unclearable by a Python-authoritative escape, which is the exact failure shape the header claims to
  have eliminated for `raise`. Latent only because protobuf-es emits no type for map entries, which is
  an accident of this contract, not an exclusion. Fixed with an explicit nested arm, pinned by a test
  that lifts the real `fields_ts` out of the shipped script rather than retyping it.
- **G4 — a non-snake_case proto field split the two extractors, unclearably.** Confirmed by the
  verifier with real `protoc --pyi_out`: `string myField = 1;` emits `MYFIELD_FIELD_NUMBER`, so the
  Python side can only ever produce `myfield` while protobuf-es yields `myField`. Both sides now fold
  case — a no-op for all 228 fields today. Note the two hazards have **opposite** fixes: `__slots__`
  would carry `myField` correctly and drops `raise` entirely.
- **G5 — `sort` was unpinned, so the "reviewable one-command diff" churned by locale.** Under
  `en_US.UTF-8` the escape reordered eight lines with zero contract change. The verdict was never
  affected (both sides re-sort at compare time), but that is not the reviewable diff the plan requires.
  `LC_ALL=C` pinned in both extractors and the manifest reader; re-verified under `en_US.UTF-8`, the
  regenerated body now differs by exactly the five expected lines and nothing else.
- **G1/G2 — four `DECISIONS.md` citations were wrong, and one pointed at a blank line.** Self-inflicted
  and instructive: I recorded them, then ran `ruff format`, which reformatted the test file and shifted
  every line under them. The repoint discipline exists precisely for this and I broke it. All are now
  repointed **once, last, against frozen files**, and each was checked for *content*, not just
  resolution — which caught a fifth landing inside a string literal. The citation guard cannot catch
  this class: for a non-anchored citation it only checks that the file exists and the line is in range,
  so a blank line passes.
- **G6** — the refusal printed both direction explanations regardless of which fired; now conditional.
- **G7** — `--write-manifest` preserves the header by grepping the file it overwrites, so a *deleted*
  manifest regenerated headerless with only four of criterion 1's items guarded. A new test pins all
  ten needles, and runs **without stubs** so a header regression cannot hide behind a missing
  `make generate`.
- **G8 — the file-level `skipif` meant all 14 tests could skip and pytest would exit 0** — the same
  "skip reads as green" shape this repo already had to fix once, and which I had flagged myself in the
  Phase 6 note. The skip moved into the fixture, so the three tests that need no stubs now always run.
- **Informational, not fixed:** a brand-new message with **zero** fields is invisible to both manifests
  (fields are the unit); `PY_GRPC` is not env-overridable, so `--write-manifest` still needs the real
  `_gen` tree even with both manifests redirected.

Post-fix: python **600 passed**/17 skipped · scripts 81 · ruff clean · gate exit 0 against the
BSR-shaped surface. No workflow sets any `SEAM_*` override (verifier checked independently).

---

# PROGRESS — `plans/consumer-decoders-and-event-surface.md`

Checkpoint trail for the consumer-decoders / event-surface workstream. Appended rather than
replacing the record above: the post-adoption and gate-blindness trails stay where they are.

**Plan:** [`plans/consumer-decoders-and-event-surface.md`](plans/archive/consumer-decoders-and-event-surface.md)
— 5 phases across 3 issues:
[#85](https://github.com/zer07labs/seam-sdk/issues/85),
[#87](https://github.com/zer07labs/seam-sdk/issues/87),
[#88](https://github.com/zer07labs/seam-sdk/issues/88).

**Execution order = ranking:** 1 → 2 → 3 → 4 → 5. Phase 1 is a zero-diff issue comment. Phase 2
(#85) is next because a red `integration` reddens `ci-ok` and blocks merge, so it is the only phase
whose absence blocks a release. Phases 3-4 (#87 ask 2) close a fail-open decode gap a downstream repo
works around today. Phase 5 (#88) closes a blindness gap on a contract nobody is currently changing.

**PR strategy — 3 PRs, one per issue.** Chosen over one PR because the three share no file and no
mechanism — `python/tests/` + `ci.yml`, then `python/seam_sdk/` + `ts/src/`, then
`scripts/check-contract.sh` + `contract/` — and #85 must be mergeable without waiting on review of
the other two while a release is blocked. Chosen over one-PR-per-phase because Phases 3 and 4 are the
two halves of one decoder and must land together, and Phase 1 has no diff at all. The one place the
three interact is this file, which every PR appends to: a conflict surface, not a coupling, and
linear sequencing keeps it trivial.

1. **Phase 1 + Phase 2** — #85. The issue comment rides along because it is zero-diff.
2. **Phases 3 + 4** — #87 ask 2, both languages in one PR.
3. **Phase 5** — #88.

**Ground-truth corrections made while planning.** Recorded rather than smoothed over, because two of
them change what the phases do:
- `ts/src/client.ts:434` already carries `collectiveOutcomeOf` over a `DecisionResponse | SessionStep`
  union. TypeScript is not a judgement call — it gets the twin.
- The #85 failing set is the shared-8099 set **minus the first test**, not the whole set. Four tests
  use the `server` fixture (in `python/tests/test_integration.py` at `960cf81`, lines 69/93/108/306 —
  quoted rather than line-anchored, per #73, since Phase 2 rewrote the file out from under them); the three
  that failed are the last three in collection order. This also refutes the issue's own "seamd
  crashes on seal/authorize" hypothesis, since `test_full_round_trip` seals and passed.
- Port 8115 is **also** shared, by `data_port, mgmt_port = 8115, 8116` and `addr = "127.0.0.1:8115"`
  (`960cf81`, lines 143 and 226 of `python/tests/test_integration.py`), across three tests. A third
  instance of the same defect that did not fire in the observed runs.
- `python/tests/test_compatibility_citations_resolve.py:95-99` checks exactly three documents.
  `plans/*.md` is not under citation resolution; this file is.
- The `v0.7.71` publish run 33479578480 **skipped** `seam-verify → Cloudsmith`. The three jobs that
  carry ask 1 succeeded.

## Repo map — the files this plan touches

| Path | Purpose / relevance |
|---|---|
| `python/seam_sdk/_collective.py:99` | `collective_outcome_of` — the shape Phase 3 mirrors: `HasField` gate at `:116`, frozen dataclass at `:52`, union signature at `:84-86`. |
| `python/seam_sdk/_policy.py` | **Phase 3 created it.** `policy_enforcement_of(resp)` returning `None` iff absent. New module, not a `_collective.py` addition — that module's docstring is entirely about a growth policy this field does not have. |
| `python/seam_sdk/__init__.py:10` | Where `_collective`'s exports are imported; Phase 3 adds `_policy`'s alongside, plus two `__all__` entries. |
| `ts/src/client.ts:406` | `collectiveOutcomeOf` over the union. **Phase 4 inserted `policyEnforcementOf` immediately after it**, so this citation survived unchanged; the `submitCommit` citation did not, and was repointed by measurement in the same commit. |
| `ts/src/client.ts:579` | **Phase 4 created it.** `policyEnforcementOf(resp)` returning `undefined` iff absent — 103 lines inserted after `collectiveOutcomeOf` ends at `:239`. |
| `ts/src/index.ts:39` | The dual-declaration comment (called "shadowed-names" until Phase 4 retracted that word — see the record). It opened with "Two" and listed three names; Phase 4 rewrote it to name all **five** names declared on both sides (`CollectiveOutcome` was already missing before this phase) and made the count one-per-name. `python/tests/test_shadowed_names_comment.py` now enforces the list, the count, the namespace prefix, and that none of the five is on an explicit `../gen/` re-export list. |
| `python/tests/test_collective_outcome.py:208` | The `SessionStep` arm — the model for `test_policy_enforcement.py`. |
| `python/tests/test_integration.py` | At `960cf81`: `addr = "127.0.0.1:8099"` (line 48), hardcoded, four tests; `_wait` (26-34) proved only that *something* listens; a bare `terminate()` (66). **Phase 2's primary target** — all three are gone, so this row quotes rather than line-anchors. |
| `python/tests/test_integration.py` (cont.) | At `960cf81`: `dual_plane`, 8115/8116 (line 143) — collided with `governed_server` (216, addr at 226). |
| `python/tests/test_streamed_decode.py` | At `960cf81`: `dual_plane`, 8113/8114 hardcoded (line 259); bare `terminate()` (276). |
| `python/tests/test_admin.py` | At `960cf81`: `_free_port()` (line 175) — the ephemeral-port helper that already existed and that Phase 2 made the single copy. Its docstring already said fixed ports collide. |
| `python/tests/test_verify_attestation.py` | At `960cf81`: the second, verbatim copy of `_free_port()` (line 122). |
| `python/tests/live_server.py` | **Phase 2 creates.** One spawn/readiness/teardown/log-capture helper for all four live suites. |
| `ts/tests/integration.test.ts:54` | "Distinct ports avoid cross-test collisions" — the TS suite reached this conclusion and applied it everywhere. It has never shown this flake. |
| `.github/workflows/ci.yml` (cont.) | At `960cf81`: the smoke step's `kill "$pid"` (line 290), immediately followed by `exit 0` — it never waited for the process it started. Replaced by `reap()`. |
| `.github/workflows/ci.yml:387-398` | The python live step (the `pytest` line is `.github/workflows/ci.yml:397`). Phase 2 added an `if: failure()` log dump + artifact upload at the **end of the job**, after the TypeScript step at `.github/workflows/ci.yml:399` — a step is evaluated at its own position, so anything placed earlier cannot see a TypeScript failure. |
| `.github/workflows/ci.yml:768` | `ADVISORY: integration,spec-pin`. Advisory means *may skip*, not *may fail* — a red `integration` still reddens `ci-ok`, which lists it at `.github/workflows/ci.yml:747`. |
| `scripts/check-contract.sh:275` · `scripts/check-contract.sh:295` | `fields_python` and `fields_ts`. Already parameterised on stub path (and package, for TS) when #88 landed — measured, they yield 90/90 on the event stubs with zero one-sided entries. **Phase 5 did NOT touch them**: the gap it closed is one level up, at the VERB surface, so it parameterised `rpcs_python`/`rpcs_ts` instead. This row said Phase 5 would do it; that was a planning-time guess about the wrong pair. Two full citations on one row, not `` `:248` `` as a bare number: a pathless line reference matches `CITATION` not at all, so it is invisible to every check in `test_compatibility_citations_resolve.py`. Both needles are in `ANCHORED` and bound to this row by `CLAIM_LINES`. |
| `scripts/check-contract.sh:318` | `manifest_fields` — its stripper claims every `#`-free line, which is why the event surface cannot share `contract/field-manifest.txt`. |
| `scripts/check-contract.sh:685-694` | `--write-manifest` deletes `contract/expected-local-lag.txt`; the cited block is the comment scoping that delete to the api write (`# Scoped to the API write, deliberately`), and the `-f` guard and `rm -f` are the two lines immediately below it. **Re-targeted:** it pointed at the FIELD-manifest write for two rounds — the number was faithfully remapped each time the file moved, which preserved a wrong target rather than fixing it. A remap can only keep a citation pointing where it already pointed; it is now ANCHORED so the content, not just the line, is checked. The second reason the event surface needs its own file. Deliberately no bare `:NNN` for those two — a naked line number inside a row is invisible to `test_compatibility_citations_resolve.py` (it checks backticked `file:line`, and a bare `:473` has no path), so it rots unnoticed. This one had: it still said `:473` after the guard moved to `:571`. |
| `scripts/check-contract.sh:821` | The comment #88 was filed from. It already records the field-surface gap as closed (#88 rewrote it when `contract/event-field-manifest.txt` landed), so **Phase 5 left it alone** — the planning-time note here claimed Phase 5 would rewrite it, and rewriting a comment that was already correct would have been churn. |
| `contract/event-field-manifest.txt` | **Phase 5 creates.** 90 fields, 11 messages, zero enums, zero nested messages — all measured, not assumed. |
| `python/tests/test_field_manifest_gate.py:112` | `_run()` — the scratch-copy-plus-env-override pattern Phase 5's tests mirror. Nothing may mutate the real gitignored stub trees. |
| `python/tests/test_compatibility_citations_resolve.py:681` | The `submitCommit` `ANCHORED` needle into `ts/src/client.ts`. Its siblings in the same list pin `collectiveOutcomeOf` (just above) and, from Phase 4, `submitEvaluation` and `submitObjection` — named rather than cited, for the reason the row above records: the bare `:606` and `:617-618` that used to sit here were both stale, and nothing could have told anyone. The plan predicted the insertion would break the `submitCommit` anchor for any K of 4+ lines *except* a 125-131 window where it would go green against the unrelated `:804` citation. **Measured K = 101 at the time of that check, 103 as finally committed** — outside that window at every intermediate value, and the anchor failed red-first as required before `PROGRESS.md` was touched. |

## Phase log

### Phase 1 — record the evidence on #87 and re-scope it to ask 2 · **DONE**

Zero-diff. Commented on #87 with the measured evidence and left it **OPEN** for ask 2.

- `v0.7.70` carried `collective_outcome_of(resp: "pb.DecisionResponse")` and
  `collectiveOutcomeOf(resp: DecisionResponse)`; `v0.7.71` carries the union in **both** languages.
  Verified with `git show v0.7.70:...` / `git show v0.7.71:...` rather than from the changelog.
- Publish run 33479578480 succeeded on `python wheel → Cloudsmith`, `npm → Cloudsmith` and
  `install from Cloudsmith and run the vectors`; `seam-verify → Cloudsmith` was **skipped**, recorded
  explicitly rather than rounded up to "the run was green".
- Divergence from the plan, found while writing the comment: **`v0.7.69` and `v0.7.70` are tagged but
  were never published** — both publish runs failed at the `CI is green for this commit` gate because
  `spec pin` was red on those commits. The gate behaved correctly. It means `v0.7.71` is the first
  *installable* tag carrying the union, not merely the first tagged one, and the comment says so.
- Issue state after: `OPEN`, 1 comment. No file in the repo changed by this phase.

### Phase 2 — one live-server helper: ephemeral ports, waited teardown, captured logs · **DONE**

`python/tests/live_server.py` now owns spawning, readiness, teardown and log capture for all four
live suites. 9 teardown sites and 4 duplicate `_wait` copies collapsed to one.

**Red-first evidence, captured before the fix existed:**

- The defect itself, hermetically, against the real prior `_wait`:
  `_wait returned in 0.002s against a port the spawned process never bound; spawned proc exit code: 0`.
  A decoy listener stands in for a draining server; the "binary" exits before binding anything.
- `ci.yml` at `HEAD`: `reap` 0 occurrences, `if: failure()` 0, `upload-artifact` 0. After: 1 / 2 / 1.
- The structural guard, run at `HEAD`, named `test_admin.py` and `test_verify_attestation.py` as
  still holding duplicate `_free_port` definitions.

**Two plan corrections, both found by measuring rather than by review:**

- **Criterion 1's grep was wrong in both directions** and is replaced by an AST check. The pattern
  `:(80|81|82)[0-9][0-9]` can never return nothing — the citation guard holds `127.0.0.1:8099` and
  `192.168.1.10:8080` as *test data* for the "an IP is not a citation" rule — and it missed three of
  the four collision sites, which are written as bare integers (`data_port, mgmt_port = 8115, 8116`)
  with no colon. A criterion written to prove the ports were gone would have gone green with half of
  them still there.
- **The teardown count was nine, not seven.** The same count-over-list defect the plan flags for
  `ts/src/index.ts` one phase later, committed in the plan's own prose.

**A third correction, found when the guard first ran:** the `terminate`/`DEVNULL`/`Popen` detectors
were line-based and flagged the live suites' *module docstrings*, which deliberately say "do not
reintroduce a bare `proc.terminate()` here". A guard that punishes its own explanation is a guard
people delete. All detectors are AST-based, so they see attribute access and not prose.

**Citation drift, caught by the suite:** editing `ci.yml` moved the `must link NOTHING` anchor past
`CITATION_SLACK`, reddening the two `ANCHORED` cases. All four `ci.yml` citations in the two guarded
docs were re-measured with `grep -n` and repointed. Two of them still *resolved* and so were never
red, yet pointed at unrelated lines; resolving is not the same as being right, and
`test_each_citation_resolves` only ever asserted the former.

*Correction to an earlier version of this note,* which claimed those two had been fixed by
re-measuring: they had not. They were the old numbers shifted by the commit's own line delta —
mechanically translated, which is the very failure the sentence was written to disown. The
independent verifier caught it.

*And a correction to that correction.* This note used to quote the line numbers it had just
repointed to. Two of the three commits after it edited `ci.yml` again, so those numbers went stale,
and a third verifier found the note asserting a value that no longer matched any document. **Line
numbers have been removed from this paragraph entirely** — a record of
*what was done* does not need to restate the moving target, and restating it guarantees the record
goes wrong. The citations themselves are re-measured once, last, against a frozen `ci.yml`; the
resolved values are in the round-3 record below.

#### Verification round — verdict **GAP**, six findings, all closed

A fresh Opus verifier read the branch against the plan and #85. It confirmed the helper's four
properties by driving them with fake binaries, confirmed adoption was complete (all 9 teardown sites
and all 4 `_wait` copies gone), and confirmed the diff touches no shipped code. It then found six
defects, four of them in the halves that were never exercised locally:

- **G1 · the log dump could not reach the logs.** `find … -maxdepth 3` over `/tmp`, but every fixture
  passes pytest's `tmp_path` — `/tmp/pytest-of-runner/pytest-N/<test>0/seam-grpc-N.log`, four levels
  down. The `if: failure()` step would have run and printed nothing, which is the exact failure it
  exists to prevent. Now `-maxdepth 6`, with deduplicated roots (`find /tmp /tmp` printed everything
  twice) and an explicit `::warning::` when the glob matches nothing.
- **G2 · a TypeScript live failure produced no dump and no artifact.** Both `if: failure()` steps sat
  *before* `typescript live round-trip`; a step runs at its own position, so they were evaluated and
  skipped before the TS step ever failed. Both moved to the end of the job — the only position that
  covers both live lanes.
- **G3 · idiomatic Python evaded every detector.** The verifier wrote a replacement fixture that
  reintroduced all three #85 defects and passed all 19 guard tests: `from subprocess import Popen,
  DEVNULL` (bare names, not attributes), `from os import kill`, `proc.send_signal()`, and ports
  `9113/9114` outside the hardcoded `8000-8999` window. Detectors now match bare names and import
  aliases as well as attributes, cover `send_signal`/`killpg`/`posix_spawn`, and resolve dotted paths
  so `subprocess.run` is caught while `asyncio.run` — which `python/tests/test_integration.py:259` genuinely uses
  — is not. Ports are caught by three independent rules, the load-bearing one being *assignment to a
  port-named target from an int literal*, at any number. Deliberately **not** "any int in the
  registered-port range": `test_integration.py` legitimately holds `BudgetLimits(tokens=5000)`, and a
  guard that reddens on a token budget is a guard someone deletes. The verifier's whole evasion
  fixture is now a test.
- **G4 · two citations were mechanically translated, not re-measured** (above).
- **G5 · a child that died *during* a test was silent.** `_stop` short-circuits on an already-dead
  process, so the one path that most needs the server's log — "accepted the connection and then
  dropped it", #85's actual symptom — was the one path that never printed it. Teardown now writes the
  tail to stderr, and does not raise: the caller is usually already failing, and raising from a
  `finally` would replace that real failure with this one.
- **G6 · stale prose 30 lines from the edit**, still saying the suites send output to `/dev/null`.
  Rewritten to say what the smoke step is actually for now.

Two nits were taken as well: the dead `_ports` dataclass field is gone, and `free_ports(n)` now holds
every socket open until all the numbers are taken — allocating one at a time and closing each first
lets the kernel legitimately return the same number twice, which would put both planes on one port.
Both new tests were proved red-first against a reverted copy.

**Verification:** python **790 passed / 17 skipped** (from 754) · `scripts/` guards **100** ·
`ruff check` + `ruff format --check` clean · contract gate **exit 6** with the expected NOTE ·
independence gate **exit 0** · `ci-ok`'s `needs:` byte-identical to `HEAD` · the failure-dump step
executed under `bash -e` against a synthetic `pytest-of-runner` tree in all three of its paths
(TMPDIR unset, TMPDIR duplicating `/tmp`, no logs present).

**Not proven, and deliberately not claimed.** None of this proves the CI symptom is gone; N green
re-runs would not either. It proves the mechanism existed, is removed, that the realistic regression
is caught, and that the next occurrence leaves a log instead of destroying it. It does **not** prove
the shape cannot return: the guard is name- and AST-based, so a port computed by arithmetic or a
spawn helper imported under a new name still gets through, and the guard's own docstring says so
rather than implying a sandbox.

#### Verification round 2 — verdict **GAP** again, and the headline finding was this record

A second independent Opus verifier confirmed G2, G5, G6 and both nits sound, and confirmed G1's depth
arithmetic by executing the step. It then found that **the fix for G4 had scoped itself to two of the
three citation-enforced documents** — and the third is this file. `python/tests/test_compatibility_citations_resolve.py`
lists `COMPATIBILITY.md`, `DECISIONS.md` **and** `PROGRESS.md`. Phase 2's own edits to `ci.yml` and to
the four live suites invalidated **thirteen** citations here, four of them within sixty lines of the
paragraph above congratulating itself on re-measuring. The correction note was true and useless at the
same time.

All thirteen are fixed, but not all in the same way, and the difference is the point:

- **Nine described state Phase 2 deleted** — `addr = "127.0.0.1:8099"`, the two `_free_port()` copies,
  the smoke step's bare `kill "$pid"`. A line anchor cannot point at a line that no longer exists, so
  those rows now **quote the construct and name the commit** (`960cf81`) instead of line-anchoring it.
  That is the convention Phase 8 established for vendored files under #73, applied to the same problem
  one layer in: content that moves out from under a citation should not be cited by position.
- **Four described current state** and were simply re-measured.

The verifier also found the gate cannot see the worst class of these. `CITATION` at
`python/tests/test_compatibility_citations_resolve.py:109` requires a path with an extension, so the
bare companion form — `` `:306` `` following a full citation — is never extracted. There are **156** of
those across `DECISIONS.md` and `PROGRESS.md`, entirely unchecked, and one of them pointed past the end
of a 261-line file while the suite stayed green. Not fixed here: resolving a bare anchor needs its
antecedent, and the sweep would surface far more than this PR's scope. Filed as **#91**, along with the
**22 pre-existing citations** the verifier found that resolve while pointing at the wrong construct
and the four that point at outright wrong targets.

Five code findings, all closed:

- **H1 · the new registry check passed when its own scanner was blinded.** Pointing its glob at
  `*.NOPE` made it scan zero files and report success — the exact "asserts an absence, green when the
  detector broke" shape, committed *in the test written to close a blindness hole*, one function below
  a test whose entire purpose is pinning a denominator. It now asserts the denominator too.
- **H2 · the check caught only suites that volunteered.** It matched three substrings, so a fixture
  spawning its own server under a different env var was invisible. The verifier dropped exactly that
  file in and all 21 tests passed. The check is now AST-based with two independent signals: importing
  `live_server`, or spawning a process **and** opening a socket. The conjunction is load-bearing —
  four real files here (`test_conformance.py`, `test_packaging.py`, `test_field_manifest_gate.py`,
  `test_errors_is_import_light.py`) spawn subprocesses legitimately and none touches a socket.
- **H3 · it reddened on prose.** Being a substring scan, a file whose only content was
  `"""See live_server for the shared spawn helper."""` failed it — the "guard punishes its own
  explanation" failure that AST detection was chosen to avoid, reintroduced two functions away from
  the docstring saying so. Fixed by the same AST rewrite.
- **H4 · the port rule handled `ast.Assign` only.** `DATA_PORT: int = 9113` and a dataclass field both
  evaded — and `LiveServer` is itself a dataclass, so that is the idiom a copied fixture reaches for.
  `PORTS = [9113, 9114]` evaded while the tuple spelling did not. Both forms now covered.
- **H5 · the docstring exemption was a coincidence, not an exemption.** It rested on a
  `len(value) < 60` cutoff; `test_streamed_decode.py`'s docstring names 8113/8114 and sat **27
  characters** from reddening the build. Docstrings are now exempt by node identity, which also
  un-blinds the string rule to a fixed port buried in a long argv literal.

Three CI robustness holes, all closed: `find` had no `-type f` and `cat` no `|| true`, so one
unreadable match aborted the whole dump under `bash -e` (reproduced); the dedup was exact-match only;
and the artifact step's static glob could not follow `$TMPDIR` even though the dump step had just been
taught to. Every found log is now **staged into one fixed directory** that the upload points at, so
the artifact no longer depends on where pytest put `tmp_path`.

**And a fourth vacuous criterion, in this plan.** Phase 2's acceptance criterion 1 demanded
`grep -rnE '\b(80|81|82)[0-9][0-9]\b'` over the five live files return **nothing** — over files whose
docstrings deliberately name the old ports so the history stays with the code. It could not go green
without deleting the explanation. That is the third criterion in this plan satisfiable only by
damaging what it measures, and the paragraph immediately below it in `plans/consumer-decoders-and-event-surface.md`
is a warning box about the previous one. Rewritten: the AST guard is the gate, the grep is evidence a
human reads.

**Verification:** `scripts/` guards **100** · `ruff` clean · contract gate **exit 6** with the
expected NOTE · independence gate **exit 0** · shipped code untouched · H1 and H2 both proved
red-first on scratch copies · the hardened dump step executed under `bash -e` against a tree
containing a *directory* named `seam-grpc-*.log`, which aborted the previous version. (The python
count this paragraph used to quote was wrong by one and is superseded by the round-3 figure below;
it is not restated here, for the same reason the line numbers above are not.)

#### Verification round 3 — verdict **GAP**, and the finding that matters is the *pattern*

A third verifier was asked one question above all: has this converged, or is each repair producing
its own defects? The answer was flat, and the diagnosis is worth more than any individual finding:

> *Each round fixes the demonstrated instance and calibrates only against the negative set.* A
> reviewer exhibits input X; the fix is tuned until X is caught and the four known-innocent files
> stay green; **nobody re-runs the new detector against the true positives already in the
> repository.**

That is a fifth instance of the through-line in `plans/gate-blindness-hardening.md` — a check whose
result is decided by something other than the property it names — and it produced the round's
headline finding:

- **F1 · the registry check still caught only suites that volunteered.** Round 2 replaced three
  substrings with "spawns **and** imports `socket`/`grpc`". **Three of the four suites in
  `LIVE_SUITES` import neither.** The verifier took the real `test_integration.py`, removed its
  `live_server` import, inlined a raw `Popen` with `DEVNULL` and fixed ports 9113/9114 — all three
  #85 defects, in the shape of the file it was copied from — dropped it into `python/tests/`, and the
  whole guard reported **23 passed**. One line of measurement against the registered suites would
  have killed that signal before it shipped.

  The discriminator is now `connect` — chosen by measuring **both** sets: present in all four
  registered live suites, absent from all four files that spawn subprocesses for ordinary reasons. A
  live suite is one that spawns a server *and then connects a client to it*; that is a definition,
  not a correlation.

  **The durable half of the fix is `test_the_detector_is_calibrated_against_real_live_suites`.** It
  de-adopts each registered suite — tears out the helper import, puts a raw `Popen` back — and
  asserts the detector catches all four. A future narrowing cannot pass without being checked against
  the files it exists to protect. Proved by dropping the verifier's exact file in: the guard now goes
  red.

- **F2 · `mkdir -p "$stage"` was unguarded**, in the commit whose stated purpose was removing
  `bash -e` aborts from this step. With `$stage` present as a regular file the step exited 1 before
  printing a single log — and swallowed the `::warning::` that reports finding nothing. Guarded, and
  re-executed against that exact state.

- **F3 · round 2's own `ci.yml` edit re-broke two `DECISIONS.md` citations** that round 1 had
  correctly fixed, by shifting `workflow-guards` twelve lines and repointing only the two citations it
  happened to be looking at. `PROGRESS.md` already stated the right rule — *repoint once, last, with
  the cited file frozen* — and the commit did not follow it. All fifteen `ci.yml` citations across the
  three enforced documents have now been re-resolved in one pass against a frozen file, and each was
  read against its citing sentence rather than merely checked for range.

- **F4 · three false statements in this record**, including a python test count off by one and a
  quoted line number that had gone stale. Fixed above by removing the numbers, not by updating them.
  (A fourth round measured this claim too: of the values quoted, exactly one had actually gone stale —
  the others were still current at the time. The correction was itself slightly overstated, which is
  its own small instance of the thing being corrected.)

Also closed: `_assigned_pairs` missed port-named **keyword arguments**, **function defaults** and
**dict entries** — and the commit that added `AnnAssign` justified itself with "`LiveServer` is a
dataclass, so that is the idiom a copied fixture reaches for", while *constructing* that dataclass and
`field(default=...)` are both keyword arguments the same argument should have covered (F5).
`import subprocess as sp; sp.run(...)` evaded, because `ast.Import` aliases were never resolved (F6).
`live_server.py` was exempt from the **port** rule as well as the spawn rules, leaving a hardcoded
port in the one file where it would put every suite back on a single socket (F7). And
`test_the_helper_is_the_only_copy_of_free_port` was an unfloored substring scan — structurally
identical to the test round 2 had just fixed, in a file round 2 edited (F8).

Confirmed sound by this round and not touched: `_docstring_ids` is correct in both directions across
all eight docstring positions and exempts nothing that is not a docstring; all ten "At `960cf81`"
quote-plus-commit rows verify exactly against `git show`; the Phase 2 criterion-1 rewrite is real and
not a fifth vacuity (the grep returns exactly the six docstring lines the plan names).

**Verification:** `scripts/` guards **100** · `ruff` clean · contract gate **exit 6** with the
expected NOTE · independence gate **exit 0** · shipped code untouched · F1 proved red-first by
dropping a de-adopted `test_integration.py` into a scratch tests directory · F2 re-executed under
`bash -e` against a blocked staging path · **fourteen** of the fifteen `ci.yml` citations re-resolved
against the frozen file — see round 4 for the fifteenth.

#### Verification round 4 — **GAP, but a different shape**, and the lane that broke every round is closed

Round 3 said the rate was flat and the kind identical. Round 4 found that is no longer true, and the
difference is the useful signal:

- **The CI/shell lane is closed.** It produced a finding in all three prior rounds. The verifier
  executed the dump step under `bash -e` against eight adversarial states — `$stage` as a regular
  file, `$stage` unwritable, the root unwritable, an unreadable log, a *directory* named
  `seam-grpc-*.log`, zero matches, sixty matches, the smoke log as a directory — and got **exit 0 in
  all eight**, with the `::warning::` still printed in both no-match cases. `HEAD~1` exits **1** on the
  first of those, so the round-3 fix is real and no unguarded command remains.
- **The citation lane went 14/15 in outcome but the *claim* was still false.** `PROGRESS.md:405` cited
  `ci.yml` line 588 for "`scripts/test_yank_gate.py` wired into `workflow-guards`" — written without
  backticks here, because a *wrong* citation quoted inside a citation-enforced document is itself
  extracted and checked, and would have to be made right to be discussed. That line is `spec-pin:` — a
  different job's header. The value moved by roughly seventy lines and got the commit's own `+3`
  delta instead: the mechanical translation the same commit says it stopped doing, on the one citation
  of the eight that needed a real measurement. It resolves, so the gate stayed green. Now `655-656`.
- **And one new same-kind defect, in the commit that names the pattern.** `_import_aliases`, added to
  widen the detector, *narrowed* it: recording a mapping for unaliased imports made `import os.path`
  resolve `os.system` to `os.path.system`, losing four of the five `SPAWN_DOTTED` spellings. It
  survived because the red-first proof exercised **one** of the five — the proof was as narrow as the
  bug. Fixed to alias-only, and the proof now walks every entry, each also through an alias, plus the
  `import os.path` case directly. Reverting the one-line fix turns it red.

Two claims corrected rather than defended. **The calibration test's guarantee was overstated**: the
verifier swapped `CONNECT_NAMES` for a strictly worse discriminator and all 25 tests still passed,
because `_deadopt` *injects* the tokens (`Popen`, `DEVNULL`, `9113`) that a narrowing might key on —
the calibration corpus is generated by the guard it polices. It does catch the round-3 regression
exactly, which nothing before it did, and that is now what it claims. Calibrating against the real
pre-#85 fixtures would close the rest and cannot be done from git: CI checks out shallow, so `960cf81`
is unfetchable there. **And `connect` is a name list, not a definition** — `connect_ex` plus a locally
wrapped client evades it. The prose said "a definition, not a correlation"; it no longer does.

Also taken: `"port" in name` was a substring test, so `support=2000`, `report=5000`, `transport=1500`
and `{"reports": 4000}` all reddened — and round 3 had extended that test from assignments to every
keyword argument, default and dict key in the guarded files. It matches whole words now (`portfolio`
stays green). The `free_port` uniqueness scan missed `free_ports` — the plural the helper actually
exports, and therefore the name a re-implementation would copy — while its own docstring enumerated
three singular spellings.

Left as **#92**, per the verifier's own recommendation that a fifth round has negative marginal
return: the real-fixture calibration corpus, `connect_ex`, and the false-positive margin (eleven files
here already call a `CONNECT_NAME` with zero spawns; the sets are disjoint today and that is the whole
of the safety margin).

**Verification:** python **790 passed / 17 skipped** · `scripts/` guards **100** · `ruff` clean ·
contract gate **exit 6** with the expected NOTE · independence gate **exit 0** · shipped code
untouched · both new fixes proved red-first by reverting them on scratch copies.


### Phase 3 — `policy_enforcement_of`: absent and `enforced=False` stop being the same answer · **DONE**

**What shipped.** `python/seam_sdk/_policy.py` — a frozen `PolicyEnforcement` and
`policy_enforcement_of(resp)` over a `DecisionResponse` **or** a `SessionStep`, returning `None` iff
the field is absent. Exported from `python/seam_sdk/__init__.py` in both the import block and
`__all__`. `python/tests/test_policy_enforcement.py`: **17 test functions, 21 collected**.

**The hazard, measured rather than asserted.** Three states, two of them value-identical:

| state | `HasField` | `.policy_enforcement.enforced` |
|---|---|---|
| absent | `False` | `False` |
| present, `enforced=False` | `True` | `False` |
| present, `enforced=True` | `True` | `True` |

`absent.policy_enforcement == present.policy_enforcement` is **`True`** — verified against the
generated descriptors, and asserted in
`test_the_two_states_this_module_separates_are_value_identical` so that if it ever stops holding, the
module's reason for existing has changed and someone finds out from a red test rather than from a
docstring that quietly went stale. Only `HasField` separates them, so
`if resp.policy_enforcement.enforced:` reads "the runtime did not tell me" as "the runtime told me
no", which is the fail-open direction.

**The red-first sequence was run, not skipped.** The plan asks for the naive form to be built and
watched fail, and it was worth the two minutes: the version without the `HasField` gate fails every
absence assertion and passes every other criterion, including the frozen-type and export checks. One
line, one direction.

*An earlier version of this paragraph said "eight assertions … eight ways to see it".* A verifier
pointed out that four of those eight were a single `is None` check parametrized over four session
states — and `state` is a free-form string the decoder never reads, so `pb.SessionStep(state="Banana")`
behaves identically. The count was arithmetically true and rhetorically inflated. Those four
parameters are now one test that asserts the *irrelevance* directly, which is the true thing they were
gesturing at.

**Ground truth verified before writing anything**, against the descriptors rather than the proto text:
`policy_enforcement` has presence on **both** carriers at **different field numbers** (7 on
`DecisionResponse`, 3 on `SessionStep`), so one gate covers both and the two-message-type test is not
a tautology. `enforced` has **no** presence — `HasField("enforced")` raises
`ValueError: ... does not have presence` — so it is read directly, and the code carries that as a
comment rather than an unexplained asymmetry. `policy_id` **does** have presence, which is the same
three-state trap one level down: absent maps to `None`, explicitly-encoded-empty maps to `""`.

**The docstring enumerates the three presence sites and refuses to generalise** — the commit-terminal
step, the sealed-idempotent replay, and the pending-commitment seal retry — citing
**zer07labs/seam-runtime#526**, which publishes the measured matrix in its own body. That citation is
deliberate: `PROGRESS.md`'s clean-room constraint forbids reading `../seam-runtime/crates/**`, and the
issue is the readable source. Both of the proto comment's own general rules are false and the
docstring says so: it is *not* "only on a step that resolves the session via commit" (the
sealed-idempotent replay resolves nothing and carries it), and presence is *not* tied to `decision_id`
(the expiry seal carries a `decision_id` with no enforcement, so the comment's analogy points a reader
at the opposite of the truth). Even the issue's own first draft proposed a general rule that was
self-contradictory. Enumeration is the only thing that has survived contact.

**Deliberately not added.** No `allowed`/`unenforced` convenience boolean — `enforced` is already the
boolean and `None` is already the unsafe-to-guess case, so a twin would be a second truthiness that
can go the wrong way (the argument `_collective.py` makes for `approved` with no `declined`, asserted
here by `test_the_type_is_frozen_and_has_no_second_boolean`). Not folded into `_collective.py`, whose
docstring is entirely about a growth policy and fail-closed verdict decoding that this field does not
have — folding it in would make that module's own documentation false, which is the failure #88 exists
to prevent, one file over. No `errors.py` symbol: nothing to fail closed on, and
`test_errors_is_import_light.py` makes any addition there a deliberate act.

#### Verification round — verdict **GAP (minor)**, eleven findings, all closed

Every acceptance criterion passed on independent re-run, every descriptor and #526 claim checked out,
and **no mutation passed silently** — the verifier inverted the gate, dropped it, mapped absent
`policy_id` to `""`, unfroze the dataclass, returned the raw `pb.PolicyEnforcement`, hardcoded
`enforced=False`, and added a convenience property; all seven went red. The defects were in the prose
and in what the suite did not pin.

- **"Never raises." was false.** `policy_enforcement_of(pb.AuthorizeResponse())` raises
  `ValueError: Protocol message AuthorizeResponse has no "policy_enforcement" field` — Python does not
  enforce the `Union`. That is the right behaviour (a programming error surfacing as one) but it was
  the single unqualified absolute in a module whose whole thesis is that unqualified absolutes about
  this field have been wrong every time. Qualified, and now tested across all three carrier-less
  message types.
- **The new exports were filed under the wrong comment.** They landed beneath
  `# Collective outcome (C5) — fail-closed decoding of collective_outcome` in `__all__`, which is
  false about them on three counts. The commit argues at length that folding this into
  `_collective.py` "would make that module's documentation false, which is the failure #88 exists to
  prevent" — and then reproduced exactly that, one file over, in the export list. They have their own
  comment now.
- **The frozen-type test's exclusion set was entirely dead.** It filtered `dir()` against
  `{"enforced", "policy_id", "count", "index"}`; `dir(PolicyEnforcement)` returns **no** public names
  at all, because a frozen dataclass with no field defaults puts nothing on the class. `count`/`index`
  are namedtuple artifacts. The assertion still had signal, but it read as though it enumerated the
  type's real surface. Replaced with an empty-`dir()` assertion plus an explicit `dataclasses.fields`
  check, and `pytest.raises(Exception)` narrowed to `FrozenInstanceError`.
- **Nothing went through the wire.** Every message was built in-process, which the docstring framed as
  a virtue — and the consequence was that the most realistic production shape had no test: a runtime
  emitting `policy_enforcement { }`, an empty submessage (`1a00` on the wire), which must decode to an
  *instance*, not `None`. Now pinned, along with the explicitly-empty `policy_id` round-trip and an
  `isinstance` assertion (returning the raw generated type — the design the plan rejects — was
  previously caught only incidentally, by two field assertions that happened to still pass; it now
  fails five tests rather than two).
- **Two tests were decorative.** The expiry-seal test asserted `expired.decision_id == "d-expired"`,
  which tests the protobuf constructor, and its remaining assertion was indistinguishable from the
  plain absence case. It now pins what it actually can — that the combination is representable and the
  SDK has no `decision_id`-as-proxy shortcut — and says plainly that it cannot test the runtime claim,
  which lives in another repository.
- **The absence list borrowed the proto comment's own parenthetical.** "open, propose, vote, ballot"
  is not exhaustive: #526's matrix measures **both suspended shapes** as absent too. Corrected — and
  the suite had been parametrizing `"Suspended"`, a state the enumeration did not name.
- **Three descriptor claims, one test.** `test_the_two_states_this_module_separates_are_value_identical`
  was written precisely so a descriptor change goes red instead of leaving a docstring stale. The same
  reasoning was not applied to the field numbers (7/3) or to `enforced` having no presence — the
  latter being the stated reason another test "is not a tautology". All three are asserted now.
- Also: the plan's criterion 6 quoted a **754** baseline frozen at planning time (the branch point is
  791), the RST ruler in the test module's table was 26 chars against a 32-char header, and this file
  had lost its trailing newline.

**Verification:** python **812 passed / 17 skipped** (from 791 at the branch point; skips unchanged) ·
`ruff check` + `ruff format --check` clean · all five mutations re-run against the hardened suite and
caught more widely than before (drop-gate 8 → 9 failures, empty-`policy_id` 1 → 3, raw-`pb` 2 → 5).

### Phase 4 — `policyEnforcementOf` in TypeScript, and the citations it moved · **DONE**

`ts/src/client.ts:579`, inserted immediately after `collectiveOutcomeOf` ends at `:239`, so `:218`
survived unchanged. **K = 103 as finally committed** — 100 lines at first commit, +1 for a blank line
round 1 caught missing against the file's own convention (the only such gap between **top-level**
declarations; member-level `}`-then-declaration adjacencies are ordinary and plentiful), +2 for a
TSDoc paragraph round 2 made retract a wrong claim. Every intermediate value is outside
`CITATION_SLACK`'s vacuous band and outside the 125-131 window the plan warned would go green against
the unrelated `resolveContext` citation, so the red-first result holds for the committed state and
not merely for the state it was measured in. The `submitCommit` anchor failed red-first, before
`PROGRESS.md` was touched, naming the exact new line.

**The TS hazard is not the Python one, and the docstring says which it is.** In `_policy.py` the first
two states are *value-identical* — `resp.policy_enforcement` compares equal whether the field is
absent or present-with-`enforced=False`, and only `HasField` separates them. protobuf-es models
presence natively, so in TypeScript they are already distinguishable *by value*: absent is
`undefined`, present is an object. Copying Python's claim across would have asserted a hazard this
language does not have. What does collapse them is the read a caller actually writes —
`if (!resp.policyEnforcement?.enforced)` is true for **both**, because `undefined` and `false` are
different values with the same falsiness. So the decoder is thinner here (one `=== undefined` check,
and `policyId` passes straight through where Python needs a second `HasField`) and the documentation
is the larger half of the deliverable. Both halves are stated in the TSDoc rather than implied.

**Four citations were repointed by measurement, and three of them were already wrong at `HEAD`** —
before this phase inserted a line. `submitEvaluation`/`submitObjection` were cited `:601,637` and were
actually at 623/659; `resolveContext` was cited `:804` and was at 813; the confidence-presence
mapping was cited `:623`, which is `submitEvaluation(`, not the mapping. None of that is drift this
phase caused: `:601,637` matches the `CITATION` regex not at all (a comma list has no closing
backtick after the number), and the other two are non-anchored, where the gate asserts only that the
line exists. This is issue #91's blindness measured on live data rather than argued. Final, measured
after the file was frozen, and re-measured after **each** of the two later edits that moved lines
below `:239` — the blank line (+1) and the TSDoc rewording (+2). Round 3 caught this very sentence
still carrying the round-1 values while the commit that produced it repointed the same five numbers
in four other places; they are bare `:N` companions with no path, so the gate could not see them.
At HEAD: `collectiveOutcomeOf` `:218`, `policyEnforcementOf` `:328`, the confidence mapping `:748`,
`submitCommit` `:779`, `resolveContext` `:916`. The bare companions on the
`collectiveOutcomeOf` row moved too — `:144-146` → `:146-151` (the constructor, not the doc-comment
tail) and `:207` → `:229`, the latter also stale at `HEAD`.

**The margin moved, and this record needed two goes at saying why.** Open Question 6 predicted the
insertion would shrink the closest needle-to-foreign-citation distance from 53, and it did. The first
version of this paragraph called 53 "wrong rather than stale" — reasoning that the foreign citation
`:623` named the confidence mapping while the mapping truly sat at 645, so the real distance had been
31 all along. A verifier showed that misidentifies the metric. The distance that governs
foreign-citation masking, and the only one the assertion consults, is from the needle to a citation
**as written in the document**, never to the true location of what that citation names. By that
definition 53 was exactly right for the state it described. What moved it is that the citation was
*corrected* — 623 → 748, **+125**, of which +103 is the insertion and +22 the correction — while the
needle moved only +103; the insertion by itself would have left 779 − 726 = 53 untouched. The
prediction was right; neither the plan's stated cause nor this record's first correction of it was.
Kept in full rather than quietly amended, because "a stale citation makes a hand-measured margin
wrong" and "a corrected citation moves a margin" are different failures and only the second happened.

**Round 2 then narrowed it further, deliberately, and that is the more interesting number.** Splitting
`` `ts/src/client.ts:939,774` `` into two anchored citations put a citation at 762, seventeen lines
from `submitCommit(` at 779 — and `submitObjection(`'s own margin is **14**. (This record first
called that "the tightest in that table, displacing `publish.yml`'s 27"; both halves were wrong —
round 3 measured the displaced entry as `authenticity.rs`'s 16, contradicting a sentence fifteen
lines above it in the same docstring, and the `publish.yml` line numbers quoted with it were wrong
too. The comparison is struck rather than re-derived: hand-carried margins are what round 4 replaced,
and a corrected fifteenth number would be one more of the same.) The trade was made knowingly: a comma-list matches `CITATION`
not at all, so those two positions were checked by nothing and had been wrong twice; splitting alone
would only have made them *resolve*, which would not have caught 723-versus-724. Anchoring is what
makes them falsifiable, and a citation that resolves but cannot be wrong is the vacuity this whole
plan is written against. 14 still clears `CITATION_SLACK` 3 by nearly five times, and the docstring
now says to revisit before inserting anything between `submitEvaluation` and `submitCommit`.
**Round 3 priced that trade properly, and it is worse than "17" makes it sound.** Putting the new
number in a list is not disclosing a regression: `submitCommit`'s masking headroom went from 31 to
17, and the drift that now goes undetected is small. Delete fourteen lines between
`submitEvaluation` and `submitObjection` — trimming a doc comment in a 36-line span reaches that —
and `submitObjection` lands on 748 where the confidence citation already sits, while `submitCommit`
lands on 765 within slack of `:762`; all four anchors stay green with two citations stale by 14.
Before the anchors, both cases needed a 31-line delta.

Disclosure is not the fix, and `CITATION_SLACK` was not widened (#73). Round 3 answered it with
`test_no_anchored_needle_is_satisfied_only_by_a_foreign_citation`, which asserted that no needle is
satisfied by more than one **distinct** citation of its path. **That test no longer exists: round 4
found it asserts the wrong property and deleted it** — "more than one citation satisfies" is not
"a foreign citation satisfies", and masking leaves exactly *one*. Everything the paragraph that
stood here claimed for it, including its red-first proof, is superseded by *Round 4* below, which
replaces it with claim binding. The margin numbers above stay as the historical record of what was
measured by hand; nothing now depends on them.

**`ts/src/index.ts:39` said "Two" and listed three; four names were dual-declared, and five are now.**
`CollectiveOutcome` had been in that state since Phase 3 of the previous plan and was never added, so
the comment was already false before this phase made it more so. The plan scoped that out and said to
record it; recording a known-false comment while editing the same five lines is the failure this
whole plan is about, so it was fixed instead, and the deviation is logged here. The count is now
one-per-**name**, not one-per-group: a count that must be decoded before it can be checked cannot go
stale loudly. The comment also distinguishes the two DTO entries (`CollectiveOutcome`,
`PolicyEnforcement` — decoded forms, reached only through a decoder) from the three parallel-spelling
ones, which is what a consumer reaching for `pb.` actually needs to know.

**The word "shadowed" was wrong and is gone.** The comment and the guard both claimed the root name
resolved to the hand-written export because `export * from "./client.js"` came *before*
`export * as pb`. That mechanism does not exist: `export * as pb` exports exactly one name — `pb` —
and contributes none of the module's inner names at the root, so there is no contest and ordering is
irrelevant; had two star exports genuinely collided, ESM would have **excluded** the ambiguous name
rather than resolving it to the first. These five are `pb.`-only because they are simply not on the
explicit named lists. The observable claim was right and the reason given for it was invented. Both
sites now say "declared on both sides", and both record the hazard that runs opposite to intuition:
adding one of these names to `export type { … }` would make the **generated** type win the root name
and displace the hand-written DTO.

**Beyond the plan: `python/tests/test_shadowed_names_comment.py` now enforces that comment** — and
its first version passed on the exact defect it was written to catch. The plan's criterion 6 asked
for both halves to be *asserted by reading them*, a one-time check on a comment that had already
rotted twice in the two ways such a comment can. The guard computes the dual-declared set from the
code (`ts/src/**/*.ts` against both `seam_pb.ts` and `seam_event_pb.ts`) and compares it to the list
as a **set, in both directions**, with floors on both inputs so a regex that stops matching reddens
rather than passing vacuously. Seven tests.

The first version substring-searched the whole comment block for `` `pb.X` `` — and the block's own
historical-rationale sentence contained `` `pb.BudgetLimits` `` and `` `pb.StepUsage` `` in prose. A
verifier deleted their entire list entry, leaving **"FIVE" above a list of three**, and all nine
tests passed. The sentence explaining the old bug is what blinded the new guard. List entries are now
matched by indentation and prose cannot satisfy them, with
`test_a_name_mentioned_only_in_prose_does_not_count_as_listed` pinning that distinction against a
synthetic block, and the offending sentence moved out of the comment into this record where it
belongs. Five mutations re-run against the fixed guard — delete a list entry, drop a name, FIVE →
FOUR, list a non-dual-declared name, demote a name from list entry to prose — each caught by two
tests. A missing generated tree now fails **six** tests instead of aborting collection (the
`parametrize` that evaluated at import time is gone), verified by running the whole suite with `GEN`
pointed at a nonexistent file. Round 2 measured four and round 3 found six: the two guards round 2
itself added also read `GEN`, so the sentence was invalidated by the same commit that corrected its
number from 819 to 818. **The passing total is deliberately not quoted here any more.** It was, as
`6 failed, 827 passed`, and round 4 re-measured it at 845 — the suite grew, which says nothing about
the property. Only the failure count is the claim; pairing it with a whole-suite total made every
future test an invalidation of this sentence.

**Open Question 1 answered, narrowly: `PolicyEnforcement` was NOT promoted to a named export.**
`ts/tests/policy_enforcement.test.ts` imports `PolicyEnforcementSchema` from the generated module
directly, exactly as `ts/tests/collective_outcome.test.ts` does for `CollectiveOutcomeSchema`, so
nothing in this phase needed it. `pb.PolicyEnforcementSchema` remains the consumer path and the
dual-declaration comment now documents it. The broader public-surface question — whether the two DTO
types should be named exports alongside the schemas — stays open and unchanged by this phase.

**Verification, re-measured after the gap fixes rather than carried forward.** `npm run typecheck`
and `npm run build` clean · `npm test` **136 tests, 126 pass, 10 skip, 0 fail**. The branch point was
**112 pass / 122 tests**, measured by checking out `978d05d` and running it, not inferred — the first
draft of this line said 120 and was wrong; `ts/` is byte-identical between the branch point and this
phase's parent, so the whole +14 is the new suite. Python **835 passed / 17 skipped**, decomposed
against 812 at the Phase 3 commit: **+10** from the dual-declaration guard, **+10** from citations
this phase added to the three enforced docs (which `test_each_citation_resolves` parametrizes over),
**+2** from the two new `ANCHORED` entries, and **+1** for the computed margin check. Every arm counted, because the first draft of this
line reported 821 with a `+9` that omitted the citation arm entirely — a number written before the
prose that changed it, and never re-measured; the second draft said 822 and was overtaken by round 2.
Skips unchanged throughout. `ruff check` + `ruff format --check` clean · `scripts/` 100 passed ·
contract gate exit 6 naming exactly the five recorded lag fields.

Six decoder mutations run against the TS suite — fail-open on absent, the `enforced === false`
inversion, `policyId ?? ""`, returning the generated message, hardcoding `enforced: true`, and
inverting the presence test — caught by 5, 4, 3, 2, 2 and 13 tests. One further mutation,
`if (!enforcement)`, passes silently and is an **equivalent mutant**: a protobuf-es message object is
always truthy, so the two spellings cannot differ. Recorded rather than papered over — an equivalent
mutant is not a gap, but calling it one, or quietly not mentioning it, is how a mutation score gets
inflated.

**A CHANGELOG entry was missing and nothing gates that.** Phases 3 and 4 shipped two new public
functions and two new exported types in two languages with no `Unreleased` entry, while their direct
sibling `collective_outcome_of` has a full one — and no later phase in this plan touches these APIs,
so it would have shipped absent. Added for both languages. Writing it moved the `No yank` block 28
lines down, which broke the `CHANGELOG.md` anchor cited from **both** COMPATIBILITY.md and
DECISIONS.md; both were repointed by measurement in the same edit. That break is the gate working:
unlike the four `ts/src/client.ts` citations this phase found already-wrong, this one was anchored,
so it reddened the moment it drifted.

#### Round 2 — verdict **GAP**, nine new findings, all closed

The thirteen round-1 findings all verified as closed, every measured number reproduced exactly, and
the guard's bypass was confirmed shut against twelve fresh attempts (prose at three indentations, a
split block, a Cyrillic lookalike, names inside the intro line, tab indentation). The pattern held
anyway: the fix pass introduced four more.

- **The commit that claimed to have shifted every citation below `:239` missed one.** `:71` still
  cited `ts/src/client.ts:939,774`; the true lines were 724 and 760, and both cited lines are the
  `*/` terminating the preceding doc comment. It was ungated for the reason this phase had already
  documented in the same file — a comma-list matches `CITATION` not at all — so the claim went into
  a commit message unchecked. Fixed by splitting the three comma-lists on that row into six ordinary
  citations and **anchoring** `  submitEvaluation(` and `  submitObjection(`, because splitting alone
  would only have made them resolve, which does not catch 723-versus-724. The margin cost is recorded
  above rather than absorbed.
- **The retracted word survived at two more sites.** The commit's own message says "the word
  'shadowed' was wrong and is gone", and `ts/src/client.ts` still said "Shadows the generated
  `pb.PolicyEnforcement` … see the shadowed-names note in `index.ts`" — pointing at a note that no
  longer carries that name — with the repo-map row above saying "all five actual shadows". Both now
  say "declared on both sides".
- **The paragraph written to state the mechanism correctly carried a false universal.** "Everything
  else from `../gen/` is re-exported by the explicit lists below": the lists carry **40** names and
  the two generated modules declare **167**. 127 reach the root only under `pb.`/`ev.`, which the
  same file says twelve lines further down. Corrected in both the comment and the guard's docstring,
  with the measured numbers.
- **The plan's own Phase 4 Status line, five lines from a block this commit edited**, still read
  "K measured at 100" and repeated the "wrong rather than stale" framing that the commit retracted.

Three more in the guard itself, each demonstrated rather than argued. `DECL` matched only
`interface|type|class|const|function|enum`, so `export abstract class ContextBinding` and
`export async function GrantView` — two genuine dual-declarations — left all seven tests green with
the comment still saying FIVE; the floors cannot fire on a detector that stopped matching one *form*.
`LIST_ENTRY` matched only `` `pb.X` `` while `GEN` had been widened to the event module, so an
`ev.`-namespaced name was **unlistable**: the only spelling that turned the guard green was
`` `pb.SeamEvent` ``, which does not resolve. And the comment's headline hazard — that adding one of
these names to `export type { … }` makes the generated type win the root name — was guarded by
nothing; a verifier proved it silently true (`tsc --noEmit` exit 0, the root `CollectiveOutcome`
becoming the wire message) and proved all seven tests stayed green while it was.

Also corrected: "4 failed, 819 passed" was 818; two `CHANGELOG.md` companions in the repo map
(`:516-518`, `:521-526`) that this phase pushed 28 lines further from targets they had already missed
by ~87 (round 3 caught the first figure double-counting that push — 115 is the *post*-push drift); a COMPATIBILITY.md citation for `opts.canonical` that pointed at line 265 of
`ts/src/client.ts` (written without backticks here, since it names a position that was already wrong
before this phase widened it) and now lands inside the new `PolicyEnforcement` interface — repointed
to `ts/src/client.ts:793`; and a historical mention of a
long-removed citation that was written in backticks and so read as a live one.

**Round-2 verification:** python **833 passed / 17 skipped** (835 at the end of round 3) · TS 136 / 126 pass / 0 fail ·
`tsc --noEmit` + `npm run build` clean · `ruff` clean · `scripts/` 100 · contract gate exit 6 naming
exactly the five recorded lag fields. Four new guard mutations, each caught: a dual-declared name
placed on the explicit re-export list, an `abstract`/`async` declaration pair, an event-module name
listed under the wrong namespace, and a blinded re-export detector. Ten tests in the guard now.

#### Round 3 — verdict **GAP**, fourteen findings, all closed

Round 2's nine verified closed on re-check, every number re-derived and correct, and Phase 4's six
acceptance criteria confirmed met against the final state. The pattern held a third time: three HIGH
findings, and the two most interesting are both the same failure — *a commit that corrected a number
and invalidated the sentence around it in the same edit.*

- **The guard added to close round 2's headline hazard was bypassed by the idiomatic spelling.**
  `export { BallotChoice, type PolicyEnforcement } from "../gen/…"` — an inline `type` modifier
  inside the braces, which is what `verbatimModuleSyntax` encourages — left the token as
  `"type PolicyEnforcement"` and all ten tests green. A verifier applied it to the real file and
  proved the consequence: `npm run typecheck` exit 0, and a probe on `PolicyEnforcement["$typeName"]`
  **compiles**, so the generated wire message had silently won the root name. Two more ordinary
  spellings did the same — an inline `//` comment after a name hid the *next* entry, and any local
  `export { … } from "./x.js"` above a generated list let the non-greedy `.*?` span across it and
  garble the first generated name. The tokenizer now strips `type`/`typeof` and line comments, and
  the block regex uses `[^{}]*?` so a match cannot cross a block. All three reproduced red.
- **"4 failed, 818 passed" was corrected from 819 by the same commit that made the whole sentence
  wrong.** Round 2 added two guards that also read `GEN`, so a missing generated tree now fails
  **six** tests, re-measured. The passing total is no longer quoted alongside it: round 4 measured
  the same six failures against 845 passed rather than 827, because the suite grew — which is a
  third re-measurement of a number that was never the claim.
- **The "final, measured" citation list was stale by 2** — invalidated by the very commit that
  repointed those same five numbers in four other places and missed this paragraph. They are bare
  `:N` companions with no path, so the gate could not see them. This is the third time this phase
  that the unanchored-companion form has carried a wrong number through a commit that claimed to
  have swept it.

**The margin table is no longer maintained by hand, which is the real fix.** Round 3 found *three*
wrong numbers in the docstring that documents the anchoring limit: it named `authenticity.rs`'s
tightest margin as 16 "needle at 256, citation at 238" when 16 is needle 238's margin and 256's is
18; it told a reader to revisit before citing near `:199`, `:340`, `:367`, `:413` when `publish.yml`
is cited at 199, 354, 381, 428; and Phase 4's own claim that 14 "displaced `publish.yml`'s 27" was
wrong, since what 14 displaced was `authenticity.rs`'s 16 — a claim that contradicted a sentence
fifteen lines above it in the same docstring. Three hand-carried numbers rotting inside the file
whose job is catching rotten numbers is not a docstring problem, so round 3 replaced them
with a computed check — which round 4 then found asserts the wrong property and deleted. The
docstring now carries no margin numbers at all and the property is asserted by claim binding; see
*Round 4* below.

Also closed: `PROGRESS.md:68` line-anchored into the gitignored `_gen/` tree in violation of
`test_no_document_line_anchors_into_a_generated_file` **and** of the rule stated in the row directly
above it, evading both only because a comma-list matches `CITATION` not at all — the same commit that
split the comma-lists one row down left this one, which was the actual rule violation. `DECL` still
mis-parsed `export const enum` (capturing the word "enum"), missed `let`/`var`/`function*`, and
counted `export default class` as a root name it is not. A third live-looking citation naming a past
position. "~115" double-counted a 28-line push over an ~87-line pre-existing drift. A third
present-tense "shadowed-names comment". `CITATION_SLACK`'s citation in the plan, off by 11 after this
phase's own insertions. A repo-map row citing `:606` for a claim about `:607`. And "the only such gap
in the file" had dropped the "between top-level declarations" qualifier that makes it true.

**Round-3 verification:** python **835 passed / 17 skipped** · TS 136 / 126 pass / 0 fail · `tsc` +
`npm run build` clean · `ruff` clean · `scripts/` 100 · contract gate exit 6 naming exactly the five
recorded lag fields. Four new guard bypasses reproduced red then caught: the inline `type` modifier,
the inline comment, the cross-block span, and `const enum`/`let`/`function*` declarations. The
masking check proved red-first by moving the `resolveContext` citation to `:780`. An independent
mutation set against the TS decoder found no new survivor — **which round 4 falsified: a wider
18-mutation set found four, including `enforced: false`.** See below.

**Round-4 verification — the fourth round, and the first asked whether the *generator* was closed.**
GAP, twelve findings, all closed. The pattern from rounds 1-3 held again: defects were found in the
code that fixed the previous round. What is new is that round 4 was also asked, explicitly, whether
the process that keeps producing them had been closed, and answered no — with three broken
*mechanisms* named, not three wrong numbers. Those three are what this round fixed.

**The one that would have shipped: no TypeScript test ever asserted `enforced === true`.** Mutating
`enforced: enforcement.enforced` to `enforced: false` — reporting every policy-gated decision as
unenforced, which is exactly the fail-open this phase exists to prevent — passed `tsc` and all 136
tests. The 18 tests present asserted `!== undefined`, the `policyId` field, and the absent case;
none pinned the boolean's *value*. Four tests added: `enforced=true` and `enforced=false` each
asserted as a whole object against a literal on both carriers, `enforced` proved independent of
`policyId` presence, and the field numbers/presence the TSDoc claims asserted against the real
descriptors via `FeatureSet_FieldPresence` from `@bufbuild/protobuf/wkt`. The four mutations that
survived now die at 2 / 1 / 1 / 4 failures. The round-3 claim quoted above — "an independent
mutation set found no new survivor" — was true of the set it ran and false of the property it
implied; a mutation set is a floor on coverage, never evidence of its absence.

**The round-3 masking check asserted the wrong property, so it was green on the very scenario this
record describes.** `len(set(within)) > 1` says "more than one citation satisfies this needle" —
but masking leaves exactly *one*: the stale citation stops matching and the foreign one takes over.
Reproducing round 3's own documented scenario (delete fourteen lines between `submitEvaluation` and
`submitObjection`) gave 213 passed. Replaced with **claim binding**: `CLAIM_LINES` maps each
anchored needle to the text of the line making the claim, and a needle may only be satisfied by
citations *on that line* — the single line for a `|`-prefixed table row, ±1 for wrapped prose.
Paragraph scope was rejected on measurement: `DECISIONS.md`'s `authenticity.rs` paragraph carries
all four of that file's citations, so paragraph scope would restore the masking it is meant to
remove. Red-first proof now fails **both** needles the old check let through. Writing the map
surfaced ten needles needing claim lines, eight of them pre-existing gaps the path-only check never
had a way to see.

**A `/* block comment */` bypassed the export guard, with a proven `tsc` consequence.** The
tokenizer stripped `//` comments only, so a name commented out in block form still counted as
re-exported. Six bypasses were reproduced red and are now caught, including `A as B` binding the
wrong name (`split(" as ")[0]` takes the *source* name; ESM binds the target) and a file reachable
from `index.ts` star-exporting a generated module wholesale. The guard now walks every
root-reachable source rather than `index.ts` alone.

**Also closed:** comma-list citations added to the generated-tree anchor scan, closing an evasion
class rather than the two instances of it; two `_gen/` line anchors removed; a calibration floor on
the anchored table; the `submitEvaluation`/`submitObjection`/`submitCommit`/`resolveContext`/
`canonical`/`policyEnforcementOf` citations moved +10 by this round's own TSDoc edit; and the plan's stale citation of the
no-yank block in `CHANGELOG.md` repointed to where that block actually sits (written without a
line number here on purpose — quoting the wrong one in the act of recording that it was wrong is
this record's own recurring failure).

**Two claims in this file named a test that no longer exists**, and one docstring in the live guard
did the same. All three now say what actually holds. The margin numbers throughout the round-2 and
round-3 narrative are kept as the historical record of what was measured by hand — nothing depends
on them any more, and the comparison that was wrong twice is struck rather than re-derived a third
time.

**Where this stops.** The round-4 verifier's own recommendation was to fix the three broken
mechanisms and merge, explicitly: do not hold the PR for a fifteenth wrong number. Roughly twenty
hand-carried claim-sites remain in this record. They are prose about history, not gates; the gates
are computed. That is the line this round draws.

**Round-4 verification:** python **851 passed / 17 skipped** (835 at the end of round 3) · TS 140
tests / 130 pass / 0 fail · `tsc` + `npm run build` clean · `ruff check` + `ruff format --check`
clean · `scripts/` 100 passed · contract gate exit 6, naming exactly the five recorded lag fields.
The `enforced` mutation set re-run at 2 / 1 / 1 / 4 failures where it was 0 / 0 / 0 / 2. Missing
generated tree re-measured: still six failing tests.

### Phase 5 — the `seam.event.v1` field surface stops being unmanifested (#88) · **DONE**

`contract/event-field-manifest.txt` declares all **90** `seam.event.v1` fields across **11** messages,
compared per language in both directions plus python-against-ts directly, exiting **8**. The last
contract surface this SDK generates from that nothing checked as a whole.

**What was actually covering it before, measured rather than assumed.** Four presence probes
(`session_lifecycle`, `chain_head_attestation`, `ciphertext_digest`, `AuditEntryEvent.actor`) out of
ninety fields — the four the SDK decodes. They never fire on anything else added, removed or renamed.
`scripts/check_vendored_spec.py` only catches drift in `verify/docs/seam-event.v1.md`, and only when
the runtime also edits that markdown doc; a `.proto` change with no spec-doc edit is invisible to it.
So the outbox contract `seam-connectors` consume and `verify/` reads could grow a field, reach every
consumer through this SDK, and leave every gate green. Red-first, captured against `HEAD`'s script
run from the repo root: **exit 6, the api NOTE, and zero lines mentioning the event field surface** —
and no `SEAM_PY_EV`/`SEAM_TS_EV` override existed, so a mutated event tree could not even be shown to
it without mutating the real gitignored stubs.

**The extractors are parameterised, not duplicated.** `fields_python` takes the stub path;
`fields_ts` takes the path and the proto package, passed as an awk variable rather than interpolated
into the program text so a package can never be read as a regex. With only those two substitutions
the existing extractors yield 90 and 90 with **zero** one-sided entries. A second pair would have
been a second place for the nesting and keyword-name bugs those two already solved, and only one copy
would ever get the fix. `fields_python` deliberately takes no package argument: a `.pyi` carries no
package qualification anywhere, so the file *is* the selector — stated in its header, since the
asymmetry otherwise reads as an oversight.

**A separate file, and the reason is in the code rather than in taste.** `manifest_fields` is
`grep -vE '^\s*(#|$)' | grep -v '#'` — a **negative** filter, "everything that is not an enum line".
An event line carries no `#`, so it would land in the api field set and be reported MISSING from the
api stubs. No delimiter fixes that: `%`, `@`, `!` are all free in a proto identifier and all still
land in `manifest_fields`' set, so a third partition is unreachable whatever character it picks.
Sharing the file means rewriting the api gate's filter for the event gate's benefit. Second reason:
`--write-manifest` deletes `contract/expected-local-lag.txt` on every api field write, and the api
surface has a real recorded lag while the event surface has none — one file means every event rewrite
destroys the api recording. The delete is now explicitly scoped to the api write, with the reasoning
next to it.

**Placement is the whole design, and it is the one thing a single test cannot pin.** On every local
checkout the api field surface disagrees (the recorded ACDP lag), so `exit 6` always fires. A probe
after it never runs locally — `make check-contract` would gate nothing on `seam.event.v1`, forever,
while looking exactly like a run that did. A probe that exits 8 on the spot preempts the api report.
Correct is the third option: computed in the same single pass as `field_surface_rc`/`enum_surface_rc`,
reported alongside them, decided once at the end — which is what the script already argues for the
enum probe ("a script that exited on the field report first would never show the enum one").

**Update (2026-09-07): the premise sentence above no longer holds, and the conclusion is stronger
for it.** This checkout has been regenerated from the BSR, so the api field surface agrees and a
bare local contract-gate run exits **0** — `exit 6` no longer always fires locally. That removes
the *reason* the after-the-api-report placement was unsafe, not the *risk*: the next time local
stubs fall behind the BSR, `exit 6` fires again, and a probe sitting after it would go silent for
exactly as long as nobody regenerates — silently, and looking like a run that gated. The placement
chosen here is correct in both states, which is why it was chosen over the one that merely happened
to work in the state the repo was in that day.

Both wrong placements were **built and measured**, not reasoned about. Exiting on the spot is caught
by `test_both_surfaces_disagreeing_at_once_reports_both_and_exits_8` and only by it — the api report
vanishes from the output. Reporting after the exit is caught by the three single-surface cases, which
go exit 0 instead of 8; that variant leaves the both-surfaces test green, since the api failure
carries the block. The test docstring says which case catches which, because a reader looking for one
decisive test will not find one.

**Precedence: 8 wins over 6, decided rather than inherited.** 6 is the code a local checkout produces
on every single run and that CI and `CLAUDE.md`'s Gotchas both say to read past after checking the
NOTE. An event regression exiting 6 would be a real failure wearing the code that means "ignore
this". Exit **7** is shared with the api-side asserts, and that is not inconsistent with 8 being
distinct from 6: 7 names a **failure class** — "a structural precondition the extractors assume
failed" — which is the same class for either contract, while 6 and 8 name a **contract**.

**Zero enums and zero nested messages are asserted, not assumed.** Both facts are load-bearing and
both would fail silently *and symmetrically*: a nested message's fields are dropped from Python and
TypeScript at once by the shared extractors, and an enum value has nothing on either side to compare
against. An empty event-enum partition compared in both directions would pass for the wrong reason
and keep passing after the contract grew an enum — the exact vacuity
`plans/gate-blindness-hardening.md` exists about. `assert_event_surface_preconditions` refuses
(exit 7) on any of the four shapes, and all four are proved red.

**`--write-manifest` now writes three files, and that is a hazard the same commit had to close.**
`python/tests/test_field_manifest_gate.py`'s `manifests` and `enum_manifests` fixtures call the real
script with `--write-manifest`; without `SEAM_EVENT_FIELD_MANIFEST` in `_run()`, an ordinary `pytest`
run would have rewritten the committed `contract/event-field-manifest.txt` as a side effect — verbatim
the hazard that fixture's own docstring already names for the RPC manifest. Beyond the write: every
`returncode == 0` assertion in that file would otherwise have depended on the committed event manifest
agreeing with the ambient event stubs. That is true today, which is exactly what makes it dangerous —
an api-gate test silently decided by an unrelated contract and by whichever checkout it runs in.
Verified after the change: a full `pytest` run leaves `git diff contract/` empty.

**The `:583` comment was rewritten, not amended.** It claimed the event gap "is real, not merely
undocumented" and that closing it "needs its own manifest". Both sentences are now false, and a
comment that describes a closed gap as open is worse than no comment. It now names
`contract/event-field-manifest.txt`, and says explicitly why the four presence probes survive it
rather than being duplication — they fire when the manifest is absent or just rewritten, and they
assert what the SDK *reads* rather than what the contract *contains*.
`test_the_presence_probes_still_refuse_what_the_manifest_gate_accepts` pins the behavioural half (one
case per probe, each isolating that probe from the manifest) and
`test_the_comment_that_stops_the_probes_being_deleted_is_still_there` pins the comment, so a later
reader cannot delete them as redundant. *(This paragraph named
`test_the_four_named_presence_probes_are_still_there` until 2026-09-01 — round 5 established that it
could not fire and replaced it, and this sentence was left behind pointing at a test that no longer
exists.)*

**`Makefile`'s exit-code comment was already stale before this phase**, listing 0-4 when 5, 6 and 7
had all shipped. Adding 8 to a list that stopped at 4 would have shipped a comment more wrong than
the one it replaced, so all four were added together and the omission is recorded in the comment
itself.

**Also:** `plans/README.md`'s Active table gained a row for this plan, which had none — and one for
`gate-blindness-hardening.md`, which had none either despite being the plan this repo's whole vacuity
discipline comes from and which nearly every guard test added since cites.

**Phase-5 verification:** python **864 passed / 17 skipped** (851 before; the new file holds **10
test functions collecting 13 tests** — one is parametrized four ways, which is where 10 and 13
diverge; an earlier draft of this line said "+11 test functions, one of them parametrized four ways",
which cannot be both) · `contract/event-field-manifest.txt` 90 field lines, 11 messages, no
field line carrying `#` · independently reproducible:
`grep -c FIELD_NUMBER python/seam_sdk/_gen/seam/event/v1/seam_event_pb2.pyi` → 90 and
`grep -c '@generated from field:' ts/gen/seam/event/v1/seam_event_pb.ts` → 90 ·
`STREAM=1 EVENTS=1 ./scripts/check-contract.sh` on the real tree still exits **6**, still NOTEs
exactly the five recorded `ContextBinding` lag fields, **and prints
`OK — the event field surface matches contract/event-field-manifest.txt in both languages`** plus
`PRESENT all 90 declared seam.event.v1 fields` for both languages — so "checked and clean" is
distinguishable from "never ran", which is the failure mode the placement guards against ·
`git diff contract/` empty after a full pytest run · `grep -n 'has NO field-surface manifest'
scripts/check-contract.sh` no longer matches and `contract/event-field-manifest.txt` appears 5 times ·
`ci-ok`'s `needs:` and `ADVISORY` untouched.

### Round-5 verification (Phase 5) — twelve findings, all closed

Same shape as rounds 1-4: the verifier confirmed all ten acceptance criteria MET, reproduced both
placement claims exactly as written, and could not break the extractors (two independent oracles —
Python descriptors and protobuf-es's decoded `fileDesc` — agree with `fields_python`/`fields_ts`
set-for-set, 223/223 api and 90/90 event, zero one-sided entries). It then found twelve defects.

**The one that mattered.** `test_the_four_named_presence_probes_are_still_there` could not fire. It
grepped the whole script source for `session_lifecycle`, `chain_head_attestation`,
`ciphertext_digest` and `AuditEntryEvent.actor` — and all four also appear in three *comments*,
including one this very phase added. Proven by deleting the entire probe loop: the script still
exited 6, printed zero probe lines, and the guard stayed green. The single test standing between "a
later reader deletes these as duplication" and that actually happening was decided by something
other than the property it names — the same shape as every previous round's headline finding.

Replaced with a behavioural case that isolates the probes from the manifest instead of grepping for
them: rename `SeamEvent.session_lifecycle` in **both** event trees, then `--write-manifest` so the
manifest agrees exactly. The manifest gate now has nothing to say — asserted, by re-running with
`STREAM=0` and requiring the clean-path line — so the only thing that can still catch it is the
probe, and under `STREAM=1` it exits 2 naming the field in both languages. Re-measured against the
probe-loop deletion: **red**.

**The gate's own output was lying about its exit code.** The recorded-lag NOTE ended "so this STILL
exits 6 below" unconditionally, on the `lag_match == 1` path — which is *every local checkout*. In
the one scenario exit 8 was invented for (the api lag matching, as it always does, while the event
surface has a real regression) the run exits 8 and that sentence tells the reader it ended in the
code `CLAUDE.md`'s Gotchas say to read past. The confusion 8 exists to prevent, printed by the gate
itself. No test in either gate file built a matched lag together with an event disagreement, which is
why it survived. Now conditional on `event_field_surface_rc`, with both branches pinned: the clean
branch by `test_field_manifest_gate.py`'s exact-match test (which already asserted the sentence), the
firing branch by a new case that constructs the lag and mutates the event tree together.

**A redirect that closed half of what its comment claimed.** `test_field_manifest_gate.py::_run`
redirected the event *manifest* but not the event *stubs*, so the api gate's probe and its
precondition assert still read the ambient trees — exactly the coupling the comment said had been
removed. Measured: an ambient `SEAM_PY_EV` skew failed **10 of 35** tests in that file, including all
four lag tests. Both halves are redirected now; re-measured under the same skew, **35 passed**.

The remaining nine were smaller and are all closed: the plan's own required docstring update on the
`returncode != 7` test (exit 7 now has two causes and a failure there does not say which); three bare
`:NNN` refs in this file that the diff moved and nothing could check — a naked line number has no
path, so `test_compatibility_citations_resolve.py` never sees it, and one had been stale since the
guard moved from `:473` to `:571` — replaced with text that names what it points at rather than where
it sits; a dead manifest copy in `_seed_event_tree` whose stated rationale no call path exercised;
`Makefile`'s exit-code list still wrong on code **1** (the admin surface joined it in #36 and never
reached the comment) in the same list whose whole point was being complete; a `_require_stubs()` on
the anti-vacuity floor test, which reads only the committed manifest and so could skip on the one
checkout least able to notice an empty manifest; the ambient `90` hard-coded into the clean-path
assertion, now counted from the manifest that case itself wrote; two comments that overstated what
they guaranteed (a `.pyi` *does* carry package qualification, just never on a line the extractor
reads; passing the package as an awk variable stops shell splicing, not regex interpretation — the
`gsub` is what does that); and this file's own "+11 test functions, one of them parametrized four
ways", which cannot be both — it is 10 functions collecting 13.

**Re-verified after the fixes:** python **864 passed / 17 skipped** · `scripts/` **100 passed** ·
TS **130 pass / 0 fail**, `tsc` clean · `ruff` clean · `STREAM=1 EVENTS=1 ./scripts/check-contract.sh`
still exits **6**, still NOTEs exactly the five recorded `ContextBinding` fields, and now says out
loud that the api surface is the only thing that fired · `git diff contract/` empty after a full
pytest run · both new tests measured red against the mutations they exist to catch.

### Round-6 verification (whole feature) — seven findings, all closed

The final gate over the cumulative diff, run after the reconcile record was written. It confirmed the
round-5 fixes are sound — it could not make any of them vacuous, and it independently reproduced the
`lag_match == 1` construction, both NOTE branches, and the completeness of the `SEAM_PY_EV`/
`SEAM_TS_EV` redirect — and then found seven defects, five of them created by the round-5 commit
itself.

**The gate's corrected output still pointed at an uncorrected claim.** Round 5 made the script's NOTE
conditional because "so this STILL exits 6 below" was false on the exit-8 path. `CLAUDE.md`'s Gotchas
said the same thing unconditionally — and the NOTE's closing line is literally *"See CLAUDE.md's
Gotchas."* So the exit-8 run printed "This run does NOT exit 6" and then sent the reader to a document
asserting it always exits 6. Nothing guards that text; it is the unchecked-claim class this whole plan
is about, one document further out than anyone was looking.

**The commit that closed a stale-citation finding broke five citations of its own.** All five were
exact at `0fc3ab7` and wrong at `d09e505`: it added 5 lines of comment to `scripts/check-contract.sh`
and 22 to `python/tests/test_field_manifest_gate.py` above the cited constructs and repointed one row.
`:226` landed on a comment, `:266` inside `fields_ts`'s awk body, `:69` on a blank line — and all
three still *resolved*, because `ANCHORED` held no entry for either path. Repointed, and all five are
now anchored with `CLAIM_LINES` bindings. Measured: reverting them to their stale values fails **8**
tests where it previously failed none. The row that had argued a citation should "name what it points
at rather than where it sits" was the row directly above them.

**The replacement anti-vacuity guard pinned one probe of four.** Round 5's behavioural test mutated
only `session_lifecycle`. Deleting the other three probes from the loop left the whole suite
**byte-identical to baseline**. Now parametrized over all four; measured, deleting three reddens
exactly those three cases and leaves `session_lifecycle` green.

**And one of the four probes could be satisfied by a comment about the field.** `AuditEntryEvent.actor`
matched on `\bactor\b`, and `ts/gen`'s generated comment carries *"Mirrors `AuditEntryPb.actor` (tag
4)."* verbatim from the proto — so renaming the TS declaration to `principal` still reported PRESENT.
Round 6 anchored all four probes to declarations; round 7 found that this narrowed the hole without
closing it and replaced the mechanism outright — see below.

Also closed: a paragraph here naming a test round 5 had deleted, thirty-five lines above the paragraph
recording that it deleted it; the reconcile arithmetic in `DECISIONS.md`, which gave two different
wrong partitions of its own seven sub-sections and counted an eighth entry that has no sub-section;
and `Makefile:31`, which said "the RPC + Authorize probes are always hard gates" two lines above the
exit-code list that round 5 had just corrected to include admin.

**Re-verified after these fixes:** python **878 passed / 17 skipped** · `scripts/` **100 passed** ·
TS **130 pass / 0 fail**, `tsc` clean · `ruff` clean · contract gate exits **6** with the five
recorded fields and the positive event lines · `git diff contract/` empty after a full pytest run ·
the event gate file is now **10 test functions collecting 16 tests**.

### Round-7 verification — four findings, two of them created by round 6's own fixes

Scoped to the round-6 commit, on the reasoning that six rounds running had found the defects there
rather than in the phase. Two were.

**The exit-code paragraph was wrong for the third consecutive time.** Round 5 removed "so this STILL
exits 6" from the script because it was false on the exit-8 path; round 6 removed the matching claim
from `CLAUDE.md`; and round 6's replacement — "the same run exits **8** if `seam.event.v1`'s field
surface also disagrees" — is false too. A regression in one of the four streamed-payload mirror
fields, which are the only `seam.event.v1` fields the SDK actually decodes, is refused earlier by
`STREAM=1` with exit **2** and no NOTE printed at all. Measured, running exactly the command the
Gotcha documents. Three rewrites of one sentence, each replacing a wrong unconditional claim with a
different wrong unconditional claim, because nothing ever measured it.

That is now guarded. `test_claude_mds_gotcha_names_the_exit_codes_this_gate_actually_produces`
constructs all three runs — matched lag with a clean event surface (**6**), matched lag with an event
disagreement (**8**), and a renamed mirror field (**2**) — and requires the paragraph to name every
code it just measured. It locates the paragraph by the *command*, never by a code, so a paragraph that
dropped one cannot escape by no longer being found. Measured red against deleting the exit-2 sentence.

**Anchoring the probes to declarations left a bigger hole than the one it closed.** A file-wide grep
does not know which *message* declares a field. Moving `actor` from `AuditEntryEvent` to
`ChainHeadAttestation` in both trees and re-recording the manifest left the entire gate green at
exit 0, printing `PRESENT AuditEntryEvent.actor (tag 4)` against an `AuditEntryEvent` that no longer
declares it. The label named a message; nothing checked the message.

The probes no longer grep the stub files at all. `probe_event_field` asks `fields_python`/`fields_ts`
— the same class-scoped extractors the manifest gate uses — for an exact `Message/field` line, and
checks the tag separately on the TS side. `test_a_field_moved_to_another_message_still_fires_its_probe`
is the strongest form of this file's manifest-cannot-see-it case: the manifest is perfectly content,
the field exists on *some* message in both languages, and only a probe that knows where it belongs
can refuse. Measured red against the round-6 mechanism.

**The tag claim was over-general** — `.pyi` files record no tag values anywhere, so the Python arm is
structurally tag-blind and the manifest gate is too (it compares `Message/field`). The TS arm is the
gate's only tag check, on four fields. The script's own comment scoped it correctly; this document
did not, and now says which arm carries it.

**And round 6 repeated its own finding one document over.** It shifted `DECISIONS.md` by +8 lines and
repointed none of the citations *into* it: `PROGRESS.md:87` landed on the yank/no-yank decision
instead of the buf-plugin one, and `:158` on a line of prose instead of the section heading it calls
a "lookup key". Both still resolved. `DECISIONS.md` is the highest-drift citation target in the repo
— every reconcile pass prepends to it — and it had no anchors at all. Both are repointed and both are
now in `ANCHORED` + `CLAIM_LINES`.

The mechanism then proved itself inside this same round: adding `probe_event_field` shifted
`check-contract.sh` by 24 lines, and the five anchors added in round 6 failed **immediately**, naming
each construct and its new line. That is the first time in seven rounds a citation drift was caught
by a test rather than by a verifier reading the file.

**Then the same sweep, run against round 7's own commit, found five more.** The technique is
mechanical and worth recording, because seven rounds of verifiers reading files had not caught these:
for every backticked `file:line` in a guarded document pointing into a file the commit changed, print
the cited line's content at both revisions and flag any that differ. Five `DECISIONS.md` citations
into `scripts/check-contract.sh` came back — the field-manifest decision record's whole set. Nothing
on this branch broke them: at `origin/main`, `:383` was `awk '` and `:262` was
`expected_local_lag_age_days() {`. They had been stale for a long time and had never been checked
beyond "the line exists", which is the entire finding this plan keeps re-discovering in new places.
The script has roughly doubled in length since they were written. All five repointed, all five now in
`ANCHORED` + `CLAIM_LINES`; reverting them fails **10** tests.

`DECISIONS.md` had **no** anchors at all before this round, and it is the highest-drift citation
target in the repo — every `/reconcile` pass prepends a dated section to it, so every citation into it
and every citation out of it moves on a schedule nothing was tracking.

**Re-verified:** python **895 passed / 17 skipped** · `scripts/` **100 passed** · TS **130 pass /
0 fail**, `tsc` clean · `ruff` clean · all eight probe/language pairs PRESENT on the real tree ·
contract gate exits **6** with the five recorded fields and both positive event lines ·
`git diff contract/` empty after a full pytest run.


---
---

# PROGRESS — `plans/digest-correctness-and-gate-repair.md`

**This section is APPENDED, not prepended, and the active workstream is therefore at the BOTTOM of
this file.** That is deliberate and load-bearing, not an oversight. Everything above is the delivered
`post-adoption-hardening-and-acdp-readiness` record, and it is retained rather than replaced for two
measured reasons:

1. `python/tests/test_compatibility_citations_resolve.py` binds **44 anchored claims and 39 quoted line-bindings** plus
   a 30-citation floor to this document's content. Replacing the file turns 25 tests red at once, and
   the only way to green is to delete guard entries — which is exactly how a guard decays. The
   previous convention ("nothing here carries over"; the trail lives in git history) predates that
   coverage and is no longer safe to follow unmodified.
2. This document cites **itself** by line in three places, and at least two of those targets are live
   and accurate today — the repo-map rows for the gitignored `_gen/` tree and for `buf.gen.yaml`'s
   unpinned plugins. Inserting anything above them silently repoints all three at different content:
   the citations would still *resolve*, so no test would fail, and they would simply be wrong. That is
   the precise rot class this repo built the citation guard to catch.

Appending shifts no line number and retires no guard entry. How `PROGRESS.md` should transition
between workstreams *without* either gutting its coverage or growing without bound is a real design
question, and it is recorded as an open question in the plan rather than settled here under handoff
pressure.

**Plan:** [`plans/digest-correctness-and-gate-repair.md`](plans/archive/digest-correctness-and-gate-repair.md)
— 8 phases, one of which (Phase 8) is BLOCKED and deliberately not attempted this cycle.

## Baseline (measured 2026-09-03, before any phase)

| Suite | Result |
|---|---|
| `cd python && .venv/bin/pytest -q` | **1016 passed, 17 skipped** |
| `python -m pytest scripts -q` | **100 passed** |
| `cd verify && cargo test` | ok |
| `cd ts && npm run typecheck && npm test` | typecheck clean, **0 fail**, 10 skipped |
| `cd go && go test ./...` | ok |
| `STREAM=1 EVENTS=1 ./scripts/check-contract.sh` | **exit 6**, NOTE naming exactly the five recorded lag fields |
| version lockstep | `0.7.71` in both `python/pyproject.toml` and `ts/package.json`, matching the runtime tag |

Anything red after Phase 1 is ours. The 17 python skips are 13 live-server (`SEAM_GRPC_BIN` unset),
1 import-light cross-check, and **3 packaging tests** — the last three because this workstation's
venv has no `pip` module. That is a correct skip here and is *not* the defect Phase 4 item 4
addresses; do not cite it as the demonstration.

## Execution order and PR strategy

**Order:** 1 → 2 → 3 → 4 → 5 → 6 → 7. Phase 8 is BLOCKED and not attempted.

Phase 1 goes first because it is the only item that is both live and load-bearing on every release:
while the wire-framing latch reads `false`, the gate that exists to prevent a repeat of 0.7.17 cannot
refuse. Phase 3 follows Phase 2 because both edit the same regions of `ts/src/crypto.ts` — a textual
dependency, not a semantic one.

**PR strategy — 3 PRs.** Chosen over one big PR because the three groups have genuinely different
review audiences, and over one-PR-per-phase because several phases are too small to review alone.

1. **Phases 1, 2, 3** — release integrity and cross-language digest correctness. Ships first: it
   carries both the actively-degraded release gate and the four demonstrated divergences.
2. **Phases 4, 5** — guards that cannot fire on the mutation they name, plus the unwatched
   `seam.event.v1` verb surface. One story: gate blindness.
3. **Phases 6, 7** — ACDP P3 readiness and issue/assumption hygiene.

## Hard operating constraints (verified this session — carry into every phase)

- **NEVER run `make clean`, `make generate`, or `make generate-local`.** They delete or replace the
  three gitignored stub trees (`gen/`, `python/seam_sdk/_gen/`, `ts/gen/`), and recovery needs a
  `buf registry login` this workstation does not have. The stubs are present and current.
- **NEVER run `./scripts/check-contract.sh --write-manifest`** without redirecting every manifest
  override — a bare run rewrites the committed manifests backwards and deletes
  `contract/expected-local-lag.txt`.
- **Never mutate the real stub trees.** Exercise the gates against scratch copies via
  `SEAM_PY_GEN` / `SEAM_TS_GEN` / `SEAM_PY_EV` / `SEAM_TS_EV` / `SEAM_FIELD_MANIFEST` /
  `SEAM_RPC_MANIFEST` / `SEAM_EVENT_FIELD_MANIFEST` / `SEAM_EXPECTED_LOCAL_LAG`. Phase 5 must add
  `SEAM_PY_EV_GRPC`, which does not exist yet.
- **Writes stay in seam-sdk.** Reading `../seam-runtime`, `../seam`, `../seam-adapters`,
  `../seam-aegis` is unrestricted; writing to them is not. GitHub issue actions are limited to
  `zer07labs/seam-sdk` (#96, #43, #44 in this plan).
- **Clean-room:** `../seam-runtime/crates/**` **Rust** sources are never read. The `.proto` files
  under `crates/seam-api/proto/**` are the published contract and *are* read, as are the runtime's
  `docs/`, `plans/` and `scripts/`.
- Doc-guard tests scan **every** `*.md` in the repo, including the plan and this file. `plans/` sits
  outside the citation guard; **`PROGRESS.md` does not** — every backticked `file:line` here must
  resolve. Run the full python suite after any doc edit, never a subset.
- Any new CI job must be added to `ci-ok`'s `needs:` and must not go in `ADVISORY`.
- `python/seam_sdk/crypto.py` and `python/seam_sdk/errors.py` may not grow an import.
- No workflow may call `buf generate` directly.
- **Never dispatch a workflow, publish anything, or touch any registry.**

## Repo map

**Hand-written client layers** — the only code the crypto phases touch:

| Path | Purpose |
|---|---|
| `python/seam_sdk/crypto.py` | JCS canonicalization, TCT verification, record digests v2/v3, chain-head attestation. Import-light by contract. |
| `python/seam_sdk/client.py` | Sync client. Carries the `resolve_context` pass-through docstring Phase 6 guards. |
| `python/seam_sdk/aio.py` | Async twin of `client.py`, with its own copy of that docstring. |
| `python/seam_sdk/admin.py` | Management-plane client; streamed digest recompute, refuses schema versions above 3. |
| `python/seam_sdk/_authorize.py` | Single-derivation canonicalization for `Authorize`. |
| `python/seam_sdk/_policy.py`, `_collective.py` | Presence-aware decoders (`policy_enforcement_of`, collective outcome). |
| `python/seam_sdk/errors.py` | Typed error taxonomy. Import-light by contract. |
| `ts/src/crypto.ts` | TS twin of `crypto.py`. Phases 2 and 3 both edit here. |
| `ts/src/client.ts` | TS client; third copy of the pass-through docstring. |
| `ts/src/admin.ts` | TS management plane. |
| `go/crypto/`, `java/`, `kotlin/` | Crypto over generated stubs, **no hand-written RPC layer** — by design, not debt. Go holds the reference `exp` semantics Phase 3 adopts. |
| `verify/src/` | Independent Rust decision verifier; links nothing of Seam's. No `ContextBinding` surface. |

**Contract and gate machinery:**

| Path | Purpose |
|---|---|
| `scripts/check-contract.sh` | The contract gate. Exit codes: 0 ok · 1 RPC/Authorize/admin stale · 2 stream fields · 3 stubs absent · (4 retired) · 5 RPC manifest · 6 field/enum manifest · 7 structural precondition · 8 event field manifest. |
| `contract/rpc-manifest.txt` | Verb surface — **`seam.api.v1` only**; the gap Phase 5 closes. |
| `contract/field-manifest.txt` | Field surface, and the record of which fields are declared-not-interpreted. |
| `contract/event-field-manifest.txt` | `seam.event.v1` field surface. |
| `contract/expected-local-lag.txt` | The exact five-field local/BSR gap. Exact-match; a superset produces the full refusal. Phase 8's central subject. |
| `contract/wire-framing.json` | The release handshake latch. Phase 1's subject. |
| `.github/workflows/release-on-runtime.yml` | Consumes the latch; Phase 1 adds the stale-latch branch. |
| `.github/workflows/ci.yml` | `ci-ok` is the single required check; `integration` and `spec-pin` are the only advisory jobs. |
| `.github/workflows/yank.yml` | Exists since the last plan — `workflow_dispatch` only, `dry_run` defaults true. Relevant to #43. |
| `Makefile` | `generate`, `generate-local`, `check-contract`, `clean`. Three of these are forbidden here. |

**Guard tests Phase 4 repairs:**

| Path | What it guards |
|---|---|
| `python/tests/test_retracted_claims.py` | No document claims the verifier detects truncation. Excused too easily today. |
| `python/tests/test_workflows_generate_through_the_makefile.py` | No workflow calls `buf generate` directly. Misses two spellings. |
| `python/tests/test_compatibility_citations_resolve.py` | Every citation resolves; no line-anchors into vendored or generated trees. The vendored rule misses the comma-list form. |
| `python/tests/test_packaging.py` | Wheel packaging contract. Silently retires on a build failure. |
| `python/tests/test_field_manifest_gate.py` | The field gate and the lag downgrade. Holds `_KNOWN_LAG_FIELDS`, which Phase 8 must edit atomically. |
| `python/tests/test_event_field_manifest_gate.py` | The event field gate and CLAUDE.md's exit-code paragraph. Phase 5 extends it. |
| `python/tests/test_live_fixtures_are_isolated.py` | Live-suite isolation. Audited and sound — leave alone. |

**Tracked state:** `DECISIONS.md` (settled calls), `ASSUMPTIONS.md` (`UNCONFIRMED` entries, reviewed
per cycle), `COMPATIBILITY.md` (the adapters × SDK matrix, heavily cited), `CHANGELOG.md`,
`plans/README.md` (the plan index — this plan needs a row).

## Phase log

### Phase 1 — The release gate that cannot refuse · **DONE** 2026-09-03

The latch is armed (`contract/wire-framing.json` `runtime_emits_version: true`) and the gate that had
been unable to refuse anything since 2026-08-26 now refuses. `scripts/test_release_gate.py` went from
4 tests to 19: the behavioural ones extract the gate's real script out of the workflow and run it
against a synthetic contract file in a tmpdir, covering the whole truth table over
(framing version present × latch × trigger type); four structural ones read the parsed workflow to pin
the cells the script depends on but does not contain. Every assertion was mutation-verified.

Three verification rounds, each finding real defects, the second and third finding defects *introduced
by the previous round's fix* — a genuine cascade that converged:

1. Flipping the latch **killed the manual release fallback**. `workflow_dispatch` carries no
   `client_payload`, so every manual run hit the "a field that stopped being emitted is a REGRESSION"
   branch — on the exact path an operator reaches for after the automatic dispatch already failed.
2. The fix for (1) widened where `$DISPATCHED` could come from, which **broke the stale-latch branch's
   premise**: "the dispatch proves the runtime emits the field" is false of a value typed into a form.
   Scoped that branch to `repository_dispatch`.
3. The new plumbing cells were **unguarded** — deleting the input declaration, the `||` fallback or
   the `EVENT` env line left every behavioural test green, because the harness supplies those values
   itself. Added structural assertions, plus one for the `repository_dispatch` trigger the stale-latch
   branch is now scoped to.

(Findings 2 and 3 were both raised by round 2; round 3 found no behavioural defect. Round 4 added a
fifth guard of the same shape — the gate's refusal on an unreadable `contract/wire-framing.json` had
come to rest entirely on `set -e`, which arming the latch is what made load-bearing.)

Divergences from the plan as written are recorded inline in
`plans/digest-correctness-and-gate-repair.md` (Phase 1 Status, amended edge cases, criteria 3/7/8) and
the reasoning in `DECISIONS.md`. Also de-staled every document that described the pre-flip world:
`COMPATIBILITY.md` (aegis floor `>=0.5,<0.6`), `CHANGELOG.md`, `README.md`, `plans/README.md`,
`plans/cross-repo/`, and the `contract/wire-framing.json` comment — plus the citation repointing those
edits forced, which is now a standing cost of editing any file this repo cites by line.

Measured after: python **1018 passed / 17 skipped** · `pytest scripts -q` **116 passed** ·
`STREAM=1 EVENTS=1 ./scripts/check-contract.sh` **exit 6** with the five-field NOTE ·
`verify/` `cargo test` ok · `ruff check python && ruff format --check python` clean.

The python count moved 1016 → 1018 rather than holding: the citation guard parameterizes over every
citation it finds, so binding one bare back-reference to its file created a case.

Both of this phase's late citation failures were **self-inflicted and caught by that guard**. Adding
a six-line comment to the workflow pushed the Go-tag line six lines down, stranding the citation in
`COMPATIBILITY.md` that pointed at it — now `.github/workflows/release-on-runtime.yml:191`. And a
back-reference written bare bound to `CHANGELOG.md`, the subject of its table row, rather than to
this file; the guard's ratchet then refused the bare form outright, which is the correct outcome —
it wants the reference bound, not the ceiling raised. Ninth and tenth repointings this phase. The
lesson is already recorded above and keeps re-earning itself: in this repo, editing any file that
another file cites by line is a two-part change, and the second part is easy to forget precisely
because nothing about the first part looks like it touched a citation.

`scripts/` is not in CI's `ruff format` scope and was already unformatted at `HEAD`;
`scripts/test_release_gate.py` itself is formatted.

### Phase 2 — Digests that alias · **DONE** 2026-09-03

Four demonstrated defects closed, each measured byte-for-byte against the pre-fix build before any
code moved. The headline: `recordDigestV2({sealedAt: 5n})` and `recordDigestV2({sealedAt: 2^64+5n})`
produced the *same 32 bytes* — `b566fdea…05d7f` — because `DataView.setBigUint64` applies ToBigUint64
and wraps in silence. `-1n` aliased onto `2^64-1`, `2^64` onto `0`, `"5"` onto `5n`, `true` onto `1n`.
A digest that does that is failing at the only thing a digest is for.

The rule was already written, argued, and correct — for v3 only, in a function called `v3Uint` whose
reasoning is entirely about `DataView` and IEEE doubles, neither of which knows which framing it is
serving. Renamed to `uintSlot`; `u64le`/`u32le` route through it. Also: lone surrogates are now
refused in object **keys**, not just string values (Python always raised there, so TypeScript could
digest an object no other implementation can represent), and Python's `verify_chain_head_attestation`
returns `False` on an out-of-range slot instead of letting `struct.error` escape a function
documented to return `False` on any tamper.

**The verification round earned its place.** It ran a differential fuzz across both builds — 3000
`recordDigestV2` samples, 0 divergences; 4000 `jcsCanonicalize` samples, 203 divergences, *all*
classified as the intended key-surrogate narrowing — and then found six real gaps, one blocking:

- **The TypeScript attestation test was vacuous.** It passed a zero signature and a placeholder AID
  that `aidToPubkey` rejects, so the verifier's own `catch` returned `false` before the digest was
  ever computed — the assertion held whatever `attestedLen` contained. Reverting the fix left all 148
  tests green. Rewritten around the runtime's committed KAT, which is a signature this repo did not
  produce; reverting the attestation framing alone now kills exactly one test, and reverting `u64le` kills four. In a phase whose subject is aliasing, this
  was a test whose result was decided by something other than the property it named.
- **The fix created a divergence while closing three** — `bool` and `float`, described above.
- Two `ts/src/crypto.ts` citations went stale under this phase's own +31 lines. One of them
  (`DECISIONS.md`) had been pointing at the *string* slot validator for a claim about a coerced
  integer since before this phase; corrected to the function that actually holds the fix.
- An undocumented widening, and two `COMPATIBILITY.md` claims that overstated their scope.

**Round 2 found the fix half-applied**, and the shape of that finding is the useful part. Tightening
`verify_chain_head_attestation` alone left `record_digest_v2(sealed_at=True)` still digesting as `1`
— so the divergence survived in the sibling function, with a freshly-written `COMPATIBILITY.md` row
asserting it closed. Both languages had *agreed* before the phase and would have disagreed after.

The repair was not to add a third check but to stop having three: `v3Uint`→`uintSlot` and
`_v3_uint`→`_uint_slot`, one validator per language, shared by v2, v3 and the attestation framing.
The bug was never a missing check — it was a rule living in more places than one, which is also the
honest account of why round 1's fix looked complete.

Round 2 also found that the citation repairs were themselves unguarded: it reverted one to its stale
value and the whole suite stayed green. Seven anchors added to
`python/tests/test_compatibility_citations_resolve.py`, five of which needed `CLAIM_LINES` entries
because their documents cite those paths several times over — without which a needle can be
satisfied by a sibling citation the claim never named. All five mutation-verified.

One divergence was **surfaced and deliberately not fixed**: at the close of Phase 2,
`verifyChainHeadAttestation` still swallowed every `TypeError` in a blanket `catch { return false }`,
where Python let it propagate. That is a decision about a public API, not a defect, so it moved to
Phase 3 — which exists for exactly that — rather than being settled inside a phase about aliasing.
(Phase 3 settled it; the catch now sees only untrusted input.)

**Round 3 found the code correct** — all eleven code mutations died — and the gap entirely in the
citation layer: this phase's insertions stranded roughly fifteen `file:line` citations across seven
files, and only four had been repaired. Twice now, the half that was *anchored* noticed and the half
that was not did not; in one sentence the TypeScript citation was repaired and the Python one beside
it was left stale.

All fifteen repaired, each verified by reading the cited line rather than by trusting the arithmetic,
and the two that a round-3 mutation proved unguarded are now anchored — pointing `PROGRESS.md`'s
`python/seam_sdk/crypto.py` citation at line 1 used to leave the suite green and now reddens two
tests. The honest summary of three rounds: the citation discipline works exactly as far as the
anchors reach, and every round has found the reach too short.

Round 3 also found one real code defect. The guard checked each slot's type and range together, so
`attested_len=2**64` alongside `attested_at="7"` returned `False` — reporting "did not verify" about
a call that never had a chance to, while the guard's own comment claimed a wrong type always raises.
True for every single-fault input, false for every double-fault one. Types for **every** argument
are now checked before any range is, `_require_int` was split out so that rule still has exactly one
definition, and the combination nobody writes a test for has four.

**Round 4 found the round-3 fix had done it again**, and this time the irony is exact. The
`attested_head` type check — added so a wrong type could not hide behind an out-of-range value — was
written as `isinstance(attested_head, (bytes, bytearray, memoryview))`, which also narrowed the
argument from *any* buffer-protocol object. `array.array("B", …)` and a `ctypes` buffer verified
`True` before and raised after: a caller getting a correct verdict stopped getting one, to fix a bug
they did not have. The module already owned that rule — `_as_bytes`, which `record_digest_v3` uses
and whose docstring settles the `memoryview` itemsize trap — so `record_digest_v3` and
`verify_chain_head_attestation` disagreed about what bytes are. **The fix for "a rule living in more
than one place" introduced a rule living in more than one place.** Now routed through `_as_bytes`,
pinned by a test, mutation-verified.

Round 4 also showed the citation repairs were not finished: two I had repointed were still wrong,
because my *own later edits in the same round* moved the targets after I measured them. The lesson
is procedural and worth keeping: **measure citations last, after every other edit in the change**.
A sweep of all 85 citations into branch-modified files now runs clean, and the anchors caught two of
my own drifts in this round before any verifier did.

Measured after: python **1069 passed / 17 skipped** · ts **148 tests, 138 pass, 0 fail, 10 skipped** ·
`pytest scripts -q` **116 passed** · go ok · `verify/` all 9 targets ok · `ruff` clean ·
`tsc --noEmit` clean · `STREAM=1 EVENTS=1 ./scripts/check-contract.sh` **exit 6** ·
`git status conformance/` **empty** — criterion 7 held: not one KAT or conformance vector moved,
confirmed by three independent differentials against `HEAD` (20,000 · 40,000 · 4,000 randomized
in-range `record_digest_v2` inputs, 0 divergences in each) rather than by file identity alone.

### Phase 3 — divergences that need a decision, not just a fix — DONE

Four items, and the shape of the phase was different from 1 and 2: none of these was a bug in one
implementation. Each was **five implementations disagreeing about the same input**, where naming the
right answer mattered more than writing the fix.

**Item 1 — the TCT `exp` claim.** Confirmed the normative reference in three languages before
touching anything: Go `payload["exp"].(float64)` + `int64(exp)`, Java `instanceof Number` +
`longValue()`, Kotlin `as? Number` + `toLong()` — a genuine 3-of-5 majority with consistent
truncate-toward-zero semantics, and the only one of the three rules in the tree with a written
rationale at the code. Adopted; argued in `DECISIONS.md`.

Then measured, rather than reasoned: a signed-TCT probe run against the pre-change and post-change
implementations in **all three** runnable languages. TypeScript accepted six shapes Go refuses
(fractional, numeric string, `"1e10"`, boolean, object, array); Python accepted two. All eight are
capability tokens a verifier honoured that its peers rejected.

**The acceptance criterion I wrote would have missed the sharpest one.** At `now = 1000`, `exp: true`
looks correctly refused in both languages — `1000 >= 1` is expired. At `now = 0` it **verified**,
because `bool` subclasses `int` in Python and `true` coerces to `1` in JavaScript. A vector written
with a plausible timestamp would have asserted agreement that was entirely accidental and stayed
green through the exact bug it was named after. Most type cases in the shared vector pin
`now = 0`; `boolean_false`, `null` and `absent` pin `now_s: -1`, and one truncation case pins `-2`.

The vector is `conformance/tct_exp_extended.json` — 18 signed tokens, machine-emitted, following the
SDK-owned precedent `conformance/authorize_jcs_int_extended.json` established. Its expected verdicts
are computed from the **rule** by `scripts/emit_tct_exp_vectors.py`, never read out of an
implementation; a vector recorded from the code it checks cannot fail. Go reads it too, even though
Go is the reference — "Go is normative" is a claim about the vector, and an unchecked claim is how a
reference drifts from the thing referencing it.

One case in the first draft was vacuous and had to be repaired: `fractional_negative` at `now = 0`
could not tell truncation from flooring, since both expire `-1.5`. It now runs at `now = -2`, the
only clock between `trunc(-1.5) = -1` and `floor(-1.5) = -2`, and a Go mutation from `int64(exp)` to
`int64(math.Floor(exp))` kills exactly that case and nothing else.

**Item 2 — JCS and non-plain objects.** `typeof v === "object"` admitted `Date`, `Map`, `Set`,
`RegExp`, typed arrays, boxed primitives and class instances, none of which keep state in own
enumerable properties, so all of them canonicalized to `{}`. This is §9's aliasing defect in a third
location and by far the most reachable: `{ deadline: new Date(...) }` had **one signed digest for
every possible deadline**. Python has never had it — `_jcs_write` is an allowlist.

Fixed with a rule rather than a denylist of `Date | Map | Set | …`, because an enumeration is correct
only until the next exotic type, and this repo has now found the same defect three times with the
shape never varying. An object is canonicalizable iff its prototype is a root. Testing the chain's
*depth* rather than `proto === Object.prototype` also keeps cross-realm objects working; a mutation
to the identity check reddens exactly the test that says so.

One claim in the first write-up was too tidy and the verify gate caught it: "none of these keep state
in own enumerable properties, so they emitted `{}`" is true of `Date`, `Map`, `Set` and boxed numbers,
and false of the rest — a `Uint8Array` emitted `{"0":1,"1":2}`, a class instance emitted its fields.
Those canonicalized faithfully, so refusing them is a real narrowing rather than a meaningless digest
removed. Corrected in four places.

**Item 3 — `verifyChainHeadAttestation`'s blanket catch**, routed here from Phase 2. Measured the
whole surface across both languages first: 14 inputs, 7 diverging — six of them the same shape,
Python raising on a caller bug where TypeScript returned `false`. The measurement also found a hole
in **Python's** own rule that neither the plan nor Phase 2 had named: `signature` was the one
argument never type checked.

The seventh diverged the other way, and I wrote it up backwards before the verify gate caught it.
TypeScript did not return `false` for a hex-string signature — it returned `true`, correctly, because
`@noble/curves` types the parameter as `Hex = Uint8Array | string`. So refusing it is a **narrowing of
working behaviour**, not a repair, and four documents said the opposite. Corrected, and disclosed as
a cost in `COMPATIBILITY.md` §10 rather than counted as a fix. The lesson is narrow but sharp: I had
measured Python's pre-state and inferred TypeScript's from the shape of the other six.

The non-obvious call was where to draw the line. Hoisting TypeScript's safe-integer check out with
the type checks would have made `2 ** 60` throw where Python — with exact integers — returns `false`:
**closing one divergence by opening another.** It stays inside the catch. The split is not "types out,
values in" but "could this have arrived over the wire?". Pinned by a test; hoisting the check reddens
it.

**Item 4 — `engines.node`.** Packaging hygiene, and the guard matters more than the field: a declared
floor nobody checks is the same defect as no floor at all. `python/tests/test_node_engines_floor.py`
binds `engines.node` to the workflows' `node-version` pins, refuses an upper bound (the Node ≥ 24
report was refuted as a harness artifact — see `DECISIONS.md`), and fails if the pins are ever
renamed out from under it rather than skipping its way to green.

Nothing accepted moved. Four differentials against `HEAD`: 40,000 randomized JCS inputs (0 moved, 0
newly refused), 20,000 `recordDigestV2`, 20,000 `record_digest_v2`, and 20,000 well-typed
`verifyChainHeadAttestation` verdicts in each language — 0 divergences in every one. Eight mutations
were run against the new guards and each killed exactly the intended test and nothing else; the
strongest was running the whole new `exp` suite against the real pre-change build, where it reddened
on precisely the six shapes TypeScript had accepted.

Java and Kotlin do not read the shared vector: this workstation has no JDK, and writing a test whose
first execution is CI is how a vacuous test lands — the failure mode this run has already spent four
rounds on. Recorded in `ASSUMPTIONS.md` as follow-up rather than shipped blind.

**The Phase 3 verify gate found one BLOCKING item, three moderate ones and a set of smaller ones**,
and the blocking one was a claim rather than a bug. I had written that a hex-string `signature`
returned `false` in TypeScript before this change. It returned `true` — `@noble/curves` types the
parameter as `Hex = Uint8Array | string` and decodes it — so the change removes working behaviour,
and four documents plus two source comments said the opposite. The refusal stands, because the
alternative is one language coercing a string the other refuses; the write-up was wrong, not the
code. What produced the error is worth naming: I measured Python's pre-state directly and inferred
TypeScript's from the shape of the six inputs around it.

Two of the moderate findings were the run's own recurring pattern, in the one function the brief
pointed at. `recordDigestV2` never routed its **bytes** or **text** slots through any guard, so
`ciphertextDigest: "0".repeat(32)` produced the same digest as `new Uint8Array(32)` (`Uint8Array.set`
coerces through `ToNumber`, and a non-numeric character becomes `0`), and `outcome: "\ud800"` the same
digest as `"�"`. `recordDigestV3` had refused all of it since it was written; the guards existed
and were named `v3Text`, and the name was the only thing scoping them. Renamed to `textSlot` and
routed — the identical correction `v3Uint` → `uintSlot` received in Phase 2, one function over. That
is the fourth copy of this rule found in three phases.

The third was that the rule I had just declared normative was not total: Go's `int64(exp)` is
implementation-defined when the value does not fit, so `{"exp": 1e300}` **verifies** on arm64
(saturating) and is **refused** on amd64 — making CI's own architecture the arbiter of a
cross-language contract. All five now bound `exp` to `[-2^63, 2^63)`, with both sides of the bound in
the vector; removing it from Go or Python reddens exactly the `beyond_int64` case.

The gate also showed three vector cases asserting nothing — `boolean_false`, `null` and `absent` all
ran at a clock where the coercing rule refuses them too. Moved to `now = -1`, where `?? 0` and
`get("exp", 0)` both accept. The vector now catches **ten** of eighteen cases against the real
pre-change TypeScript build, up from six, and five against Python, up from two.

Measured after: python **1109 passed / 20 skipped** · ts **174 tests, 164 pass, 0 fail, 10 skipped** ·
`pytest scripts -q` **116 passed** · go ok · `verify/` ok · `ruff`/`gofmt`/`clippy` clean ·
`STREAM=1 EVENTS=1 ./scripts/check-contract.sh` **exit 6** with exactly the five recorded lag fields ·
`git diff HEAD -- conformance/` **empty**. Nothing accepted moved, across six differentials.

### Phase 4 — guards that fire on the mutation they name — DONE

Four guards that missed their own subject. Each was demonstrated **green against the mutation first**,
then red after the repair — the order matters, because a guard you only ever see pass is
indistinguishable from a guard that cannot fail.

**1. The truncation-claim guard matched negations as substrings.** `"not" in "notarised"` is true,
and so is `"not" in "Note"` and `"not" in "nothing"`. The published verifier cannot detect
truncation and a document here must not claim that it does — yet all four of these sentences were measured
being accepted into a repo document by the guard whose entire job is to refuse them: one about a
notarised feed detecting truncation for every chain, one opening with `Note:` and claiming seam-sdk
detects truncation end to end, one qualifying the detection with `until you disable it`, and one
introduced by `The claim is simple:`. Not one of the four is true, and the guard took all four.

`"until"` was never a negation; it read as one only because a real denial always sits beside it,
carrying its own `cannot`. And `"the claim"` was in the *exemption* list — a guard whose exemptions
include the words its subject is most likely to be written with is not a guard. Now word-bounded,
with both markers dropped, and a permanent calibration of ten forbidden spellings plus six
legitimate denials. Each element of the fix has at least one test that dies when it is reverted —
measured after the verification round below, which changed both the mechanism and the counts:

    substring matching in `_is_exempt`     -> 1 failed  [substring 'not' inside 'notarised']
    `until` restored to NEGATION_WORDS     -> 1 failed
    `the claim` restored to DISCUSSING     -> 1 failed
    clause scope reverted to paragraph     -> 3 failed  [next sentence / semicolon / colon]

The first number was **three** before clause-scoping landed; splitting on `:` now separates
`Note:` and `The claim is simple:` from the claim that follows them, so those two cases no longer
depend on word-boundary matching to be caught. A count recorded once and never re-measured is the
kind of claim this file exists to avoid, so it is re-measured here rather than carried forward.

**2. The `buf generate` guard only saw commands that opened a line.** `RAW_BUF_GENERATE` was anchored
with `^\s*`, so `- run: buf generate ...` — the ordinary compact spelling, and how most single-command
steps in this repo are written — slipped past, as did `make lint && buf generate ...`. This is the
guard whose docstring records that **every wheel this repo ever published could not be imported**.
Rewritten to parse the workflow, walk every `run:` value wherever it nests, and split on the
separators a shell actually uses. Eight spellings now caught (the fourth, `echo x | buf generate`, was
found by writing the scan properly rather than by the plan); a prose `#` comment about the rule still
passes, and the parser drops YAML comments before the scan sees them, which is stronger than the
whole-line filter it replaces.

**3. `_line_anchors_into_vendored` never learned the comma-list spelling its sibling had.**
`COMMA_LIST_CITATION` was added precisely because "a comma separating two line numbers does not make
them less line numbers" — and only `_line_anchors_into_generated` was taught it. So
a comma-list anchor into `verify/docs/seam-event.v1.md` — two line numbers separated by a
comma, in the ordinary citation syntax — passed invisibly into a whole-file-refreshed spec:
**issue #73's own class, reopened in the sibling rule by the change that closed it.** Both
rules now iterate both patterns, and a parametrized mirror test asserts every spelling against *both*
— with an accepting-side case, so "make both catch everything" cannot be satisfied by returning
every citation.

**4. A failed wheel build retired the packaging guards into skips.** The `except` caught
`CalledProcessError` — a build that RAN AND FAILED — in the same breath as `FileNotFoundError`, which
was taken to mean no pip exists. Opposite situations, one handler. A packaging defect therefore disabled the only
three checks for it (no global `seam` leak, `py.typed` ships, rooted `__init__.py` chain) and pytest
exited 0. CI's separate wheel-import step does not close the gap: it checks one of the three.

Added `SEAM_REQUIRE_WHEEL_BUILD=1` to CI's python job — `ci-ok`'s "a skipped required job is a
failure" rule applied one level down, where the runner can always build and a skip has no legitimate
cause. **Every route to "no wheel" now fails under that flag**; that is the load-bearing property,
and the wording is the only thing that varies between them.

The first repair split the two causes *by exception type*, and running it here proved that wrong.
`python -m pip` on an interpreter without pip raises no `FileNotFoundError`: the interpreter exists,
so it runs and exits 1 with "No module named pip" — landing in the failed-BUILD branch and reporting
a packaging defect that does not exist. Presence is a question only a `--version` probe answers. The
two tests missed it because both forced the `pip3` branch, where an absent executable really does
raise; they exercised the path where the discriminator happens to work.

Probing instead of inferring then exposed a **third** class, and it is the one this workstation is
actually in. `/usr/bin/pip3` is Python 3.9, below this package's `requires-python = ">=3.10"`, so its
setuptools cannot read the PEP 621 metadata, falls back to a legacy build, writes
`UNKNOWN-0.0.0-py3-none-any.whl`, and **exits 0**. Not absent, not failed — a builder that cannot
name the package it just built. Both earlier versions called it "no pip available", so the
handoff-brief line that three skips here mean "this venv genuinely has no pip module" was itself the
wrong diagnosis, believed because the code said it. Three classes now, three messages, one flag.

Three things worth recording from the doing. The `buf generate` scan found a spelling the plan had
not listed, which only became visible once the check was written per-command instead of per-line. The
new packaging tests **passed vacuously on first run**: `pytest.raises(Exception)` catches neither
`Skipped` nor `Failed`, because both derive from `BaseException` — so the assertion inside the block
never executed. And a later assertion that the message *names what the builder produced* was
satisfied by the same string appearing as a constant in the message's own explanatory prose: dropping
the measured evidence left the test green. It was caught by mutating the message and watching nothing
die, which is the only way an assertion satisfied by a constant ever surfaces. Three instances of
this run's recurring failure, all three inside tests written to fix instances of it.

#### Verification round

A fresh-Opus gate returned **REVISE** with two BLOCKING items, three MODERATE, six MINOR and five
NITs. Every one was reproduced by measurement before being acted on. Two are worth reading, because
both are this phase's own subject turned back on it.

**The suite could not have run in CI at all.** `test_workflows_generate_through_the_makefile.py`
does `import yaml`, and PyYAML is not a dependency of anything: `pyproject.toml`'s `dev` extra held
only `pytest` and `ruff`, and `.github/workflows/ci.yml:126` installs exactly that extra and nothing
else. It passed here because someone had installed PyYAML into this venv by hand, with no dependent.
An undeclared import is not one failing test — it is a **collection error**, which aborts the whole
run:

    $ .venv/bin/python <blocks 'yaml' via sys.meta_path> -q
    ERROR tests/test_workflows_generate_through_the_makefile.py
    !!!!!! Interrupted: 1 error during collection !!!!!!

The repo already held the evidence twice over — `.github/workflows/ci.yml:700` installs `pyyaml` for the
sibling `workflow-guards` job, and `test_node_engines_floor.py` hand-parses YAML with a regex rather
than import it — and a green local suite still said everything was fine. Declaring `pyyaml` fixes
the instance; `test_test_dependencies_are_declared.py` fixes the class, by parsing every test
module's imports with `ast`, resolving each to a distribution, and requiring it be declared. It
would have caught this one, and it cannot go stale the way a pyyaml-shaped guard would.

**The guard with the most history behind it had no calibration.** None of the five real workflows
contains `buf generate` — that is the point of the guard — so the parametrized test asserts an empty
list every time, and asserted one just as happily when the pattern could only see a command that
opened a line. Blinding the walker to `return []` left the file green:

    $ pytest -q tests/test_workflows_generate_through_the_makefile.py     # _run_steps -> []
    14 passed

Eight synthetic spellings and four must-not-fire prose cases now run through the same
`_run_steps`/`_commands`/`BUF_GENERATE` the real test uses, plus an anti-vacuity check that the
walker reaches >50 commands across the real workflows. That mutation now takes 9 tests with it.

The other repairs, each measured:

* **The truncation calibration exercised a copy of the predicate.** `_guard_accepts` reimplemented
  the rule, sharing only the word tuples, so reverting the *real* guard killed nothing (`23 passed`)
  while reverting both killed three. Phase 3's named class — a rule in two places — recreated inside
  Phase 4's fix for it. There is now one `_is_exempt`, called by the guard and by the calibration.
* **A negation anywhere in a paragraph excused a claim anywhere in it.** `The verifier detects
  truncation. No further work is required.` passed. Negation is now clause-scoped while the explicit
  meta-markers stay paragraph-scoped, which is what keeps `RETRACTED: …` writable. The first run of
  the stricter rule immediately caught a real paragraph — this file's own Phase 4 write-up — which is
  the guard behaving correctly on meta-discussion; it now carries the marker that says so. A
  same-clause negation (`detects truncation, no exceptions`) still passes, and that limit is written
  into the predicate's docstring rather than left to be rediscovered.
* **Two of the three no-wheel classes were pinned under the flag; the third was not.** Deleting the
  absent branch's `pytest.fail` killed nothing. It has a with-flag twin now, as the other two did.
* **`assert "no pip available" in message` was satisfied by the branch's own prose** — the same
  constant-satisfied assertion already confessed above, surviving one branch over. It now asserts the
  measured candidate list. Branch order (a real failure outranks a builder that built nothing) is
  pinned too; swapping the branches previously killed nothing.
* **The `UNKNOWN-0.0.0` diagnosis named the wrong cause.** It blamed `requires-python`; measured, the
  operative cause is setuptools **58.0.4**, which predates PEP 621 support (added in 61) and so
  ignores the `[project]` table entirely. The old interpreter is why the old setuptools is there, but
  writing the correlation as the mechanism would send a reader to the wrong fix. Corrected in five
  places.
* **`--no-build-isolation` needs an importable backend**, and under the new flag a missing one would
  have reported as a packaging defect. The build-failure message now says when setuptools is absent
  and that it is an environment fault. Found by reading the CI install steps, not by the gate.

One finding was accepted rather than fixed: the shell split is quoting-unaware, so a quoted `;` or
`|` immediately before the phrase can false-positive. A false positive here is a loud one-line fix in
a workflow; the false negative it replaced shipped unimportable wheels. The trade is recorded, not
closed. `BUF_GENERATE`'s anchor also turned out to be redundant with `_commands`' stripping — that
coupling is now asserted, so the simple anchor stays justified rather than lucky.

Measured after: python **1154 passed / 20 skipped** · ts **174 tests, 164 pass, 0 fail** ·
`pytest scripts -q` **116 passed** · go ok · `verify/` cargo test + clippy + fmt clean · `ruff` clean ·
`STREAM=1 EVENTS=1 ./scripts/check-contract.sh` **exit 6** · `ci-ok`'s `needs:` unchanged at 12 jobs,
no new job added.

### Phase 5 — the verb surface nobody watches — DONE

`scripts/check-contract.sh` says the rpc manifest declares "the whole verb surface" — the phrase is
the script's, not the manifest's, whose header scopes itself to `seam.api.v1`. Both extractors were pinned to
`seam.api.v1` and read only the api stubs, so an RPC landing in `seam.event.v1` was invisible **in
both languages at once** — no probe named it, no manifest covered it, and every gate stayed green. It
is the same shape as the field-level gap #88 closed, one level up.

**The fix removes a copy rather than adding a check.** The obvious implementation is a second pair of
greps for the event package, and that is the defect this repo keeps finding: not a missing check, but
a rule living in two places with one copy incomplete. So `rpcs_python`/`rpcs_ts` are now one-line
wrappers over `rpcs_python_in`/`rpcs_ts_in`, parameterised by package and file, and the event probe
calls the *same* functions with a different package. Verified byte-identical on the api side before
anything was added — 42 verbs from each language, `diff` clean against the pre-change extractors — so
the parameterisation provably changed nothing it was not meant to.

A tripwire, not a second manifest. `seam.event.v1` declaring zero services is a real current
invariant, and extending `rpc-manifest.txt` to a second package needs a format decision — one file
with package-qualified names, or two — that belongs to the change which actually lands a verb, with
the shape in hand. That is recorded in Open questions, not guessed at here.

`SEAM_PY_EV_GRPC` is new and had to be: RPCs live in `_pb2_grpc.py`, and a `.pyi` message stub
carries fields and no verbs at all, so no override of `SEAM_PY_EV` could ever reach a service. The TS
half needed nothing new — services annotate into the same `_pb.ts` that `SEAM_TS_EV` already points
at. Every test drives the real script against scratch copies; the gitignored trees are never touched.

**Precedence was measured, not assumed.** A grafted verb outranks the exit-2 mirror-field refusal.
That looked like something Phase 5 introduced, so it was checked against the *committed* script: an
event enum already outranked exit 2 in exactly the same way. 7 preempting 2 is pre-existing and
correct — a failed precondition means the surface being compared is not one the gate knows how to
read. So `CLAUDE.md`'s Gotchas paragraph was not just incomplete about the new verb clause; it named
6, 8 and 2 as the reachable codes while **7 was reachable all along**. It now names all four, and the
test that pins it measures a 7 rather than grepping for the digit.

Two planning-time notes in the repo map above turned out to be wrong and are corrected in place: the
field extractors were already parameterised when #88 landed (Phase 5 parameterised the *verb* pair
instead), and the comment #88 was filed from already recorded its gap as closed, so Phase 5 correctly
left it alone. Both said "Phase 5 will…" about work that was either already done or aimed at the
wrong pair.

Mutations, each run against the real gate: making the probe inert kills 3 tests; blinding only its TS
half kills 2; dropping exit 7 from `CLAUDE.md` kills 1. The negative control — an unmodified event
surface exits 0 — is what stops "always exit 7" from satisfying the first two, and a separate test
asserts the invariant against the **real** committed stub rather than the fixture's copy, since every
graft test would still pass on a faithful copy of a broken invariant.

Citations into `scripts/check-contract.sh` were re-measured after the edits, not before: ten of them
across `DECISIONS.md` and `PROGRESS.md` had drifted past the guard's ±3-line slack, and were remapped
by diffing the file against `HEAD` rather than by applying a guessed offset.

#### Verification round

REVISE, with two MODERATE items. Both were the phase's own subject aimed back at it.

**The probe watched two filenames, and a package is not a file.** buf's ordinary layout puts a
service in its own `.proto`, so codegen emits `seam_event_service_pb2_grpc.py` *beside* the message
stub — and a verb landing there exited **0** with every gate green. The headline claim ("a service
landing on `seam.event.v1` can no longer arrive with every gate green") was therefore false as
written. Now globbed over the package directory, and the fixtures give the two globbed paths their
own directories so the scratch layout matches the real gen tree instead of a flat pile.

**The refusal said "ZERO services" while measuring only RPCs.** A service with no methods emits no
`'/pkg.Svc/Method'` literal in either language, so it passed — a check named for something other
than what it measured. Both generators do emit the service *name*; both are matched now, and a
zero-method service is refused in each language independently.

**And the "one rule, not two" test was itself vacuous.** It matched shell source text, so it stayed
green while the probe was mutated to `if false; then`, and went red on a byte-identical reformat —
wrong in both directions at once. It is now whitespace-tolerant and its docstring says plainly that
it is a STRUCTURAL check which proves nothing about behaviour; the graft tests are what do that.
This also corrects a number above: "blinding only its TS half kills 2" counted that test dying
because source text moved. The behavioural kill count for a TS-blinded probe is **1**.

Smaller repairs: the extractors now take a RAW package and escape it internally, matching
`fields_ts`'s existing convention some sixty lines away — a pre-escaped argument put the requirement in a
comment where a future caller's over-match would be silent. Verified again after that change that
the api side is byte-identical (42 verbs per language) and that `seamXapiYv1` still does not match.
`SEAM_PY_EV_GRPC` was threaded into the sibling `test_field_manifest_gate.py`, whose ~200 runs were
otherwise reading the real gen tree through the new probe; both fixtures now redirect all nine
`SEAM_*` variables the script reads. `CLAUDE.md`'s "three other codes" was still an undercount — 5
and 3 are reachable from the same command, measured — and now says so.

One citation deserves its own note. `scripts/check-contract.sh:634-643` pointed at the FIELD-manifest
write, not at the `expected-local-lag` delete-scoping comment it described, and had done for two
rounds: **each remap faithfully carried the wrong target forward.** A remap can only keep a citation
pointing where it already pointed. It is re-targeted and ANCHORED now, so mis-pointing it kills two
tests instead of nothing.

**An operational mistake worth recording.** A measurement run rewrote `contract/field-manifest.txt`
and deleted `contract/expected-local-lag.txt` — the exact thing this run's constraints forbid. Cause:
this shell is **zsh**, which does not word-split unquoted parameter expansions, so
`env $VARS ./script` passed the whole assignment string as ONE argument; the first variable swallowed
the rest and every other override silently fell back to its real default. Every earlier run was safe
only because it used inline `VAR=x ./script` prefixes. Both files were git-tracked and restored
byte-identical, and two manifests that had also been rewritten were confirmed identical and had their
modes repaired from 600 back to 644. Redirected runs now go through an explicit env dict that asserts
the redirect took effect *before* any write. The lesson is not "be careful": it is that a redirect
which silently degrades to the real path is indistinguishable from one that worked, so it has to be
proven, not assumed.

Measured after: python **1167 passed / 20 skipped** · `pytest scripts -q` **116 passed** ·
`STREAM=1 EVENTS=1 ./scripts/check-contract.sh` **exit 6** with the recorded five-field lag NOTE ·
bare and `STREAM=1`-only runs both still exit 6 · ts **164 pass / 0 fail** · go ok · `verify/` clean ·
`contract/` byte-identical to HEAD.

### Phase 6 — ACDP P3: the guard that makes the adoption impossible to half-do — DONE

Three files enumerate the ACDP pass-through slots — `python/seam_sdk/client.py`,
`python/seam_sdk/aio.py`, `ts/src/client.ts` — and nothing checked them. When tags 7-10 were adopted
both Python docstrings "enumerated four of the eleven as if that were the set", and that was caught
**by hand**. A guard added after the mistake documents the mistake; this one lands in the phase
*before* the adoption that will need it.

The expected set is DERIVED from `contract/field-manifest.txt` — `ContextBinding/*` minus the frozen
base six — never hardcoded. A test carrying its own copy of the answer is self-calibrating and proves
nothing.

**The tripwire had the classic shrink-the-inputs hole, and the mutation round found it.** Four
mutations kill it: widening `FROZEN_BASE_SIX` with a real slot (1), making the docstring check always
say "named" (3), dropping the camelCase mapping so the TS half stops matching (2), and deleting a
source (1). That last one initially killed **nothing** — every test was parametrized over `SOURCES`,
so removing `ts/src/client.ts` just ran fewer cases and the file stayed green. A guard that checks
less passes. `SOURCES` is now derived-and-checked: the tree is searched for the phrase every
pass-through docstring uses, and the list must equal what is found — which also catches a *fourth*
client layer appearing, the realistic way this goes stale.

Criterion 3's honesty is preserved rather than papered over: `FROZEN_BASE_SIX` is hardcoded, so
widening *it* silences the guard as effectively as updating the docstrings would satisfy it. Nothing
makes a hardcoded list mutation-proof. The exact-equality pin buys that the silencing edit is loud
and reviewable, and there is now a test demonstrating that mechanism explicitly so the soft spot does
not have to be rediscovered.

The mutation fixture uses `ContextBinding/revocation` and `revocation_trust_class` — ACDP P3 tags
12-13 — because they are the **real** next fields, not invented ones. That makes the test a rehearsal
of the actual event.

**The #96 comment corrected four definitions**, each verified verbatim against the proto rather than
against the plan's summary of it: `unplaceable` has two producers and the second fires *even with* a
valid pre-boundary receipt; `unknown` explicitly is **not** "staler than the bound" (a stale negative
triggers a re-source, and only a failed re-source yields `unknown`); `not_revoked` is scoped to ONE
authority, not "registries"; and `key_unidentified` is keyed on the **key fingerprint**, so an
unidentifiable key cannot be cleared against ANY held producer-signed revocation. The proto adds a
fifth nuance the plan did not name and the comment carries it: registry-attested revocations remain
scoped by §6 to the serving or receipting registry, so the scope differs by trust class.

The comment also answers the spec question with a measurement instead of a forecast — the vendored
`verify/docs/seam-event.v1.md` is **93 lines** behind the runtime's copy *today* — and records that
the regeneration #96 asks for is no longer pending: the runtime merged `ac325d7` (#531) and pushed
it, so #96 is now the blocker on every merge in this repo rather than a forward-looking task.

Measured after: python **1178 passed / 20 skipped** · `ruff` clean · comment posted to #96, issue
left OPEN.


### Phase 7 — issue and assumption hygiene — DONE

Four items. One of them turned out to be already done, which is the phase's main finding.

**#43 needed no comment.** Everything the plan specifies for it — correcting the "no yank workflow
exists" premise, noting that a `dry_run=true` dispatch lists matches without touching anything, and
consolidating the 0.7.39–0.7.43 band so both Cloudsmith decisions get one answer — was already
posted in comments dated 2026-08-24 and 2026-09-02. The plan was written without reading the thread.

Restating settled evidence is the issue noise this phase's own Edge-cases section warns against, so
instead the posted evidence was re-verified as still true, and the two things that could have
invalidated it were checked:

1. The 2026-08-24 comment's load-bearing claim is that `python/tests/test_retracted_claims.py` stops
   the advisory eroding — which matters because the entire "documented, not yanked" disposition
   rests on that guard, and **Phase 4 rewrote that file**. The first check confirmed the version
   assertions survived untouched, and that was the wrong check. The verification round mutation-
   tested the guard and found it **vacuous for two of the three things the comment names**: with
   the `| **0.7.16 – 0.7.19**` row deleted, or the `**Floor: 0.7.20.**` line deleted, the suite
   stayed green. `"0.7.17"` never appears in the §3 table (the row reads `0.7.16 – 0.7.19`) and
   matched only unrelated prose at `COMPATIBILITY.md:264`; `"0.7.20"` occurs five times elsewhere.
   Asserting that assertions exist is not asserting that they fire — the exact substitution this
   plan exists to delete, committed while checking a claim about a guard.

   Fixed by removing the copy rather than adding two more tests: the strong row check was
   special-cased to 0.7.39–0.7.43 while a weak substring parametrize nominally covered the rest, so
   the rule lived in two places with one copy incomplete. It is now one `KNOWN_BAD_BANDS` list the
   row test, the contiguity test and the per-band symptom needles all derive from, plus a
   whole-line pin on the floor. Six mutations demonstrated: deleting any of the three rows fails 2
   tests, deleting the floor line fails 1, stripping `UNAUTHENTICATED` from its row fails 1, and a
   blank line before a row fails 1. Before this change, two of those six passed.
2. The band under discussion exists because releases went out on red CI, and `main` is red right
   now — so the way this issue silently gets worse is a sixth band appearing while it waits. It
   cannot: `.github/workflows/publish.yml` resolves every `ci-ok` check run for the release SHA
   through the check-runs API and treats an absent conclusion as a refusal, so a red `main` blocks
   publication rather than repeating the pattern.

**#44 was materially wrong and got a correcting comment.** The thread's list of eight names to
reserve was assembled from repo names plus judgement, and — the actual defect — **no comment stated
its inclusion criterion**, which is why the same error survived two sweeps. Sweeping
`[project] name =` across the workspace instead gives eleven branded distributions, every one 404 on
PyPI as of 2026-09-04. Two of the posted eight build no Python distribution at all (`seam-verify`
is a Rust crate; `seam-adapters` is a repo name whose root `pyproject.toml` has no `[project]`
table at all), and five real ones were
absent: `seam-claude-agent`, `seam-connector-sdk`, `seam-learning-batch`, `seam-learning-keys`,
`seam-aegis`. The comment leads with the criterion so the next sweep is checkable rather than
re-judged. The two generic names (`compliance-report`, `ingest-history-iceberg`, both 404) are put
to the operator as a policy call rather than answered. crates.io re-checked and unchanged: all four
still free, and `seam-verify` remains the irreversible one.

**#48 and #40 untouched.** #48 is blocked upstream and nothing here moves it — re-verified
2026-09-04 that `crewAIInc/crewAI#7103` is still OPEN and `crewai` 1.15.20 still pins
`opentelemetry-exporter-otlp-proto-http~=1.42.0`; the weekly `framework-coinstall` probe already
watches for the flip, so "still blocked" would be a notification carrying no information. **That
probe fired on 2026-09-10 and the row flipped** — `crewai` 1.15.21 (2026-09-09) widened the pin;
`crewAIInc/crewAI#7103` is still open, so it did not end the way this paragraph expected. Left
as written because it is a dated record and was true on 2026-09-04; the current state is
`COMPATIBILITY.md` §4a and the 2026-09-10 update in `DECISIONS.md`. #40 is a
feature request outside this plan's subject entirely. Reasons recorded in the plan, per criterion 2.

**The enum-manifest assumption was promoted — by running `buf`, not by citing its config.** The
plan proposed promoting it on the strength of the runtime setting `breaking: use: [WIRE_JSON]`. That
is the same "the check's name implies its coverage" inference this entire plan exists to delete, so
`buf` 1.66.0 was executed against a scratch module pair. A renumber (name kept, tag 1 → 3) is
refused twice — deleted name, deleted number. The case that actually decides it is a **swap**, where
two values exchange tags so that no name and no number is deleted and a delete-keyed rule sees
nothing; `ENUM_VALUE_SAME_NAME` refuses it. So the binding is protected in both directions.

The promotion also **narrowed** the residual risk instead of erasing it. The entry bundled two
failure modes — "if that upstream gate is ever bypassed **or misses this case**". The second is now
measured false. The first survives and is sharper than the entry implied: that step carries
`if: github.ref != 'refs/heads/main'`, so it compares PR heads only, and the very push that skips it
is the push that publishes the BSR module this SDK generates from. It is a question about another
repo's branch protection, not about `WIRE_JSON`, so it is recorded in `DECISIONS.md` rather than
filed as a speculative issue against `seam-runtime`.

**The backlog was reviewed, not just re-stamped.** Thirteen entries stay `UNCONFIRMED`, each with a
2026-09-04 note saying what the review found. Two moved in substance without changing status: the
`expected-local-lag` window has begun closing on its own (CI's regenerated stubs carry two
`ContextBinding` fields the manifest does not declare, so `main` fails on the gate's
NOT-IN-THE-MANIFEST branch — a *surplus*, which never consults the lag file; seven is the
local-stub-vs-BSR delta and becomes a recorded gap only once tags 12-13 are declared), and the Cloudsmith entry gained the publish-gate evidence above.

Measured after: python **1181 passed / 20 skipped** · `ruff` clean · one comment posted to #44;
#43, #48, #40 and #96 all left as they were.

#### Round-8 verification (Phase 7) — six findings, all closed

The gate returned GAPS. Two findings were errors inside the phase's own verification work, which is
the useful kind to catch.

1. **The #43 re-verification was itself wrong (HIGH).** Covered above — the guard was vacuous for
   two of the three things the comment claims it protects, and this phase confirmed the claim by
   reading assertions rather than firing them. Fixed by parametrizing the row guard over all three
   bands and pinning the floor as a whole line; six mutations demonstrated, two of which passed
   before. A correction was posted to #43, carrying the one beat the thread never had: verifying
   0.7.7's presence needs **no local credential**, because a `dry_run=true` dispatch runs in Actions
   against the repo secret.
2. **A factual error already posted to GitHub (MEDIUM).** The #44 comment said "three of the eight"
   build no Python distribution and named `seam-connectors` among them — but `seam-connectors` was
   never one of the eight; it appeared only in the availability table, exactly like `zer07labs`,
   which the same comment correctly excludes on that ground. Only **two** qualify. The comment's own
   arithmetic already proved it (8−2=6 covered, 11−6=5 missing, both stated correctly). Corrected on
   the issue and in all in-repo copies. The central eleven/two derivation was independently
   re-derived by the gate and is correct.
3. **An entry contradicting its own measured premise (MEDIUM).** The rpc-manifest entry said the
   event surface "declares services but no manifest of its own" — `seam.event.v1` declares **zero**
   services, asserted 20 lines earlier in the same entry and enforced by exit 7. It also contradicted
   its own next clause, since a declared service is exactly what makes that tripwire fire.
4. **Phase 8's blocking premise left standing in the plan (MEDIUM).** The plan asserted in two places
   that `feat/acdp-p3-key-revocation` is "not pushed to origin at all". It merged as `ac325d7`
   (#531). The phase recorded the discovery in `ASSUMPTIONS.md` and `DECISIONS.md` and left the plan
   asserting the opposite. Both sites now state the real, narrower blocker; the phase stays BLOCKED.
5. **A gap stated in the wrong direction, in three documents (LOW/MED).** "CI now has a seven-field
   gap" — CI actually reports a two-field *surplus* and never consults the lag file; seven is the
   local-stub-vs-BSR delta, which becomes a gap only once tags 12-13 are declared.
6. **A truncated sentence and a lost `See DECISIONS.md` pointer** at the `policy_enforcement_of`
   entry — a diff accident. Restored.

**Beyond the criteria, one finding was acted on.** `STREAM=1 EVENTS=1 make check-contract` — the
invocation `CLAUDE.md` prescribed — returns **2** where the script returns **6**, because GNU make
replaces a failed recipe's status with its own. 2 is not a neutral failure code here: it is the
`STREAM=1` mirror-field refusal. So the documented command reported every distinct outcome wearing a
code that means something else, in the same file whose Gotchas paragraph spends most of its length
telling the reader to tell those codes apart. Measured both ways on the same tree. `CLAUDE.md` now
prescribes the script, and `test_claude_md_prescribes_the_script_not_make_for_the_contract_gate`
pins it so the convenient spelling cannot drift back.

Two further findings were recorded rather than fixed, both Phase 8's: `expected-local-lag.txt`'s
NOTE now teaches a wrong *cause* (it blames a BSR that has not republished; the BSR has republished
and gone two fields further — the local stubs are simply old), and the file itself needs re-recording
once tags 12-13 are declared.

Measured after the round: python **1184 passed / 20 skipped** · `pytest scripts` **116** · `ruff`
clean.

### Phase 8 — the ACDP P3 adoption — DONE (was BLOCKED; unblocked by operator go-ahead)

The phase specified in advance, executed. Because the spec existed, no design work happened here —
which is the whole argument for writing a blocked phase down rather than deferring it.

**W4.3 re-answered: `no`.** Its standing rule is re-answer per regeneration, never inherit, so the
previous `no` did not carry. Confirmed three independent ways rather than by reasoning from shape:
`seam.event.v1` never mentions `revocation` (zero grep hits — a field absent from the event wire
cannot be a sealed column); `verify/src/` does not mirror `ContextBinding` at all; and the runtime's
own spec heads the section "`revocation` and `revocation_trust_class` — served only, never sealed".
`verify/src/wire.rs` unchanged, `conformance/` untouched, W7 does not engage.

**The lag file re-recorded to seven, with the trigger armed rather than reset.** Leaving it at five
would have made every local run print the full un-downgraded refusal — whose wording, exit code and
direction are identical to a real field removal — which is the exact gate-blindness the file exists
to prevent. It now carries an explicit RE-RECORD HISTORY block so bumping `EXPECTED-FROM` does not
hide cumulative age, and states in capitals that the *next* re-record is the trigger to stop
curating the file and get `buf registry login` on the workstation instead. Counted per the spec:
this is the first re-record, second recording.

**The spec did not anticipate that the file's own header had gone false.** It explained the lag as
"the BSR has not caught up". The BSR is *ahead* — it republished P1a/P2 and then P3 — and the local
stubs are simply old. That is not a wording nit: the wrong cause points at the wrong fix (wait for
upstream, rather than regenerate). Corrected, with the correction called out in the file.

**Not wired into the hand-written clients, and that is the recorded answer** the gate's refusal text
demands. `ResolveContext` returns the binding unchanged, so both fields already reach callers; named
accessors would make them the only `ContextBinding` fields with a bespoke surface. The three
docstrings name them, which is not optional — Phase 6's tripwire derives its expected set from the
manifest and goes red the moment a declared slot is unnamed.

**Two guard defects surfaced while landing this, both fixed here:**

1. **Phase 6's tripwire measured "file contains token", not "docstring names slot".** The
   whole-feature verification round found it: `_docstring_names` read the entire file, so a
   backticked mention in any unrelated comment satisfied it. Scoping to the enclosing docstring is
   *still* not enough — this docstring's next sentence independently discusses `key_status` and
   `resolved_status`, so both could be deleted from the enumeration and the guard would still find
   them (measured: 10/10 green). It now reads the single sentence carrying the marker, which is
   where the claim is actually made. Both mutations now fail.
2. **The subset test was positionally coupled to the list it guards.** It dropped
   `ContextBinding/retraction` and asserted over `_KNOWN_LAG_FIELDS[:-1]`, which lined up only while
   `retraction` sorted last. P3 appended two entries after it, and the assertion silently began
   checking the dropped field instead of the kept ones. Now derived from the dropped name.

**The tripwire's own fixture had to move.** It injected `revocation`/`revocation_trust_class` as the
hypothetical future slot precisely because they were the *real* next fields. Adopting them made the
injection a no-op, so the rehearsal would have failed confusingly rather than informatively. It now
uses a synthetic probe named to be unmistakable, plus `test_the_probe_slot_is_not_a_real_field`,
which fails if the probe ever becomes real and says to re-point it at the next real unadopted field.

Measured after: `STREAM=1 EVENTS=1 ./scripts/check-contract.sh` exit **6**, NOTE naming
`contract/expected-local-lag.txt` with all seven fields · `scripts/check_vendored_spec.py
--from local:../seam-runtime` **OK, verbatim and current** · python **1185 passed / 20 skipped**.

## Repo map — `plans/registry-drift-check.md` (registry drift check, issue #100 second half)

Written at `f177cfb` (= `origin/main` = tag `v0.7.77`) so `/implement` does not re-pay for discovery.
Every line below was opened and verified during planning; line numbers are as of `f177cfb`.

**The release path, end to end**

- `.github/workflows/release-on-runtime.yml:177-192` — commit-and-tag. The push to `main` sits at
  `.github/workflows/release-on-runtime.yml:185` and `:182`, `:186`, `:187` (two `git tag -a` calls
  and the tag push) all come after it — which is what makes "tag absent, in-tree version bumped"
  (state C) reachable. `.github/workflows/release-on-runtime.yml:192` pushes its two refspecs
  **non-atomically**, so `v` landing without `go/v` is reachable too.
- `.github/workflows/release-on-runtime.yml:84-165` — the wire-framing gate; every refusal here
  leaves no commit and no tag (state A, which is consistent and must not alarm).
- `scripts/set_version.sh:46-61` — the only stamp; touches `ts/package.json` and
  `python/pyproject.toml` and nothing else, with a read-back postcondition.
- `.github/workflows/publish.yml:24` — triggers on `tags: ["v*"]`, which does **not** match
  `go/v0.7.77`. Only the root tag starts a publish.
- `.github/workflows/publish.yml:82-83` — `ci-green` polls 40 x 30s = 20 min before `npm`/`python`
  start; `.github/workflows/publish.yml:630` and `:721` add 10 x 30s retries per ecosystem. Together
  they are the publish latency the grace window is sized against.
- `.github/workflows/publish.yml:776` — the **only** `timeout-minutes` in the file. `ci-green`
  (`.github/workflows/publish.yml:63`), `version-check` (`:150`), `npm` (`:189`), `python` (`:282`),
  `publish-verify` (`.github/workflows/publish.yml:531`) and `registry-smoke` (`:587`) declare none, so their real bound is
  GitHub's default 360-minute job limit. That limit sizes the check's HARD grace tier only: a job
  killed at it makes the run fail, which `release-outcome` reports itself
  (`.github/workflows/publish.yml:773`, `if: always()`), so the limit bounds *duplication*, not
  *detection*. The SOFT tier is sized on the declared ceilings instead.

**The half already shipped — read, do not modify**

- `.github/workflows/publish.yml:766-770` — the blind-spot comment. Phase 1 fixes its dangling
  "see the issue this job cites"; Phase 9 updates it once the new workflow exists. Both edits must
  be line-count-neutral so citations into this file do not move.
- `.github/workflows/publish.yml:771-837` — `release-outcome`, whose title template sits at `:788`.
  Create-vs-comment is **exact** title equality over the first 100 open issues,
  `.github/workflows/publish.yml:823-829`; job-level `permissions`,
  `.github/workflows/publish.yml:777-779`, replace top-level rather than extend them.
- `scripts/test_release_notice_gate.py:62-109` — the canonical hermeticity harness: `gh` stubbed as a
  heredoc executable, `chmod(0o755)`, every argv appended to a call-log file, canned responses
  pre-rendered in the tool's real output shape, executed under `bash -c` with a fully-replaced env.

**What the new check reads**

- `.github/workflows/yank.yml:55-76` — the two pieces reused verbatim.
  `.github/workflows/yank.yml:55-63` is the explicit-`if` credential resolution with `Bearer `
  stripped from both sources, argued at `.github/workflows/yank.yml:38-54`;
  `.github/workflows/yank.yml:69-76` is the Cloudsmith list-API query and its three `jq` filters.
- `ts/package.json:2` and `ts/package.json:14-17` — npm name `@zer07labs/seam-sdk` and its registry.
- `python/pyproject.toml:3` — the authoritative in-tree version (first `^version = "..."`).
- `.github/workflows/ci.yml:23-40` — `version-lockstep`; a py/ts mismatch is impossible on a green
  `main`, so the new script treats one as infrastructure rather than as drift.

**The template to inherit**

- `.github/workflows/publish.yml:30-34` — top-level `permissions` declaring `checks: read` and
  `actions: read` so `ci-green` can read the Actions API. An explicit block grants only what it
  lists, so any job reading `repos/.../actions/...` must declare `actions: read` itself.
- `.github/workflows/framework-coinstall.yml:5-8` — why a world-facing check is deliberately NOT a
  job in `ci.yml`. Inherited unchanged. `.github/workflows/framework-coinstall.yml:62-64` records
  that it needs no credential, which is the one place the new check legitimately differs.
- `scripts/probe_framework_coinstall.py:171-194` — the exit-code discipline being copied: positive
  infra markers checked before the verdict marker, anything unrecognised is infrastructure,
  "Refusing to guess a verdict".

**CI wiring the new files must satisfy**

- `.github/workflows/ci.yml:683-740` — `workflow-guards`, the credential-free lane. A new
  `scripts/test_*.py` needs its own named step here.
- `.github/workflows/ci.yml:700` — the only install: `pyyaml pytest grpcio cryptography`. A new
  `scripts/` test may import nothing else. An undeclared import is a CI **collection error** — but
  scoped to one step, not the job's whole suite: `workflow-guards` invokes pytest once per file
  (`.github/workflows/ci.yml:702` and `:656`, `:661`, `:667`, `:672`, `:678`, `:684`, `:691`), so
  the steps above it have already reported and only the ones below are skipped. It is loud, on the
  PR that introduces it.
- `scripts/test_ci_gate.py:277-301` — set equality both directions between `scripts/test_*.py` on
  disk and the tokens named in `workflow-guards` `run:` strings.
- `scripts/test_ci_gate.py:191-201` — forbids `BUF_TOKEN`, `buf-setup-action` and `make generate` in
  that lane.
- `scripts/test_ci_gate.py:388-402` — the both-sides-non-empty precedent for a set join.
- `python/tests/test_workflows_generate_through_the_makefile.py:37-46` — scans **every** workflow
  file, `.yml` and `.yaml`; the new workflow must not invoke `buf generate`.

**Test conventions the new suite must follow**

- `scripts/test_yank_gate.py:36-48` — truncate the workflow shell at the first network call rather
  than stubbing it, to stay honest about coverage.
- `scripts/test_yank_gate.py:51-62` — strip comments before any static string assertion; a guard a
  comment can satisfy is not a guard. (Phase 1's comment guard is the deliberate inversion and must
  say so.)
- `scripts/test_yank_gate.py:65-80` — model an unset secret as absent-from-env, distinct from empty;
  run the extracted shell under plain `bash -c`, never `bash -e`.
- `scripts/test_publish_gate.py:75` — stub `sleep` to a no-op so retry ceilings run in milliseconds.
- `scripts/test_vendored_spec_gate.py:61-110` — build **real** throwaway git repositories in
  `tmp_path` rather than mocking git; this is how states A/B/C and the grace window are simulated.
- `python/tests/test_test_dependencies_are_declared.py:164-181` — the anti-vacuity idiom: one named
  sentinel plus one numeric floor, floor calibrated at roughly one third of a measured count.

**Guards on the documents this plan writes**

- `python/tests/test_compatibility_citations_resolve.py:95-99` — `PROGRESS.md` is in scope with a
  floor of 30 citations; every backticked `file:line` here must resolve and stay in range.
  `plans/` is not scanned at all.

**Files the plan creates (no line numbers — they do not exist yet)**

- `scripts/check_registry_drift.py` — the check. Exit 0 clean / 1 drift / 2 infrastructure.
- `scripts/test_registry_drift_gate.py` — its whole hermetic suite; must be wired into
  `workflow-guards` as its own named step in the same commit that creates it.
- `.github/workflows/registry-drift.yml` — `schedule` + `workflow_dispatch` only, no
  `pull_request` (fork PRs have no secrets).

**Measured baseline** — `cd python && .venv/bin/pytest -q` **1245 passed / 20 skipped** at this
map's current text (1186 at bare `f177cfb`, 1229 with the map's first draft). The growth is entirely
citation parametrization from this section: the citation suite moves 434 -> 477 -> 493 by the same
deltas, confirmed by reverting `PROGRESS.md` alone. **Do not pin this number in an acceptance
criterion** — every phase that writes here moves it; record a before/after pair and show the two
deltas agree instead.
· `python/.venv/bin/python -m pytest scripts -q` **135 passed** ·
`STREAM=1 EVENTS=1 ./scripts/check-contract.sh` **exit 6**, NOTE naming
`contract/expected-local-lag.txt` and exactly seven `ContextBinding` fields. The bare command
`python -m pytest` fails on this workstation (Xcode shim) — use `python3` or
`python/.venv/bin/python`.

### PR strategy — registry-drift-check

**3 PRs.** Chosen over one PR because the three groups have genuinely different review shapes and
different blast radii, and because the middle group is safe to merge before the last one exists.

* **PR 1 — Phases 1-2.** Two independent hygiene guards. Touches a comment block in `publish.yml`
  and adds two tests to `scripts/test_ci_gate.py`. No new file, no new workflow, nothing scheduled.
* **PR 2 — Phases 3-5.** The decision core, the live query, and the scheduled workflow in
  **read-only** form: it goes red on drift and files nothing. Mergeable on its own precisely
  because it cannot write — the worst it can do is redden a scheduled run.
* **PR 3 — Phases 6, 7, 9.** Issue reporting, the watcher's own heartbeat, and documentation
  closure. This is the first group that writes to anything outside the repo, so it reviews as a
  unit with the guards that constrain it.

Phase 8 is **dropped** from this plan (scope creep: tag-vs-tag, not registry-vs-source) and is
filed as its own issue during finalization.

#### Phase 1 — the blind-spot comment cites its issue · DONE

* **2026-09-06 · verdict PASS (accepted at the round cap) · Opus verifier · 3 rounds.**
* **Round 1 GAPS (7 items).** The pattern matched a bare `#\d+` anywhere in the 19-line comment
  block. Defeated by adding `(see #69)` seventeen lines above and deleting the real citation.
* **Round 2 GAPS (3 new defeats, same class).** Scope was anchored at the top but unbounded at the
  bottom, so any comment line added below supplied the pointer; a duplicate marker re-widened it;
  and the case-sensitive `publish.` lookahead disagreed with APFS.
* **Round 3 GAPS (1, same class).** The wrap heuristic misread `.)`, `."`, `…`, `。` as unfinished
  sentences. Verdict turned on the promise line's final character. Fix was terminal rather than
  incremental: the heuristic was deleted and the window narrowed to the promise line.
* **Files:** `.github/workflows/publish.yml` (line 765 only; file still 832 lines, so every
  line-anchored citation into `.github/workflows/publish.yml:771-837` is unmoved) ·
  `scripts/test_release_notice_gate.py` (15 → 54 tests).
* **Proof:** each of the guard's 10 clauses caught by an individual mutation; a 16-case sweep over
  promise-line endings; all defeats from all three rounds firing against the real file; both
  Phase 9 headroom forms still green.
* **Two scaffolding bugs the mutation battery caught in the tests themselves:** fixtures matching
  `"  release-outcome:"` against `textwrap.dedent`-ed text were silent no-ops, and three mutation
  scripts failed to apply. Both had been reporting as passing evidence.
* **Next:** Phase 2 — the `scripts/` twin of the declared-dependency guard.

#### Phase 2 — the `scripts/` twin of the declared-dependency guard · DONE

* **2026-09-06 · verdict GAPS (4 items), all four closed · Opus verifier.** The verifier reproduced
  every claimed number exactly and confirmed every constraint held; all four gaps were in what the
  guard protected, and in three docstrings describing protection it did not have.
* **G1 — the anti-vacuity floor measured the repository, not the scan.** It floored an independent
  re-glob, so a filter narrowed to `pytest` (verbatim the case its own docstring claimed to cover)
  and a walk that opened one file both survived, and the no-glob case reported "across 7 files"
  while having opened none. Every quantity is now derived from the scan's own return value; that
  message now reads "across the 0 files it actually opened".
* **G2 — nothing committed pinned the guard's failure path.** `if not (candidates & installed):`
  could be replaced by `if False:` with all 21 tests green. Red-first had been demonstrated by hand
  with a synthetic file that was then deleted, so the proof left with it. The verdict is now
  returned as data by `_undeclared_imports` and driven by committed fire/silence tests — the same
  predicate the real guard runs, not a reimplementation of it.
* **G3 — an overclaim, one instance shipping in the failure text a human reads.** Three places said
  a collection error carries "no useful traceback"; pytest in fact prints the importing line and
  `E ModuleNotFoundError`. Retracted in place: the true claim is that it fails locally, before the
  push, and names the *distribution* where `ModuleNotFoundError` names only the *module*.
* **G4 — the install-line parser degraded by silently widening.** A multi-line `run:` block, or a
  step whose prose merely mentioned pip, contributed junk tokens; `installed` is only ever
  intersected against, so a set that grew made the guard quietly more permissive. It now parses per
  line and refuses an unreadable shape rather than parsing what it can.
* **Files:** `scripts/test_ci_gate.py` (17 → 63 tests). No new file, so no `.github/workflows/ci.yml`
  step and no `workflow-guards` wiring change — confirmed by
  `test_every_scripts_test_file_runs_in_ci` staying green.
* **Proof:** 16/16 mutations caught, including all three the verifier found surviving
  (`overbroad_filter`, `scan_only_one_file`, `guard_disabled`) and the two it flagged as
  unprotected-but-correct (`importfrom_ignored`, `fallback_always_wins`). Run in a disposable git
  worktree; the real tree was never edited.
* **Counts:** `scripts` **220** (was 178 pre-fix, 174 after Phase 1) · python **1246 passed /
  20 skipped** · `ruff check` clean. The plan's predicted `137` was stale arithmetic — recorded as a
  divergence in the phase, same class of defect the plan reviewer already flagged once.
* **Round 2 GAPS (2 new, same class), all closed.** The verifier confirmed G1-G4 genuinely closed
  and then found the fix had left the same shape of hole one level up.
  * **N1 — the guard's wiring to the scan was unpinned.** Handing the comparison `{}` left all 63
    tests green: `_undeclared_imports` was pinned, the floors were pinned, the connection between
    them was not. A shared `_scan_and_verdict()` was not enough on its own — on a healthy tree the
    verdict is `[]` whether the scan ran or was replaced, so no assertion over the real result can
    tell the two apart. Closed with a canary: one known-undeclared module driven through the real
    pipeline, which an empty input cannot produce a finding for.
  * **N2 — the parser still widened on UNQUOTED prose.** `echo run pip install requests here` ->
    `{here, requests}`. The committed case was double-quoted, so its refusal came from the stray
    `"` making a token unparseable — an accident, not detection. Now what identifies a pip
    invocation is what PRECEDES `pip install` (nothing, or `python -m`), so prose is refused for
    being prose. Splitting per shell command rather than per line fixed a second, opposite bug for
    free: a `#` anywhere left of a real install used to drop the whole line.
  * **N3/N4 — two more claims that outran the code**, in the same overclaiming class as G3. The
    `_DIST_ARG` comment said a requirements filename does not match; it does, and cannot be made
    not to, since `.` is legal in a distribution name (`zope.interface`). The section comment said
    the guard names the distribution; it does so only when the module resolves locally or via the
    alias map. Both narrowed to what is true, and the real exclusion path (`-r` is not a valid
    flag here, so it raises first) written down.
* **Proof, round 2:** 19/19 mutations caught, including `guard_input_emptied` — the one that
  survived the first attempt at N1 and forced the canary design.
* **Counts:** `test_ci_gate.py` 17 -> 68 · `scripts` **225** · python **1246 passed / 20 skipped** ·
  ruff clean.
* **Next:** Phase 3 — `scripts/check_registry_drift.py`, the decision core, offline.

#### Phase 3 — the decision core, offline · DONE

* **2026-09-06.** `scripts/check_registry_drift.py` (new, stdlib-only) ·
  `scripts/test_registry_drift_gate.py` (new, 37 tests) · one new `workflow-guards` step in
  `.github/workflows/ci.yml`.
* **The comparison is `is main's declared version installable?`** — one question, no tag involved.
  `.github/workflows/release-on-runtime.yml:185` pushes the version commit before `:182`/`:186`/`:187` tag, so that
  one comparison is true in the never-dispatched state and false in both failure states. The tag is
  read only to choose the remediation text.
* **A skip path the plan did not anticipate, found by running the script.** A negative age — a
  release attempt dated after `now` — sits below every grace threshold, so the two-tier window
  deferred it silently and forever. That is the "never a skip path" rule broken by the mechanism
  meant to enforce it. Five minutes of skew now clamps to "brand new"; more than that is
  infrastructure.
* **The offline/live positive-control split is now explicit.** Offline, the injected response must
  itself contain a `seam-sdk` row at some version, or it is a broken instrument (exit 2). Live,
  Phase 4's canary plays that role, so an empty target response is trusted as drift. Written as a
  named function so Phase 4 has a seam rather than a surprise.
* **Proof:** 15/15 mutations caught — inverted verdict, commit-date-only clock, collapsed tiers,
  escalating warn band, instrument checked after the clock, deleted crash handler, deleted query
  guard, deleted instrument check, deleted tag floor, deleted skew guard, unstripped npm scope,
  substring name match, dropped format clause, dropped version clause, unchecked lockstep.
* **Two of those first survived, and both were test defects rather than code defects.** The
  query-safety test wrote its unsafe version to the worktree without committing it, so the run
  exited 2 from "cannot date this version" and passed with the guard deleted. The format clause had
  no fixture carrying a third package format — and is verdict-inert anyway, so it is pinned on the
  reported line instead.
* **Counts at first commit:** `scripts` 262 · python 1250 passed / 20 skipped · ruff clean ·
  `STREAM=1 EVENTS=1 ./scripts/check-contract.sh` still exit **6** naming the seven recorded lag
  fields. (The first draft of this line said 1246, which was Phase 2's number carried forward —
  the same staleness this phase went out of its way to fix in a docstring two paragraphs up.)
* **Round 2 GAPS (7), all closed. The code was sound — the verifier found no input producing a
  wrong verdict — and the suite was thin.** One claim above was also false and is corrected:
  * **The ordering rule was pinned by nothing, and the record said otherwise.** The mutation named
    `instrument_after_clock` deleted the instrument check rather than reordering it. Both faithful
    reorderings passed all 37 tests, because every broken-instrument case ran ten days past the
    release where the grace window is irrelevant. They run at 30 minutes now too, which is what
    makes the early-return shape go red. Honest tally: **32/33**, the survivor being a pure
    reorder that is semantically inert — nothing short-circuits, so it changes no behaviour and no
    behavioural test can catch it. The script's comment now states the rule with teeth instead.
  * **Three criteria were asserted on shape rather than content** — the warning could collapse to
    "not on the registry yet", the DEFERRED line could drop its numbers, the query refusal could
    name `"?"` instead of the offending character. All three now assert what the criteria ask for.
  * **A swallowed git failure becomes a false DRIFT**, not a missing answer: `for-each-ref` fails,
    the tag date vanishes, the clock falls back ten days, and a legitimate re-dispatch is reported
    as drift. That is infrastructure reaching exit 1. Pinned with a `git` stub first on `PATH`.
  * **Three more unpinned invariants**, each closed: the `max()` mirror dated its tag equal to the
    commit so it could not tell `max` from "the tag if present"; nothing ever omitted
    `--packages-json`, so the one branch Phase 4 will edit could be turned into a
    print-and-exit-0; and the `^` anchor in `PYPROJECT_VERSION` had no decoy that could defeat it.
  * **`_seam_sdk_rows`' type guards passed for the wrong reason** — removing them made the health
    check raise instead, exit 2 either way. Phase 4 removes that covering check on the live path,
    where a non-list error body would then read as drift with nothing red.
* **Final counts:** `scripts` **283** (`test_registry_drift_gate.py` 37 -> 58) · python **1250
  passed / 20 skipped** · ruff clean.
* **Not exercised against a network.** Every test is hermetic; the live query is Phase 4, and its
  correctness will be established by the first scheduled run rather than by this session.
* **Next:** Phase 4 — the live registry query and the canary roster.

#### Phase 4 — the live query and the canary · DONE, with one item this session could not do

* **2026-09-06.** `scripts/check_registry_drift.py` learns to fetch; `scripts/test_registry_drift_gate.py`
  58 -> 92 tests. No workflow yet (Phase 5), no reporting yet (Phase 6). Written at 79 tests and a
  claimed 13/13; two gate rounds found that claim false and seven further blind guards, and this
  record is the corrected one.
* **⚠ `CANARY_VERSIONS` is UNCONFIRMED against the live registry, and the first draft of that
  warning was not honest about how weak the evidence is.** The plan requires one `curl` with the
  real credential; this run had neither the credential (a repository secret) nor authorisation to
  query a registry. The rule actually applied is "has a tag, minus the three refusals someone
  happened to record" — and the comment claimed more than that, offering "carries both `vX` and
  `go/vX` tags" as though it excluded a refused release. It does not: `release-on-runtime.yml`
  creates both tags in one step before `publish.yml` starts, so `go/v0.7.69`, `go/v0.7.70` and
  `go/v0.7.72` all exist. The clause had zero discriminating power against exactly the case it was
  invoked to exclude, and the comment now retracts it. "No recorded refusal" is weak here for a
  second reason: only three refusals are on record because nothing was watching, which is the
  premise of #100 and the reason this file exists. The roster is now `0.7.50` / `0.7.65` /
  `0.7.75` — one old, one middle, one recent, so a retention sweep cannot age all three out
  together. The spread also settles the drop-if-equal rule in a stronger direction than first
  written: every entry is already strictly below the target (0.7.77 then, 0.9.0 now — the target
  moved and the argument only got stronger) and the target only moves
  upward, so no entry can ever equal it again and that branch cannot shrink this roster at all. **It fails safe:** a
  wrong roster makes every run exit 2 naming all three candidates, never a wrong verdict. But that
  is a broken instrument rather than a working one, so it is worth confirming rather than
  discovering.
* **The canary is the instrument's positive control**, and it is a roster rather than a pin for a
  specific reason recorded in the code: the first draft pinned the then-current version, so a real
  drift on that version made the canary come back empty and the run exit 2 — "my instrument is
  broken" for exactly the condition it exists to report. Any entry equal to the target is dropped
  at runtime, and one yank cannot brick it.
* **Two properties nothing could see, both now pinned.** The credential must travel in a header,
  never the URL — the leak tests grep the run's own output and every message prints the query
  string rather than the URL, so moving the token into the query leaked it to every proxy and
  access log with the suite green. And the empty-roster branch is unreachable through the CLI with
  three entries, so it needed the module loaded by path; its assertion matches wording unique to
  that branch, because the generic refusal further down also names the constant.
* **A stub bug worth recording, because it is the quiet kind.** The `curl` stub's `-f` emulation is
  multi-line, so `textwrap.dedent` had no common indent to strip, so the shebang stayed indented,
  so the kernel refused the file and `PATH` fell through to the REAL curl. It surfaced only because
  the network is unreachable here (curl exit 56). The stub is assembled line by line now and
  asserts its own shebang.
* **A second gate round found six more guards that could not be observed failing.** All six are
  closed, and one of them is the sharpest instance of the pattern this run keeps finding. **The
  leak sweep asserted `returncode == 2` on every case**, so the four `print()`s that produce an
  actual verdict were never grepped — and those are the lines that run on the majority of runs. A
  credential interpolated into *"instrument proven by canary …"* would have leaked on every GREEN
  scheduled run, forever, with the whole suite passing. Phase 5 sharpens it rather than softening
  it: the workflow strips a `Bearer ` prefix in shell, and GitHub masks the registered secret, not
  a derivative of it, so the leaked value would be a working credential nothing redacts. The other
  five: the canary's health was computed without exercising the `version:` filter the verdict
  depends on (a plausible page of `seam-sdk` rows at OTHER versions certified the instrument);
  `assert_query_safe`'s POSITION was unpinned, so moved below the fetch it still exited 2 — after
  putting `?query=seam-sdk+version:0.7.78&admin=1&page_size=50` on the wire, two extra parameters
  sourced from a value read out of `main`; `--max-time` was asserted by presence alone, and
  `CURL_MAX_SECONDS = 0` means *never time out* to curl, restoring exactly the silent multi-hour
  burn the constant exists to prevent; the roster's declared depth was prose, so shrinking the
  tuple to two left every test green; and *"any new live-path test must pass `env=`"* was a
  sentence rather than a mechanism — the defect it guards against has already happened once here
  (three real requests to api.cloudsmith.io carrying the real secret, suite green), and the remedy
  applied then was per-test discipline. It is now an autouse fixture that deletes
  `SEAM_REGISTRY_TOKEN`, so an omitted `env=` fails closed at exit 2 instead of quietly working.
* **Proof: 24/24 mutations caught, and the number this record first carried was wrong.** It said
  13/13. The verification gate re-ran them and `canary_any_format` — weakening the canary's
  "serves BOTH formats" test to "serves anything" — survived: honest tally **12/13**. Its failure
  mode is the one this whole file exists to prevent, not a missed detection. A credential that can
  read `python` but not `npm` satisfies the weakened canary, the run announces *"instrument proven
  by canary … (both formats present)"*, and then reports DRIFT on a perfectly healthy release. A
  confident wrong verdict, wearing the instrument's own certificate. Eleven further mutations were
  added around it — the two adjacent weakenings (`any overlapping format`, `python only`), the
  four ways the query itself can silently address the wrong thing (`page_size` dropped, package
  name dropped, `query` renamed, repository renamed), `--max-time` removed, curl's stderr echoed
  into an error message, the `curl`-absent guard defused, a token smuggled into `-A`, and the
  credential's edges left unstripped. All 24 are caught now.
* **Final proof: 32/32.** The six round-2 survivors plus two mutations written to falsify the
  fixes themselves — `assert_query_safe` MOVED rather than deleted (so it still exits 2, just too
  late, which is the only version of that mutation the fix has to survive), and the autouse
  scrubber defused and the suite re-run with a real-looking `SEAM_REGISTRY_TOKEN` in the ambient
  environment. Both red. A fix whose own mutation is not run is a fix nobody has watched work.
* **Counts:** `scripts` **317** (`test_registry_drift_gate.py` 58 -> 92) · python **1250 passed / 20 skipped** · ruff clean.
* **Still not exercised against a network** — every test drives a stubbed `curl`. The live path's
  correctness will be established by the first scheduled run.
* **Next:** Phase 5 — `.github/workflows/registry-drift.yml`, read-only.

#### Phase 5 — the scheduled workflow, read-only · DONE

* **2026-09-06.** `.github/workflows/registry-drift.yml` (new) · `scripts/test_registry_drift_gate.py`
  92 -> 113 tests. The check now runs on a clock. It goes red on drift and files nothing —
  `permissions: contents: read`, and that is the whole of it. Reporting is Phase 6.
* **Shipping the read-only half alone is a real boundary, not a slice for its own sake.** The first
  live scheduled run happens with no write permission at all, so a wrong verdict costs a red job
  and nothing else — no issue, no comment, no notification to anyone. Given `CANARY_VERSIONS` is
  still unconfirmed, that ordering is worth more here than it usually is.
* **The cron's stated reason was wrong, and my own test caught it.** The plan ties the two-hour
  period to the soft window, and the comment I drafted said a 90-minute soft window "needs to be
  sampled more often than it is wide" — which a 120-minute cron plainly is not. The cron is right
  and the reason was wrong: the soft tier exists to stay QUIET while a publish may still be
  running, so nothing depends on a run landing inside it. The tier that has to be *observed* is the
  warn band, which exists to say "something is wrong, but a job could still be alive" once before
  anything escalates. The bound is therefore `period < HARD - SOFT` — 120 < 270 — and a six-hour
  cron would let a release cross the entire band between runs, leaving the middle tier as code that
  never executes in production. That mutation is red.
* **A guard that bit on the argument for its own existence.** The sibling-workflow test scanned raw
  workflow text for `check_registry_drift.py`, and `.github/workflows/ci.yml:738` names the script in a comment
  explaining why the drift question is *not* asked there. It now reads comment-stripped `run:`
  bodies — `scripts/test_yank_gate.py:51-62`'s discipline, which exists because two of that file's
  guards were satisfied by prose quoting the strings they searched for.
* **The credential resolution is EXECUTED, not read**, across the same ten shapes
  `scripts/test_yank_gate.py:93-140` covers — and asserted on `SEAM_REGISTRY_TOKEN`, the name the
  checker actually reads, rather than on the local `TOKEN`. A resolution that gets the value right
  and fails to export it leaves the script with no credential and exits 2 forever.
* **Every refusal exits 2, and the digit is the point.** `yank.yml` exits 1 here and is right to —
  it is destructive, and 1 means "refused". In this workflow 1 already means *the registry is
  behind the source*, so a repository that lost its Cloudsmith secret would file a drift verdict
  about a release that published perfectly well, indistinguishable from a real one.
* **`permissions:` is asserted in both directions**, so it survives Phases 6 and 7 unedited: a
  scope the job does not use is standing authority for nothing on a job holding a production
  credential, and an undeclared scope is `none` rather than inherited, so the staleness arm 403s
  unless `actions: read` lands in the same commit that needs it.
* **A second gate round found twenty-one more, and they were a different kind again.** Round 1's
  survivors were edits to things no test read. Round 2's were edits to things the tests read but
  did not read *far enough* — and three of them are worse than anything in round 1:
  * **`export` deleted survived**, and the harness could not have caught it by construction. It
    appends `echo "${SEAM_REGISTRY_TOKEN:-}"` and runs it in the same bash process, where a
    non-exported assignment is perfectly visible. The one thing `export` exists for — reaching a
    CHILD — is the one thing that harness cannot observe. The read-back is a `python3 -c` child
    now, which is the only thing that can tell an exported variable from a shell one.
  * **`trap 'exit 0' ERR` survived**, one line, and it makes drift unable to redden the job. So did
    `set +e` with any trailing command, and any command after the invocation at all — the step's
    status is its last command's. The guard's own comment said *"the step's exit status IS the
    verdict"* while inspecting only the tokens on the invocation line. The refusal path is
    unaffected by all three (`exit 2` does not fire an ERR trap), so every credential case stayed
    green while only the verdict was lost.
  * **The permissions guard was still going to redden Phase 6** — round 1's finding relocated
    rather than fixed. The needle was the literal `"gh issue"`, and this script spells subprocess
    calls as argv lists: `["gh", "issue", "create"]` contains no such substring. Phase 6 written
    the way every other call in the file is written would have demanded `issues: write` be REMOVED
    on the day it became necessary. The needles are regexes now, and the fix has a positive
    control: the argv form with the scope declared is asserted to PASS, and without it to FAIL.
  * **The mask guard checked how a line opens, not that it masks anything.** `echo "::add-mask::"`
    (an empty registration), `echo "::add-mask::x"` (a literal), and `… > /dev/null` (a directive
    the runner never receives) all passed. And nothing stopped the token being printed BEFORE the
    mask — `set -x`, which the workflow's own comment names as the scenario, survived.
  * Also: `defaults.run.shell: pwsh` at workflow or job level (equivalent to the per-step override
    the same test catches), `checkout` with `ref:` or `repository:` (the verdict becomes a
    statement about a frozen commit or another repository), `timeout-minutes: 360` (GitHub's own
    default, written longhand), `python3 -m pip --quiet install` (a flag between `pip` and
    `install`), pip via `uses:`, and both loosenings of the `Bearer` rule the shell's comment
    promises — one of which eats six characters off a token that merely starts with those letters.
* **`--report` was pre-allowlisted for Phase 6 and would have been a permanent red.** The
  invocation allowlist carried it "ready for Phase 6" while `check_registry_drift.py` has no such
  flag: argparse exits 2 on an unrecognised argument, so adding it to the workflow would have
  passed the test and produced infrastructure-red on every scheduled run. The allowlist is empty
  now, and a second assertion cross-checks any flag against the script's own `add_argument` calls —
  which is the check that would have caught it.
* **Proof: 65 distinct mutations caught across three batteries.** The first
  round was 20/20 against the mutations I thought of, and the number was not the problem — the
  *set* was. Every one of those twenty was something a test already parsed. The gate went looking
  for edits the tests do not parse at all, and found that the check could be switched off, muted,
  redirected, or cut off from its credential with a one-line diff and 113 green tests testifying
  that it worked:
  * **The `env:` block was asserted by nothing.** The credential tests inject their own
    environment — right for testing the resolution, and it meant deleting the whole block, or
    misspelling one `secrets.` reference, left all ten cases green while the real job received
    nothing. Permanent exit 2 at a two-hour cadence, which reads as flaky infrastructure and gets
    muted: verbatim the failure the test banner says the block exists to prevent, one level above
    where it was being checked.
  * **The invocation was pinned only at the script path.** `|| true` (the job can never go red),
    `&` (status discarded), `> /dev/null` (the verdict never reaches the log),
    `--hard-grace-minutes 100000` (exit 1 unreachable) and `--repo /tmp` (a verdict about a
    directory that is not this repo) all survived. The whole line is pinned now, token by token,
    with flags on an allowlist so Phase 6's `--report` is a deliberate edit in both places.
  * **`if: false`** on the job or the step survived — the cheapest possible deletion of a check.
  * **`::add-mask::` demoted to a trailing comment survived**, and this is the sharp one:
    `_wf_code()` exists to stop a comment satisfying a guard, and it strips whole-line comments
    only, because stripping past a `#` would corrupt `${TOKEN#Bearer }`. So `:  # echo
    "::add-mask::$TOKEN"` kept the needle, the index and the ordering while emitting nothing. The
    assertion matches the line's shape now, not the needle's presence.
  * **`pip3 install` evaded the literal `pip install`.** So did `runs-on: windows-latest` and
    `shell: pwsh` (where `set -euo pipefail` is not a statement), `actions/checkout@v3` (where
    `fetch-tags` did not exist and an unknown `with:` key is silently ignored, so the belt goes
    while the braces hold), `python-version: "3.7"`, deleting `setup-python` entirely, an unused
    `packages: read`, and `concurrency: cancel-in-progress` — which the plan explicitly rejected
    without anything enforcing the rejection.
  * **`cron: "17 */2 * * 1"` survived** — a weekly cadence wearing a two-hourly hour field. The
    guard read the hour field alone. It is a real parser now, with its own nine-case table:
    `*/N` and `A-B/N` are both accepted (`17 1-23/2 * * *` is a correct every-two-hours spelling,
    and the first fix rejected it), an explicit list is read as its largest gap wrapping past
    midnight, and anything that is not a fixed sub-daily cadence on every day returns `None`.
* **A record claim of mine was false, and the gate ran the experiment.** This checkpoint said
  `pip install` added inline was caught "only incidentally". It is not: `test_the_job_installs_nothing`
  fails on it directly, with its own message. The error was methodological — the battery runs
  pytest with `-x` and reports the first failure as "the detector", and in file order the
  credential test comes first. Both fail. **`-x` tells you a mutation was caught; it does not tell
  you what caught it**, and every "by:" attribution from that battery is the first test in file
  order rather than the intended one. The batteries print all failing tests now.
* **A credential hole in the shell itself, inherited from `yank.yml`.** `.github/workflows/yank.yml:54-62` tests the
  raw secret with `-z`, so a value that is a single space — or `"Bearer  x"`, or a newline — is not
  empty: the fallback is never consulted and a perfectly good Cargo token sitting in scope is
  discarded. That is a permanent exit 2 whose log says the credential is missing while the
  repository can see one. This workflow trims each source before testing it. **Be precise about the symptom**, because the
  first draft of this bullet was not: `.github/workflows/yank.yml:62` refuses with exit **1**, not
  2, and in the whitespace-only case it never reaches the refusal at all — `TOKEN=" "` is not empty,
  so it proceeds and 401s at Cloudsmith. The permanent-exit-2-saying-the-credential-is-missing
  outcome is what *this* workflow would produce had it inherited the hole, via `registry_token()`'s
  `not token.strip()`. The hole is the same; the symptom differs by file. The ORDER is the part
  that is easy to get wrong — my first fix trimmed before removing the prefix, which turns
  `"Bearer "` into `"Bearer"`, not empty, and sends it. Leading whitespace, then the prefix, then
  trailing whitespace. Four new positive shapes and four new refusals pin it. **`yank.yml` still
  has the hole** and is deliberately not touched here.
* **The permissions guard would have forced its own rewrite in Phase 6**, which is exactly what
  writing it in both directions was meant to prevent. It read top-level `permissions:` only, and
  Phase 6 moves the block to the job level; and it searched for `gh issue` in the workflow's shell,
  while Phase 6 puts that call inside `check_registry_drift.py --report` — so it would have
  demanded `issues: write` be REMOVED at the moment it became necessary. It now reads job-level in
  preference to top-level, scans the workflow's shell PLUS the script it invokes, and refuses any
  scope not in an explicit justification table. All three of Phase 6's moves were simulated against
  it: the job-level move passes, a declared-but-unused `issues: write` fails, and both scopes pass
  once the script actually uses them.
* **Counts:** `scripts` **367** (`test_registry_drift_gate.py` 92 -> 142) · python **1257 passed /
  21 skipped** — six more passing and one more skipped than Phase 4, every one of them accounted
  for. The new workflow enters two parametrised sweeps over `.github/workflows/`:
  `test_no_workflow_calls_buf_generate_directly` passes and
  `test_ci_runs_a_node_version_the_package_claims_to_support` skips, since this job sets up no
  Node. The other five are citation parameters — this checkpoint cites five files the guard had
  not been asked about before. Verified, not drift. ruff clean.
* **Not in `ci-ok`'s `needs:`**, deliberately — a scheduled sibling like `framework-coinstall.yml`,
  for its reasoning at `.github/workflows/framework-coinstall.yml:5-8` plus one of its own: this check exists to
  catch a release that was never dispatched, and a job that runs on a push cannot see that.
* **Next:** Phase 6 — reporting: one issue per version, a suppression path, provable
  non-collision.

### Phase 6 — the reporter, and a guard that was reading prose about the code · **DONE**

`--report` turns the verdict into an issue. Four rows, and only the last changes the exit code: no
issue -> create; open -> say nothing, it already says it; closed and unlabelled -> reopen and
comment; closed and labelled `deliberately-unpublished` -> a `::warning::` naming it, exit 0. The
clean path emits a `::notice::` when a drift issue is open and **never closes it** — a reporter that
can retract its own reports is a much larger authority than one that can only speak, and the failure
mode is worse: a bug in the clean path erases the record of a real outage instead of adding noise to
it.

**The verdict is printed before anything is reported, and the order is load-bearing.** Reporting
talks to GitHub and GitHub has outages. Computing the report first would exit 2 with the answer never
printed at all — the run a total loss rather than an undelivered one. The verdict is the product; the
issue is a delivery mechanism for it.

**Neither grace tier reaches GitHub at all — not even the read.** The moment a grace tier files
anything it has stopped being a grace window and become a reporting tier with a softer adjective.
Allowing the harmless `gh issue list` is what would make the write one edit away.

* ⚠ **A Phase 5 guard was justifying `issues: write` with PROSE rather than with the code, and its
  own anti-vacuity control is what hid it.** The needle was `\bgh\b\W{1,8}issue\b`. The only two
  things in the entire script that matched it were error messages — ``f"unreadable row from `gh
  issue list`"`` and ``f"`gh issue list` returned a non-numeric issue number"``. Every real call is
  spelled `_gh(["issue", "create", ...], repo)`, where `"gh"` sits inside `_gh`'s own argv and is
  never adjacent to `"issue"`. The control asserted the needle against
  `subprocess.run(["gh", "issue", "create"])` — **a spelling this codebase uses nowhere** — so it
  passed while the file satisfied the needle only through prose. It surfaced from a mutation aimed
  somewhere else: deleting those two messages, leaving every call intact, turned the permissions
  test red. This is the same class the last three gate rounds found, one layer further in: not a
  guard nothing reads, nor a guard read too shallowly, nor a guard satisfied by a recomputation of
  itself, but **a guard satisfied by a description of the thing it is supposed to observe** —
  written by a control that tested an imagined spelling instead of the real one.
  The fix is structural rather than a better regex. The searched surface is now `ast.unparse` with
  every string literal *blanked*, plus a separate argv surface built from list/tuple literals in a
  call's **first positional slot** — narrowed further, after review, to an allowlist of spawn
  callees. The needle names write verbs only, so `gh issue list` no longer argues for `write`. Both
  regexes live in one module-level table shared by the guard and its control, and the control builds
  the real surface from a synthetic script — prose-only must fail, this codebase's own spelling must
  pass, and read-only must fail.
  **This bullet originally ended "Prose cannot reach either", and that was an overclaim** — true of
  the script, false of the guard. See the review round below, which is where it was caught.
* **Phase 7's needle was verified a phase early, for the same reason.** An unexercised regex is an
  unverified one, and it fails silently in the direction that matters: a needle that never matches
  demands the scope be REMOVED on the day the heartbeat starts reading the Actions API. A control
  renders the Phase 7 call and asserts the `actions` needle matches it, while a second assertion
  states the scope is absent today and names itself as the line to delete.
* **`actions: read` is deliberately not declared here**, diverging from the plan's criterion 12. The
  permissions guard refuses a scope nothing uses, so granting it one phase early would have meant
  weakening that guard to accept it. And criterion 12's exact-dict assertion was replaced by a
  **level** assertion: pinning the whole mapping duplicates the reasoned guard and forces its own
  rewrite in Phase 7. What the reasoned guard genuinely cannot see is the level — it tests presence,
  so `issues: read` on a job that files issues satisfies it and 403s at runtime.
* **Three more ways to switch Phase 6 off with everything green.** `--report` is one token in the
  workflow: delete it and the verdict stays correct, the workflow keeps running, the permissions
  stay right, and the check goes permanently silent. Nothing asserted it. `--state all` narrowed to
  `--state open` drops the closed suppressed issue out of the listing — a duplicate filed every two
  hours while the suppressor sees their issue exactly where they left it — and every suppression
  test stayed green **because the `gh` stub answered regardless of what it was asked**; the stub
  honours `--state` now and the argv is pinned. `--repo` dropped from a `gh` call falls back to the
  checkout's git remote, invisible on the happy path and wrong in exactly the fork, mirror and
  `ref:` cases `issue_repo()` exists for.
* **Non-collision got a second, stronger assertion.** The plan asked that the two reporters' titles
  can never coincide. The test also pins that this script's `RELEASE_NOTICE_TITLE` renders
  *identically* to the `TITLE=` template extracted from `publish.yml`'s `release-outcome` job, for
  every version tried. The cross-link finds that issue by exact title, so character-for-character
  agreement is a precondition for the link working — and nothing else in either half of #100 checks
  it.
* **Proof: 30 distinct mutations across two batteries.** Round 1 caught 23 of 24; the miss was a bad
  anchor in my own harness, not a survivor, and it was re-run and caught in round 2. Demoting exit 2
  to exit 1 kills **60** tests, which is the depth the never-a-verdict rule needed to have. Letting
  an `InfraError` path reach the reporting code kills exactly the six
  `test_no_infrastructure_failure_ever_reaches_github` cases — a broken credential cannot file an
  issue indistinguishable from a real drift, which is the single property that decides whether this
  reporter is worth having. Round 2 added the prose finding's own control pair: deleting the two
  error messages must now change **nothing**, and renaming the argv verbs must redden the
  permissions guard.
* **ASSUMPTIONS.md carried a stale roster.** It recorded the canaries as `0.7.50`/`0.7.60`/`0.7.65`;
  the constant has been `0.7.50`/`0.7.65`/`0.7.75` since Phase 4 corrected it. Fixed, with a note
  that the constant is the authority. A new entry logs that the `deliberately-unpublished` label is
  assumed to exist in the repository — the check deliberately cannot create it, since a reporter
  able to create labels can create the one that silences it.
* **Counts:** `scripts/test_registry_drift_gate.py` 142 -> 184 at the phase's first close, then
  -> 191 after the verification round below · `scripts` 416 · python 1257 passed / 21 skipped.
  `scripts/test_release_notice_gate.py` still 54, untouched (criterion 11). ruff clean. Phase 6
  touches no `python/tests` file, so the python figures move only by the citation parameters this
  section's own prose adds.
* **Proof: 40 mutations across three batteries.** Round 1: 23/24, the miss a bad anchor in the
  harness rather than a survivor, re-run and caught in round 2. Round 2: 6/6, including the
  negative control that deleting the two error messages must now change nothing. The review round
  added 10 more, one per gap, all caught — and two of those needed a second, corrected run:
  `str.index("    except InfraError as exc:")` matches INSIDE a 12-space indent, so the first
  attempt spliced a second `except` onto the wrong `try` and reddened eleven tests for a reason
  unrelated to the mutation. A "caught" that fails the wrong tests is not evidence, and both were
  re-run against exact block anchors before being counted.

#### Phase 6 verification round — seven gaps, one of them inside the fix above

A fresh Opus verifier reviewed the phase against the plan. It did not argue any of these; it
mutated the code and watched the suite stay green. Verdict **GAPS**, all seven now closed and
mutation-proved.

* ⚠ **The prose hole had MOVED, not closed — in this phase's own headline fix.** The rebuild
  hardened the two *script* surfaces and left the *workflow* half of the same needle search as raw
  text with only WHOLE-LINE comments stripped. A **trailing** comment survives that filter — a
  hazard `_wf_code()`'s docstring, in the very same file, already warned about and told future
  readers to match on line SHAPE instead. So appending
  `# replaces the manual \`gh issue create\` runbook step` to the workflow's `run:` line justified
  `issues: write` on a script where every write verb had been renamed away, and the suite stayed
  green. An `echo` of the same sentence did it too. The forward-looking half was worse: an unearned
  `actions: read` could be justified by a workflow comment naming `/actions/`, caught only by the
  single assertion Phase 7 is explicitly instructed to delete — so on the day the scope legitimately
  arrives it would have had the full prose hole and no belt at all.
  The fix is **exclusion, not a better filter**: the workflow's `run:` text is no longer part of the
  permissions surface. Nothing is lost, because no scope can be earned there — the whole design of
  this phase is that the `gh` calls live in the script, so the `run:` block has no call to find and
  can only be imitated. The hardcoded `issues` belt became a loop over every *declared* scope, each
  of which must match its needle in the ARGV surface specifically. A belt that covered only the
  scope that already had one was not a belt.
  This is the fourth consecutive round in which the same defect class appeared one layer further in.
  Worth stating plainly: **the phase that found the prose defect also reproduced it**, in the fix.
* **The argv surface was separating assignment-from-call, not prose-from-argv.** It took the first
  positional slot of *any* call, so `"\n".join(["Run \`gh issue create\` by hand."])` satisfied the
  write needle. `_issue_body` is excluded only because it binds `lines = [...]` before joining —
  a spelling, not a property, and one inlining refactor from re-opening the hole. Now filtered to an
  allowlist (`_gh`, `run`). Allowlist and not denylist because the directions are asymmetric: an
  unlisted *spawn* helper makes a needle stop matching and trips the guard loudly; an unlisted
  *prose builder* re-admits the sentence silently.
* **The anti-vacuity guard was itself vacuous.** `if len(issues) == ISSUE_LIMIT:` -> `if True:`
  makes every run cry truncation forever, and all 184 tests passed — the test pinned only that the
  warning fires AT the limit, never that it stays quiet below. Now parametrised in both directions.
* **"Names the missing format(s)" was satisfied by the wrong sentence.** The test used a
  both-missing fixture, and its `npm`/`python` needles were already satisfied by the body's packages
  row, which names both ecosystems on every issue ever filed. Replacing `sorted(missing)` with
  `sorted(REQUIRED_FORMATS)` left the suite green while every filed issue claimed both formats were
  missing. `publish.yml` uploads the wheel and the npm package in separate steps, so half-published
  is an ordinary outcome, and the body would have misstated what was broken.
* **Criterion 10 was half-implemented, and the divergence list did not say so.** This script's
  exact-match was pinned; `publish.yml`'s `$2 == t` was pinned nowhere in either gate file.
* **The non-collision test re-supplied the binding it claimed to verify.** It extracted the title
  template from `publish.yml` but hardcoded the `${TAG}` -> `v<version>` step — the fragile half.
  Changing `release-outcome` to `TAG="${GITHUB_REF_NAME#v}"`, which is how three other jobs in that
  same file already spell it, breaks the cross-link, and the test stayed green. `test_release_notice_gate.py`
  caught it *incidentally*, because its fixtures happen to use a `v`-prefixed tag. So the sibling
  suite was protecting the cross-link and the test claiming the credit was not — the reverse of what
  this phase originally recorded, now corrected in the plan.
* **`reopen` then `comment` is not atomic, and the order was the harmful one.** A successful reopen
  followed by a failed comment leaves the issue OPEN and uncommented — after which every run matches
  the "already reported" row, so the "the drift is back" record is never written by any run, ever,
  and nothing retries because nothing can tell that state from a normal open report. Reversed:
  commenting on a closed issue is legal, so a failed reopen leaves CLOSED-and-unlabelled and the
  next run retries the pair. Worst case becomes a duplicate comment instead of permanent silence.
* **Two assumptions the phase never stated, both closed.** A comma is legal inside a GitHub label
  NAME, and the projection joined and split on `,` — so one label spelled
  `wontfix,deliberately-unpublished` split into two, the second matching the suppression label
  exactly, silencing a real drift via an issue nobody labelled as suppressed. Splitting only ever
  ADDS entries, so that failure direction is always toward silence. Now U+001F, in the `--jq` and
  the stub alike. Separately, the clean path's advisory read is new in this phase, and it had begun
  turning runs that PROVED the registry healthy red whenever GitHub was down; it is now best-effort
  (a `::warning::`, exit 0) with a floor test keeping the drift path at exit 2. Red on this workflow
  has to keep meaning "something to look at about the registry", or it gets muted — which is the
  failure the whole check exists to prevent.

* **Next:** Phase 7 — the watcher's own heartbeat, which adds `actions: read` in the commit that
  reads the Actions API.

### Phase 7 — the watcher's own heartbeat · **DONE**

A scheduled check can stop existing without anyone noticing, which is the failure it was built to
catch, one level up. Three layers, honestly ranked, and the third is a residual rather than a fix:
PR-time structural guards (complete for what they cover — deletion or detuning cannot land quietly);
a runtime staleness warning (partial — it catches the resumed-after-a-gap case, which is the
observable one); and permanent cron silence, which is undetectable from inside the thing that went
silent and needs an out-of-repo watcher this plan is scoped away from.

**`actions: read` arrived in the commit that earned it.** Phase 6's belt made that automatic rather
than disciplined: the guard demands a declared scope be justified by an argv in the script, so the
scope could not land before the call, and the assertion Phase 6 left saying "not declared yet" named
itself as the line to delete. It was deleted here, and replaced by its opposite.

**The arm cannot vote.** Every failure path is a `::warning::` and a return: a 403 from a missing
scope, an unreachable API, an unparseable timestamp, a cron it cannot read. The test that matters
runs the same scenario twice, differing only in run history, and compares the two exit codes to each
other rather than to a constant — a heartbeat that can turn a healthy registry red is worse than no
heartbeat, because it makes the check's own red untrustworthy.

* ⚠ **Two guards had to be repaired before this phase could add to them.**
  `test_the_job_is_bounded_and_cannot_be_told_to_ignore_itself` asserted
  `"continue-on-error" not in WORKFLOW.read_text()` — a substring over the raw file, comments
  included. Phase 7's required header section explains that `continue-on-error` is deliberately
  absent, which trips that search, so the guard would have forced its own documentation to be
  deleted to stay green. **This is Phase 6's prose-vs-structure defect running backwards**: there
  prose could satisfy a guard, here prose could break one. Same answer both times — read structure,
  not text. It is now asserted per holder over the parsed YAML.
* ⚠ **The threshold derivation was not falsifiable as first written, and I nearly shipped it.**
  `cron_period_minutes(spec = CRON)` binds the constant at def time, so the constant cannot be moved
  by a test — and `threshold == period x MULTIPLIER` is satisfied by a **hardcoded 360** for as long
  as the shipped cron happens to be two-hourly, which is exactly the mistuning being guarded
  against. The mutation `threshold_hardcoded` would have survived. `CRON` is now read at call time
  and the test moves the cron to `*/12` and requires the threshold to follow it.
* **One cron parser, not two.** Phase 5 had grown one inside the test file for the warn-band guard;
  this phase needs the same number at runtime. Two readings of one string in two files are free to
  disagree, and the disagreement surfaces as a staleness warning that fires always or never — muted
  either way. The richer version moved into the script and the test aliases it, so Phase 5's
  parametrised cases now drive production code.
* **The plan said "on each run"; taken literally that breaks Phase 6.** A heartbeat inside the grace
  window is a GitHub call inside the grace window, and the invariant is that neither tier reaches
  GitHub at all — not even a read. It is gated on the verdict, and a new test re-asserts the grace
  invariant against the call that could newly break it.
* **`gh api` has no `--repo`,** so it names the repository in its path and `_gh` grew a flag rather
  than a sibling — one timeout, one failure translation, one argv shape, and every invocation still
  visible to the permissions guard. `gh_writes` recognises that one call explicitly instead of
  treating the whole `api` subcommand as read-only: `gh api` can POST, and exempting a subcommand
  would mean a write smuggled through it counted as no write on the assertion built to catch writes.
* **Counts:** `scripts/test_registry_drift_gate.py` 191 -> 201 · `scripts` 426 · python 1257
  passed / 21 skipped. ruff clean; contract gate still exit 6 on the recorded local lag.
* **Proof, as it actually went: 11 mutations run, 11 caught — and then a fresh-Opus gate found FOUR
  SURVIVORS, plus a regression the battery never probed.** Corrected here rather than overwritten: a
  falsified "no survivors" line is worse than no line, because it is the sentence that stops the next
  reader looking.
* **The four survivors.** `threshold_hardcoded` applied to the ARM instead of the helper; a `gh api`
  write smuggled past the flag denylist as `-F`; `repo_flag` flipped to true, invisible because the
  stub tolerated a flag real `gh` rejects; and `now` passed as `None`, because the parameter was
  never read. **The regression:** `issue_repo()` evaluated at the heartbeat's call site, outside
  every handler — turning a clean run with a bad reporting target from exit 0 with a warning into
  exit 2 with a traceback, undoing Phase 6's clean-path softening eleven lines after it was applied.
* **Why `threshold_hardcoded` looked caught when it was not: one name, two mutations.** The one that
  fell hardcodes the helper's RETURN, and the derivation test sees it. The one that survived
  hardcodes the arm's LOCAL, and nothing looked there — 120 × 3 equals 360 for the shipped cron, so
  the literal and the derivation agree on every value the suite ever evaluated. A guard placed where
  a value is DEFINED says nothing about where it is USED. That is a fifth distinct shape of
  unfalsifiable-green, and the first one this workstream shipped into a phase it had already called
  proved.
* **What did hold:** `actions_scope_dropped` reddens both
  `test_the_declared_permissions_are_exactly_what_the_job_uses` and
  `test_the_actions_needle_matches_the_call_that_earned_the_scope`, so the scope is coupled to the
  call from both ends. `heartbeat_votes_on_the_exit_code` kills 6, `event_schedule_dropped` 12.

#### Phase 7 verification round — eight gaps, and a fix set two independent passes agreed on

The gate returned GAPS (8: two HIGH, three MEDIUM, three LOW). Because the fix set had real design
content, it went through **two independent Opus design passes** rather than one, reconciled against
each other. They converged without conferring on the two calls that mattered — `status=completed`,
and the coupling that makes the query fix and the `now` fix inseparable — which is why neither
needed escalating further.

* **G1 · the arm could vote after all.** `issue_repo()` moved inside the arm's own `try`. The old
  code carried a comment asserting "`code` is deliberately not reassigned anywhere below this line",
  which is true and which guards the wrong thing: the arm changed the exit code by RAISING, not by
  assigning. The protection was written against the shape the violation was imagined to take.
* **G7 · and it could raise in ways nobody had enumerated.** A wrapper now owns the guarantee with a
  blanket `except Exception`. Deliberately NOT inside the body, where it would swallow the four named
  diagnostics, and deliberately NOT around the reporting `try`, which returns 2 — that placement
  would convert a crash into a VERDICT, inverting the invariant rather than restoring it.
* **G5 · the query asked the wrong question.** `status=completed`, never `status=success`. Asserted
  against literals, because building the expectation from the script's own constant would only ask
  the constant to agree with itself.
* **G6 · silence replaces the pairwise gap.** It reports the same number one cron period earlier,
  needs one stamp instead of two, and sees the case the gap provably cannot — a schedule that stopped
  and never resumed. Shipping it WITHOUT G5 would have been worse than the status quo: it would warn
  on every run for the whole duration of a live drift.
* **G3/G4 · a denylist is not a classification.** The read-only assertion took the short form of one
  flag pair and the long form of the other; five of seven real write spellings walked past it. Now an
  exact-argv allowlist, with a control test pinning all six. The `gh` stub also learned to reject
  `--repo` on `api` the way the real tool does, which is what made `repo_flag` observable at all.
* **G8 · the doc drift this file exists to catch, in the file that catches it.** A test asserting
  `actions: read` IS declared still carried a name and docstring saying it is not declared yet.
* **Fixture landmine caught before it bit:** `--now` defaulted ten days after every heartbeat
  history, so measuring silence would have made every fixture warn — including the ones whose whole
  job is to assert silence. Anchored to the same value, so naming it shifted nothing.
* **Proof: 12 mutations, 12 caught, no survivors.** Both directions of the hardcoded threshold (360
  and 2160), so no single constant satisfies the rows. Note G1's mutation is killed by the assertion
  on WHICH diagnostic is printed, not by the return code — the G7 wrapper masks the exit-code symptom
  by design, so the narrow assertion is what carries the proof.
* **Counts:** drift gate 201 → **219**; scripts suite 426 → **444**. ⚠ The Phase 7 commit message
  and an earlier draft of this line both said 218. That was measured before Phase 9's own test split
  was applied and never re-measured — 426 + 18 = 444 and 201 + 18 = 219 reconcile, 218 does not. The
  whole-feature gate caught it. Left visible rather than quietly corrected, because it is the same
  class of error as the falsified mutation count two sections above, and small wrong numbers are how
  the big ones acquire credibility.

### Whole-feature verification — 7 findings, and one of them was in my own fix

A fresh-Opus gate reviewed the feature end to end rather than phase by phase: **43 of 48 mutations
caught, 0 broken anchors**, and it correctly declined to count two `<`/`<=` boundary survivors as
findings, since the boundary tests deliberately probe 89/91 and 359/361. Verdict GAPS (7), none
blocking a first scheduled run.

* **F1 (the serious one) · the `--jq` projection had never once executed, and the separator existed
  in THREE independent copies.** The script wrote it twice and the stub restated it a third time, so
  `join(",")` in the projection passed all 219 tests — while in production a label like
  `area:ci,urgent` split into two, one of them exactly equal to the suppression label, and a real
  drift went silently suppressed and was never reported again. Now ONE `LABEL_SEP`, with the jq
  spelling DERIVED from it (JSON has no backslash-x escape, so the `\u001f` form is computed, not
  retyped), an argv-exact pin for `gh issue list` — `--state all` was pinned, its neighbours were
  not — and a test that runs REAL jq over the argv the script actually sent. Same shape as Phase 7's
  G3: an instrument more permissive than the tool it stands in for.
* **F2 · `staleness_threshold_minutes()`'s docstring still described the pre-Phase-7 measurement,**
  both halves of it, on the function that produces the number. Every other prose surface had been
  updated; this one sat six lines above the comparison it misdescribed.
* **F3 · no interpreter floor, and the documented invocation provably failed.** Both README and
  CLAUDE.md said `python3 scripts/check_registry_drift.py`; on a stock 3.9 that returned "cannot
  parse commit date" — an instrument fault wearing the costume of a malformed repository. Guarded in
  `main` with exit 2, following the model this script already cites.
* **F4 · the multiplier's VALUE was unpinned.** The three derivation rows constrained it only to
  (0.694, 3.47), so 1 and 2 both passed — and at 1 the arm warns whenever a single cron period
  slips, which the workflow's own comment says GitHub does routinely.
* **F5 · the canary roster reached the same URL interpolation with no validation** — and this is the
  one worth reading twice. I added the production guard and a test for it, and **the mutation
  battery reported the test as a SURVIVOR**: with the guard deleted, execution falls through to
  `fetch_registry`, which raises `InfraError` of its own and quotes the version, so
  `pytest.raises(InfraError)` plus a substring check passed either way. My own guard was
  unfalsifiable, in a session spent hunting exactly that. Now it pins the specific refusal AND
  asserts the request path is never reached, and it is red against its own removal.
* **F6/F7 · the exit-0 contract omitted the suppression path in two of three places; only
  `FileNotFoundError` was caught** at the `git`/`curl`/`gh` call sites, so any other `OSError` —
  EAGAIN under fork pressure — escaped as a traceback. That is the mechanism behind the one
  unreproduced flake the gate observed and honestly reported as unconfirmed.
* **Two corrections to the review, both verified before acting.** Its suggested row for F4,
  `("17 */2 * * *", 400, False)`, is arithmetically wrong: at the shipped multiplier the threshold
  is 360, so 400 warns and that row would be red against correct code. 300 is the value that forces
  the multiplier above 2.5 and excludes both 1 and 2. And its claim that a plan line cites a
  3.11 assertion in `scripts/test_ci_gate.py` was right that the claim is false — that file asserts
  only that a `setup-python` step exists, and mentions no version anywhere.
* **Documentation drift, all repaired:** a `Status: TODO` on a phase that had shipped; a permissions
  list two-thirds complete since Phase 7; a suppression row promising a NOTE where the code prints a
  warning; the reopen/comment order backwards in a table that records the divergence fixing it;
  pre-round-2 cron residue calling a two-hourly schedule six-hourly; the superseded canary roster in
  two places; and — two lines above the step that runs the check that closed it — a `ci.yml` comment
  still saying a never-dispatched release "fails as silently as before".
* **Proof: 7 mutations, 7 caught** (F5 only after its guard was repaired; recorded as it happened).
* **Counts:** drift gate 219 → **225**; scripts suite 444 → **450**; python **1257 / 21** unchanged;
  contract gate still exit 6.
* **Next:** Phase 9 — documentation closure, then the finalization pass.

### Phase 9 — documentation closure · **DONE**

The last phase in the execution order (Phase 8 was dropped as scope creep and is filed separately).
Six files, and the interesting part is what had to change between drafting and applying.

* **`publish.yml`'s blind-spot NOTE now says the gap is covered.** It used to end "it is
  deliberately NOT solved here — see zer07labs/seam-sdk#100", which was true when written and is
  the exact shape of comment that quietly outlives its subject. Rewritten LINE-COUNT-NEUTRAL (3
  insertions, 3 deletions, no net change) so the edit cannot shift any line number cited elsewhere
  in this repo — `publish.yml` is one of the most-cited files here, and a one-line insertion would
  have invalidated citations in three documents for a prose fix.
* **`README.md`** gains the consumer-facing paragraph: what the check asks, that exit 2 is
  infrastructure and never a verdict, the two-tier grace, how to run it read-only, and how to record
  a deliberately-unpublished version. **`CLAUDE.md`** gains one Commands bullet. **`plans/README.md`**
  gains its row.
* **`DECISIONS.md`** takes the calls a later reader would otherwise re-litigate. Labelled a DESIGN
  record explicitly, because that file describes itself as the record of `/reconcile` passes and the
  assumption reconciliation for this plan is still to come as its own entry. One entry CORRECTS the
  reasoning rather than restating it: the original argument for a suppression label over a curated
  file was "a curated file goes stale", which is wrong — a closed labelled issue goes stale
  identically. The real grounds are locality and two-act deliberateness, and because the staleness is
  symmetric, the per-run warning is not optional; it is what pays for the choice.
* **`ASSUMPTIONS.md`** takes the two query-shape entries, both UNCONFIRMED. They are not equally
  weighted, and the entries say so: the first can only produce a false exit 2 (caught by the canary),
  while the second — that Cloudsmith ERRORS on an unrecognised `version:` qualifier rather than
  ignoring it — is the one that could produce a false exit **1**, which is the direction this check
  must never fail in.
* **Divergence: the drafts were stale by the time they were applied.** They were written before the
  Phase 7 verification round, so the `plans/README.md` row still claimed the review found one moved
  defect, and the `DECISIONS.md` entry omitted the three heartbeat calls a reader is most likely to
  question — `status=completed` over `status=success`, silence over a pairwise gap, and why the
  blanket catch sits in a wrapper rather than in the arm or around the reporting `try`. Both
  refreshed before applying. Documentation drafted ahead of a verification gate has to be re-read
  after it, not just applied.
* **Divergence: `publish.yml`'s own guard rejected the rewrite three times, correctly each time.**
  `test_the_blind_spot_comment_points_at_a_real_issue` requires the tracking citation to sit on the
  SAME LINE as the promise "NOT solved here" — not in the block, not in the paragraph, not in the
  sentence. Attempt one used a bare `#100` and was rejected because a bare hash is also a colour hex
  and a markdown heading. Attempt two dropped the promise phrase, and the guard said restore it or
  retire the guard deliberately — it will not silently stop checking. Attempt three put the citation
  one line below the promise. The guard's docstring explains the narrowness: three earlier drafts of
  it were each defeated by a decoy placed just inside a more generous boundary, and the last one
  turned on whether a prose line happened to end in a full stop. Recorded because the constraint is
  invisible from the comment itself, and the next person to reword that paragraph will meet it too.
* **Gates:** python **1257 passed / 21 skipped** · scripts **444 passed** · drift gate **218
  passed** · ruff clean · contract gate **exit 6**, naming exactly the seven recorded
  `ContextBinding` lag fields.
* **Next:** the finalization pass — whole-feature verify, then the three issues this run owes.

### Reconcile — 7 assumptions settled, and two of my own claims overturned

All seven `ASSUMPTIONS.md` entries tagged to this plan are closed. None was a one-way door — each is
reversible in a commit and every blast radius is bounded by exit 2 — so all seven were Opus's to
decide *and* settle, per the ladder. Four independent Opus analyses ran in parallel, one per cluster.
The durable record with per-entry reasoning is in `DECISIONS.md`; only what changed in the tree is
repeated here.

**One assumption stopped being an assumption.** `fetch_registry` gained a server-side positive
control (`scripts/check_registry_drift.py:637`): a response carrying `seam-sdk` rows but **none** at
the version asked for now raises `InfraError` naming the versions that came back. The entry it closes
claimed a mechanism that is unreachable — `registry_formats`
(`scripts/check_registry_drift.py:499`) re-filters client-side, so wrong-version rows are inert and
cannot make a published target look absent. The real hole was narrower and worse: the truncation
guard at `scripts/check_registry_drift.py:614` tests `len(rows) == PAGE_SIZE`, an **equality**, so a
server-side page cap *below* 50 leaves it permanently silent while a canary inside the window
certifies the instrument and the target outside it exits 1 for a published version. The new control
is blind to page size, sort order and row count. It cost zero extra requests.

**The canary roster changed** to `("0.7.71", "0.7.50", "0.7.65", "0.7.75")`
(`scripts/check_registry_drift.py:185`). 0.7.71 is first because it is the only version in this
repo's history observed through the canary's *own* endpoint, query shape and credential — a
`yank.yml` dry run printed both required formats for it and deleted nothing, which is
`assert_live_instrument_healthy` passing for real. Every other candidate rests on a different surface
from the list API the canary queries. Ordering is free and load-bearing: the loop returns on the
first healthy candidate. The constant's comment also lost a false rationale — it justified the age
spread as a hedge against a **retention** sweep, and no retention sweep has ever run here. The real
yank predicate is "named in an advisory as unconditionally broken": 27 runs deleted only 0.7.7 and
0.7.13–0.7.19, and the *older* 0.7.39–0.7.43 band was deliberately spared (`CHANGELOG.md:3336`).

**Two claims of my own were overturned, and are corrected in place rather than dropped.** I had
recorded that the `yank.yml` runs could not settle whether the `version:` qualifier is actually
applied, because yank re-filters client-side so an EMPTY result is consistent with both readings.
That holds for the empty results — but the **non-empty** ones discriminate, which I missed. A query
for 0.7.71 returned rows at 0.7.71; two minutes later, queries for 0.7.13 and 0.7.19 each returned
rows at their own version. With ~200 rows and `page_size=50`, an ignored qualifier would have handed
every run the same fixed window, and no window holds both ends. Verified from the run logs directly.
The second correction is the one above: that entry's stated blast radius was wrong in the safe
direction.

**A guard was nearly laundered by the new one.** Adding the positive control made
`test_a_canary_answered_at_the_wrong_version_is_not_a_working_instrument` fail — the new guard fires
first with a sharper diagnosis, since a canary answering at some other version *is* the qualifier not
being applied, and the old assertion blamed the roster instead. Moving that assertion was correct, but
it would have silently un-pinned the thing the test actually existed to protect: with the control
firing first, `registry_formats`' version clause could be deleted and that test would still pass. It
had no other coverage. `test_registry_formats_keeps_only_rows_at_that_version` now pins all three
clauses directly, where no earlier guard can stand in front of them, and
`test_every_canary_empty_is_still_the_rosters_own_refusal` keeps the loop's own refusal branch
reachable. This is the seventh shape of the unfalsifiable-green defect this workstream has found, and
the first where *my own fix* was what would have caused it.

**Provisioned, not just decided:** the `deliberately-unpublished` label did not exist —
`gh label list` returned only GitHub's nine defaults. The code needs no change and is built for the
absence (nothing filters by label server-side, `--label` is never passed to `gh`, and an absent label
makes suppression unreachable so the reporter can only fail toward speaking), but *applying* a label
needs triage while *creating* one needs write, so a triage-level collaborator could not have followed
the issue's own instructions. Created with a description naming its reader.

**Found outside the seven, and larger than any of them:** `release-outcome` — the merged first half
of #100 — has never been able to file an issue. It has no `actions/checkout` step and its `gh` calls
pass no `-R`, so `gh` cannot resolve the repository and the job dies with `fatal: not a git
repository`. It was only ever observed on the success path, where it exits before touching `gh`. Six
consecutive failed releases reported nothing. Filed as #112 rather than fixed here, to keep the PR's
scope honest.

**The first scheduled run will exit 1, and that is correct.** In-tree is **0.9.0** (0.7.77 when this
was written — the gap widened while the outage ran); the newest version that actually published is
0.7.75, because every tag from v0.7.76 through v0.9.0 failed at `ci-green` with all three publishing
jobs skipped. The check will file a drift issue on its first run, far past the hard grace window.
That is a true positive — precisely the blind spot #100 describes, invisible until now because the
event-based half could not report it. The CI outage behind it is fixed (#117); the unpublished tags
are not, and closing that gap is a release action rather than part of this PR.

* **Counts:** drift gate 225 → **231**; scripts 450 → **456**; python 1257 → **1273 / 21
  skipped** — the jump is citation parameters generated by this section and the `DECISIONS.md`
  entry, not new behaviour tests.
* **Gates:** contract gate **exit 6**, naming exactly the seven recorded `ContextBinding` lag fields.
* **Next:** `/ship` — three PRs, then remove `.drive.lock`.

# PROGRESS — `plans/revoke-tenant.md`

Checkpoint trail and repo map for wiring `SeamAdmin.RevokeTenant` into the Python and TypeScript
clients. 4 phases, all TODO as of this entry (plan just written and reviewed — `/implement` has not
started). `/implement` appends a block per phase below this header as it runs.

**Plan:** [`plans/revoke-tenant.md`](plans/revoke-tenant.md) — 4 phases: Python client/tests → TS
client/tests → contract manifests + a `DECISIONS.md` entry for an unrelated deferred field → docs +
tracking issues + finalization.

**PR strategy — recommend 1 PR.** All four phases are one coherent story (see the plan's Open
Questions #2); `/implement` decides for real.

**Repo map** (what this plan touches, one line each):
- `contract/rpc-manifest.txt`, `contract/field-manifest.txt` — the two-directional contract-surface
  declarations `check-contract.sh` diffs against the generated stubs.
- `python/seam_sdk/admin.py` — `SeamAdminClient`; all `SeamAdmin.*` RPCs are hand-wired here,
  sync-only, grouped into `# ──`-delimited sections.
- `python/seam_sdk/errors.py` — typed exception hierarchy + `_MappedStub`, auto-converts every
  `SeamAdminClient` RPC's `grpc.RpcError` to its typed subclass.
- `python/tests/test_admin.py` — `RecordingAdmin` fake servicer + unit tests for every
  `SeamAdminClient` method's wire shape.
- `python/tests/test_lifecycle_and_timeouts.py` — `ADMIN_CALLS` table + generic timeout
  introspection tests.
- `ts/src/admin.ts` — TypeScript mirror of `admin.py`; `errorMappingInterceptor` installed once in
  `SeamAdminClient.connect`.
- `ts/src/errors.ts` — TS typed error hierarchy + `errorMappingInterceptor`/`toSeamError`.
- `ts/tests/unit_plumbing.test.ts` — `fakeTransport` + `ADMIN_CALLS` deadline table + per-verb
  wire-shape assertions.
- `scripts/check-contract.sh` — the contract-freshness gate; `--write-manifest` is an escape hatch
  this plan deliberately does not use.
- `python/tests/test_field_manifest_gate.py` — currently has one failing test
  (`test_an_exact_match_of_the_known_lag_downgrades_to_a_note_naming_the_lag_file`) from the two
  manifest gaps this plan closes.
- `CHANGELOG.md` — `## Unreleased`, one `### <Type> — <title> (#issue)` header per change.
- `README.md` lines ~455-459 — governance-RPC list + party/grant symmetry sentence.
- `DECISIONS.md:2244-2284` — `GetEscalationDelivery`'s entry is the template for the new
  `VerifyAnchorRequest.tenant` entry.
- `go/crypto/`, `java/.../SeamCrypto.java`, `kotlin/.../SeamCrypto.kt` — confirmed OUT of scope,
  crypto + conformance only.

**Baseline at plan time:** `python/.venv/bin/pytest -q` → `1 failed, 1324 passed, 22 skipped`
(the one failure is the `test_field_manifest_gate.py` test above). `npm test` (ts/) → 182 pass / 10
skip, green. `STREAM=1 EVENTS=1 ./scripts/check-contract.sh` → exit 5 (`SeamAdmin/RevokeTenant`
missing). `ci.yml` last green on `main`: 2026-10-03 (`f23a9e1`), before the 2026-10-04 BSR push that
introduced the gap.

**PR strategy (decided at /implement start):** 1 PR, covering all 4 phases. Why: they're one
coherent story (wire the RPC that was asked for, close the contract gap it depends on, record the
one unrelated decision found along the way) — matching PR #154's own precedent of bundling related
small changes rather than fragmenting review. Confirmed at /plan time (Open Questions #2),
re-confirmed here.

**Risk tiers:** Phase 1 complex, Phase 2 complex, Phase 3 complex, Phase 4 simple. Every phase gets
a solo verify gate — no batching, since no two adjacent phases are both tagged simple.

## Phase 1 — Python: `SeamAdminClient.revoke_tenant` — DONE (2026-10-04)

- **Verdict:** PASS, 1 round, Opus verifier (solo gate, Risk: complex).
- **Files touched:** `python/seam_sdk/admin.py` (+13), `python/tests/test_admin.py` (+12),
  `python/tests/test_lifecycle_and_timeouts.py` (+1).
- **Tests:** `pytest -q tests/test_admin.py tests/test_lifecycle_and_timeouts.py` → 38 passed, 4
  skipped. Full suite → 1 failed (pre-existing, confirmed byte-identical on pristine `main` by the
  verifier via a detached worktree), 1327 passed, 22 skipped. `ruff check`/`ruff format --check`
  clean.
- **Gap closed mid-phase (before verify):** the full-suite run surfaced 2 unrelated new failures in
  `test_compatibility_citations_resolve.py`, caused by this file's own `/implement`-start header
  append putting the filename and the line range in two separate backtick spans instead of one
  `path:line` token — fixed to `` `DECISIONS.md:2244-2284` ``; suite back to the expected 1
  pre-existing failure.
- **Correction carried into the plan:** pristine-`main` baseline was `1324 passed`, actually
  `1325 passed` — fixed in `plans/revoke-tenant.md`'s Context and Phase 3 acceptance criteria.
- **Assumptions logged this phase:** none — no ambiguity arose.
- **Next:** Phase 2 (TypeScript `revokeTenant`).

## Phase 2 — TypeScript: `SeamAdminClient.revokeTenant` — DONE (2026-10-04)

- **Verdict:** PASS, 1 round, Opus verifier (solo gate, Risk: complex).
- **Files touched:** `ts/src/admin.ts` (+10), `ts/tests/unit_plumbing.test.ts` (+7/-1 — table
  entry, test rename, wire-shape assertion).
- **Tests:** `npm run typecheck` clean, `npm run build` clean, `npm test` → `tests 192, pass 182,
  fail 0, skipped 10` (unchanged pass count — `revokeTenant` rides the existing generic
  `ADMIN_CALLS`/wire-shape tests rather than adding a standalone one). No lint script exists in
  `ts/package.json` — typecheck+build+test is the complete local gate.
- **Verifier went beyond reading:** mutation-tested both new assertions (stripped `call(opts)`,
  swapped `subjectAid` value) to confirm they're load-bearing, not vacuous; restored the tree and
  re-ran all three gates clean afterward.
- **Diff scope confirmed TS-only:** `git diff main...HEAD --stat` shows Phase 1's commit alone;
  the uncommitted Phase 2 diff touches only the two files above.
- **Assumptions logged this phase:** none — no ambiguity arose.
- **Next:** Phase 3 (contract manifests + `VerifyAnchorRequest.tenant` `DECISIONS.md` entry).

## Phase 3 — Contract manifests, and the `VerifyAnchorRequest.tenant` decision — DONE (2026-10-04)

- **Verdict:** PASS, 1 round, Opus verifier (solo gate, Risk: complex) — 5 non-blocking gaps found
  and closed before this checkpoint (see below).
- **Files touched:** `contract/rpc-manifest.txt` (+1, `SeamAdmin/RevokeTenant`),
  `contract/field-manifest.txt` (+2, `RevokeTenantRequest/subject_aid` +
  `VerifyAnchorRequest/tenant`), `DECISIONS.md` (new entry).
- **Causality independently proved by the verifier**, not just claimed: reverting the three manifest
  lines and re-running reproduced the exact Baseline failure (`check-contract.sh` → exit 5,
  `test_field_manifest_gate.py` → 1 failed) — confirming these three lines are precisely what
  resolves it, not a coincidental pass.
- **Gate:** `STREAM=1 EVENTS=1 ./scripts/check-contract.sh` → exit 0 (both languages, all 45 RPCs /
  249 fields / 15 enum values / 95 event fields present).
- **Tests:** full Python suite → `1329 passed, 22 skipped, 0 failed` (was `1 failed, 1327 passed`
  before this phase — the pre-existing `test_field_manifest_gate.py` failure is now resolved).
  `ruff check`/`ruff format --check` clean. TS unaffected, still `182 pass / 0 fail / 10 skip`.
- **DECISIONS.md entry added:** `VerifyAnchorRequest.tenant` lands on the contract; the SDK does
  not carry it yet — deferred because the write side (`RegisterPartyRequest.tenant`) doesn't exist
  upstream, confirmed by reading the generated stubs directly (only `party_id`/`pubkey` present).
  Tracking issue: [zer07labs/seam-sdk#172](https://github.com/zer07labs/seam-sdk/issues/172), citing
  `seam-runtime#903`.
- **Gaps closed from verify round (all non-blocking, closed before commit):**
  1. Plan's literal citation text (a generated-stub path with a line-number suffix) would have put
     a line-numbered
     anchor into a generated file inside `DECISIONS.md`, tripping
     `test_no_document_line_anchors_into_a_generated_tree` — cited by symbol name instead; plan
     annotated with this divergence.
  2. Re-open trigger reworded: leads with the automatic, CI-enforced observable trigger
     (`check-contract.sh` refusing on `+ RegisterPartyRequest/tenant`) rather than relying on a
     human watching `seam-runtime#903`, and clarifies "#903 Phase 3" is the generated proto
     comment's own label — `seam-runtime#903`'s own body does not describe a party-registration
     phase, so a reader following the issue alone would find nothing to watch for.
  3. This `PROGRESS.md` entry and the plan's `Status: DONE` flip (you're reading both).
  4. Entry placement breaks `DECISIONS.md`'s file-tail chronological order (inserted between two
     2026-09-30 entries rather than at EOF) — left as-is: harmless, nothing enforces ordering, and
     every existing `DECISIONS.md:NNNN` citation elsewhere in the repo targets lines below the
     insertion point, so nothing went stale.
- **Assumptions logged this phase:** none — the `VerifyAnchorRequest.tenant` call is a decision
  (recorded in `DECISIONS.md`), not an assumption; no ambiguity needed `ASSUMPTIONS.md`.
- **Next:** Phase 4 (CHANGELOG.md, README.md, a `seam-runtime#951`-citing tracking issue, whole-plan
  finalization).

## Phase 4 — Docs, a tracking issue, and finalization — DONE (2026-10-04)

- **Verdict:** PASS, 1 round, Opus verifier (solo gate, Risk: simple — last phase, no neighbor to
  batch with). This verify round doubled as the whole-plan finalization check per `/implement`'s
  §4 (Phase 4's own "Approach" already was the finalization gate for all four phases together).
- **Files touched:** `CHANGELOG.md` (+11, new Unreleased entry), `README.md` (+7/-3, governance-RPC
  list + symmetry sentence), `COMPATIBILITY.md` (+1/-1), `DECISIONS.md` (+1/-1).
- **Tracking issue:** [zer07labs/seam-sdk#173](https://github.com/zer07labs/seam-sdk/issues/173),
  citing `seam-runtime#951` for the semantics and `seam-sdk#172` for the unrelated Phase 3 deferral.
  Not cited in-repo — plan's acceptance criteria only required it exist and be linked from the PR,
  confirmed by the verifier re-reading the criteria; it's linked at `/ship` time.
- **Gates, all re-run clean:** Python `1329 passed, 22 skipped, 0 failed`; `ruff check`/`ruff format
  --check` clean; TS `tests 192, pass 182, fail 0, skipped 10`; `STREAM=1 EVENTS=1
  ./scripts/check-contract.sh` → exit 0.
- **Divergence from plan (both required by the suite, not scope creep):** (1) CHANGELOG header
  cites `seam-sdk #173, seam-runtime #951` — both issues, not just the runtime one the plan's
  literal text showed, matching every sibling header's local-issue-citing convention. (2)
  `COMPATIBILITY.md`/`DECISIONS.md` each had one pre-existing `CHANGELOG.md:NNN` citation
  repointed (`1022-1039` → `1033-1050`) because the new 11-line CHANGELOG entry pushed it stale —
  proven required, not cosmetic, by reverting it and watching 4 citation-anchor tests go red.
  Both annotated inline in `plans/revoke-tenant.md`'s Phase 4 section.
- **Whole-feature finalization, independently re-derived by the verifier, not taken on trust:**
  end-to-end callability proven via the actual Phase 1/2 unit tests against fake servicers/transport;
  field-name agreement across the Phase 1→3 seam (`subject_aid`/`subjectAid`) confirmed exact;
  `ASSUMPTIONS.md` diff against the merge-base is empty — every phase's "no assumptions" claim
  holds; cumulative scope is exactly 13 files across 4 commits, zero touching `go/`, `java/`,
  `kotlin/`, or `verify/`.
- **Pre-existing, out-of-scope repo-health items surfaced, not caused by this feature:** **6**
  `CHANGELOG.md:NNN` citations repo-wide (`scripts/check_registry_drift.py:168-169`,
  `ASSUMPTIONS.md:1055,1059`, `DECISIONS.md:2035`, `PROGRESS.md:3981`) were already stale on
  `main` before this plan — corrected count from this checkpoint's first two drafts, which named
  2 of 6 and then 5 of 6; the `/ship` re-verify round's repo-wide sweep found the last one, a
  direct sibling of `DECISIONS.md:2035` (same "0.7.39–0.7.43 spared" claim, same staleness). All
  left alone per the repo's own documented discipline (`PROGRESS.md:104`: repointing a stale
  citation by the shift delta moves a broken pointer to a differently-broken place while looking
  like maintenance). Worth a separate follow-up issue, outside this plan's scope.
- **A second, more consequential finding from the `/ship` verify round: the BSR contract moved
  under this plan while it was in flight.** Three same-day pushes to `buf.build/zer07labs/seam`
  on 2026-10-04 (confirmed via `buf registry module commit list`) refined `RevokeTenant`'s own
  proto comment after Phases 1-2's docstrings were written: NOT_FOUND now requires **no
  enrollment row AND no live `enroll:` chain entry** (not just "no row"), and a **chain-only**
  enrollment (chain entry, no row) is revoked rather than refused. No existing gate catches this
  — `check-contract.sh` compares RPC/field names, not doc comments. Found and fixed in this same
  commit: `python/seam_sdk/admin.py`, `ts/src/admin.ts`, `CHANGELOG.md`'s entry, and the plan's
  own blockquote of the proto comment (`plans/revoke-tenant.md`) all re-synced to the current
  contract text, re-fetched via `make generate` and verified against the live generated stubs.
  The CHANGELOG wording change added 2 more lines, requiring a second repoint of the same two
  `COMPATIBILITY.md`/`DECISIONS.md` "No yank" citations (`1033-1050` → `1035-1052`).
- **Assumptions logged this phase:** none.
- **Plan status:** all 4 phases DONE. Whole-plan finalization complete. `ASSUMPTIONS.md` has zero
  entries for this plan — `/reconcile` is not needed before `/ship`.
- **Next:** `/ship` — push `feat/revoke-tenant`, open one PR covering all 4 phases (linking
  seam-sdk#172 and seam-sdk#173), watch CI, merge on green.

## `/ship` — `feat/revoke-tenant`

- **Ship-gate verify (fresh Opus, over the cumulative 4-phase diff):** GAPS round 1 (one
  substantive: shipped docstrings/CHANGELOG had drifted from the BSR contract's current proto
  comment for `RevokeTenant` — three same-day BSR pushes on 2026-10-04 refined its NOT_FOUND/
  chain-only-enrollment semantics after Phases 1-2 were written; plus two minor bookkeeping
  items). Fixed in commit `9cdc09a`. Re-verify round 2: GAPS (one remaining off-by-one citation
  count). Fixed in commit `55ee694`. No re-verify dispatched for that trivial fix — one-line
  bookkeeping accuracy with no code/doc-surface change, confirmed by a clean full-suite re-run
  (1334 passed, 22 skipped, 0 failed) instead.
- pushed `feat/revoke-tenant` `55ee694`
- PR #174 opened: https://github.com/zer07labs/seam-sdk/pull/174
- **CI red, confirmed unrelated to this diff.** `spec pin` and `integration (live seam-grpc
  round-trip)` both fail on code/files this branch never touched, tracing to same-day
  (2026-10-04) upstream seam-runtime/BSR drift — the same window `/ship`'s own verify gate
  caught for `RevokeTenant`'s docstrings. Filed zer07labs/seam-sdk#175 (stale vendored spec,
  mechanical re-vendor) and zer07labs/seam-runtime#996 (register_party now rejects the
  dev-insecure fleet-wide operator — ask is open on whether that's intentional). Per
  maintainer direction: holding PR #174 unmerged, not touching either issue from this branch,
  waiting for upstream resolution rather than merging around a red check.
- **Maintainer then said "merge it and let seam-runtime know."** Merge attempt blocked at the
  platform level: `gh pr merge --squash --admin` is refused by a GitHub repository ruleset on
  `main` (id `20588746`) requiring `ci-ok` green — `bypass_actors` names only one GitHub App,
  not this account, confirmed via `gh api repos/.../rulesets/20588746`. Notified seam-runtime's
  session of the blocked state over `SendMessage`.
- **seam-runtime's reply resolved #996: intentional (#903 Phase 1 / #922), not a regression —
  fix is on seam-sdk's side.** `register_party`/`remove_party` refuse a fleet-wide (no
  tenant-claim) operator; `RegisterPartyRequest` carries no `tenant` field, so the runtime
  binds to the token's own `tenant` claim. Confirmed directly against the seam-runtime sibling
  checkout (`crates/seamd/src/planes.rs:720,1124`, `scoped_auth_grpc.rs::mint_with_tenant`) —
  scope `grant:create`, any clean tenant id. Fixed both live fixtures to install the
  `operator_keys` snapshot and mint a tenant-bound token: `python/tests/operator_token.py`
  (`mint_operator_token` gained an optional `tenant` kwarg), `python/tests/test_verify_attestation.py`
  (`dual_plane` fixture), `ts/tests/operator_token.ts` (`mintOperatorToken` gained `opts.tenant`),
  `ts/tests/verify_attestation.test.ts` (`withPlanes`). Also re-vendored `spec pin`'s target,
  `verify/docs/seam-event.v1.md`, from `zer07labs/seam-runtime@6987aca` (one comment-only line:
  `agent_id`'s doc reverted to "audit-only LABEL, never the scope-floor key" — confirmed
  SPEC-ONLY, zero behavior change, since `verify/src/wire.rs` only ever carries `agent_id`
  through as an opaque field). `python3 scripts/check_vendored_spec.py --from gh` now passes;
  full Python suite 1334 passed; TS `npm test` 182 passed, 10 skipped (incl. the two
  `SEAM_GRPC_BIN`-gated live tests — no local `seam-grpc` binary available: a release build
  from the sibling `seam-runtime` checkout failed on an unrelated local macOS SDK/linker defect,
  not this diff; CI pulls the published image rather than building from source, so this local
  limitation doesn't apply there). Pushed `2698525`; re-watched CI.
- **Round 1 of the re-watch: `spec pin` now green, but `integration` still red — a second,
  genuine bug the tenant-bind fix exposed rather than fixed.** `register_party` filed "bank-A"
  under the operator token's tenant claim (`verify-counterparties`), but
  `VerifyPartyAttestation` looks the party up under the ATTESTATION's own `tenant` field (wire
  tag 7, UNSIGNED) — the KAT fixture leaves that "" (the untenanted/fleet partition), so a
  correctly-registered, untampered attestation came back `False` (CI log: "1 failed, 42
  passed", `assert False is True`). Confirmed via `seam-runtime/crates/seamd/src/facade.rs:374`
  (`verify_party_attestation_in(&att.tenant, party_id, att)`). Fixed by setting
  `tenant=_TENANT`/`{tenant: TENANT}` on every attestation built in both live tests —safe
  because the field is unsigned, so it can't invalidate the KAT signature. Full Python suite
  still 1334 passed; TS still 182 passed/10 skipped; both lint/format clean. Pushed `76e0bd1`;
  re-watched CI — `integration` now green, but a self-inflicted citation break surfaced in
  `python (ruff · pytest)`: this very note cited the seam-runtime file as a bare local path
  instead of `seam-runtime/...`-prefixed, so `test_each_citation_resolves` correctly flagged
  it as pointing at a file that doesn't exist in this repo. Fixed in the same note (above) —
  no code change, just this citation's own prefix.
- Pushed `bb5cc79`; re-watched CI — every check, including `ci-ok`, green.
- merged #174 (`0a48c6ecb033721f8f4acd324c62082ce0a1e4a4`, squash, into `main`). No deploy to
  watch — `seam-sdk` is published, not deployed (no Railway/Vercel target). Notified
  seam-runtime's session that #174 is on `main`, per their "ping me once it lands" ask.

## plans/verify-anchor-tenant.md — repo map (written by /plan, 2026-10-05)

- `python/seam_sdk/client.py:1418-1424` — sync `verify_party_anchor`, the primary wrapper to
  change; `python/seam_sdk/client.py:194` has `DEFAULT_TIMEOUT_S = 2.0`, the method's timeout
  default.
- `python/seam_sdk/aio.py:1151-1159` — the async twin, hand-duplicated (no shared base class) —
  must change in lockstep: `python/tests/test_client_parity.py:64-79`'s
  `test_the_two_clients_agree_on_each_verbs_signature` compares parameter lists in order, so a
  half-done change reddens it, not just a names-only check.
- `python/seam_sdk/admin.py:495-510` — `resume_session`'s `tenant: str = ""` keyword-only
  precedent, the pattern Phase 1 mirrors.
- `python/tests/test_verify_attestation.py:78-93` (`_RecordingTrust`/`_client_with_trust` unit
  pattern) and `python/tests/test_verify_attestation.py:96-176` (`dual_plane` fixture +
  `operator_token.sign_snapshot`/`mint_operator_token(..., tenant=...)` live pattern) —
  sibling test file to model Phase 1's new `test_verify_anchor.py` after.
- `python/tests/operator_token.py` — already carries the `tenant` kwarg (added in PR #174);
  reused as-is by Phase 1's new live test, not modified.
- `python/tests/test_authorize.py:400,501` — two positional `verify_party_anchor(...)` calls in
  deadline tables; confirmed unaffected by a keyword-only addition.
- `ts/src/client.ts:128-180` (`UnaryCallOptions`/`CredentialedCallOptions`/`call()`),
  `ts/src/client.ts:865-887` (`authorize`'s inline-opts precedent),
  `ts/src/client.ts:1711-1803` (`verifyPartyAnchor` itself) — the TS surface Phase 2 changes
  and the conventions it must match.
- `ts/src/admin.ts:372-395` — `resumeSession`'s inline `tenant?: string` precedent, the pattern
  Phase 2 mirrors on the data plane.
- `ts/tests/verify_attestation.test.ts` — sibling test file to model Phase 2's new
  `verify_anchor.test.ts` after (`clientWithTrust` unit pattern, `withPlanes` live pattern).
- `ts/tests/operator_token.ts` — already carries `mintOperatorToken`'s `opts.tenant` (added in
  PR #174); reused as-is.
- `contract/field-manifest.txt:444` — already lists `VerifyAnchorRequest/tenant`; no change.
- `DECISIONS.md:2294-2327` — the 2026-10-04 deferral entry; Phase 3 amends its stale trigger
  bullet (`DECISIONS.md:2313-2314`) in place AND appends a new dated entry (this file is not
  append-only — `DECISIONS.md:1220-1221`, `DECISIONS.md:1551`, and `DECISIONS.md:1952` are
  established in-place-amendment precedent).
- `CHANGELOG.md` — `## Unreleased` was emptied by the `v0.33.2` release commit (`3de15d4`,
  pulled onto this branch before Phase 1 started) that moved `revoke_tenant`/etc. under a new
  `## 0.33.2 — 2026-10-05` header; Phase 3's entry is now the first entry under the (currently
  empty) `## Unreleased`, not "after `revoke_tenant`" as originally planned — a placement
  divergence to note inline in `plans/verify-anchor-tenant.md`'s Phase 3 when executed.
- `plans/README.md` — Active/pending table Phase 3 adds a row to (also flagged: `revoke-tenant.md`
  is missing from this index too — pre-existing gap, out of scope here, noted in Open questions).
- `seam-sdk#172` — the issue this plan closes.
- `seam-runtime/crates/seam-api/proto/seam/api/v1/seam.proto:1106-1121,1362-1365` —
  `Anchor`/`VerifyAnchorRequest`/`RegisterPartyRequest` wire shapes, read-only sibling-repo ref.
- `seam-runtime/crates/seamd/src/planes.rs:720,1124`, `seam-runtime/crates/seamd/src/facade.rs:351-360`,
  `seam-runtime/crates/seamd/src/grpc.rs:1542-1559`
  — write-side auth binding (operator-token tenant claim) and read-side gRPC passthrough,
  read-only sibling-repo ref.
- `seam-runtime/crates/seam-trust-aitp/src/lib.rs:605-617,1077-1085,1491-1499` — `Anchor`'s
  signing payload (`SHA256(chain_head || le_u64(timestamp_millis))`) and `PartyRegistry`'s
  `(tenant, party_id)` lookup, read-only sibling-repo ref.
- `seam-runtime/docs/specs/audit-anchor.md:70-120` — normative signing-payload formula and the
  "`Anchor` is tenant-agnostic" clause both SDKs' new docstrings cross-reference.
- `conformance/vectors.json` — confirmed no `anchor` key exists; Phase 1/2's live tests
  self-sign instead of pinning a KAT (unlike `chain_head_attestation`, which has one).

## /implement plans/verify-anchor-tenant.md

PR strategy: one PR for the whole feature (3 small, tightly-related phases closing one issue;
no natural seam large enough to warrant splitting). Risk tiers as tagged in the plan: Phase 1
complex, Phase 2 complex, Phase 3 simple.

Pre-phase note: `git pull --ff-only` onto `feat/verify-anchor-tenant` picked up `3de15d4`
(`chore(release): v0.33.2`), which emptied `## Unreleased` in `CHANGELOG.md` (moved
`revoke_tenant`/etc. under a new `## 0.33.2 — 2026-10-05` header). This invalidates Phase 3's
planned CHANGELOG placement ("after revoke_tenant") — noted for when Phase 3 executes. Also
fixed, before Phase 1 started: two under-prefixed sibling-repo citations in this file's own
repo map (`facade.rs`/`grpc.rs` missing their `seam-runtime/` prefix) and 6 newly-introduced
unbound bare `:NNN` citations the ratchet test caught — both pre-existing issues in the repo
map written during `/plan`, fixed here so `test_compatibility_citations_resolve.py` stayed
green before any code changed.

- 2026-10-05 Phase 1 (Python `verify_party_anchor` tenant) — PASS, 1 round, fresh Opus
  verifier. Files: `python/seam_sdk/client.py`, `python/seam_sdk/aio.py` (tenant param, both;
  plus a clarifying `verify_party_attestation` docstring sentence/addition in each),
  `python/seam_sdk/admin.py` (`register_party` docstring only), `python/tests/test_verify_anchor.py`
  (new), `python/tests/test_live_fixtures_are_isolated.py` (registered the new live suite —
  divergence from plan's Files list, confirmed mandatory not scope creep; also fixed 5 stale
  "four suites" prose/message references this addition made inaccurate). Tested: full Python
  suite 1363 passed/23 skipped, `ruff check`/`format --check` clean, `test_client_parity.py`
  both tests green, `STREAM=1 EVENTS=1 ./scripts/check-contract.sh` exit 0. Verifier's 5
  advisory notes: 2 addressed directly (stale "four suites" prose; the `verify_party_attestation`
  cross-reference gap in both clients), 3 accepted as-is (named-stub harness choice, unclosed
  test channels matching existing convention, the extra 6th live-test case). No new
  `ASSUMPTIONS.md` entries — no genuinely unresolved judgment calls, all divergences verified.
  What's next: Phase 2 (TypeScript).
- 2026-10-05 Phase 2 (TypeScript `verifyPartyAnchor` tenant) — PASS, 1 round, fresh Opus
  verifier. Files: `ts/src/client.ts` (inline `{ tenant?: string; timeoutMs?: number }` opts,
  not a named interface; plus a bidirectional `verifyPartyAttestation` doc-comment addition),
  `ts/src/admin.ts` (`registerParty` doc comment only — used a backtick code span rather than
  `{@link SeamClient...}` since `SeamClient` isn't imported there; verifier confirmed this was
  the right call and that `tsc` doesn't validate `{@link}` targets anyway), `ts/tests/verify_anchor.test.ts`
  (new, 6 live cases matching Python's Phase 1 case-for-case + 3 unit tests). Tested: `npm run
  typecheck`/`build` clean, `npm test` 185 passed/11 skipped/0 failed, `STREAM=1 EVENTS=1
  ./scripts/check-contract.sh` exit 0. Verifier independently re-derived the signing-payload
  byte-equality against seam-runtime's Rust source and confirmed no live-test port collision
  (8211/8212, clean against 8201-8210/8215-8218 used elsewhere). No new `ASSUMPTIONS.md`
  entries. What's next: Phase 3 (docs/decisions).
- 2026-10-05 Phase 3 (docs, decision record, closing the loop) — PASS, 1 round, fresh Opus
  verifier. Files: `CHANGELOG.md` (new Unreleased entry — placed as the section's first entry,
  not "after revoke_tenant" as planned, since that entry had already moved under `## 0.33.2`
  by the time this phase ran; verifier confirmed the divergence is faithful to AC1's intent),
  `DECISIONS.md` (new 2026-10-05 entry at `DECISIONS.md:2350` + a purely-additive dated amendment to the
  2026-10-04 entry's trigger bullet — verifier confirmed via diff hunk the original bullet text,
  and the entry's CONFIRMED-DEFERRED conclusion, are byte-unchanged), `COMPATIBILITY.md:190` +
  `DECISIONS.md:1222` (mandatory "No yank" citation repoint, byte-identity verified both
  endpoints), `plans/README.md` (new Active/pending row), `README.md` (tenant clause in the
  Data-plane surface trust description). Verifier independently re-confirmed every factual claim
  against the seam-runtime sibling checkout (seam-runtime#922 merged, planes.rs's
  require_scoped binding, RegisterPartyRequest still fieldless) rather than trusting the diff's
  own prose. Tested: `test_compatibility_citations_resolve.py` 551 passed, full Python suite
  1366 passed/23 skipped, `STREAM=1 EVENTS=1 ./scripts/check-contract.sh` exit 0. Two advisory
  notes, both pre-existing/out-of-scope (unrelated stale CHANGELOG citations in ASSUMPTIONS.md/
  PROGRESS.md/DECISIONS.md/check_registry_drift.py predating this plan; a cosmetic 2-line
  undershoot in the "No yank" range that was already present pre-shift) — not fixed, per the
  plan's own "don't quietly absorb a different housekeeping gap" posture. No new
  `ASSUMPTIONS.md` entries. All three phases now DONE. What's next: finalization pass (§4),
  then `/ship`.
- 2026-10-05 Finalization (§4) — whole-feature pass across all three phases' cumulative diff
  (`07c9d42`, `a4ef019`, `c887d77`). Tests: full Python suite re-run clean from scratch (1369
  passed/23 skipped — count differs from each phase's own in-flight number only because later
  phases added files, not because of a regression), `ruff check`/`format --check` clean,
  `npm run typecheck` clean, `npm test` 185 passed/11 skipped/0 failed, `STREAM=1 EVENTS=1
  ./scripts/check-contract.sh` exit 0 (all 45 RPCs/249 fields/15 enum values/95 event fields
  present in both languages), `test_compatibility_citations_resolve.py` +
  `test_live_fixtures_are_isolated.py` both green (591 passed) confirming no citation drift
  from Phase 3's docs edits or this pass's own `ASSUMPTIONS.md` append (not in the citation
  test's `DOCS` dict, so never at risk — confirmed by inspection, not assumed).
  Integration-test-gap judgment (explicit, not skipped silently): the only boundary this
  feature crosses is the gRPC wire, and each of Phase 1 and Phase 2 already has its own
  6-case live test against a real `seam-grpc` server proving the *new* behavior (matching
  tenant, wrong tenant, omitted tenant) end to end in its own language. Python↔TS agreement
  is proven by two parallel per-language unit tests, each independently asserting
  `tenant == ""` on omission in its own client — not by a single cross-language test, and
  none is owed here: `test_client_parity.py` only compares the Python sync client against
  its own async mirror (`from seam_sdk import aio, client` — it cannot see TypeScript at
  all), and nothing in this feature shares a digest/crypto preimage across languages the
  way the dual-verify obligations elsewhere in this repo do; it's a plain string field
  forwarded verbatim. (Caught during the final whole-feature verify pass: an earlier draft
  of this note wrongly credited `test_client_parity.py` with cross-language proof.) There
  is no seam *between* phases
  that isn't already either a docs-only phase (3) or independently proven (1, 2). Conclusion:
  no new integration test needed at finalization.
  Tracked-file closure: fixed three stale "commit pending below"/missing-commit-hash
  mentions in `plans/verify-anchor-tenant.md`'s Phase 1/2/3 `Status:` lines (now cite
  `07c9d42`/`a4ef019`/`c887d77`). `ASSUMPTIONS.md` sweep caught one assumption made during
  Phase 3 but never logged at the time: the `DECISIONS.md` new-entry placement choice
  (topical adjacency over strict chronology, since the file's dated entries are not
  strictly chronologically ordered throughout — grep-confirmed). Logged as `UNCONFIRMED`
  under "`DECISIONS.md`'s new entry placement is by topical adjacency, not strict
  chronology" in `ASSUMPTIONS.md`. Docs sweep: already complete per Phase 3's own verified
  diff; nothing further found stale during this pass. What's next: one final cumulative
  Opus verification pass over all three phases against the plan as a whole (§4), then
  commit this finalization work, then `/reconcile` (since `ASSUMPTIONS.md` now carries one
  entry for this plan) before `/ship`.
- 2026-10-05 `/reconcile` (`5092e40`) — the one `ASSUMPTIONS.md` entry this plan logged
  ("`DECISIONS.md`'s new entry placement is by topical adjacency, not strict chronology"),
  low blast radius, auto-settled by Opus per the Autonomy ladder. Verdict: CONFIRMED as-is,
  but the reasoning backing it was wrong in two places and the house rule it set was too
  permissive — found `DECISIONS.md:1980` splits the file into a frozen, truly
  reverse-chronological older block and an append-growing newer block where every date
  inversion actually lives; narrowed the rule to default-append-at-true-EOF, with in-place
  insertion after an existing entry allowed only when that entry sits below the separator.
  Also corrected two false claims in the original entry (a blast-radius claim that moving it
  wouldn't require rewriting it; an overbroad "no citation depends on position" claim its own
  line-cites contradicted). Logged to `DECISIONS.md` (2026-10-05 entry) and `ASSUMPTIONS.md`'s
  `Status:` line. Tested: `test_compatibility_citations_resolve.py` 568 passed, full Python
  suite 1383 passed/23 skipped. What's next: `/ship`.
- 2026-10-06 Hotfix PR #178 (unblock v0.33.3 CI/publish, reported by a seam-runtime session
  watching its own downstream publish fail). Two unrelated, pre-existing issues, neither
  caused by the `v0.33.3` release commit (`e67b365`) itself: (1) `verify/docs/seam-event.v1.md`
  was pinned at `seam-runtime@6987aca`; runtime main had moved to `5f0bc0a` (seam-runtime
  #1009/#1010, a docs-only "accepted-restart points in the production chain" note) — re-vendored
  verbatim, header updated. Of the note's three restart classes, only the legacy
  global-chained-prefix one lands on this crate's distinct `NON-GENESIS FIRST LINK` refusal
  (`verify/src/verify.rs:176-179,236-250`); the other two still land on the generic `BROKEN
  CHAIN` refusal — both are refusals, not a tolerated case, and all three resolve the same way
  via a per-tenant anchored start (`--from-anchor`), which this crate already implements, so no
  code change was needed (a fresh-Opus verify pass caught the header's first draft overstating
  this — "rather than refusing outright" was wrong, fixed before merge). (2) the release's
  `retitle_changelog.sh` run shifted `CHANGELOG.md`'s "No yank" paragraph from line 1054 to 1056
  (a +2 insert right after `## Unreleased`), pushing `COMPATIBILITY.md:190` and
  `DECISIONS.md:1222`'s `CHANGELOG.md:2768-2785` citations past the citation test's slack
  tolerance; repointed both to `CHANGELOG.md:2770-2787`. Tested: `check_vendored_spec.py` OK via both
  `--from local` and `--from gh`; `test_compatibility_citations_resolve.py` 489 passed/0 failed
  standalone (was 4 failed). Verifier also flagged two pre-existing, gate-invisible citations
  elsewhere that the same +2 shift widened further — `DECISIONS.md:2035` cites
  `CHANGELOG.md:2670` and `PROGRESS.md:3981` cites `CHANGELOG.md:2555`, both already ~130-250
  lines stale before this release — out of scope for this release-unblock hotfix; filed as a
  follow-up issue rather than folded in here.
  **Rebased `feat/verify-anchor-tenant` onto this commit during `/sweep`'s ship pass.** Four
  pure append-conflicts in this file (each side had appended an unrelated checkpoint at the
  same tail location) resolved by chronological reordering — this hotfix entry and the
  `/reconcile` entry above it now sit in date order. The one substantive conflict spanned
  `CHANGELOG.md`/`COMPATIBILITY.md`/`DECISIONS.md`: the feature branch's own new
  `## Unreleased` entry (16 lines) was kept above this hotfix's `## 0.33.3` header, which
  shifted "No yank" from this entry's `1056` to `1072` and recomputed the two citations above
  (`CHANGELOG.md:2770-2787`) to `CHANGELOG.md:2786-2803` — verified against the exact
  paragraph-boundary text at both the old and new line numbers before trusting the new range,
  not just the arithmetic. A dedicated ship-gate verifier independently re-derived this same
  shift from the diff and confirmed it exact.
- 2026-10-06 `tenant_seq` vendoring readiness (seam-runtime#973/#1030, draft, not yet merged) —
  prepared ahead of merge per a relayed owner ask, so same-day vendoring is possible once it
  lands. `SeamEvent` gains `optional uint64 tenant_seq = 25` on `seam.event.v1`: per-tenant
  outbox counter, **UNSEALED** (no digest/checksum/signature), additive on the wire.
  Two things confirmed now, independent of the upstream merge state:
  1. **No crypto/digest code needs to change.** Already established by this session's earlier
     unknown-event-tag audit (relayed to seam-runtime, closed): no SDK verifier re-serializes a
     whole decoded `seam.event.v1` message to compute a digest/chain hash — Rust
     (`verify/src/wire.rs:16-80,161-211`, `verify/src/verify.rs:559-585`), Python
     (`python/seam_sdk/crypto.py:704-741,731`), and TypeScript (`ts/src/crypto.ts:1434`) all
     hand-build their preimage from an explicit, spec-transcribed field list. An unsealed,
     non-preimage field just flows through harmlessly, same conclusion as that audit reached for
     the sealed-vs-unsealed question in general.
  2. **No event-consumption wiring code needs to change either**, confirmed newly this session:
     both languages' `StreamEvents` paths are pure pass-through, not reconstruction.
     `python/seam_sdk/admin.py:636` returns `EventStream(lambda: self._events.StreamEvents(...))`,
     whose `__next__` (`python/seam_sdk/admin.py:249`) yields the raw generated `ev.SeamEvent` object directly —
     same shape as `preview_erasure` returning the whole `pb.ErasurePreview` (PR #182's finding).
     `ts/src/admin.ts:493-501`'s `streamEvents` generator does `for await (const ev of
     events.streamEvents(...)) { yield ev; }` — also raw pass-through, typed
     `AsyncIterable<SeamEvent>`. So `tenant_seq` will be reachable as `event.tenant_seq` in both
     languages the instant the stubs regenerate, with zero method/type changes — exactly the
     ErasurePreview pattern, not the `VerifyAnchorRequest.tenant` one.
  What's actually blocked on the upstream merge (cannot be finalized from a draft): (a) BSR has
  not been pushed with this field yet (runtime PR #1030 is still draft; `make generate` here
  shows no `tenant_seq` today), so `contract/event-field-manifest.txt` cannot add
  `SeamEvent/tenant_seq` yet — adding it now would make `check-contract.sh`'s EVENTS=1 gate
  refuse in the *other* direction (declared but absent from stubs) on every branch until BSR
  catches up; (b) `verify/docs/seam-event.v1.md`'s pinned copy (its header currently pins
  @ `5f0bc0a`) needs re-vendoring against runtime's `docs/specs/seam-event.v1.md` once #1030
  merges — the pin can only name a
  real merged commit sha (`check_vendored_spec.py --from gh` fetches and diffs against it), not
  a draft PR's branch head, which can still be rebased/squashed before merge.
  The actual fix, once BSR reflects the merge, is mechanically identical to PR #182
  (`ErasurePreview.subject_enrolled`): one `contract/event-field-manifest.txt` line, one
  `CHANGELOG.md` entry, re-vendor the spec doc + bump its pin header, re-run
  `check_vendored_spec.py` + `check-contract.sh` + the full suite. No `DECISIONS.md` entry is
  expected to be needed (unlike `VerifyAnchorRequest.tenant`'s deferral) since there's no
  non-wiring decision to record — both languages already carry it the moment it exists.
  Tracked in draft PR (this branch); left as a draft until BSR picks up the merged field.

---

# PROGRESS — `plans/partner-registry-drift.md` (seam-sdk#203 acceptance)

**PR strategy: one PR.** Three phases on one script, its tests and docs; none is useful to ship alone.
**Risk tiers:** P1 complex · P2 complex · P3 simple.
**Repo map:** `scripts/check_registry_drift.py` (the check) · `scripts/test_registry_drift_gate.py`
(its gate; curl/gh stubs first on PATH) · `.github/workflows/registry-drift.yml` (schedule, credential
resolution) · `.github/workflows/publish.yml:752-815` (`promote-partner`) ·
`.github/workflows/promote-partner-backfill.yml` + `scripts/promote-to-partner.sh` (remediation) ·
`README.md` § registry drift · `CLAUDE.md` command line.

## Phase 1: query and verdict for partner, DONE (2026-10-12)
- **Verdict:** PASS on round 2. Opus verifier: complex phase, crosses the network boundary.
- **Round 1, GAPS:** the `--report` guard for partner verdicts was untested (an `if False:`
  mutation survived). Also open: a partner fault beside a grace-tier or suppressed internal
  drift; non-`InfraError` capture; the loader naming the wrong flag; partner naming on the
  not-JSON path. All closed; every one has a test except the non-`InfraError` capture. That
  gap was found by the final verify and closed then (see Finalization).
- **Round 2:** PASS.
- **Files:** `scripts/check_registry_drift.py`, `scripts/test_registry_drift_gate.py`,
  `plans/partner-registry-drift.md`.
- **Tests:** `pytest scripts/` gives 547 passed.
- **Next:** Phase 2, reporting a partner lag under its own title, and restoring the heartbeat on
  partner verdicts.

## Phase 2: reporting for a partner lag, DONE (2026-10-12)
- **Verdict:** PASS on round 2. Opus verifier: complex phase, it writes GitHub issues and adds a
  title namespace.
- **Round 1, GAPS:**
  - Three mutations survived: the partner reopen comment's body, and the "not checked" and
    "serves it" branches of the partner row.
  - The partner grace tiers had no test with `--report`.
  - The internal body said "not checked" when partner had been queried and errored.
  - "Expected" was overclaimed in the partner row.
  - A dead `or set()` fallback.
  - No internal "can be closed" notice while partner lags.
  - All closed with tests; each fix was mutation-checked by the verifier.
- **Round 2:** PASS.
- **Files:** `scripts/check_registry_drift.py`, `scripts/test_registry_drift_gate.py`,
  `plans/partner-registry-drift.md`.
- **Tests:** `pytest scripts/` gives 562 passed (drift gate 270). `ruff check` is clean.
- **Next:** Phase 3, workflow comments and docs.

## Phase 3: workflow comments and docs, DONE (2026-10-12)
- **Verdict:** PASS on round 3, from an Opus verifier.
- **Round 1, GAPS (5 wording overclaims, no logic):** the docstring said the canary proves both
  repositories offline, the exit-0 line overclaimed partner, a suppressed drift beside a partner
  fault was wrongly described, the workflow still said "ONE issue per version", and the README
  sentence order was broken.
- **Round 2, GAPS:** a "rule 4 below" pointer (it is above it), and two lines over the wrap
  width.
- **Round 3:** PASS.
- **Files:** `.github/workflows/registry-drift.yml` (comments only; the parsed YAML is equal to
  HEAD), `README.md`, `CLAUDE.md`, the docstring in `scripts/check_registry_drift.py`, and
  `plans/partner-registry-drift.md`.
- **Tests:** `pytest scripts/` gives 562 passed; the python suite gives 1543 passed, 24 skipped.

## Finalization notes
- **Live integration run** (2026-10-12), using the real credential against both registries:
  - Both canaries were proven.
  - It found a real drift: 0.45.1 is on neither registry. The publish was refused by the
    `sibling-quotes` gate, and the version stays unpublished per #247.
  - I pre-recorded that as #250 (exact drift title, closed, labelled
    `deliberately-unpublished`).
  - A live `--report` run then exited 0 with the suppression `::warning::` and made no GitHub
    writes.
- **Out of scope:** #251. It first said the Cargo fallback token was dead, and was corrected the same day: only Doppler's copy is stale, and the GitHub secret is live.

## Finalization: whole-feature verify (2026-10-12)
- **Round 1, GAPS. Nothing blocked the merge; six items:**
  1. The partner catch-all printed `{exc!r}`. A strict UTF-8 decode of a hostile body raised
     UnicodeDecodeError, whose repr carries the raw bytes. Reproduced with the token in the bytes.
  2. The non-`InfraError` capture had no test, although the Phase 1 trail claimed one.
  3. The partner coverage limit was not recorded.
  4. A mutant survived: the internal close notice was not pinned to OPEN.
  5. Untested cells: a live `--report` partner run, and partner suppression vs an internal drift.
  6. The workflow comment implied the Cargo fallback works. *(This finding was itself wrong, and
     the original comment was right. See #251, corrected 2026-10-12.)*
- **Fixes:**
  - curl output is decoded with `errors="replace"`, so a non-UTF-8 body is a named "not JSON"
    InfraError on both registries.
  - The catch-all prints only the class name.
  - Five tests added: a non-UTF-8 partner body, a RecursionError capture beside an internal drift,
    OPEN-only for the close notice, partner suppression vs an internal drift, and a live
    end-to-end partner lag with `--report` (curl and gh order, token in no gh argv).
  - The four new guards were mutation-checked; each mutant now fails the suite.
  - Recorded in ASSUMPTIONS.md; the workflow comment cites #251.
- **Tests:** `pytest scripts/` gives 567 passed.
- **Round 2, GAPS (one item):**
  - All six round-1 gaps were confirmed closed.
  - Two older diagnoses still echoed response content, now reachable from partner: the
    non-object row `{row!r}` and the versions in the "NONE at" message.
  - Fixed: the row diagnosis names only the type, and the versions list shows only values that
    match `SAFE_VERSION` and counts the rest.
  - A parametrised partner test covers both; reverting either fix fails it.
  - `pytest scripts/`: 569 passed.
- **Round 3:** PASS. A 76-case hostile-body fuzz test, run on internal and partner and as both canary and target, never leaked the token. Ready to ship.

# PROGRESS — `plans/partner-newest-release.md` (seam-sdk#253)

**PR strategy: one PR.** Three phases on one script, its tests and docs. Phase 1 alone would print newest drifts
without filing them.
**Risk tiers:** P1 complex (a new network query shape and the exit composition) · P2 complex (issue writes and the
single shared listing) · P3 simple.
**Owner decisions (2026-10-12):** reuse `PARTNER_DRIFT_TITLE` (D4); check the newest version only (D6).
**Repo map:** the same as `plans/partner-registry-drift.md` above. The added surfaces are internal's unscoped
`?query=seam-sdk&sort=-version` listing and rows' `uploaded_at`.

## Phase 1: newest-version discovery, verdict and exit, DONE (2026-10-12)
- **Verdict:** PASS on round 2. Opus verifier: complex phase, a new network query shape and the exit composition.
- **Round 1, GAPS:** all test-strength gaps; behaviour was correct and every acceptance item held.
  - Unpinned: D2's "latest" stamp, the page edge's "lowest" version, and the skew boundary.
  - The `--report` interim had only one test.
  - The two grace and single-listing invariants never ran with the newest question checked.
  - A declared git-clock fault exited 2 before printing a computed newest verdict.
  - Undocumented: the offline `uploaded_at` requirement.
  - All closed, and 18/18 mutants killed.
- **Round 2:** PASS. One cosmetic nit, fixed after the verdict: on a git-clock fault where newest equals the
  declared version, the newest line no longer claims "answered above". The mutant is killed.
- **Files:** `scripts/check_registry_drift.py`, `scripts/test_registry_drift_gate.py`,
  `plans/partner-newest-release.md`.
- **Tests:** `pytest scripts/` gives 661 passed; ruff clean.
- **Live read-only run:** exit 1 from 0.45.1's declared drift; `newest on internal: 0.45.0`; partner serves it;
  6 GETs.
- **Next:** Phase 2. Filing a newest drift under `PARTNER_DRIFT_TITLE`, one shared listing, per-question grace.
  The Phase-1 `--report` tests that assert no create must flip.

## Phase 2: reporting a newest-version lag, DONE (2026-10-12)
- **Verdict:** PASS on round 2. Opus verifier: complex phase, it writes GitHub issues and shares one listing.
- **Round 1, GAPS:** behaviour correct, every acceptance item held, and no double-filing was reachable.
  - Three mutants survived: V's tag row, the `release-outcome` cross-link for V, and half of the close-notice
    guard.
  - Looser than an exact sequence: the D3-table newest-drift row.
  - A wrong "iff" heartbeat comment.
  - Untested: the git-clock no-file path and two outage paths.
  - Missing: the plan's "as built" notes and a stray blank line.
  - All closed; 13/13 of the verifier's mutants killed in round 2.
- **Round 2:** PASS. One comment leftover ("heartbeat iff") fixed after the verdict.
- **Files:** `scripts/check_registry_drift.py`, `scripts/test_registry_drift_gate.py`,
  `plans/partner-newest-release.md`.
- **Tests:** `pytest scripts/` gives 701 passed; ruff clean. No live `--report` run, because it writes GitHub.
- **Next:** Phase 3, the docs, workflow comments and ASSUMPTIONS, including the 0.40.0/0.43.2 correction.

## Phase 3: docs, workflow comments, assumptions, DONE (2026-10-12)
- **Verdict:** PASS on round 1. Opus verifier: simple phase, docs only. Four optional nits, all applied: the
  workflow GET count, the docstring's "anything else is exit 2", this entry, and an ASSUMPTIONS entry for the
  no-file-from-a-broken-run calls.
- **Files:** the `scripts/check_registry_drift.py` docstring and `SOFT_GRACE_MINUTES` comment;
  `.github/workflows/registry-drift.yml`, comments only, with the parsed YAML equal to HEAD; `README.md`;
  `CLAUDE.md`; `ASSUMPTIONS.md`; `plans/partner-newest-release.md`.
- **Correction recorded:** 0.40.0, 0.41.0, 0.42.0, 0.43.0 and 0.43.2 never reached internal. A live check on
  2026-10-12 found 0 rows each, while 0.40.1 and 0.43.3 have 3. ASSUMPTIONS' old promotion example was wrong.
- **Tests:** `pytest scripts/` gives 701 passed; ruff clean; the citation gate gives 589 passed.
- **Next:** finalization. One whole-feature Opus verify, a rebase onto main, then ship one PR closing #253.


## Finalization (2026-10-12)
- **Whole-feature Opus verify:** GAPS (tests and docs only; delivery complete). The live read-only run matched:
  exit 1, newest 0.45.0 served by partner, 6 GETs, the token 0 times in output.
- **Seam gap closed:** a declared partner lag beside a newest question on another version was never staged. The
  mutant `newest_reaches … and subject != "partner"` survived the whole suite; it is now killed by
  `test_a_declared_partner_lag_and_a_newest_drift_file_two_partner_issues_from_one_listing`. Also added, all under
  `--report`:
  - newest fault beside declared clean, and beside declared drift;
  - newest grace tiers beside declared clean;
  - newest warned beside declared drift;
  - both partner lags suppressed;
  - the close notice beside a declared partner lag.
- **Doc fix:** the `_with_newest` docstring no longer claims a single exit-2 caller.
- **Tests:** `pytest scripts/` gives 710 passed; ruff clean.
- **Not exercisable locally:** `--report` against real GitHub. Covered by dispatching `registry-drift.yml` on the
  branch before merge (see the PR).

# PROGRESS — `plans/archive/request-credential.md` step 4 (seam-sdk#264)

Single phase, run under `/drive`. The plan already existed (steps 1–3 shipped via PR #154), so no
re-plan: step 4 was the only remaining work, and it is a test addition.

## Phase 1: live deny-plane tests, Python + TypeScript, DONE (2026-10-18)

- Added the `deny plane` block to `python/tests/test_integration.py` and `ts/tests/integration.test.ts`:
  `seam-grpc` spawned with `SEAM_ENFORCE_SUBJECT=1` + `SEAM_GRPC_SUBJECT_HEADERS=deny`.
- Ran green against a `seam-grpc` built from `seam-runtime` main (0.47.0): Python 1554 passed,
  TypeScript 280 passed with `SEAM_GRPC_BIN` set.
- Mutations (both languages, each restored): `allow` + `SEAM_ALLOW_UNVERIFIED_SUBJECT=1` fails the
  forgery test (the header subject is honoured); the client signing `decisionId + "x"` fails the
  credentialed-read test; `allow` without the hatch refuses to boot.
- Plan archived (no `ASSUMPTIONS.md` entries were tagged to it).

# PROGRESS — `plans/archive/operator-dpop-signer.md` (seam-sdk#290)

Checkpoint trail and repo map for the operator Ed25519 DPoP signer, all five languages. Anchors were taken
at `584823a`; runtime `origin/main` `a9ddb982`.

## Repo map

- `python/seam_sdk/admin.py`: `SeamAdminClient`.
  - `_tenant_metadata` :166-173, `_BearerAuthInterceptor` :186-211, `connect` :278-298.
  - Per-method `timeout=DEFAULT_ADMIN_TIMEOUT_S` from :303; `stream_events` `timeout=None` :611.
- `python/seam_sdk/crypto.py`: `_b64url_nopad` :28; the enroll-PoP style model is at :1247-1324.
- `python/seam_sdk/__init__.py`: explicit imports at :30, `__all__` at :108.
- `python/tests/operator_token.py`: test minter, `_SEED_HEX` :23, `mint_operator_token` :31 (gains `cnf_jkt`).
- `python/tests/live_server.py`: spawns `seam-grpc`; the management bind is `127.0.0.1` at :245.
- `python/tests/test_admin.py`: asserts the Bearer header at :190-198, so the Bearer path must stay unchanged.
- `ts/src/admin.ts`: `bearerAuth` :176-180; `connect` :204-211 (`createGrpcTransport` + `Http2SessionManager`).
- `ts/src/crypto.ts`: noble imports :7-8, base64url :14-18, enroll-PoP model :1397-1483.
- `ts/src/index.ts`: `export *` :8-9.
- `ts/tests/unit_plumbing.test.ts`: :177 builds `SeamAdminClient` from a fake transport, so the constructor must stay compatible.
- `go/routing/routing.go`: the interceptor-factory model (:61 unary, :71 stream, :81 `WithTenant` DialOptions).
- `go/crypto/enroll_proof.go`: :25-29, struct field order as the JSON order.
- `go/go.mod`: go 1.21, grpc v1.66.3; CI runs Go 1.22 (`.github/workflows/ci.yml:494`).
- `java/.../SeamCrypto.java`: BouncyCastle seed→key :107, sign :110-114, plain `new Gson()` :41 (escapes HTML), ordered map :660.
- `java/.../TenantRouting.java`: `interceptor` :67.
- `java/build.gradle.kts`: bcprov 1.78.1 :9, grpc-api 1.66.0 :14-15, grpc-inprocess/stub (test) :19-20.
- `kotlin/.../SeamCrypto.kt`: :117/:120 (duplicated, not depended on), `linkedMapOf` :649. `TenantRouting.kt`: :57.
- `scripts/check_vendored_spec.py`: vendored-copy table at :136-150 (add `docs/specs/mgmt-dpop.md`).
- `.github/workflows/ci.yml`: spec pin :657-682; integration :241 (seam-grpc from `seamd:main` :298-312; Python live :406-408, TS :415).
- `conformance/`: one JSON per vector; tests load it by relative path (Py `python/tests/test_enroll_pop.py:26-47`, TS `ts/tests/enroll_pop.test.ts:48-49`, Go `go/crypto/call_sig_v4_vector_test.go:42`, Java `java/src/test/java/com/zer07labs/seam/EnrollPopTest.java:38`, Kotlin `kotlin/src/test/kotlin/com/zer07labs/seam/EnrollPopTest.kt:29`).
- External, read-only:
  - `seam-runtime/docs/specs/mgmt-dpop.md` (the grammar and the golden vector).
  - `seam-runtime/deploy/helm/seam/values/aws-stg/seam-server.yaml:18-19,62-63,91-92` (mgmt 9099/9100, TLS; callers are control-plane and seam-relay only).
  - `seam-control-plane/src/http/routes/mint.ts:144-179,202-210,413-423` (bound mint; route `/api/control-plane/operator-tokens`; fleet creds bind the fleet key, M2M binds the proof key).
  - `seam-console-ui/packages/api-client/src/dpop.ts:153` (reveal shape `{kty,crv,x,d}`).
- `ts/tests/operator_token.ts`: TS test minter `mintOperatorToken` :33 (opts :35, aud :38), gains `cnfJkt`. `ts/tests/admin.test.ts`: TS spawn :48-55 (also `SEAM_DEV_INSECURE` :53).
- `python/tests/live_server.py`: `SEAM_DEV_INSECURE=1` :242; loopback readiness :97/:115/:140, so it is loopback-only by design.

## Run setup (2026-10-27)

- **PR strategy:** one PR at the end. Every change is additive and opt-in (no `dpop_key` means today's Bearer path), there is no contract-before-consumer seam, and per-phase commits keep it reviewable.
- **Risk tiers:** Phases 1–9 are complex (each is a per-language foundation or crosses a gRPC, process or deployment boundary), so each gates solo. Phase 10 (docs) is simple.
- Branch: `feat/operator-dpop-signer`.

## Phase 1 — DONE (2026-10-27)
- **Verdict:** PASS after 2 rounds. Verifier: Opus every round; the phase is complex but not a one-way door, because the primitive is additive.
- **Round 1 (GAPS):** a JWK member of length 1 mod 4 escaped as `binascii.Error`; deeply nested JSON raised `RecursionError`; five deviations were unrecorded; there was no copy-refusal test. **Round 2:** all four closed.
- **Files:** `docs/specs/mgmt-dpop.md` (vendored @ 7ea99e96), `scripts/check_vendored_spec.py`, `conformance/mgmt_dpop_vector.json`, `python/seam_sdk/dpop.py`, `python/seam_sdk/__init__.py`, `python/tests/test_mgmt_dpop.py` (92 tests), and `python/tests/test_compatibility_citations_resolve.py` (the vendored set, plus the `seam-console-ui/` and `seam-control-plane/` sibling prefixes).
- **Tested:** Python suite 2245 passed / 30 skipped; `scripts/` suite 720 passed; ruff clean; a one-byte mutation of the vendored spec fails the pin gate.
- **Next:** Phase 2.

## Phase 2 — DONE (2026-10-27)
- **Verdict:** PASS in round 1. Verifier: Opus; complex, because it crosses the gRPC boundary.
- **Non-blocking items closed before commit:**
  - `_peek_token_claims` now catches `RecursionError`, so a pathological Bearer token no longer crashes `connect`;
  - `clock` is probed for an int at `connect`;
  - new tests: a bytes method name, 16 concurrent calls each with their own proof, a pathological Bearer token;
  - plan divergences recorded.
- **Files:** `python/seam_sdk/admin.py` (`_DpopAuthInterceptor`, `_resolve_operator_aud`, `_management_auth`, the `connect` parameters), `python/seam_sdk/dpop.py`, `python/tests/test_mgmt_dpop_interceptor.py` (30 tests).
- **Tested:** full Python suite green; ruff clean; `test_admin.py` untouched and passing.
- **Next:** Phase 3.

## Phase 3 — DONE (2026-10-27)
- **Verdict:** PASS after 2 rounds. Verifier: Opus; complex, because it crosses the process boundary to a real runtime.
- **Round 1 (GAPS):**
  - the AC3 mutation result was not recorded here;
  - a docstring cited the not-yet-written Phase 9 script;
  - (cosmetic) raw-stub channels were never closed.
- **Live run:** `seam-grpc` built locally from seam-runtime @ 15f5ebb6 (origin/main), into the scratchpad. With `SEAM_GRPC_BIN` set, all 9 cases pass:
  - accepted: `ListTenants`, `EnrollTenant`, a `StreamEvents` drain, and 5 calls on one client;
  - refused, each carrying the fixed message: a bound token as Bearer, a token bound to another key, a replayed proof, `iat` −120 s, and a `seam_bd` over other bytes.
  - The live `test_admin.py` also passes.
- **AC3 mutation (recorded):** with `admin.py`'s interceptor changed to sign `request.SerializeToString() + b"x"`, all 4 live accept cases failed with `UnauthenticatedError`. Restored, green.
- **Files:** `python/tests/operator_token.py` (`cnf_jkt=`), `python/tests/test_mgmt_dpop_live.py`, `python/tests/test_live_fixtures_are_isolated.py`, `.github/workflows/ci.yml` (integration step).
- **AC4:** to confirm from the PR's integration-job log.
- **Next:** Phase 4.

## Phase 4 — DONE (2026-10-27)
- **Verdict:** PASS after 2 rounds. Verifier: Opus; complex, because the second SDK fixes the cross-language byte contract.
- **Round 1 (GAPS), from Python-vs-TS differential fuzzing (20k URLs, 4k gRPC cases, 420 proofs):**
  - a port of more than ~4,300 digits tripped Python's `int()` limit and raised a raw `ValueError`; TS disagreed;
  - `iat ≥ 2^53`: Python accepted it, TS refused it;
  - nothing documented that callers must send the request to exactly the URL the `htu` came from.
- **Fix:** a port is 1-5 digits; `MGMT_DPOP_MAX_IAT` = 2^53 − 1 in both SDKs, pinned in the vector (`iat_max`, two new `http_htu_rejects`); the send-exactly-this-URL rule is in both docstrings.
- **Round 2:** 50,262 URLs and 25 iat values gave 0 differences and 0 raw exceptions.
- **Suites:** TS 469 offline; Python 2307.
- **Files:** `ts/src/dpop.ts`, `ts/src/index.ts`, `ts/tests/mgmt_dpop.test.ts`, `python/seam_sdk/dpop.py` (explicit `htu` grammar), `python/seam_sdk/__init__.py`, `python/tests/test_mgmt_dpop.py`, `conformance/mgmt_dpop_vector.json`.
- **Next:** Phase 5.

## Phase 5 — DONE (2026-10-27)
- **Verdict:** PASS after 2 rounds. Verifier: Opus; complex, because it is a transport boundary.
- **Round 1 (GAPS); the code matched Python on every check, the gaps were in the tests:**
  - the live case shared ports 8209/8210 with `verify_attestation`;
  - the six live cases were folded into one test;
  - no tests for zero or two stream messages, a mid-stream cancel, or re-signing on retry;
  - the `clock: () => true` case was dropped;
  - JS `null` did not behave like Python's `None`;
  - the plan was not updated.
- **Fix:**
  - the interceptor moved to the internal `ts/src/dpop_interceptor.ts`, which is not re-exported;
  - the live case runs on ports 8221/8222 with nine subtests;
  - the four missing tests are added;
  - `?? undefined` normalisation for the four options.
- **Mutation:** signing the bytes plus a trailing `1` failed 7 interceptor tests and the live case. Restored, green.
- **Suites:** TS 473 offline, 498 live (0 skipped); build OK; `unit_plumbing.test.ts` unchanged.
- **Files:** `ts/src/admin.ts`, `ts/src/dpop_interceptor.ts`, `ts/tests/operator_token.ts` (`cnfJkt`), `ts/tests/mgmt_dpop_interceptor.test.ts`, `ts/tests/admin.test.ts`.
- **Next:** Phase 6.

## Phase 6 — DONE (2026-10-27)
- **Verdict:** PASS after 2 rounds. Verifier: Opus; complex, because it is a transport boundary and a new public Go package.
- **Round 1 (GAPS):**
  - `Key` printed by value leaked its seed;
  - a token with `aud: null` was accepted;
  - a pre-send cancel returned the raw `ctx.Err`;
  - the codec did not mirror grpc's selection;
  - `1e400` was refused, and trailing data was not checked;
  - the plan was not updated.
- **Fix:**
  - value-receiver `String`/`GoString`/`Format`;
  - aud null or number is refused with `ErrKey`;
  - `status.FromContextError`;
  - `marshalFor` mirrors grpc 1.66.3's `setCallInfoCodec` (confirmed against `rpc_util.go`/`codec.go`);
  - `UseNumber` plus an EOF check;
  - divergences recorded in the plan.
- **Round 2 notes, fixed:**
  - the `ErrStreamNotStarted` doc now says a racing RecvMsg waits on SendMsg;
  - the plan's top-level Status was updated.
- **Not done:** extra codec-precedence tests (V1-over-V2, last-wins, `WithDefaultCallOptions`). The behaviour matches grpc and fails safe; recorded only.
- **Suites:** `go vet` and `go test -race ./...` pass. Under go1.22.12, vet and `test -c` pass; linking the tests aborts on this macOS (dyld LC_UUID), which is environmental.
- **Files:** `go/mgmtdpop/{mgmtdpop,interceptor,mgmtdpop_test,interceptor_test}.go`, `go/README.md`.
- **Next:** Phase 7 (Java) is under verify; Phase 8 (Kotlin) is implemented.

## Phase 7 — DONE (2026-10-27)
- **Verdict:** PASS, round 1. Verifier: Opus; complex, because it is a transport boundary and a new public Java surface.
- **Differential fuzz:** about 40k cases against Python, also under `-Duser.language=tr`. 0 diffs in httpHtu, grpcHtu or proof refusals.
- **Minor notes, fixed:**
  - G1: a leading BOM is refused;
  - G4: `halfClose` before `start` throws `IllegalStateException`;
  - G6: the clock is probed before the token, in Python's order.
- **Recorded in the plan, not changed:** G2 and G3, the monitor held over `real.start` and the synthetic `onClose` on the caller's thread; G5, the deadline starts at `sendMessage`.
- **Mutation:** signing the bytes plus 1 byte failed 8 of 24 tests (re-run by the verifier). Restored byte-exact.
- **Suites:** Java on JDK 17, MgmtDpopTest 25 passing and the whole suite green.
- **Files:** `java/src/main/java/com/zer07labs/seam/MgmtDpop.java`, `java/src/test/java/com/zer07labs/seam/MgmtDpopTest.java`.
- **Next:** the Phase 8 gate (Kotlin, with the same fixes ported) and Phase 9.

## Phase 8 — DONE (2026-10-27)
- **Verdict:** PASS on the acceptance criteria, 1 round. Verifier: Opus; complex, because it is a transport boundary.
  The "GAPS" it raised were record-only Java-interop notes:
  - Kotlin vs Java: identical results on 39,754 fuzz cases;
  - every refusal, aud rule, the clock order and the delayed call match line for line.
- **Notes:**
  - `Key.sign` is now `@JvmSynthetic`; `internal` alone was a public bytecode method;
  - a Java caller passing null gets Kotlin's NPE, not `DpopException`. Recorded in the plan; Java callers use the Java SDK.
- **Mutation:** signing the bytes plus 1 byte failed 11 of 25 tests (verifier re-run). Restored byte-exact.
- **Suites:** Kotlin on JDK 17, MgmtDpopTest 25 passing and the whole suite green.
- **Files:** `kotlin/src/main/kotlin/com/zer07labs/seam/MgmtDpop.kt`, `kotlin/src/test/kotlin/com/zer07labs/seam/MgmtDpopTest.kt`.
- **Next:** Phase 9 (handoff built, under gate).

## Phase 9 — DONE (2026-10-27), live run accepted as proven offline (owner, 2026-10-27)
- **Verdict:** PASS after 2 rounds. Verifier: Opus; complex, because it crosses a trust boundary and handles secret material.
- **Round 1 (GAPS):**
  - `GRPC_TRACE`/`GRPC_VERBOSITY=debug` leaked both tokens to stderr and the log;
  - `bash -x` traced the input values;
  - the wrapper echoed argv;
  - "no AWS credentials" overstated the case (the `seam-stg-oaar` profile exists, but has no EKS access entry);
  - a `RecursionError` could escape the redactor.
- **Fix:**
  - the gRPC trace is cleared in both the wrapper and the script, the script before grpc is imported;
  - `set +x`, and `${!name:+set}`;
  - argv is not shown;
  - the plan wording is corrected;
  - the redactor catches `RecursionError`;
  - three leak tests added, and mutation-checked.
- **Dry-run transcript (AC1)**, with placeholder inputs (golden-seed JWK, a bound token, a throwaway CA, target 127.0.0.1:1). Exit 0, no network call:
  ```
  == 2026-10-27-mgmt-dpop-aws-stg — bound operator token + DPoP → SeamAdmin/ListTenants on aws-stg
     rollback: none needed (read-only)
     mode: DRY-RUN (pass --apply to execute)
     input SEAM_OPERATOR_TOKEN: set · SEAM_OPERATOR_DPOP_JWK: set · SEAM_MGMT_TARGET: set · SEAM_MGMT_CA_FILE: set
     input SEAM_MGMT_TLS_NAME / SEAM_UNBOUND_OPERATOR_TOKEN / SEAM_RUNTIME_IMAGE_TAG: unset
  [verify] local preconditions (inputs, CA, seam_sdk, token/JWK pairing) — no network
  [ok] local preconditions: key jkt nEArpjG3kYMcxbdzInyGlBEYQUw7RfAfe3Tw1fZvAA0, target 127.0.0.1:1
  [dry-run] no network call made; pass --apply to run the live checks
  [1] live checks against $SEAM_MGMT_TARGET
      (dry-run: skipped)
  ```
- **Handoff `scripts/handoff/2026-10-27-mgmt-dpop-aws-stg.sh`. It was awaiting a human; resolved 2026-10-27, when the owner accepted it as proven offline (comment on #290).** The owner holds both missing inputs: the console's one-time reveal (a human Auth0 login) and an identity the mesh admits to seam-server:9100. No session holds either.
  - **What, and the blast radius:** mints nothing and writes nothing. It makes three read-only `SeamAdmin/ListTenants` calls on aws-stg: one with the bound token plus DPoP (must succeed), and the same token, then an optional unbound one, as Bearer (both must be refused).
  - **The command:** export `SEAM_OPERATOR_TOKEN`, `SEAM_OPERATOR_DPOP_JWK` (the console reveal), `SEAM_MGMT_TARGET` (a port-forward to svc/seam-server:9100), `SEAM_MGMT_CA_FILE` and `SEAM_MGMT_TLS_NAME=seam-server`, then run `scripts/handoff/2026-10-27-mgmt-dpop-aws-stg.sh --apply`.
  - **How to confirm:** the run exits 0 with `[ok] bound token + DPoP proof: SeamAdmin/ListTenants` and `[ok] bound token as Bearer is refused`; the log is under `~/.cache/seam/handoff/`.
- **Suites:** `test_smoke_script_redaction.py` 12 passing; ruff clean.
- **Files:** `scripts/smoke/mgmt_dpop_aws_stg.py`, `scripts/handoff/2026-10-27-mgmt-dpop-aws-stg.sh`, `python/tests/test_smoke_script_redaction.py`.
- **Next:** the Phase 10 gate.

## Phase 10 — DONE (2026-10-27)
- **Verdict:** PASS after 3 rounds. Verifier: Opus; simple (docs, plus tests that run the snippets).
- **Round 1 (GAPS):** the README said every SDK refuses a client-streaming call (Python's interceptor only
  covers unary and server-streaming, and no such RPC exists) and that a bound token without its key is
  refused (only Python and TS have a Bearer path). Both sentences were corrected.
- **Round 2 (GAPS):** TS refuses any call that sends other than one message, rather than every client-streaming
  call; and a token with spaces or non-ASCII characters is a plain `DpopError`, not a key error. The wording
  was corrected in the README and in the docstrings of all five SDKs.
- **/reconcile (same change):** printable-ASCII inputs CONFIRMED by Opus; the URL refusal now says to
  percent-encode. The DpopError/DpopKeyError split CONFIRMED by the owner; the key-error docstrings now list
  every cause. One line went to DEFERRED.md (the runtime accepts a non-ASCII `SEAM_RUNTIME_AUD`).
- **Suites:** Python 2326 (39 skipped), TS 474 (16 live skipped), Go, Java 94, Kotlin 93; ruff, tsc, gofmt
  and vet clean; the citation gate green after shifting 11 citations by +20.
- **Files:** README.md, go/README.md, COMPATIBILITY.md, CHANGELOG.md, DECISIONS.md, ASSUMPTIONS.md,
  DEFERRED.md, java/kotlin `build.gradle.kts`, the five `dpop`/`MgmtDpop` sources (message and docstrings),
  `python/tests/test_readme_dpop_snippets.py`, `ts/tests/readme_dpop.test.ts`, `go/mgmtdpop/readme_test.go`,
  and both `MgmtDpopTest` files.
- **Next:** finalization (§4).

## Finalization (§4) — 2026-10-27
- **Whole-feature verify (Opus), round 1 (GAPS):**
  - nothing tied `conformance/mgmt_dpop_vector.json`'s `golden` group to the vendored spec's Golden vector
    table, so a re-vendored spec with a changed vector would leave all five KATs green;
  - the plan's top-level status was stale.
  It also noted two things left as they are, with reasons:
  - aud and binding messages are worded per client shape (Python/TS name `dpop_key`; the interceptor-only
    SDKs say "pass aud explicitly"); the refused inputs are the same, except for the next item;
  - Go treats `aud ""` as "not given" (Go's zero-value idiom, with no null to use), where the other four
    refuse an explicit empty aud. Documented on `UnaryInterceptor` and `DialOptions` and in go/README.md.
  - Round 2 (GAPS): the "same inputs" sentence overstated the case (the empty aud), and `DialOptions` did not
    document it. Both were corrected. The spec's "burn key" row is a runtime-side derivation, which no SDK
    computes, so the tie test leaves it out.
- **Fix:** `python/tests/test_mgmt_dpop_vector_matches_spec.py` pins every golden input and output, plus the
  proof, to the spec table (mutation-checked: a one-character change to `ath` fails it). The plan status now
  reads COMPLETE, with the one AWAITING-HUMAN item named.
- **Integration coverage across phases:**
  - each SDK's README snippet runs against a local server: Python TLS, TS http2, and Go/JVM in-process;
  - the redaction tests drive the aws-stg smoke against a TLS echo server;
  - only the live aws-stg listener is untested here, and that is the handoff.

## /ship gate — Fable, round 1 (GAPS), 2026-10-27
- Fable was used because the diff is a new public auth API that holds private key material.
- **Gaps and fixes:**
  - TS `fromJwk` quoted V8's JSON error, and V8's message carries nearby source text, which can include
    part of `d`. The parser message is no longer quoted.
  - The JVM `Key` seed was not transient, so the SDK's own Gson serialised it. Now `transient` in Java and
    `@Transient` in Kotlin.
  - TS `OperatorDpopKey.sign` shipped in the published `.d.ts`. It is now a module-private function: hidden
    before release, reversible, and the same as Java, Kotlin and Go.
  - The Go `Key` doc now notes the by-value-in-an-unexported-field caveat.
- Round 2 (Fable): PASS. Its one side effect was that the TS class JSDoc had become attached to `signWith`; the declaration now sits above the JSDoc.
- Each fix has a test that fails if it is undone (both the TS message test and the Java Gson test were
  mutation-checked).

- pushed feat/operator-dpop-signer fe9fbde
- PR #302 opened: https://github.com/zer07labs/seam-sdk/pull/302

- CI round 1: 34 of 35 green. CodeQL py/clear-text-logging (alert 37) traced the env-var NAME tuple through the f"<{name}>" placeholder to print, a false positive (no value is printed). Fixed in code, not dismissed: placeholders are now literal labels (REDACTED_ENV).

# PROGRESS — `plans/archive/record-explain.md` (seam-sdk#273, B-RECORD-EXPLAIN SDK half)

Checkpoint trail and repo map for reading `DecisionRecordView`'s 0.61.0 fields (policy and seal attestation).
Anchors were taken at `b77609a`; runtime `7d538c54` (seam-runtime#1535). Rebase onto `origin/main` first:
the bot's `chore(release): v0.61.0` commit `32ab80d` landed while the plan was written.

## Repo map

- Contract: `seam-runtime/crates/seam-api/proto/seam/api/v1/seam.proto` @ `7d538c54`: `PolicyEnforcement`
  :742 (doc above it), `DecisionRecordView` :1064-1107, `SealAttestation` :1109-1123, the availability enum
  :1124-1144, `SealReason` :1146-1157, `CollectiveVerdict` growth policy :556.
- Generated (untracked, current from BSR): `DecisionRecordView` / `SealAttestation` and the
  `SealAttestationAvailability` / `SealReason` enums in `seam_pb2.pyi` and `seam_pb.ts` (cited by
  symbol: the generated trees are gitignored and regenerated).
- Python reads: `client.py` `get_decision` :1113-1142; `aio.py` `get_decision` :854-868. Both return the raw view.
- Python decoders:
  - `_collective.py` `collective_outcome_of` :99-173 (body to extract :152-173; stale header :8-12);
  - `_policy.py` `policy_enforcement_of` :163-199 (union :164; stale "when present" :26-40; meaning-3
    block :129-154);
  - `errors.py` `UnknownCollectiveVerdictError` :104-128;
  - `__init__.py` imports :10-11, `__all__` :159-166.
- TS: `client.ts` `UnknownCollectiveVerdictError` :291, verdict table :303-315, `collectiveOutcomeOf`
  :401-423, `PolicyEnforcement` :442-472, stale prose :500-504, `policyEnforcementOf` :576-590,
  `getDecision` :1526-1534; `index.ts` dual-declaration comment :53-84 ("FIVE"), type exports :87-124.
- Tests to touch:
  - `python/tests/test_policy_enforcement.py` (carriers :128, non-carriers :313, descriptors :329);
  - `test_collective_outcome.py`;
  - `test_presence_rules_agree_across_languages.py` (`RETRACTED` / `BOTH_LANGUAGES`);
  - `test_shadowed_names_comment.py` (the count word);
  - `test_field_manifest_gate.py` (the exact-lag test is red until the manifest is written);
  - `test_integration.py` (GetDecision :297, :393);
  - `ts/tests/policy_enforcement.test.ts`, `collective_outcome.test.ts`, `integration.test.ts` :85, :109.
- Gate: `scripts/check-contract.sh` exits 6 on 7 fields + 12 enum values; `contract/field-manifest.txt`
  `DecisionRecordView/*` :267-274, `PolicyEnforcement/*` :374-375.
- Release: `.github/workflows/release-on-runtime.yml` (dispatch or manual with `version` +
  `wire_framing_version`); `publish.yml` (ci-ok gate, then internal, then `promote-partner` :768);
  `scripts/set_version.sh`, `retitle_changelog.sh`, `shift_changelog_citations.py`; precedent
  `COMPATIBILITY.md:186-192` (v0.50.0 unpublished → v0.50.1).
- Go/Java/Kotlin: no transport, no client (`README.md:135-138`, `go/README.md:3-6`). Nothing to edit.
- External, read-only:
  - `seam-runtime/plans/1361-record-explain.md` (train B has no wire change);
  - seam-mcp's `plans/post-onboarding.md` § P4b and its `plans/cross-repo/seam-sdk-post-onboarding.md`
    § B-RECORD-EXPLAIN (sibling repo, cited by section);
  - `seam-adapters/core/seam_agent_core/transport_grpc.py:399-417` (`_decision_readback` copies 8 fields).

## Plan — 2026-10-28
- Plan written: 5 phases. Phase 1 (Python, complex), Phase 2 (TS, complex), Phase 3 (manifest + live,
  simple), Phase 4 (docs, simple), Phase 5 (release + hand-off, post-merge).
- At plan time, runtime 0.61.0's dispatch tagged `v0.61.0` / `go/v0.61.0` at `32ab80d`. Its CI failed (main,
  both tags) and `publish` run 40739395352 failed: v0.61.0 is unpublished, and `main` is red until this PR merges. See the plan's Status and Q3.
- **Next:** the plan review, then `/implement` Phase 1.

## Phase 1 — DONE (2026-10-28)
- **Verdict:** PASS on round 2 (Opus verifier; complex phase — new public API `seal_attestation_of`/`SealAttestation`, widened `policy_enforcement_of`).
- **Round 1 (GAPS):** AC2 untested for four named availabilities and UNSPECIFIED with a COMMIT + collective payload; fixture `_comment` named the wrong TS path. **Round 2:** both closed.
- **Files:** `python/seam_sdk/_seal.py` (new), `_collective.py` (`_decode_collective` extracted; doc pointer), `_policy.py` (three carriers; record-view meaning-3 note), `errors.py`, `__init__.py`, `client.py`/`aio.py` (`get_decision` docstrings); tests `test_seal_attestation.py` (new), `fixtures/seal_attestation_cases.json` (new, shared with TS), `test_policy_enforcement.py`, `test_collective_outcome.py`, `test_presence_rules_agree_across_languages.py` (RETRACTED, Python-only until Phase 2).
- **Suite:** `pytest -q` 1 failed / 2392 passed; the one failure is the planned `test_field_manifest_gate.py` known-lag test (closes in Phase 3). ruff clean.
- **Assumptions logged:** Q1 (unknown sealed verdict raises), Q2 (no clearance option) — UNCONFIRMED.
- **Next:** Phase 2, TypeScript mirror.

## Phase 2 — DONE (2026-10-28)
- **Verdict:** PASS, round 1 (Opus verifier; complex — new public TS API `sealAttestationOf`/`SealAttestation`, widened root union).
- **Files:** `ts/src/client.ts` (`decodeCollective` extracted, module-private; `SealAttestation` + `sealAttestationOf`; three-carrier `policyEnforcementOf`; carrier/VERB prose; `getDecision` doc), `ts/src/index.ts` (SIX dual-declared names), `ts/tests/seal_attestation.test.ts` (new, reads the shared Python fixture), `ts/tests/policy_enforcement.test.ts`; `python/tests/test_presence_rules_agree_across_languages.py` (RETRACTED widened to TS; new BOTH_LANGUAGES "never withholds after eviction"); line citations renumbered in `COMPATIBILITY.md` (567, 766) and `PROGRESS.md` (157, 160, 162, 163).
- **Suites:** TS typecheck/build clean, 524 tests / 508 pass / 0 fail / 16 skipped; Python 1 known failure (field-manifest lag, Phase 3) / 2393 passed.
- **Next:** Phase 3 — manifest + live coverage (seam-grpc 0.61.0 built locally into scratch).

## Phase 3 — DONE (2026-10-28)
- **Verdict:** PASS (Opus verifier, run solo because the phase gained a live-run incident). A first verify round was stopped before it returned: it was reviewing a docstring "correction" built on a dirty runtime build, which was then reverted.
- **Incident:** the first live build came from the shared seam-runtime checkout, which held uncommitted train-B work on `feat/1361-train-b`, and it returned RECORDED. seam-runtime-f8 confirmed `7d538c54` has no writer. I rebuilt from a `git archive 7d538c54` export: NOT_RECORDED on both paths. Corrections and retractions went to seam-runtime-f8 and seam-mcp-b2.
- **Files:** `contract/field-manifest.txt` (+19: 7 fields, 12 enum values; no other contract file moved); `python/tests/test_integration.py`, `ts/tests/integration.test.ts` (version-agnostic record-view asserts); `python/tests/test_field_manifest_gate.py` (enum floor now six enums).
- **Gate:** `STREAM=1 EVENTS=1 ./scripts/check-contract.sh` → 0. Cutting one line gives 6 and names it.
- **Suites (clean 0.61.0 seam-grpc via SEAM_GRPC_BIN):** Python 2423 passed / 10 skipped, live included; TS 533 / 0 fail / 0 skipped. The live asserts also passed on the train-B build.
- **Next:** Phase 4, docs.

## Phase 4 — DONE (2026-10-28)
- **Verdict:** PASS on round 2 (Opus verifier). **Round 1 (GAPS):** the plan's AC4 line contradicted itself after the citation shift; two bare `(:N)` anchors were unshifted; `client.py` still said "read get_decision for the outcome"; the README `seal_attestation_of` bullet omitted None on an older runtime. **Round 2:** all four closed.
- **Pre-phase:** rebased onto `origin/main` (`32ab80d`, the bot's v0.61.0 release commit). Clean.
- **Files:** `README.md` (BSR field list; *Explaining a sealed record*; resend sentence), `COMPATIBILITY.md` (0.61.1 pairing paragraph; record-explain row; README cite 160→163), `CHANGELOG.md` (Unreleased Added + Changed; the 0.61.0 "Tagged, never published" line), `plans/README.md` (active row), `python/seam_sdk/client.py` and `ts/src/client.ts` (resend docstrings). `scripts/shift_changelog_citations.py . 17 24` shifted 11 citations.
- **Suites:** Python 2394 passed; TS 508 / 0 fail; Go, Rust `verify/`, Java and Kotlin (JDK 17) green.
- **Next:** finalization, /reconcile (Q1, Q2), /ship.

## Finalization — DONE (2026-10-28)
- **Verdict:** whole-feature Opus verify returned GAPS (two one-line doc items): the plan's top-level Status still read TODO; Q2's planned `DEFERRED.md` line was missing. Both fixed here. Everything else checked clean: Python/TS parity over the shared fixture, public surfaces, no RECORDED-on-0.61.x claim, manifest = wired surface, tracked files.
- **Clean-state checks:** a uv-built wheel in a fresh venv imports `seal_attestation_of` and decodes NOT_RECORDED; the built TS dist exports `sealAttestationOf`/`policyEnforcementOf` and not the private collective decoder; contract gate exits 0.
- **Next:** /reconcile (Q1, Q2), then /ship.

## Phase 5 — DONE (2026-10-28)
- PR #304 merged (`3ab01d8`); `v0.61.1` released (run 40748813196) and published (run 40749182060) to `internal` and `partner`. seam-mcp and seam-adapters were told.
- seam-agent-core 0.23.0 (seam-adapters#276, `f8feca8`) requires `seam-sdk>=0.61.1,<0.62`; the COMPATIBILITY adapters row and its sibling-quote needle are re-quoted to it. The plan is archived.

# server-info (#307)

Checkpoint trail and repo map for wiring `SeamTrust.ServerInfo` (B-RTVER, SDK half) and shipping it as
SDK 0.63.1. Plan: `plans/archive/server-info.md`. Anchors are at `4760f9b` (= `origin/main`, the bot's v0.63.0
release commit; v0.63.0 is tagged and unpublished, publish run 40814097723). Runtime `2e29be29`
(seam-runtime#1544, #1360).

## Repo map

- Contract: `seam-runtime/crates/seam-api/proto/seam/api/v1/seam.proto` @ `2e29be29` (read via `git show`, never the working tree): `ServerInfoResponse` and `rpc ServerInfo` on `SeamTrust` (line anchors in the plan's header; cited by symbol here because the runtime working tree may hold another branch). Server: `DataPlaneGrpc::server_info` in `crates/seamd/src/grpc.rs`; version source `crates/seamd/src/build_info.rs` (`CARGO_PKG_VERSION`, workspace version 0.63.0).
- `python/seam_sdk/client.py` — `issuer_aid` :1258-1259 (precedent; add `server_info` after it); `_trust` `_MappedStub` :305; tenant interceptor :331-344; no-retry rule :141-146, :603.
- `python/seam_sdk/aio.py` — `issuer_aid` :971-972 (add the awaited twin); `_AioMappedStub` :82, :133.
- `python/seam_sdk/errors.py` — `UnimplementedError` :559-560; `_BY_CODE` :567-579; `map_rpc_error` :582-621; `_MappedStub` :624-643.
- `ts/src/client.ts` — `issuerAid` :1717-1719 (add `serverInfo` after it); `UnaryCallOptions` :115; `errorMappingInterceptor` wiring :884; authorize's UNIMPLEMENTED note :948-949.
- `ts/src/errors.ts` — `UnimplementedError` :353, code map :366, interceptor :384.
- `contract/rpc-manifest.txt` — `SeamTrust/IssuerAid` :71; gains `SeamTrust/ServerInfo` (Phase 3, `--write-manifest`).
- `contract/field-manifest.txt` — `IssuerAidResponse/issuer_aid` :339; gains `ServerInfoResponse/runtime_version`.
- `scripts/check-contract.sh` — probe 4 (RPC set vs manifest, header :39-49) exits 5 today; field gate exits 6 behind it (measured with a scratch `SEAM_RPC_MANIFEST`).
- `python/tests/test_client_parity.py` — set parity :28, signature parity :64 (async twin mandatory).
- `python/tests/test_authorize.py:514` — deadline matrices: sync :480 (entry :500), aio :578 (entry :603); `HangingSeam` class at `python/tests/test_authorize.py:232`, hang logic :237-244.
- `python/tests/test_field_manifest_gate.py` — exact-lag test (:1100 assert) red until Phase 3 (baseline: 1 failed, 2395 passed, 39 skipped).
- `python/tests/test_integration.py` — `test_full_round_trip` :45, `issuer_aid()` :87 (add the live version assert).
- `ts/tests/integration.test.ts` — "full round trip" :85, `issuerAid()` :111.
- `ts/tests/verify_anchor.test.ts` — `trust`-stub pattern :66-80 for the new `ts/tests/server_info.test.ts`.
- New: `python/tests/test_server_info.py`, `ts/tests/server_info.test.ts`.
- `README.md` — BSR-state block :92-104; *Data-plane surface* :602-610.
- `COMPATIBILITY.md` — adapters row :65; v0.61.1 pairing paragraph :144-150 (0.63.1 paragraph goes after it); table header :152.
- `CHANGELOG.md` — `## Unreleased` :17; bot's empty `## 0.63.0 — 2026-10-29` :19; 0.61.0 "Tagged, never published" precedent :49; shift with `scripts/shift_changelog_citations.py . 17 <delta>`, check with `python/tests/test_compatibility_citations_resolve.py`.
- `plans/README.md` — active table :14 (`_(none)_`).
- Release: `.github/workflows/release-on-runtime.yml` (framing latch :97-101, ci-ok guard :175-219); `contract/wire-framing.json:39` (`supported: 4`); `publish.yml` `promote-partner` :768; `ci.yml` `sibling-quotes` :685.
- Consumers: seam-mcp `compat.resolve` (`common/src/seam_mcp_common/compat.py`, takes a string) and `discovery._runtime_version`; seam-mcp pins `seam-sdk==0.62.0` in `common` and `onboard` pyprojects (seam-mcp is not a citation-gate sibling prefix, so no line anchors here). seam-adapters core pins `seam-sdk>=0.62.0,<0.63` (`seam-adapters/core/pyproject.toml:115`); its `issuer_aid` passthrough is `seam-adapters/core/seam_agent_core/transport_grpc.py:2146`.

PR strategy: one PR.

## server-info Phase 1 — DONE (2026-10-29)
- **Verdict:** PASS, one round (Opus; complex, so gated alone, because it fixes the public name and return type). The three minor notes were taken anyway: real credential header names in the absence check, the cause asserted as the raw unmapped error, and an empty-string test.
- **Files:** `python/seam_sdk/client.py`, `python/seam_sdk/aio.py` (`server_info`), `python/tests/test_server_info.py` (new, 8 tests), `python/tests/test_authorize.py` (both deadline lists). Also re-bound one repo-map citation line above, to keep the unbound-citation ratchet at 68.
- **Suite:** 2408 passed, with the 1 known field-manifest failure expected until Phase 3. Ruff is clean.
- **Assumptions:** Q1 (plain string) and Q2 (no comparison helper) are logged UNCONFIRMED.
- **Next:** Phase 2 (TS).

## server-info Phases 2+3 — DONE (2026-10-29)
- **Verdict:** PASS for each, one round (Opus, batched: both simple). The verifier also re-ran the router test without `errorMappingInterceptor`, and it failed as it should.
- **Phase 2 files:** `ts/src/client.ts` (`serverInfo`), `ts/tests/server_info.test.ts` (new, 5 tests). TS: typecheck clean, build clean, `.d.ts` declares `serverInfo(opts?: UnaryCallOptions): Promise<string>`, 513 pass / 0 fail.
- **Phase 3 files:**
  - `contract/rpc-manifest.txt` and `contract/field-manifest.txt`: one line each. The gate exits 0. With a line removed it exits 5 or 6, naming the line, then was restored.
  - `python/tests/test_integration.py` and `ts/tests/integration.test.ts`: the live version assertion.
  - Live against a clean `git archive 2e29be29` export: Python 12 passed / 1 known skip, TS 8 / 0 / 0 skipped. The version is `0.63.0`, and expecting 9.9.9 fails in both.
  - Python: 2409 passed, 0 failed.
- **Next:** Phase 4 (docs).

## server-info Phase 4 — DONE (2026-10-29)
- **Verdict:** PASS, one round (Opus; simple, gated alone because Phase 5 runs after merge). Its minor note was taken: COMPATIBILITY's `README.md:163` citation was re-anchored to `:166`.
- **Files:** `README.md` (BSR block line; a *Runtime version* paragraph), `COMPATIBILITY.md` (0.63.1 pairing paragraph, a table row, citation re-anchor), `CHANGELOG.md` (Unreleased Added; the `## 0.63.0` never-published line), `plans/README.md` (active row). CHANGELOG citations shifted +10 (11 citations).
- **Full local gate:** Python 2409/0, ruff clean; TS typecheck clean, 513/0; go test ok; verify cargo test/clippy/fmt clean; Java and Kotlin gradle ok; contract gate 0.
- **Next:** finalization, then /reconcile (Q1/Q2), then /ship. Phase 5 runs after merge.

## server-info Finalization (2026-10-29)
- **Round 1:** GAPS (Opus). No code defects. **Round 2:** GAPS on one item, the TS deadline test (it passed even when the caller timeout was dropped); fixed with an elapsed-time bound, now proven to fail at 2003 ms without the timeout. Everything else closed. Closed:
  - Q3 logged to ASSUMPTIONS (UNCONFIRMED);
  - the plan's top Status, and D4's `cargo metadata` text, updated to what ran (tomllib);
  - Python: a `tenant=` client sends only `x-seam-tenant`, no credential;
  - TS: a router-transport test proves `timeoutMs` fires as `DeadlineExceededError`;
  - D1's full text goes in the PR body.
- **Reconcile:** Q2 (no helper) CONFIRMED by Opus. Q1 (plain string) is a public-API one-way door, sent to Fable and then the owner. Q3 is reversible (one workflow line).
- pushed feat/server-info a956c44
- PR #308 opened: https://github.com/zer07labs/seam-sdk/pull/308
- merged #308 (`8ced15e`, 2026-10-29), all 35 checks green.
- **Phase 5 — DONE (2026-10-29).** release-on-runtime (version=0.63.1, wire_framing_version=3) run 40818857608 tagged `v0.63.1` at `c1d5684`. Publish run 40818976729 is green: internal, partner promotion, and the install-from-Cloudsmith vectors. #307 was closed by the PR, and the release evidence was posted as a comment.
- **Archived (2026-10-28, `/sweep`):** `plans/server-info.md` and `plans/operator-dpop-signer.md` moved to `plans/archive/`, with the `plans/README.md` rows. The merged remote branches `feat/server-info` and `feat/operator-dpop-signer` were deleted.

# PROGRESS — `plans/verify-a4-parity.md` (seam-sdk#316)

Checkpoint trail and repo map for bringing `verify/` to parity with seam-runtime 0.67.0 "code-health A4":
the kind/payload binding, the (b′) entry recompute under `--issuer`, and the uncovered refusal. Anchors:
seam-sdk `71d9955`; seam-runtime `origin/main` `37576658` (re-anchored from `273cd578`; `crates/seam-verify/src`
and the spec are unchanged between them); spec pin `4f70c2c4` (seam-runtime#1557, an ancestor of both). Read
runtime files only with `git show origin/main:<path>`, never from the working tree. Runtime-side defects (the
`--allow-uncovered` false green, the spec omitting the (b′) preimage) are tracked by seam-runtime#1561, referenced,
not filed here. OQ-1 is resolved, so no phase is gated.

## Repo map

- `verify/src/wire.rs`: the parse layer. `SeamEventPb` :16-86 (it lacks tags 7, 9, 14, 15, 17, 21 and 26);
  `SeamEventJson` :267-305; `Event` :433-462; the JSON re-encode for dedup identity, around :870-947; `is_link`
  :950; `is_advisory` :955-963; `ADVISORY_KINDS` :983-1004; `MODELLED_KINDS` :1029-1043.
- `verify/src/verify.rs`: the library.
  - `chain_by_tenant` :180-321 (loop :205; Phase 1 hooks the binding here).
  - `IssuerReport` :493-520.
  - `verify_authenticity_anchored` :730-1020. Loop 1 :760-820 is where Phase 2 adds the recompute. Loop 2
    :822-997 is the attestation checks, with below-window `continue` :943-950 and at-anchor :951-968. Then
    `covering == 0` :999, followed by Phase 4's uncovered refusal.
  - `verify_authenticity_by_tenant` :1044-1072.
- `verify/src/entry.rs` (new, Phase 2): the frame helper, the domain and classification tables, and the three
  preimages.
- `verify/src/main.rs`: the CLI. `usage` :32-122; `fail` :154; `io_error` :166; `cmd_chain` :215-561 (JSON :393-437,
  banners :439-452, issuer lines :493-517); flag parsing :695-748; requires-`--issuer` checks :764-777;
  chain-only checks :794-801.
- `verify/src/bundle.rs`: step 2 `verify_authenticity_anchored` :508 inherits the library refusals.
- `verify/src/lib.rs`: the public API re-exports :88-100. `IssuerReport` grows, so the crate goes 0.4.0 → 0.5.0.
- `verify/Cargo.toml`: version, and the test excludes.
- `verify/README.md`: unmodelled kinds :74-96 ("never recompute" :88-91); AUTHENTICITY :98-157; bridge absent.
- `verify/docs/seam-event.v1.md`: the pin header :1-28 (only the :6-7 "NOT YET IMPLEMENTED" note changes); (b′)
  :291; payload binds to kind :800-805.
- `verify/DECISIONS.md`: D-035 is the clean-room claim. The next entries are D-041 to D-043 (D-043 is the scoped
  provenance carve-out for the transcribed preimages).
- `verify/tests/goldens/`: four runtime goldens. Their attestations recompute under chain-attest-entry.v1. Phase 0
  adds `entry_domains*.jsonl`.
- `verify/fixtures/evidence-bundle/*/events.jsonl`: four bundles. Their attestations recompute and the binding holds.
- `verify/tests/verifier.rs` (`chain`/`chain_of` :49-73, payload-less seals), and `authenticity.rs`, `anchored.rs`,
  `truncation.rs`, `multi_tenant.rs`, `conformance.rs` (synthetic attestation helpers): the helper churn in
  Phases 1 and 3.
- `scripts/check_vendored_spec.py`: the PIN regex :107-111. It must stay green after the header edit.
- `.github/workflows/ci.yml:528-565`: the `verify` job. `.github/workflows/publish.yml:529-533`: the dispatch-only crate publish.
- Runtime reference (read-only, seam-runtime @ 37576658 via `git show`; line anchors live in the plan): the
  seam-verify crate's `entry.rs`, `main.rs`, `tests/entry_recompute.rs` and `tests/anchored.rs`, plus the
  seam-store crate's `lib.rs` / `event.rs` (the writers and `KIND_CLASSIFICATION_CONTRACT`).

## Checkpoints

- Plan written. No phase started. Owner fork OQ-1 is open.
- Plan review round 1: REVISE (9 items + Fable on OQ-1), all applied to the plan; see its `## Plan review`.
  - **OQ-1 resolved → (b) ∥ (a)** by Fable; owner input not needed. Phases 2–3 transcribe from runtime
    `entry.rs` @ `37576658` under the D-043 carve-out (expires when the spec carries the tables; tripwire test on
    `seam.audit.management.v1`). The owner checkpoint is the `publish-verify` dispatch.
  - Runtime anchor moved to `37576658`. Runtime answers 1–10 folded into OQ-RT-1..10.
  - seam-runtime#1561 referenced as the runtime-side fix (spec preimage gap, `--allow-uncovered` false green, the spec
    text calling `context_recalled`'s actor "empty"). This repo's `--allow-uncovered` exits 2 (OQ-2 resolved).
- Plan review round 2: REVISE (4 precise items) applied directly; plan **SOUND**. See `## Plan review`.
- PR strategy: PR A = P0+P1 (vectors + payload binds to kind); PR B = P2–P5 as one unit (splitting would ship a
  green over unrecomputed entries or refuse genuine streams). Branch for PR A: `feat/verify-a4-kind-binding`.
- **P0 DONE** (2026-10-30). Verifier: Opus, PASS in 1 round. The gap it noted (the window and anchor never verified together) was closed with `the_window_authenticates_from_its_anchor`.
  - Captured from a `git archive 37576658` export of the runtime (zz_capture tests in the export only).
  - AIDs: 21×32 → `aid:pubkey:1UIH2hlJd9z0atv-wrwudbUtWopCGE_t_cAAJPDj6No`; ISSUER_SEED 07×32 → `aid:pubkey:6kpsY-KcUgq-9VB7Ey7F-ZVHdq6-vnuSQh7qaRRG0iw`.
  - Files: `verify/tests/goldens/{entry_domains.jsonl, entry_domains.window.jsonl, entry_domains.anchor.json, entry_domains.swapped-attestation.json, .gitattributes, README.md}`, `verify/tests/entry_vectors.rs` (8 tests).
  - Next: P1, executing in parallel in a worktree.
- **P1 DONE** (2026-10-30). Verifier: Opus (complex phase, solo), PASS in 1 round. Two minor gaps closed in the same commit:
  - an `--json` refusal test;
  - unmodelled JSON slots now accept only an object (a scalar or array is malformed, as in the runtime's decoder).
  - Built in a parallel worktree and cherry-picked. Full suite: 182 passed. All 4 bundle fixtures verify.
  - Files: `verify/src/{wire,verify,lib}.rs`, `verify/tests/{kind_payload.rs (new), support/mod.rs (new), bundle, verifier, anchored, authenticity, multi_tenant, truncation}.rs`.
  - Assumption logged: spec-written v4 test helper.
  - Next: ship PR A (P0+P1), then P2.
- pushed feat/verify-a4-kind-binding e97b740; PR #320 opened: https://github.com/zer07labs/seam-sdk/pull/320
- merged #320 (861e977)
- **P2 DONE** (2026-10-31). Verifier: Opus (complex phase, solo), PASS in 1 round. No gaps.
  - The transcription matches runtime `entry.rs` @ 37576658 byte for byte: domains, table, classification map, framing.
  - Recompute is structurally before every attestation check: loop 1 runs before loop 2.
  - 201 tests pass.
  - Files: `verify/src/{entry.rs (new), verify, wire, lib}.rs`, `verify/tests/{entry_recompute.rs (new), support/mod.rs, authenticity.rs, entry_vectors.rs}`.
  - Uncovered entries are counted but not yet refused (Phase 4). PR B stays one unit.
  - Next: P3.
- **P3 DONE** (2026-10-31). Verifier: Opus (complex phase, solo), PASS in 1 round.
  - Both preimages match the runtime byte for byte. The classification contract matches all 11 rows.
  - Mutation checks confirmed the below-base and in-window tests are real.
  - 217 tests pass.
  - Files: `verify/src/{entry,verify}.rs`, `verify/tests/{entry_recompute, support/mod, multi_tenant, anchored, conformance, authenticity, truncation}.rs`.
  - Next: P4.
- **P4 DONE** (2026-10-31). Verifier: Opus (complex phase, solo), PASS in 1 round.
  - The verifier ran the CLI on an uncovered stream: no VERIFIED or AUTHENTICATED on any exit-2 path.
  - The prior binary showed `CHAIN AUTHENTICATED` on that stream, so this closes a real false green.
  - JSON key set unchanged (key-path hash identical).
  - Optional tightening applied: `AuthOptions` is `#[non_exhaustive]` with a constructor.
  - 229 tests pass.
  - Files: `verify/src/{main,verify,lib,bundle}.rs`, `verify/tests/{entry_recompute,bundle,multi_tenant,erasure_cert,entry_vectors}.rs`.
  - Next: P5.
- **P5 DONE** (2026-10-31). Verifier: Opus. Round 1 GAPS:
  - spec citations stale after the +2 header shift;
  - D-042's runtime no-op overclaim;
  - the bridge wording;
  - a stale test message.
  - Round 2: PASS.
  - 230 tests pass; citations 631; python 2416.
  - Files: `verify/{README.md, DECISIONS.md, docs/seam-event.v1.md (header), Cargo.toml, Cargo.lock, proto/…/seam_event.proto, src/{lib,main,verify,bundle}.rs, tests/{entry_recompute,bundle,verifier}.rs}`, `CHANGELOG.md`, plus citation shifts.
  - Next: finalization.
- **Finalization** (2026-10-31).
  - Full local gate green:
    - verify: 230 tests, clippy, fmt;
    - python: 2416;
    - scripts: 720;
    - check-contract: 0;
    - vendored specs: OK via gh;
    - ruff: OK.
  - Final Opus verify over `main...HEAD`, round 1: GAPS, one item. `IssuerReport` and `Uncovered` were not `#[non_exhaustive]`, though the plan's Long-term posture required it. Fixed, and the CHANGELOG states it.
  - The verifier compared main's verifier with this branch on all goldens and bundles: exit codes, stdout and `--json` are identical, apart from the two new `--issuer` report lines.
- pushed feat/verify-a4-recompute 5c2b9b9; PR #321 opened: https://github.com/zer07labs/seam-sdk/pull/321
- merged #321 (960a3f3); #316 closed

## outcome-reward-metrics (waves outcome-ingestion W3, 2026-11-02)

- Plan: `plans/archive/outcome-reward-metrics.md` — 3 phases (P1 Python, P2 TS, P3 docs), one PR. No proto or manifest change (BP-2a fields in the BSR since 0.71.0; contract gate exits 0 after `make generate`).
- Release sequencing D-W3-1: merge held until the runtime BP-2c train PR is merged or about to merge.
- P1 DONE, P2 DONE, P3 DONE (2026-11-02). One Opus verify over P1-P3 (batched): GAPS ×2 (OverflowError on 10**400; a plan citation), fixed in 7bc8a5d.
  - Live: gate-off path against seamd:main 0.72.0 (docker); gate-on path against a seam-grpc 0.73.0 built from a git-archive export of seam-runtime feat/bp-2c @ 432b4421 (features `enroll.kind, outcome.observed_at, outcome.reward_metrics`) — the Python and TS integration suites pass on both.
  - Spec re-pinned @ 432b4421 tracking feat/bp-2c (12bc5be). Reconcile: no UNCONFIRMED entries (D-W3-1..3 in DECISIONS.md are reversible, Opus-settled).

## spec-pin-0.74.0 (waves outcome-ingestion W13, 2026-11-04)

- Cause of the v0.74.0 publish refusal (run 41696842485, #332): `ci-green` read three red `ci-ok` runs on ba7c78c (main, `v0.74.0`, `go/v0.74.0`). Each failed on one job, `spec pin`: `verify/docs/seam-event.v1.md` still declared `tracking feat/bp-2c`, but #1591 had landed on runtime main (e1c74b7), and the runtime 0.74.0 train (#1600, e69914aa) then amended the spec 21 minutes before the SDK release commit. The gate was right: the copy was stale against the published contract.
- Fix: re-vendored @ e69914aa (wording only, no tag, digest or vector change), and dropped the tracking declaration. `check_vendored_spec.py --from gh` is OK on all three copies. Python: 2542 passed. Contract gate: exit 0. verify: `cargo test` green.

## bp8-allocation-view (waves branchpoint W3, 2026-11-08)

- Plan: `plans/archive/bp8-allocation-view.md`, 5 phases (P1 Py, P2 TS, P3 verify AC6, P4 docs, P5 CI-cost). One PR, branch `feat/bp8-allocation-view`.
- Main is red: the contract gate exits 6 on the 0.76.0 stubs. This PR fixes it.
- Repo map:
  - `python/seam_sdk/_seal.py:73-163`: the decoder precedent (WITHHELD).
  - `python/seam_sdk/__init__.py:12,180-183`: exports.
  - `client.py:~1140`, `aio.py:~863`: get_decision docs.
  - `python/tests/test_seal_attestation.py` and `fixtures/seal_attestation_cases.json`: the table precedent, shared with TS.
  - `ts/src/client.ts:540-664`: sealAttestationOf.
  - `ts/src/index.ts:64-90`: dual-declared names comment, pinned by `python/tests/test_shadowed_names_comment.py`.
  - `ts/tests/seal_attestation.test.ts:1-6`: reads the Python fixture.
  - generated TS `Allocation` message (in `ts/gen`): budgetEpoch is a bigint.
  - `contract/field-manifest.txt`: sorted entries; `scripts/check-contract.sh:634-681` holds `--write-manifest`.
  - `verify/tests/bundle.rs:1-41`: fixture provenance rule; fixtures in `verify/fixtures/evidence-bundle/`.
  - `COMPATIBILITY.md:249-269` (seal row at line 183), `README.md` "Explaining a sealed record".
  - `.github/workflows/ci.yml`: 14 jobs, all blacksmith-4vcpu, ci-ok job `ci-ok`.
  - `.github/workflows/publish.yml:63` and `.github/workflows/release-on-runtime.yml:181` read ci-ok by SHA (off-limits).
- PR strategy: one PR (feat/bp8-allocation-view). Why: the manifest fix is what turns main green and unblocks the 0.76.0 release, and the owner brief requires the CI pass in the same PR. Risk: P1 and P2 complex (public API); P3+P4 batched simple; P5 simple.
- 2026-11-08 P1 DONE: PASS (Opus verifier, solo, since it is a complex public-API phase), 1 round. The gaps were minor (add a 0.0001 propensity case, an unknown-7-with-payload case, and sort the import) and were closed before the commit. Files: `python/seam_sdk/_allocation.py` (new), `python/tests/test_allocation.py` (new), `python/tests/fixtures/allocation_cases.json` (new, 24 cases), `__init__.py`, `client.py`, `aio.py`, `test_integration.py`, `test_field_manifest_gate.py`, `contract/field-manifest.txt` (+24/-0). Results: contract gate 0; ruff clean; pytest 2601 passed. Next: P2 (TS).
- 2026-11-08 P2 DONE: PASS (Opus verifier, solo: complex public API), 1 round.
  - Gaps, all minor and closed before the commit:
    - an explicit JS non-carrier test;
    - TSDoc now states that a `null` view throws;
    - TSDoc carries the "operator alteration breaks the chain re-verify" sentence;
    - re-anchored `PROGRESS.md:163` (`confidence`, now `ts/src/client.ts:1896`).
  - Files: `ts/src/client.ts` (allocationOf + interfaces after sealAttestationOf), `ts/src/index.ts` (EIGHT dual-declared names), `ts/tests/allocation.test.ts` (new; reads the Python fixture), `ts/tests/integration.test.ts`.
  - The client.ts insertion shifted citations by 149: `COMPATIBILITY.md:739,820` and `PROGRESS.md:160,162` were re-anchored.
  - Results: TS typecheck/build clean, 567 tests pass; pytest 2601 passed.
  - Plan drift: `test_shadowed_names_comment.py` needed no edit, because it derives the count word.
  - Next: P3 + P4 (batched simple).
- 2026-11-08 P3+P4 DONE (batched simple, Opus verifier, separate verdicts).
  - Round 1: GAPS on both.
    - P3: the doc comment was displaced by the `sealed_field` helper; the provenance overstated what proves the trailer is present; the ISSUER doc missed `allocated`.
    - P4: the README example lacked a `None` guard and the field list omitted `snapshot_id`; "ciphertext's digest" became "chained `ciphertext_digest`"; the aio import note.
  - Round 2: P4 PASS. P3 had two comment-only residuals (both trailing `remove_dir_all` calls; the inline distinctness comment), fixed verbatim as the verifier worded them; the final cumulative verify re-checks them.
  - Files: `verify/fixtures/evidence-bundle/allocated/` (new, 5 files), `verify/tests/bundle.rs`, `README.md`, `COMPATIBILITY.md`, `CHANGELOG.md`, `DECISIONS.md` (D-BP8S-1..6).
  - Results: verify cargo test/clippy/fmt green; pytest 2603 passed; `scripts/test_*.py` 720 passed.
  - Next: P5 (CI cost).
- 2026-11-08 P5 implemented (CI-cost pass 2). 13 `ci.yml` jobs plus registry-drift and framework-coinstall moved to blacksmith-2vcpu; `integration` stays 4vcpu. `docs/ci-cost.md` (new), DECISIONS D-CI-RUNNER and D-CI-PATHS, ASSUMPTIONS A-BP8S-2, DEFERRED (owner lever: revert #279). `scripts/test_ci_gate.py` 68 passed; actionlint findings unchanged (5 existing, before and after). The P5 verdict is folded into the final cumulative verify; the PR run's per-job durations go into the doc before merge (AC3).
- 2026-11-08 Finalization: full local gates green (ruff; pytest 2603; TS typecheck/build, 567 pass 0 fail; go; verify test/clippy/fmt; contract gate exit 0; scripts 720). Final Opus verify of the cumulative diff: (B) P3 residuals PASS, (C) whole feature PASS, (A) P5 GAPS, doc-only: the durations table was missing, the GitHub-hosted saving was overstated, and the #279 date. All three fixed with the verifier's numbers. /reconcile: A-BP8S-1 and A-BP8S-2 CONFIRMED by Opus (reversible tier). Next: /ship, a draft PR.
- pushed feat/bp8-allocation-view 802b31e; PR #338 opened (draft): https://github.com/zer07labs/seam-sdk/pull/338
- PR #338 CI green (run 42534222847); 2vcpu durations recorded in docs/ci-cost.md (P5 AC3); all jobs under 60 s.

# PROGRESS — plans/archive/384-clearance.md (wave 2026-11-21 W1: #384 clearance, #391 flake)

Branch `feat/384-clearance-391-flake` off `009728f`. One PR.

## Repo map (anchors at 009728f)

- `python/seam_sdk/client.py`: `_credentialed_call` :637-712 (send(None) with no signer :686; first send :689-693; #275 retry :705-709); `get_decision` ~:1220, `replay_decision` :1238-1253, `get_commitment_proof` :1520-1536, `verify_decision` :1538-1572 (forwards credential/timeout :1561).
- `python/seam_sdk/aio.py`: `_credentialed_call` ~:390; `replay_decision` :917-932, `get_commitment_proof` :1164-1180, `verify_decision` :1182-1210.
- `python/seam_sdk/admin.py:81-92`, `python/seam_sdk/__init__.py:29-33`: constant + frozenset export precedent (`ENROLMENT_KIND_*`). `python/seam_sdk/admin.py:574-577`: ValueError precedent.
- `python/seam_sdk/_seal.py:46-49`, `python/seam_sdk/_allocation.py:45-48`: "sends no x-seam-clearance" docstrings.
- `python/tests/test_credential_wiring.py:60-86`: recorders + default-wire pins. `python/tests/test_credential_refresh.py:114`: retry harness.
- `ts/src/client.ts`: `CredentialedCallOptions` :139-146; `call()` :175; `credentialedCall` :1375-1406; `getDecision` :1940, `replayDecision` :1949, `getCommitmentProof` :2008, `verifyDecision` :2210-2215; clearance docs :507-508, :678-679. `ts/src/admin.ts:116-132`: union/set + InvalidArgumentError precedent. `ts/tests/unit_plumbing.test.ts:88`.
- `go/routing/routing.go` + `go/routing/routing_test.go:27-75`: metadata helper + raw-invoke test pattern (gen stubs are outside the go module).
- `java/src/main/java/com/zer07labs/seam/TenantRouting.java:33-90`, `java/src/test/java/com/zer07labs/seam/TenantRoutingTest.java:45-120`; `kotlin/src/main/kotlin/com/zer07labs/seam/TenantRouting.kt:26-60`, `kotlin/src/test/kotlin/com/zer07labs/seam/TenantRoutingTest.kt:62-88`: interceptor + in-process test pattern. `grpc-stub` is test-only.
- `COMPATIBILITY.md` §4 :345, identity table :367-380 (`x-seam-tenant` row :375). the `DEFERRED.md` #273 Q2 line (removed by P6). `CHANGELOG.md:17` Unreleased.
- `python/tests/test_compatibility_citations_resolve.py`: checks file:line citations in COMPATIBILITY/DECISIONS/PROGRESS (slack 3), incl. this section; use repo-relative paths.
- Release: `.github/workflows/release-on-runtime.yml` (version must equal the runtime's), `publish.yml` (v* tag).
- #391: `scripts/test_release_refire_gate.py` ~:569.

## Phase log
PR strategy: one PR (brief: one PR per unit; phases are additive per-language, no landing-order seam).
Risk tiers: P1 simple · P2 complex (Python public API + credentialed send path) · P3 complex (TS public API + send path) · P4 simple · P5 simple (new self-contained helpers, batched gate) · P6 simple (docs; citation tests).
- 2026-11-20 P1 (#391): PASS, 1 round, Opus verifier (simple phase, solo because P2 is complex). Root cause: SIGPIPE from the `buf` stub not draining `--token-stdin` under pipefail. Files: `scripts/test_release_refire_gate.py`, `plans/archive/384-clearance.md`. Optional verifier notes were not acted on (out of scope): two refusal tests don't check which gate refused. Next: P2.
- 2026-11-20 P2 (Python): PASS, 1 round, Opus verifier (complex, so it gated alone). `clearance=` on get_decision/replay_decision/get_commitment_proof/verify_decision, sync and aio; `_clearance.py`; exports; `_seal.py`/`_allocation.py` docstrings; `tests/test_clearance.py` (155 tests). Suite: 3010 passed, 42 skipped, 1 deselected (environmental adapters-pin quote). Nits not acted on: aio docstrings, a test for a bound agent with no credential (same code path). README :701 goes to P6. Next: P3.
- 2026-11-20 P3 (TypeScript): PASS, 1 round, Opus verifier (complex, so it gated alone). `DecisionReadOptions.clearance` on getDecision/replayDecision/getCommitmentProof/verifyDecision; `ts/src/clearance.ts` (labels, `CLEARANCES`, `CLEARANCE_HEADER`, check/with helpers); root exports; SealAttestation/AllocationView docs; `ts/tests/clearance.test.ts`. 21 `ts/src/client.ts` citations re-pointed. Gates: typecheck, build, 674 tests (656 pass, 0 fail, 18 skipped). Verifier nits closed: a BigInt or circular value gives InvalidArgumentError, and a type-level pin. A bound-agent test was not added (same signer path). Next: P4+P5 (batched).
- 2026-11-20 P4 (Go) + P5 (Java/Kotlin): PASS, batched gate (both simple), Opus verifier, 1 round, separate verdict per phase. P4: `go/clearance` (`NewContext` copy-then-Set, `Parse`, `ErrClearance`), 7 raw-invoke wire tests, `go/README.md` bullet. P5: `Clearance` enum + `interceptor()` (removeAll+put) in Java and Kotlin, 5 in-process tests each; gradle green for both. Non-blocking notes are recorded in the plan Status lines. Next: P6 docs.
- 2026-11-20 P6 (docs): PASS, Opus verifier, 2 rounds. R1 GAPS: PROGRESS :5379/:5410 not re-pointed; remap had rewritten historical repoint values in PROGRESS :4559-4574 (restored); plans/README.md:44 re-pointed. Files: COMPATIBILITY, README, CHANGELOG (Unreleased), DEFERRED (#273 Q2 removed), DECISIONS (Q2 superseded + #384 D1-D6), ASSUMPTIONS (Q2 superseded), PROGRESS, plans/README. Finalization gates all green: py 3010 pass (1 known env fail), ruff, ts 656/0, go, java, kotlin, contract exit 0. Next: whole-feature verify.

# PROGRESS — plans/archive/399-option-selection-0105.md (wave 2026-11-21 W5: #399)

Branch `feat/399-option-selection-0105` off `c43a8cd`, worktree. One PR. Release target 0.106.0 via release-refire (#401); #400 superseded.
## Phase log
PR strategy: one PR. Risk tiers: P1 simple · P2 simple (batched gate). No Fable phases.
- 2026-11-21 P1 (wire + tests + manifest): 5ccaa67. Pass-through decision (DECISIONS 2026-11-21); test_selection_view.py (4), 2 TS tests; manifest +3; contract gate exit 0.
- 2026-11-21 P2 (docs): CHANGELOG Unreleased, COMPATIBILITY pairing (no SDK 0.105.0; 0.106.0 pairs with runtime 0.105.0/0.106.0). CHANGELOG citations shifted +18 via scripts/shift_changelog_citations.py. Gates: py 3014 pass/42 skip, ruff, ts 707/0, go, cargo test+clippy+fmt, java, kotlin, contract 0. Next: batched Opus verify (P1+P2) + final verify.
- 2026-11-21 Batched verify P1+P2 (fresh Opus): GAPS round 1 — COMPATIBILITY:47 0.33.2 citation (wrong since base) → :1190; DECISIONS:2054/PROGRESS:4072 :2237 → :2235; plan archived. Fixed; re-ran gates.
- PR #402 merged 1c1dde4 (CI 21 pass / 1 skip). Runtime 0.107.0 (seam-runtime#1837, no proto change) shipped during CI; its dispatch released SDK v0.107.0 (993f120) carrying #399. release-refire refused #400/#401 as superseded. Docs said 0.106.0 → corrected in docs/399-release-is-0107.

## flows-w2-clients (waves flows W2, 2026-11-22)

Plan: `plans/archive/flows-w2-clients.md`. Five port branches built in parallel worktrees, merged into
`flows-w2/clients`, then one integration fix (0e1a2a2: absent trailers mean none under v6 in every port).
Local gates on the merged tree: Python 3207 passed / 73 skipped; TS 729 passed / 0 failed; Go, Java,
Kotlin green; `verify/` cargo 286 passed, clippy and fmt clean; ruff clean;
`STREAM=1 EVENTS=1 ./scripts/check-contract.sh` exit 0. seam-mcp CI-cost pass shipped separately as
seam-mcp#161 (acfe00d3). Deferred items and their blockers: DECISIONS 2026-11-22 Flows W2 entry.


## flows-w5-prevendor-1910 (waves flows W5, 2026-11-24)

Plan: `plans/archive/flows-w5-prevendor-1910.md`. Branch `flows-w5/prevendor-1910`, one PR. P1 vendor (proto, spec,
`chain_manifest_vectors.json` at rt#1910 `a196a6c1`; spec-pin OK via gh), P2 `verify/` CHAIN_MANIFEST v2
(seam-verify 0.7.0), P3 event-field manifest 169→171 + docs. Local gates against `a196a6c1`
(`make generate-local` from an export): Python 3246 passed / 73 skipped; scripts 773 passed; ruff clean;
TS fail 0; Go, Java, Kotlin green; `verify/` cargo 305 passed, clippy and fmt clean; independence 0;
`STREAM=1 EVENTS=1 ./scripts/check-contract.sh` exit 0. CI's contract job reads BSR `main` and stays at
exit 8 until rt#1910 merges and pushes; merge after that (DECISIONS 2026-11-24).

## sec-461-jti-binding (waves scale-retention-authorize, 2026-11-26)

seam-sdk#461: the evidence-grade TCT check binds `jti` to the chained record's `decision_id` + `sealed_at` in the
Rust verifier (seam-verify 0.10.0), Python, TS, Go, Java and Kotlin. Each language is tested against
`conformance/tct_sealed_at_vector.json`, including `replayed_onto_another_record`, and against the runtime's `jti`
known answer. The Rust bundle test re-mints a genuine seal for another record and expects a step-4 refusal. A
mutation run with the `jti` check disabled fails it. `verify/docs/evidence-bundle.v1.md` is re-vendored @
`acbecf604` (seam-runtime#2122) and re-pinned to runtime main @ `1603764cb` after it merged.

## r5a-call-sig-v4 (waves scale-retention-authorize, 2026-11-28)

`call_sig` v4 replaces v3 in Python, TS, Go, Java and Kotlin (plan `plans/archive/r5a-call-sig-v4.md`). Phases 1-2 are
DONE in one verify round each. `conformance/call_sig_v4_payload_vector.json` is byte-identical to runtime
`97f38c09`, and all 15 cases pass in every language. Python 3383 passed; the one local failure is the
sibling-quote check reading a stale `../seam-adapters` (origin/main carries the quote). TS: 0 failures. Go, Java
and Kotlin are green. `STREAM=1 EVENTS=1 ./scripts/check-contract.sh` exits 0. `wire-framing` `supported` is 4.
`SEAM_RUNTIME_BUILD_REF` = `lanes/lane-1-r5` (c33a08518). The live Python and TS suites are green against a
local build of it. The merge is BLOCKED until the leader says R5 is in the queue.

## r5b-get-authorize-record (waves scale-retention-authorize, 2026-11-29)

`GetAuthorizeRecord` (runtime R5b, seam-runtime#2174 @ `4ee4d273a`, seamd 0.153.0). Plan:
`plans/archive/r5b-get-authorize-record.md`. One phase, DONE.
- Python (sync + aio) and TS client calls, with typed `AuthorizeRecordNotFoundError` and
  `AuthorizeRecordUnavailableError` (bounded-retryable).
- Go, Java and Kotlin classifiers; the `feature_flag.authorize_records` advert constant.
- Manifests +13. The 0.134→0.145 seam-adapters quote is re-pinned.

Local gates:
- Python 3421 passed / 78 skipped. TS 777 pass, 0 fail.
- Go, Java and Kotlin green.
- scripts 773 passed. Sibling quotes OK. Independence 0.
- `STREAM=1 EVENTS=1 ./scripts/check-contract.sh` exit 0.
- Live Python 16 passed and TS 11 passed against a seam-server built from a `4ee4d273a` export, including the new
  R5b miss tests.
- Opus verify, round 1: FAIL on docs only. The claim that a shredded tenant answers `UNAVAILABLE` was wrong:
  at `4ee4d273a` a shredded tenant's `KeyUnavailable` is a miss (`NOT_FOUND`). The docs were reworded in
  five languages and the three tracked docs, and every gate re-ran green. The code was found correct
  (retype scope, pickling, `is_retryable` side effects, nil handling, citations).
- CI round 1 on #489: `spec-pin` was red because R5b also reworded `seam-event.v1.md` (`outcome` /
  `record_stored` set together). Re-vendored the whole file at `4ee4d27`. The change is wording only: the
  verifier carries both fields and asserts neither, so seam-verify is unchanged. pytest 3421 passed, verify
  cargo 0 failed, and the spec gate is OK via gh.

## w12-stage-b-t1 (waves scale-retention-authorize wave 12, 2026-11-30)

Stage B T1 contract train step 3: SDK on runtime 0.162.0 (seamd-v0.162.0, #2233 SB-F1). Plan:
`plans/archive/w12-stage-b-t1.md`. Branch `w12/stage-b-t1` in worktree `../seam-sdk-wt-w12`, cut from origin/main
`729c7dc` (v0.159.0). PR strategy: one PR (P1–P5) + release 0.162.0; verify v7 = second PR after hub wave 30
(leader ruling A).

Repo map:
- `python/seam_sdk/client.py` / `aio.py` — session clients; `run_decision` :766/:481, `open_session` :816/:506, `_decision_of` :147-154.
- `python/seam_sdk/ids.py` — session/decision id helpers (v4|v7|token today, v1 decision id only).
- `python/seam_sdk/errors.py` — status classes, `_BY_CODE` :676-688 (no ABORTED), `is_retryable` :607.
- `python/seam_sdk/retry.py` — `load_shed_retry_classifier` :56, `with_session_retry` :99/:159.
- `python/seam_sdk/_flow.py` — `flow_ref_of` pattern for `locator_of`.
- `ts/src/{client,ids,errors,retry,flow,index}.ts` — TS twins (client `runDecision` :1514, `openSession` :1547, `decisionOf` :2314).
- `go/routing`, `java/.../TenantRouting.java`, `kotlin/.../TenantRouting.kt` — classifier homes; no session client.
- `contract/field-manifest.txt`, `contract/event-field-manifest.txt`, `scripts/check-contract.sh` — contract gate.
- `verify/docs/seam-event.v1.md` + `scripts/check_vendored_spec.py` — stale vendored spec (pin `4ee4d27`).
- `conformance/` — shared vectors; per-language loaders (py `test_conformance.py`, ts `conformance.test.ts`, go `crypto_test.go`, java/kotlin `ConformanceTest`).
- `verify/src/bundle.rs:1053-1071`, `verify/src/commitment.rs:829` — PR 2 (v7) scope, untouched here.

Checkpoints:
- plan written; phases P1–P5 TODO.
- P1+P2 DONE (one commit, as P2 builds on P1's regenerated stubs). Verify round 1 FAIL x3 (huge sandbox version crashed int(); TS decisionOf v2 untested; Env not refused first), all fixed; round 2 PASS. Tier: Opus.
- P3 DONE 2026-11-30T11:37:22Z: refusal classifiers in all five languages; Opus verify PASS round 1.
- P4 DONE 2026-11-30T11:51:44Z: StepJournal + Stage B retry arms (Python sync/async, TS); Opus verify PASS round 1 (skip-logic test and budget wording added after).
- P5 DONE 2026-11-30T11:51:44Z: CHANGELOG Unreleased, COMPATIBILITY 0.162.0 section, docstrings, citation re-anchoring; all local gates green (pytest 3597, TS 817, go, java, kotlin, cargo test/clippy/fmt, contract exit 0, vendored spec current).
- Final verify FAIL x1 (Gate act-by row claimed live; split to F3), fixed with README ids section and COMPATIBILITY §4 id/locator rows.

## L5-dx-sdk (2026-12-05, `plans/archive/l5-dx-sdk.md`)
- P1 DONE: `conformance/gate_request_vectors.json`; Python 134 + TS 6 replays green (today's behaviour).
- P2 DONE: Go `lifecycle` (vectors + Go map types, copies, zero values).
- P3 DONE: Java `GateRequest` (9 tests). P4 DONE: Kotlin `GateRequest` (9 tests).
- P5 DONE: README (root + go), CHANGELOG Unreleased, DECISIONS D-L5DX.

# PROGRESS: plans/spec-refresh-erasure.md (2026-12-11)
Branch `chore/spec-refresh-erasure`. PR strategy: one PR, one phase.
Repo map: `verify/docs/seam-event.v1.md` (the copy), `scripts/check_vendored_spec.py` (the gate), `release-on-runtime.yml`.
- P1 DONE: spec re-pinned to runtime `40cbcc066`, text only. Tier: Opus. No assumptions logged.
- Next: ship; let v0.241.0 re-fire (#554) and tag before merging #553.

# PROGRESS: plans/sdk-readers-v7.md (2026-12-21)
Branch `fast-decisions/sdk-readers`. PR strategy: one draft PR.
Repo map: `ts/src/commitment_reader.ts`, `go/crypto/commitment_proof.go`, Java and Kotlin `CommitmentProof`,
`python/seam_sdk/crypto.py`, `verify/src/commitment.rs`; shared cases `conformance/v7/commitment_proof_cases.json`.
- Python, `seam-verify`, Go, Kotlin, Java and TypeScript read v7: DONE.
- Shared proof cases replayed in all six languages: DONE.
- Fresh Opus review: three code faults (Go text repair, Java stack overflow, Rust seal kind), fixed red-first: DONE.
- Audit 174 (runtime rule decides, else the stricter one; 160 shared cases, 22 token cases): DONE.
- Next: digest v8, when its vectors arrive. It is one new row in each language's field table.

## Audit 183 repairs (#572) — 2026-12-21
Status: DONE locally. Strict Ed25519 in one helper per language and the CI guard `scripts/check_strict_ed25519.py`;
the env and selection rules in the shared content check of every v7 reader; F1 parsed-input walk (TS, Python);
Rust voters before the person route; 178 shared cases run as text and parsed in all six. Each new test seen red
with the repair taken out (or on the old head) and green with it.

## Audit 185 reader traps (#576) — 2026-12-21
Status: DONE (draft PR #576; it stays a draft until the v8 vectors are in the hub golden list). All seven traps are checked
with a test in every language. Three gaps were fixed: Python null `raw`, seam-verify exit codes 3 and 4, and the Rust
library's splice refusal for a listed certificate. The runtime's order for unknown_item is kept (DECISIONS.md).

## Audit 188 repairs (#576) — 2026-12-22
Status: DONE (draft PR #576). F1 to F7 repaired, each with a test seen red first; F1 and F2 tested in all six
languages, F4 (the last 808 ms of i64) in all six. F8 points 1 and 2: comments corrected, a part-proof check answers
false and never throws, plain length 1 to 16,777,216 in every language. Decisions in DECISIONS.md.
