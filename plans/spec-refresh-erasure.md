# Refresh the vendored seam-event.v1 spec (runtime e3bed5be0, 40cbcc066)

## Context
- `verify/docs/seam-event.v1.md` is pinned at runtime `8704aad92`. Runtime main changed the spec in `e3bed5be0`
  (#2561, erased subjects) and `40cbcc066` (#2613, HTTP redrive by locator). `scripts/check_vendored_spec.py --from gh`
  reports CURRENCY on this file only; `evidence-bundle.v1.md` and `docs/specs/mgmt-dpop.md` are current.
- It blocks `ci-ok` on every PR (#553), and both release runs of 2026-12-11 (48773561769, 48901199927) failed on the
  same step, "the vendored specs, fresh against the runtime as it is now" (`release-on-runtime.yml:267`).
- The new text describes runtime reader behaviour on a Raft cell, with no `seam.event.v1` tag, digest or vector change.
  - Verifier: no code path requires `flow_seq` contiguity; it is identity only (`verify/src/wire.rs:139`,
    `verify/src/verify.rs:3080`). The spec keeps saying no production reliance may rest on a Raft export yet.
  - Clients: `python/seam_sdk/admin.py:919` and `ts/src/admin.ts:750` return the runtime's outcomes unchanged, and
    already document `not_found`. They use gRPC, not HTTP redrive. Locator inputs belong to draft #525.

## Phases
### Phase 1: re-vendor
- **Status:** DONE (no divergence)
- **Delivers:** a verbatim, current copy; green `spec pin`.
- **Depends on:** nothing.
- **Files:** `verify/docs/seam-event.v1.md`, this plan.
- **Approach:** whole-file copy of the runtime body at `40cbcc066` under an updated pin header, prior pin kept as
  history. Rejected: editing the copy by section, relaxing the check.
- **Edge cases:** the runtime may move the spec again before merge; re-run the check just before merging. Added lines
  may shift line citations, so the full Python suite runs before push.
- **Acceptance criteria:** `check_vendored_spec.py --from gh` exits 0; `STREAM=1 EVENTS=1 ./scripts/check-contract.sh`
  still exits 0; `git diff --name-only origin/main`
  lists only the two files above and `PROGRESS.md`.
- **Tests:** full Python suite, `scripts/` guards, `cargo test` in `verify/` (tests read the vendored copy).
- **Docs:** none. `CHANGELOG.md` is client-facing only, and #541 and #549 added no entry for a re-pin.

## Long-term posture
No one-way door. The cause (no trigger when the runtime spec moves) gets an issue, not a build here.

## Enterprise concerns
Merging unblocks the normal release workflow; the owner has accepted the resulting publish. Rollback is a revert.
Green main CI re-fires the refused v0.241.0 (#554), and the release refuses if main moves while its commit's CI runs.
So merge nothing else, #553 included, until the tag is published.

## Open questions
None.

## Plan review
Round 1 (fresh Opus): REVISE, one small fix; text-only conclusion confirmed against verifier and clients. Applied: no
`CHANGELOG.md` entry (it would shift cited lines), the merge order above, a falsifiable file-list criterion.
