# R5b — `GetAuthorizeRecord` in all five languages, released with runtime 0.153.0

Waves unit `r5b-sdk` of plan `scale-retention-authorize` (leader seam-runtime-31). Brief:
`.waves/scale-retention-authorize/briefs/r5b-sdk-get-authorize-record.md`. Runtime: seam-runtime#2174 merged at
`4ee4d273a`, released as seamd 0.153.0. Contract: `seam.proto` `GetAuthorizeRecord`, `AuthorizeRecordView`, `Proof`
@ `4ee4d273a`. Spec: `docs/specs/authorize.v1.md` "Reading an Authorize record back".

## Why now

The 0.153.0 release dispatch was refused by the fresh contract gate (exit 5): the verb is on the BSR and on no
hand-written client (release-pending issue #488, run 46275993127). This change is that remedy. When main is
green, `release-refire.yml` re-dispatches 0.153.0, and that is the normal release flow.

## Shape (leader-approved, DECISIONS 2026-11-29)

- Python (sync + aio) and TS: `get_authorize_record` / `getAuthorizeRecord`, a credentialed read.
- Typed results by status code: `AuthorizeRecordNotFoundError` (NOT_FOUND) and `AuthorizeRecordUnavailableError`
  (UNAVAILABLE). The second is `is_retryable`, bounded by the retry helpers' caps, and possibly permanent.
- Go, Java and Kotlin: classifiers beside WRONG_CELL / REFUSAL_UNRECORDED. These shims have no client.
- Advert constant `WIRE_FEATURE_AUTHORIZE_RECORDS` in Python and TS, the only SDKs that read `wire_features`.
- COMPATIBILITY.md: minimum runtime 0.153.0, no shim.

## Phases

### P1 — clients, classifiers, tests, manifests, docs
- **Status:** DONE (single phase; one PR). Opus verify: see PROGRESS.md.
- Regenerate from the BSR `main` (= the 4ee4d273a push). Wire the clients, write the manifests, add the tests
  (unit in all five languages, plus live Python and TS against a seam-server built from a 4ee4d273a export).
  Update the docs.

## Not in scope
- seam-verify: R5b changes no event and no sealed byte, so the verifier is unaffected.
- No record fixture is vendored, because the runtime ships none.
