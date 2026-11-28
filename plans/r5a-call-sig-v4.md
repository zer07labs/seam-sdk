# R5a — `call_sig` v4 in all five languages

Brief: `.waves/scale-retention-authorize/briefs/r5a-seam-sdk.md` (waves leader seam-runtime-31).
Runtime: R5a merged at `97f38c09bea5002a47caea688809b8262b3ca97c` (0.143.0).
Cross-repo plan: `../seam-runtime/plans/cross-repo/seam-sdk-authorize-records-and-chained-denials.md`.

## Phase 1 — regenerate, implement v4, vendor the vector
Status: DONE
- Regenerate from BSR `main` (= `git-97f38c09…`). `AuthorizeRequest.decision` and `AuthorizeDecision` are present.
- v4 payload builder and signer in Python, TS, Go, Java and Kotlin. v3 deleted.
- `conformance/call_sig_v4_payload_vector.json` is byte-identical to the runtime fixture. All 15 cases pass in
  every language. The runtime's sdk-digest-parity fixture pairs, with the disabled v4 pair enabled, are
  byte-identical.
- `decision` is wired into the Python and TS `authorize()`. The field manifest gains 3 lines.

## Phase 2 — release gating and docs
Status: DONE
- `contract/wire-framing.json` `supported` is 4. Docs updated: COMPATIBILITY.md §1, CHANGELOG Unreleased,
  DECISIONS.md.

## Phase 3 — ship
Status: BLOCKED on the R5 runtime branch (leader decision).
- PR open, and every gate is green except `integration`. Remaining: point `SEAM_RUNTIME_BUILD_REF` at the R5
  branch that accepts v4, merge on green, and send the merge SHA to the leader.
- Publish only after the leader confirms that a runtime release accepting v4 is out.
