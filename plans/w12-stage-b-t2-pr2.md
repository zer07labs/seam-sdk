# w12-stage-b-t2 — PR 2: the T2 hard removals (DRAFT, merges only in train order)

**BLOCKED-ON:** runtime P8 (`seam-runtime/plans/write-path-stage-b-finish.md` §P8). It is not merged as of
2026-12-05, and no P8 PR is open. On runtime `origin/main` (33f9a75bc) `seam.event.v1` still carries `seq = 3`
and `tenant_seq = 25`, both marked "RETIRED at T2 (SB-F7) … `reserved` when T2 deletes the field".
This PR merges only after the runtime P8 merge and `buf push`, and only when the leader says so (train
T2: hub golden pin → runtime → sdk → …).

## Context

- PR 1 (seam-sdk#524, merged as dfb6a93) shipped seam-verify 0.17.0, which already reads both stream shapes:
  - it decodes tag 34 `chain_locator` and puts it in identity, with the three spec refusals;
  - it finds the bundle's sealed link by reference;
  - refusal messages work without `seq`.
  The rationale is in `plans/w12-stage-b-t2.md` and verify `DECISIONS.md` D-052.
- **Leader ruling (W52-632):** T2 deletes `ChainRef` tag 29 along with tags 3 and 25. Each becomes
  `reserved`, and none is given a new meaning. Stage B chain identity is `ChainKey` + `flow_seq`. The P9
  cut-over wipes all data, so no seq-free legacy window survives. PR 2 drops the tag-29 ordering path and
  orders by the Stage B chain-link walk only.
- The SDK's own sdk unit in T2 (runtime plan item 6) is: regenerate, and drop the `tenant_seq` trackers. The
  cross-repo plan `seam-runtime/plans/cross-repo/seam-sdk-write-path-scale.md` adds three verifier invariants:
  - `flow_seq` is gap-free per `(stream_id, ChainKey)`;
  - each chain has one total order;
  - every chain the tenant chain announces is present.

## Phases (each needs the P8 proto unless marked)

### R1 — Regenerate and re-pin manifests
- **Status:** TODO (needs P8 on the BSR)
- Run `make generate` from the BSR after the runtime `buf push`. Then update `contract/event-field-manifest.txt`:
  - drop `SeamEvent/seq`, `SeamEvent/tenant_seq`, `ChainRef/seq` and the `ChainRef` message;
  - drop `EventRedriven/original_seq` if P8 deletes it;
  - update `contract/rpc-manifest.txt` and `contract/field-manifest.txt` for whatever P8 does to
    `StreamEvents` / `RedriveEvents` / `ReportEventsConsumed`. Item 6: the runtime drops `ReportEventsConsumed`
    only after connectors stop calling it, so it may outlive this PR.
- Each field the gate names is a decision (repo `CLAUDE.md`): wire it in or record why not, *then* write the
  manifest.
- Update the reference copy `verify/proto/seam/event/v1/seam_event.proto` (cited by `verify/src/wire.rs`) to
  the P8 file, byte for byte.

### R2 — Client request shapes: StreamEvents / RedriveEvents / ReportEventsConsumed
- **Status:** TODO (needs the P8 request shapes)
- `python/seam_sdk/admin.py` `stream_events` (cursor `seq + 1`), `report_events_consumed` and
  `redrive_events` (`to_seq`, one outcome per seq).
- `ts/src/admin.ts` `streamEvents`, `reportEventsConsumed` and `redriveEvents`.
- Their tests: `python/tests/test_redrive_events.py` and `ts/tests/unit_plumbing.test.ts`.
- Paging and cursors move to `(chain, flow_seq)`. Redrive is by chain. A method whose RPC P8 deletes is deleted
  too, with a CHANGELOG breaking note. There is no shim: the API is version-locked to the runtime.

### R3 — Verifier: delete tags 3, 25 and 29 and walk the Stage B chains
- **Status:** TODO (shape of the walk confirmed against P8's spec before coding)
- `verify/src/wire.rs`:
  - tags 3, 25 and 29 become `reserved` in `SeamEventPb`, `SeamEventJson` and `Event`;
  - delete `ChainRefPb` and `ChainRefJson`;
  - `with_identity` loses them.
- `verify/src/verify.rs`: the tag-29 keyed walk is replaced by a walk per `chain_locator` chain, in `flow_seq`
  order. It enforces the three invariants above:
  - a gap or a duplicate position is refused;
  - an announced chain that is missing is refused.

  Code to rework:
  - `dedup`'s flow_ref-vs-tag-29 conflict;
  - the `Uncovered` report `seq` (`describe`, and `all.sort_by_key(|u| u.seq)`).
- `verify/src/main.rs` and `verify/src/bundle.rs`: the `sort_by_key(|e| e.seq)` sites become a sort by
  `(ChainKey, flow_seq)`. The `--chain <SELECTOR>` flag (defined over tag 29) is re-defined over
  `chain_locator`, and its selector grammar is kept if P8's chain keys allow it. Also rework the `unmodelled`
  summary's "first seq".
- `verify/src/bundle.rs`: `batch_inclusion`'s `chain_index` check against `ChainRef.seq` becomes a check
  against `flow_seq`.
- `verify/src/manifest.rs` and `verify/src/chain_key.rs`: their `ChainRef` uses follow the deletion.
- Goldens and fixtures re-cut from the P8 runtime: `verify/tests/goldens/`, `verify/fixtures/evidence-bundle/`
  and `conformance/chain/`.
- Version: seam-verify 0.18.0 (breaking: `Event` fields removed, the `--chain` semantics change). Add a D-053.

### R4 — Docs and release notes
- **Status:** TODO (not blocked)
- CHANGELOG Unreleased, marked breaking. `verify/README.md`: the tag-28/29 sections and `--chain`. COMPATIBILITY:
  the floor. Run the full Python suite (citation line shifts).

## Open questions (to the leader when P8's proto exists)
- Does P8 keep `EventRedriven.original_seq` (tag 26 inner), or move redrive to `(chain, flow_seq)`?
- Which chained kinds carry `chain_locator` after T2? Today only the port-sealed `DECISION_SEALED` does. If
  `AUDIT_ENTRY` / `CHAIN_MANIFEST` links carry none, what orders their walk once `seq` and tag 29 are gone?
  R3's design depends on this.

## Plan review
Not yet reviewed. Review against the P8 proto when it lands; reviewing before then would check guesses.
