# old-engine-gone/sdk-removal — delete the outbox `seq` surface from the public contract

Board task `sdk-removal` (finish-raft, goal old-engine-gone). Supersedes `plans/w12-stage-b-t2.md`'s PR-2
draft (seam-sdk#525, plan only). Evidence: board `plan/evidence/09-deletion.md` D8, `07-consumers.md` L2/L4.

## The contract shape (one-way door)

Each removed tag is `reserved` by number and name, never reused (ruling W52-632; no backward compatibility, owner
2026-12-15). Proto on seam-runtime branch `old-engine-gone/sdk-removal` (eb294513d, proto only):

| Package | Removed | Kept, and why |
|---|---|---|
| `seam.event.v1` | `SeamEvent` `seq` 3, `tenant_seq` 25, `chain` 29; message `ChainRef`; `EventRedriven.original_seq` 3 | `chain_locator` 34 is the position |
| `seam.api.v1` | `StreamEventsRequest.from_seq` 1; `RedriveEventsRequest` `from_seq` 2, `to_seq` 3; `RedriveOutcome` `seq` 1, `redrive_seq` 4; RPC `ReportEventsConsumed` + `ReportConsumedRequest` | `RedriveEventsRequest.event_id` 4: the locator redrive still cross-checks it (seamd `grpc.rs` `redrive_events_at` call) |

## Phases

| # | Phase | Repo | Status |
|---|---|---|---|
| S0 | Failing test first: `python/tests/test_removed_contract_fields.py` (reserved tags in the generated descriptors, removed messages/RPC gone, manifests clean). 11 red on BSR stubs | sdk | DONE |
| S1 | Contract gate + manifests: drop the removed entries; retire probe 3 (`ReportEventsConsumed`), exit 4 retired | sdk | DONE |
| S2 | Python client: `stream_events` loses `from_seq`; delete `report_events_consumed` and seq-form `redrive_events`; tests | sdk | DONE |
| S3 | TS client: same (`fromSeq`, `reportEventsConsumed`, `redriveEvents`); tests | sdk | DONE |
| S4 | Go / Java / Kotlin: no hand-written use; suites green on the regenerated stubs | sdk | DONE |
| S5 | README, CHANGELOG (breaking), citation re-points | sdk | DONE |
| R1 | Runtime proto shape | runtime | DONE (branch, proto only) |
| R2 | Runtime Rust follows the proto (see hand-over) | runtime | NOT STARTED — outside this task's grant |
| H1 | Hub golden pins: `seam_event`, `seam_event_descriptor`, `seam_event_located`, `seam_chained_events` (+ `seam_event_corpus` if its bytes move) re-cut from R2's output | seam | BLOCKED on R2 |
| V1 | `verify/` (seam-verify 0.18.0): delete tags 3/25/29 from `wire.rs`, walk by `chain_locator`, re-cut goldens and fixtures from R2's runtime; re-copy `verify/proto/.../seam_event.proto` | sdk | BLOCKED on R2 (goldens come from the new runtime) |

## Hand-over: why R2 is its own task (sizing from a source sweep of runtime 8e744fd02)

The proto cannot be reserved on its own: `seam-store/src/event.rs` keeps a hand-written prost mirror of
`SeamEvent` (tag 3 `seq`, tag 25 `tenant_seq`, tag 29 `chain_ref`, `EventRedriven.original_seq`), pinned to the
proto by `descriptor_matches_the_canonical_encoder`, and serialised straight to the topic. The store also uses
that `seq` as the outbox row id. R2 is therefore:

1. Move the outbox `seq` off the wire event (a wrapper `OutboxRow { seq, event }` or equivalent) in the store
   mirror, memory and Postgres backends, publisher and relay readers: ~200 `.seq` reads in ~100 files,
   `chain_ref` ~96 hits, `tenant_seq` mostly SQL look-alikes. 400–800 lines, the uncertain part.
2. seamd: delete the `ReportEventsConsumed` handler, facade `report_events_consumed`, planes; the outbox-cell
   `from_seq` tail cursor in `grpc.rs` (~4575-4700); the redrive `from_seq/to_seq` refusals; the HTTP redrive
   body's `from_seq`/`to_seq` (`server/mgmt/audit_events.rs`); `seam-load` `pg.rs` `tenant_seq` gate and
   `g1_readers` mock. ~500–650 lines, mostly whole-test deletions.
3. Re-bless `fixtures/seam_event_descriptor.json`, `golden_seam_event_json.json`, `seam_event_located.json`,
   chained-events golden; spec `docs/specs/seam-event.v1.md` (§tenant_seq, §Retirement T2, §ChainRef,
   `ReportConsumedRequest`).
4. Order: hub manifest PR (H1) first, then R2 with matching copies, then connectors/learning re-vendor; CI
   `buf push` on merge, then this PR regenerates from the BSR and merges. `images.yml`
   `descriptor-release-gate.py` compares the runtime descriptor with the connectors copy.

Decisions R2 must settle in the same one-way change (fresh Opus review, 2026-12-15):
- **`GetEscalationDelivery` / `EscalationDeliveryView`**: `delivered` and `reporters_seen` are computed from
  `ReportEventsConsumed` witnesses. With the RPC deleted nothing writes a new witness, so the verb's answer is
  frozen and `delivered` can never newly become true. Delete the RPC and message (reserve them), or redefine
  delivery against `chain_locator`. The SDK does not wrap it; the cost here is two manifest lines.
- **Cells without a Raft node**: do they keep `StreamEvents`? Their tail cursor was `from_seq`, so a follow tail
  now restarts at 0. If they go, delete `StreamEventsRequest.ack` (2, outbox drain only), the
  `locator_cursor_on_outbox_cell` refusals and `RedriveOutcome` `"pruned"` with them.
