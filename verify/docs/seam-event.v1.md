<!-- Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ d5c48f618 on runtime main (refreshed 2027-01-02).
     `AUTHORIZE_OUTCOME_RECORDED` (`SeamEvent` tag 36) is written now. Text only for seam-verify.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 8ca838125 on runtime main (refreshed 2027-01-02).
     `AuthorizeOutcomeRecorded` (`SeamEvent` tag 36), declared and not written yet. Text only for seam-verify.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 116d3c94e on runtime main (refreshed 2026-12-31).
     The event tag and `waiting_case_id` are written now. Text only for seam-verify.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 47b04a2c3 on runtime main (refreshed 2026-12-31).
     `LearningDecision`: the allocation on the policy row of every sealed decision, and `without_test`. Text only for seam-verify.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 005afe7e9 on runtime main (refreshed 2026-12-30).
     `OutcomeWithdrawn` (`SeamEvent` tag 38, no writer yet) and `LearningDecision` tags 21-25.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 5857f9fa9 on runtime main (refreshed 2026-12-30).
     `LearningOutcome` tags 20-24: the answer to a random check.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 7076098ed on runtime main (refreshed 2026-12-30).
     `LearningOutcome` tags 15-18 (the result, the keyed source id, the order number, the reporter's id) and subject commitments.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 5a30ce0e0 on runtime main (refreshed 2026-12-29).
     The event tag (`DecisionSealed` tags 22-24) and `waiting_case_id` (`GateSeal` tag 15). No release sets them yet.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 2cee44853 on runtime main (refreshed 2026-12-29).
     Six new fields of `LearningDecision` (tags 15-20), text only for seam-verify, which does not decode that event's fields.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ db9f844a8 on runtime main (refreshed 2026-12-29).
     seam-runtime#3209 merged: the runtime's internal verifier answers NOT KNOWN (exit 4) for a chained event whose kind
     or action it has no preimage for, and names the event; any fault beside it stays exit 2. Text only for seam-verify:
     it answers the same since #597 (no generated-type or wire change).
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 5629e1249 on runtime main (refreshed 2026-12-23).
     seam-runtime#3004, #3031 and #3047 merged: SESSION_LIFECYCLE has a second phase, `"ended_unsealed"`, for a session
     removed because it can never seal (its subject erased or its tenant destroyed); the old audit table and its writers
     are gone. Text only for seam-verify: SESSION_LIFECYCLE is advisory and unchained (no generated-type or wire change).
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 1e61e1b0d on runtime main (refreshed 2026-12-21).
     seam-runtime#2934, #2952 and #2973 merged: a re-drive appends its wrappers 128 per transaction and a failed
     transaction answers UNAVAILABLE naming what was re-driven; the `LearningOutcome` label fields (tags 8-14) are
     produced behind SEAM_OUTCOME_LABELS (off by default); a retention purge batch is one audit entry with id
     `crypto-shred-batch:<tenant>:<64 hex>` whose `subject` lists up to 256 decision ids, one a line. Text only for
     seam-verify: it frames `subject` and `session_id` as given (no generated-type or wire change).
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 1a98cc4e0 on runtime main (refreshed 2026-12-15).
     seam-runtime#2821 merged: the outbox `seq` (3), `tenant_seq` (25), `chain` (29, `ChainRef`) and
     `EventRedriven.original_seq` (3) are deleted from the event wire and reserved; a consumer positions and
     dedups by `chain_locator` (34) and `event_id`. seam-verify drops them in the same PR (0.18.0).
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 21c1f5e47 on runtime main (refreshed 2026-12-14).
     seam-runtime#2717 merged (burst/drop-global-lock): on a Raft cell `seq` and `tenant_seq` are one value of the
     outbox id sequence taken with no lock, so they have gaps, `tenant_seq` equals `seq`, and rows need not commit in
     number order; a consumer must not gap-detect or order on them. Text only for this repo's clients (no
     generated-type change).
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ a5b80d44a on runtime main (refreshed 2026-12-14).
     seam-runtime#2722 merged: _control AUDIT_ENTRY and v3 ERASURE_CERTIFICATE are published from a Raft cell, located at
     their own _control entry; CHAIN_HEAD_ATTESTATION and CHAIN_MANIFEST are never published from a Raft cell. Text only for
     this repo's clients (no generated-type change).
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 566308590 on runtime main (refreshed 2026-12-13).
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 8d14e4a6e on runtime main (refreshed 2026-12-13).
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 69b04cbb3 on runtime main (refreshed 2026-12-13).
     Text only for this repo: the Kafka record headers every producer stamps (seam-runtime#2662). No client here reads
     the topic. No seam.event.v1 tag, digest or vector change.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 40cbcc066 on runtime main (refreshed 2026-12-11).
     Text only for this repo: Raft-cell readers step over erased subjects and the evidence export leaves them out
     (seam-runtime#2561), and HTTP redrive takes a chain locator (seam-runtime#2613). No seam.event.v1 tag, digest or
     vector change. seam-verify has no flow_seq contiguity rule, so a stepped-over position is not a finding here.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 8704aad92 on runtime main (refreshed 2026-12-09).
     Carries DecisionSealed.gate's GateSeal ask_id (13), prereg_digest (14) and domain (seam-runtime#2550, 0.235.0, G1-RT-B; #2463).
     The SDKs carry them as generated-message passthrough (contract/event-field-manifest.txt). seam-verify does not read them
     yet. Also picks up the U8 stripes edit to the spec (seam-runtime#2552, 0.227.0), which changes no seam.event.v1 tag.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 405a08f on runtime main (refreshed 2026-12-08).
     seam-runtime#2533 (SB-U1, 0.224.0) merged: the Raft-cell readers section, the locator cursor for StreamEvents
     (from_locators) and RedriveEvents (from_locator, to_flow_seq; RedriveOutcome.locator). These are seam.api.v1 request
     and response fields, so there is no seam.event.v1 tag, digest or vector change for this crate. The SDKs carry the four
     fields as generated-message passthrough (contract/field-manifest.txt); wiring them into the hand-written clients
     is T2 PR 2 (seam-sdk#525).
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 24aa3ff on runtime main (refreshed 2026-12-08).
     Adds the ErasureCertificate fields pinned_items, request_entry_digest and request_locator (seam-sdk#540). The SDKs carry
     them as generated-message passthrough (contract/event-field-manifest.txt). seam-verify does not verify them yet.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ fda06e4 on runtime main (refreshed 2026-12-05).
     Doc-only on the verifier's surface: the Stage B publisher section (SB-P5b, the Raft cell's wire) and its
     partition-key rule became normative. No tag, digest or vector change for this crate.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 1e22f2e on runtime main (refreshed 2026-12-02).
     seam-runtime#2297 (SB-F3 PR A, 0.171.0) merged: the advisory, unchained HISTORY_RESET kind (HistoryReset, tag 35),
     the transport partition key, and chain_locator's writer (the port-sealed DECISION_SEALED row only). The SDKs carry
     the new fields as generated-message passthrough (contract/event-field-manifest.txt). seam-verify does NOT yet
     implement this copy's verifier rules for HISTORY_RESET (report `history_resets`) or the chain_locator refusals;
     that gap is tracked in its own issue, and this copy states the spec the verifier must reach.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 65cfddc on runtime main (refreshed 2026-12-01).
     seam-runtime#2236 (L0.5c decision-lifecycle contract, 0.165.0) merged: CONTRACT ONLY, no runtime produces any of it
     yet. LearningOutcome tags 8-14 (label fields), DecisionSealed.gate (GateSeal, tag 20) and subject_commitments
     (tag 21), both outside record digest v4 and the commitment digests; CertificateRef.provenance gains
     GATE_SEALED (2). No digest or vector change for this crate: seam-verify is unchanged, and the SDKs carry the
     new fields as generated-message passthrough. A provenance of 2 still reads as UNSPECIFIED here, which the spec
     names as the safe direction for a consumer that predates it (DECISIONS 2026-12-01).
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ f78d4e0 on runtime main (refreshed 2026-11-30).
     seam-runtime#2233 (SB-F1, 0.162.0) merged: additive chain_locator (ChainLocator, tag 34, UNSEALED, no writer until
     SB-F3) and the RETIRED-at-T2 notes on seq/tenant_seq; also carries #2200's (retention E5w) epoch_commit cell-chain
     audit row with its raw, unframed digest SHA-256("seam.audit.epoch-commit.v1" ‖ closure_sha256).
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 4ee4d27 on runtime main (refreshed 2026-11-29).
     seam-runtime#2174 (R5b, 0.153.0) merged: wording only. AUTHORIZE_EVALUATED outcome and record_stored are set together
     (a decision row emits only when its record commits) instead of "today both are always unset". No tag, digest or
     vector change; the verifier carries both fields and asserts neither, so seam-verify is unchanged.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 363d45fbd on runtime main (refreshed 2026-11-28).
     seam-runtime#2166 (R5, #2076) merged: AUTHORIZE_EVALUATED gains outcome (tag 12) and record_stored (tag 13), additive
     and absent from the canonical JSON when unset.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 189094125 on runtime main (refreshed 2026-11-28).
     seam-runtime#2151 (retention E7 P1, 0.142.0) merged; bytes unchanged from the branch pin @ bde99a92f: reserves the epoch-archive audit actions archive_reverified (cell chain) and
     epoch_downloaded (management; reserved in prose only, no producer yet) with the archive_reverified digest and vectors; carries
     #2076's authorize_record_erased (erasure domain) from runtime main.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 26f4832c2 on runtime main (refreshed 2026-11-27).
     seam-runtime#2118 (Authorize D3, #2073) merged; bytes unchanged from the branch pin @ 5a204622c. POLICY_DENIED (tag 24) retired and reserved; a commit-time policy
     refusal is one chained AUDIT_ENTRY commit.policy_deny; REFUSAL_UNRECORDED when its audit write fails.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 08503f90 on runtime main (refreshed 2026-11-26).
     seam-runtime#2105 (0.128.0, Authorize D2, #2073): the (b′) denial domain gains commit.policy_deny (Confidential)
     with its reason form pinned; D1 drops the stale --strict passages; the archive bundle reads as retired (retention E0).
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ e70d1130 on runtime main (refreshed 2026-11-25).
     seam-runtime 0.124.0 (#2050, S-3 Merkle batches) on main.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ eba2f32f8 tracking dc3/s3-merkle-batch-v2 (refreshed 2026-11-25).
     seam-runtime#2039 with 0.123.0 (#2037) merged in, and the tenant-chain boundary checked in selected mode too
     (c550f4f9a). Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 64ec782c4 tracking dc3/s3-merkle-batch-v2 (refreshed 2026-11-25).
     seam-runtime#2039 (0.124.0 train, deep-cleanup S-3): Merkle batch links (tags 31-33) with a per-chain history boundary
     (pre-S-3 below it, batches from it, one-way); CHAIN_MANIFEST v3 signs each chain's and the tenant's boundary.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 24844931 on runtime main (refreshed 2026-11-25).
     seam-runtime#2037 (0.123.0 train, deep-cleanup S-4 + SEC2-2) merged: the copy now tracks runtime main at the release commit.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 492e944a on runtime main (refreshed 2026-11-25).
     seam-runtime#1988 (0.122.0, deep-cleanup SEC2-1 + changeset retired): ERASURE_CERTIFICATE.subject is the subject's
     tenant-keyed commitment, never the raw subject; the reporter_class closed set drops `changeset_worker`.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 62d94cc2 on runtime main (refreshed 2026-11-24).
     seam-runtime#1959 (0.121.0, deep-cleanup 3.3 step 4, train 1): AuthorizeEvaluated.subject_digest (tag 10) deleted and reserved; subject_digests (11) is the one carrier.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 837c48a3 (refreshed 2026-11-24).
     seam-runtime#1921 (Flows W6, 0.118.0): LEARNING_* carry flow_ref (tag 28) when the decision's session had one.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 37cb8115 (refreshed 2026-11-24).
     Re-pinned to runtime main: 37cb8115 is #1910 squash-merged; body byte-identical to the a196a6c1 pin below.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ a196a6c1 tracking lanes/w5-train-2 (refreshed 2026-11-24).
     seam-runtime#1910 (Flows W5 train, 0.117.0; D-163): CHAIN_MANIFEST signs under seam.audit.chain-manifest.v2 and
     carries tenant_len = 10 / tenant_head = 11, the tenant head it follows. Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ ddbfa6ff (refreshed 2026-11-23).
     Re-pinned to runtime main (#419's TODO): ddbfa6ff is #1897 squash-merged; body byte-identical to the
     df24d05c pin below. Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ df24d05c tracking release/w4 (refreshed 2026-11-23).
     seam-runtime#1897 (Flows W4 release, 0.115.0): the seam.audit.legal-hold.v1 row gains `hold_carried` (L3d);
     seam_event.proto unchanged. Prior pin (landed on main as 50cac84a, rt#1873), kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ cd8505ce tracking golden-gate/revendor-bced9ba1890e-45063536209 (refreshed 2026-11-22).
     seam-runtime#1873 (Flows W4, the 0.114.0 contract release): body byte-identical to the 9223b384 pin below;
     re-pinned to the release head so the vendored copy names the commit that ships it. Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 9223b384 tracking lanes/w4-v2-content (refreshed 2026-11-22).
     seam-runtime#1864 (Flows W4 train 1, hub seam#264): chain_bundle v2. The chain key gains a u32 version part framed
     last, genesis domain v2, refusals live_key_has_version / sandbox_version_missing; FlowRef.version (field 4,
     flow_ref_sandbox_version_missing) and ChainRef.version (field 5); tag 30 CHAIN_MANIFEST, attestation v3 and
     erasure certificate v2 (their verification is W5). Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 01a09caf (refreshed 2026-11-21).
     seam-runtime#1847 (Flows W1 hub H3 re-vendor, on runtime main): adds envelope tags 28 `flow_ref` and 29
     `chain` (UNSEALED, no writer until W4), the chain key and genesis (chain_bundle v1), and reserves tag 30 by
     comment. No new event kind, so ADVISORY_KINDS is unchanged; the verifier tolerates both tags as unknown fields
     until W2 (A9/C4). See DECISIONS 2026-11-21 (CL C6). Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 94d2335 (refreshed 2026-11-20).
     seam-runtime v0.100.0 (94d2335, #1779): the `subject_commitment_tombstoned` anchor is now
     `subject-tombstone:<tag>`, a keyed rotation-stable tag under the tenant's erasure key, and an unavailable
     erasure key refuses the seal like the commitment key. Neither changes the verifier: it digests the
     management entry whatever its anchor holds and never parses the anchor. Earlier pin history follows.
     seam-runtime#1773 (RT3 operator admin-cancel), squash-merged to runtime main as 62ee84d; the body is
     byte-identical to the c551425 copy seam-sdk#378 pinned ahead of it on feat/rt3-tenant-cancel. Movement since e605d5b: the (b′)
     `seam.audit.management.v1` row gains `session_cancelled`, after `session_resumed`, classification
     `Internal`. No framing, digest or vector change to any other entry.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ e605d5b (refreshed 2026-11-17).
     Runtime 0.91.0 (seam-runtime#1749, cert-ref), on runtime main; the body is unchanged from the
     4d9658f branch pin it replaces. Movement since 83e691d: the additive, UNSEALED `DecisionSealed.certificate` (tag 19,
     `CertificateRef {id, provenance}`, provenance a closed int32 with unknown read as UNSPECIFIED, malformed
     id read as absent), and two cross-links now cite `seam-commitment-digest.v5.md`. No digest, framing or
     vector change, so `seam-verify` is unchanged.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 83e691d (refreshed 2026-11-16).
     Runtime 0.88.0 (#1740), on runtime main. Movement since ede96dd (the #1713 merge): `stream_id` is now
     REQUIRED on every event (#1488). The legacy-row rule and `SEAM_STREAM_ID_CUTOFF_SEQ` are retired, and a
     consumer MUST refuse an empty `stream_id`. It stays UNSEALED: no digest, checksum, signature, tag or vector
     changes, and `seam-verify` still accepts bare, prefixed and mixed windows.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ 8f4e30e tracking feat/1687-verified-voters (refreshed 2026-11-15).
     seam-runtime#1713 (#1687 verified voters), NOT yet on runtime main: the SDK 0.87.0 pre-releases ship
     ahead of it (seam-sdk#352). Movement since b4d1366: four cross-links now cite
     `seam-commitment-digest.v4.md` instead of `.v3.md`. No tag, digest, framing or vector change here.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/seam-event.v1.md @ b4d1366 (refreshed 2026-11-15).
     seam-runtime#1699 (#1561, #1556), on runtime main. Movement since d70774454: clause (b′) now CARRIES its
     preimages — §"(b′) preimages: the closed entry tables" spells the AUDIT_ENTRY framing, the action→domain→
     classification table, and the CHAIN_HEAD_ATTESTATION / ERASURE_CERTIFICATE framings and fixed labels;
     `context_recalled`'s actor is now **absent**, never `""` (was "empty"); CHAIN_HEAD_ATTESTATION is listed
     among the chained kinds; and a once-per-UTC-day chain-head attestation trigger
     (`SEAM_CHAIN_ATTEST_MAX_AGE_SECS`, default 86400). No tag, digest or vector change. The tables are
     identical, row for row, to the ones `src/entry.rs` transcribed from the runtime under D-043, which this
     re-pin retires (verify/DECISIONS.md D-044); the daily trigger is informational for this crate.
     Prior pin d70774454 (refreshed 2026-11-10).
     The runtime 0.77.0 train (seam-runtime#1654, Branchpoint W3: BP-9 Allocation writer, BP-17 erasure unit_tags),
     on runtime main. Movement since e69914aa: wording only — LearningDecision tags 10-13 are now set by BP-9 on a
     one-shot split's policy row (absent otherwise), and `POST /v1/erasure/subject-commitments` takes optional
     `experiments` and returns `unit_tags` (refusal is 403 POLICY_DENIED). No tag, digest or vector change;
     informational for this crate.
     Prior pin e69914aa (refreshed 2026-11-04).
     The runtime 0.74.0 train (seam-runtime#1600, outcome-ingestion wave 6: OI-R3, OI-R1), on runtime main.
     Movement since 432b4421 (landed on main as e1c74b7): wording only — the `reporter_class` closed set is
     named (`outcome_connector`, `changeset_worker`, produced from 0.74.0), and LearningDecision tag 14
     (`outcome_owner_class`) is produced from 0.74.0: `RunDecision` stamps it on every arm row from the
     governing document's `experiments.decision_points[]`. No tag, digest or vector change; informational
     for this crate.
     Prior pin 432b4421 tracking feat/bp-2c (refreshed 2026-11-02).
     The runtime 0.73.0 train (seam-runtime#1591, Branchpoint BP-2c), landed on runtime main as e1c74b7. Movement since ca64dee1:
     wording only — LearningOutcome tags 4-7 are emitted from 0.73 on (the runtime accepts reward / metrics /
     observed_at_millis on ReportOutcomeRequest and stamps reporter_class); 0.71 and 0.72 emitted none and refused
     a report setting any. No tag, digest or vector change; informational for this crate.
     Prior pin ca64dee1 (refreshed 2026-11-01).
     The runtime 0.71.0 train (seam-runtime#1579), landed on runtime main as ca64dee1. Movement since 4a7b47c:
     outcome-ingestion wave 0, BP-2a (seam-runtime#1572): LearningDecision tags 10-14 (intended_action,
     allocation_mode, unit_tag, allocation_propensity, outcome_owner_class) and LearningOutcome tags 4-7 (reward,
     metrics, observed_at_millis, reporter_class) — wire slots only; no 0.71.0 event carries any of them. The
     outcome fields are emitted from BP-2c, behind the `outcome.*` wire features; `metrics` is a map encoded in
     ascending key order, and projects as a key-sorted JSON object. Outside every digest and every vector;
     informational for this crate: `verify/` neither requires nor attests them.
     Prior pin 4a7b47c (refreshed 2026-11-01), the runtime 0.70.0 train (seam-runtime#1573), landed on runtime main as 4a7b47c. Movement since 4f70c2c:
     D6 (seam-runtime#1340): DecisionSealed.governing_config (payload tag 18) = GoverningConfig{tenant_snapshot_id},
     the tenant governing document id the session was opened under. Event-only, outside every digest (record v4,
     commitment v3) and every vector; absent on pre-0.70 rows, on a session parked or touched by a pre-0.70
     replica, on a replay, and on a row served by a pre-0.70 replica; non-empty whenever present. The fleet root id is never on the event. Informational
     for this crate: `verify/` neither requires nor attests the field.
     Prior pin 4f70c2c (refreshed 2026-10-30), the runtime 0.67.0 train (seam-runtime#1557, code-health A4; seam-sdk#317). Movement since 1a1f338:
     "payload binds to kind" (each payload field belongs to one kind; a known advisory kind or the chain
     anchor carrying `digest`/`checksum` is refused), and clause (b′): under `--issuer` every chained
     AUDIT_ENTRY, CHAIN_HEAD_ATTESTATION and ERASURE_CERTIFICATE recomputes its digest, its classification
     is bound, and an uncovered action or kind is refused. Implemented by this repo's `verify/` 0.5.0
     (seam-sdk#316). This body does not carry the (b′) preimages, domain table or classification map; they
     are transcribed from the runtime's `crates/seam-verify/src/entry.rs` @ 37576658 (verify/DECISIONS.md
     D-043) until the spec does (seam-runtime#1561).
     Prior pin 1a1f338 (refreshed 2026-10-30), the runtime 0.66.0 train (seam-runtime#1555, #1493 ACDP-4 and ACDP-2; seam-sdk#311). Movement since
     2de71b5: the audit action `context_recalled` (domain `seam.audit.context-recall.v1`), and a note that a
     registry advertising lifecycle turns an absent event history into `not_retracted`. Both are informational
     for this crate: neither the verifier nor any SDK enumerates audit actions or resolves ACDP contexts.
     Prior pin 2de71b5 (refreshed 2026-10-25), the runtime 0.57.0 train (k8s P7, seam-runtime#1470, seam-sdk#266); pre-vendored from ae40c52.
     Movement since 320a998: §"Delivery stream `stream_id`" — SeamEvent.stream_id = 27 (every kind,
     UNSEALED: in no digest, checksum or signature), `{stream_id}/` event_id prefix from the history
     boundary on, StreamEventsRequest.stream_id = 4 / ReportConsumedRequest.stream_id = 2 refused
     FAILED_PRECONDITION `stream_id_mismatch` when empty or foreign, no discovery RPC. The verifier
     carries it in event identity only; the admin helpers require it.
     Prior pin 320a998 (refreshed 2026-10-20). Movements since 32f8196, the runtime 0.48.0 train, landed with the
     runtime 0.50.0 train (seam-runtime#1380, #1359):
     1. SESSION_LIFECYCLE "opened" carries `pins` (repeated AgentPin { agent_id, version }): one entry
     per admitted participant, in admission order, at the registry version admission pinned, plus
     the in-flight accounting rule and the restart gap. Operational metadata outside every digest
     this crate checks; the verifier does not act on it. The SDKs carry it as a passthrough of the
     generated SessionLifecycle message (contract/event-field-manifest.txt).
     Earlier movements (32f8196, runtime 0.48.0 train, seam-runtime#1365, seam-sdk#265): record digest
     v4 (DECISION_SEALED tags 14-17; v1-v3 cannot-verify), commitment digest
     seam-commitment-digest:v3, and context digest seam.audit.context-provenance.v4 with the optional
     `receipt_key_status` slot.
-->

# `seam-event.v1` — event-stream wire spec (language-neutral)

**Status:** Normative (v1 draft). The published contract for the runtime's **outbox** — the ordered,
hash-chained, classification- and tenant-tagged event stream that every external consumer reads:
`seam-connectors` (SIEM/Slack/data-platform/…) and the event-driven `seam-learning` plane. It is the
integration surface, the same way the open protocol specs are. Authored here (not in a connectors
crate) because it is shared and the runtime's `seam-store` outbox **emits** it.

> **Canonical form:** Protobuf (matches MACP/pb tooling). A **JSON projection** is defined for HTTP
> webhooks. The Rust side (`seam-store`) either generates the type from the schema or guards a
> hand-rolled struct with a schema-conformance test against the canonical fixtures.

## Why a spec, not a Rust struct

A wire schema (not a `seam-types` struct) is what lets a Python/Go/TS connector exist at all. The
`EventStream` Ring-0 trait (`append(&[u8])`) carries **opaque bytes**; this spec defines what those
bytes are. The kernel never names a connector; connectors never link the kernel.

## Event

```
SeamEvent {
  schema_version:  string   // "seam-event.v1"
  event_id:        string   // unique, stable per event (idempotency key for consumers); `{stream_id}/{local}` since k8s P7 — see §Delivery stream
  // tag 3 reserved (was `seq`): deleted at T2 (SB-F7); no event carries the outbox row id — see §Retirement (T2)
  occurred_at:     u64       // millis; injected at emit, never wall-clock-read on the binding path
  tenant:          string    // tenant_id (every event is tenant-tagged — invariant 10)
  namespace:       string    // namespace_id
  classification:  string    // the record/event classification label (drives per-consumer redaction)
  kind:            EventKind // see below
  session_id:      string?   // present for session-scoped events
  decision_id:     string?   // present for decision-sealed events
  cost_micros:     u64       // per-event cost signal (R11 — observability, not a record field)
  prev_checksum:   bytes     // hash-chain link → the head this event's chain extends (tag 12)
  digest:          bytes?    // §A — this member's record/action digest; CHAINED kinds only (tag 19)
  checksum:        bytes?    // §A — the head its batch entry produces = H(prev_checksum ‖ entry_digest), §Merkle batch link (tag 20)
  // tag 25 reserved (was `tenant_seq`): deleted at T2 (SB-F7) — see §Retirement (T2)
  payload:         bytes     // kind-specific body (central seam-guard redaction on the outbox is NOT YET WIRED — see the Redaction note below)
  stream_id:       string    // k8s P7 — the runtime cell's delivery stream (`SEAM_STREAM_ID`); REQUIRED — never empty; UNSEALED; see §Delivery stream (tag 27)
  flow_ref:        FlowRef?  // Flows W1 — flow attribution; UNSEALED; NO WRITER YET; see §Flow attribution `flow_ref` (tag 28)
  // tag 29 reserved (was `chain`, message `ChainRef`): deleted at T2 (SB-F7); chain position is `chain_locator` (tag 34) — see §Retirement (T2)
  chain_manifest:  ChainManifest? // Flows train 1 — the signed per-tenant chain manifest; payload of CHAIN_MANIFEST; NO WRITER YET; see §`CHAIN_MANIFEST` (tag 30)
  leaf_index:      u32       // S-3 — this member's 0-based place in its batch; CHAINED kinds only; see §Merkle batch link (tag 31)
  leaf_count:      u32       // S-3 — the batch's member count (>= 1); CHAINED kinds only (tag 32)
  inclusion_path:  [bytes]   // S-3 — RFC 9162 inclusion path of `digest` into the batch root, leaf to root (tag 33)
  authorize_outcome_recorded: AuthorizeOutcomeRecorded? // RT-6.3 — payload of AUTHORIZE_OUTCOME_RECORDED; UNSEALED (tag 36)
  chain_locator:   ChainLocator? // SB-F1 — the Stage B chain + `flow_seq`; UNSEALED; written from SB-F3 on the port-sealed DECISION_SEALED only; see §Stage B position `chain_locator` (tag 34)
}

enum EventKind {
  DECISION_SEALED   // a DecisionRecord reached a terminal outcome (Resolved/Expired/...) (CHAINED)
  AUDIT_ENTRY       // an entry appended to the hash-chained audit log WITHOUT a sealed decision (CHAINED; tag 16)
  LEARNING_DECISION // ADVISORY — the per-dimension arm the orchestrator chose (not chained; tag 14)
  LEARNING_OUTCOME  // ADVISORY — a delayed correctness report for a decision (not chained; tag 15)
  BUDGET_BREACH     // ADVISORY — the 6.2 R9 escalation signal (not chained; tag 17)
  ERASURE_CERTIFICATE // the signed GDPR erasure attestation (CHAINED; tag 18)
  CHAIN_HEAD_ATTESTATION // the issuer-signed audit chain head (A14; CHAINED; tag 22)
  SESSION_LIFECYCLE // ADVISORY — a session lifecycle transition, "opened" or "ended_unsealed" (not chained; tag 21)
  AUTHORIZE_EVALUATED // ADVISORY — one advisory authorization was evaluated (not chained; tag 23)
  // tag 24 RESERVED — POLICY_DENIED retired in Authorize D3; a refusal is a chained `commit.policy_deny` AUDIT_ENTRY
  EVENT_REDRIVEN    // ADVISORY — an operator re-drove an existing outbox event by reference; wraps its bytes (not chained; tag 26)
  CHAIN_MANIFEST    // the issuer-signed list of a tenant's flow chains (Flows train 1; CHAINED on the tenant chain; tag 30)
  HISTORY_RESET // ADVISORY — a tenant's history was deleted; drop derived state (not chained; tag 35)
  AUTHORIZE_OUTCOME_RECORDED // ADVISORY — what came of one recorded Authorize call, as it was reported (not chained; tag 36)
}
```

> **Revived kind — `SESSION_LIFECYCLE` (CP-09), at its reserved tag 21.** This kind was once removed as
> never-implemented (A11: spec-declared with no payload struct, no prost tag, no emitter — a filter
> against it silently matched nothing). It returns **with its producer in the same change**, exactly as
> the removal note demanded: the runtime emits `phase: "opened"` on every INTERACTIVE session open (the
> producer the control plane's fail-closed retire/drain workflow consumes to learn which sessions are
> live). Terminals stay observable via `DECISION_SEALED`, or `phase: "ended_unsealed"` for a session that can never
> seal; a one-shot `run_decision` emits no "opened"
> (its seal arrives in the same call). The `spec_kind_sync` conformance test
> (`seam-store/tests/spec_kind_sync.rs`) continues to pin spec-set == emitted-set, and its dedicated
> revival guard now asserts the kind stays implemented. Tag 21 was reserved for precisely this revival
> (D-002) and is now permanently taken; the A14 attestation keeps tag 22.

### `AUDIT_ENTRY` (additive, tag 16 — chained)

A hash-chained audit event for actions that produce **no** `DecisionRecord` — nothing was
decided, but the refusal itself must be provable. Carries the chain link (`prev_checksum` is
the audit head it extends, plus `digest`/`checksum` per §A) and the envelope `decision_id` holds
the synthetic chain id (e.g. `admit-reject:<session_id>`, `scope-deny:<session_id>`). Since SB-P6.5d the denial
ids carry a nonce (`admit-reject:<session_id>:<32 hex>`, `scope-deny:<session_id>:<32 hex>`,
`policy-deny:<session_id>:<ULID>`, `boundary:<session_id>:<field>:<millis>:<32 hex>`), a coalesced refusal window is
`coalesced:<tenant>:<window_ms>:<32 hex>`, a retention purge batch is `crypto-shred-batch:<tenant>:<64 hex>`, and these
entries reach the outbox only as derived events (below).

> **Exception — the chain anchor.** One `AUDIT_ENTRY` variant, `action: "chain_anchor"`, is emitted
> **off-chain** (empty `prev_checksum`, no `digest`/`checksum`) — it *records* a chain head for the
> out-of-band notary/anchor without perturbing the chain it anchors. It is therefore **advisory** by the
> operational rule below (no `digest` ⇒ not a chain link), not a chained event, despite its `AUDIT_ENTRY`
> kind. A verifier keys on field presence, not on `kind` (see §Ordering & integrity).

```
AuditEntry {                               // payload at SeamEvent tag 16
  action:  string   // "admit.compat_reject" (enterprise 6.4) | "execute.scope_deny" (6.3) | "commit.policy_deny" (#2073)
  subject: string   // the agent acted on (the offending participant)
  reason:  string   // the rendered typed denial — no secrets, no free-text agent content
}
```

#### Derived `AUDIT_ENTRY` — from the tenant `_control` chain (SB-P6.5, AUDIT-EVENT-DERIVATION, 0.211.0)

Normative. Since SB-P6.5d, denials, boundary findings and management audit are not `audit_entry` rows: each is a
kind-8 entry on the tenant's `_control` chain, applied into the `audit` read model (`GET /v1/audit/control`). The
applier writes no outbox row (one writer, the chain). Each applied kind-8 entry produces **exactly one**
`AUDIT_ENTRY`, **derived** from the chain by the runtime's control-audit deriver
(`seam_store::control_event`, written by `Store::derive_control_audit_events`). Tombstone, erasure, legal-hold,
destroy and GDPR entries are still chained `AUDIT_ENTRY` events as described above.

- **Not a chain link.** A derived event carries `chain_locator` (tag 34) = `(tenant, "_control", "", 0, 0,
  flow_seq)`, the position of the kind-8 entry it was derived from, and **none** of `prev_checksum` (12),
  `digest` (19), `checksum` (20), `chain_manifest` (30) or the Merkle batch link (31-33). It is not a
  link of the per-tenant hash chain; its integrity is the `_control` entry it names, checked on that chain
  (`seam-chain-link:v1`). `seam-verify` treats it as advisory (like the chain anchor) and refuses it if it carries
  any of those fields; a `_control` locator on any other kind, or naming another tenant's chain, is refused.
- **Identity.** `event_id` is `{stream_id}/{tenant}:{entry_id}#{flow_seq}`, `decision_id` is the entry id: fixed by
  the chain position (the Stage B publisher's convention), so a re-derivation carries the same id. Tenant-prefixed
  like the lifecycle events: an entry id such as `resume:<millis>:<session_id>` carries no tenant or nonce, and two
  tenants at the same `_control` position would otherwise collide under a global `event_id` dedup. No outbox row id
  is on the wire (`seq` and `tenant_seq` were deleted at T2). Consumers dedup on `event_id`, as for every
  event. Note that `#{flow_seq}` is a `_control` position here, not a decision chain's.
- **Fields.** `tenant` is always the entry's tenant. `namespace` is `""`: the `_control` body carries no namespace,
  so a derived event is **tenant-scoped**, and a namespace-filtered read (a connector route, `/v1/threat-signals`
  with `namespaces`) does not match it; filter derived audit by tenant. `occurred_at` is the entry's
  `occurred_at_ms`; the payload is the entry's `{action, subject, reason, actor}`. A coalesced refusal window
  (`audit.refusals_coalesced`) is one event, its count in `reason`. A retention purge batch (`crypto_shred_purge`, id
`crypto-shred-batch:`) is one event for up to 256 purged decisions: its `subject` lists their decision ids, one a line
(`\n`), where a one-record `crypto-shred:<id>` entry's `subject` is that one id. `reason` is display text: its format is not a contract, and a consumer needing the count as data waits for a typed field (a proto change).
- **`session_id`** is set only when the entry id has one of these exact grammars, and is absent otherwise (never
  `""`): `admit-reject:{sid}:{nonce}` and `scope-deny:{sid}:{nonce}` (nonce = 32 lowercase hex);
  `policy-deny:{sid}:{refusal}` (refusal = a 26-character Crockford base32 ULID);
  `boundary:{sid}:{field}:{millis}:{nonce}`; `resume:{millis}:{sid}` (the session id is the whole rest, `:`
  included). In the other forms a session id containing `:` changes the part count, so the entry is never
  attributed to another session.
- **`classification`** is keyed off `action`: `Internal` for the management actions (`AuditAction`) and
  `admit.compat_reject`; `Confidential` for every other action, the scope, policy and boundary denials, the
  coalesced window and any action a reader does not know.
- **Delivery.** Exactly once per cell into the outbox: the outbox rows and the advance of the chain's derivation
  cursor (`event_publisher_cursor`, keyed by the `_control` chain key) commit in one transaction, at most 32 rows
  per chain per transaction. Then
  at-least-once on the wire, as every event. Derivation is asynchronous (typically under a second after the
  append) and runs in `flow_seq` order per tenant, so a derived event is not ordered against the same tenant's
  chained events.
- **Stated losses.** An entry appended before its tenant's destroy fence, or before its move seal, and not yet
  derived is never emitted: the fence refuses new outbox rows, the read model goes with the tenant at the drop, and
  a move carries no `audit` rows to the target cell. On the first deploy of
  0.211.0 every `audit` row since 0.204.0 is derived once (a backfill); their `occurred_at`, and so their outbox
  `created_at`, are their original times.
- **On a Raft cell (PUBLISH-CONTROL-MAP).** The deriver does nothing while a seal node is attached; the Stage B
  publisher emits the same event from the committed `_control` log instead
  ([Stage B publisher](#stage-b-publisher-sb-p5b--the-raft-cells-wire)), with no outbox in between, every other field as above. Its `event_publisher_cursor` row for the
  `_control` chain means "acknowledged by the transport", as for a decision chain. A cell that moves to Raft
  starts from wiped data, so no row carries the outbox meaning across.

**`action` is an open string set; a consumer MUST treat an unknown value as opaque** (render it, never
reject the row). #1293 adds four management values, all chained under the subject's tenant and all carrying
**commitments in `subject`, never a raw data subject** (`subject` holds one commitment, or several joined
by `,`):

| `action` | Written when | Entry id (envelope `decision_id`) |
|---|---|---|
| `erasure_previewed` | an operator previews a GDPR erasure (`erasure:preview`), before the preview is returned | `erasure-preview:<tenant>@<millis>` |
| `subject_commitments_recomputed` | an operator recomputes subject commitments (`erasure:preview`), before they are returned | `subject-recompute:<tenant>@<millis>` |
| `subject_commitment_recompute_refused` | a recompute named a subject that is tombstoned in the tenant | `subject-recompute-refused:<tenant>@<millis>` |
| `subject_commitment_tombstoned` | a GDPR erasure, before anything is destroyed (once per subject and tenant) | `subject-tombstone:<tag>`: a keyed, rotation-stable tag under the tenant's erasure key (#1779), not the commitment; `subject` carries the commitment |

#1493 ACDP-4 adds one runtime value, chained under the **relying decision's** tenant (domain
`seam.audit.context-recall.v1`). It is a recall notice, never a change to the sealed record it names:

| `action` | Written when | Entry id (envelope `decision_id`) |
|---|---|---|
| `context_recalled` | the recall worker verified that a remote `acdp://` context a sealed decision relied on is retracted, superseded, or signed by a revoked key on or after its compromise boundary — once per (decision, context, kind) | `context-recall:<decision_id>:<first 16 hex of sha256(ctx_ref)>:<kind>` |

`subject` is the relying `decision_id`; `actor` is **absent** (the notice is the runtime's; absent, never `""`: the (b′) preimage appends `actor` only when present, so `""` digests differently); `reason` is the closed
form `context '<ctx_ref>' recalled: <kind>` with `kind` one of `retracted`, `superseded`, `key_revoked` — no
registry-supplied text (no `actor`, no `reason` from the event) ever enters it. A republication after a recall
writes nothing: a relying party re-resolves the context for its current state.

Retention E7 reserves two values for the epoch archive (`docs/specs/epoch-archive.v1.md`). The labels, entry
ids and the digest below are frozen now. **No producer writes either one yet**: the reverify worker and
`seam-ops epoch download` ship in later E7 phases, and this note changes when they do.

| `action` | Written when | Entry id (envelope `decision_id`) |
|---|---|---|
| `archive_reverified` | once per day, after the reverify worker's metadata pass, on the **cell chain** (system partition, see *Tenant tag* below); domain `seam.audit.archive-reverified.v1` | `archive-reverified:<yyyy-mm-dd>`: a re-run that finds the id already chained writes nothing |
| `epoch_downloaded` | an operator downloads a tenant's archived month (`archive:read`), after keyless verification and **before any record is decrypted**, on that tenant's chain (domain `seam.audit.management.v1`) | `epoch-download:<tenant>:<jti>`: the token's `jti`, which `archive:read` burns, so one token writes at most one |

`archive_reverified` carries `{digest, manifests, failures}`. `digest` is
`seam_trust_aitp::epoch_archive::archive_reverified_digest(date, pairs)`: SHA-256 over
`"seam.audit.archive-reverified.v1" ‖ date (10 ASCII bytes) ‖ u64be(n) ‖` each `(segment_id, manifest_sha256)`
pair as 32 + 32 raw bytes, ascending by `segment_id`. Pinned vectors (`archive_reverified_digest_vectors_are_byte_stable`
in `crates/seam-trust-aitp/src/lib.rs`), each recomputed independently from this preimage: date `2026-11-28` with
no pairs → `cdd11a81f9c2d5f6086adc5be63886d29ac2ea4a94bbb15e4fa72ed10be3ce5d`; one pair →
`f5701a377cbde61576beb587a92592820b6369213411eaa06680994d5181a8b1`; two pairs →
`504def7caf5dbd14fa8eca70952c99a816ad88e41b2b960b9ddfe82bb263d46c`. Pair A is segment `476c19799e9f241896d667c86d5f61b89cea8f6e0e122488ceb53caf0e5fc93e`, manifest
`78bb0ec2fb8c4b353214e59bc7c7537335eb6a675ca9204dfe0fcbab4a8a5b4d`; pair B is segment
`8e9816d8f05a4cbe0237a39cb91e8ffebc18b6d44af54c1190bc2e9c430459ef`, manifest
`81bb7d2cf5fbb12bf69874dbdef713c813b500c165827d4a03ddc8a1f7289b79`; "one pair" is A, "two pairs" is A and B. `epoch_downloaded` is an `AUDIT_ENTRY` action under an
existing domain, not a new event kind. Its `actor` is the token `sub`, and it names the scope, the segments,
the decision id if one was given, and the clearance.

### `ERASURE_CERTIFICATE` (additive, tag 18 — chained)

The signed GDPR erasure attestation (enterprise 2.6): which decisions were crypto-shredded
for a data subject, which were withheld under legal hold, when, and the audit-chain head the
certificate anchors to. Ed25519-signed by the runtime **issuer key** — a data subject or
regulator verifies it from the published issuer AID alone (the domain-separated payload is
`seam.erasure-certificate.v1` length-prefixed framing of every field; see
`seam-trust-aitp::verify_erasure_certificate` for the reference verifier). The event is
**chained** (`prev_checksum` set): the attestation rides the same tamper-evident stream as
the `gdpr_erasure` audit entries it certifies.

**`subject` is the subject's commitment, never the raw subject** (deep-cleanup SEC2-1): the same
tenant-keyed commitment the `subject_commitment_tombstoned` entry and `AUTHORIZE_EVALUATED.subject_digests`
carry, so a sink purges by it directly. Each `gdpr_erasure` entry's `reason` names the commitment too.

```
ErasureCertificate {                       // payload at SeamEvent tag 18
  subject:     string   // the data subject (an AID or operator-scoped subject id)
  erased:      [string] // decision ids whose keys are destroyed (incl. previously shredded)
  held:        [string] // decision ids withheld by legal hold — disclosed, never silent
  erased_at:   u64      // injected run time (millis)
  chain_head:  bytes    // the audit-chain head at certification
  issuer_aid:  string   // the runtime issuer identity (same key as the TCT issuer)
  signature:   bytes    // Ed25519 over the domain-separated certificate payload
}
```

Fields 8-11 are the v2 certificate and 12-14 (`request_locator`, `pinned_items`, `request_entry_digest`) the v3
certificate: see [erasure certificate v3](#erasure-certificate-v3-sb-p65--normative-no-writer-yet).

### `CHAIN_HEAD_ATTESTATION` (additive, tag 22 — chained) — A14

> **Not emitted; replaced later by a per-tenant signed tick.** The runtime's chain-head attestation worker,
> its boot check and its anchors are deleted (old-engine-gone/offline-check-delete). The kind stays defined
> so the wire and the goldens do not move. No database cell writes one: tenant moves, whose seal signed the last
> of them, are refused there.

The audit chain's `(len, head)` **signed by the runtime issuer key** — the keyed root that closes the
fabricated-chain gap. An unkeyed SHA-256 chain with a public genesis lets a transport-controlling adversary
rebuild a self-consistent chain from any fork point; a signed head cannot be minted without the issuer key,
so a forged chain carries no valid attestation and fails verification. The event is **chained**
(`prev_checksum` set) so it is itself tamper-evident, and rewriting any entry at or
before an attestation breaks a link on the path to a **signed** value.

```
ChainHeadAttestation {                     // payload at SeamEvent tag 22
  attested_len:  u64      // number of chain positions covered (S-3: batch members, not entries) = the head's 1-based position
  attested_head: bytes    // the checksum at position attested_len (32 bytes)
  attested_at:   u64      // injected millis
  issuer_aid:    string   // the runtime issuer identity (same key as the TCT + erasure cert)
  digest_schema: u32      // CEILING: the highest record-digest formula that may appear in the attested
                          // prefix (this build signs 4 = record digest v4) — the downgrade guard,
                          // bound into the signature. A bound, not a description: see below.
  signature:     bytes    // Ed25519 over the signed framing below
  tenant:        string   // (tag 7, U-RT-3 Phase 2) which tenant's chain this attests; "" for the
                          // system partition. Selects the signed framing (see below): non-empty ⇒
                          // v2, which signs it (the runtime mints v2 since #835 step 3); "" ⇒ v1.
                          // Since #835 step 4 a verifier accepts no other combination, so a
                          // non-empty value is always a signed claim. An in-stream reader also
                          // requires it to equal the enclosing envelope's `tenant` (see below).
}
```

**Reader obligations on `tenant` (U-RT-3 Phase 3) — part of Verification below, not the wire shape
itself.** These bind an attestation to a tenant only where that attribution is actually load-bearing:
during **authenticity verification under a pinned issuer** (`seam-verify chain --issuer <AID>`, clause
(a) below). Without `--issuer` this field, like every other payload field authenticity inspects (b)–(d),
is opaque bytes the tool never interprets — integrity checking binds an attestation to a tenant only via
the enclosing envelope, exactly as it always has. Under `--issuer`: a reader MUST prefer the payload's
own `tenant`, and MUST refuse the attestation outright if it differs from the enclosing envelope's
`tenant` — one of the two is a lie, and a reader that picks whichever field it happens to read first can
be steered to the wrong tenant's coverage. **Since #835 step 4 this includes a payload `tenant` that is
empty while the envelope's is not** (an attestation minted between U-RT-1 and Phase 2, formerly accepted
as "tenant-unbound" and refused only under strict verification): it is refused unconditionally, because
its signature (v1) never named the tenant whose chain it is attributed to.

**Signed framing** (over the 32-byte SHA-256 **digest**, never the preimage). Two framings. **v1** —
`tenant` is not signed. The runtime mints v1 for the system partition (`tenant == ""`) only; it minted it
for every partition before #835 step 3, and since step 4 a v1 signature is accepted only with an empty
`tenant`:

```
signature = Ed25519( SHA256(
    frame("seam.audit.chain-head-attestation.v1")
  ‖ frame(le64(attested_len)) ‖ frame(attested_head)
  ‖ frame(le64(attested_at)) ‖ frame(le32(digest_schema)) ‖ frame(issuer_aid) ) )
```

**v2** (#835) — the v1 frames under a new domain tag, then `tenant`. Only ever minted over a non-empty
`tenant`; the system partition (`tenant == ""`) stays v1. **Since #835 step 3 every tenant attestation
the runtime mints is v2**, so its `signature` bytes differ from what v1 would produce for the same fields
and a v1-only verifier rejects it:

```
signature = Ed25519( SHA256(
    frame("seam.audit.chain-head-attestation.v2")
  ‖ frame(le64(attested_len)) ‖ frame(attested_head)
  ‖ frame(le64(attested_at)) ‖ frame(le32(digest_schema)) ‖ frame(issuer_aid)
  ‖ frame(tenant) ) )
```

KAT: `chain_head_attestation_v2` in `crates/seam-client/tests/conformance_vectors_extended.json` (the
shared v1 block in `conformance_vectors.json` is unchanged, and verifies with its empty `tenant`).
**Verifier rule (#835 step 4 — strict, no fallback):** the attestation's own `tenant` selects exactly one
framing. Empty `tenant` → **v1 only** (a v2 signature over `""` is refused; v2 is never minted over an
empty tenant). Non-empty `tenant` → **v2 only**: a v1 signature carrying a non-empty `tenant` is refused,
because its `tenant` sits outside the signature and could have been relabelled. There is no grace period
and no toggle. **Consequence for history:** a tenant attestation minted before step 3 (v1, with or without
a payload `tenant`) no longer verifies, so a window or bundle containing one fails authenticity; verify
history from a v2 anchor onward. The party verify route (`VerifyPartyAttestation`) looks the party's key
up under this same signed `tenant`, so its partition is never a caller-chosen selector. Rollout order:
runtime verifier accepts v2 (step 1) → seam-sdk and seam-connectors verifiers (step 2) → runtime signs v2
(step 3) → every verifier refuses v1 for a non-empty tenant (step 4).

**Semantics — a true statement about a prefix.** An attestation asserts: *the entry at position
`attested_len` carries checksum `attested_head`, and the issuer said so.* The chain may advance between the
head read and the append (no lock is held across read→sign→append), so a "stale" attestation is simply one
over a shorter, still-covered prefix; a verifier checks the head **at that position**.

**`digest_schema` is a ceiling, not a description — and it selects nothing.** The field asserts *every
record in the attested prefix has `schema_version <= digest_schema`*; a producer sets it to the highest
formula its build can stamp, which for this build is `4`. A ceiling only ever rises, and an attestation is
never re-signed.

A verifier **must not** read this field to choose a digest formula; it reads each record's own
`schema_version`, and every value other than `4` is refused as unknown (§Record digest — the verifier is
v4-only). The ceiling's job is narrower and is about the *signed artifact*: an attestation is handed to an
external notary, so it must state the verification regime truthfully. A build that stamps v4 while signing
a lower `digest_schema` would be issuing, under the issuer key, exactly the downgrade claim this field
exists to prevent.

**Triggers.** Emitted at **boot** (every restart leaves a signed head immediately, covering restart gaps),
**on growth** (`attest::EVERY` = 1: within one 60 s tick of any new chain entry, so a notary anchor on a quiet chain is covered by a signed head; the worker is **always on**, because an authenticity
root that can be switched off is the gap waiting for one variable), **once per UTC day** (#1556: on the
worker's tick, when `floor(now_ms / (max_age·1000)) > floor(last_attested_ms / (max_age·1000))` with
`attest::MAX_AGE_SECS` = 86400, so the first tick at or after 00:00Z attests every non-empty partition; the
boot attestation seeds `last_attested_ms`, so a same-day restart adds no second daily one; a failed pass
retries next tick), and at **every anchor boundary** (attest-then-anchor, so the externally
notarized `(len, head)` transitively pins an issuer-signed head — see `audit-anchor.md`). The empty chain
(`attested_len == 0`) is never signed (no genesis attestation).

**Per partition, the system partition included (#1196).** Chains are per tenant (U-RT-1), so every trigger
above signs one head **per partition with a non-empty chain** — each tenant's, and the **system partition's**
(wire `tenant == ""`, Postgres `tenant_id IS NULL`: the config-install `AUDIT_ENTRY`s of
[Tenant tag](#tenant-tag--a-producer-rule-invariant-10)). The system partition's attestation is a
`CHAIN_HEAD_ATTESTATION` whose envelope `tenant` **and** payload `tenant` are both `""`, signed by the same
issuer key under the same framing, chained onto that partition's own prior entry (entry id
`chain-attest:<attested_len>`, position = that partition's link count), and it is the third and last kind
that may be tenant-less on the wire. It exists because a whole-chain evidence bundle carries the system
partition and a verifier under `--issuer` requires a covering attestation for **every** partition in the
window, `""` included — an unattested system partition is indistinguishable from a fabricated one. A reader
treats it exactly as any tenant's: payload `""` agreeing with envelope `""` is agreement, **not** the
refused empty-payload case above, and it verifies under v1. The system partition is attested but **never
anchored** (`chain_anchor` is per tenant, `audit-anchor.md`) and has no `--from-anchor` scoped bundle.

**Verification** (`seam-verify chain --issuer <AID>`): (a) every `CHAIN_HEAD_ATTESTATION` verifies against
the **pinned** issuer AID (a mismatch is refused before any signature work — deriving the key from the
attestation's own `issuer_aid` would let a forgery verify against its forger), AND its `attested_head`
equals the running head after `attested_len` chained links (an authentic attestation replayed into a
fabricated chain dies on this position check) — **and, since U-RT-3 Phase 3, its payload `tenant` MUST
equal its envelope's, per "Reader obligations on `tenant`" above, and (since #835 step 4) its signature
MUST verify under the one framing that `tenant` selects**; (b) for every `DECISION_SEALED`, recompute the record
digest (spec §Record digest) from its payload and compare it to the event's `digest` (tag 19) — a
mismatch is a **payload rewrite** (a structural column was changed after sealing; the chain link still
hashes, but the payload no longer matches it); **(b′) every other chained body recomputes too**: a chained `AUDIT_ENTRY` under the domain its `action` selects (management, legal-hold, archive-evict, boundary, denial, purge, erasure, context-recall; the closed tables are [(b′) preimages](#b-preimages-the-closed-entry-tables) below), with its envelope `classification` bound to the one its action's typed reason stamps; a `CHAIN_HEAD_ATTESTATION` under `seam.audit.chain-attest-entry.v1`, and an `ERASURE_CERTIFICATE` under `seam.audit.erasure-cert.v2` — a mismatch is an **entry rewrite** (exit 2). The recompute runs before every attestation check, including attestations at or below an anchored window's base. An attestation's and a certificate's `classification` must be the label the store fixes for its kind (`KIND_CLASSIFICATION_CONTRACT`: `Internal`, `Pii`). Their envelope `namespace` and `occurred_at` are outside the preimage, as the store digests them, and are not bound. `chain --bridge` recomputes both streams' bodies the same way and refuses an uncovered entry outright (exit 2, in a bundle too), and it also requires a pinned attestation on the new stream that covers the move-in itself (`MOVE-IN NOT YET ATTESTED`): on a return trip, the tenant's older signed history would otherwise satisfy `--issuer` before the move-in is attested. v1 certificates predate every deployment (v2 since 2026-07-18; the earliest deployed database is 2026-07-26), so a v2 mismatch is a rewrite, not an older format. A chained body with an action or kind the verifier has no preimage for is **uncovered**: under `--issuer` the answer is NOT KNOWN, exit 4 when nothing else failed, any fault beside it stays exit 2, and the event is named, with its kind and action (otherwise a rewrite relabelled to an unknown action would verify). `--allow-uncovered` reports it instead, for diagnosis, in the human report only; it never pairs with `--json`, so an automated caller cannot get a green over an uncovered entry. Without `--issuer` the content is not checked (exit 0), and the event is still named. Under `--issuer` a no is unconditional, and `--allow-uncovered` output is **NOT VERIFIED** with exit 4: it names the uncovered count and never prints a `VERIFIED` banner (#1561). `fact_appended` is uncovered: it chains the fact's own checksum, not an entry digest; (c) **a `DECISION_SEALED` whose `schema_version` is not
`4` ⇒ REFUSE (UNKNOWN SCHEMA VERSION)**, and **a v4 `DECISION_SEALED` that lacks a non-empty
`ciphertext_digest` (tag 10) ⇒ REFUSE (MISSING COMMITMENT)**, or lacks any of its mandatory sub-digest
and binding tags 11, 12, 14, 15, 16, 17 ⇒ REFUSE (MISSING SUB-DIGEST). Every record is *required* to carry
them, so an absent one is a **strip / downgrade attack** — rewrite a field, drop its input, leave the
`(prev,digest,checksum)` triple intact (the signed head cannot catch it: tag 19 is copied unchanged, so
the head still matches and the signature verifies) — or a non-conforming producer. Both fail under
`--issuer`; treating the strip as *cannot-recompute, not-a-failure* is exactly the hole design (a) exists
to close. Nothing is skipped: there is no un-recomputable record class. Without `--issuer` none of (a)–(e)
runs (a consumer with no issuer key legitimately checks integrity only); (d) **zero valid
attestations under `--issuer` ⇒ REFUSE** — a forger cannot mint one, so their absence is the
fabricated-chain tell, and a green-with-no-attestations would be a coverage hole reporting green.
**An attestation whose `attested_len` is 0 ⇒ REFUSE, outright and unconditionally** — it makes no
claim (a conforming producer never signs the empty chain; see Triggers above), so its presence on the
wire is itself the non-conforming-producer tell, and it can never be the attestation that satisfies
this clause: a `CHAIN AUTHENTICATED` whose only warrant is a signature over nothing is the same
coverage hole reporting green, this time with the issuer's signature on it. (e)
**an attestation whose `digest_schema` is BELOW the highest `schema_version` of any `DECISION_SEALED` in
its attested prefix ⇒ REFUSE** — it is a signed downgrade claim, and it is reported **distinctly** from a
payload rewrite (b) and from a strip (c), because the three have different causes and different
remediations.

This is the consumer half of the ceiling the paragraph above makes normative for producers; without it
the field is an assertion nobody checks. It is *nearly* redundant cryptographically — `schema_version` is
framed into every record digest, which is bound into the checksum chain the attested head commits to, so
a per-record downgrade already breaks a link under (b). What (e) adds is narrower and is the whole point
of the field: it checks the **signed, externally-notarized artifact** against the chain it claims to
cover. The artifact is what a third party is handed, and the case (b) cannot reach is a **rolled-back
producer** — a build whose ceiling regressed below 4 signing an honest, unmodified chain that already
contains v4 records. Every link hashes, every digest recomputes, and the issuer has
nonetheless signed a false statement about the verification regime.

Three properties of (e) are load-bearing and a verifier that gets any of them wrong is worse than one
that omits the check:

- **`>=`, never `==`.** The check is `digest_schema >= max(schema_version)` over the prefix. A ceiling
  only ever rises and existing attestations are never re-signed, so an `==` reading would refuse a valid
  attestation the moment a future formula raises the producer's ceiling.
- **Over the attested PREFIX only** — the first `attested_len` chained links, not the whole chain. A
  stale attestation legitimately covers a shorter prefix than the chain's current length (see the
  read→sign→append note above), so comparing it against records sealed *after* it were signed would
  refuse a valid attestation for a race the design explicitly permits.
- **Each attestation independently.** A chain carries many, at different lengths and possibly from
  different issuer keys across a rotation; each is checked against its own prefix.

An `attested_len == 0` prefix is empty, so its maximum is undefined and (e) cannot fire — it never gets
the chance: clause (d) refuses the vacuous attestation itself, outright, before (e) is consulted.
Likewise a **non-empty** prefix that happens to
contain no `DECISION_SEALED` at all has no witness, so (e) cannot fire there either: the rule is
existential over the covered records, not a claim about the prefix's length. Stated because the two
natural implementations — a running maximum seeded at `0`, and an iterate-and-compare over the covered
records — must agree here, and only one of them makes that obvious.

**Anchored verification (clause (f) — windowed start).** A consumer may hold only a *window* of the
stream — a transport has a retention horizon, and an evidence bundle is deliberately scoped — so a
verifier MAY accept an **anchored start**: a `CHAIN_HEAD_ATTESTATION` artifact (the six payload fields
above, supplied out of band — e.g. one element of the public `GET /v1/anchors` feed) whose
`(attested_len, attested_head)` seeds the running head in place of genesis. An anchored start
**relocates the trust root**, so all of the following are normative:

- **(f0) — an anchored start is per tenant (U-RT-3 Phase 3).** Chains are per-`tenant` (see above), so
  an anchor seeds exactly one tenant's chain. A verifier checking a multi-tenant window MAY be given
  several anchors, **at most one per tenant**, each attributed to the tenant it names (its own payload
  `tenant` since Phase 2, or the envelope's when the anchor is loaded as a full event). An anchor naming
  a tenant absent from the window ⇒ REFUSE: the operator asked for a start the window does not contain,
  and silently dropping it would verify a start nobody chose. Two anchors naming the same tenant are a
  usage error. An anchor with no `tenant` (minted before Phase 3, or the system partition's) is a v1
  signature and seeds **only** the `""` partition (#835 step 4): the former fallback to the window's
  sole tenant is gone, since it seeded a tenant chain from a signature that never named that tenant.
- **Note — accepted-restart points in the production chain (#1009).** A verifier or tracker that assumes
  one unbroken chain per `tenant` WILL see breaks in production history that are not forks or loss: the
  legacy global-chained prefix, a tenant whose per-tenant chain re-roots at genesis
  where an older tenant's links to a backfilled legacy row, and two interleaved system sub-chains in the
  NULL partition. They are enumerated, with how to confirm them read-only, in
  [`docs/runbooks/audit-chain-boundaries.md`](../runbooks/audit-chain-boundaries.md); resolve each with a
  per-tenant anchored start (f0), never by re-enrolling or rewriting rows.
- **(f1) — the anchor is validated before it is trusted, and only under a pinned issuer.** An
  anchored start is accepted only when `--issuer` is given, and the anchor's signature MUST verify
  against a pinned issuer AID under the signed framing above, before anything is verified from it.
  An unsigned, forged, or unpinned-issuer anchor ⇒ REFUSE — never fall back to genesis, and never
  seed an unverified head. A verifier that seeds an arbitrary caller-supplied head can be told to
  skip a tampered prefix; a bare `(len, head)` pair with no signature is a premise, not a claim, and
  MUST NOT be an accepted input shape. A forger cannot mint an issuer-signed anchor over a tampered
  prefix's head, which is exactly what makes this mode no weaker than a genesis start.
- **(f2) — a vacuous anchor is refused.** An anchor whose `attested_len` is 0 ⇒ REFUSE: it is the
  artifact clause (d) already refuses on the wire, and as a start it would re-create genesis seeding
  through the back door under an artifact no conforming producer signs.
- **(f3) — window positions are anchor-relative.** Link *k* of the window sits at absolute position
  `attested_len + k`, and the first chained event MUST extend `attested_head` (clause-(a) linking is
  otherwise unchanged). An in-window attestation attesting a position beyond the window ⇒ REFUSE
  (unchanged); attesting exactly the anchor's `attested_len` ⇒ its head MUST equal the anchor's;
  attesting a position *below* the anchor's cannot be checked against heads the window does not
  contain — its signature is still verified, and it is then skipped and REPORTED, never silently
  dropped and never counted toward (f4). (The read→sign→append race above can legitimately place
  such an attestation inside the window.)
- **(f4) — clause (d), re-scoped.** At least one valid attestation whose `attested_len` is
  **strictly greater** than the anchor's MUST be present, else REFUSE. Evaluated **per anchored
  tenant** (f0): an anchor for one tenant is never satisfied by another tenant's coverage. The anchor
  itself never satisfies (d): the anchor feed is public, so a fabricated window appended to a genuine
  anchor would otherwise authenticate with zero issuer coverage of its own. The anchor warrants the
  prefix; only an in-window attestation warrants the window.
- **(f5) — clause (e), re-scoped.** The ceiling is checked over the window's covered links only,
  with the running maximum seeded at 0 — never seeded from the anchor's `digest_schema`, which is a
  ceiling, not the prefix's actual maximum (seeding from it would refuse a valid in-window attestation
  whose ceiling is below the anchor's, violating the `>=`-never-`==` property above). Records at or
  below the anchor are not in the input; their regime is warranted solely by the anchor's own
  signed ceiling.
- **(f6) — the verdict states its premise.** An anchored verdict MUST report the anchor's
  `attested_len` and head. A green anchored verdict is a claim about the window and about the
  issuer-signed anchor — never about the prefix below it, which is covered exactly as far as an
  issuer signature covers it and no further.

What anchored verification does **not** weaken: within-window truncation, insertion, and reorder are
caught by (a) exactly as from genesis; tail truncation is exactly as visible as from genesis (the
integrity-only tail, and comparison against a later anchor); and a tampered prefix cannot be skipped,
because a forger cannot produce the issuer-signed anchor an anchored start requires.


##### (b′) preimages: the closed entry tables

A verifier transcribes these, not `seam-verify/src/entry.rs` (#1561). Every preimage is SHA-256 over a
sequence of **fields, each framed as a u32 little-endian byte length followed by the bytes**, except where a
field is marked *raw*.

**`AUDIT_ENTRY`** (the store's `ActionEntry`): the fields `domain`, `action`, envelope `tenant`, envelope
`namespace`, envelope `session_id` (**absent ≡ `""`**), `subject`, `reason`, in that order, each framed;
then envelope `occurred_at` as a *raw* u64 LE (8 bytes, no length prefix); then `actor`, framed, **only
when present** (absent appends nothing; `Some("")` appends a zero length and so digests differently).

| domain | actions | envelope `classification` |
|---|---|---|
| `seam.audit.management.v1` | `session_resumed`, `session_cancelled`, `party_registered`, `party_removed`, `cross_namespace_grant_placed`, `cross_namespace_grant_revoked`, `tenant_enrolled`, `tenant_revoked`, `config_snapshot_installed`, `config_section_removed`, `events_redriven`, `erasure_previewed`, `subject_commitments_recomputed`, `subject_commitment_recompute_refused`, `subject_commitment_tombstoned`, `tenant_move_out`, `tenant_move_in` | `Internal` |
| `seam.audit.legal-hold.v1` | `hold_placed`, `hold_released`, `hold_carried` | `Internal` |
| `seam.audit.archive-evict.v1` | `ciphertext_evicted` | `Internal` |
| `seam.audit.boundary.v1` | `boundary.data_flagged` | `Confidential` |
| `seam.audit.denial.v1` | `admit.compat_reject` | `Internal` |
| `seam.audit.denial.v1` | `execute.scope_deny` | `Confidential` |
| `seam.audit.denial.v1` | `commit.policy_deny` | `Confidential` |
| `seam.audit.purge.v1` | `crypto_shred_purge` | `Internal` |
| `seam.audit.erasure.v1` | `gdpr_erasure` | `Pii` |
| `seam.audit.erasure.v1` | `tenant_kek_shred` | `Internal` |
| `seam.audit.erasure.v1` | `authorize_record_erased` | `Internal` |
| `seam.audit.context-recall.v1` | `context_recalled` | `Internal` |

`commit.policy_deny` (#2073) is a commit-time policy refusal: one chained entry on the refused session's
seal chain (its flow chain, or the tenant chain when the session ran in no flow), entry id
`policy-deny:{session_id}:{refusal_id}` (`refusal_id` a ULID, unique per refusal). `subject` is the verified
caller of the refused commit; `reason` is exactly
`policy '{policy_version}' (mode '{mode}') refused: {reason}`, where `policy_version` is the STAGED version
(#561) and `reason` the already-redacted deny reason (#542), which may itself contain `"; "` and is never
split. Since Authorize D3 every commit-time refusal (one-shot `RunDecision` and the interactive Session API)
writes this entry **synchronously, before the refusal is returned**: a refusal whose entry cannot be written is
answered `REFUSAL_UNRECORDED` (retryable; FAILED_PRECONDITION + `RetryInfo` / HTTP 409 + `Retry-After`), never
delivered as a final denial. An interactive refusal is recoverable, so on one seal chain a `commit.policy_deny`
may be followed by another `commit.policy_deny` (a retried, again-refused commit) or by the session's seal.

**Open-time selection refusals are not commit-time refusals and write no entry.** `seam_selection_unsupported_path`
(a `RunDecision` on a selection policy with the flag on) and `seam_selection_flag_unreadable` (the
`option_selection` flag cannot be read at open) are answered `PolicyDenied` with **no** `commit.policy_deny`
entry: they refuse before any coordination exists (no vote dispatched, no proposal, no session state, nothing
sealed), so there is no decision to account for and no chain position that a denial entry could attest. A
retry re-evaluates at open. Every refusal after open, at the commit gate, takes the chained path above.

`seam.audit.archive-evict.v1` is historical: the verifier still accepts it, and no runtime writes it since retention
E0 (migration 0064).

Any other `action` (including `fact_appended`, which chains the fact's own checksum) is **uncovered**.

**`CHAIN_HEAD_ATTESTATION`**: framed `seam.audit.chain-attest-entry.v1`, `attested_len` (u64 LE),
`attested_head`, `attested_at` (u64 LE), `digest_schema` (u32 LE), `issuer_aid`, `signature`; each of these
seven is framed, the integers as their LE bytes. Envelope `classification` is `Internal`.

**`ERASURE_CERTIFICATE`**: framed `seam.audit.erasure-cert.v2`, `subject`, the count of `erased` (its u32 LE
bytes, framed), each `erased` id, the count of `held` (framed likewise), each `held` id, `erased_at`
(u64 LE), `chain_head`, `issuer_aid`, `signature`. Envelope `classification` is `Pii`.

### `SESSION_LIFECYCLE` (additive, tag 21 — advisory, not chained) — CP-09

A session lifecycle transition for the session named by the envelope `session_id`. **Advisory**: it
carries no `digest`/`checksum` and never perturbs the audit chain (a verifier keys on field presence,
§Ordering & integrity). Consumers MUST tolerate unknown `phase` values (additive vocabulary). Two are emitted:

- `"opened"`, on every interactive session open.
- `"ended_unsealed"`, when the runtime removed a session that can never seal, because its subject is erased or its
  tenant destroyed ([`session-lifecycle.md`](session-lifecycle.md)). That session
  never seals. A `DECISION_SEALED` with the same session id can still follow, from a new one-shot decision under that id.
  It says neither the reason nor the person. `mode`, `policy_version` and `opened_at_millis` are those of the open. It can be delivered twice with one `event_id`. A tenant whose
  stream already takes no events gets none.

```proto
message SessionLifecycle {           // envelope tag 21
  string phase = 1;                  // "opened" | "ended_unsealed" (vocabulary is additive)
  string mode = 2;                   // the canonical MACP mode id the session opened in
  string policy_version = 3;         // the policy the binding named at open — STAGED, not "bound"
  uint64 opened_at_millis = 4;       // the caller-injected session clock at open
  repeated AgentPin pins = 5;        // #1359 — per admitted participant, in admission order ("opened" only)
}

message AgentPin {
  string agent_id = 1;               // the registry agent id
  string version = 2;                // the registry version admission pinned (never re-pinned mid-session)
}
```

JSON: `session_lifecycle.pins: [{"agent_id": "...", "version": "..."}]`, **omitted when empty**.

**In-flight accounting (B-INFLIGHT, #1359).** A consumer derives the live sessions per `(tenant, agent,
version)` from the stream alone: a `SESSION_LIFECYCLE` `"opened"` adds one per pin; the session's
`DECISION_SEALED`, or its `SESSION_LIFECYCLE` `"ended_unsealed"` (same envelope `tenant` + `session_id`), removes it.
Every terminal state seals — `Resolved`, `Cancelled`, and a TTL-elapsed session is sealed `Expired` before eviction. A
session is removed unsealed only when its seal is refused for good, and `"ended_unsealed"` says so. One-shot decisions emit no `"opened"`; their seal arrives immediately. A
consumer removes a session at most once per id: a one-shot's seal after `"ended_unsealed"` under the same id removes nothing. There
is no caught-up marker on the stream: a follow-tail consumer declares itself caught up at the head it
reads. **Restart gap:** live sessions are process-resident, so a runtime restart drops any still-open
session without a seal; such an `"opened"` is never followed by its `DECISION_SEALED`, and a consumer
must age it out against its own TTL bound.

**`policy_version` is STAGED, not proof of enforcement.** It names what the binding staged at open,
exactly as the identically named field on `seam.api.v1.DecisionResponse` does. A populated value is
not on its own evidence that the named policy's rules evaluated anything — and here it cannot be:
this event emits at `phase = "opened"`, **before anything seals**, so no enforcement fact exists yet.
The stream carries the companion one event later — `DecisionSealed.policy_rules_digest` (tag 13),
joinable by `session_id`. Read that, not this, for what actually bound.

Envelope: `event_id = "{tenant}:{session_id}#lc:{phase}@{opened_at_millis}"` (tenant-prefixed since
P12b: session ids are client-chosen, so two tenants opening the same
session id in the same millisecond would otherwise collide under a global `event_id` dedup) — salted with the open timestamp
because a session id can be RE-opened after sweep eviction, and delivery dedups by `event_id` (an
unsalted id would pin a deduping consumer to the first open's stale payload). `classification` is
**fixed `Internal`** (operational metadata — phase/mode/policy/timestamp and registry agent pins; no subject, secret,
or agent content — so classification-gated redaction rules never fire on this kind: gate on `when_kind`).

### `AUTHORIZE_EVALUATED` (additive, tag 23 — advisory, not chained)

The audit row for one advisory authorization (`SeamAuthorization.Authorize`). That path **seals
nothing** — no decision record, no DEK, no chain append — so this event is the *only* trace the call ever
happened, and `authorize_id` (a ULID) is its handle. **Advisory**: no `digest`/`checksum`, empty
`prev_checksum`; chaining a hot per-tool-call loop into the audit ledger would let traffic volume drive
the chain. The envelope `decision_id` is deliberately **absent** — an `authorize_id` is not a
`decision_id`, and populating it would invite a consumer to join to a sealed decision that does not exist.

```proto
message AuthorizeEvaluated {           // envelope tag 23
  string authorize_id = 1;             // ULID — the handle returned to the caller
  optional string client_request_id = 2; // the caller's idempotent audit-join key, when supplied
  string agent_aid = 3;                // the VERIFIED caller AID (derived, never asserted)
  string agent_id = 4;                 // audit-only LABEL, never the scope-floor key (see agent_aid)
  string tool_name = 5;
  string tool_input_digest = 6;        // "hmac-sha256:<kid>:<hex>" — a KEYED commitment
  string verdict = 7;                  // "ALLOW" | "DENY" | "TRANSFORM" | "ESCALATE"
  string reason = 8;                   // closed-set / operator-authored only (D-030)
  string policy_version = 9;           // the policy the binding named — STAGED, not "ran under"
  reserved 10;                         // was the singular `subject_digest` — deleted in 0.121.0
  reserved "subject_digest";
  repeated string subject_digests = 11; // one keyed commitment PER effective subject (#715) — NEVER the raw subject
  optional string outcome = 12;        // R5: the recorded decision's outcome, only when a decision was recorded
  bool record_stored = 13;             // R5: true when this call's authorize record was written with this row
}
```

**`outcome` (tag 12) and `record_stored` (tag 13), R5 (#2076).** Both are additive. When unset they put no bytes
on the wire and no keys in the canonical JSON, so a row without them is byte-identical to one written before
they existed.
- `outcome` is `AuthorizeRequest.decision.outcome`, a label the caller signed under `call_sig` v4: 1–64 bytes of
  `[a-z0-9_.-]`. It is carried plain by design. The decision `data` never rides the event; it lives only in the
  encrypted authorize record, joined by `authorize_id`.
- `record_stored` is `true` only when this call's authorize record was written in the same transaction as the row.
- **Set together, since R5b.** A call carrying a `decision` emits its row only when its authorize record commits
  with it, so a row with `outcome` set always has `record_stored = true`, and that row is never sampled out. A call
  without a decision leaves both unset, as before. A call whose decision is refused emits no row at all
  (`authorize.v1.md`, "Recording a decision"). A reader MUST handle both states.
- The change moves the `seam_event_descriptor` and `seam_event_corpus` goldens: the hub manifest moves first and
  the vendored copies follow it.

**`subject_digests` (tag 11, #715).** One keyed commitment per effective subject of the authorize call — the union of
`AuthorizeRequest.subjects`, deduped in request order, at most 16 (the singular `AuthorizeRequest.subject`, which used to
lead the union, is reserved since runtime 0.120.0, S3-O4). Each element is a keyed commitment
(`hmac-sha256:<kid>:<hex>`, the tenant's key, one per-tenant domain): it cannot be tied to
a subject without the tenant's key and carries no bare-hash oracle. The row is
append-only, and EVERY subject of a call is recomputable by the runtime's audited recompute
route (`POST /v1/erasure/subject-commitments`, see below). **Tag 11 is the one subject carrier.** The singular
`subject_digest` (tag 10), which only ever repeated element 0, is deleted and reserved since runtime 0.121.0
(deep-cleanup train 1). **Reader rule:** read the subjects from `subject_digests` alone; a row with no subject has it
empty. A stray tag 10 on a row is an unknown field and carries nothing. Subjects are committed **byte-exact**: the producer neither trims, case-folds nor normalizes, so a recompute must use the exact bytes the caller sent; the runtime commits what it is *told* is a subject. Every `AUTHORIZE_EVALUATED` row — and therefore every commitment on it — exists only when the row is emitted (`emit_events`, sampling) and survives only for the outbox retention window. Empty on subject-less calls — it is omitted from the
canonical JSON when empty. Every element is held to the commitment scheme (`hmac-sha256:…`). The tag-10 deletion
changes the `seam_event_descriptor` golden: the hub manifest moves first and the vendored copies follow it.

**`policy_version` is STAGED, not proof of enforcement.** The authorize path produces **no
enforcement fact at all**, by design: it seals nothing, and v1 routes and records policy without
varying the verdict by policy content (no generic rule body exists — the scope floor, the guard and
the escalate list are the honest v1). A companion attestation here would be always-false, so there
is none; a populated `policy_version` proves only that a policy was routed and recorded.

Envelope: `event_id = "{authorize_id}#az#{seq}"`; `classification` is **fixed `Internal`** (ids, digests,
and a closed-set reason — no subject, secret, or agent content can reach it, so classification-gated
redaction never fires: gate on `when_kind`).

**PII rule.** The end-user data subject rides ONLY as `subject_digests`, and the request input ONLY as
`tool_input_digest`. Both are **keyed commitments**, not bare hashes:

```
hmac-sha256:<kid>:<hex>     hex = HMAC-SHA256(k_tenant, put(domain) ‖ put(tenant) ‖ put(value))
```

`put(x) = le32(len(x)) ‖ x` — a little-endian u32 byte-length prefix, then the raw bytes (identical to
`frame(x)` in §"Record digest"). `<hex>` is the lowercase hex of the full 32-byte HMAC.

GDPR erasure walks *decision records*; an outbox row is un-shredable, so a raw end-user id here would
be an un-erasable copy of it. A **bare** hash was never sufficient for that. An end-user identifier
has a small, enumerable preimage space, so `sha256(subject)` is a set-membership oracle: anyone
holding the row can confirm a guess at the identifier by brute force or a rainbow table, without
breaking anything. Keying the construction removes that oracle.

**`k_tenant` is per tenant (#1293).** In production it is a random 256-bit key minted on the tenant's first
use and stored wrapped under the tenant's #807 KEK; it is used only inside the runtime and never exported.
A tenant KEK rotation re-wraps it without changing it, so a tenant's `<kid>` is stable for the tenant's
lifetime. **A tenant crypto-shred (`shred-tenant`) destroys it**: every commitment ever emitted for that
tenant — including every downstream copy — becomes permanently unlinkable. A production runtime refuses to
derive commitment keys from its issuer seed; only a dev runtime does (`HMAC(seed, put(label) ‖ put(tenant))`,
which conceals nothing where the seed is public, e.g. `SEAM_DEV_INSECURE`). `<kid>` is a 4-byte key-id derived
from the key material itself, so a row always names the key it was written under.

**The request side is unchanged.** `seam.api.v1`'s request `tool_input_digest` is still
`sha256:<hex>` over the RFC 8785 (JCS) canonical input, and is still what `call_sig` covers. Only the
value this runtime *emits* is a commitment. The two are deliberately different constructions and must
not be compared to each other.

**What this preserves, and what it costs.**

- **Correlation is preserved within one tenant.** Two rows of a tenant sharing a commitment are the same
  underlying value, so joins, dedup and counting work. Commitments never correlate across tenants (the
  tenant is inside the MAC and the key is per tenant).
- **Recompute is in-band and audited, never unilateral (#1293).** Confirming that a given subject
  produced a given row requires `k_tenant`, which only the runtime holds. An erasure operator uses
  `POST /v1/erasure/subject-commitments` (scope `erasure:preview`; body `{tenant, subjects[1..16],
  experiments?[0..16], without_test?}`; response `{tenant, kid, results:[{subject_index, commitment, unit_tags?,
  unit_tag_without_test?}]}` — raw
  subjects never echoed). Every call chains a `subject_commitments_recomputed` `AUDIT_ENTRY` before it
  answers, and a subject that has been erased in the tenant is **refused** (403 `POLICY_DENIED`, audited as
  `subject_commitment_recompute_refused`). There is no export and no offline recompute. (gRPC parity is a
  later, additive `seam.api.v1` RPC.)
- **Branchpoint `unit_tag` recompute (BP-17).** The same call with `experiments` (experiment ULIDs, distinct,
  not required to be installed) returns, per result, `unit_tags: {experiment_id: tag}` — the subject-unit
  `unit_tag` a split trailer and its `LEARNING_DECISION.unit_tag` carry for that subject. `unit_tags` is
  present iff `experiments` was sent non-empty; without it the response is unchanged. Decision-unit tags are
  not computed. A sink retaining `LEARNING_DECISION` rows purges them by these tags after the experiment's
  final evidence (`docs/runbooks/gdpr-erasure.md` Step 5). With `without_test: true` each result also has
  `unit_tag_without_test`: the tag on the rows of that subject's decisions in no test (`none` and `router`).

**Erasure of a subject's commitments — the consumer obligation (#1293 D3).** A GDPR erasure
(`POST /v1/erasure`) first chains a `subject_commitment_tombstoned` `AUDIT_ENTRY` carrying the subject's
commitment, then crypto-shreds the subject's decision records; the `ERASURE_CERTIFICATE` names the same
commitment as its `subject`. The runtime's own outbox rows age out
within the retention window (≥ 8 days after relay consumption); the long-lived copies are in the sinks,
and **a sink that retains `AUTHORIZE_EVALUATED` beyond the outbox window MUST support purge by
commitment**: given a commitment from the recompute route or from the erasure certificate's `subject`, delete or null every row of that tenant whose
any `subject_digests` element equals it. A sink MAY additionally purge on the
`subject_commitment_tombstoned` entry it receives on the stream. After a tenant crypto-shred no sink
action is required for linkability (the key is gone), though a sink MAY drop the tenant's rows.

**Pre-#1293 rows — read this before writing any query that spans the cutover.** No backward
compatibility is kept:

- Rows written before #484 carry **bare** `sha256:` values (brute-forceable permanently), and rows
  written between #484 and #1293 carry commitments under the retired **deployment-wide** key, which
  is derivable by anyone holding the issuer seed and which the runtime no longer holds. **Neither can
  be recomputed** by the route above. The one-time drop of those digests that sinks used to owe is
  **discharged**: the runtime's copies have aged out of the outbox. The only sink copy that held them,
  the shared MinIO archive, was deleted (seam-connectors D-124). The archive sink now writes the null form
  (seam-connectors D-089), and prd and partner data before then is test data (owner rule). No sink
  obligation remains for these rows. A sink that finds one anyway nulls `subject_digests` (and the
  since-reserved `subject_digest`) / `tool_input_digest` and keeps `authorize_id` for joins.
- **Rows across the cutover never join on a commitment.** A query spanning the deploy returns nothing
  rather than erroring. Join on `authorize_id`.
- **The SDK handle-log join.** An SDK's local handle log records the *request-side*
  `tool_input_digest`, which this change does not touch, so it no longer equals the value on the
  corresponding outbox row. The documented join is on `authorize_id` and stays correct; an
  improvised join on the digest breaks silently and returns empty.

**Emission contract.** Emission is per-namespace config (`authorize.emit_events`, default on) with an
`authorize.event_sample_rate` knob — **except for `ESCALATE`**, which always emits (sampling-exempt) and
whose append is **fail-closed**: an ESCALATE whose append fails returns an error rather than the verdict,
because an escalation nobody can ever see is not an escalation. ALLOW/DENY/TRANSFORM appends stay
fail-open (verdict returned, `seam.security` WARN logged). The `{authorize_id, client_request_id?,
agent_aid, agent_id, tool_name, tool_input_digest, subject_digests?, reason}` field set on an ESCALATE row
is the complete event-side contract an escalation consumer reads — built from events alone, with no wire
change.

**An ESCALATE also writes a second, non-event row, and a consumer must not confuse the two.** Since A1
the runtime keeps a durable keyed record of every ESCALATE in its own table (`authorize_escalation`,
`crates/seam-store/migrations/0025_authorize_escalation.sql`), written in the **same store transaction**
as the outbox append — so the escalation inbox is no longer "built from events alone", and an
`AUTHORIZE_EVALUATED` row with `verdict: ESCALATE` implies a matching stored row (and the reverse). Two
differences matter to anyone joining across them. First, that table stores the caller's **raw**
`sha256:<hex>` `tool_input_digest`, while the outbox row above carries the `#484` keyed commitment — the
two are not equal and never join; join on `authorize_id`. Second, the table stores **no**
subject commitment at all. The stored row is also retention-bounded and is deleted on expiry, whereas the
outbox row's lifetime is the relay-GC window; neither is a mirror of the other.


### `POLICY_DENIED` — retired (tag 24 reserved, Authorize D3)

The advisory, unchained `POLICY_DENIED` row (tag 24, `message PolicyDenied`) is **gone**: tag 24 and the
field name `policy_denied` are `reserved` in `seam_event.proto` and are never reused. A commit-time policy
refusal is now the chained `commit.policy_deny` `AUDIT_ENTRY` described under the denial domain
(`seam.audit.denial.v1`) above — on the chain, verifiable, written before the caller is told. The reason
rule (D-030, #542 redaction) and the "never split `reason`" rule carry over unchanged to that entry's
`reason` text. A consumer that filtered on `POLICY_DENIED` must filter on
`AUDIT_ENTRY` with action `commit.policy_deny` instead.

### `EVENT_REDRIVEN` (additive, tag 26 — advisory, not chained) — #1176

An operator **re-drove** an existing outbox event by reference (DLQ retry option C,
`SeamEvents.RedriveEvents` / `POST /v1/events/redrive`, scope `events:redrive`). The operator names the
event by its coordinates — a chain locator and a bounded `flow_seq` range (§Raft-cell readers) — optionally
cross-checked by `event_id`, and the runtime reads **its own stored row** and appends this wrapper. A DLQ letter's bytes never reach the main stream, so a forged letter (any consumer
or tenant can write a DLQ) cannot be laundered into `seam.events.v1` by a retry.

```proto
message EventRedriven {                // envelope tag 26
  bytes event = 1;                     // the original outbox row, VERBATIM seam-event.v1 protobuf
  string original_event_id = 2;        // copy of the inner event_id — the consumers' dedup key
  reserved 3;                          // `original_seq`: deleted at T2 (SB-F7)
  string original_kind = 4;            // copy of the inner kind
}
```

**A wrapper, not a re-append.** A verbatim copy of the original row at a fresh offset would carry a
`prev_checksum` (for a chained kind) that no longer fits the stream: every chain-verifying
reader — the relay first — would read it as a replay. So the wrapper is an ordinary advisory event, and the original travels inside it untouched (every digest, checksum
and signature in it still verifies; it is never re-encoded).

Envelope: `event_id = "{original_event_id}#rd#{suffix}"` (unique per re-drive; since k8s P7 `{stream_id}/{original_local}#rd#{suffix}` — one prefix, never two, see §Delivery stream); `tenant`, `namespace`,
`classification`, `session_id` and `decision_id` are **copied from the inner event**, so tenant
partitioning and classification-gated redaction treat the wrapper exactly as they treat what it carries
(`classification` therefore **varies** — a re-driven `ERASURE_CERTIFICATE` is `Pii`). **Advisory**: no
`digest`/`checksum`, empty `prev_checksum`.

**Consumers.** A consumer that re-delivers the inner event (the relay, for a DLQ retry) dedups it on the
inner `event_id`, exactly as it dedups any at-least-once duplicate, so re-driving twice is harmless. The
scalar copies let a router act without decoding `event`; a consumer that needs certainty decodes it.
An `EVENT_REDRIVEN` is itself never re-drivable (the operation answers `not_redrivable`; re-drive the
original).

**Audit.** Each call that re-drives anything first chains an `AUDIT_ENTRY` with action `events_redriven`
under the re-driven tenant; if that append fails, nothing is re-driven.

**Retention.** A re-drive needs the original row, so the outbox retention window has an 8-day floor (the
DLQ topic's 7-day retention plus a day of delivery lag; see §Retention). A position the read model does not have
answers `not_found` — never a silent no-op.

### `BUDGET_BREACH` (additive, tag 17 — advisory, not chained)

The enterprise-6.2 escalation signal on the R9 Suspended/HITL path. `severity: "hard"` means
the session is now **Suspended**, waiting for an approver to resume, raise the budget, or
cancel (its TTL is paused); `"soft"` is the once-per-session early warning. Joined to the
session by the envelope `session_id`; the envelope `cost_micros` carries the ledger's cost
spend (R11) — as it now also does on `DECISION_SEALED`.

```
BudgetBreach {                             // payload at SeamEvent tag 17
  severity:    string   // "hard" | "soft"
  dimension:   string   // "messages" | "tokens" | "cost_micros" | "wall_ms"
  limit:       u64      // the limit on the breached dimension
  messages:    u64      // ── the full ledger snapshot at the breach ──
  tokens:      u64
  cost_micros: u64
  wall_ms:     u64
}
```

`DECISION_SEALED` payloads carry the **structural** (non-encrypted) columns of the `DecisionRecord`
(`decision_id`, `tenant`, `namespace`, `mode`, `policy_version`, `outcome`, `supersedes`, `sealed_at`,
`schema_version`, …) — never the `Encrypted<Commitment>` plaintext. A consumer that needs the
commitment body holds the key; the stream never carries openable secrets.

Every payload **must** carry `ciphertext_digest` (payload **tag 10**, since **A14**):
`SHA256(ciphertext)` — the one input to the record digest a stream consumer does not hold, collapsed to
32 bytes. It discloses nothing (a hash of a high-entropy AEAD ciphertext) and lets a consumer recompute
the record `digest` from what it received (see §Record digest). Payload tags 11-17 are likewise
mandatory except the genuinely optional tag 13 (§Record digest (v4)).

**A stripped tag 10 is an attack, not a safe downgrade.** Dropping tag 10 while leaving the
`(prev_checksum, digest, checksum)` triple intact lets an adversary rewrite a structural column and evade
the recompute — the signed head cannot catch it, because `digest` (tag 19) is copied unchanged. Under
`--issuer` a verifier therefore **fails** a `DECISION_SEALED` that lacks a non-empty
`ciphertext_digest` (see §Ordering & integrity Verification (c)); it does **not** treat the strip as a
downgrade to integrity-only. The legitimate "no issuer key ⇒ integrity-only" story is unchanged — it is a
property of running *without* `--issuer`, not of stripping a field the producer is required to emit.

### Advisory learning kinds (additive, v1)

`LEARNING_DECISION` and `LEARNING_OUTCOME` are **advisory**: emitted by the orchestrator layer
(`seamd`), **never** by the kernel, carrying **no binding authority**. They ride the same `SeamEvent`
envelope but are **not** part of the audit hash-chain (`prev_checksum` is empty) and are joined to a
decision by the envelope `decision_id`. They are **purely additive** — a `DECISION_SEALED` event's wire
bytes are byte-identical to the pre-learning schema (the new payloads live at fresh prost **tags 14/15**,
absent on a decision event). The external `seam-learning` plane consumes them; ordinary connectors that
don't understand them ignore them (tolerant-reader rule). Consumers dedup by `event_id`.
`LEARNING_*` carry `flow_ref` (tag 28) when the decision's session had one; see §Flow attribution.

```
LearningDecision {                         // payload at SeamEvent tag 14
  policy_key: PolicyKey { tenant, task_type, context_class, mode }  // the posterior-keying tuple
  dimension:     string   // "policy" | "agent" — which decision dimension this arm is for
  algorithm_id:  string   // e.g. "thompson-v1"
  candidate:     string   // the chosen arm (policy/agent)
  experiment_id: string?  // optional A/B experiment id      (tag 5)
  algorithm_arm: string?  // optional experiment arm         (tag 6)
  features:      double[] // the served x (LinUCB); empty for Thompson (tag 7)
  schema_id:     string?  // the FeatureSchema x was encoded under; None for Thompson (tag 8)
  propensity:    double?  // (tag 9) the learned router's own estimate; never the share, see below
  intended_action:       string?  // (tag 10) not sent any more
  allocation_mode:       string?  // (tag 11) "none" | "split" | "router"
  unit_tag:              string?  // (tag 12) 32 lowercase hex chars (HMAC-derived), never the raw unit
  allocation_propensity: double?  // (tag 13) the share of the option; absent = not known
  outcome_owner_class:   string?  // BP-7 (tag 14), stamped at seal from the governing config; a value
                                  // from the `reporter_class` closed set (`outcome_connector`);
                                  // produced from 0.74.0 (OI-R1)
  // Tags 15-20 — from allocation body version 2, see below.
  option_version:          string?  // (tag 15) the version of the option; the option is `algorithm_arm`
  decision_point:          string?  // (tag 16)
  case_kind:               string?  // (tag 17)
  case_kind_rules_version: string?  // (tag 18)
  no_unit:                 bool?    // (tag 19) true: in no comparison
  bucket_version:          uint32?  // (tag 20) the version of the hash behind `unit_tag`
  // RT-4.8 (tags 21-25) — on the policy row only, see below. Absent = not known.
  opened_at_ms:            uint64?  // (tag 21) when the session was first opened, unix ms
  features_not_carried:    bool?    // (tag 22) true: there were features and this row does not have them
  no_routing_opinion:      bool?    // (tag 23) true: nothing chose; the one eligible policy was taken
  seal_kind:               int32?   // (tag 24) the kind of the Gate's seal; absent = no Gate
  settings_id:             string?  // (tag 25) the settings the decision ran under
}

LearningOutcome {                          // payload at SeamEvent tag 15
  correct:     bool       // true only when `result` is 1; read `result` (tag 15)
  verified_by: string?    // the reporter (system / human / automated feed) — for filter/weight
  policy_key:  PolicyKey? // the arm's OWNER KEY (tag 3) — additive, may be absent. See below.
  // Branchpoint BP-2 / plan 47 OI-R1 (tags 4-7) — emitted from BP-2c (0.73) on (see below).
  reward:             double?              // tag 4, finite
  metrics:            map<string, double>  // tag 5, empty = absent; encoded in ascending key order
  observed_at_millis: uint64?              // tag 6, SOURCE-EVENT time, ms since the Unix epoch
  reporter_class:     string?              // tag 7, runtime-stamped; closed set below
  // L0.5c decision lifecycle: the label (tags 8-11) only behind SEAM_OUTCOME_LABELS (off by default); see below.
  label:              string?              // tag 8, one of the domain's options; absent for EXECUTION
  label_class:        int32?               // tag 9, 1 SETTLED, 2 PROVISIONAL, 3 EXECUTION, 4 ADJUDICATION
  source_event_id:    string?              // tag 10, no longer written (RT-5.6b); tag 16 replaces it
  label_provenance:   int32?               // tag 11, 1 GROUND_TRUTH, 2 DECIDER_CHOICE, 3 ACTION_CONDITIONAL
  received_at_ms:     uint64?              // tag 12, authenticated receipt time — the outcome's only time; on every outcome
  decided_day:        uint32?              // tag 13, UTC day of the decision id's UUIDv7 timestamp
  gate_arm:           int32?               // tag 14, 0 none, 1 explore, 2 control
  result:             int32?               // tag 15, 1 RIGHT, 2 WRONG, 3 NOT_GIVEN; not on the answer to a check
  source_event_ref:   string?              // tag 16, keyed value of the reporter's id for the observation
  order_number:       uint64?              // tag 17, rises within the decision; on every outcome
  reporter_id:        string?              // tag 18, the lasting id of an enrolled `outcome_reporter`
  // Tags 20-24: a random check (`reporter_class` `check`); see below. Tag 19 is kept for `result_name`.
  nothing_by_deadline: bool?               // tag 20, true: nobody answered in time, with `result` 3
  suggestion_shown:   bool?                // tag 21, the person had seen the model's suggestion; absent = not known
  other_rulings_shown: bool?               // tag 22, the person had seen rulings of others; absent = not known
  marks_stated_by:    string?              // tag 23, the tool that states tags 21 and 22
  checker_id:         string?              // tag 24, who answered: `person_` and a random UUID, never a name
}
```

**`result` (tag 15, RT-5.6d).** Read it instead of `correct`: `correct` is true only for 1, and false for both 2 and 3.
NOT_GIVEN is never "wrong". Absent on an event from before the field, and on the answer to a random check.

**`source_event_ref` (tag 16, RT-5.6b).** `hmac-sha256:` and 64 lowercase hex, made from the reporter's source id under the
decision record's own key ([`decision-lifecycle-api.v1.md`](decision-lifecycle-api.v1.md) §"The source id is keyed"). The
same decision and id always give the same value, another decision gives another one, and none can be made once the record
is erased. The runtime no longer writes the raw `source_event_id` (tag 10); an event written before may still hold one.

**`order_number` (tag 17, RT-5.6e).** Which outcome of a decision came later. It rises with each stored outcome of the
decision: two reports at the same moment get two numbers, and it still rises after a restart, a change of server and on a
server whose clock runs behind. It rises **within one decision only** and is no order between decisions; numbers may be
skipped. A repeated report stores no second row and no second event, so it has no number of its own.

**`reporter_id` (tag 18, RT-N2-27).** The lasting id of the system that reported (`rep_` and 26 characters), read from the
`outcome_reporters` section of the tenant's signed document by the key that reported: the same before and after a key
change, with and without a label. Only a reporter enrolled as `outcome_reporter` has one; it is never stated by the reporter.

**A random check (tags 20-24, D-N2-4).** Some decided cases are drawn at random, and a person says what they would have
decided. That is an outcome like any other, with `reporter_class` `check` and no `reporter_id`.

- **An answer** has `label` (the option the person chose), `label_class` 1, `source_event_ref` (the check) and `checker_id`.
  It has no `result`, and `correct` is false and says nothing: right or wrong is worked out from the label.
- **An expired check** has `nothing_by_deadline` true, `result` 3 and `source_event_ref`. It never replaces a real outcome.
- **The marks (tags 21 and 22)** are what the tool in `marks_stated_by` states, not evidence. A missing one is not known and
  counts as shown, never as "not shown".

**Decision-lifecycle label fields (`LearningOutcome` tags 8-14, L0.5c).** Allocated so consumers mirror them
before the runtime emits them. **A runtime produces the label fields (tags 8-11) only with the `SEAM_OUTCOME_LABELS` switch
on** (off by default; [`decision-lifecycle-api.v1.md`](decision-lifecycle-api.v1.md) §"Outcome labels"). Off, it refuses a
`ReportOutcome` that sets a label (`GATE_LIFECYCLE_NOT_BUILT`). On or off, every outcome carries `received_at_ms`, and that
of a gated decision `decided_day` and `gate_arm`. No encoding changes: the corpus case `learning_outcome_labels`
sets every one. Rules:

- The closed sets are `int32` numbers, numbered as their `seam.api.v1` twins (`LabelClass`,
  `LabelProvenance`). The runtime and the JSON projection carry the **number** verbatim, not a name, and an
  unknown number passes through; a consumer that does not know a value treats it as 0 (`UNSPECIFIED`).
- `label_provenance` is runtime-derived from the reporter's enrolment and the domain's `gate_policy`,
  never asserted; an agent enrolment never yields `GROUND_TRUTH`. `reporter_class` (tag 7) stays a separate axis.
- `received_at_ms` is the outcome's **only** time (decision-cert v1.6 §1.1 label contract): it counts only
  when after the executing record's `decided_at` and by the horizon. `observed_at_millis` (tag 6) stays the
  reporter's claim and is never the outcome's time.
- A **logical label** is `(tenant, decision_id, source_event_ref)` (decision-cert v1.6 §1.1): a repeat with
  the same body is a no-op; a later settled label of the same source event replaces the earlier one (a
  correction); the decision is contested when the latest settled labels of different source events
  disagree. A provisional label never replaces or contests. (This supersedes the integration plan's §4.5
  "dispute row" wording; `decision-lifecycle-api.v1.md` states the same rule.)
- A `LearningOutcome` without a label (tags 8-11) is never certification evidence.

**Branchpoint BP-2 fields (additive — outcome-ingestion-w0 BP-2a).** The tags exist on the wire so
consumers can mirror them before the runtime emits them; `fixtures/learning_bp2_wire.json` pins one
event of each kind with every new field set (JSON and protobuf). Ownership:

- **`LearningOutcome` tags 4-7 — BP-2c (0.73).** From 0.73 the runtime accepts `reward`, `metrics`
  and `observed_at_millis` on `ReportOutcomeRequest` and emits them, with `reporter_class`, on every
  `LearningOutcome` that carries them. 0.71 and 0.72 emitted none of them and refused a report setting
  any (never dropping it). A runtime that accepts them advertises the wire features
  `outcome.observed_at` / `outcome.reward_metrics` (OI-R6, [`wire-features.md`](wire-features.md)); a
  producer sends the fields only while they are listed.
- **`reporter_class`** is stamped by the runtime from the authenticated subject's enrolment kind, never
  client-asserted. Closed set: `agent` | `outcome_connector` | `operator` | `check`
  (`operator` is reserved; nothing produces it yet). It is **absent when subject enforcement is off**
  — there is no authenticated identity to classify. Consumers read it open: an unrecognised value is a
  new class, not a malformed event.
- **`LearningDecision` tag 14 — BP-7 / OI-R1, produced from 0.74.0.** `RunDecision` stamps it on
  **every** arm row (policy and agent) of the decision, from the governing tenant document's
  `experiments.decision_points[]`: the single `selector: namespace` point on the decision's namespace,
  owned by the tenant, carrying an `outcome_owner_class`. It is read from the same governing load the
  record's `governing_config` names, so a republish after that load cannot change it. **Absent** (never
  empty) when there is no section, no matching point, a `caller`-owned point (no class), two or more
  `namespace` points on the namespace (ambiguity stamps nothing), or the seal is an interactive session
  (BP-7 matches `RunDecision` only; BP-16 deferred). Rows emitted before a republish are immutable.
- **`LearningDecision` tags 5, 6, 9, 11-13 and 15-20: the allocation.** The **policy** row of every sealed decision says what its
  record holds in allocation body version 2 (`zer07labs/seam` `contract/allocation-v2`,
  [`branchpoint-allocation.md`](branchpoint-allocation.md)). Agent rows never carry it. `allocation_mode` is `none`, `split`
  or `router`, and `algorithm_arm` is the option.
  - **The share** is `allocation_propensity` (tag 13): the body's share / 10000. With `router` it is absent: not known.
  - `propensity` (tag 9) is **never** the share. With `router` it is the router's own estimate; with `none` and `split` it is absent.
  - `no_unit` is always present; when it is true, `unit_tag` and `bucket_version` are absent. `unit_tag` is 32 lowercase
    hex, never the raw unit.
  - `experiment_id`, and the `@{arm}` end of `algorithm_id`, are the test's: only with `split`.
  - `case_kind` and `case_kind_rules_version` are absent: no flow has rules for kinds yet. `intended_action` (tag 10) is absent.
  - A row without `allocation_mode` is from an older release, or its allocation could not be made. It says nothing.
- **`LearningDecision` tags 21-25 — RT-4.8.** Set on the **policy** row only, never on an agent row.
  - `opened_at_ms`: the session's **first** opening. It stays the same when the session moves to another server, after a
    restart, and when a person decides later. Absent on a one-call decision, which has no opening.
  - `features_not_carried`: a session does not keep the features it was routed on, so its row has no `features` and this
    is true. A row with `features` never has it.
  - `no_routing_opinion`: true when no router, no experiment and no caller chose. Its `allocation_mode` is `none`.
  - `seal_kind`: the numbers of `GateSeal.kind`. A seal made while the Gate was out is 2, never absent.
  - `settings_id`: the `tenant_snapshot_id` in the `governing_config` of the same decision's `DECISION_SEALED`.
- **`metrics` is a protobuf map.** Map entries carry no order on the wire, so the runtime fixes one:
  both of its encoders (the outbox's `SeamEvent::to_bytes` and the gRPC `StreamEvents` path) write
  entries in **ascending key order**, and a re-encode of the same event is byte-identical. In
  `fixtures/seam_event_descriptor.json` a map field is
  `{"name": "metrics", "wire_kind": "map<string,double>", "cardinality": "map"}`.

**`LearningOutcome.policy_key` (tag 3, additive — #354).** Carries the per-arm **owner key
`(tenant, task_type, mode)`**, so a relay can partition by arm and give `seam-learning`'s
`OnlineEngine` the "one arm, one owner" precondition its LinUCB order-dependent γ discounting and
absolute-write posterior folding require. Without it, two relay partitions can carry the same arm and
race on the same posterior (a same-arm lost update).

Two contract properties consumers MUST respect:

- **`context_class` is always empty here** — it is computed from request-scoped features that are
  never sealed (see `DecisionRequest.features`), so it cannot be recomputed at outcome time. The owner
  key deliberately excludes it. **Do not treat this field as full arm identity**; it is not the same
  tuple as `LearningDecision.policy_key`, which does carry a real `context_class`.
- **Absent, never partial.** It is omitted entirely when the sealed record has no `mode`, or when the
  learning plane is disabled. A partial key with an empty `mode` would be *coarser than declared* and
  would silently merge distinct arms — the exact bug this field exists to prevent.

Being `optional`, an absent `policy_key` costs zero wire bytes, so pre-#354 goldens remain
byte-identical. Consumers that do not yet mirror tag 3 will **silently drop it on
decode→re-encode** (the tolerant-reader rule cuts both ways): mirror the field before keying
anything on it, or it will read as permanently absent.

The decision being scored is identified by the **envelope `decision_id`**, not a payload field — so the
`LEARNING_DECISION` (per dimension) and the later `LEARNING_OUTCOME` join on it.

## Ordering & integrity

- **Ordering.** There is no global order on the wire. Order within a chain is `chain_locator.flow_seq`
  (tag 34); no order is promised across chains. Delivery is at-least-once and consumers dedup on `event_id`.
  `tenant`/`namespace` are tags consumers **filter** on, not separate *delivery* streams in v1. Events are
  keyed by `stream_id` across cells — see
  [Delivery stream](#delivery-stream-stream_id-additive-tag-27--every-kind-unsealed--k8s-p7). The global and
  per-tenant outbox orders (`seq`, `tenant_seq`) were deleted at T2 (SB-F7). **The hash chain itself is a
  different axis and is per-`tenant` since U-RT-1** — see the Chain bullet below.
- **Ordering is per `(chain, flow_seq)` (SB-F1, normative from SB-F7).** A consumer orders and checks
  completeness per chain. See [Stage B position](#stage-b-position-chain_locator-additive-tag-34--unsealed--sb-f1)
  and [Retirement (T2)](#retirement-t2-seq-tenant_seq-and-the-seq-cursors--sb-f1).
- **Chain:** a **chained** event carries three fields — `prev_checksum` (the head it extends), `digest`
  (its own record/action digest), and `checksum` (the head its batch entry produces, `= H(prev_checksum ‖
  entry_digest)`, where `entry_digest` folds `digest` through the event's batch proof — see
  [Merkle batch link](#merkle-batch-link-s-3-tags-31-33--breaking) below; a batch of one is the common case).
  **Chained-ness is by field presence, not by `kind`:** an event is on the chain iff `digest` + `checksum`
  are present (equivalently, `prev_checksum` is non-empty). The chained kinds are `DECISION_SEALED`,
  `AUDIT_ENTRY`, `ERASURE_CERTIFICATE` and `CHAIN_HEAD_ATTESTATION` — **except** the `action: "chain_anchor"` `AUDIT_ENTRY`, which is
  emitted off-chain (no `digest`) and is *not* a link. Advisory kinds (`LEARNING_DECISION`,
  `LEARNING_OUTCOME`, `BUDGET_BREACH`) likewise set none of the three. **Payload binds to kind** (code-health
  A4): each payload field belongs to exactly one kind, so an event carries only its own kind's payload, and a
  known kind carries it. A known advisory kind (or the chain anchor) that carries `digest`/`checksum` is
  refused, not linked. `seam-verify` fails such a stream (`KIND/PAYLOAD MISMATCH`,
  `ADVISORY EVENT WITH CHAIN FIELDS`): without this, a sealed decision relabelled as an advisory kind would
  still count as a link. **Since U-RT-1 (tenant
  partitioning), a chained `AUDIT_ENTRY`'s `prev_checksum`/`checksum` are computed per-`tenant`, not
  over the whole database** — each tenant has its own chain from its own genesis, the same way each
  tenant gets its own `chain_anchor` per attestation tick (`audit-anchor.md`). The chain link a chained
  event's `prev_checksum`/`checksum` participates in is now scoped by `tenant`. **A consumer therefore
  verifies one running chain per `tenant`, not one running chain over the whole interleaved stream**:
  for each distinct `tenant` value seen, track its own `running_head`, initialized to 32 zero bytes
  (genesis) the first time that tenant's `AUDIT_ENTRY` is observed; for each event **that has a
  `digest`**, in delivery order **within that tenant's own subsequence**, assert `prev_checksum ==
  running_head`, assert `checksum == H(prev_checksum ‖ entry_digest)` (**this link is now cryptographically
  checkable** — the `digest` input and its batch proof are on the wire, §A), then advance that tenant's
  `running_head = checksum` once the batch's last member is seen (§Merkle batch link). A consumer that walks the raw interleaved stream with a single shared `running_head`
  across tenants will see spurious chain breaks the moment two tenants both have chain activity — this
  is not a transport bug, it is the (correct) per-tenant chain shape. This detects a forged/inserted/
  rewritten event within a tenant's chain, not merely a dropped one; an attacker stripping tags 19/20
  off a chained event is caught at that tenant's next link (`prev_checksum ≠ running_head`) —
  equivalent in power to dropping it, which a tail-strip aside is covered by the out-of-band anchor
  (`audit-anchor.md`). The `digest` is computed per §Record digest below (v4) — it covers every
  structural column a consumer acts on, `SHA256(ciphertext)`, and the sub-digests and bindings carried in
  payload tags 11-17, so a consumer recomputes it from the wire; it discloses nothing a consumer does not already hold.

### Merkle batch link (S-3, tags 31-33) — BREAKING

Since S-3 (contract train 0.124.0) the chain links **batches**, not single digests. One commit chains ONE
entry per chain, over the digests of every chained event it appends to that chain, in append order; a commit
that appends one chained event to a chain is a **batch of one**. Every chained event carries its place in
its batch: `leaf_index` (tag 31, 0-based), `leaf_count` (tag 32, `>= 1`) and `inclusion_path` (tag 33, the
RFC 9162 §2.1.3 inclusion path, leaf to root, 32-byte hashes, at most 32 of them).

```
leaf          = SHA256(0x00 ‖ "seam.audit.leaf.v1" ‖ digest)
node(l, r)    = SHA256(0x01 ‖ l ‖ r)
root          = RFC 9162 MTH over the batch's leaves (the largest power of two < n on the left)
entry_digest  = SHA256("seam.audit.batch.v1" ‖ root ‖ u64be(leaf_count))
checksum      = SHA256(prev_checksum ‖ entry_digest)          // the existing link, over entry_digest
```

The root is recomputed from `digest`, `leaf_index`, `leaf_count` and `inclusion_path` with the RFC 9162
§2.1.3.2 verification fold; a path of the wrong length, a hash that is not 32 bytes, `leaf_index >=
leaf_count` or `leaf_count == 0` does not fold and is refused (BAD INCLUSION PROOF). There is no chain
position in `entry_digest`: the link already orders it.

**Walking a batch.** The `leaf_count` members of one batch are consecutive in their chain's subsequence,
from `leaf_index` 0 to `leaf_count - 1`, and they all carry the **same** `prev_checksum` and `checksum`. A
verifier opens a batch at a member with `leaf_index == 0`: it checks `prev_checksum == running_head` and the
link over the member's folded `entry_digest`. Each later member must continue the open batch: the next
`leaf_index`, the same `leaf_count`, `prev_checksum` and `checksum`, and a path that folds to the same
`entry_digest` (BATCH MEMBER MISMATCH). `running_head` advances to `checksum` after the last member. A batch
that does not start at index 0 is BATCH MEMBER MISSING; one cut short by another link or by the end of the
window is INCOMPLETE BATCH.

**Positions.** A batch covers `leaf_count` chain positions: an attestation's `attested_len`, an anchor's
length and `GET /v1/audit`'s `chain_index` all count members, not entries.

**The store.** A seal batch's entry is named `batch:<lowercase hex root>`, with its `batch_root` and
`leaf_count`; each sealed record stores its `batch_root`, `leaf_index`, `leaf_count` and
`inclusion_path`. Any other chained entry is a batch of one under its own entry id. A store verifier
proves every record of a seal batch into its root and refuses a batch whose present (non-tenant-destroyed)
members are not exactly `leaf_count`.

**History boundary (no wipe).** Rows written before S-3 stay as they are; nothing is rewritten or
reseeded. Each chain has a **batch boundary**: the chain position of its first S-3 entry, or none if it has
no S-3 entry yet. Each side of it is strict:

- **Below the boundary (or on a chain with none), a link is pre-S-3:** `leaf_count` 0 (tag 32 absent),
  tags 31 and 33 absent, `checksum = H(prev_checksum ‖ digest)`, one position per link. A pre-S-3 link
  with tag 31 or 33 set is refused.
- **At or above it, a link is a batch member** under the rule above.
- The switch is **one way**: a pre-S-3 link after a batch member on the same chain is refused
  (`PRE_S3_ABOVE_BOUNDARY`), and a pre-S-3 link inside an open batch is BATCH MEMBER MISMATCH.

The two shapes are told apart by `leaf_count` and are bound by the checksum itself (a pre-S-3 link over a
digest is not the link over that digest's batch of one), so a chain walk that starts at genesis needs no
boundary input. A **window** that starts mid-chain cannot see where the boundary is, so every artifact that
lets a verifier start mid-chain states it, and the verifier checks the window against it: the
`CHAIN_MANIFEST` (v3, below), and the evidence bundle (`inclusion.batch_boundary`, `evidence-bundle.v1.md`). (The archive bundle,
`ArchiveBundle` V5, also stated it until retention E0 retired it; under the epoch archive the boundary row
stays hot, `plans/retention-epoch-archive.md`.) A stated boundary that disagrees with the links (moved up or down, or dropped while the chain has a batch) is refused.

The runtime never writes a pre-S-3 link, and a database keeps no such chain any more (layout 0112), so a boundary
only comes from the artifact that states it. A chain with no stated boundary is all pre-S-3; a batch row on such a
chain fails verification, so a dropped boundary reads as tampering, as does a moved one.

### Per-tenant `tenant_seq` (tag 25) — deleted

`SeamEvent.tenant_seq` (tag 25) was deleted at T2 (SB-F7); tag 25 is reserved and the name is not reused. A consumer
detects loss and duplication per chain by `chain_locator.flow_seq` and by `event_id`, not by a per-tenant counter. See
[Retirement (T2)](#retirement-t2-seq-tenant_seq-and-the-seq-cursors--sb-f1).

### Retirement (T2): `seq`, `tenant_seq` and the seq cursors — SB-F1

Normative. SB-F1 (train T1) stated the retirement; SB-F7 (train T2) deleted. This is the one place that lists
what was removed. Each tag is `reserved` and its name is not reused. The proto marks them in comments only, never
`[deprecated = true]`.

- **`seam.event.v1`.** `SeamEvent.seq` (tag 3): the outbox row id stays internal to the store and no event carries it.
  `SeamEvent.tenant_seq` (tag 25). `SeamEvent.chain` and message `ChainRef` (tag 29): chain position is
  `chain_locator` (tag 34) only. `EventRedriven.original_seq` (tag 3). (`reserved 3, 25, 29;` on `SeamEvent`.)
- **`seam.api.v1`.** `StreamEventsRequest.from_seq` (1) and `ack` (2); `RedriveEventsRequest.from_seq`/`to_seq`
  (2, 3); `RedriveOutcome.seq` (1) and `redrive_seq` (4), and the `pruned` status. The `ReportEventsConsumed` RPC
  and `ReportConsumedRequest` (with its `consumed_cursor`). The `GetEscalationDelivery` RPC and
  `EscalationDeliveryView`.
- **Kafka.** The runtime publisher no longer writes the `seq` header
  ([Kafka record headers](#kafka-record-headers--every-producer)).
- **Decoder.** A decoder (`from_bytes`) requires only a non-empty `stream_id`; it no longer requires `tenant_seq`.
- **The replacement** is `chain_locator` (tag 34): the chain and the entry's `flow_seq`
  ([Stage B position](#stage-b-position-chain_locator-additive-tag-34--unsealed--sb-f1)).
  `StreamEvents` and `RedriveEvents` read only the Raft read model by chain locator
  ([Raft-cell readers](#raft-cell-readers-sb-u1--the-locator-cursor)).
- `AuditEntry.seq` (the audit-chain position, `seam.api.v1`) is a separate number space and is not retired.

### Outcome withdrawn (tag 38) — RT-5.6g, declared only

**Nothing sends this event yet**, so its kind, `OUTCOME_WITHDRAWN`, is not in the `EventKind` list. The fields are declared
first so that every reader can learn them before the first one is written.

```
OutcomeWithdrawn  outcome_withdrawn = 38;   // SeamEvent, the OUTCOME_WITHDRAWN payload
message OutcomeWithdrawn {
  uint64 withdraws_order_number = 1; uint64 order_number = 2; uint64 received_at_ms = 3;
  string reporter_id = 4; string reporter_class = 5;
}
```

It takes back exactly one `LEARNING_OUTCOME`: the one of the same tenant, `decision_id` and `reporter_id` whose `order_number`
is `withdraws_order_number`. That report then counts for nothing. `order_number` is the withdrawal's own number, from the
same count as the outcomes of the decision. It will be **advisory, not chained**.

### History reset: `HISTORY_RESET` (tag 35) — SB-F3

**Normative. SB-F3** (D-F3-15, CONFIRMED: ruled-by Fable W8-72 review, 2026-11-30; design in
`plans/write-path-stage-b.md` §2.9). Producer: migration 0082's boot runner (`seam-store`, P3b).

```
HistoryReset  history_reset = 35;   // SeamEvent, the HISTORY_RESET payload
message HistoryReset { uint64 epoch = 1; string reason = 2; uint64 reset_at = 3; }
```

A cell may delete a tenant's history: its sealed records, audit chains and outbox, never its configuration.
Migration 0082 (SB-F3) does it once for every tenant. Afterwards the tenant's chains restart at genesis.
`HISTORY_RESET` tells every consumer to drop what it derived from the deleted history.

- **The marker.**
  - **Kind:** `HISTORY_RESET`. It is **advisory, not chained**: no `prev_checksum`, `digest`, `checksum`
    or batch fields. Like every advisory kind it is **unsigned**.
  - **It carries no `chain_locator`.** It is not a chain position.
  - **Envelope:** classification fixed `Internal`, `namespace` empty, no `session_id` and no `decision_id`. The
    envelope `tenant` is the reset tenant and is never empty; there is no system-partition marker. `event_id` is
    `{stream_id}/{tenant}#history-reset#{epoch}`: one per (tenant, epoch), so a re-delivery dedups and a later
    reset never collides with it.
- **Payload.**
  - `epoch` is the tenant's reset epoch on this `stream_id`: `1` at the first reset, +1 per later reset, never
    lowered or reused; a tenant destroy does not reset it. The epoch is in the payload only; no other event
    carries it.
  - `reason` is a closed set: `seal_store_v1` (migration 0082). Any other value is refused.
  - `reset_at` is the deletion time, in ms.
- **Producer rules.**
  1. The marker is written in the same transaction as the deletion, under the stream lock, so the two commit
     together.
  2. The marker is the tenant's first event after the deletion, in outbox order.
  3. One marker per reset tenant that had at least one event (the cell's per-tenant counter row names it); a
     tenant with no event has nothing to reset and gets none.
  4. The memory backend never resets, so it never emits a marker.
  5. `HISTORY_RESET` is a **Postgres-outbox-era kind**. In Stage B a deletion of a tenant's history is a
     control-chain entry (`seam-entry.v1` kind 4 control, `control_kind` 4 destroy), so the Stage B publisher (F5)
     emits no marker, and after SB-F7 no producer writes the kind.
- **Transport rule.**
  - On a topic with more than one partition, a relay or publisher produces the marker to **every** partition.
  - On a single-partition topic, or a per-tenant topic, it is delivered in order.
- **Consumer rule.** Each consumer keeps, per `(stream_id, tenant)`, the current epoch `E_c` (starting at `0`) and,
  per partition, the offset of the marker that set it.
  1. A marker with `epoch > E_c`: drop all of the tenant's derived state (every chain
     running head, every `(chain, flow_seq)` tracker, fold state); commit `E_c = epoch` and the marker's offset on
     that partition durably before acking it. A higher epoch
     drops all lower-epoch state. Configuration is not on the stream and is kept.
  2. A marker with `epoch ≤ E_c` is a duplicate: ignore it.
  3. **Replays by position:** a record of the tenant on that partition at an offset below the stored marker offset
     belongs to deleted history. Drop it, count it, and never write it to a sink.
  4. The marker is a trigger for destructive lake resets, not their authority: those stay owner-gated
     (`seam-learning/scripts/reset-learning-state.py`, `seam-connectors/docs/runbooks/flows-w4r-reset.md`).
- **Verifier rule.** A verifier restarts the tenant's running heads at the marker, as rule 1 does. The marker is
  unsigned, so it proves nothing about the history before it. A verifier MUST report every reset it honours: name
  the tenant and count the resets, and in the chain-keyed walk also give a warning. `seam-verify` reports it as
  `history_resets` in JSON, a `history reset` line in text, and a `HISTORY_RESET honoured` warning per chain-keyed
  reset. A verified window that starts at a marker is never proof that no earlier history existed.
- **Deploy order.** Consumers deploy their handling of this kind BEFORE any cell writes it. Until then they
  dead-letter it as an unknown kind, and the deletion it reports cannot be undone. The 0082 handoff refuses a
  partner or prd apply without `--consumers-ready`.

### `AUTHORIZE_OUTCOME_RECORDED` (additive — advisory, not chained)

What came of one recorded Authorize call, as it was reported ([authorize.v1](authorize.v1.md#outcomes-of-an-authorize-call)).
It commits together with the stored outcome, once for each idempotency key. The payload is envelope tag 36; its fields are in
[`seam_event.proto`](../../crates/seam-api/proto/seam/event/v1/seam_event.proto), `AuthorizeOutcomeRecorded` and `NamedResult`.

- **What it says.** Each named result is an amount (a whole number, its decimals and its unit, never a floating number) or
  right, wrong or not given; a missing amount is not 0. They stand in ascending byte order of their names.
- **Taken back.** A report with `withdraws_order_number` takes back the earlier report of the same call and the same reporter
  with that `order_number`, which then counts for nothing. `order_number` is 1 for the first report of the call and rises.
- **It proves nothing.** No `digest`, `checksum`, `prev_checksum`, `chain_locator` or `decision_id`. A consumer never counts
  it with sealed outcomes and never joins it to a decision: `LEARNING_OUTCOME` is the kind for those.
- **Envelope.** `tenant` and `namespace` are the call's. `flow_ref` is the flow of the call when it ran, with its environment;
  a later promotion does not change it. It is absent when the call had no flow. `occurred_at` is `recorded_at_millis`.
- `classification` is fixed `Internal`. `event_id` is `{stream_id}/{authorize_id}#ao#{seq}`.
- The caller's idempotency key is not in the event: it is the caller's text, and an event cannot be erased.
- **Deploy order.** Consumers that write the event again learn its tag first. What each kind of consumer does until then, and
  how to repair it, is in [unknown-kind.md](../runbooks/unknown-kind.md).

### Transport partition key — SB-F3

**Normative for the relay, from SB-F3** (D-F3-16, CONFIRMED: ruled-by Fable W8-72 review, 2026-11-30;
`plans/write-path-stage-b.md` §2.9). The one implementation is `seam_store::transport_partition_key`, which the relay
and any later publisher reuse. It needs no new wire field. A key **only chooses a partition**. It adds no
ordering guarantee beyond "one key, one partition, in produce order", and it changes nothing on the seal path or in
`(chain, flow_seq)`. **Normative for the Stage B publisher too** (SB-P5b, leader W52-662): its advisory kinds come
from the outbox (source A), keyed by this same rule; see [Stage B publisher](#stage-b-publisher-sb-p5b--the-raft-cells-wire).

| Kind | Key |
|---|---|
| Any event that carries `chain_locator` | `escape(tenant)\|escape(flow_id)\|escape(env)\|version\|stripe`, the chain without `flow_seq` |
| `LEARNING_DECISION`, `LEARNING_OUTCOME` | (1) `escape(tenant)\|escape(mode)` from the event's own `policy_key`, when present with a non-empty `mode` (`task_type` and `context_class` are excluded); (2) otherwise the envelope `decision_id`; (3) otherwise `event_id` |
| `HISTORY_RESET` | sent to every partition; `escape(tenant)` on a single partition |
| Every other kind | `event_id` |

`escape` is the arm-key escaping of [`learning-keys.md`](learning-keys.md).
- **The learning kinds never carry `chain_locator`, and they carry no reference to the decision's chain.** Their
  decision is the envelope `decision_id`. A consumer cannot derive the id's stripe (it comes from CP stripe-count
  history, SB R6), and the learning fold needs one arm on one consumer, which a chain key would split.
- **Why `(tenant, mode)`.** Both are sealed facts of the decision, and the key is still a function of the arm, so
  one arm stays on one consumer. A `TaskTypeMap` replacement between a decision and its outcome no longer moves the
  key.
- **Co-location.** A decision's `LEARNING_DECISION` rows and its `LEARNING_OUTCOME`s share a partition when both
  carry a `policy_key` with a mode. When learning is enabled at the decision and disabled at the outcome, the
  outcome falls to `decision_id` and may land elsewhere: the online join drops it as an orphan, and learning's
  hourly batch heals it.

### Delivery stream `stream_id` (additive, tag 27 — every kind, UNSEALED) — k8s P7

`string stream_id = 27`. One consumer may read several runtime cells (prd, partner, aws-stg); each cell is its own database. `stream_id` names the cell's **delivery
stream**, so `(stream_id, event_id)` is the identity a multi-cell consumer keys on.

- **Configured, persisted, write-once.** The runtime reads `SEAM_STREAM_ID` at boot (it must match
  `^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$`; required outside `SEAM_DEV_INSECURE`, where it defaults to `dev`).
  The first boot records it in `deployment_stream` (migration `0042`); every later boot with a different
  value **refuses to start**. A database belongs to exactly one stream for life.
- **Per-stream scope.** The relay watermark (`outbox_relay_watermark`, keyed by
  `stream_id`) and the StreamEvents cursor are all scoped to one stream. Nothing is ordered across streams.
- **Required (#1488).** `stream_id` is **required on every event**: a consumer MUST refuse an event whose
  `stream_id` is empty as a producer defect. The legacy-row rule (a missing `stream_id` below a pinned
  boundary is tolerated) **has ended**, and `SEAM_STREAM_ID_CUTOFF_SEQ` is retired: consumers drop it and
  keep no cutoff. Pre-P7 history is test data (owner, 2026-11-15): it is deleted or wiped, never stamped or
  replayed. The JSON wire golden (`crates/seam-store/tests/golden_seam_event_json.json`) is the stamped
  shape; there is no unstamped golden.
- **Prefix rule.** Every event carries `stream_id` and an `event_id` of
  `{stream_id}/{local}`, where `{local}` is the kind's id as documented in its section. The one exception
  in shape is `EVENT_REDRIVEN`: its id is `{stream_id}/{original_local}#rd#{suffix}` — the original's own
  prefix is stripped first, so the id carries one prefix, never two. A stream id cannot contain `/`, so
  the first `/` always ends the prefix: ids from two streams can never collide, and a consumer's
  `event_id` dedup stays correct across cells.
- **UNSEALED.** `stream_id` and the prefix are in **no digest, checksum or signature** (the chain is
  per-tenant within a database and never spans streams). `seam-verify` therefore accepts bare, prefixed and
  mixed windows unchanged; a chained id is compared whole.
- **History boundary.** `deployment_stream.boundary_seq` is NULL until the first stream-stamped append,
  which sets it — in its own transaction — to its own outbox `seq`; it is set once and never moves.
  **Guarantee: every row with `seq >= boundary_seq` carries `stream_id`.** It is enforced by the database
  from `0042` on: `outbox.stream_id` has the CHECK `outbox_stream_id_set` (NOT NULL, added NOT VALID, so
  legacy rows stay readable but every new INSERT is checked). A pre-P7 binary does not set the column, so
  during a rolling deploy **old replicas fail their appends** (clients retry onto a new replica) instead of
  writing legacy rows above the boundary. The runtime logs `seam_stream_id` and `boundary_seq` (or `unset`)
  at info on boot. `boundary_seq` is diagnostic only: consumers no longer pin it (see **Required**). Rows
  below it on a pre-P7 database are test data, to be deleted rather than served.
- **Mismatch refusal.** `StreamEvents` (`StreamEventsRequest.stream_id = 4`) must name this deployment's
  stream. An empty or different value is refused with `FAILED_PRECONDITION` `stream_id_mismatch`, before any
  event is read. The refusal **does not echo** the deployment's stream.
- **No discovery RPC.** A consumer is configured with the stream it reads (the same value as the cell's
  `SEAM_STREAM_ID`); there is deliberately no RPC that names it.
- **Kafka.** Every producer sets the `seam-stream-id` record header to the event's `stream_id`
  ([Kafka record headers](#kafka-record-headers--every-producer)), so a multi-cell topic can be partitioned or
  filtered without decoding the payload.
- **Tag 27 is permanent** once consumers vendor the descriptor.

### Flow attribution `flow_ref` (additive, tag 28 — UNSEALED) — Flows W1

```
message FlowRef  { string flow_id = 1; uint64 rev = 2; string env = 3; uint32 version = 4; }               // tag 28
```

`SeamEvent.chain` and message `ChainRef` (tag 29) were deleted at T2 (SB-F7); tag 29 is reserved and the name is not
reused. Chain position is `chain_locator` (tag 34); see
[Retirement (T2)](#retirement-t2-seq-tenant_seq-and-the-seq-cursors--sb-f1).

- **UNSEALED.** `flow_ref` is in no digest, checksum or signature: record digest v4, commitment digest v5/v6,
  `prev_checksum`/`digest`/`checksum` and every signed payload are byte-identical with and without tag 28.
  `FlowRef.rev` never enters any byte.
- **`flow_ref` (tag 28)** — attribution: the flow the event's session (or namespace) belongs to. `env` is
  `"sandbox"` or `"live"`. On session-bound kinds; may also ride a tenant-chain entry (attribution, not chain
  membership). `LEARNING_*` carry `flow_ref` when the decision's session had one (the session's open-time
  `FlowRef`); absent otherwise.
- **JSON.** Key `flow_ref`, omitted when absent (a writer never emits `null`). A present `FlowRef` writes all four
  members (`FlowRef.version` is the CP flow version, attribution only: `>= 1` exactly when `env = "sandbox"`, else
  `flow_ref_sandbox_version_missing`; on Live `0` before Promote (W5) or `>= 1` after); a reader MUST **refuse** an
  object missing any member. Unknown members are tolerated, as everywhere in the projection.
- **Redrive.** The `EVENT_REDRIVEN` wrapper **copies** the original's `flow_ref`.
- **Every re-encoding path carries it** (`event_to_proto` for `StreamEvents`, the HTTP JSON projection).
- **Tag 30** is `ChainManifest chain_manifest` (train 1, `chain_bundle` v2); see §`CHAIN_MANIFEST`.

### Stage B position `chain_locator` (additive, tag 34 — UNSEALED) — SB-F1

```
message ChainLocator { string tenant = 1; string flow_id = 2; string env = 3; uint32 version = 4;
                       uint32 stripe = 5; uint64 flow_seq = 6; }                                    // tag 34
```

Normative. The same message is `seam.api.v1.SessionStep.locator` (the seal ack).

- **The chain** is the Stage B chain key `(tenant, flow_id, env, version, stripe)`
  ([`seam-entry.v1`](seam-entry.v1.md), the envelope). `seam_types::ChainKey::new` is the **complete** validity
  rule set for it, the tenant and flow id grammar included. In short: `env` is `"sandbox"`, `"live"` or `""`;
  `_control` ⇔ `env = ""`, `version = 0` and `stripe = 0`; `_default` is Live (`version = 0`, `stripe = 0`); the
  rest of the leading-`_` flow id space is refused. `version` is `>= 1` exactly when `env = "sandbox"`, else `0`.
  `stripe` is always present, `0` for an unstriped flow. A locator that breaks these rules is malformed: from
  SB-F3 (the first writer) a reader refuses it. No converter exists in F1.
- **`flow_seq`** is the entry's position in that chain: **0-based, gap-free, and commit-ordered per chain**
  (one Raft group and one `flow_seq` space per chain). Two locators compare only when their chains are equal;
  there is no order across chains. A larger `flow_seq` than the next expected one on a chain is a gap, an equal
  or smaller one a duplicate.
- **The writer (SB-F3).** Only the `DECISION_SEALED` row of a seal made through the seal port carries it, at
  the entry's own position (the same locator the port answers and `SessionStep.locator` returns), and, from
  0.211.0, a derived `AUDIT_ENTRY` at the position of its kind-8 `_control` entry
  ([Derived `AUDIT_ENTRY`](#derived-audit_entry--from-the-tenant-_control-chain-sb-p65-audit-event-derivation-02110)),
  and on a Raft cell an `ERASURE_CERTIFICATE` at its certificate entry (PUBLISH-CONTROL-MAP).
  Every other kind, the learning kinds included, has it absent, and so does every event emitted before SB-F3: its
  bytes are what they were before the field existed. `seam-verify` refuses a malformed locator, one on a learning
  kind, one whose tenant is not the event's, and a `_control` locator on any kind but `AUDIT_ENTRY` and a v3
  `ERASURE_CERTIFICATE` (a Raft cell's, at its own `_control` entry; never with a link field). From U8
  (U8), `seam-verify chain` also refuses (`STRIPE REFUSED`, exit 2) a v2 decision whose locator is on its own
  tenant/flow/env/version but not on its canonical stripe under the cell's schedule (`--stripe-epochs`); without
  the flag the schedule is one stripe, so any such locator on stripe > 0 is refused. `bundle` verifies under one
  stripe and takes no `--stripe-epochs` (a striped cell's bundle is refused until T3).
- **UNSEALED on the event.** In no record digest, checksum or event signature. The position is bound by the
  chain link over the Stage B entry (`seam-chain-link:v1`, [`seam-entry.v1`](seam-entry.v1.md)), which covers
  the chain key and `flow_seq`.
- **Not `chain` (tag 29).** `ChainRef`, the W4 cell/tenant/flow audit chain position with no stripe, was deleted at
  T2 (SB-F7); `chain_locator` is the only chain position on the wire.
- **JSON.** Key `chain_locator`, omitted when absent (a writer never emits `null`). A present locator always
  writes all six members, and a reader refuses an object missing any of them.

### Stage B publisher (SB-P5b) — the Raft cell's wire

Normative for a Raft cell. No tag changes; this pins what the publisher puts on the wire from the committed log.

- **Source.** The publisher reads the Raft cell's committed log (it is not a trim consumer). Below the trim floor
  it reads Postgres in `(chain, flow_seq)` order. Advisory kinds come from the outbox, their bytes
  verbatim in `seam-envelope-bin` (source A; [Kafka record headers](#kafka-record-headers--every-producer)); an outbox row of a `CHAINED` kind is never published from the outbox. Each advisory batch is in
  id order, but a row that committed late follows higher ids: deduplicate by `event_id`, never by order. A transport outage never
  stops a seal: the publisher lags and catches up.
- **No outbox `DECISION_SEALED` on a Raft cell.** The projected seal writes no outbox row; its publisher event is
  kept in `record_body.event` for the fallback. A Raft cell refuses to boot without the publisher's brokers, and
  the outbox relay must be off. The runtime's own readers (gRPC tail, peek,
  redrive, evidence export) read sealed events from `record_body` on a Raft cell
  ([Raft-cell readers](#raft-cell-readers-sb-u1--the-locator-cursor)); external consumers read the topic.
- **`DECISION_SEALED` field set.** Everything the seal path stamps from the record and its seal envelope
  (payload, `cost_micros`, `governing_config`, `certificate`, `flow_ref` with a BIGINT `rev`), plus
  `chain_locator` (tag 34, always) and `stream_id` (tag 27). **Absent:** `prev_checksum` (12),
  `digest` (19), `checksum` (20), `chain_manifest` (30) and the Merkle batch
  link (31–33). Authenticity comes from the per-cell attestation tick, not per-event links.
- **`event_id`** is `{stream_id}/{decision_id}#{flow_seq}`: fixed by the log position, so a re-publish carries
  the same id, and a new stream (a wipe) gives new ids. Delivery is at-least-once, and a redelivery need not
  be adjacent to the original (a producer retry can land A, B, A'): consumers dedup on `event_id` against
  every id they have seen, not only the previous one. For a `chain_locator` event, a per-`(stream_id, chain)`
  high-watermark on `flow_seq` is an equivalent, bounded dedup: one chain is one key on one partition, the
  publisher sends a chain in `flow_seq` order with no gap, and a resend restarts from the last acknowledged
  position, so every redelivery has a `flow_seq` at or below the highest already seen.
- **Key and partition.** The transport partition key ([Transport partition key](#transport-partition-key--sb-f3)),
  placed with the Java client's partitioner: `murmur2(key bytes, seed 0x9747b28c) & 0x7fffffff` modulo the
  partition count (`seam_event_kafka::partition_for`), so any Java or librdkafka `murmur2_random` producer agrees on
  the partition. The partition count is fixed for a topic's life: the publisher checks it at the first produce,
  every 60 s and on every failed produce, and on a change it halts and pages rather than moving keys.
- **Advisory rows carry no outbox numbering.** An advisory event is the outbox row's bytes, and no event carries the
  outbox row id (`seq` and `tenant_seq` were deleted at T2). Two rows need not commit in id order, so a consumer
  of a Raft cell must not order on arrival.
- **`_control` chain (PUBLISH-CONTROL-MAP).** The publisher also reads each tenant `_control` chain it leads, in
  `flow_seq` order, under the same cursor, gate and at-least-once rules as a decision chain
  (`seam_store::publish::control_entry_event`). Exactly two entry forms reach the wire, each once per request id:
  - a kind-8 audit record (a denial, a boundary finding, a management audit) → the
    [derived `AUDIT_ENTRY`](#derived-audit_entry--from-the-tenant-_control-chain-sb-p65-audit-event-derivation-02110),
    byte for byte what a Postgres cell derives for it (payload tag 16;
    `event_id` `{stream_id}/{tenant}:{entry_id}#{flow_seq}`; `decision_id` the entry id; `namespace` `""`);
  - a v2 kind-1 erasure certificate → `ERASURE_CERTIFICATE`, payload tag 18 = the entry's certificate verbatim,
    which must be [v3](#erasure-certificate-v3-sb-p65--normative-no-writer-yet) (fields 8, 10-14); `chain_locator`
    its own `_control` entry; `event_id` `{stream_id}/{tenant}:cert:{request_id}#{flow_seq}`, `decision_id`
    `cert:{request_id}`; `occurred_at` its `erased_at`; `namespace` `""`; `classification` `Pii`; no
    `session_id`.

  Neither carries any link field (12, 19, 20, 30-33): integrity is the `_control` entry
  the locator names. Every other `_control` entry (v1 control bodies, erasure-ledger entries, format gates) is
  applied by the projection and carries no event: the cursor moves past it. A `_control` entry that does not
  decode, or a certificate that is not v3, faults the chain (counted, paged), never skipped. Below a `_control`
  chain's trim floor (only after the archive confirmed it) there is no Postgres copy to publish from: an entry
  not yet published there faults the chain. The outbox's `CHAINED` rows are still withheld and pruned.

  One event per request id, as on a Postgres cell (one per applied kind-8 entry): two writers that both saw a
  request unapplied can both append it, and the projection applies only the first (`control_applied`). So an
  audit record or certificate is published only from the entry `control_applied` names for its request id; a
  later entry of the same request id carries no event (the cursor moves past it). The publisher holds before an
  entry the projection has not applied yet and reads it again on a later pass. On a Raft cell the chain's
  `event_publisher_cursor` row is the publisher's: the Postgres deriver, which writes that row on a Postgres cell,
  runs no pass there.
- **`CHAIN_HEAD_ATTESTATION` and `CHAIN_MANIFEST` are never published from a Raft cell.** They have no `_control`
  entry; the signed per-cell attestation tick replaces them (an offline check verifies against the tick root).
  An outbox row of either kind is withheld (`seam_publisher_withheld_total{kind}`) and pruned.
- **Gate (fail-closed).** Before the wire, the publisher refuses, counts and pages: a `CHAINED` kind with no
  `chain_locator`; a `HISTORY_RESET` (the publisher never emits one); a located event (a publisher
  `DECISION_SEALED`, or a `_control` `AUDIT_ENTRY`/`ERASURE_CERTIFICATE`) carrying an absent-listed link field; a
  tenantless or streamless event. A refused event is never skipped silently.
- **Golden.** `crates/seam-store/tests/golden_publisher_events_pb.b64` (genesis, a live chain past genesis,
  sandbox version 2).

### Kafka record headers — every producer

Normative for **every** producer of `seam.events.v1`: `seam-relay` (outbox cells) and the Raft cell's publisher
(SB-P5b). The connector SDKs decode a record from `seam-envelope-bin` **only** (seam-connectors D-195), so a
record without it is undecodable. The names are defined once in this repo, `seam_store::publish::HEADER_*`, and
built by `seam_store::transport_headers`; the relay's `connectors/seam-relay/src/kafka_sink.rs` stamps the same
set. The runtime publisher no longer writes the `seq` header (deleted at T2, SB-F7).

| Header | Value (bytes) | When |
|---|---|---|
| `kind` | `kind`, UTF-8 | always |
| `tenant` | `tenant`, UTF-8 | always |
| `schema_version` | `schema_version`, UTF-8 (`seam-event.v1`); a consumer skips a record that names another schema | always |
| `seam-stream-id` | `stream_id` (tag 27), UTF-8 | only when `stream_id` is non-empty |
| `seam-envelope-bin` | the event's protobuf, verbatim | exactly once per record |

- **Byte-identical across producers.** For one event, the relay and the Raft cell stamp the same names and
  values. Header order is not part of the contract: a consumer looks a header up by name (the Raft cell's
  transport writes them sorted by name).
- **One record shape.** Every producer writes the same record for one event: the key is the
  [transport partition key](#transport-partition-key--sb-f3), the value is the
  [JSON projection](#json-projection-webhooks) (`SeamEvent::to_json`; its field names and structure are pinned
  against the shared wire golden `golden_seam_event_json.json`, which seam-learning mirrors), and the headers are the
  table above. A topic reader decodes the event from `seam-envelope-bin`, never from the value (the connector SDKs,
  `seam-load g1 topic`); seam-learning reads the JSON value.
- **Raft cell.** `seam-envelope-bin` is a publisher `DECISION_SEALED` as encoded, an advisory row its outbox bytes
  verbatim. The header is always present: it has no size cap. A record the
  broker refuses as too large is paged: a chained record faults its chain, an advisory row is stepped past
  ([Stage B publisher](#stage-b-publisher-sb-p5b--the-raft-cells-wire)).
- **Relay.** The relay omits `seam-envelope-bin` when raw + JSON exceed its 512 KiB cap, which leaves that record
  undecodable to the SDKs; below the cap its record and the Raft cell's are identical.

### Raft-cell readers (SB-U1) — the locator cursor

Normative from 0.217.0. This is the locator-keyed request shape of `StreamEvents` and `RedriveEvents`; it
replaced the seq cursors ([Retirement (T2)](#retirement-t2-seq-tenant_seq-and-the-seq-cursors--sb-f1)). These are the only readers: there is no outbox-cell cursor any more.
Design read: Fable, 2026-12-08 (`DECISIONS.md`, SB-U1).

```
StreamEventsRequest  { …; repeated seam.event.v1.ChainLocator from_locators = 5; }
RedriveEventsRequest { …; optional seam.event.v1.ChainLocator from_locator = 5; optional uint64 to_flow_seq = 6; }
RedriveOutcome       { …; optional seam.event.v1.ChainLocator locator = 5; }
```

- **Source.** On a Raft cell a projected seal writes no outbox row. The runtime's readers serve sealed
  `DECISION_SEALED` events from the Postgres read model: the stored event of each `record_body` row, bounded per
  chain by `seal_projection.projected` (projection is contiguous and committed with its watermark, so every position
  at or below it is readable). They read Postgres, never the Raft log, so any pod serves them, through a leader change
  and through a publisher outage. The projected watermark can trail the committed log (the topic) briefly.
- **Cursor.** Each `from_locators` entry names a chain and the **next** `flow_seq` to deliver on it (the consumer's
  per-chain high-watermark plus one). Inclusive: echoing the last delivered locator redelivers that one event, never
  skips. A chain not listed starts at 0, so a chain created after the cursor was taken is delivered from its first
  entry. A locator set is valid for one `stream_id`. At most one entry per chain, decision chains only (a `_control`
  locator, a malformed one, or a duplicate chain is `INVALID_ARGUMENT`); at most 100 000 entries, within the 4 MiB
  request limit, whichever binds first. A tenant-bound caller naming another tenant's chain is `PERMISSION_DENIED`.
- **Order.** No order across chains is promised, and the order in which chains are visited is unspecified. Within a
  chain, delivery is in `flow_seq` order with no gap. Delivery is at-least-once; dedup is by `event_id` or the
  per-chain `flow_seq` high-watermark, as for the topic.
- **A cursor ahead of the chain** (`flow_seq` greater than the chain's projected watermark + 1, or greater than 0 on
  a chain the cell does not have) is `FAILED_PRECONDITION` `locator_ahead_of_chain`, never a silent wait: transient
  while projection trails the topic, persistent after a restore that lost positions. A locator at 0 for an unknown
  chain, or any locator for a tombstoned chain, is accepted and delivers nothing.
- **Sealed events only.** On a Raft cell `StreamEvents` carries no advisory kinds; those (session lifecycle,
  learning, redrive wrappers and the rest) are on the topic only. These are two sources by design: there is no
  cell-wide order to merge them into. The `_control` `AUDIT_ENTRY` and `ERASURE_CERTIFICATE` are on the topic only
  (PUBLISH-CONTROL-MAP); `CHAIN_HEAD_ATTESTATION` and `CHAIN_MANIFEST` are on neither source from a Raft cell.
- **Modes.** `follow=true` keeps streaming as chains project. `follow=false` streams from the locators until caught
  up or 1 000 events, whichever comes first, then closes: a close is not a caught-up signal, so a peek consumer
  repeats from its updated locators until a peek returns nothing. A `locator_ahead_of_chain` refusal is raised
  once a peek completes a sweep, so a cursor ahead of an unknown chain may first see full pages. The request has no `ack`: the publisher owns delivery.
- **Refusals.** gRPC `FAILED_PRECONDITION`, reason token in the message. A cursor ahead →
  `locator_ahead_of_chain`. A redrive without `from_locator` is `INVALID_ARGUMENT` (gRPC) / `400` (HTTP). The reasons
  `locator_cursor_on_outbox_cell` and `offset_cursor_on_raft_cell` no longer exist: there is no outbox-cell cursor.
  The same reasons on the HTTP and CLI paths are `400`/`INVALID_ARGUMENT`, as `relay_on_publisher_cell` is. **The reason
  token is the contract**; clients must not key on the status code.
- **Redrive by locator.** `from_locator` names the chain and the first `flow_seq`; `to_flow_seq` the inclusive end
  (absent = one), at most 1000 positions. The locator's tenant must be the request's `tenant`, and `to_flow_seq` without `from_locator` or below its `flow_seq` is refused: all
  `INVALID_ARGUMENT`. Each found event is wrapped in `EVENT_REDRIVEN` (tag 26) and appended to the outbox as an
  advisory row, which the publisher ships. A position above the chain's projected
  watermark, or never sealed, is `not_found`. Outcomes are in `flow_seq` order, each with `locator`. Statuses are `redriven`, `not_found`, `not_redrivable` and `event_id_mismatch`. The wrappers are appended 128 per transaction. The first failed transaction ends the call with `UNAVAILABLE` (HTTP 503), also when
  earlier ones were appended; its text names the `flow_seq` ranges that were re-driven and those not confirmed, so the
  operator goes on with the rest. A refusal before anything was appended keeps its own answer (a tenant being moved:
  `TENANT_MOVING`). **Known limit:** a call repeated after its answer was lost appends every wrapper again; consumers
  dedup on the inner `event_id`, so this costs rows and never a wrong delivery. Advisory events are not redrivable, so an advisory DLQ letter from a Raft cell is replayed from the topic, not the runtime.
- **HTTP scope (C4).** `GET /v1/events` on a Raft cell reads the sealed events page by page: at most 1 000 per page,
  tenant-scoped under a tenant-bound token. The response header `x-seam-events-next-cursor` carries an **opaque**
  cursor, present iff the read is not complete; the client sends it back as `?cursor=` for the next page and stops
  when the header is absent. A whole read is one pass over the chains in chain-key order (a keyset page, not the
  gRPC per-chain cursor): every event the pass meets is delivered exactly once, each chain in `flow_seq` order with
  no gap, erased positions stepped over. Seals that land on a chain the pass has already left appear in the next read
  from no cursor; seals on the chain in progress or on a chain ahead (including a new chain) appear in this one. The
  cursor stays a few hundred bytes whatever the number of chains; its content is not a contract. A malformed cursor
  is `400`, one naming another tenant's chain under a tenant binding is `403`, and a position past its chain's
  projected watermark is `locator_ahead_of_chain`. `drain=true` is still `ack_drain_on_raft_cell`.
- **HTTP redrive (#2581).** `POST /v1/events/redrive` takes the same cursors as gRPC: body `{tenant, from_locator, to_flow_seq?, event_id?}`, where `from_locator` is the six-member chain-locator JSON
  (`tenant`, `flow_id`, `env`, `version`, `stripe`, `flow_seq`, each required). The body is strict: an unknown member,
  at the top or inside `from_locator` (`from_seq`/`to_seq` included), is a `400`; `null` reads as absent. A body
  without `from_locator` is a `400`; then the locator rules above apply. Each outcome is
  `{status, event_id?, locator?}`. The control plane's
  `POST /api/control-plane/mgmt/events/redrive` forwards to this route.
- **Evidence export on a Raft cell** writes each decision chain's sealed events from `flow_seq` 0 to its projected
  watermark, chains in chain-key byte order, then the advisory outbox rows still retained. It refuses a chain with a
  gap below the watermark. What it proves is a **per-chain contiguous prefix up to the projected watermark**, not the
  committed head and not per-event links: a Raft `DECISION_SEALED` carries no `prev_checksum`/`digest`/`checksum`,
  and `seam-verify` refuses it as an unchained event, so a Raft export is **not a `seam-verify` input** and its
  summary says so (`verifiable: false`) and names parked chains. It contains none of the CHAINED control kinds above.
  Authenticity of Raft seals comes from the Stage B entry chain and the attestation tick. Until `seam-verify` learns
  Stage B entries, no production reliance may rest on a Raft export. The attestation-anchored scoped export
  (`--decision`) is refused on a Raft cell.
- **Erased subjects (G1-ERASE).** Erasure on a Raft cell applies through its `_control` projection (SB-U2). Once
  erasure stage 2 has written a record's `record_erasure` row as `erased`, `erased_at_ingest` or `released_erased`,
  or as `pending_pin` with no `pending_hold` (a pin defers key destruction, never access:
  `docs/runbooks/gdpr-erasure.md` §1), its position is **stepped over** by every reader here: the tail and peek never
  deliver it, move the cursor past it and charge it no budget; redrive answers it `not_found` with no event id; the
  evidence export leaves it out. It is never a gap. A held record (`pending_hold`) is still delivered: a hold defers
  erasure. The stored event bytes stay in `record_body.event` (ciphertext payload under the destroyed key) until
  retention drops the leaf; the readers never serve them. Proven on aws-stg by step 2 of
  `scripts/proof/g1-raft-aws-stg.sh`.
  - **Recorded exception to "access is cut at the tombstone"** (`subject-erasure.md` §1 rule 4): these readers hide a
    record from its stage-2 row, not from the tombstone. The projector runs stage 2 right after the `_control` entry
    applies (the Authorize step and one batch of up to 10 000 records); a larger subject, or a stage 2 that fails (a
    key out of reach), leaves the rest to the resumer, and until then those records are still served.
    `seam_control_erasure_stage2_pending` counts the unfinished requests and `SeamControlErasureStage2Stuck` warns
    after 30 min. Late seals are hidden at once (`erased_at_ingest` is written with the record).
    A record held, then released while an export pin is active, keeps its old `pending_hold` row beside the new
    `pending_pin` and is served until the pin ends and stage 2 writes `erased` (bounded by the pin, 72 h).
  - **The publisher is not filtered.** The event publisher reads the Raft log above the trim floor (which cannot be
    filtered) and `record_body.event` below it (`publish_read.rs`, kept unfiltered so the publisher cursor, the destroy
    publish gate and the topic stay one stream). A publisher lagging behind an erasure can therefore still put the
    subject's events on `seam.events.v1`; removing such late rows downstream is the lake leg's tombstone check
    (`subject-erasure.md` §2 and §6), as for every copy on the bus (row 7).

### Chain key and genesis (`chain_bundle` v2 — normative) — Flows W1, train 1

*Historical:* the `chain` field (tag 29) that carried this key was deleted at T2 (SB-F7); the key and genesis derivation below describe
the retired `chain_bundle` v2 format. A chained event's chain key, its `stream_id` (tag 27) and its `tenant` named one **chain key**:

```
ChainKey   = (kind, stream_id, tenant, flow_id, env, version)
             kind 0 = cell   : tenant = flow_id = env = "", version = 0
             kind 1 = tenant : tenant ≠ "", flow_id = env = "", version = 0
             kind 2 = flow   : tenant ≠ "", flow_id ≠ "", env ∈ {"sandbox", "live"} (exact bytes)
                               env = "sandbox" ⇒ version ≥ 1 (one chain per flow version)
                               env = "live"    ⇒ version = 0 (one continuous Live chain per flow)
             stream_id       : a valid delivery stream id (§Delivery stream `stream_id`)
P(x)       = u32le(len(x)) ‖ x
V          = P("") when version = 0, else P(u32le(version))       // the version part
genesis(K) = SHA-256( P("seam.audit.chain-genesis.v2") ‖ P([kind]) ‖ P(stream_id) ‖ P(tenant) ‖ P(flow_id) ‖ P(env) ‖ V )
```

- **Every part is framed**, the one-byte kind included (`P([kind]) = 01 00 00 00 ‖ kind`), and an empty part is
  `P("")` = four zero bytes, never omitted. Every preimage therefore starts with
  `1b 00 00 00 ‖ "seam.audit.chain-genesis.v2"`. The version part is the key's last frame; version `0` is its
  absent form (`P("")`): apart from the domain frame, the cell, tenant and Live keys frame as a v1 key
  plus four zero bytes.
- **A key outside the table refuses** before anything is hashed (rules: `unknown_kind`, `stream_id_invalid`,
  `cell_key_not_empty`, `tenant_empty`, `tenant_key_has_flow`, `flow_id_empty`, `env_not_sandbox_or_live`,
  `live_key_has_version`, `sandbox_version_missing`; a version on a cell or tenant key is `cell_key_not_empty`
  / `tenant_key_has_flow`).
- **The link rule is unchanged** (`checksum = SHA-256(prev_checksum ‖ digest)`). On a `flow-env`-scheme chain
  the first entry's `prev_checksum` is `genesis(K)`, never 32 zero bytes. A verifier derives K from each entry,
  requires one K and the entry's index along the chain, and refuses a first entry that does not
  link to `genesis(K)`. So an entry relabelled into a sibling chain, or re-stamped onto another stream, fails
  at its link.
- **No writer in W1.** Nothing appends under a chain key yet (the W4 writer). A `tenant`-scheme chain keeps the
  zero genesis.
- **Vectors (`chain_bundle` v2).** All generated by `crates/seam-store/tests/chain_bundle_golden.rs`
  (`BLESS_GOLDEN=1`) and pinned by the hub: `fixtures/chain/chain_genesis_vectors.json` (five geneses —
  cell, tenant, sandbox v1, sandbox v2, live — with preimages and the refusals),
  `fixtures/chain/chain_link_vectors.json` (a 3-entry chain per key; relabels into Live, into a sibling
  version, a version on a Live entry, a sandbox entry without one, a wrong `stream_id`),
  `fixtures/chain/chain_head_attestation_v3_vectors.json`, `fixtures/chain/chain_manifest_vectors.json` and
  `fixtures/chain/erasure_certificate_v2_vectors.json` (below), and (SB-P6.5)
  `fixtures/chain/erasure_certificate_v3_vectors.json`. Signatures use a published TEST key (seed
  32 × `0x5e`). `fixtures/flow_ref_unsealed_vectors.json` (HUB A3) shows tag 28 (and, historically, tag 29) moves no sealed byte.

### Chain artifacts v2 — attestation v3, `CHAIN_MANIFEST`, erasure certificate v2 (train 1 — normative, NO WRITER YET)

> **`CHAIN_MANIFEST` and attestation v3: not emitted; replaced later by a per-tenant signed tick.** Their
> writer is deleted (old-engine-gone/offline-check-delete); `seam-verify` refuses a `CHAIN_MANIFEST` event
> (`OLD CHAIN SIGNING`, by its payload or its kind). A chain-keyed stream (historical: it carried tag 29, deleted at T2; a Postgres cell's
> outbox) is still walked link by link, unsigned; `seam-verify chain --issuer` on one is refused (exit 2,
> `NO SIGNATURE TO CHECK`), never answered verified.

Format only: the runtime builds these bytes (`seam_types::chain`), nothing appends them yet, and this
build's verifiers (`VerifyPartyAttestation`, `seam-verify`) verify v1/v2 attestations and v1 certificates
only: they **refuse** an attestation with any of fields 8-12 set and a certificate with any of fields
8-11 set, never verifying the older bytes while ignoring the newer claims.

**Version dispatch.** An attestation is v3 iff `stream_id` (field 8) is non-empty; a v3 attestation's
(`chain_kind`, `stream_id`, `tenant`, `flow_id`, `env`, `version`) MUST pass the chain-key table, and any of
fields 9-12 set with field 8 empty refuses. An erasure certificate is v2 iff `stream_id` (field 8) is
non-empty; a v2 certificate MUST leave `erased`, `held` and `chain_head` (fields 2, 3, 5) empty — the v2
signature does not cover them, so any of them set is refused as `v1_fields_set` — and any of fields 9-11
set with field 8 empty refuses. Attestation v3 has no v1-only field: its preimage covers fields 1-7
(`tenant` inside the key frames), so `v1_fields_set` does not apply to it. A v3 attestation's entry id (and event id stem) is
`chain-attest:{kind}:{flow_id}:{env}:{version}:{len}`, `version` always written (0 included), so two
Sandbox versions at the same length never share an id.
Every signature is Ed25519 by the issuer key over `SHA-256(preimage)`; every chain-entry digest is
`SHA-256(P(entry_domain) ‖ P(preimage) ‖ P(signature))`. `K(...)` below is the chain key's frames as in
genesis (`P([kind]) ‖ P(stream_id) ‖ P(tenant) ‖ P(flow_id) ‖ P(env) ‖ V`), integers LE inside their frame.

```
attestation v3 = P("seam.audit.chain-head-attestation.v3") ‖ P(le64 attested_len) ‖ P(attested_head)
                 ‖ P(le64 attested_at) ‖ P(le32 digest_schema) ‖ P(issuer_aid) ‖ K(attested chain)
  payload: ChainHeadAttestation fields 1-7 plus stream_id = 8, flow_id = 9, env = 10, chain_kind = 11,
           version = 12 (all omitted on v1/v2); entry domain seam.audit.chain-attest-entry.v2

manifest v3    = P("seam.audit.chain-manifest.v3") ‖ P(stream_id) ‖ P(tenant) ‖ P(governing_doc_sha256)
                 ‖ P(le64 governing_generated_at) ‖ P(le64 manifest_at) ‖ P(le32 n)
                 ‖ n × { P(flow_id) ‖ P(env) ‖ V ‖ P(le64 len) ‖ P(head) ‖ P(le32 state) ‖ B(batch_boundary) }
                 ‖ P(issuer_aid) ‖ P(le32 digest_schema) ‖ P(le64 tenant_len) ‖ P(tenant_head)
                 ‖ B(tenant_batch_boundary)
  B(x) = P("") when absent, else P(le64 x)
manifest v2    = the same without either B(…), domain "seam.audit.chain-manifest.v2" (verify-only)
  entry domain seam.audit.chain-manifest-entry.v1

erasure v2     = P("seam.erasure-certificate.v2") ‖ P(tenant) ‖ P(stream_id) ‖ P(subject)
                 ‖ P(le32 n) ‖ n × { P(decision_id) ‖ P(flow_id) ‖ P(env) ‖ V }        // erased
                 ‖ P(le32 m) ‖ m × { P(decision_id) ‖ P(flow_id) ‖ P(env) ‖ V }        // held
                 ‖ P(le64 erased_at) ‖ P(issuer_aid)
                 ‖ P(le32 h) ‖ h × { P(flow_id) ‖ P(env) ‖ V ‖ P(le64 len) ‖ P(head) }  // chain heads
  payload: ErasureCertificate fields 1-7 plus stream_id = 8, heads = 9, erased_items = 10,
           held_items = 11; entry domain seam.audit.erasure-cert.v3
```

### Erasure certificate v3 (SB-P6.5 — normative, NO WRITER YET)

The certificate a Stage B erasure issues when its kind-1 request on the tenant `_control` chain completes. It
binds that request entry instead of chain heads (heads belong to the attestation), and the final erased, held and
pinned sets. Code: `seam_types::chain::erasure_certificate_v3_preimage`,
`seam_store::{erasure_v3_refusal, erasure_v3_signed_preimage, erasure_v3_entry_digest}`; `seam-verify
erasure-cert` verifies it from the issuer AID alone, in its event form only (it signs the envelope's tenant, so a
bare payload is refused).

```
erasure v3   = P("seam.erasure-certificate.v3") ‖ P(tenant) ‖ P(stream_id) ‖ P(subject)
               ‖ P(tenant) ‖ P(flow_id) ‖ P(env) ‖ P(le32 version) ‖ P(le32 stripe) ‖ P(le64 flow_seq)  // request_locator
               ‖ P(request_entry_digest) ‖ P(erased_digest) ‖ P(held_digest) ‖ P(pinned_digest)
               ‖ P(le64 erased_at) ‖ P(issuer_aid)
set digest   = SHA-256(P(le32 n) ‖ n × { P(decision_id) ‖ P(flow_id) ‖ P(env) ‖ V })
  payload: ErasureCertificate 1 subject, 4 erased_at, 6 issuer_aid, 7 signature, 8 stream_id,
           10 erased_items, 11 held_items, 12 request_locator (ChainLocator), 13 pinned_items,
           14 request_entry_digest; entry domain seam.audit.erasure-cert.v3
```

- **Dispatch.** A certificate is v3 iff any of fields 12-14 is set; else v2 iff `stream_id` is set; else v1.
- **Set digests** are recomputed by the verifier from fields 10, 11 and 13, never carried; an empty set digests
  `le32 0`. `ErasureItem` has no stripe: `decision_id` alone names the record.
- **`request_entry_digest`** is the chained digest of the kind-1 request entry the locator names: after a restore
  or rollback, a position alone can hold a different entry.
- **Structural refusals, before the signature, in order:** `v1_fields_set` (any of fields 2, 3, 5, 9 set);
  `locator_not_control` (field 12 absent; or malformed as a locator: a tenant off the tenant grammar, an env off
  the wire set, or `flow_seq` = `u64::MAX`; or not `(tenant, "_control", "", 0, 0)` for the envelope's tenant);
  `request_entry_digest_len` (field 14 not 32 bytes); `items_not_ascending` (each of the three lists strictly
  ascending by `decision_id`, bytewise); `item_in_both_lists` (the lists share a decision). Then the
  signature, against the AID-pinned issuer key.
- A v2 verifier given a v3 certificate fails (a different preimage).

### `CHAIN_MANIFEST` (additive, tag 30 — chained on the tenant chain) — Flows train 1

```
ChainManifest      { stream_id = 1; tenant = 2; governing_doc_sha256 = 3; governing_generated_at = 4;
                     manifest_at = 5; repeated ChainManifestEntry chains = 6; issuer_aid = 7;
                     digest_schema = 8; signature = 9; tenant_len = 10; tenant_head = 11;
                     manifest_version = 12; optional tenant_batch_boundary = 13 }
ChainManifestEntry { flow_id = 1; env = 2; len = 3; head = 4; state = 5; version = 6;
                     optional batch_boundary = 7 }
```

- **S-3: manifest v3 states each chain's batch boundary** (§Merkle batch link, History boundary).
  `manifest_version` is 3; `batch_boundary` on each entry and `tenant_batch_boundary` for the tenant chain are
  set iff that chain's boundary is **below** its listed length (`len`, `tenant_len`), else absent. A
  verifier checks each against the links it walked: a boundary that is not the chain's first batch position
  (moved), absent while the chain has a batch below `len` (dropped), or not below `len`, is
  `MANIFEST_BOUNDARY_MISMATCH`. The runtime writes v3 only. `manifest_version` 0 is a v2 manifest
  (verify-only, no boundary fields; any set is `MANIFEST_VERSION`, as is any other version); a v2 manifest
  after a v3 one on the same tenant chain is `MANIFEST_DOWNGRADE`.

- The tenant's declared flow chains, signed (fields 1-8, 10 and 11, preimage above). It is appended to the
  **tenant** chain (chain kind 1), envelope `classification` `Internal`, `namespace` `""`, entry id
  `chain-manifest:<tenant_len>`.
- **Since 0.117.0 (W5, D-163) the manifest signs the tenant head it follows.** `tenant_len` is the tenant
  chain's length before the manifest's entry and `tenant_head` that chain's head (`genesis(K)` at 0): the
  entry sits at chain position `tenant_len` with `prev_checksum = tenant_head`, else
  `MANIFEST_TENANT_HEAD_MISMATCH`. The writer appends it only while the tenant head is still the signed one
  (a moved head writes nothing; the next pass re-signs). A verified manifest therefore covers the tenant
  chain as an attestation does, as well as every flow chain it lists. Domain `v1` manifests (no fields
  10-11) are not verifiable under v2; none survive the W4R reset.
- `chains` is **strictly ascending** by `flow_id`, then `env` (both bytewise), then `version` (numeric); a
  duplicate or out-of-order entry refuses (`chains_not_ascending`). `state`: 1 active, 2 retired,
  3 moved_out, 4 destroyed (else `state_unknown`). A declared-but-empty chain has `len = 0` and
  `head = genesis(K)` (else `empty_head_not_genesis`). An entry key outside the chain-key table refuses by
  that table's rule (e.g. `live_key_has_version`); a bad signature is `signature_invalid`.
- **Erasure v2 structure** (refused before the signature): each item and head key is the tenant chain
  (empty `flow_id`/`env`, version 0) or passes the chain-key table (its rule names the refusal); `erased`
  and `held` are each strictly ascending by `decision_id` (bytewise; `items_not_ascending`) and share no
  decision (`item_in_both_lists`); `heads` is strictly ascending by `flow_id`, `env` (bytewise), then
  `version` (`heads_not_ascending`), and its first entry is the tenant chain's head after the tombstone
  (`tenant_head_missing`).

### `DecisionSealed.governing_config` (additive, payload tag 18 — UNSEALED) — D6

Since 0.70.0 a `DECISION_SEALED` payload MAY carry the governing config its session was opened under:

```
DecisionSealed {
  …                                        // tags 1-17 as above
  governing_config: GoverningConfig?       // tag 18 — captured ONCE at session open; outside every digest
}
GoverningConfig {
  tenant_snapshot_id: string               // tag 1 — the tenant governing snapshot document id; non-empty
}
```

- **Captured at open, never at seal.** The id is the tenant governing snapshot document of the governing
  load that admitted the session and bound its policies. A tenant that republishes mid-session does not
  move it; an expire or cancel seal carries the open-time id. A one-shot `RunDecision` has no separate
  open, so its single governing load serves as both.
- **Tenant document id only.** The fleet root config is deliberately absent (decision G0 = B′). Fleet staff
  recover it from the chained `config:root:<id>` system audit plus the `seam.security`
  `session_governing_root` log line, joined on `session_id` and `SESSION_LIFECYCLE.opened_at_millis`.
  That log line is staff-only and never on a tenant's stream.
- **Not tamper-evident.** It is outside record digest v4 and
  [`seam-commitment-digest:v5`](seam-commitment-digest.v5.md) (see §What the record digest binds). A
  consumer MUST NOT treat it as evidence of what bound the decision; `policy_rules_digest` (tag 13) is
  the bound evidence.
- **Non-empty when present.** A conforming producer never emits an empty `tenant_snapshot_id`. A consumer
  MUST treat a tag-18 message with an empty id exactly as an absent tag 18.
- **Absent** means any of: a row sealed before 0.70.0; a session parked or touched by a pre-0.70.0
  replica; a replayed record; or a row **served** by a pre-0.70.0 replica during a rollout or after a
  rollback (that replica drops unknown tags when it re-encodes the row for `StreamEvents` or
  `GET /v1/events`). Consumers MUST tolerate absence (§Versioning).
- **Wire shape.** Tag 18 is emitted after tag 17, so a payload with it equals the payload without it
  plus `0x92 0x01 <len> <GoverningConfig bytes>`. It is a message field, so presence-tracked by
  construction; the `DecisionSealed` cardinality rule (§Presence on the wire) has nothing to decide for it.

### `DecisionSealed.certificate` (additive, payload tag 19 — UNSEALED) — cert-ref

Since 0.91.0 a `DECISION_SEALED` payload MAY name the decision certificate its evaluations cite
(cert-ref, #1638 part 1):

```
DecisionSealed {
  …                                        // tags 1-18 as above
  certificate: CertificateRef?             // tag 19 — derived from the sealed commitment; outside every digest
}
CertificateRef {
  id: string                               // tag 1 — sha256:<64 lowercase hex>
  provenance: int32                        // tag 2 — 0 UNSPECIFIED, 1 AGENT_ASSERTED, 2 GATE_SEALED (closed)
}
```

- **The typed ref.** An agent names a certificate on purpose: an EVALUATION whose `rationale_ref` is
  `decision-cert:sha256:<64 lowercase hex>`. The runtime accepts it only when the control-plane feature flag
  `cert_ref` resolved ON at session open; the resolution is **pinned** for the session's life (carried
  through park and hydrate, never re-resolved, so a mid-session flag change does not move it). With the
  flag off the typed ref is refused with the plain-ref refusal, byte for byte. Accepted, it is sealed
  verbatim in the explanation, so it is bound by explanation digest v2 inside the TCT.
- **The id is the suffix.** `CertificateRef.id` is the typed ref with the `decision-cert:` prefix removed:
  always `sha256:<64 lowercase hex>`, the certificate's own id. The runtime never dereferences, fetches or
  verifies the certificate.
- **A pure function of the sealed bytes.** Tag 19 is SET iff the record's outcome is RESOLVED **and** the
  sealed EVALUATION entries carry exactly one distinct typed ref. With a selection block (option
  selection), only the evaluations whose `proposal_id` is the block's `winner_proposal_id` count. Zero
  typed refs, several distinct ones, or any other outcome → tag 19 is ABSENT. No flag, clock or lookup
  enters the derivation, so anyone holding the decrypted commitment re-derives the same value; the flag
  only decides what may be sealed in the first place.
- **Not tamper-evident.** It is outside record digest v4 and
  [`seam-commitment-digest:v5`](seam-commitment-digest.v5.md); v5 field 10 (the Gate certificate slot)
  stays `0x00`. The sealed binding is the evaluation's `rationale_ref`; a consumer MUST NOT treat tag 19
  as evidence and MUST bind against the sealed `rationale_ref` instead.
- **Provenance.** `AGENT_ASSERTED` (1): the evaluating agent asserted the reference and the runtime checked
  only its shape (evaluations carry no proof of possession). Any value a consumer does not know MUST read
  as `UNSPECIFIED` (0), the least trusted reading: a value outside `{0, 1, 2}` decodes as `UNSPECIFIED`.
  `GATE_SEALED` (2, allocated in L0.5c, produced from L1): the reference came from the `certificate_id` of the answer
  the runtime's Gate verified and sealed. Provenance says where the reference came from; the id is always a
  decision-cert certificate id, never a `decision-api:` answer-line digest
  ([`decision-ref.v1.md`](decision-ref.v1.md)).
  Carried as a closed `int32` because this file's descriptor encoding has no enum form; the wire bytes
  equal a proto3 enum's. A future value (3 and up) is
  added here and in the event descriptor as a new `int32` value, **never** by turning the field into an
  enum. `spec_version` is deliberately not
  carried: the certificate states its own.
- **Well-formed when present.** A consumer MUST treat a tag-19 message whose `id` is not
  `sha256:<64 lowercase hex>` exactly as an absent tag 19.
- **Absent** also means: a row sealed before 0.91.0, or a row served by a pre-0.91.0 replica (which drops
  unknown tags when it re-encodes). Consumers MUST tolerate absence (§Versioning). A session pinned with
  the flag on is refused, never adopted, by a pre-0.91.0 replica (the live-session snapshot refuses the
  unknown `view.cert_ref` key), so such a session never seals without its pin.
- **Wire shape.** Tag 19 is emitted after tag 18, so a payload with it equals the payload without it plus
  `0x9a 0x01 <len> <CertificateRef bytes>`. JSON: `"certificate": {"id": "sha256:…", "provenance":
  "AGENT_ASSERTED"}`, the key omitted when absent.
- **`DecisionRecordView`** (`seam.api.v1`) does not carry it yet; tag 14 there is reserved for a later
  certificate view.
- **`GATE_SEALED` (2) — L0.5c, allocated, produced from L1.** The reference came from the answer the
  runtime's Gate verified and sealed. No runtime in this release produces it; a consumer that predates it
  reads it as `UNSPECIFIED` (the safe direction).

### GateSeal — `DecisionSealed.gate` (payload tag 20) and `subject_commitments` (tag 21)

**`gate` is emitted from 0.235.0 (G1-RT-B); `subject_commitments` from the release after 0.244.0.**
Every gated seal (`SEAM_GATE_V2_SEAL` on, a Gate binding on the flow) stamps `gate` on its `DECISION_SEALED`;
an ungated seal carries no `gate`, and its payload bytes are exactly those of a release without the field. The
corpus case `decision_sealed_gate` sets every tag.

```
DecisionSealed {
  …                                        // tags 1-19 as above
  gate: GateSeal?                          // tag 20 — what the Gate sealed
  subject_commitments: repeated string     // tag 21 — the case's subjects, keyed commitments (empty when it names none)
  event_tag:           string?             // tag 22 — 64 lowercase hex: the keyed tag of the business event, never its id
  event_tag_key_id:    string?             // tag 23 — 8 lowercase hex: the key of the tag
  event_tag_role:      int32?              // tag 24 — 1 this record decides the event, 2 it is about the event
}
GateSeal {
  seal_status:    int32                    // tag 1 — as seam.api.v1 SealStatus: 0 UNSPECIFIED, 1 ANSWER, 2 GATE_UNAVAILABLE,
                                           //   3 EXPLORE_REFUSED, 4 EXPLORE_PREPARED, 5 GATE_DISAGREES, 6 PERSON_DECIDED
  answer_status:  string?                  // tag 2 — decision-api's answer status, an OPEN string
  case_digest:    string                   // tag 3 — sha256:<64 lowercase hex>, the v2 inputs_hash
  unit_digest:    string?                  // tag 4 — decision-api's unit digest, lowercase hex, no prefix: HMAC
                                           //   (business_event_id unit) or SHA-256 of the first decision id
  unit_key_id:    string?                  // tag 5 — the HMAC key id of a business_event_id unit
  unit_ref:       string?                  // tag 6 — decision id of the unit's first record (v3 bodies)
  admitted_at_ms: uint64?                  // tag 7 — seal admission; act-by is judged on it
  gate_arm:       int32                    // tag 8 — 0 none, 1 explore, 2 control
  prepare_id:     string?                  // tag 9 — the PrepareDecision the seal presented
  respond_by_ms:  uint64?                  // tag 10 — first record + the resolution window W (not set yet)
  decided_day:    uint32                   // tag 11 — UTC day of the decision id's UUIDv7 timestamp
  domain:         string?                  // tag 12 — the flow's Gate binding domain
  ask_id:         string?                  // tag 13 — the ask (ask_id_v1) the seal answered
  prereg_digest:  string?                  // tag 14 — sha256:<64 hex>, the answer's preregistration digest
  waiting_case_id: string?                 // tag 15 — the decision id of the first question about a case that waited for a person
}
```

**The event tag (tags 22-24) and `waiting_case_id`.** The values come from the
record's clear header version 3 (`zer07labs/seam` `contract/event-tag`). Tags 22 to 24 are set together, or absent when the
record names no event and no case. The log's chain covers them; the decision's signature does not.

**Per-field source and presence.** Every value comes from what the runtime verified and sealed: the parked,
re-verified v2 answer and the session's ask record. The runtime never parses decision-api's opaque block from
the record to derive them.

| tag | `seal_status` 1 (answer) | 2 (gate unavailable) | 3 / 4 / 5 / 6 (explore refused, explore prepared, gate disagrees, person decided) |
|---|---|---|---|
| 1 `seal_status` | 1 | 2 | 3, 4, 5 or 6 |
| 2 `answer_status` | the answer's | absent | the answer's |
| 3 `case_digest` | the answer's `inputs_hash` | the ask's `inputs_hash` | the answer's `inputs_hash` |
| 4/5 `unit_digest`/`unit_key_id` | the answer's unit (key only for a business-event unit) | absent | the answer's unit |
| 6 `unit_ref` | the v3 body's | absent | the v3 body's |
| 7 `admitted_at_ms` | seal admission | seal admission | seal admission |
| 8 `gate_arm` | the answer's explore arm (0 if none) | 0 | the answer's explore arm |
| 9 `prepare_id` | the presented Prepare's, if any | absent | the presented Prepare's |
| 10 `respond_by_ms` | absent (owner ruling 2026-12-03) | absent | absent |
| 11 `decided_day` | the decision id's UTC day | the decision id's UTC day | the decision id's UTC day |
| 12 `domain` | the binding's (= the answer's) | the flow binding's, always | the binding's |
| 13 `ask_id` | the request's | the minted ask id | the ask that produced the answer |
| 14 `prereg_digest` | the answer's, present iff the lifecycle is `settling` | absent | the answer's, if present |

`ask_id` is present whenever an ask was minted, which is every gated seal.

`seal_status` 6 (`person_decided`, [person-decision.v1](person-decision.v1.md)) is a person's decision on a routed
case, never an automated one: its `gate_arm` is always 0 and its `unit_ref` always absent. The person's identity and
signature stay inside the encrypted commitment; the event carries the kind alone, with no schema change. A consumer
that counts automated decisions MUST NOT count it as one; one that does not know 6 treats it as 0 (`UNSPECIFIED`),
by the closed-set rule below, never as an answer. The canonical `seam_event.proto` comment on tag 1
still lists 1-5; the number passes through unchanged.

- **Advisory, outside every digest.** The sealed record is the evidence: record format v7, its Gate outcome
  framed under `seam-gate-digest:v2` and bound by the record digest. `gate` is a convenience mirror of facts that
  record already holds. It enters no record digest, no `seam-commitment-digest:v6`/`:v7`, no event `digest` and
  no `checksum`, so stamping it changes neither. A consumer MUST NOT treat it as evidence.
- **One stamp, both seal paths.** The Postgres/outbox path and the Raft publisher path stamp `gate` through one
  shared helper, from the same replicated facts. The Raft seal envelope carries them in its `v2` layout, written
  only for a gated seal; an ungated envelope stays `v1` byte for byte.
- **Deploy order.** No environment seals a gated record before this emission is deployed there. The outbox is
  never re-emitted, so a gated record sealed by an older build would carry no `gate` forever.
- **No case bytes.** The case never rides the outbox: only `case_digest` (decision-api gate-response v4,
  SHA-256 of JCS(`{"case", "domain"}`)) does. Raw subject values never ride it either.
- **Closed sets are `int32`** (no enum form in this file), numbered as their `seam.api.v1` twins. The runtime
  and the JSON projection carry the number verbatim (an unknown number passes through); a consumer treats a value
  it does not know as 0 (`UNSPECIFIED`). `CertificateRef.provenance` projecting its name is the legacy exception,
  not the pattern.
- **Subject commitments** (tag 21). A domain's signed `gate_policy` names the case's person fields
  (`subject_fields`). The runtime puts the commitment in the place of each such value before it computes
  `case_digest` and asks decision-api, and seals the same commitments here; the value itself never leaves it. When
  the tenant commitment key can't be had, decision-api is not asked and the domain's outage rule applies.
  A seal that can't confirm the references it kept (changed, or the tenant's key was replaced since) goes on with none:
  `seam_seal_subjects_dropped_total`; decision-api's own row still has them. Each is `hmac-sha256:<kid>:<64 lowercase hex>`, at most 64, sorted by bytes, distinct. The MAC is over `put("seam-case-subject-v1") ‖ put(tenant) ‖ put(value)`, the
  framing of the `AUTHORIZE_EVALUATED` commitments above, with its own domain label, under the **tenant
  commitment key** (the same key as `subject_digests`). `value` is the subject identifier's UTF-8 bytes exactly
  as the case carries it: a string field's text, no trimming, case folding or Unicode normalisation; a subject
  field must be a string in the case schema (a number or bool subject field is refused at admission). `<kid>` is
  that key's id as the runtime derives it from the key (`commitment_kid`: 8 lowercase hex), never a name the case
  schema chooses; it fits the decision-api listener's `kid` grammar (1–64 of `A-Z a-z 0-9 . _ -`), and a
  rotation adds a kid rather than renaming one. Because the key is shared, no key id may be destroyed while a
  bound row exists (subject-erasure SE §9 item 5). These limits are **producer rules**, not
  checked when an event is decoded. This is the runtime's half of the subject-erasure binding: the
  erasure coordinator matches a subject by recomputing its commitment, and a row holder without the key cannot
  confirm a guess.
  After an erasure the commitment stays in the events as a pseudonym until the tenant's key is destroyed.
- **`LearningDecision.features` rule.** A flow whose case schema declares subject fields never writes those
  fields' values into `features`.
- **Wire shape.** Tags 20/21 are emitted after tag 19, so a payload with them equals the payload without them
  plus the tag-20 message (`0xa2 0x01 <len> …`) and the tag-21 strings (`0xaa 0x01 <len> …`, one per
  commitment). Inside `GateSeal`, tags 12-14 follow tag 11 as three optional strings (`0x62`, `0x6a`, `0x72`,
  each `<len> <utf-8>`), so a status-2 seal adds `domain` and `ask_id` only. JSON: `"gate": {…}` and
  `"subject_commitments": [...]`, each key omitted when absent or empty. A status-1 example:

```json
"gate": {
  "seal_status": 1,
  "answer_status": "automate",
  "case_digest": "sha256:abab…ab",
  "unit_digest": "cdcd…cd",
  "admitted_at_ms": 1765000000123,
  "gate_arm": 0,
  "decided_day": 20428,
  "domain": "card-dispute-refund",
  "ask_id": "019ad3a0-0000-7000-8000-0000000000a5"
}
```

- **Absent** on every ungated row, and on any row served by a replica that predates the field. Consumers MUST
  tolerate absence (§Versioning).

## Tenant tag — a producer rule (invariant 10)

Every event carries a non-empty wire `tenant` (invariant 10). Since #903 this is **enforced at the producer,
fail-closed**: every `Store` path that appends an event (seal, audit entry, chain anchor, chain-head
attestation, erasure/retention audit, advisory append) refuses `tenant == ""` and appends nothing (fact append is refused at the backend, `commit_fact`);
the Postgres `CHECK (tenant_id <> '')` (migration `0030`) and the Memory backend are the second line.

The **only** tenant-less events are the three **system-partition kinds**: `AUDIT_ENTRY`s with `action` =
`config_snapshot_installed` or `config_section_removed` (deployment-global config; D-W3-22), and — since
#1196 — the `CHAIN_HEAD_ATTESTATION` that signs that partition's own head (envelope and payload `tenant` both
`""`; see [`CHAIN_HEAD_ATTESTATION`](#chain_head_attestation-additive-tag-22--chained--a14), *Per partition*).
The reserved E7 action `archive_reverified` (above) joins this set when its producer ships: it is the cell
chain's own daily record, and it names no tenant.
They are the system partition (`tenant == ""` on the wire, `tenant_id IS NULL` in Postgres) and no database
cell writes one any more; the in-memory development store writes them through `commit_system_audit`, each by its own tenant-less producer method (`audit_system_management`,
`record_system_chain_head_attestation`); the tenant-taking paths still refuse `""`. Any other kind or action
with an empty `tenant` is a producer defect. A legal hold on a decision with no tenant-bound sealed record
cannot be audited and is refused before it takes effect (a no-op place/release is unchanged). Adding a kind or
an action to the exempt set is a spec change, not a code-only change.

## Retention & the relay-consumed cursor (R1)

On a **Raft cell** no relay reports: the publisher drains the outbox per row and marks what it handled `published`,
and only marked rows past the window below are pruned. The rest of this section is the Postgres cell.

`SeamEvents.ReportEventsConsumed`, `ReportConsumedRequest` and the relay-consumed cursor (`consumed_cursor`) were
deleted at T2 (SB-F7). No consumer reports progress to the runtime any more. The store still prunes a Postgres cell's
row only below that cursor and past the fixed retention window (**8 days** — #1176: an operator re-drive by reference
needs the original row for as long as the DLQ keeps the letter, 7 days, plus a day of delivery lag), so with nothing
advancing the cursor the prune there is a strict no-op: the outbox grows but is never corrupted. See [Retirement (T2)](#retirement-t2-seq-tenant_seq-and-the-seq-cursors--sb-f1).

## Record digest

The `digest` field (tag 19) on a `DECISION_SEALED` event is the **record digest v4**. It is the only
record-digest formula: a producer stamps `schema_version = 4` on every record, and a verifier recomputes v4
only and **refuses** every other `schema_version` as unknown — it never skips one and never defaults to a
formula it was not asked for. Payload tag 18 (`governing_config`, D6) is **not** in the preimage: adding,
removing or changing it leaves the digest unchanged. (v1-v3 were retired by P7, 2026-10; no record sealed under them is
verifiable by this build, by design — production is recreated at the v4 cutover, not migrated.)

All framing is byte-exact and any-language-reproducible. `frame(x) = le32(len(x)) ‖ x` (a little-endian
u32 length prefix, then the bytes). `opt(x) = 0x00` when the field is absent, `0x01 ‖ frame(x)` when
present — so `None` and `Some("")` are distinct. `le64`/`le32` are little-endian fixed-width integers.

### Record digest (v4) — `schema_version = 4` (P7)

v4 binds identity, the ciphertext, every structural column on the wire, **who participated and what
context the decision consumed** (two rolled-up 32-byte sub-digests), the policy rules that gated the
commitment, and — new in v4 — the record's **classification**, its flat **participants** roster, and its
**trust basis** (as a keyed commitment plus the plain `auth_method`).

```
digest_v4 = SHA256(
    frame("seam.audit.record-digest.v4")          // domain + version, in-preimage
  ‖ frame(decision_id) ‖ frame(tenant) ‖ frame(namespace)
  ‖ frame(SHA256(ciphertext))                      // == the wire ciphertext_digest (payload tag 10)
  ‖ frame(le64(sealed_at))
  ‖ frame(outcome) ‖ opt(mode) ‖ opt(policy_version) ‖ opt(supersedes)
  ‖ frame(context_digest)                          // 32 bytes, below — wire tag 11
  ‖ frame(participation_digest)                    // 32 bytes, below — wire tag 12
  ‖ opt(policy_rules_digest)                       // 32 bytes when a policy was bound — wire tag 13
  ‖ frame(classification)                          // canonical PascalCase string — wire tag 14
  ‖ frame(participants_digest)                     // 32 bytes, below — wire tag 15
  ‖ frame(trust_basis_commitment)                  // "hmac-sha256:<kid>:<hex>", ASCII — wire tag 16
  ‖ frame(auth_method)                             // raw UTF-8 — wire tag 17
  ‖ frame(le32(schema_version))                    // == 4, ALWAYS LAST
)
```

Slot indices are **0-based over the preimage above**, with slot 0 the domain tag: `context_digest` is
slot 10, `participation_digest` 11, `policy_rules_digest` 12, `classification` 13, `participants_digest`
14, `trust_basis_commitment` 15, `auth_method` 16 and `schema_version` 17. (These are digest-preimage
positions, not proto field numbers — on `DecisionSealed` the columns from `context_digest` onward take
wire tags 11-17, offset by one.) **`schema_version` is always the last slot**: new slots are inserted
before it, never appended after it, and a verifier selects the whole formula by `schema_version`, so
position is fixed by this spec rather than by append order.

Every slot except `policy_rules_digest` (13) is **mandatory**: tags 10, 11, 12, 14, 15, 16 and 17 are
never empty on a conforming payload. `outcome` is framed as its canonical string (`Resolved` /
`Expired` / `Cancelled`); `mode`, `policy_version` and `supersedes` are `opt`-framed as their raw UTF-8
string values (the mode id, the policy version, and the superseded commitment as
`{session_id}/sha256:<hex>` — its RFC-MACP-0013 hash, verified at commit, see
[`seam-commitment-digest.v4.md`](seam-commitment-digest.v4.md#supersedes)), `0x00` when absent;
`classification` uses the same canonical PascalCase strings as inside `context_digest` below
(`Public` / `Internal` / `Confidential` / `Financial` / `Pii` / `Phi`), never an ordinal.

**Frozen string tables.** Three closed string sets are part of the digest contract, not just display
names: the `Classification::as_str` names above (tag 14, and inside `context_digest`), the `AUTH_METHODS`
vocabulary (`aitp-pinned-handshake`, `aitp-tct`, `aitp-pinned`, and the `none` sentinel; tag 17), and the
`TrustLevel::as_str` names (`Untrusted` / `Sandboxed` / `Trusted` / `Privileged`, the level suffix of
`trust_basis` inside the keyed tag 16). Renaming any entry changes the digests of every record sealed after
the rename, so a rename is a contract change (new `schema_version`), never a refactor. Each table is pinned
by a test in `seam-types`.

**Strings hash as their raw UTF-8 bytes**, with no normalization of any kind — no Unicode NFC/NFD, no
case folding, no trimming. This covers `ctx_ref`, `lineage_id`, mode ids, `agent_id`, `pinned_version`,
participant ids, `auth_method`, the commitment string, and the enum strings below. Ingress already
constrains most of these to a safe ASCII charset, but the digest does not rely on that and must not:
normalization is a step three of four implementations would implement differently, or skip.

**One framing rule, and exactly one exception, named.** In every sub-preimage below: *every field is
framed, every optional is `opt`-encoded, and every list is preceded by a bare `le32` count* — including
fixed-width fields such as the 32-byte `manifest_digest`. A list count is **4 bytes, not framed**. There
are four independent implementations of this in three languages; a rule with exceptions is where they
drift, so the single exception is called out where it occurs rather than left to be discovered: the
`scope(...)` blob is pre-existing bytes the digest reuses verbatim, and *its* internal counts are framed.
See `scope(...)` below. Nothing else frames a count.

**Sub-digest domain tags.** `participation_digest` keeps its `.v3` domain tag
(`seam.audit.participation.v3`): its grammar did not change in v4, and a domain tag names a grammar, not
the release that introduced it. `context_digest` is `seam.audit.context-provenance.v4` since B11: its
grammar gained a fifth receipt slot, `receipt_key_status` (owner decision 2026-10-18, ACDP conformance
vector `rcpt-005/B`). `.v4` is the **only** context-provenance formula; `.v1`–`.v3` are not dispatched by
any verifier (no backward compatibility — prod was recreated). `participants_digest` is new in v4
and is `seam.audit.participants.v4`. Every domain string in this system is
`seam.audit.<thing>.<version>`.

#### `context_digest` — `seam.audit.context-provenance.v4`

```
context_digest = SHA256(
    frame("seam.audit.context-provenance.v4")
  ‖ le32(len(context_provenance))                  // OUTER count, BARE le32 — see the collision note
  ‖ for each binding, in STORED ORDER:
        frame(ctx_ref) ‖ frame(fidelity) ‖ frame(classification)
      ‖ opt(lineage_id) ‖ frame(le32(version))
      ‖ le32(len(derived_from)) ‖ for each: frame(derived_from[i])
      ‖ opt(content_hash) ‖ opt(receipt_hash) ‖ opt(key_status) ‖ opt(resolved_status)
      ‖ opt(receipt_key_status)                    // .v4 — present EXACTLY when receipt_hash is
)
```

`fidelity` and `classification` encode as their **canonical PascalCase strings** — `Reference` /
`Digest` / `Value` / `Derivation`, and `Public` / `Internal` / `Confidential` / `Financial` / `Pii` /
`Phi` — never as ordinals. An ordinal silently renumbers the moment a variant is inserted into the
middle of an enum, and three of the four implementations would not notice.

**This PascalCase rule is scoped to closed, Seam-owned enums and does not generalize.** It applies to
these two fields, and to `key_status` and `receipt_key_status` below, because each has a fixed variant
list. It must **not** be
extended by analogy to `resolved_status`, which is an *open* ACDP enum with a lowercase wire form — see
the payload table below.

`lineage_id`, `derived_from`, and `version` live on a nested `provenance` struct in the runtime's type;
the preimage **flattens them** into the order shown and adds no marker for the nesting. The nesting is
a Rust convenience, not a wire fact.

**Stored order is the caller's order** and is normative: inline `contexts` (as their content refs) first,
then cited `context_refs`, each in request order. Duplicates are refused at ingress. **The digest never
sorts and never de-duplicates** — it hashes what was stored. Sorting would force every implementation to
replicate a canonicalization step; de-duplicating would let a sealed record diverge from the request that
produced it.

The order is also the *open-time* order: the kernel seals the view's frozen bindings and never re-reads,
so a mid-session registration can never enter this preimage.

**The last five fields carry ACDP receipt provenance.** The first four were reserved by B3 and filled
by ACDP P1a; the fifth, `receipt_key_status`, was appended by `.v4`. They are populated on a **remote**
`acdp://` binding and absent (`0x00`) on a **local** `sha256:` one. A local ref has no registry, no producer DID and no receipt, so absent
is a true statement about that binding rather than a missing value.

**An absent slot is a single `0x00` byte**, so a local binding and a remote one recompute under the one
formula; a golden pins an absent-slot entry beside a populated one.

The reservation was confirmed against the ACDP implementation this runtime pins, not inferred: a remote
resolution yields exactly these four pieces of provenance, each a **scalar**, and a registry receipt is
**0-or-1 per binding by schema** — not a chain. A per-hop receipt chain is the one shape that would have
forced a counted list here, and it does not exist: derivation ancestry resolves each ancestor as its own
binding with its own receipt slots.

**`receipt_key_status` is paired with `receipt_hash`.** It is present **exactly when** `receipt_hash` is
(ACDP reports a receipt key status only for a verified receipt). A record holding one without the other
is **refused at seal**, errors on a store read, and is **refused by a verifier** before hashing — never
hashed as given. It answers RFC-ACDP-0010 §8 step 1: a receipt verified under a registry key that is in
the registry DID document's `verificationMethod` only (rotated out) is valid *history*, not a current
registry attestation, and the sealed record must say which (`rcpt-005/B`).

**The five payload encodings, pinned. One of them is a trap.**

| slot | encoding | source |
|---|---|---|
| `content_hash` | ASCII `sha256:<64-lowercase-hex>` | the **body**'s library-verified content hash |
| `receipt_hash` | ASCII `sha256:<64-lowercase-hex>` | ACDP's **`RegistryReceipt::preimage_hash()`** |
| `key_status` | **closed**, PascalCase | `CurrentlyAuthorized` · `HistoricallyAuthorized` · `HistoricallyAuthorizedPreCompromise` |
| `resolved_status` | **open**, ACDP's **lowercase** wire string, verbatim | the registry lifecycle status |
| `receipt_key_status` | **closed**, PascalCase | `Current` · `Historical` — ACDP's `VerifiedContext::receipt_key_status()`; NOT ACDP's lowercase JSON form |

- `key_status`'s third value, `HistoricallyAuthorizedPreCompromise`, became **producible** with ACDP
  P3 (RFC-ACDP-0014). Before P3 it was in the vocabulary and unreachable: the library's revocation
  phase was inert for Seam, so nothing could ever move a binding onto it. A reader who inferred from
  its absence in the field that it was reserved-for-future-use would now be wrong, and a consumer that
  handles only the first two values will meet the third the moment a producer publishes a revocation
  whose receipt-attested boundary post-dates the context (§7 step 2).
- `content_hash` comes from the **body**, not from the receipt. The body's hash is verified on every
  remote resolve whereas a receipt is optional, so sourcing it from the receipt would leave this absent
  against any registry that mints none — which is the whole v0.1.0 core-profile world.
- `receipt_hash` is named as a **function**, not a concept, because "the receipt's hash" is genuinely
  ambiguous: ACDP's receipt signing hash **excludes** the signature block, and two implementations will
  otherwise choose differently. It is the signature-excluding preimage, pinned against the spec's own
  `rcpt-001` golden vector.
- **The trap:** `resolved_status` is an **open** enum, so the "enums encode as canonical PascalCase"
  rule elsewhere in this document does **not** apply to it. Its canonical form is ACDP's lowercase wire
  string taken verbatim, including values this spec cannot enumerate. PascalCasing it by analogy with
  `key_status` produces a cross-language mismatch that is invisible until a second implementation
  recomputes the digest.

Two semantics that keep a mutable registry value safe to seal:

- `resolved_status` is the status **observed at resolution time** and is **never refreshed**. A future
  "status refresh" job would invalidate every sealed digest.
- A sealed `retracted` should be impossible, so **a verifier that sees one should raise an anomaly
  rather than accept it**. This is a **normative obligation on any verifier. It is not implemented,
  and on the current wire it is not implementable** — stated plainly because the wording here
  previously read as a claim about the shipped binary called `seam-verify`.
  * Not implemented: neither `seam-verify` nor the seam-sdk public verifier inspects
    `resolved_status`; both treat `context_digest` as opaque bytes.
  * Not implementable by any EXTERNAL verifier, and that is by design rather than by omission.
    `DecisionSealed` carries `bytes context_digest` and nothing else about context — no
    `resolved_status` appears anywhere in `seam_event.proto`. The **archive bundle was in the same
    position on purpose** until retention E0 retired it: it carried the rolled-up `context_digest`, never
    the binding list, because putting provenance into external cold storage would put GDPR-reachable
    material there ("Rolled up, never the lists"). `ReplayView` carries no provenance
    either. So every externalized form of a decision has deliberately discarded the field this
    anomaly is about.
    
    The check can therefore live in exactly one place today: a verifier with direct access to the
    stored `DecisionRecord` — in-process `get_record`, or the database. Anything else needs a wire
    change, and that wire change is in tension with the GDPR roll-up, so it is a design decision and
    not a chore. **This paragraph has now been wrong twice** — first claiming the verifier "already
    carries" the obligation, then naming replay and the archive bundle as able to. Check the carrier
    before extending it a third time.

  The obligation is unmet and currently unreachable, for **three independent reasons** — all must be
  named, because a future reader who lifts one will otherwise assume the others never existed:
  1. **The decision verbs refuse every `acdp://` ref outright** at ingress
     (`crates/seamd/src/facade.rs`, `require_context_ref_shape`), so no remote binding reaches a seal
     at all. This is the stronger guard, and it is the one actually load-bearing today.
  2. **P2 added the retraction predicate** (ACDP-0013). It lives at the two DECISION paths — both
     reach it through `facade::resolve_grounds_for_seal`, which fuses resolve → refuse → project so
     the refusal is not a separable call an edit can drop — and NOT in the resolver. A decision
     citing retracted grounds is refused before anything seals. It is deliberately NOT applied at the read-only `ResolveContext` facade, which
     must keep answering: retraction MARKS rather than deletes (RFC-ACDP-0013 §8.1) and the body
     still verifies. Because guard 1 stands, this predicate is currently **latent**; it exists so
     that lifting guard 1 does not open a window in which retracted grounds seal permanently.
  3. **P3 added the key-revocation predicate** (ACDP-0014). Same place, same shape, same reason:
     `facade::refuse_revoked_key` sits behind the same composite as guard 2, refuses grounds whose
     producer signing key Seam could not CLEAR against the revocations it holds (`Revoked`,
     `Unplaceable`). Since acdp 0.15 (B8) those verdicts already fail the resolve itself, at every
     site including the read-only `ResolveContext` facade, so this predicate is a backstop. Latent for
     the same reason guard 2 is.

  P1a records the status verbatim and adds no ingress refusal of its own; a second, P1a-local
  implementation of the predicate would have had to be unified with this one.

  **Whoever lifts guard 1 owes the verifier check**, not just the end-to-end refusal test. Both
  guards above are **producer-side**, and a verifier's whole job is to be independent of the
  producer — so "the producer will not emit one" is not a reason for a verifier not to check, it is
  the reason a verifier exists.
  
  And such a record is not hypothetical: `seam-store`'s
  `a_record_sealed_against_a_since_retracted_context_still_verifies_with_an_unchanged_digest`
  constructs, seals and digests exactly one, deliberately — `context_provenance_digest` refuses
  nothing, because a WORM record must not be re-judged by facts that arrived after it was sealed.
  It is the cross-language golden for the populated-D3 case
  (`scripts/v4-digest-reference.py`, `D3_POPULATED_CONTEXT`). So a corpus containing one verifies
  clean today, and that is correct chain behaviour: the anomaly is a **semantic** verdict layered
  above the hash chain, never a chain failure.

### `retraction` — served only, never sealed

`ResolveContext` also returns a per-binding `retraction` (proto tag 11 / HTTP `retraction`): Seam's
own RFC-ACDP-0013 §7.2 assessment, in a lowercase-with-underscore vocabulary of exactly three values
— `retracted` | `not_retracted` | `unknown`.

**It is NOT in any digest**, and it is absent from the four-encodings table above on purpose: that
table is the digest preimage, and a non-sealed field listed there is exactly the confusion this
distinction exists to prevent. The assessment is a read-time observation; `resolved_status` (tag 10)
is the sealed wire commitment. In Rust the separation is structural rather than conventional — the
assessment lives on a sibling `ResolvedContext`, never on `ContextBinding`, so it cannot reach
`context_provenance_digest`.

`unknown` is **not** a failure and must not be read as `not_retracted`. A registry that does not
implement `acdp-registry-lifecycle` omits its event history entirely (never as an empty array), so
"nothing was retracted" and "this registry cannot tell you" are indistinguishable on the wire. Since release
train 0.66.0 (ACDP-2) Seam reads the registry's capabilities, so `unknown` now means the registry
does not advertise lifecycle; from one that does, an absent history is `not_retracted`. A
`republished` event reverses a retraction only once its signature (and, where the registry owes
them, its event receipt) verifies; an unverifiable reversal leaves the binding `retracted`.

Rationale and threat model: [`docs/design/acdp-retraction-not-erasure-decision.md`](../design/acdp-retraction-not-erasure-decision.md).

### `revocation` and `revocation_trust_class` — served only, never sealed

`ResolveContext` also returns a per-binding `revocation` (proto tag 12 / HTTP `revocation`) and
`revocation_trust_class` (tag 13): Seam's own RFC-ACDP-0014 §7 assessment of the producer's **body
signing key**, in a lowercase-with-underscore vocabulary of exactly three values —
`not_revoked` | `pre_compromise` | `unknown` —
with a two-value trust class, `producer_signed` | `registry_attested` (§5 / §6), present only when a
statement actually acted.

**A key Seam cannot clear is never served** (since acdp 0.15, B8; owner decision 2026-10-18): a key
revoked at or after the boundary (§7 step 3), a revoked key with no creditable placement (§7 step 4)
and a discovery that could not answer all fail the resolve, so there is no verified content to carry
a verdict. They surface as errors instead: `CONTEXT_KEY_REVOKED`,
`CONTEXT_REVOCATION_UNAVAILABLE` (transient lookup failure) or `CONTEXT_REVOCATION_UNKNOWN` (any other
reason the check cannot answer). The former `revoked`, `unplaceable` and `key_unidentified` values
were removed from the vocabulary (P3-D1, 2026-11-25).

**Neither is in any digest**, for the same reason and with the same structural guarantee as
`retraction`: both live on a sibling `ResolvedContext`, never on `ContextBinding`, so neither can
reach `context_provenance_digest`. What the revocation check *does* seal is `key_status` (tag 9),
which it may move to `HistoricallyAuthorizedPreCompromise` — that is the sealed consequence; these
two fields are the read-time explanation of it.

⚠️ **`not_revoked` is a bounded claim and must be read as one.** It attests *"we asked this registry
and it showed us nothing"* — never *"no revocation exists"*. RFC-ACDP-0014 §8 is explicit that an
absence of search results is not evidence of absence, and a registry that suppresses discovery
produces exactly this answer. A consumer treating `not_revoked` as a clean bill of health has
converted a statement about one moment and one registry into a global one.

`unknown` is a **different fact again** and must not be read as `not_revoked`: it means the
revocation check is disabled, so Seam did not ask at all. `not_revoked` says we asked and were shown
nothing; `unknown` says we did not ask. Collapsing the two is a silent fail-open. A lookup that fails
is never served as `unknown`: it refuses with `CONTEXT_REVOCATION_UNAVAILABLE` or
`CONTEXT_REVOCATION_UNKNOWN`.

⚠️ **Staleness alone is NOT a cause of `unknown`, and an implementation that treats it as one is
wrong.** A negative answer older than the staleness bound triggers **one synchronous re-source**
inside the call's existing budget; if that re-source fails or runs out of budget, the resolve
refuses (above). *Stale means re-ask, not degrade* — the alternative would leave nothing to repair the
staleness, and the check would decay to permanently off. The staleness bound is a Seam parameter, not
an RFC one: RFC-ACDP-0014 §11 says the window between compromise and consumer awareness *"is bounded
by consumer polling policy, not by this RFC"*.

⚠️ **A registry outage does not downgrade a known revocation.** A failed lookup never turns a
**positive** already held into a weaker answer: `pre_compromise` is still served, and a revoked key
still refuses with `CONTEXT_KEY_REVOKED`. §4 makes
revocation permanent, so forgetting one because a registry is unreachable would be the fail-open in
the other direction. An implementation that collapses *every* verdict to `unknown` on a failed lookup
is not conformant with what this field means.

None of the three served values refuses at the two decision paths: `not_revoked` and `unknown` say
no revocation acted on this signature, and `pre_compromise` is still attributable (§7 step 2). The
refusing cases never reach a served value; they refuse with the errors above at every site.

Rationale and threat model: [`docs/design/acdp-key-revocation-decision.md`](../design/acdp-key-revocation-decision.md).

**ACDP-0011 lineage-head receipts are deliberately NOT here (P1b, deferred).** `verified_head_receipt()`
is populated only by ACDP's `fetch_current`, which this runtime does not call — reading it would add a
`/current` round trip per remote context on the decision path, to answer "is this the head" about a
record that seals *the version it was given*. Recorded as a decision rather than left as an unexplained
absence: `head_receipt_stale()` is not consulted, and a `None` head receipt has three distinct causes
(never fetched, none minted, or the lineage has no endorsable head) which must not be collapsed into
"stale".

**Named residuals, recorded so they are not rediscovered as bugs:** an ACDP lineage-head receipt (a
serve-time freshness attestation, mutable by design), a transparency-log inclusion proof (re-derivable
against a growing tree), and — in the no-receipt case only — the fingerprint of the key that verified the
body. The first two are correctly excluded from an immutable digest. The third is a real, accepted gap: a
third-party verifier recovers it by re-fetching the body, which carries its own key id.

#### `participation_digest` — `seam.audit.participation.v3`

```
participation_digest = SHA256(
    frame("seam.audit.participation.v3")
  ‖ le32(len(participation))                       // OUTER count, BARE le32
  ‖ for each decl, in STORED ORDER:
        frame(agent_id) ‖ opt(subject)
      ‖ le32(len(declared_modes)) ‖ for each: frame(declared_modes[i])
      ‖ frame(scope(declared_scope)) ‖ frame(pinned_version) ‖ frame(manifest_digest)
)
```

**Stored order for `participation` is admission order, then delegated subjects.** The column is the
session view's admitted participants in the order the kernel admitted them, followed by one synthetic
declaration per `on_behalf_of` entry in request order — `agent_id = "subject:{i}"`, `subject = Some(..)`,
no declared modes, an empty bounded scope, unpinned version and manifest. Those synthetic decls exist so
that delegation is inside the erasure predicate; they are ordinary rows to the digest. As with context,
**no sorting and no de-duplication.**

`scope(...)` is the **existing** canonical scope encoding — the same bytes the runtime already writes
when it computes `manifest_digest`. It is **reused, never re-derived**: a second encoding of the same
value is a second thing to keep in sync. It is written out in full here because "reuse it" is not
implementable by someone who does not have the Rust source:

```
scope(Unrestricted) = frame(0x00)

scope(Bounded{tools, actions, mode_cap}) =
    frame(0x01)
  ‖ frame(le32(len(tools)))    ‖ for each: frame(tools[i])
  ‖ frame(le32(len(actions)))  ‖ for each: frame(actions[i])
  ‖ frame(le32(len(mode_cap))) ‖ for each: frame(mode_cap[i])
```

**Every component is `frame`d, the counts included** — so a count occupies 8 bytes (`le32(4)` then four
count bytes), not 4, and the variant tag occupies 5, not 1.

**This is the one place in the record digest where a count is framed, and it is a deliberate exception, not the rule.**
Everywhere else — the two outer counts, `derived_from`, `declared_modes` — a count is a bare 4-byte
`le32`. The difference exists because these are not bytes the record digest encodes: they are the existing `put_scope`
output, reused verbatim so that the scope encoding has exactly one definition. Copying its convention
outward, or the record digest's convention inward, both produce a digest that no other implementation reproduces. The
other natural misreading is "a tag byte then a count" — also wrong, for the same reason: every component
here goes through the same framing helper. `scope(Unrestricted)` is 5 bytes; an **empty** `Bounded` is 29. The empty
bounded case is not hypothetical: every synthetic `subject:{i}` declaration carries exactly it, so any
record with a delegated subject exercises it.

The three sets are in this order — tools, actions, mode_cap — and each is in **sorted** order, which
costs the implementer nothing because they are stored as ordered sets; sorted order is a property of the
container, not a canonicalization step.

The result is one opaque blob, which the participation preimage then frames again as a single field.
`frame(scope(...))` is deliberate, not a doubled frame to be optimized away: it keeps the scope encoding
substitutable as a unit.

`pinned_version` and `manifest_digest` are **always present**, never optional. An unpinned participant
carries the **empty version string** and the sentinel unpinned manifest digest, which is **32 zero
bytes** — both are *values that mean unpinned*, and the record is meant to be auditable as such.
Encoding "unpinned" as an absent field would make a legacy deployment's records indistinguishable from
stripped ones.

**Why a rolled-up digest and not the list itself.** `participation[].subject` is the GDPR erasure
predicate. Publishing raw subjects on an append-only outbox that connectors fan out to SIEM and Iceberg
would make erasure unenforceable at the sink. Publishing their digest does not. The same reasoning
applies to context content.

**Stored subjects are keyed tags (SEC2-2).** The runtime never stores a raw subject in the record:
each `participation[].subject` (and the subject head of the stored `trust_basis`, `"{tag}:{level}"`) is
the tenant's keyed, rotation-stable erasure tag `hmac-sha256:<ekid>:<hex>` — the same tag that names the
subject's `subject-tombstone:<tag>` audit entry. The digest frames the stored values, so it is keyed
too: a sink holding `participation_digest` cannot confirm a guessed low-entropy subject against it.
The sealed commitment keeps the raw `trust_basis` (it is encrypted and TCT-signed), and
`trust_basis_commitment` still commits to that raw value. The frame layout is unchanged.

**Erasure keeps working.** Crypto-shred destroys the record's DEK; it never touches the `participation`
or `context_provenance` columns, nor the `participants`, `classification`, `auth_method` or
`trust_basis_commitment` columns. So a shredded record still recomputes `digest_v4` identically and still
proves its place in the chain. (A **tenant** shred destroys the tenant's commitment key: the stored
`trust_basis_commitment` string still recomputes — boot re-verify frames the stored column and never
re-derives it — but it can no longer be linked to any `trust_basis` value.)

#### `participants_digest` — `seam.audit.participants.v4`

```
participants_digest = SHA256(
    frame("seam.audit.participants.v4")
  ‖ le32(len(participants))                       // count, BARE le32
  ‖ for each id, in STORED ORDER: frame(id)
)
```

`participants` is the record's flat id roster in **stored (admission) order** — no sorting, no
de-duplication. It is **mandatory** on the wire (tag 15) even when the roster is empty: the empty roster
is `SHA256(frame(domain) ‖ le32(0))`, never an absent slot or a zero sentinel. It is **unkeyed**: the
roster holds agent/role names, not data subjects, and is outside the erasure predicate.

#### `trust_basis_commitment` and `auth_method` — the trust basis

`trust_basis` is an erasure-predicate value and the outbox cannot be shredded, so it is **never** on the
wire, raw or as a bare hash (a bare hash of a small-preimage value is a set-membership oracle; #484,
#1293). Tag 16 instead carries a **keyed commitment** to it, the same construction as
`AUTHORIZE_EVALUATED`'s subject commitments (§AUTHORIZE_EVALUATED, *PII rule*):

```
trust_basis_commitment = "hmac-sha256:<kid>:<hex>"
    hex = HMAC-SHA256(k_tenant, put("seam.audit.trust-basis.v4") ‖ put(tenant) ‖ put(trust_basis))
```

`put(x) = le32(len(x)) ‖ x` (the little-endian u32 byte-length prefix, then the raw UTF-8 bytes — the same
framing as `frame(x)` above; defined with the *PII rule*).

The record digest frames the **string** (ASCII), not the HMAC bytes, so a verifier recomputes the record
digest from the wire without the key. A verifier cannot open the commitment, and is not meant to: it
proves the sealed record's trust basis cannot be rewritten after the fact, while staying unlinkable once
the tenant is shredded. The runtime stores the commitment in its own column and every recompute (boot
re-verify included) frames the stored column — it is never re-derived, because the key may since have
been rotated or shredded.

`auth_method` (tag 17) is the plain authentication-method label (`aitp-tct`, …), framed as its raw
UTF-8. It is not subject-bearing and is not keyed.

**No trust decision.** A seal with no trust decision (an in-process embedder calling the kernel with
`None`) stamps the sentinel `trust_basis = "none"` and `auth_method = "none"`, and the commitment is
computed over the sentinel — so tags 14-17 are never empty and a trust-less seal stays distinguishable.

**Fail closed on the key.** If the tenant's commitment key is unavailable (shredded, or an unwrap
failure) the seal is **refused** with reason `commitment_key_unavailable` and no record is written. The
same holds for the tenant's erasure key (#1779), which the seal's erasure probe needs to check the bound
subjects' tombstones. A producer never falls back to an unkeyed or empty commitment.

#### `None` is not `Some("")` is not an empty list

Three distinct things that a careless implementation collapses:

- **`None`** — `opt` emits a single `0x00` byte and nothing else.
- **`Some("")`** — `opt` emits `0x01 ‖ le32(0)`, five bytes. A present-but-empty string is *data*.
- **an empty list** — a bare `le32(0)` and no elements, 4 bytes. (Inside the `scope(...)` blob only,
  an empty set is `frame(le32(0))` = 8 bytes, per the named exception above.) A binding with
  `derived_from = []` and one with
  `derived_from = [""]` therefore differ, as do a record with zero participants and one whose single
  participant has an empty id (which ingress refuses, but the digest must not depend on that).

The same holds at the top level: a record with `participation = []` has a perfectly well-defined
`participation_digest` — `SHA256(frame(domain) ‖ le32(0))` — not an absent slot. Slots 10 and 11 are
`frame`d, never `opt`ed, precisely so that "no participants" and "field stripped" cannot alias.

#### The outer count, and the collision it prevents

Each per-element preimage is arguably self-delimiting, so the outer `le32` count looks redundant. It is
not, and the reason is on the record: the erasure-certificate **v1** framing omitted exactly this and
collided — `erased=["a","b"], held=[]` hashed identically to `erased=["a"], held=["b"]`, because the
concatenation could not tell where one list ended and the next began. The record digest counts every
list, inner and outer, so no rearrangement of elements between lists can produce the same preimage.

#### Strip semantics for tags 11-17

`context_digest` (11), `participation_digest` (12), `classification` (14), `participants_digest` (15),
`trust_basis_commitment` (16) and `auth_method` (17) are **mandatory** on every payload. A consumer that
receives a payload with any of them absent **must refuse to verify** — it must not substitute an empty
value, and there is no older formula to fall back to. Absent-when-required is a strip
attack, and it must be reported distinctly from a digest mismatch so an operator can tell "someone
removed a field" from "someone rewrote one".

`policy_rules_digest` is `SHA256(JCS(policy_definition))` over the policy actually bound to the
session — JCS rather than file bytes, so the digest is representation-independent and an unchanged
policy keeps its digest when policy delivery moves from local files to the control plane. As a
`digest_v4` input it is opaque, so recomputation does not require re-deriving it; the formula is stated
so an auditor can independently check *what the slot attests*, which is the point of sealing it.

It attests **which bytes the runtime applied**, not that those bytes were authentic. Authenticity is
signed-control-plane-policy work, orthogonal and later. An unsigned policy's digest is exactly as
seal-worthy as an unsigned decision payload's ciphertext hash, which the digest already seals.

`policy_rules_digest` (13) is genuinely optional: absent means no policy was bound to that commitment,
which is today's common case. Absent ≠ `Some(empty)` — the `opt` presence byte distinguishes them
in the preimage, and *Presence on the wire* below explains why `Some(empty)` never reaches the preimage
in the first place.

#### Presence on the wire — why tags 10–17 are not `optional`

Five `DecisionSealed` fields carry a digest: `ciphertext_digest` (10), `context_digest` (11),
`participation_digest` (12), `policy_rules_digest` (13), `participants_digest` (15); three more carry a
mandatory string: `classification` (14), `trust_basis_commitment` (16), `auth_method` (17). None is
declared `optional`, while `mode` (4), `policy_version` (5) and `supersedes` (7) all are. All eight feed
either an `opt(...)` slot or a strip check, so what `len == 0` means on them is load-bearing, and this
section pins it.

**Why the digest slots are singular.** A digest slot's value domain is *{absent} ∪ {exactly 32 bytes}* —
the empty digest is not a value in it. Declaring the field singular makes that out-of-domain state
**unrepresentable by a conforming encoder**: proto3 emits no bytes for a singular scalar holding its
default, so a present-but-empty digest cannot leave a conforming producer. Declaring it `optional`
would make `Some(b"")` representable, and a representable-but-meaningless value is one some
implementation eventually produces.

**Why tags 4/5/7 are `optional`.** Their sealed columns are `Option`s, and the empty string is inside
their value domain — *`None` is not `Some("")`* above is explicit that a present-but-empty string is
data and that the digest must not depend on ingress refusing one. `opt(None)` and `opt(Some(""))` are
different preimages, so the wire must keep absence and emptiness apart. Were `mode` singular, a
legitimately-empty mode would encode as no bytes and decode as absent: the consumer would recompute
`opt(None)` against a record sealed over `opt(Some(""))` and report a rewrite that never happened.

Together these give the rule `DecisionSealed` actually obeys — apply it when adding a field:

> A `DecisionSealed` scalar is `optional` **iff** its preimage slot is `opt(...)` **and** the empty
> value is inside its value domain — exactly when absence and emptiness are two preimages the wire must
> keep apart. Every other field is singular: the always-`frame`d slots (tags 1–3, 6, 8–9) have no
> absent state to track, the digest slots (tags 10–13, 15) exclude the empty value by domain, whether
> their slot is `opt`ed (13) or not (10–12, 15), and the mandatory strings (tags 14, 16, 17) exclude it
> because an empty one is a strip.

> **The rule is `DecisionSealed`'s, not the package's — do not read it as a convention.** The envelope
> does not obey it: `SeamEvent` declares `digest` (19) and `checksum` (20) `optional bytes` while
> `prev_checksum` (12) is singular, and no one principle derives all three. The local facts instead: on
> `prev_checksum`, empty **is** a domain value — an advisory event carries an empty `prev_checksum` by
> design, and the genesis head is 32 zero bytes precisely so a chain-start link never aliases with "not
> chained" — so singular is faithful there. On 19/20, presence itself is the chained-ness bit (chained ⇔
> both present, §Ordering & integrity), and `optional` lets a stub consumer ask that question directly;
> but the empty digest is out of domain there too, so a singular declaration read under this section's
> `len == 0` rule would have served equally — that cardinality is a consistent choice, not a derivation.
> Nor does the flip hazard below have an analogue there: `prev_checksum` and `digest` are hashed by
> **raw concatenation** (`checksum == SHA256(prev_checksum ‖ digest)`), a preimage with no presence
> byte, so absent-versus-empty can never yield two different digests that two conforming consumers each
> believe.

**Producers MUST NOT emit a zero-length tag 10, 11, 12, 13, 14, 15, 16 or 17.** The canonical encoder cannot: prost
skips a singular scalar at its default, and the hand-written `DecisionSealed` struct it encodes through
declares these fields singular — the cardinality the descriptor pin below holds to this contract.

**Consumers MUST read a zero-length occurrence as absence** — on all eight tags, whether the field was
omitted or explicitly encoded with length zero. The second half is the part worth pinning: proto3
requires a decoder to *accept* an explicitly-encoded default value, so a non-conforming or hostile
producer can place `0x6a 0x00` (tag 13, length 0) on the wire even though a conforming one never will.
Defining `len == 0` as absent makes the mapping **total** over every byte sequence a decoder can be
handed, instead of resting on producers behaving:

| tag | `len == 0` means | consequence |
|-----|------------------|-------------|
| 10 `ciphertext_digest` | absent | a tag-10 strip → **refuse** (MISSING COMMITMENT) |
| 11 `context_digest` | absent | a strip → **refuse** (MISSING SUB-DIGEST), reported distinctly from a digest mismatch |
| 12 `participation_digest` | absent | as tag 11 |
| 13 `policy_rules_digest` | absent | `opt(None)` in the v4 preimage — a legitimate state, never a strip |
| 14 `classification` | absent | as tag 11 |
| 15 `participants_digest` | absent | as tag 11 (an empty roster is a 32-byte digest, never absent) |
| 16 `trust_basis_commitment` | absent | as tag 11 (a trust-less seal carries the `"none"` sentinel's commitment) |
| 17 `auth_method` | absent | as tag 11 (a trust-less seal carries `"none"`) |

This is what keeps `Some(b"")` out of the `digest_v4` preimage: the `opt(policy_rules_digest)` slot is
`opt(None)` or `opt(<32 bytes>)` and nothing else, which is why the conformance corpus ships exactly
two record-digest vector blocks — `record_digest_v4` and `record_digest_v4_absent_policy` — rather
than three. The JSON projection obeys the same rule by construction: all eight fields serialize
omitted-when-empty and parse missing-as-empty, so missing/`""` ⇔ absent there too.

A consumer decoding through generated stubs therefore cannot ask a presence question of these eight
fields (`HasField` and its equivalents are not generated for a proto3 scalar without explicit
presence), and does not need to: `len == 0` **is** the presence answer, by this rule. A consumer that
wants to tell "omitted" from "explicitly-encoded-empty" — to report a malformed producer rather than a
strip — must parse raw wire bytes rather than a decoded message. Both inputs verify identically either
way; only the diagnostic differs.

**Flipping any of these eight to `optional` would be a semantic break, even though it is wire-compatible.**
The bytes of a present, non-empty digest would not change, and this repo's `buf breaking` runs
`WIRE_JSON` (`buf.yaml`), which permits the flip — which is why this section exists rather than a lint
rule. What breaks is agreement between consumers: after the flip, a zero-length tag 13 frames as
`opt(None)` for a consumer testing emptiness and as `opt(Some(b""))` for one testing generated
presence, and the two recompute different digests from identical bytes. Cardinality is therefore pinned
per-tag in `fixtures/seam_event_descriptor.json`, which seam-store's
`descriptor_matches_the_canonical_encoder` holds against both this package's `.proto` and the
hand-written canonical encoder, and which is registered as its own group in the cross-repo golden
manifest — so the flip surfaces as a reviewed, coordinated re-pin, never a quiet one-line edit.

#### What the record digest binds, and what the commitment digest binds

v4 binds `trust_basis` (via its keyed commitment, tag 16), `auth_method`, `classification` and
`participants` directly in the record digest, so all four are now tamper-evident **from the wire**.
Before v4 they sat outside the record digest, and the claim that they were "bound inside the commitment
TCT" was only partly true. [`seam-commitment-digest:v4`](seam-commitment-digest.v4.md) frames
`auth_method` and the **raw** `trust_basis`, so those two were and still are bound into the TCT.
`classification` and `participants` are **not** framed by the commitment digest; v4 is the first thing
that binds them. The commitment digest keeps framing the raw `trust_basis` by design: it sits inside the
AEAD-encrypted, crypto-shreddable commitment ciphertext, and keying is needed only for the plaintext
outbox, so only tag 16 is keyed.

The commitment's `committer` (#802) and its sealed **explanation** (#804 — every accepted vote,
evaluation, objection and quorum ballot with its reason, an evaluation's `rationale_ref`, and its
confidence *or its absence*) need no slot here: both are part of the commitment plaintext, so they
are inside the ciphertext that `ciphertext_digest` (tag 10) already commits to, and both are also bound
into the TCT by [`seam-commitment-digest:v4`](seam-commitment-digest.v4.md). Neither is on this wire —
the explanation carries free text and data-subject reasons, and crypto-shred erases it with the record.

| payload field | record digest v4 | commitment digest v3 |
|---------------|------------------|----------------------|
| `governing_config` (tag 18, D6) | **not bound** | **not bound** |

`governing_config` is an observability field on the event only: it is not a record column, so no
digest can bind it, and it is pruned with the outbox row. It is not tamper-evident.

#### Worked vector

Every input fixed; the independent reference is `scripts/v4-digest-reference.py`, and the Rust pins are
`record_digest_v4_known_vector*` and `participants_digest_empty_is_count_zero` in `seam-store`.

| input | value |
|---|---|
| `decision_id` / `tenant` / `namespace` | `d1` / `acme` / `ns` |
| `ciphertext` | the 6 ASCII bytes `cipher` (the wire carries `SHA256` of them in tag 10) |
| `sealed_at` | `7` |
| `outcome`, `mode`, `policy_version`, `supersedes` | `Resolved`, absent, absent, absent |
| `context_digest` | `8e87a93fd65b0d756817d2dbe3d9346542a2ad8272cc525f2df23d4b73802f85` — one binding: `ctx_ref` `sha256:aa`, `Digest`, `Internal`, no lineage, `version` 1, `derived_from` `["x","y"]`, all five receipt slots absent (`.v4`) |
| `participation_digest` | `521bb2054af761c4b2374702c8e5a2963416b3b48d4058fb22bc84c3efb49d85` — one decl: `agent_id` `p1`, no subject, modes `["m1","m2"]`, `scope(Unrestricted)`, empty `pinned_version`, 32 zero bytes `manifest_digest` |
| `classification` | `Internal` |
| `participants` | `["p1","p2"]` → `participants_digest` = `daffd522fc0760d9bb38e2bfb949d6eeb958f45efcfb212f7f3870df1105e06d` |
| `trust_basis_commitment` | `hmac-sha256:k1:00` (framed as an opaque ASCII string; the vector does not exercise the HMAC) |
| `auth_method` | `aitp-tct` |
| `schema_version` | `4` |

| case | `digest_v4` |
|---|---|
| `policy_rules_digest` absent | `2c4fd0f7223dd53215c40f763e540786cbb9d1a9b3dd4646836c73f9ad7813c3` |
| `policy_rules_digest` = 32 × `0xAB` | `799e05b2b690b4a1bfb5ff57868aa69e62f518101d926181e5ec53f5b429dcdf` |

And `participants_digest([])` = `88693ab24c8d56e6a92f63cf57d094ae463264cf5c74b7ba31dbc905ea164997` (a bare
`le32(0)` after the framed domain).

> ### ⚠️ Pre-cutover events carry no `digest`/`checksum`, and a verifier CANNOT tell them from advisory ones
>
> The `digest`/`checksum` fields (tags 19/20) were added *after* the runtime began emitting events. Every
> event written **before** that cutover carries neither — and by the presence rule above, an event with no
> `digest` is *not a link*. To a verifier reading bytes, a pre-cutover `DECISION_SEALED` is
> **indistinguishable from an advisory event**: both simply lack the fields.
>
> The consequence is the dangerous kind: a verifier run over historical outbox rows **skips them and
> reports a green chain** — a green that is a claim about history it never actually checked. Nothing is
> wrong, and nothing was verified.
>
> A conforming verifier MUST therefore either:
>
> 1. **disclose** how many events it skipped for want of chain fields (never silently fold them into
>    "advisory"), or
> 2. **refuse** the stream outright when any non-advisory event lacks them.
>
> The reference implementation (`seam-verify`) refuses: a non-advisory event with neither field fails
> every run (`UNCHAINED EVENT`, exit 2), since there is no pre-cutover history left to tolerate. Note this is *not* a tamper-detection hole — an attacker who strips tags 19/20
> from a **post**-cutover event is still caught at the next link, because the head it should have produced
> no longer matches. It is a **coverage** hole, and coverage holes that report green are how an audit trail
> becomes decorative.

## Redaction (R8)

Central redaction (`seam-guard`) is applied to event **text before serialization** — never by decoding
the opaque `EventStream` bytes downstream. A less-trusted connector therefore never sees a raw payload;
per-destination `redaction_profile` (in the connector manifest) can redact further.

> **Note:** central redaction is **not yet wired** onto the outbox, so until it is, emitted payloads are
> **not** centrally redacted. Treat this section as the target, not as current behaviour.

## JSON projection (webhooks)

The JSON projection is a field-for-field mapping of `SeamEvent` with `bytes` fields base64-encoded and
`u64` fields as JSON numbers.

`learning_outcome.metrics` projects as a JSON object with keys **sorted** (ascending by key), and is
omitted when empty. `learning_outcome.observed_at_millis` is a JSON **number** (like every `u64`),
never a string.

`payload.governing_config` projects as the object `{"tenant_snapshot_id": "<id>"}`. When absent the key
is **omitted** — never `null`, never `{}`. A projection carrying an empty `tenant_snapshot_id` is
malformed; the runtime's decoder refuses it.

`flow_ref` (tag 28) projects as `{"flow_id", "rev", "env"}`, every member always written; a decoder refuses
the object with a member missing. The key is omitted when absent (§Flow attribution `flow_ref`).

> **Note:** an in-core signed-webhook emitter (signing the JSON body, carrying the `prev_checksum`/head
> range) is **not built** — there is no HTTP delivery loop or body-signing in the runtime today, only this
> projection. A consumer reads the outbox stream and delivers/signs on its own side. (Tracked: plan T3.4/T4.)

## Versioning

`schema_version` is `"seam-event.v1"`. Consumers MUST be **tolerant readers** (ignore unknown fields).
A breaking change bumps to `seam-event.v2`; the runtime may emit both during a migration window.

**The record-digest version is separate from the stream version.** A `DECISION_SEALED` payload's own
`schema_version` (a `u32`, today `4`) selects the record-digest formula, and it moves independently of
`"seam-event.v1"`: P7 (record digest v4, payload tags 14-17) was a contract break inside
`seam-event.v1`. Tolerant reading does **not** extend to it: a verifier that meets a record
`schema_version` it does not implement refuses (UNKNOWN SCHEMA VERSION) rather than skipping the record.
S-3 (tags 31-33, the Merkle batch link) is likewise a contract break inside `seam-event.v1`: the chain
link changed, and a verifier that does not fold the batch proof reports every link broken.
SB-F1 (tag 34, `chain_locator`, and the T2 retirement of `seq`/`tenant_seq`) is a `seam-event.v1` change too.
T1 only added the field, which a tolerant reader ignores; T2 deleted tags 3, 25 and 29 and the seq cursors and
reserved the tags, a removal inside `seam-event.v1` that the T1 replacement makes safe
([Retirement (T2)](#retirement-t2-seq-tenant_seq-and-the-seq-cursors--sb-f1)).

A new record-digest formula retires the previous one outright — there is one formula per build, no
dual-emit, and no read path for retired versions — and it is released as one coordinated contract change
(runtime, `seam-sdk` verifier and vectors, and the golden manifest re-pin together).

Consumers MUST tolerate the **absence** of an additive field, not only its presence. In particular
`DecisionSealed.governing_config` (tag 18, 0.70.0) is absent on pre-0.70.0 rows, on sessions parked or
touched by an older replica, on replays, and on any row an older replica re-encodes while serving it —
during a rollout or after a rollback. Its absence is never a strip signal and never a reason to refuse.

Consumers MUST likewise tolerate an unknown event **`kind`**: it MUST NOT stall or fail delivery of
the stream. A delivery consumer skips it; a fail-loud consumer MAY instead divert it to a dead-letter
path and keep consuming — `seam-learning`'s decoder does exactly that, deliberately, and its enum is
kept closed on purpose. Adding a `kind` is an additive change within `seam-event.v1`, on the same
footing as adding a field.

**Tolerance never extends to *attesting* the stream — but chain linkage does not key on `kind`**
(§Ordering & integrity: *"Chained-ness is by field presence, not by `kind`"*). Only a kind the verifier
models is held to its own payload and, if advisory, refused when it carries chain fields. An unmodelled
`kind` carrying `digest`/`checksum` **is a link**: a verifier MUST verify it and advance
`running_head` exactly as for a kind it models, because the link check needs no payload semantics —
`digest` is on the wire. Skipping it instead falsely reports the chain **broken at the next link**.

What an unmodelled `kind` costs is *content* coverage, not linkage: its `digest` cannot be recomputed
from a payload the consumer cannot parse, so a verifier claiming recompute coverage MUST disclose
such events as unverified content — the same disclose-or-refuse rule the pre-cutover note carries —
and MUST NOT fold them into a green claim. A verifier MAY refuse the stream outright; that
is a refusal to attest, not a delivery failure, and the tolerant-reader rule does not forbid it.
