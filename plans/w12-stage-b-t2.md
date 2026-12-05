# w12-stage-b-t2 — Stage B train T2, seam-sdk (PR 1: tolerance; PR 2: removals, draft)

Brief: seam-runtime lanes leader (`seam-runtime-be`), 2026-12-05. Binding spec: seam-runtime
`plans/write-path-stage-b-finish.md` §P8 "Train T2" and §6 addendum item 6 ("T2 is the removal set only":
sdk regenerate + drop `tenant_seq` trackers). Detail: seam-runtime `plans/cross-repo/seam-sdk-write-path-scale.md`
(the binding plan wins where they differ). Runtime anchors: `origin/main` `33f9a75bc`. SDK anchors: `983e361` (v0.197.0).

**This file plans PR 1 only.** PR 2 (the hard removals: regenerated stubs without tags 3/25, `StreamEvents`/
`ReportEventsConsumed`/`RedriveEvents` request shapes in `python/seam_sdk/admin.py:845-940` and
`ts/src/admin.ts:652-763`, `Event.seq`/`tenant_seq` deleted from `verify/src/wire.rs`) needs the runtime P8
proto on the BSR. It is a DRAFT based on PR 1 and merges in train order only when the leader says so.

## Context

**What the runtime is changing (proto at `origin/main`, `crates/seam-api/proto/seam/event/v1/seam_event.proto`).**
- `SeamEvent.seq = 3` (`:185-187`) and `optional tenant_seq = 25` (`:231-233`) are marked RETIRED at T2. The
  tags become `reserved`.
- The replacement is `ChainLocator chain_locator = 34` (`:271-275`): `{tenant=1, flow_id=2, env=3,
  version=4, stripe=5, flow_seq=6}` (`:318-325`).
- `docs/specs/seam-event.v1.md` §Ordering & integrity: "Ordering moves to `(chain, flow_seq)` at T2 … gives no
  order across chains."
- The spec §Stage B position is normative. JSON uses the key `chain_locator`; when present, all six members are
  REQUIRED. `seam-verify` refuses a locator that is malformed (`ChainKey::new` rules), sits on a learning kind,
  or names a tenant other than the event's.
- Tag 29 `ChainRef` is the W4 audit chain, and "It stays until T2 decides its fate". Its `seq` is the
  0-based chain position, independent of the global `seq`.

**Who reads tags 3/25 in this repo (`git grep` over sources, 2026-12-05).**
- Python and TS only *send* `from_seq`/`consumed_cursor` request fields (`admin.py:845-940`,
  `admin.ts:652-763`). That is PR 2, which needs the new proto. Go, Java and Kotlin read neither tag.
- `ts/src/locator.ts:94-112` and `python/seam_sdk/_locator.py:117-139` already read `chain_locator`. Nothing
  to do there.
- **The Rust verifier is the reader.** The rest of this section covers it.

**Rust verifier (`verify/`, crate `seam-verify` 0.16.0, its own version).**
1. **Decoding.** `seq` is `u64`, default 0, in pb (`wire.rs:21-22`) and in JSON (`wire.rs:433-434`
   `#[serde(default)]`). `tenant_seq` is `Option<u64>` on both (`wire.rs:104`, `:464`). So an event without
   either field already decodes. **Tag 34 is not decoded at all.** `git grep chain_locator verify/src` is
   empty. prost drops it, and JSON ignores the key (no `deny_unknown_fields`, `wire.rs:644`).
2. **Identity.** `with_identity` (`wire.rs:1255-1352`) re-encodes the parsed fields, with `seq` (`:1259`) and
   `tenant_seq` (`:1304`) as identity. Tag 34 falls out of identity. Once T2 removes tags 3/25, two
   otherwise-equal events at different `flow_seq` would collapse in `dedup` (`verify.rs:408`, `:430`) into one.
   That would silently erase evidence.
3. **Order.**
   - `main.rs:281` and `bundle.rs:606` both run `events.sort_by_key(|e| e.seq)`.
   - The walk (`verify.rs:569-760`) is per chain. Tag-29 links are keyed by `ChainKey` (`:600-614`) and must
     arrive in position order (`cref.seq != chain.links` → CHAIN POSITION MISMATCH, `:625-631`).
   - Legacy tag-29-free links walk per tenant in arrival order (`:676-760`). Advisory events are only counted
     (`:579-593`).
   - With every `seq` = 0, the sort keeps input order. Any reordered delivery of a seq-free stream then fails
     as a false CHAIN POSITION MISMATCH / BROKEN CHAIN.
   - A chain spanning the T2 cut-over (old links with `seq`, new links without) fails the same way: its
     newest links sort first.
4. **The bundle lookup by `seq`.** `bundle.rs:736-739` finds the sealed link in its chain's window with
   `e.seq == sealed.seq`. With `seq` absent, every link matches 0, so it picks the window's first link. The
   result is a wrong `batch_boundary` verdict. `sealed` is a `&Event` borrowed from the same `w.events`
   (`bundle.rs:812-827`).
5. **Diagnostics.** About 40 messages in `verify.rs`/`bundle.rs` say `seq {}`. Without tag 3 they would all
   read `seq 0`.

A cut-over-spanning chain is real. P8 deletes `seq` on cells already on Raft (`write-path-stage-b-finish.md`
§6 item 3), so a chain's pre-T2 links carry `seq` and its post-T2 links do not.

## Phases

One PR (PR 1). Rust only, scoped `cargo test`/`clippy`/`fmt` in `verify/`.

### P1 — Decode `chain_locator` (tag 34), carry it in identity, apply the spec's three refusals
- **Status:** DONE — `check_locator` (verify.rs) runs in the walk beside `check_kind_payload`; JSON locator members required (serde, no default); `null` reads as absent.
- **Delivers:**
  - `ChainLocatorPb` (prost, tags 1-6) and `ChainLocatorJson` (all six members required, no `serde(default)`
    inside), on `SeamEventPb` tag 34 and `SeamEventJson` `chain_locator: Option<…>`.
  - `Event.chain_locator: Option<ChainLocatorPb>`, filled from both transports.
  - Re-encoded in `with_identity`, so tag 34 is identity like tag 29.
  - `check_locator(e)`, called beside `check_kind_payload` at the top of the walk (`verify.rs:575`), refusing:
    - a locator that breaks `stage_b::ChainKey::new` (env via `ChainEnv::parse`; an unknown env is malformed);
    - a locator on `LEARNING_DECISION`/`LEARNING_OUTCOME`;
    - a locator whose `tenant` ≠ envelope `tenant`.
- **Depends on:** none.
- **Files:** `verify/src/wire.rs`, `verify/src/verify.rs`.
- **Approach:**
  - Mirror the tag-29 pattern exactly: a prost struct, a JSON struct with required members, conversion in both
    parse arms (`wire.rs:~1131`, `~1191`) and the identity re-encode.
  - Validation reuses `stage_b::ChainKey::new`, which mirrors the runtime rule set (`stage_b.rs:352-393`). The
    rules are not re-derived.
  - The refusal goes in the walk entry, so `chain`, `chain_anchored` and `bundle` all inherit it.
  - Rejected: keeping tag 34 out of identity like tag 28. Tag 28 is a re-stampable attribution
    (`wire.rs:1306-1310`). Tag 34 is a position bound by the Stage B chain link, and two copies at different
    positions are two claims.
- **Edge cases & failure modes:**
  - `flow_seq` 0 is a real position. JSON `null` for `chain_locator` is treated as absent (serde `Option`).
  - A missing member in a present JSON object is a parse error naming the field.
  - `version`/`stripe` beyond u32 in JSON is a parse error.
- **Acceptance criteria:**
  - pb and JSON copies of an event carrying a locator have equal identity bytes.
  - Two copies of one `event_id` differing only in `flow_seq` get distinct identity bytes, and `dedup` refuses
    them with the impostor error (`verify.rs:477-487`). Tag 34 rides only on `DECISION_SEALED`, which is always
    chained.
  - Each of the three refusals fires with a message naming tag 34.
  - Every existing test stays green unchanged.
- **Tests:**
  - Unit tests in `wire.rs`: both transports reach the same identity; `flow_seq` differs → distinct; a JSON
    object missing `stripe` is refused.
  - `verify.rs`: one test per refusal, plus a valid `_default` Live locator accepted.

### P2 — Find the bundle's sealed link by reference, not by `seq`
- **Status:** DONE — unit test in `bundle.rs` calls `batch_inclusion` directly (an integration edit would break the signed window); proven red on the old `seq` lookup.
- **Leader ruling (seam-runtime-27, 2026-12-05, W52-632).** T2 deletes tag 29 along with tags 3/25, and the
  P9 cut-over wipes all data, so no seq-free window ever carries tag 29. The tag-29 slot-refill drafted here
  would never run on real data, so it is **dropped**. Seq-free ordering belongs to PR 2's Stage B chain-link
  walk. `main.rs:281`/`bundle.rs:606` keep `sort_by_key(seq)` until PR 2.
- **Delivers:** `bundle.rs:736-739` finds the sealed link with `std::ptr::eq` instead of `e.seq == sealed.seq`.
  With `seq` absent, every link matches 0 and the window's first link is picked, which gives a wrong
  `batch_boundary` verdict.
- **Depends on:** none.
- **Files:** `verify/src/bundle.rs`, a test in `verify/tests/bundle.rs` (or a unit test in `bundle.rs`).
- **Approach:** `sealed` and `same` both borrow from `w.events` (`bundle.rs:812-827`, `:857`), so pointer
  identity is exact. Rejected: matching on identity bytes, which would equate two retries that dedup already
  merged.
- **Edge cases:** `sealed` is always in `same` (same key, digest and checksum, same tenant and stream). If it
  ever is not, the existing "not in its chain's window" refusal still fires.
- **Acceptance criteria:** a bundle window with `seq` zeroed on every event and the sealed link not first in
  its chain resolves `batch_boundary` against the sealed link, not the first link. That test fails on the old
  code.
- **Tests:** as above, plus all existing bundle tests unchanged.

### P3 — Diagnostics name the Stage B position when `seq` is absent
- **Status:** DONE — 37 `e.seq` sites in verify.rs/bundle.rs → `e.at()` (mechanical, audited: only `Event` receivers). Not touched, deferred to PR 2 with the report fields: `Uncovered::describe` (verify.rs) and the `unmodelled` summary at main.rs:645, which read report structs, not `Event`.
- **Delivers:** `Event::at()`, a `Display` value. It prints `seq N` (today's text), plus ` (flow_seq F on
  <tenant>/<flow_id>/<env>/v<version>/s<stripe>)` when `seq == 0` and tag 34 is present. It replaces
  `seq {}`/`e.seq` in the `verify.rs`/`bundle.rs` refusal messages.
- **Depends on:** P1.
- **Files:** `verify/src/wire.rs`, `verify/src/verify.rs`, `verify/src/bundle.rs`.
- **Approach:** a Display wrapper, one token per `format!` site. JSON report `seq` fields stay until PR 2.
- **Edge cases:** no existing fixture carries tag 34, so every existing message is unchanged. Goldens start at
  `"seq":0`, so the suffix is keyed on tag 34, not on `seq == 0` alone.
- **Acceptance criteria:**
  - Existing tests are unchanged and green.
  - A seq-free `DECISION_SEALED` with tag 34 refused by the walk names its `flow_seq` and chain.
- **Tests:** one unit test on the message.

### P4 — Docs, version, changelog, decision
- **Status:** DONE — also shifted 4 `CHANGELOG.md:N` citations (+18) in COMPATIBILITY.md/DECISIONS.md, and rewrote the PROGRESS repo map to cite function names (the bare line citations failed the citation gate).
- **Delivers:**
  - `seam-verify` 0.16.0 → 0.17.0 (`verify/Cargo.toml`, `Cargo.lock`), since the new refusals are a
    behaviour change.
  - A `CHANGELOG.md` "Unreleased" entry.
  - `verify/DECISIONS.md` D-052: ordering by chain position (`seq` advisory only), tag 34 in identity, the
    three refusals.
  - A `verify/README.md` note if it documents `seq` ordering.
  - A `COMPATIBILITY.md` row if it pins seam-verify behaviour per version.
- **Depends on:** P1-P3.
  (D-052 records the leader ruling and the dropped ordering path.)
- **Files:** `verify/Cargo.toml`, `verify/Cargo.lock`, `verify/DECISIONS.md`, `verify/README.md`,
  `CHANGELOG.md`, `COMPATIBILITY.md`.
- **Acceptance criteria:**
  - The `cargo test` msrv/version tests pass.
  - The full Python suite passes (citation tests read CHANGELOG/COMPATIBILITY line anchors, per memory
    `workflow-edits-need-full-python-suite`).

## Long-term posture
- After this PR, `seq` is advisory in the verifier: a pre-sort only, never a verdict input. PR 2 deletes it.
- **Added to PR 2's scope by the review:**
  - `main.rs:443` and `verify.rs:1901` (`uncovered.sort_by_key(seq)`).
  - `python/tests/test_redrive_events.py` and `ts/tests/unit_plumbing.test.ts:1054`, which read the retired
    `seq`/`original_seq`/`redrive_seq`.
  - `admin.py:845-943`.
- **Debt:** the JSON report still emits `seq` for unmodelled/manifests/uncovered entries. PR 2 replaces it
  with the position.
- **One-way doors: none.** Every change is a reader-side tolerance in a separately versioned crate.
  - The three locator refusals are spec-mandated (runtime `seam-event.v1.md` §Stage B position), not a new
    contract.
  - Tag 34 in identity can be reversed in a commit.

## Enterprise concerns
- **Failure domain:** the offline verifier only. No client RPC path changes. Today's streams verify
  byte-identically (P2/P3 acceptance).
- **Rollback:** revert the PR. The crate version is independent of the SDK lockstep.

## Open questions
- (default taken, UNCONFIRMED) Tag 34 is dedup identity, like tag 29, not excluded like tag 28. Reversible.
- (to the leader, not blocking PR 1) Do post-T2 chained events keep tag 29? Without it, a seq-free window has
  no verified order key in this crate. PR 2 depends on the answer.
- (default taken, UNCONFIRMED) A `seq` disagreeing with chain position is ordered by the chain, not refused.
  The hash links remain the integrity check. Reversible.

## Plan review
Round 1 (fresh Opus, against code): REVISE, 8 items.

Applied:
- Item 1: P2's acceptance moved to tag-29 vectors; the in-order limit for legacy and bundle windows is stated.
- Item 2: tag-34 ordering dropped.
- Items 3, 5, 8: P3 adds a suffix only, now covers `main.rs:645` and `bundle.rs:747`, and depends on P2.
- Item 4: P1's dedup criterion is now the impostor refusal.
- Items 5, 6: added to PR 2's scope.

Item 7 confirmed sound: the slot refill, manifests, `--chain`, `ptr::eq` and the refusal rules.

No re-verify pass: every fix narrows the drafted scope and none adds a mechanism.
