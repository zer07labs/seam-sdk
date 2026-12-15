# sdk-six-readers — every SDK reader checks a sealed person decision (seal kind 6)

Goal `person-after-route`, task T5 (board `trusted-decisions`, plan `commit-a-route.md` §2/§4 as amended by §10/§11).
Runtime source of truth: seam-runtime `a7241af` (#2816 merged), BSR commit `02bbefa837064b939f6a08bab890e951`.
Specs (runtime): `docs/specs/person-decision.v1.md` (frozen), `docs/specs/seam-gate-block.v3.md`.

## What every reader must do (the rule, once)
1. **Gate body v3** (`0x03`): decode per seam-gate-block.v3 (layout, `seal_kind` 1/3/4/5/6, `unit_ref`, refusals
   `gate_v3_*`), digest unchanged (`seam-gate-digest:v2` over the whole body). A record's gate slot reads v2 or v3
   (`GateSealBody`); anything else `gate_seal_body_unknown_version`.
2. **Compact answer facts** gain `instruction` (0 delegate, 1 option, 2 escalate, 3 refuse; other = unreadable),
   `explore_arm` (0 explore, 1 control; other = unreadable) and `revealed_draw` (action byte 0 ∧ authority sym 1 ∧ arm explore).
3. **check_seal_kind** (runtime `gate_answer.rs`), same order and rule names.
4. **person_decision voter branch**: content/signed framing (u32le), Ed25519 strict or P-256 ES256 low-S by AID,
   64-byte signature, offline window (`issued ≤ expires`, `issued ≤ accepted + 60000` saturating, `accepted ≤ expires`),
   no max lifetime. Kind word `person_decision` in the explanation digest; the entry must carry a record.
5. **check_person_route** (runtime `person_reader.rs`): kind 6 needs bound decision id + readable block
   (`seal_person_decided_unchecked`), seal-kind cross-check, exactly one entry (`route_without_person`,
   `person_decisions_too_many`), `malformed`, `content_mismatch` (content rebuilt from tenant+namespace, bound id,
   `inputs_hash`, record action; record tenant+session = bound decision's). Entry on any other kind →
   `person_decision_without_route`; kind 1/v2 answered over `escalate` → `seal_answer_on_escalate`.
   **SDK addition (brief):** the namespace is bound too, to the caller's expected namespace when it gives one
   (`--namespace` / `namespace=`); a record header carries no namespace (see DECISIONS).
6. Report `route: "person_decided" | null`.

## PR 1 (this branch): regen + manifest + Python + verify/ CLI
- P0 fixtures: `conformance/person_decision_v1_vector.json` (4ba7e272…), `conformance/v7/gate_block_v3_vector.json`
  (8a7776cc…) byte-identical; `conformance/v7/person_decision_records.json` = the 15 G10 records minted by the
  runtime's own `crates/seam-verify/tests/common/person.rs` at a7241af (proof JSON + record export per shape).
- P1 regen from BSR; Python `submit_commit(person_decisions=…)` (sync + aio) carries the new field;
  `contract/field-manifest.txt` written after.
- P2 Python: `_gate_v3.py` (+ facts, check_seal_kind), `_person_decision.py` (content, signed, sign helper
  `sign_person_decision`, verify, window, check_person_route), explanation kind word + voter branch in `crypto.py`,
  **v7 commitment digest + TCT v7 path** (Python had none: `verify_tct` stopped at v6), and
  `verify_person_decision_proof(...)` reading seamd's proof JSON → report with `route`.
- P3 verify/: Gate body v3 in the v7 trailer + proof `gate_v2` field, facts, check_seal_kind, voter branch (adds the
  `p256` crate), check_person_route on `commitment` (proof + export) and `bundle`, JSON `route`, `--namespace`.
- Tests: vector replays (both vectors), the 15 G10 records in Python and verify/.
- Then: merge, Python release (scripts/set_version.sh flow), fyi to outbox.

## PR 2: Go / Java / Kotlin / TS readers + Go sign helper (parallel per language), same tests.

## Acceptance
Six conformance suites green on both vectors and on the G10 records; CI green; fresh adversarial review.
