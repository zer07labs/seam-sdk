# L1-R/seam-sdk: Gate block v2 reader in all six ports (decision lifecycle, 2026-12-02)

Board: `.waves/decision-lifecycle-2026-12` (brief `briefs/l1r-sdk.md`). Branch `dl-l1r-sdk`, worktree
`seam-sdk-dl-l1r`. One PR, then the release per COMPATIBILITY.md (lockstep, runtime-dispatched).

Scope: §4.6 contract-matrix row `gate_block_vector` v2 for the sdk (decode; compact only, tag 0x02; 0x03..=0xFE
unassigned and 0xFF test refused). Every port replays every row of `conformance/v7/gate_block_tag02_vectors.json`
(blocks, mutations, q1, tag_rule) and of `gate_block_v2_vector.json`; each refusal path has a negative test.
Out of scope: `decision_ref_vectors` semantic tests + DecisionRef (L1-sdk wave, `l1-seam-sdk-adapters.md`);
seam-sdk#511 (verifier HISTORY_RESET, off-path).

## State
- [x] Python `seam_sdk/_gate_v2.py` + `tests/test_gate_block_tag02.py` (77 tests; full suite green)
- [x] Rust `verify/src/gate.rs` Q1 widening (on_outage 3, reasons 7/8/10) + `verify/src/gate_answer.rs` + test
- [ ] Go, TS, Java, Kotlin
- [ ] CHANGELOG Unreleased, COMPATIBILITY note, README
- [ ] local gates, PR, CI, Fable format review, merge, release
