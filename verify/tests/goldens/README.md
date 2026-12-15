# Runtime goldens

Every file here was produced by seam-runtime's own code, not written by hand, and nothing here was
signed by this repository. This crate holds no issuer seed.

| File | Source |
|---|---|
| `attested_chain.jsonl`, `fabricated_chain.jsonl`, `payload_rewrite.jsonl`, `two_tenant_chain.jsonl` | copied verbatim from `seam-runtime/crates/seam-verify/tests/goldens/` @ `1a98cc4e0` (seam-runtime#2821: the runtime re-cut them without `seq`), pinned by sha256 in `tests/removed_outbox_tags.rs` |
| `entry_domains.jsonl` | `crates/seam-verify/tests/entry_recompute.rs` `stream()`: one entry from every audit writer, an erasure certificate, and signed heads for `acme`, `beta` and the system partition |
| `entry_domains.d2.jsonl` | the same `stream()` re-captured at seam-runtime `08503f90e` (Authorize D2, 0.128.0): S-3 links, adds `commit.policy_deny` and `session_cancelled`, no `ciphertext_evicted`; the file above stays as the retired domain's vector |
| `entry_domains.r2.jsonl` | the same `stream()` re-captured at seam-runtime `1e1683a52` (Authorize R2, #2076): adds `authorize_record_erased`; the files above stay byte-for-byte |
| `entry_domains.window.jsonl`, `entry_domains.anchor.json` | `crates/seam-verify/tests/anchored.rs` `two_anchor_stream()` cut by `window_from(&events, 2)`, and the anchor A1 that seeds it |
| `entry_domains.swapped-attestation.json` | the genuinely signed earlier attestation from `anchored.rs` `a_swapped_attestation_below_the_window_base_fails` |
| `session_cancelled_chain.jsonl` | copied verbatim from `seam-runtime/crates/seam-verify/tests/goldens/session_cancelled_chain.jsonl` @ `c551425` (seam-runtime#1773, RT3): written by the real `Seam::cancel_session_admin` path, pinned by sha256 in `tests/session_cancelled.rs` |
| `authorize_evaluated.json`, `authorize_evaluated.pb` | copied verbatim from `seam-runtime/fixtures/seam-event.v1/` @ `1a98cc4e0` (seam-runtime#2821: re-cut without `seq`/`tenant_seq`; first vendored @ `363d45fbd`, seam-runtime#2166, R5): `AUTHORIZE_EVALUATED` with `outcome` (tag 12) and `record_stored` (tag 13) set, pinned by the sha256 in that commit's `corpus-index.json`, in `tests/authorize_evaluated_golden.rs` |

## Bytes that still carry `seq` / `tenant_seq`

The `entry_domains.*` files and `session_cancelled_chain.jsonl` were captured from runtime tests that the
runtime does not commit, so seam-runtime#2821 re-cut none of them. They are kept byte for byte: their
`seq` and `tenant_seq` keys (tags 3 and 25, deleted) are unknown fields to this build, ignored and outside
every identity, and none carries tag 29. Each file is already in chain order, so every one of them still
verifies, and their sha256 pins are unchanged. A re-capture from the runtime would drop those keys; until
then, do not read them as a position.

## Pinning

The `entry_domains.*` files are pinned by sha256 in `tests/entry_vectors.rs`, so a silent edit turns
the suite red. Provenance (runtime commit, test function, issuer AID) is recorded in that file's
header. `.gitattributes` keeps git off their bytes.

A cross-repo pin (checking these bytes against a copy the runtime commits itself) waits until the
runtime commits these vectors (plan `plans/verify-a4-parity.md`, OQ-6).

To refresh them, re-run the runtime tests named above from a clean `git archive` export of the pinned
runtime commit, write each event with `SeamEvent::to_json` one per line, copy the bytes here, and update
the sha256 pins and the provenance header together.
