# Every SDK reads v7 sealed records

Task: `finish-raft/sdk-readers`. Python and Rust recompute `seam-commitment-digest:v7`; Go, TypeScript, Java and
Kotlin stop at v6. Three gaps remain in the two that do read it: Python's `verify_tct` / `verify_decision` answer
False for every v7 token, and Rust refuses record payload header version 2 and holds `bundle` at v5.

## Rules

1. **One table of fields per version.** A version is a row: its digest domain and its ordered field encoders. The
   hash is one loop over the row. v5, v6 and v7 share the encoders that did not change. v8 is a new row, and the
   selection reads the same table, so a domain that has no row is refused.
2. **The token's signed statement chooses the version** (exact member set and domain). The digest is recomputed
   under that version only. There is no fallback.
3. **Refusals keep Rust's names.** Unknown domain: `statement_domain_not_v6` (the name predates v7 and stays).
   v7 projection, in this order: `v7_trailers_not_read`, `gate_v1_and_v2`, `v7_refuses_gate_body_v1`,
   `v7_gate_v2_missing`, the Gate body decoder's own rules (`gate_seal_body_unknown_version`, …),
   `seal_person_decided_unchecked`, `v7_env_missing`, `env_not_sandbox_or_live`. Field 4:
   `v7_supersedes_not_binary`. `gate_v2` on a v5 or v6 commitment: `gate_body_v2_outside_v7`.
4. **v7 fields.** The 13 of v6 in order, except: 0 the v7 domain; 4 `00` or `01 F(session) digest32`; 6
   `00 F(level)` when `trust_basis` starts with a non-empty `{committer}:`, else `01 F(trust_basis)`; 10 `00` or
   `01 F(gate_digest_v2)` over the whole Gate body v2/v3, never body v1; 12 `00` or `01 F(env)`.
5. **`verifyCommitmentProof`** in Go, TS, Java and Kotlin is the port of `python/seam_sdk/_commitment_proof.py`: the
   same checks, order, report members and rule names.
6. **`verify_tct` and `verify_decision` read v7 in Python and the four.** After the digest they run the voters
   (person reader on), the seal kind cross-check, the person route and the selection. A `person_decided` record
   with no decision id to bind it to is not verified. `verify_tct` keeps its rule that `decision_id` and
   `sealed_at_ms` travel together; `verify_decision` always knows the decision id, and when the response carries no
   seal time it binds the token's `jti` to the id over the 1000 ms of the `iat` second, as the proof verifier does.
7. **No binary `record_v7` decoder outside Rust.** The four check the signed vector as Python does.
8. **No v8 bytes** until its vectors arrive.

## Units

| Unit | Paths | Red-first test |
|---|---|---|
| Go | `go/` | the three v7 vector files; `VerifyTCT` / `VerifyDecision` on v7 |
| TypeScript | `ts/` | same |
| Java | `java/` | same |
| Kotlin | `kotlin/` | same |
| Python | `python/` | `verify_tct`, `verify_decision` (sync and async) on v7 |
| Rust | `verify/` | record header v2; `bundle` over a v6 and a v7 commitment |

Vectors: `conformance/v7/commitment_digest_v7_vector.json`, `commitment_digest_v7_signed_vector.json`,
`person_decision_records.json`. They are not edited. No frozen vector exists for record header version 2: its test
is built from the runtime's layout and says so.

## Acceptance

- Each new test fails before the change and passes after it; both outputs are in the pull request.
- All six languages give the same verdict and rule on every case of the three files.
- Every language suite, lint and `STREAM=1 EVENTS=1 ./scripts/check-contract.sh` pass.
- One fresh Opus review. Draft pull requests only: no release, no version change, no manifest write.
