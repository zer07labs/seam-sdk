<!-- Pinned copy of seam-runtime/docs/specs/evidence-bundle.v1.md @ 709ad1abd on runtime main (refreshed 2026-12-31).
     `selection` of a session that stated a case or a unit has the statement digest behind its `body` (layout 2).
     seam-verify reads it from 0.23.0 on.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/evidence-bundle.v1.md @ 482b97db3 on runtime main (refreshed 2026-12-29).
     A v7 or v8 bundle's `gate_v2` can hold a Gate body v4. seam-verify already reads it.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/evidence-bundle.v1.md @ ba59a903c on runtime main (refreshed 2026-12-22).
     seam-runtime#2997 (the sealed entry v8) merged: the bundle format is now `seam-evidence-bundle.v3`; `commitment.json`
     can carry `items`, `requester` and `explanation_digest`, and `withheld` follows fixed rules. A v1 or v2 bundle is
     refused. seam-verify already reads v3 (`verify/src/bundle.rs` FORMAT).
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/evidence-bundle.v1.md @ 5367a23a5 on runtime main (refreshed 2026-12-09).
     seam-runtime#2297 (SB-F3 PR A, 0.171.0) merged: wording only. The decision id form `dec:{tenant}:{session_id}`
     (since P5) is now named in the binding-frame note. The vectors and seam-verify are unchanged.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/evidence-bundle.v1.md @ 1603764cb on runtime main (refreshed 2026-11-27).
     seam-runtime#2122 (P4) merged; the bytes are unchanged from the branch pin @ acbecf604. §Verifying step 4 now also requires the TCT `jti` to equal the TCT `jti`
     derivation over the chained payload's `decision_id` and `sealed_at` (a genuine seal replayed onto another record
     is refused). No manifest, digest or member-format change.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/evidence-bundle.v1.md @ 08503f90 on runtime main (refreshed 2026-11-26).
     seam-runtime#2101 (retention E0): an archived record reads as epoch-archived, not tiered to cold storage. Wording only.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/evidence-bundle.v1.md @ e70d1130 on runtime main (refreshed 2026-11-25).
     seam-runtime 0.124.0 (#2050, S-3 Merkle batches) on main.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/evidence-bundle.v1.md @ eba2f32f8 tracking dc3/s3-merkle-batch-v2 (refreshed 2026-11-25).
     seam-runtime#2039 with 0.123.0 (#2037) merged in, and the tenant-chain boundary checked in selected mode too
     (c550f4f9a). Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/evidence-bundle.v1.md @ 64ec782c4 tracking dc3/s3-merkle-batch-v2 (refreshed 2026-11-25).
     seam-runtime#2039 (0.124.0 train, deep-cleanup S-3): format seam-evidence-bundle.v2; inclusion carries the batch proof,
     chain_index and batch_boundary, and every window link of the chain sits on its side of the boundary.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/evidence-bundle.v1.md @ 24844931 on runtime main (refreshed 2026-11-25).
     seam-runtime#2037 (0.123.0 train, deep-cleanup S-4 + SEC2-2) merged: the copy now tracks runtime main at the release commit.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/evidence-bundle.v1.md @ a61adee tracking dc3/s4-seal-key-v2 (refreshed 2026-11-25).
     seam-runtime deep-cleanup S-4 (runtime#2031, the 0.123.0 train), not yet on main. Movement since e790cb5: §Verifying
     step 4 only. The TCT is signed by a seal key the pinned issuer certifies (commitment-digest v6 §Seal key):
     the certificate in its `ext` verifies under the pinned AID, the TCT under the seal AID it names, its `iat`
     lies in the certificate window and must equal `floor(sealed_at / 1000)` of the chained payload. No
     manifest, digest or member-format change.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/evidence-bundle.v1.md @ e790cb5 on runtime main (refreshed 2026-11-24).
     seam-runtime deep-cleanup S9-O7 (runtime#1967). Movement since 59cae17: §Verifying step 2 drops
     `--strict` (the flag is gone; an unchained non-advisory event fails every run) and names that check. No
     manifest, digest or member-format change (D-048).
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/evidence-bundle.v1.md @ 59cae17 (refreshed 2026-11-19).
     seam-runtime 0.97.0 (#1782, #1788), on runtime main. Movement since 780b1b7: the withheld table only. An
     erased record (key destroyed, or erasure decided with no legal hold) now withholds `context` too, even
     under `--disclose context`, and `commitment`/`binding` share one "the record is erased" reason. No
     manifest, digest or member-format change: `context.json` was already optional to this verifier and the
     `withheld` list is printed verbatim, so no verifier code moves. The `shredded` fixture keeps its older
     reason text; it is a genuine bundle of its runtime and still verifies.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/evidence-bundle.v1.md @ 780b1b7 (refreshed 2026-11-16).
     seam-runtime 0.90.0 (#1748, option selection S1), on runtime main. Movement since 83e691d: commitment.json
     carries `selection`, the sealed option-selection block's canonical body as lowercase hex, or `null` when the
     decision did not run under selection ("not a selection decision", never "passed"). A verifier strictly
     decodes it, frames v5 field 9 = SHA-256(F("seam-selection-digest:v1") ‖ body) from it, and re-runs
     selection-rule.v1 §5 steps 6-9 (winner recompute, action, vote content-digest link, participant ↔
     principal). `selection-rule.v1.md` is NOT vendored; it is implemented in `src/selection.rs` and pinned by
     `conformance/selection_rule_v1_vectors.json`.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/evidence-bundle.v1.md @ 83e691d (refreshed 2026-11-16).
     seam-runtime 0.88.0 (#1740, carrying #1727: #1711 commitment digest v5), on runtime main. Movement since 8f4e30e:
     commitment.json binds `seam-commitment-digest:v5` and carries `governing_doc_sha256` (64 lowercase hex, or
     `null` for an ungoverned decision; any other spelling is refused), and the binding's `commitment_digest`
     names v5. `seam-commitment-digest.v5.md` is NOT vendored; it is implemented in `src/commitment.rs` and
     pinned by `conformance/commitment_digest_v5_signed_vector.json` and `commitment_digest_v5_vector.json`.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/evidence-bundle.v1.md @ 8f4e30e tracking feat/1687-verified-voters (refreshed 2026-11-15).
     seam-runtime#1713 (#1687 verified voters), NOT yet on runtime main (seam-sdk#352). Movement since 32f8196:
     commitment.json binds `seam-commitment-digest:v4` / `seam-explanation-digest:v2`, and every vote, ballot
     and objection entry carries its sealed `voter_verification` record (byte fields as JSON number arrays,
     `null` on an evaluation), which a verifier re-checks offline (`voter-verification.v1.md`, NOT vendored;
     implemented in `src/voter.rs`, pinned by `conformance/voter_pop_v1_payload_vector.json`). The binding
     digest is unchanged apart from naming v4.
     Prior pin, kept for history:
     Pinned copy of seam-runtime/docs/specs/evidence-bundle.v1.md @ 32f8196 (refreshed 2026-10-19; landed with the runtime 0.48.0 train, seam-runtime#1365).
     The normative text `seam-verify bundle` implements (seam-sdk#225), re-vendored for seam-sdk#265: step 2
     recomputes record digest v4 (tags 10-17), and commitment.json binds seam-commitment-digest:v3 through a
     self-attestation TCT. It links two sibling specs by relative path: `seam-event.v1.md` (vendored beside
     this file) and `seam-commitment-digest.v3.md` (NOT vendored; its commitment and explanation digests are
     implemented in `src/commitment.rs` and pinned there by `conformance/commitment_digest_v3_vector.json`).
     Re-pinned to the contract freeze 1ac5de5: context.json bindings carry `receipt_key_status`, and a
     verifier refuses a bundle that breaks its pairing with receipt_hash or its closed vocabulary.
-->

# `seam-evidence-bundle.v3` — the self-contained evidence bundle

> The file keeps its `.v1` name (other repos link it). The format is v2 since S-3 (Merkle batch sealing): the
> chain links seal batches, so `inclusion` carries the record's batch proof. It is v3 since the sealed entry v8:
> `commitment.json` can carry `items`, `requester` and `explanation_digest`, and `withheld` follows fixed rules. A v1
> or v2 bundle is refused.

**Status:** normative · **Format tag:** `seam-evidence-bundle.v3` · **Binding domain:** `seam.evidence-binding.v1` · **Owner:** `seam-runtime` · **Issue:** #806

An evidence bundle is what an operator hands to an **adverse party**: someone who disputes a decision,
has no runtime access and no reason to trust the operator. With the bundle and the issuer AID, pinned
independently, that party can check, offline:

- that the decision is a link of its tenant's hash chain, inside a window the issuer signed at both ends;
- what was committed (the decrypted Commitment), and that the issuer rooted it (its TCT);
- that this Commitment is the content of that chain link, which the chain alone cannot show;
- what context the decision consumed, and which policy rules gated it, if the exporter disclosed them;
- what was left out, and why.

It builds on the decision-scoped window of `seam-event.v1` (#421 sub-step B) and adds no wire change:
no `seam.api.v1` field, no `seam-event.v1` field, and no change to any record digest, checksum or
attestation. The chain it carries is sealed under **record digest v4** (P7,
[`seam-event.v1.md` § Record digest (v4)](seam-event.v1.md#record-digest-v4--schema_version--4-p7)): the
chain step recomputes `digest_v4` for the decision and every other `DECISION_SEALED` in the window, and
refuses any whose `schema_version` is not 4. A bundle exported before P7 does not verify.

## Producing one

```
seam-ops export-evidence --decision <decision_id> --bundle <DIR> [--disclose context,policy]
```

The export has the scoped window's refusals, unchanged: the decision must be in the retained outbox,
an attestation of its partition must precede it, and one must cover it. `DIR` must not already hold a
`manifest.json`.

## Files

All files sit flat in one directory. `manifest.json` lists every other file.

| File | Always | Content |
|---|---|---|
| `manifest.json` | yes | The index (below). |
| `events.jsonl` | yes | The window: `seam-event.v1` JSON lines from the anchor attestation through the first attestation of the same partition that covers the decision. |
| `anchor.json` | yes | The bare `ChainHeadAttestationEvent` the window starts from (the `seam-verify --from-anchor` shape). |
| `commitment.json` | when the record opens | The decrypted Commitment and its TCT. Without it the bundle exits `2`, intact, decision not shown (§ steps). |
| `binding.json` | with `commitment.json` | The issuer's signed binding of that Commitment to the chain link. |
| `context.json` | `--disclose context` | The record's context bindings, in stored order. |
| `policy.json` | `--disclose policy` | The bound policy definition as its JCS bytes. |

`commitment.json` and `binding.json` always come as a pair. A Commitment without its binding is
unlinked from the chain, and a binding without its Commitment proves nothing.

### `manifest.json`

```json
{
  "format": "seam-evidence-bundle.v3",
  "scope": "decision",
  "decision_id": "dec:{tenant}:{flow}:{l|s<v>}:{uuid}",
  "tenant": "…",
  "exported_at": 1700000000000,
  "issuer": { "aid": "aid:pubkey:…", "ed25519_public_key": "<64 hex>", "pin": "…" },
  "inclusion": {
    "decision_offset": 0, "record_checksum": "<base64>",
    "record_digest": "<base64>", "leaf_index": 0, "leaf_count": 1, "inclusion_path": ["<base64>", "…"],
    "chain_index": 0, "batch_boundary": 0,
    "anchor_offset": 0,
    "anchor_attested_len": 0, "window_events": 0, "window_links": 0, "window_attestations": 2
  },
  "files": { "events.jsonl": { "sha256": "<64 hex>", "bytes": 0 }, "…": {} },
  "disclosed": ["commitment", "binding", "context", "policy"],
  "withheld": [ { "item": "participation", "reason": "…" } ],
  "verify": [
    "seam-verify chain events.jsonl --issuer <AID> --from-anchor anchor.json",
    "seam-verify bundle . --issuer <AID>"
  ]
}
```

**The manifest is an index, not evidence.** It is unsigned. Every claim in it can be re-derived from
the other files and the pinned AID, and a verifier MUST refuse a manifest that disagrees with them.
`issuer.aid` in particular says which AID the exporter used. It is never a reason to trust that AID:
an adverse party pins the AID out of band, from `GET /v1/trust/issuer-aid` or from anchors a notary
holds, and refuses a bundle naming any other. The AID is self-certifying
(`aid:pubkey:<base64url Ed25519 key>`), so `ed25519_public_key` is that same key in hex, for
convenience.

### `commitment.json`

```json
{ "id": "…", "action": "…", "authority": "…", "auth_method": "…", "trust_basis": "…",
  "supersedes": null, "signed_artifact": "<compact JWS>", "committer": "…",
  "explanation": [ { "kind": "vote", "participant": "…", "proposal_id": "…", "value": "…",
                     "reason": "…", "confidence": null, "rationale_ref": null,
                     "voter_verification": { "method": "pop", "principal": "aid:…",
                       "content_digest": [32 numbers], "issued_at_ms": 0, "expires_at_ms": 0,
                       "signature": [numbers], "signer_certificate": [], "tenant": "…",
                       "namespace": "…", "session_id": "…", "opened_at_millis": 0,
                       "issuer": "aid:…", "audience": "…", "accepted_at_ms": 0 } } ],
  "governing_doc_sha256": "<64 hex>" | null,
  "selection": "<hex>" | null,
  "gate": "<hex>",       // only when the record carries a Gate block (v6)
  "gate_v2": "<hex>",    // only for a gated (v7) seal: its Gate body v2/v3/v4
  "env": "live" | "sandbox",  // only when the digest binds an env (v6 field 12, v7 and v8 the chain's)
  "items": { "digest": "<64 hex>", "critical_types": [32769] },  // only a v8 record that has items
  "requester": { "digest": "<64 hex>" },                         // only a v8 record that has a requester
  "explanation_digest": "<64 hex>",                              // every record
  "issuer_aid": "…", "commitment_digest": "<64 hex>" }
```

`gate`, `gate_v2` and `env` (#2364) are present only when the record's digest binds them. `gate` is the v6 Gate
block, `gate_v2` the exact Gate body v2 or v3 (v8 also v4) the v7 or v8 record stores in its chain entry, both lowercase hex. For a v7 or v8
record `env` is the env of the chain the record sits on, which must be the placement env of the manifest's
`decision_id`: a verifier refuses another env. A verifier lifts them with the TCT through the one shared
projection (`seam_trust_aitp::project_commitment`) and refuses `gate` beside `gate_v2`, a v7 TCT without
`gate_v2` or without `env`, and `gate_v2` under a pre-v7 TCT. The body is bound, not inspected: no decision-api
field inside it is checked offline.

`items` and `requester` are present only for a `seam-commitment-digest:v8` record, and are left out when the record
has none. The exporter writes their hashes only, never the contents, and lists each in `withheld`.
`explanation_digest` (the hash of `explanation`) is written for every record; only a v8 record's digest binds it. A bundle that does carry the contents has them as `raw` (lowercase hex) beside `digest`; a
verifier then checks `raw` against `digest`. A verifier recomputes the explanation digest from `explanation` and
refuses a v8 record whose `explanation_digest` is absent or different. The content secrets of the held items are never
in a bundle. The full rules are in `contract/sealed-entry-v8/SPEC.md` (§9, §12) of the `seam` repo.

`id`, `action`, `authority`, `auth_method`, `trust_basis`, `supersedes`, `committer`,
`governing_doc_sha256` and `explanation` are the `Commitment` exactly as the [`seam-commitment-digest:v5`](seam-commitment-digest.v5.md)
framing reads them (`supersedes` is `null` when absent and `{session_id}/sha256:<hex>` when present;
`explanation` is in sealed order, each entry's `kind` is the lowercase digest word, and `confidence` / `rationale_ref` are `null` when absent — never
`0.0`; `governing_doc_sha256` is the 64-lowercase-hex v5 field 11, `null` for an ungoverned decision, and
a verifier refuses any other spelling). `selection` is the sealed option-selection block — its canonical
`body` ([`selection-rule.v1.md`](selection-rule.v1.md) §4.2) as lowercase hex (uppercase or a sign is refused, as
for every hex field here), the bytes v5 field 9 hashes. In a session that stated a case or a unit it is
`body ‖ F(statement_digest)` (layout 2, §4.5; `F` has a big-endian `u64` length): what follows the winner says which —
or `null` when the decision did not run under selection. A verifier strictly decodes it (refusing what the
`0x04` trailer would), frames field 9 from it, then re-runs §5 steps 6-9: the winner recomputes from
`explanation`, `action` is its option, every vote's signed content digest links it to that option, and
participants and principals pair one-to-one. A `null` block is reported as "not a selection decision",
never as passed, and never as a failed read. A present block that does not decode fails the bundle. Every `vote`, `ballot` and `objection` carries its sealed `voter_verification` record
([`voter-verification.v1.md`](voter-verification.v1.md); byte fields as JSON number arrays, `null` on an
evaluation); a verifier re-checks each signature offline and refuses a binding entry without one. A verifier recomputes the `seam-explanation-digest:v2` from the entries, so a re-worded entry
fails the TCT. `signed_artifact` is the TCT. It is empty
only for a record sealed under `identity: local-sealed`, which has no TCT; such a Commitment is bound
to the chain by `binding.json` alone. `commitment_digest` is informational: a verifier recomputes it.

### `binding.json` — `seam.evidence-binding.v1`

The chain carries only `ciphertext_digest` for a decision. Linking a decrypted Commitment to it
otherwise needs the record's DEK, and the TCT does not name the decision or its chain position. The
runtime holds the key, so at export it decrypts the record and signs this statement with the issuer
key that signs the chain-head attestations:

```json
{ "decision_id": "…", "tenant": "…", "record_checksum": "<base64, 32 bytes>",
  "commitment_digest": "<64 hex>", "bound_at": 1700000000000, "issuer_aid": "…",
  "signature": "<base64, 64 bytes>" }
```

`record_checksum` is the `checksum` of the decision's `DECISION_SEALED` link. `commitment_digest` is
the raw 32-byte `seam-commitment-digest:v5`, rendered as lowercase hex. The signature is Ed25519 over
the 32-byte digest:

```
binding_digest = SHA256(
    frame("seam.evidence-binding.v1")
  ‖ frame(decision_id) ‖ frame(tenant)
  ‖ frame(record_checksum)          // 32 raw bytes
  ‖ frame(commitment_digest)        // 32 raw bytes
  ‖ frame(le64(bound_at))
  ‖ frame(issuer_aid)
)
```

`frame(x) = le32(len(x)) ‖ x`, the framing the chain-head attestation uses. Strings are their raw
UTF-8 bytes, with no normalization.

**Worked example.** With `decision_id = "dec:s1"`, `tenant = "acme"`, `record_checksum` = 32 × `0xab`,
`commitment_digest` = 32 × `0xcd`, `bound_at = 1700000` and the issuer seed 32 × `0x09`
(`issuer_aid = aid:pubkey:_RckOFqgx1tk-3jNYC-h2ZH96_drE8WO1wLqyDXp9hg`):

```
binding_digest = ce1b699d3e67cfd8c16a3c0686eb22e1ea525b926d9d3a44a393ed838aa84ce6
```

This is pinned by `evidence_binding_payload_golden` in `crates/seam-trust-aitp/src/lib.rs`, and was
reproduced independently from this text in Python. The example's `decision_id` is a framing vector,
not a well-formed id: since SB-F3 (0.171.0) a decision id is `dec:{tenant}:{flow}:{l|s<v>}:{uuid}` (`DecisionIdV2`,
`crates/seam-types/src/ids.rs`; P5's `dec:{tenant}:{session_id}` before it), and `binding.json` carries that string. The binding frames
`decision_id` as opaque UTF-8, so the vector is unaffected.

The binding is a statement the issuer makes at export time and cannot later deny. It does not replace
the chain: it ties the Commitment to a link, and the chain and its attestations prove the link.

### `context.json`

```json
{ "bindings": [ { "ctx_ref": "…", "fidelity": "Digest", "classification": "Internal",
  "lineage_id": null, "version": 1, "derived_from": [], "content_hash": null,
  "receipt_hash": null, "key_status": null, "resolved_status": null,
  "receipt_key_status": null } ] }
```

One object per binding, in the record's stored order, carrying exactly the fields the
`context_digest` sub-preimage reads (domain `seam.audit.context-provenance.v4`, slot 10 of record
digest v4) ([`seam-event.v1.md` § `context_digest`](seam-event.v1.md#context_digest--seamauditcontext-provenancev4)),
with the same string encodings. `null` is an absent `opt` slot. `receipt_key_status` must be non-null
exactly when `receipt_hash` is, and one of `Current` | `Historical`; a verifier refuses a bundle that
breaks either rule. A verifier recomputes `context_digest`
from these objects and compares it with the chained `DECISION_SEALED.context_digest`.

The context's bodies are not included. A binding names a body by reference or digest.

### `policy.json`

The bound `PolicyDefinition`, serialized as JCS (RFC 8785) bytes. `SHA256(policy.json)` is the chained
`DECISION_SEALED.policy_rules_digest`, so a verifier hashes the file as is and never re-canonicalizes
it. The exporter discloses it only when the definition it can load today still digests to the sealed
value. Otherwise the policy is withheld with that reason and is never replaced by today's definition.

## What is withheld, and why

Each item left out is listed in `withheld` with its reason. A verifier prints these. They are part of
what the adverse party is told.

| Item | When | Reason |
|---|---|---|
| `participation` | always | `participation[].subject` is the GDPR erasure predicate (stored as the subject's keyed tag `hmac-sha256:<ekid>:<hex>`, never raw). Only `participation_digest` is chained and published. |
| `context` | without `--disclose context`, or the record is erased | A disclosure decision, made by the exporter per bundle. An erased record's context is withheld even when disclosure is asked for, because the bindings are personal data that survive the shred in plaintext. |
| `policy` | without `--disclose policy`, no policy bound, or the bound bytes are no longer loadable | As stated in the reason. |
| `items`, `requester` | a v8 record has them | "not disclosed by the exporter: a bundle shows the hashes only". The hash stays in `commitment.json`, so the digest still verifies. |
| `commitment`, `binding` | the record is erased (key destroyed or erasure decided; a legal hold wins), epoch-archived, or missing | An erased record's plaintext is withdrawn, though its link still verifies. An epoch-archived record carries the reason "the record is epoch-archived — read it from the archive and re-export". |

An erased item (`context`, `commitment`, `binding`) carries one shared reason: "the record is erased (its key is
destroyed or its erasure is decided); the plaintext is withdrawn, the chained link still verifies". An epoch-archived
record is not erased: it keeps its context.

The record's `trust_basis` is never in a bundle and is not a `withheld` item: it is an erasure-predicate
value, and the chain carries only its keyed commitment (`DECISION_SEALED.trust_basis_commitment`, tag 16),
which the chain step frames into `digest_v4` as an opaque string. The same step binds `classification`,
`auth_method` and `participants_digest` (tags 14, 17, 15) from the wire; no extra file is needed for them.

## Verifying

`seam-verify bundle <DIR> --issuer <AID>` runs these steps in order and refuses (exit 2) at the first
failure:

1. **Manifest.** `format` is `seam-evidence-bundle.v3`. `issuer.aid` equals the pinned AID. Every
   listed file exists with the listed `sha256` and `bytes`. `events.jsonl` and `anchor.json` are
   listed. `commitment.json` and `binding.json` are both listed or both absent. `disclosed` agrees
   with `files`. Then three v3 rules, in this order. The v8 members of `commitment.json` are well-formed
   (`json_field`). No listed file name starts with `part-` (`bundle_part_file`): a stored part is not in a bundle.
   `withheld` is a list of objects, each with a text `item` (`bundle_withheld`). With a `commitment.json`, `items`
   and `requester` are each listed exactly once when the record has them without `raw`, and otherwise not listed. The
   `reason` is shown, not checked.
2. **Chain.** `seam-verify chain events.jsonl --issuer <AID> --from-anchor anchor.json` passes:
   the anchor is signed by the pinned issuer, every link holds from the anchored head, every chained
   kind carries its chain fields, every `DECISION_SEALED` recomputes under record digest v4 (tags
   10-17), and a covering attestation authenticates the window.
3. **Inclusion.** The window holds exactly one chained `DECISION_SEALED` for `decision_id`, in
   `tenant`, and its `checksum` is `inclusion.record_checksum`. S-3: that checksum links the record's
   seal batch. `inclusion.record_digest`, `leaf_index`, `leaf_count` and `inclusion_path` are the
   event's own `digest` and tags 31-33, and they fold to the batch entry the checksum links
   (`seam-event.v1.md` §Merkle batch link). `record_checksum` is the batch's checksum, shared by every
   member, so the binding below names the decision and that checksum; this step proves the decision is
   in the batch. **History boundary:** `inclusion.chain_index` is the event's chain position (tag 29
   `seq`, else refused) and `inclusion.batch_boundary` its chain's S-3 boundary (`null` = the chain has no
   batch). At or above the boundary the event is a batch member as above; below it (or with `null`) it is
   pre-S-3: `leaf_count` 0, `leaf_index` 0, an empty `inclusion_path`, and `record_checksum = H(prev_checksum
   ‖ record_digest)`. Every chained event of the same chain in `events.jsonl` must be on its side of the
   boundary (`seam-event.v1.md` §Merkle batch link, History boundary).
4. **Commitment.** If `signed_artifact` is present, the TCT verifies against the pinned AID and its
   grant carries this Commitment's digest. Since S-4 the TCT is signed by a seal key the pinned issuer
   certifies: the certificate in its `ext` verifies under the pinned AID, the TCT verifies under the seal
   AID it names, and its `iat` lies in the certificate window. Its `iat` must also equal
   `floor(sealed_at / 1000)` for the **chained** payload's `sealed_at` (step 6 of
   [commitment-digest v6 §Seal key](seam-commitment-digest.v6.md#seal-key)): `iat` is self-asserted, so
   this is what stops a token backdated with a leaked seal key. Its `jti` must also equal the TCT `jti`
   derivation over the **chained** payload's `decision_id` (the record id, not `Commitment.id`, and not the
   manifest's id) and `sealed_at` in ms (never the TCT's `iat`; see
   [authorize.v1, *TCT `jti`*](authorize.v1.md#admission-checks-p8-w3-a1a4-p9-w3-a5)): this is what stops
   a genuine token replayed onto another record (0.127.0 P4, step 7 of
   [commitment-digest v6 §Seal key](seam-commitment-digest.v6.md#seal-key)). Plain AITP verifiers do not
   read the `jti` this way (RFC-AITP-0005 §2.2); an evidence-grade verifier must. The Commitment's
   `supersedes` equals the chained payload's.
5. **Binding.** The signature verifies against the pinned AID. `decision_id`, `tenant` and
   `record_checksum` are the decision link's, and `commitment_digest` is the recomputed digest of
   `commitment.json`.
6. **Disclosures.** `context.json` recomputes the chained `context_digest`. `SHA256(policy.json)` is
   the chained `policy_rules_digest`.

Exit `0` verified, with the decision shown and its contents complete · `1` usage/IO error · `2` verification
failed, or verified without the decision, or verified with contents that are not complete (SPEC §10 of
`contract/sealed-entry-v8/`: an answer that is only yes or no is yes only for verified and `complete`). Only the
first `2` says `FAILED`. A bundle without `commitment.json` (the record erased, epoch-archived or missing) still runs
every step it can, then prints `EVIDENCE BUNDLE INTACT, DECISION NOT SHOWN` with the `withheld` reason for
`commitment`. A bundle whose decision's contents are not complete prints `EVIDENCE BUNDLE CONTENTS NOT SHOWN` and the
state; a v8 decision with items is such a bundle: the exporter never shows them.

A verifier with only the published chain verifier still runs step 2 with the manifest's first
`verify` command. Steps 4 and 5 need only the TCT verification every SDK already ships plus the
binding framing above.

## Versioning

Any change to the file set's meaning, a file's shape, or the binding framing is a new format tag
(`seam-evidence-bundle.v3`) or a new binding domain (`seam.evidence-binding.v2`). Adding a new
optional file with its own `disclosed` item is not a change to an existing file, but a v1 verifier
does not check it. A verifier MUST refuse a `format` it does not know.

## Reference implementations

| Role | Location |
|---|---|
| Export | `crates/seamd/src/evidence.rs` — `Seam::export_evidence_bundle`; CLI `seam-ops export-evidence --bundle` |
| Binding sign / verify | `crates/seam-trust-aitp/src/lib.rs` — `ErasureSigner::sign_evidence_binding`, `verify_evidence_binding_by_aid`, `commitment_digest` |
| Verifier (internal oracle) | `crates/seam-verify/src/bundle.rs` — `seam-verify bundle` |
| Tests | `crates/seam-verify/tests/bundle.rs`, `crates/seamd/tests/evidence_bundle.rs` |
