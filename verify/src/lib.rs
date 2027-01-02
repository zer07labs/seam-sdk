//! `seam-verify` — check Seam's claims **without trusting Seam**.
//!
//! Seam says: *"don't trust us — verify it yourself."* This crate is what makes that sentence mean
//! something. It links **nothing of Seam's** — see `Cargo.toml`, where the dependency list is the
//! argument, and `.github/workflows/ci.yml`, where `cargo tree -e normal` turns that argument into a
//! gate rather than a comment. It is written from the published specs, takes bytes and a public key,
//! and answers yes or no. That includes the spec clause (b′) entry preimages, domain table and
//! classification map, which the spec has carried since seam-runtime#1699 (before
//! that they were transcribed from the runtime); they are also checked against vectors the runtime's own
//! code produced.
//!
//! # Why there is a library and not only a binary
//!
//! An auditor who wants verification **inside their own pipeline** should not have to shell out to a
//! CLI and parse `--json`. Shelling out makes the verification result a string to be re-parsed, and a
//! parse step between the answer and the decision is somewhere a wrong answer can be introduced. So
//! the logic lives here and `main.rs` is a shell over it — the CLI and an embedding caller run
//! **exactly the same code**.
//!
//! # What this crate verifies, and what it does not
//!
//! Verified:
//!
//! * the **`seam-event.v1` hash chain** — internal consistency of a stream, from the stream alone
//!   ([`chain`]), with each payload bound to its kind ([`check_kind_payload`], D-041): another kind's
//!   payload, a known kind without its own, or an advisory event carrying chain fields is refused;
//! * **authenticity** — every `CHAIN_HEAD_ATTESTATION` verifies against a pinned issuer key and sits
//!   at the head it attests, and every `DECISION_SEALED` digest is recomputed from its payload
//!   under record digest v4 ([`verify_authenticity`]). A record missing a mandatory column (tags
//!   10-12, 14-17) is refused as a **strip**, reported distinctly from a digest mismatch; any
//!   `schema_version` other than 4 is refused as cannot-verify, never skipped. Every other chained
//!   entry (`AUDIT_ENTRY`, `CHAIN_HEAD_ATTESTATION`, `ERASURE_CERTIFICATE`) is recomputed from its own
//!   fields too (spec (b′)), with its envelope classification bound to its action or kind, and a
//!   mismatch refused as `ENTRY REWRITE`. One this build has no preimage for (an unknown action,
//!   `fact_appended`, an unknown kind) is **uncovered and REFUSED**: no entry point returns `Ok` over
//!   it unless the caller opts in with [`AuthOptions::allow_uncovered`]
//!   ([`verify_authenticity_anchored_with`], [`verify_authenticity_by_tenant_with`]), and an `Ok`
//!   reached that way, with a non-empty [`IssuerReport::uncovered`], is a diagnostic report, **not an
//!   authentication**. [`verify_bundle`] never opts in;
//! * **GDPR erasure certificates**, from the issuer AID alone ([`erasure_certificate`]).
//! * **Truncation — conditionally, when the caller supplies a later anchor** ([`check_not_truncated`],
//!   seam-sdk#140). A stream cut at the tail is internally consistent and verifies green **on its
//!   own** — that is a property of hashing, not a gap this crate can close by itself. What closes it
//!   is `seam-runtime`'s `GET /v1/anchors` feed (seam-runtime#422, live since 2026-08-26): fetch the
//!   latest anchor out of band (this crate makes no network call of its own), validate it with
//!   [`verify_anchor`], and check it against the verified [`ChainReport`]. That check also pins the
//!   HEAD at the overlapping position, not only the length — a cut-and-spliced tail can be made as
//!   long as the real one, so length alone is not the whole claim. A caller who does not supply one
//!   is in exactly the position this crate was always in: it can prove the chain it was **given** is
//!   consistent, and nothing more.
//! * **Evidence bundles** (`seam-evidence-bundle.v3`, seam-sdk#225) — a decision-scoped directory an
//!   operator hands an adverse party, verified from its files and the pinned issuer AID alone
//!   ([`verify_bundle`]): the manifest's hashes, the anchored window (the same calls as
//!   `chain --from-anchor`), the decision's inclusion, the Commitment's TCT, the issuer's
//!   signed binding of that Commitment to the chain link, and the disclosed context and policy.
//! * **The commitment digest** (`seam-commitment-digest:v5` to `v8`, the version the signed statement selects, with `seam-explanation-digest:v2`) and
//!   the self-issued TCT that carries it ([`commitment`]) — implemented for the bundle's step 4, and
//!   pinned by the spec's worked examples and the shared `conformance/` vectors.
//! * **The voters** (seam-runtime#1687, [`voter`]): every sealed vote, ballot and objection's
//!   `seam-voter-pop-v1` record re-checked offline, all from this decision's session, addressed to the
//!   pinned issuer. A key is Ed25519 or P-256, and counts for one participant, in one spelling: distinct
//!   keys, not distinct parties.
//! * **Record format v7** (Stage B F1, seamd-v0.162.0; [`record_v7`], [`stage_b`]) — readers only: the
//!   runtime at 0.162.0 still writes v6, and no seal path writes v7 before Stage B F3. The v7 body
//!   (format and dictionary bytes, the TCT rebuilt from its stored header and the seal-key certificate it
//!   references, the v6 trailers and a Gate body v2), `seam-commitment-digest:v7` recomputed with the
//!   chain's env, the Stage B identifiers (UUIDv7 session ids, decision id v2, the reserved flow ids, the
//!   chain key and placement), the entry envelope v1 and its `seam-entry:v1` digest, and the Record /
//!   Control entry payloads v1. [`stage_b::verify_record_entry_v7`] verifies one exported record from the
//!   issuer AID alone: its TCT under the env of the header's decision-id placement, and the header's
//!   decision id bound to the TCT's `jti`. Not checked there: the entry's inclusion under its chain head
//!   (so `admitted_at_ms` is unauthenticated) and anything inside a Gate block. Since 0.19.0 the Gate
//!   body may also be v3 ([`gate_v3`]), which names a seal kind and a unit reference.
//! * **One sealed record** ([`proof`], the `commitment` subcommand, 0.19.0): seamd's REST proof
//!   (`GET /v1/decisions/{id}/proof`, bound by the decision id its TCT names) or a single-record
//!   export, verified from the issuer AID alone: TCT, digest, voters and option selection, and a
//!   person's decision (Gate seal kind 6) by the runtime's route rule ([`person`]), its
//!   `person-decision.v1` record re-checked offline (Ed25519 or P-256).
//! * **One decision file** ([`decision_file`], the `decision` subcommand): the archive's signed statement and
//!   the path from the entry to it, the record opened under its own key, then all of the above, and its
//!   attachments when they are given. Its time stamp ([`tsa`], RFC 3161) when the roots of the time stamp authority are
//!   given, without revocation.
//!
//! **Not** verified, and stated here so no caller infers otherwise:
//!
//! * **A Gate block's payload.** Only a v3 body's seal kind and unit reference are read; the rest is
//!   bound by the digest and reported as not inspected.
//!
//! # Example — verify the shipped reference vector through the library
//!
//! This is the acceptance test for the library surface, and it is a doctest on purpose: it runs on
//! every `cargo test`, and it exercises the **library API** rather than shelling out to the binary,
//! so it proves the embeddable path works rather than the CLI path.
//!
//! `fixtures/erasure_certificate_vector.json` is a real signature from the real signer, shipped so
//! this tool can be checked against something nobody has to take on faith — including by you, right
//! now.
//!
//! ```
//! use seam_verify::{erasure_certificate, wire::Cert};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let raw = std::fs::read_to_string("fixtures/erasure_certificate_vector.json")?;
//! let vector: serde_json::Value = serde_json::from_str(&raw)?;
//! let issuer = vector["issuer_aid"].as_str().expect("the vector carries an issuer AID");
//!
//! // The same parse the CLI uses — accepts an event line, a bare certificate, or a
//! // `{"cert": …}` wrapper, so an embedder handles every shape the CLI does.
//! let cert = Cert::parse_document(&raw)?;
//!
//! // Verified from the issuer AID alone — no Seam credential, no network call.
//! erasure_certificate(issuer, &cert).expect("the published vector must verify");
//!
//! // And it is genuinely checking the signature: a different issuer must NOT verify.
//! let other = "aid:pubkey:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
//! assert!(erasure_certificate(other, &cert).is_err(), "a wrong issuer must fail closed");
//! # Ok(())
//! # }
//! ```
#![forbid(unsafe_code)]

pub mod allocation;
pub mod bundle;
pub mod chain_key;
pub mod commitment;
pub mod decision_file;
mod entry;
pub mod evidence;
pub mod gate;
pub mod gate_answer;
pub mod gate_answer_v4;
pub mod gate_v3;
pub mod gate_v4;
pub mod manifest;
pub mod merkle;
pub mod parts;
pub mod person;
pub mod proof;
mod record_body;
pub mod record_v7;
pub mod record_v8;
pub mod selection;
pub mod stage_b;
pub mod stamp;
pub mod took_part;
pub mod tsa;
pub mod verify;
pub mod voter;
pub mod wire;

// Re-exported at the crate root so an embedding caller writes `seam_verify::chain(..)` rather than
// reaching through the module path. These are the verification surface; everything else in
// `verify` is a helper they compose.
pub use bundle::{verify_bundle, BundleError, BundleReport};
pub use verify::{
    chain, chain_anchored, chain_by_tenant, check_kind_payload, check_locator, check_not_truncated,
    erasure_certificate, link, refuse_old_chain_signing, verify_anchor, verify_authenticity,
    verify_authenticity_anchored, verify_authenticity_anchored_with, verify_authenticity_by_tenant,
    verify_authenticity_by_tenant_with, AuthOptions, ChainReport, IssuerReport, TenantChain,
    Uncovered, UNCOVERED_ENTRY,
};
