//! `seam-verify bundle` against **real** `seam-evidence-bundle.v3` directories.
//!
//! **Moved to `seam-evidence-bundle.v2` for S-3 (seam-runtime#2039 @ `64ec782c4`, Merkle batch sealing with a
//! per-chain history boundary): only each `manifest.json` changed.** These exports' chains predate S-3, so
//! every link is pre-S-3 (`leaf_count` 0) and their chains have no boundary. The runtime's v2 exporter
//! (`crates/seamd/src/evidence.rs`) writes, after `record_checksum`, the decision link's own `record_digest`,
//! `leaf_index` 0, `leaf_count` 0, `inclusion_path` `[]`, its tenant-chain position `chain_index`
//! (`anchor_attested_len` + its index among the window's links) and `batch_boundary` `null`; the format tag
//! became `seam-evidence-bundle.v2`. That is exactly the edit made here, mechanically, to each manifest. A
//! fresh export is still not an option (see `tests/bundle_seal_key.rs`: the runtime mints commitment v6),
//! and the manifest is an unsigned index, so the edit forges nothing: step 3 checks every new field against
//! the chained link. Batched windows are exercised end to end by the runtime's own `seamd` evidence-bundle
//! tests run against this verifier (`SEAM_SDK_DIR`).
//!
//! **`v3` (digest v8) changed only the tag** for a bundle like these, whose records are older than v8, so
//! each `manifest.json` got the new tag and nothing else.
//!
//! **`shredded/` is a fresh export** from seam-runtime#2039 @ `eba2f32f8` (0.123.0 merged in), not an edit:
//! issuer seed 7×32, the same `d0`/anchor/`d1`/`d2`/attestation history as the other fixtures, `d1`'s
//! DEK destroyed, exported with `disclose_context`. Its chain is S-3 batched (`leaf_count` 1, boundary 0),
//! so it is the fixture that walks real batch links through `bundle`. It is the only one that can be
//! re-exported: the other four carry a Commitment, and the runtime now mints `seam-commitment-digest:v6`
//! TCTs, which this verifier's bundle reader does not read yet (v5 only: `src/bundle.rs` `parse_commitment`,
//! `commitment::commitment_digest`, `commitment::verify_tct_sealed_at`). Each
//! fails a fresh export at step 4 and passes steps 1-3, so they stay the mechanical v2 edits above until
//! that reader lands.
//!
//! **Re-exported for #1711 (commitment digest v5, the seam-sdk 0.88.0 train): every directory below was
//! rewritten by the runtime's own exporter at seam-runtime@c2817d8d (PR #1727, branch
//! `feat/1711-commitment-v5-p1`, stacked on #1713, not yet on main), the same way as the #1687 export
//! described next (same patch, same five tests).** `seam-commitment-digest:v5`: every commitment.json carries
//! `governing_doc_sha256` (the in-process runtime admits through its governing gate, so every export is
//! governed; there is no ungoverned bundle fixture, and the ungoverned v5 framing is pinned by
//! `tests/commitment_vectors.rs` instead).
//!
//! **Re-exported for #1687 (seam-sdk 0.87.0 pre-releases): every directory below was rewritten by the
//! runtime's own exporter at seam-runtime@8f4e30ee (PR #1713, branch `feat/1687-verified-voters`, not yet
//! on main):** `seam-commitment-digest:v4` / `seam-explanation-digest:v2`, and every vote carries its
//! sealed `seam-voter-pop-v1` record. Captured from a `git archive` copy of that head, never committed
//! anywhere, whose `crates/seam-verify/tests/bundle.rs` was patched only to print each export directory
//! instead of removing it, plus two added export calls: `full/` is `fixture()` exported with
//! `disclose_context` AND `disclose_policy` (so it is now a genuine runtime export, no manifest edit; its
//! `policy.json` is byte-identical to the previous fixture's), and `other-issuer/` is the same history
//! under `Seam::new([9u8; 32])` with both disclosures. `minimal/`, `shredded/` and `allocated/` are the
//! temp directories of `context_is_opt_in_and_its_absence_is_declared`,
//! `a_shredded_record_withholds_the_commitment_with_the_reason` and `an_allocated_record_bundle_verifies`.
//! The history notes that follow describe the earlier exports and are kept for provenance.
//!
//! `fixtures/evidence-bundle/` was written by the runtime's own exporter at seam-runtime@a853f89
//! (branch `aitp-0.17.0`: record digest v4 whose `context_digest` is
//! `seam.audit.context-provenance.v4`, `seam-commitment-digest:v3` under a self-attestation TCT whose
//! `ver` is `aitp/0.3`). The exports before it are refused by this verifier: seam-runtime@1ac5de5
//! (the seam-sdk#265 contract freeze) signed its TCTs `aitp/0.2`, which AITP 0.17.0 cut over from
//! with no dual-accept; @e4c01ad is context-provenance.v3; @460d163 has v3 records and a v2
//! commitment digest.
//!
//! * `full/`, `minimal/`, `shredded/` — captured from the temp directories of the runtime's own
//!   `seam-verify-internal --test bundle` (`crates/seam-verify/tests/bundle.rs`; issuer seed 7×32; target `d1` between `d0` and `d2`, an anchor
//!   before it and a covering attestation after). That test discloses the context but never the
//!   policy, so `full/` is its genuine (context-disclosed) export plus `policy.json`, with the
//!   manifest edited to the `--disclose context,policy` shape: the policy file listed with its
//!   SHA-256 and size, `policy` moved from `withheld` to `disclosed`. The manifest carries no
//!   signature, so that edit forges nothing. `policy.json` is not invented. It is the previous
//!   fixture's bytes with `schema_version` 1 → 3, and its SHA-256 is exactly the `policy_rules_digest`
//!   chained in the target's `DECISION_SEALED` record (5d6801ad…05ec), so the chain itself proves
//!   these are the runtime's bytes. `minimal/` is the no-context export; `shredded/` has the target's
//!   key destroyed before export, so its commitment and binding are withheld.
//! * `other-issuer/` — a real foreign-issuer export: the runtime's own export path
//!   (`Seam::export_evidence_bundle` → `write_to_dir`) run in-process at the same pin over the same
//!   `fixture()` history, under `Seam::new([9u8; 32])` with `disclose_context` and `disclose_policy`.
//!   Its governing document carries the policy, so policy is disclosed; only participation is
//!   withheld. The tests use it only for its foreign signatures (manifest pin, anchor, binding).
//!
//! * `allocated/` — Branchpoint BP-8 AC6: a record whose encrypted commitment carries the `0x02`
//!   Allocation trailer, exported by seam-runtime@3645c10f2 (seamd-v0.76.0) from the temp directory
//!   of its own `crates/seam-verify/tests/bundle.rs::an_allocated_record_bundle_verifies`. That test
//!   reseals a record through the test-only `seamd::testing::reseal_with_allocation` (a fresh DEK,
//!   new id `d3-allocated-000000000`) and exports it with the same issuer seed 7×32. The one
//!   export-only patch, made in a `git archive` copy and never committed anywhere: the test's two
//!   trailing `remove_dir_all` calls were replaced with one printed path, so the exported directory
//!   survived to be copied. The runtime test seals `bucket_version: 1` where the BP-8 spec says 2;
//!   `verify/` never opens the commitment plaintext, so that is invisible here. That the trailer is
//!   really inside the sealed ciphertext is proved on the runtime side, not here: the same runtime
//!   test opens the record and asserts the allocation round-trips before exporting. Here the bundle
//!   carries no ciphertext at all, only its chained `ciphertext_digest` (a record-digest input). That
//!   digest differs from `full/`'s target, which proves this is not a relabelled copy, though the
//!   fresh DEK alone would also change it. `commitment_digest` (and `commitment.json`) are the same,
//!   because the trailer is not a `seam-commitment-digest:v3` input. This verifier never decrypts, so
//!   an allocated record must verify exactly like any other, which is all AC6 claims.
//!
//! Every directory also verifies under the runtime's internal oracle (`seam-verify-internal`'s
//! `seam-verify bundle`) at the commit that exported it (a853f89, or 3645c10f2 for `allocated/`), so
//! a disagreement here is a disagreement between two verifiers.
//!
//! No byte here is hand-invented. Every negative starts from one of those directories and makes ONE
//! edit; where the edit is to a member, the manifest is re-hashed so the refusal under test is the
//! content check and not the manifest hash.

mod support;

use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

const VERIFIED: i32 = 0;
const USAGE: i32 = 1;
const FAILED: i32 = 2;
const NOT_AN_ANSWER: i32 = 3;

/// Issuer seed 7×32 — the AID `fixtures/evidence-bundle/{allocated,full,minimal,shredded}` were exported under.
const ISSUER: &str = "aid:pubkey:6kpsY-KcUgq-9VB7Ey7F-ZVHdq6-vnuSQh7qaRRG0iw";
/// Issuer seed 9×32 — `other-issuer/`.
const OTHER: &str = "aid:pubkey:_RckOFqgx1tk-3jNYC-h2ZH96_drE8WO1wLqyDXp9hg";

/// The exported decision, and `d2`, the decision sealed after it inside the same window.
const D1: &str = "dec:design-partner:d1-0000000000000000000";
const D2: &str = "dec:design-partner:d2-0000000000000000000";
/// `d0` under the same id pattern. It is sealed before the anchor, so no window line carries it.
const D0: &str = "dec:design-partner:d0-0000000000000000000";

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/evidence-bundle")
        .join(name)
}

fn run(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_seam-verify"))
        .args(args)
        .output()
        .expect("run seam-verify");
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.code().unwrap_or(-1), s)
}

fn verify(dir: &Path, aid: &str) -> (i32, String) {
    run(&["bundle", dir.to_str().unwrap(), "--issuer", aid])
}

/// A private copy of a fixture to edit.
fn copy(from: &str, tag: &str) -> PathBuf {
    let to = std::env::temp_dir().join(format!("seam-sdk-bundle-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&to);
    std::fs::create_dir_all(&to).unwrap();
    for e in std::fs::read_dir(fixture(from)).unwrap() {
        let e = e.unwrap();
        std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
    }
    to
}

fn read_json(path: &Path) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn edit_manifest(dir: &Path, edit: impl FnOnce(&mut serde_json::Value)) {
    let p = dir.join("manifest.json");
    let mut m = read_json(&p);
    edit(&mut m);
    std::fs::write(&p, serde_json::to_vec_pretty(&m).unwrap()).unwrap();
}

/// Replace a member's bytes, then re-hash it in the manifest.
fn replace_and_rehash(dir: &Path, file: &str, bytes: Vec<u8>) {
    std::fs::write(dir.join(file), &bytes).unwrap();
    let hex: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    edit_manifest(dir, |m| {
        m["files"][file]["sha256"] = hex.into();
        m["files"][file]["bytes"] = bytes.len().into();
    });
}

fn edit_and_rehash(dir: &Path, file: &str, edit: impl FnOnce(&mut serde_json::Value)) {
    let mut v = read_json(&dir.join(file));
    edit(&mut v);
    replace_and_rehash(dir, file, serde_json::to_vec_pretty(&v).unwrap());
}

// ── genuine bundles ───────────────────────────────────────────────────────────────────────────

#[test]
fn a_full_runtime_bundle_verifies_every_step() {
    let (code, out) = verify(&fixture("full"), ISSUER);
    assert_eq!(code, VERIFIED, "{out}");
    for want in [
        "EVIDENCE BUNDLE VERIFIED (seam-evidence-bundle.v3)",
        &format!("decision  : {D1}"),
        "window authenticated from the issuer-signed anchor (base_len 2)",
        "is a chained link of tenant 'design-partner'",
        "TCT verifies against the pinned issuer",
        "signed binding ties this Commitment",
        "context.json recomputes the chained context_digest",
        ": stated by the caller\n",
        "SHA-256(policy.json) is the chained policy_rules_digest",
        "withheld: participation",
    ] {
        assert!(out.contains(want), "missing '{want}' in\n{out}");
    }
}

#[test]
fn json_output_reports_the_verdict_and_the_withheld_items() {
    let (code, out) = run(&[
        "bundle",
        fixture("minimal").to_str().unwrap(),
        "--issuer",
        ISSUER,
        "--json",
    ]);
    assert_eq!(code, VERIFIED, "{out}");
    let v: serde_json::Value = serde_json::from_str(out.lines().next().unwrap()).unwrap();
    assert_eq!(v["verified"], true);
    assert_eq!(v["decision_id"], D1);
    assert_eq!(v["tct"], "verified");
    // #1687: the fixture's two votes each carry a voter record that re-verifies offline.
    assert_eq!(v["voters_verified"], 2);
    assert_eq!(
        v["stated_by"],
        serde_json::json!(["caller", "caller", null, null])
    );
    // No `selection` block: "not a selection decision", reported as null, never as passed.
    assert_eq!(v["selection"], serde_json::Value::Null);
    assert_eq!(v["base_len"], 2);
    let withheld: Vec<&str> = v["withheld"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["item"].as_str().unwrap())
        .collect();
    assert_eq!(withheld, ["context", "policy", "participation"]);
}

#[test]
fn disclosures_are_optional_and_their_absence_is_reported() {
    let (code, out) = verify(&fixture("minimal"), ISSUER);
    assert_eq!(code, VERIFIED, "{out}");
    assert!(out.contains("withheld: context (not disclosed"), "{out}");
    assert!(
        !out.contains("recomputes the chained context_digest"),
        "{out}"
    );
}

/// Audit 188 F6: the link of an erased record verifies, but there is nothing to answer with. v8 SPEC §10:
/// "erased" is not "verified", and a yes/no reader says yes only when verified AND complete, so the
/// bundle reports `erased`, says NOT AN ANSWER and exits 3, never 0.
#[test]
fn a_shredded_record_verifies_its_link_and_says_why_the_commitment_is_missing() {
    let (code, out) = verify(&fixture("shredded"), ISSUER);
    assert_eq!(code, NOT_AN_ANSWER, "{out}");
    assert!(out.starts_with("NOT AN ANSWER: erased"), "{out}");
    assert!(!out.contains("VERIFIED"), "{out}");
    assert!(
        out.contains("withheld: commitment (the record is erased"),
        "{out}"
    );
    assert!(!out.contains("TCT"), "{out}");

    let (code, out) = run(&[
        "bundle",
        fixture("shredded").to_str().unwrap(),
        "--issuer",
        ISSUER,
        "--json",
    ]);
    assert_eq!(code, NOT_AN_ANSWER, "{out}");
    let v: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(v["content_state"], "erased", "{out}");
    assert_eq!(v["answer"], false, "{out}");
    assert_eq!(v["verified"], false, "{out}");

    let r = seam_verify::verify_bundle(&fixture("shredded"), ISSUER, 1_800_000_000).unwrap();
    assert_eq!(
        r.content_state,
        Some(seam_verify::record_v8::ContentState::Erased)
    );
    assert!(!r.answer);
}

/// Audit 188 F6: exit 0 means verified AND complete, so a bundle that does not carry the decision for any
/// other reason is no answer either (exit 3), and the headline says why.
#[test]
fn a_bundle_without_its_commitment_for_any_other_reason_is_not_an_answer() {
    let d = copy("shredded", "commitment-not-disclosed");
    edit_manifest(&d, |m| {
        for w in m["withheld"].as_array_mut().unwrap() {
            if w["item"] == "commitment" || w["item"] == "binding" {
                w["reason"] = "not disclosed by the exporter".into();
            }
        }
    });
    let (code, out) = verify(&d, ISSUER);
    assert_eq!(code, NOT_AN_ANSWER, "{out}");
    assert!(out.starts_with("NOT AN ANSWER"), "{out}");
    assert!(out.contains("not disclosed by the exporter"), "{out}");
    let r = seam_verify::verify_bundle(&d, ISSUER, 1_800_000_000).unwrap();
    assert_eq!(r.content_state, None);
    assert!(!r.answer);
}

#[test]
fn the_library_and_the_cli_agree() {
    let r = seam_verify::verify_bundle(&fixture("full"), ISSUER, 1_800_000_000).unwrap();
    assert_eq!(r.decision_id, D1);
    assert_eq!(r.tenant, "design-partner");
    assert_eq!(r.anchor_len, 2);
    assert_eq!(r.tct_verified, Some(true));
    assert!(r.covering >= 1);
}

// ── the pin ───────────────────────────────────────────────────────────────────────────────────

#[test]
fn a_genuine_bundle_from_an_issuer_you_did_not_pin_is_refused() {
    // Itself genuine: it verifies against its own issuer.
    assert_eq!(verify(&fixture("other-issuer"), OTHER).0, VERIFIED);
    let (code, out) = verify(&fixture("other-issuer"), ISSUER);
    assert_eq!(code, FAILED, "{out}");
    assert!(out.contains("you pinned"), "{out}");
    // And the right bundle against the wrong pin.
    let (code, out) = verify(&fixture("full"), OTHER);
    assert_eq!(code, FAILED, "{out}");
    assert!(out.contains("you pinned"), "{out}");
}

#[test]
fn relabelling_a_foreign_bundle_as_the_pinned_issuer_is_refused() {
    // The manifest is unsigned, so a forger can name any issuer. The anchor, attestations, TCT and
    // binding are signed by the key they were signed by, and that is what gets checked.
    let d = copy("other-issuer", "relabel");
    edit_manifest(&d, |m| {
        m["issuer"]["aid"] = ISSUER.into();
        m["issuer"]["ed25519_public_key"] =
            "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c".into();
    });
    let (code, out) = verify(&d, ISSUER);
    assert_eq!(code, FAILED, "{out}");
    assert!(out.contains("step 2: ANCHOR REJECTED"), "{out}");
    let _ = std::fs::remove_dir_all(&d);
}

// ── one edit each ─────────────────────────────────────────────────────────────────────────────

type Edit = Box<dyn Fn(&Path)>;

fn assert_refused(base: &str, cases: Vec<(&str, Edit, &str)>) {
    for (name, edit, expect) in cases {
        let d = copy(base, &name.replace(' ', "-"));
        edit(&d);
        let (code, out) = verify(&d, ISSUER);
        assert_eq!(code, FAILED, "{name}: must be refused (exit 2)\n{out}");
        assert!(
            out.contains("EVIDENCE BUNDLE FAILED VERIFICATION"),
            "{name}\n{out}"
        );
        assert!(
            out.contains(expect),
            "{name}: expected '{expect}' in\n{out}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[test]
fn step_1_manifest_tampers_are_refused() {
    assert_refused(
        "full",
        vec![
            (
                "member byte appended",
                Box::new(|d: &Path| {
                    let p = d.join("anchor.json");
                    let mut b = std::fs::read(&p).unwrap();
                    b.push(b' ');
                    std::fs::write(&p, b).unwrap();
                }),
                "anchor.json: sha256",
            ),
            (
                "listed member missing",
                Box::new(|d: &Path| std::fs::remove_file(d.join("binding.json")).unwrap()),
                "binding.json: the manifest lists it, but it cannot be read",
            ),
            (
                "size lies",
                Box::new(|d: &Path| {
                    edit_manifest(d, |m| m["files"]["policy.json"]["bytes"] = 1.into())
                }),
                "policy.json: size",
            ),
            (
                "unknown format",
                Box::new(|d: &Path| {
                    edit_manifest(d, |m| m["format"] = "seam-evidence-bundle.v4".into())
                }),
                "a verifier refuses a format it does not know",
            ),
            (
                "binding unlisted",
                Box::new(|d: &Path| {
                    edit_manifest(d, |m| {
                        m["files"].as_object_mut().unwrap().remove("binding.json");
                    })
                }),
                "must come as a pair",
            ),
            (
                "events unlisted",
                Box::new(|d: &Path| {
                    edit_manifest(d, |m| {
                        m["files"].as_object_mut().unwrap().remove("events.jsonl");
                    })
                }),
                "required file 'events.jsonl' is not listed",
            ),
            (
                "disclosed disagrees",
                Box::new(|d: &Path| {
                    edit_manifest(d, |m| {
                        m["disclosed"]
                            .as_array_mut()
                            .unwrap()
                            .retain(|x| x != "context");
                    })
                }),
                "'disclosed' and 'files' disagree about context",
            ),
            (
                "path escape",
                Box::new(|d: &Path| {
                    edit_manifest(d, |m| {
                        m["files"]["../manifest.json"] =
                            serde_json::json!({"sha256": "", "bytes": 0});
                    })
                }),
                "is not a plain member name",
            ),
            (
                "public key copy lies",
                Box::new(|d: &Path| {
                    edit_manifest(d, |m| {
                        m["issuer"]["ed25519_public_key"] = "00".repeat(32).into()
                    })
                }),
                "issuer.ed25519_public_key is not the pinned AID's key",
            ),
        ],
    );
}

#[test]
fn step_2_wrong_anchor_and_broken_window_are_refused() {
    assert_refused(
        "full",
        vec![
            (
                // A genuine issuer-signed attestation from the same chain, but not the window's start:
                // the covering attestation carried inside events.jsonl itself.
                "anchor is the cover",
                Box::new(|d: &Path| {
                    let events = std::fs::read_to_string(d.join("events.jsonl")).unwrap();
                    let cover = events
                        .lines()
                        .rfind(|l| l.contains("chain_head_attestation"))
                        .unwrap()
                        .as_bytes()
                        .to_vec();
                    replace_and_rehash(d, "anchor.json", cover);
                }),
                "step 2:",
            ),
            (
                // A genuine anchor signed by a key you did not pin.
                "anchor from another issuer",
                Box::new(|d: &Path| {
                    let foreign =
                        std::fs::read(fixture("other-issuer").join("anchor.json")).unwrap();
                    replace_and_rehash(d, "anchor.json", foreign);
                }),
                "step 2: ANCHOR REJECTED",
            ),
            (
                "anchor_attested_len lies",
                Box::new(|d: &Path| {
                    edit_manifest(d, |m| m["inclusion"]["anchor_attested_len"] = 1.into())
                }),
                "inclusion.anchor_attested_len is not anchor.json's attested_len",
            ),
            (
                "decision dropped from the window",
                Box::new(|d: &Path| {
                    let events = std::fs::read_to_string(d.join("events.jsonl")).unwrap();
                    let kept: String = events
                        .lines()
                        .filter(|l| !l.contains(&format!("\"decision_id\":\"{D1}\"")))
                        .map(|l| format!("{l}\n"))
                        .collect();
                    assert_ne!(kept, events, "the edit must drop a line");
                    replace_and_rehash(d, "events.jsonl", kept.into_bytes());
                }),
                "step 2:",
            ),
        ],
    );
}

// ── payload binds to kind (code-health A4) ────────────────────────────────────────────────────────

/// The kind/payload binding reaches `bundle` through `chain_anchored`, with no bundle-side code: a
/// chained `chain_anchor` inside the window is refused at step 2. The window's `d2` seal is relabelled
/// into a well-formed `chain_anchor` audit entry (its own payload, no foreign one) that keeps its
/// `digest`/`checksum` — so the link still hashes, and only rule 3 of the binding can refuse it (spec
/// §Ordering & integrity: "a known advisory kind (or the chain anchor) that carries
/// `digest`/`checksum` is refused, not linked").
#[test]
fn step_2_a_chained_chain_anchor_in_the_window_is_refused() {
    assert_refused(
        "full",
        vec![(
            "chained chain_anchor",
            Box::new(|d: &Path| {
                let events = std::fs::read_to_string(d.join("events.jsonl")).unwrap();
                let mut hit = false;
                let edited: String = events
                    .lines()
                    .map(|l| {
                        let mut e: serde_json::Value = serde_json::from_str(l).unwrap();
                        if e["payload"]["decision_id"] == D2 {
                            let o = e.as_object_mut().unwrap();
                            o.remove("payload");
                            o.insert("kind".into(), "AUDIT_ENTRY".into());
                            o.insert(
                                "audit_entry".into(),
                                serde_json::json!({
                                    "action": "chain_anchor",
                                    "subject": "audit-chain",
                                    "reason": "len=5",
                                }),
                            );
                            hit = true;
                        }
                        format!("{}\n", serde_json::to_string(&e).unwrap())
                    })
                    .collect();
                assert!(hit, "the edit must relabel the d2 seal");
                replace_and_rehash(d, "events.jsonl", edited.into_bytes());
            }),
            "ADVISORY EVENT WITH CHAIN FIELDS",
        )],
    );
}

/// The `full` bundle with its window's `d2` seal relabelled into an `AUDIT_ENTRY` whose action this
/// build has no domain for. It keeps its `digest`/`checksum`, so the link still hashes: only the (b′)
/// uncovered refusal can object.
fn uncovered_d2(d: &Path) {
    let events = std::fs::read_to_string(d.join("events.jsonl")).unwrap();
    let mut hit = false;
    let edited: String = events
        .lines()
        .map(|l| {
            let mut e: serde_json::Value = serde_json::from_str(l).unwrap();
            if e["payload"]["decision_id"] == D2 {
                let o = e.as_object_mut().unwrap();
                o.remove("payload");
                o.insert("kind".into(), "AUDIT_ENTRY".into());
                o.insert(
                    "audit_entry".into(),
                    serde_json::json!({"action": "party_registered_v2", "subject": "s"}),
                );
                hit = true;
            }
            format!("{}\n", serde_json::to_string(&e).unwrap())
        })
        .collect();
    assert!(hit, "the edit must relabel the d2 seal");
    replace_and_rehash(d, "events.jsonl", edited.into_bytes());
}

/// An uncovered chained entry in the window is refused at step 2 (spec `:293`), through the library's
/// strict default: `bundle` has no diagnostic mode, so no output of it, human, `--json` or the library
/// report, can be green over it.
#[test]
fn step_2_an_uncovered_entry_in_the_window_is_refused() {
    assert_refused(
        "full",
        vec![(
            "uncovered entry",
            Box::new(uncovered_d2),
            "step 2: UNCOVERED ENTRY",
        )],
    );

    let d = copy("full", "uncovered-json");
    uncovered_d2(&d);
    let (code, out) = run(&["bundle", d.to_str().unwrap(), "--issuer", ISSUER, "--json"]);
    assert_eq!(code, FAILED, "{out}");
    let v: serde_json::Value = serde_json::from_str(out.lines().next().unwrap()).unwrap();
    assert_eq!(v["verified"], false, "{out}");
    assert!(
        v["error"].as_str().unwrap().contains("cannot recompute"),
        "{out}"
    );

    match seam_verify::verify_bundle(&d, ISSUER, 1_700_000_000) {
        Err(seam_verify::BundleError::Failed { step, message }) => {
            assert_eq!(step, 2, "{message}");
            assert!(message.contains("cannot recompute"), "{message}");
        }
        Err(other) => panic!("expected a step-2 failure, got {other:?}"),
        Ok(_) => panic!("the library must not return a bundle report over an uncovered entry"),
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// `--allow-uncovered` is chain-only: `bundle` rejects it through `usage()` (exit 1, nothing on
/// stdout, even under `--json`).
#[test]
fn bundle_rejects_allow_uncovered() {
    let full = fixture("full");
    for extra in [&[][..], &["--json"][..]] {
        let mut args = vec![
            "bundle",
            full.to_str().unwrap(),
            "--issuer",
            ISSUER,
            "--allow-uncovered",
        ];
        args.extend_from_slice(extra);
        let out = Command::new(env!("CARGO_BIN_EXE_seam-verify"))
            .args(&args)
            .output()
            .expect("run seam-verify");
        assert_eq!(out.status.code(), Some(USAGE), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("--allow-uncovered is a chain-only flag"),
            "{err}"
        );
    }
}

/// The string field `name` of `decision`'s `DECISION_SEALED` payload in fixture `dir`.
fn sealed_field(dir: &str, decision: &str, name: &str) -> String {
    std::fs::read_to_string(fixture(dir).join("events.jsonl"))
        .expect("read events.jsonl")
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).expect("event json"))
        .find(|e| e["kind"] == "DECISION_SEALED" && e["decision_id"] == decision)
        .unwrap_or_else(|| panic!("{dir}: no DECISION_SEALED for {decision}"))["payload"][name]
        .as_str()
        .unwrap_or_else(|| panic!("{dir}: {decision} has no string {name}"))
        .to_owned()
}

/// Branchpoint BP-8 AC6: a record sealed with the `0x02` Allocation trailer verifies, through every
/// step, with nothing in this verifier aware of the trailer.
#[test]
fn allocated_record_bundle_verifies() {
    const D3: &str = "dec:design-partner:d3-allocated-000000000";
    let (code, out) = verify(&fixture("allocated"), ISSUER);
    assert_eq!(code, VERIFIED, "{out}");
    for want in [
        "EVIDENCE BUNDLE VERIFIED (seam-evidence-bundle.v3)",
        &format!("decision  : {D3}"),
        "TCT verifies against the pinned issuer",
        "signed binding ties this Commitment",
    ] {
        assert!(out.contains(want), "missing '{want}' in\n{out}");
    }
    // Not a relabelled copy of `full/`: a distinct sealed ciphertext (fresh DEK + trailer)...
    let ct = sealed_field("allocated", D3, "ciphertext_digest");
    assert!(!ct.is_empty());
    assert_ne!(ct, sealed_field("full", D1, "ciphertext_digest"));
    // ...and the trailer is not a digest:v4 input. Since #1687 the two commitment digests DO differ, but
    // only because each vote's voter record is bound to its own session (d3 vs d1): strip the session id
    // and the signature over it from every record and the two commitments are the same, field for field.
    let strip = |d: &str| {
        let mut c = read_json(&fixture(d).join("commitment.json"));
        let o = c.as_object_mut().unwrap();
        for k in ["commitment_digest", "signed_artifact"] {
            o.remove(k);
        }
        for e in o["explanation"].as_array_mut().unwrap() {
            if let Some(v) = e["voter_verification"].as_object_mut() {
                assert_eq!(
                    v["session_id"],
                    if d == "allocated" {
                        "d3-allocated-000000000"
                    } else {
                        "d1-0000000000000000000"
                    }
                );
                v.remove("session_id");
                v.remove("signature");
            }
        }
        c
    };
    assert_eq!(strip("allocated"), strip("full"));
}

/// The binding refuses no genuine export: the `bundle` CLI still passes over all five shipped
/// fixtures, each under the issuer that exported it.
#[test]
fn every_shipped_bundle_fixture_still_verifies() {
    for (name, aid) in [
        ("allocated", ISSUER),
        ("full", ISSUER),
        ("minimal", ISSUER),
        ("other-issuer", OTHER),
        ("shredded", ISSUER),
    ] {
        let (code, out) = verify(&fixture(name), aid);
        // An erased record's link verifies, but it is no answer (audit 188 F6).
        let want = if name == "shredded" {
            NOT_AN_ANSWER
        } else {
            VERIFIED
        };
        assert_eq!(code, want, "{name}:\n{out}");
        let head = if name == "shredded" {
            "NOT AN ANSWER: erased"
        } else {
            "EVIDENCE BUNDLE VERIFIED"
        };
        assert!(out.starts_with(head), "{name}:\n{out}");
    }
}

// ── #835 step 4: the anchor seeds exactly the tenant it names, and a window is one tenant's ──────

/// `anchor.json` re-signed by the fixture issuer (seed 7×32) over the same `(len, head, at, schema)`,
/// as a v2 attestation over `tenant` — or, for `""`, as an untenanted v1 one (no `tenant` key). Both
/// are genuine signatures by the pinned key, so step 2's ANCHOR REJECTED never fires: what is under
/// test is which partition the anchor seeds.
fn resigned_anchor(d: &Path, tenant: &str) -> Vec<u8> {
    use base64::Engine;
    use ed25519_dalek::Signer;
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut a = read_json(&d.join("anchor.json"));
    let mut pre: Vec<u8> = Vec::new();
    let mut frame = |part: &[u8]| {
        pre.extend_from_slice(&(part.len() as u32).to_le_bytes());
        pre.extend_from_slice(part);
    };
    frame(if tenant.is_empty() {
        b"seam.audit.chain-head-attestation.v1"
    } else {
        b"seam.audit.chain-head-attestation.v2"
    });
    frame(&a["attested_len"].as_u64().unwrap().to_le_bytes());
    frame(&b64.decode(a["attested_head"].as_str().unwrap()).unwrap());
    frame(&a["attested_at"].as_u64().unwrap().to_le_bytes());
    frame(&(a["digest_schema"].as_u64().unwrap() as u32).to_le_bytes());
    frame(a["issuer_aid"].as_str().unwrap().as_bytes());
    if !tenant.is_empty() {
        frame(tenant.as_bytes());
    }
    let sig = ed25519_dalek::SigningKey::from_bytes(&[0x07; 32]).sign(&Sha256::digest(&pre));
    a["signature"] = b64.encode(sig.to_bytes()).into();
    let obj = a.as_object_mut().unwrap();
    if tenant.is_empty() {
        obj.remove("tenant");
    } else {
        obj.insert("tenant".into(), tenant.into());
    }
    serde_json::to_vec(&a).unwrap()
}

/// One chained `DECISION_SEALED` link for `tenant`, from genesis — enough to put a chain for `tenant`
/// in the window. It carries an honest v4 payload ([`support::v4_seal`]), because the kind/payload
/// binding refuses a seal without one before step 2's chain walk reaches its link fields.
fn genesis_link(seq: u64, tenant: &str) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    let genesis = [0u8; 32];
    let (payload, digest) = support::v4_seal(&format!("other-{seq}"), tenant);
    let mut h = Sha256::new();
    h.update(genesis);
    h.update(&digest);
    serde_json::json!({
        "schema_version": "seam-event.v1",
        "event_id": format!("other#{seq}"),
        "tenant": tenant,
        "kind": "DECISION_SEALED",
        "prev_checksum": b64.encode(genesis),
        "digest": b64.encode(&digest),
        "checksum": b64.encode(h.finalize()),
        "payload": payload,
    })
    .to_string()
}

#[test]
fn step_2_an_anchor_seeds_only_its_own_tenant_and_a_window_is_one_tenants() {
    assert_refused(
        "full",
        vec![
            (
                // Over the real window the named tenant has no anchor, so its chain walks from
                // genesis and cannot link — refused inside the chain walk itself.
                "v2 anchor over another tenant",
                Box::new(|d: &Path| {
                    let a = resigned_anchor(d, "other-tenant");
                    replace_and_rehash(d, "anchor.json", a);
                }),
                "NON-GENESIS FIRST LINK",
            ),
            (
                // An untenanted (v1) anchor over the same (len, head) seeds only "" (#835 step 4):
                // the pre-step-4 sole-tenant fallback would have accepted this one.
                "untenanted v1 anchor over the same head",
                Box::new(|d: &Path| {
                    let a = resigned_anchor(d, "");
                    replace_and_rehash(d, "anchor.json", a);
                }),
                "NON-GENESIS FIRST LINK",
            ),
            (
                // The window's only chain starts at genesis, so the walk succeeds and the anchor is
                // left unconsumed — the guard that names the partition the anchor tried to seed.
                "anchor for a tenant absent from a genesis window",
                Box::new(|d: &Path| {
                    let a = resigned_anchor(d, "other-tenant");
                    replace_and_rehash(d, "anchor.json", a);
                    let window = format!("{}\n", genesis_link(1, "design-partner"));
                    replace_and_rehash(d, "events.jsonl", window.into_bytes());
                }),
                "the anchor seeds tenant \"other-tenant\"",
            ),
            (
                "untenanted anchor over a genesis window",
                Box::new(|d: &Path| {
                    let a = resigned_anchor(d, "");
                    replace_and_rehash(d, "anchor.json", a);
                    let window = format!("{}\n", genesis_link(1, "design-partner"));
                    replace_and_rehash(d, "events.jsonl", window.into_bytes());
                }),
                "the anchor seeds tenant \"\"",
            ),
            (
                // A second tenant's genuine genesis chain spliced into the window: the anchored tenant
                // still verifies, but a bundle's window is one tenant's.
                "a second tenant in the window",
                Box::new(|d: &Path| {
                    let mut events = std::fs::read_to_string(d.join("events.jsonl")).unwrap();
                    if !events.ends_with('\n') {
                        events.push('\n');
                    }
                    events.push_str(&genesis_link(100, "other-tenant"));
                    events.push('\n');
                    replace_and_rehash(d, "events.jsonl", events.into_bytes());
                }),
                "the window's chained events span 2 tenants",
            ),
        ],
    );
}

#[test]
fn step_3_inclusion_tampers_are_refused() {
    assert_refused(
        "full",
        vec![
            (
                "manifest names another decision in the window",
                Box::new(|d: &Path| edit_manifest(d, |m| m["decision_id"] = D2.into())),
                "is not the decision link's checksum",
            ),
            (
                "manifest names a decision not in the window",
                Box::new(|d: &Path| edit_manifest(d, |m| m["decision_id"] = D0.into())),
                "carries no chained DECISION_SEALED for 'dec:design-partner:d0-0000000000000000000'",
            ),
            (
                "manifest names another tenant",
                Box::new(|d: &Path| edit_manifest(d, |m| m["tenant"] = "acme".into())),
                "the manifest says 'acme'",
            ),
        ],
    );
}

/// S-3: the inclusion proof is the link's own, and `chain_index` / `batch_boundary` put every window link of
/// the decision's chain on its side of the history boundary.
#[test]
fn step_3_batch_inclusion_tampers_are_refused() {
    let inc = |k: &'static str, v: serde_json::Value| -> Edit {
        Box::new(move |d: &Path| edit_manifest(d, |m| m["inclusion"][k] = v.clone()))
    };
    assert_refused(
        "full",
        vec![
            (
                "a claimed batch count",
                inc("leaf_count", 1.into()),
                "is not the decision link's own",
            ),
            (
                "a claimed leaf index",
                inc("leaf_index", 1.into()),
                "is not the decision link's own",
            ),
            (
                "a claimed path",
                inc(
                    "inclusion_path",
                    serde_json::json!(["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]),
                ),
                "is not the decision link's own",
            ),
            (
                "another record digest",
                inc(
                    "record_digest",
                    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
                ),
                "is not the decision link's own",
            ),
            (
                "a boundary moved onto the decision",
                inc("batch_boundary", 3.into()),
                "batch_boundary: the link at chain position 3",
            ),
            (
                "a boundary moved below the window",
                inc("batch_boundary", 0.into()),
                "batch_boundary: the link at chain position 2",
            ),
            (
                "the boundary dropped",
                Box::new(|d: &Path| {
                    edit_manifest(d, |m| {
                        m["inclusion"]
                            .as_object_mut()
                            .unwrap()
                            .remove("batch_boundary");
                    })
                }),
                "batch_boundary is missing",
            ),
            (
                "a chain index below the window",
                inc("chain_index", 0.into()),
                "chain_index is below the window's start",
            ),
            (
                "no chain index",
                Box::new(|d: &Path| {
                    edit_manifest(d, |m| {
                        m["inclusion"]
                            .as_object_mut()
                            .unwrap()
                            .remove("chain_index");
                    })
                }),
                "chain_index is missing",
            ),
        ],
    );
}

#[test]
fn step_4_commitment_tampers_are_refused() {
    assert_refused(
        "full",
        vec![
            (
                "action rewritten",
                Box::new(|d: &Path| {
                    edit_and_rehash(d, "commitment.json", |v| v["action"] = "REJECT".into())
                }),
                "step 4: commitment.json: the TCT does not verify",
            ),
            (
                "explanation reworded",
                Box::new(|d: &Path| {
                    edit_and_rehash(d, "commitment.json", |v| {
                        v["explanation"][0]["reason"] = "looked fine".into()
                    })
                }),
                "step 4: commitment.json: the TCT does not verify",
            ),
            (
                "absent confidence claimed as zero",
                Box::new(|d: &Path| {
                    edit_and_rehash(d, "commitment.json", |v| {
                        v["explanation"][0]["confidence"] = 0.0.into()
                    })
                }),
                "step 4: commitment.json: the TCT does not verify",
            ),
            (
                "non-canonical confidence",
                Box::new(|d: &Path| {
                    edit_and_rehash(d, "commitment.json", |v| {
                        v["explanation"][0]["confidence"] = 1.5.into()
                    })
                }),
                "not a canonical value",
            ),
            (
                "tct signature flipped",
                Box::new(|d: &Path| {
                    edit_and_rehash(d, "commitment.json", |v| {
                        let t = v["signed_artifact"].as_str().unwrap().to_owned();
                        let (head, sig) = t.rsplit_once('.').unwrap();
                        let flipped = if sig.starts_with('A') { "B" } else { "A" };
                        v["signed_artifact"] = format!("{head}.{flipped}{}", &sig[1..]).into();
                    })
                }),
                "step 4:",
            ),
        ],
    );
}

/// v5 field 11 (seam-runtime#1711). Every shipped export is governed, so the positive case is the
/// fixture itself; stripping, nulling or swapping the digest is caught by the TCT, and a malformed
/// spelling is refused before anything is hashed — never read as "ungoverned".
#[test]
fn step_4_governing_document_tampers_are_refused() {
    let doc = read_json(&fixture("full").join("commitment.json"))["governing_doc_sha256"]
        .as_str()
        .expect("the runtime export is governed: commitment.json carries governing_doc_sha256")
        .to_owned();
    assert_eq!(doc.len(), 64);
    let (code, out) = verify(&fixture("full"), ISSUER);
    assert_eq!(code, 0, "the governed bundle must verify\n{out}");

    let swapped = format!(
        "{}{}",
        if doc.starts_with('0') { "1" } else { "0" },
        &doc[1..]
    );
    let upper = doc.to_uppercase();
    let short = doc[..62].to_owned();
    assert_refused(
        "full",
        vec![
            (
                "governing doc stripped",
                Box::new(|d: &Path| {
                    edit_and_rehash(d, "commitment.json", |v| {
                        v.as_object_mut().unwrap().remove("governing_doc_sha256");
                    })
                }),
                "step 4: commitment.json: the TCT does not verify",
            ),
            (
                "governing doc nulled",
                Box::new(|d: &Path| {
                    edit_and_rehash(d, "commitment.json", |v| {
                        v["governing_doc_sha256"] = serde_json::Value::Null
                    })
                }),
                "step 4: commitment.json: the TCT does not verify",
            ),
            (
                "governing doc swapped",
                Box::new(move |d: &Path| {
                    let s = swapped.clone();
                    edit_and_rehash(d, "commitment.json", |v| {
                        v["governing_doc_sha256"] = s.into()
                    })
                }),
                "step 4: commitment.json: the TCT does not verify",
            ),
            (
                "governing doc uppercase",
                Box::new(move |d: &Path| {
                    let s = upper.clone();
                    edit_and_rehash(d, "commitment.json", |v| {
                        v["governing_doc_sha256"] = s.into()
                    })
                }),
                "not 64 lowercase hex characters",
            ),
            (
                "governing doc short",
                Box::new(move |d: &Path| {
                    let s = short.clone();
                    edit_and_rehash(d, "commitment.json", |v| {
                        v["governing_doc_sha256"] = s.into()
                    })
                }),
                "not 64 lowercase hex characters",
            ),
            (
                "governing doc as bytes",
                Box::new(|d: &Path| {
                    edit_and_rehash(d, "commitment.json", |v| {
                        v["governing_doc_sha256"] = serde_json::json!([0u8; 32].to_vec())
                    })
                }),
                "not a string or null",
            ),
        ],
    );
}

/// A valid canonical selection body (the spec's §4.2 shape): one participant, winner `p1`.
fn selection_body_hex() -> String {
    let mut b = Vec::new();
    let f = |b: &mut Vec<u8>, x: &[u8]| {
        b.extend_from_slice(&(x.len() as u64).to_be_bytes());
        b.extend_from_slice(x);
    };
    let u = |b: &mut Vec<u8>, n: u64| b.extend_from_slice(&n.to_be_bytes());
    f(&mut b, b"seam.selection.weighted_plurality");
    u(&mut b, 1);
    u(&mut b, 1);
    u(&mut b, 0);
    f(&mut b, b"no_winner");
    f(&mut b, b"excluded_counts_for_quorum");
    u(&mut b, 1);
    f(&mut b, b"policy");
    f(&mut b, &[7u8; 32]);
    u(&mut b, 1);
    f(&mut b, b"alice");
    u(&mut b, 0);
    u(&mut b, 0);
    f(&mut b, b"p1");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn step_4_selection_absent_is_not_a_selection_decision_and_a_malformed_block_fails_closed() {
    // Absent and `null` both read as "not a selection decision": the bundle verifies, and says so.
    let d = copy("full", "selection-null");
    edit_and_rehash(&d, "commitment.json", |v| {
        v["selection"] = serde_json::Value::Null
    });
    let (code, out) = verify(&d, ISSUER);
    assert_eq!(code, VERIFIED, "{out}");
    assert!(
        out.contains("selection : not a selection decision"),
        "{out}"
    );
    assert!(!out.contains("option selection re-verifies"), "{out}");
    let _ = std::fs::remove_dir_all(&d);

    let body = selection_body_hex();
    let upper = body.to_uppercase();
    let trailing = format!("{body}00");
    assert_refused(
        "full",
        vec![
            (
                // A well-formed block the TCT did not bind: field 9 is framed from it, so the TCT fails.
                "selection added",
                Box::new(move |d: &Path| {
                    let b = body.clone();
                    edit_and_rehash(d, "commitment.json", |v| v["selection"] = b.into())
                }),
                "step 4: commitment.json: the TCT does not verify",
            ),
            (
                "selection uppercase hex",
                Box::new(move |d: &Path| {
                    let b = upper.clone();
                    edit_and_rehash(d, "commitment.json", |v| v["selection"] = b.into())
                }),
                "'selection' is not a non-empty, even-length lowercase hex string",
            ),
            (
                "selection empty string",
                Box::new(|d: &Path| {
                    edit_and_rehash(d, "commitment.json", |v| v["selection"] = "".into())
                }),
                "'selection' is not a non-empty, even-length lowercase hex string",
            ),
            (
                "selection trailing byte",
                Box::new(move |d: &Path| {
                    let b = trailing.clone();
                    edit_and_rehash(d, "commitment.json", |v| v["selection"] = b.into())
                }),
                "'selection' does not decode as a selection block: trailing_bytes",
            ),
            (
                "selection truncated",
                Box::new(|d: &Path| {
                    edit_and_rehash(d, "commitment.json", |v| v["selection"] = "0000".into())
                }),
                "'selection' does not decode as a selection block: truncated",
            ),
            (
                "selection as an object",
                Box::new(|d: &Path| {
                    edit_and_rehash(d, "commitment.json", |v| {
                        v["selection"] = serde_json::json!({"rule": "x"})
                    })
                }),
                "'selection' is not a string or null",
            ),
            (
                // Field 9 is framed only from the verifier's own recomputation, never a stated digest.
                "selection digest stated",
                Box::new(|d: &Path| {
                    edit_and_rehash(d, "commitment.json", |v| {
                        v["selection_digest"] = "00".repeat(32).into()
                    })
                }),
                "'selection_digest' is present",
            ),
        ],
    );
}

#[test]
fn step_4_voter_verification_tampers_are_refused() {
    // #1687: the voter check runs before the TCT, so each of these is refused for the voter record.
    assert_refused(
        "full",
        vec![
            (
                "vote record stripped",
                Box::new(|d: &Path| {
                    edit_and_rehash(d, "commitment.json", |v| {
                        v["explanation"][2]["voter_verification"] = serde_json::Value::Null
                    })
                }),
                "step 4: commitment.json: voter verification: explanation[2]: Missing: a vote, ballot or objection carries no voter verification record",
            ),
            (
                "voter signature flipped",
                Box::new(|d: &Path| {
                    edit_and_rehash(d, "commitment.json", |v| {
                        let b = &mut v["explanation"][2]["voter_verification"]["signature"][0];
                        *b = (b.as_u64().unwrap() ^ 1).into();
                    })
                }),
                "the voter's signature does not verify",
            ),
            (
                "voter record moved to another session",
                Box::new(|d: &Path| {
                    edit_and_rehash(d, "commitment.json", |v| {
                        for i in [2, 3] {
                            v["explanation"][i]["voter_verification"]["session_id"] =
                                "d9-0000000000000000000".into();
                        }
                    })
                }),
                "from a session other than this decision's",
            ),
            (
                "voter record on an evaluation",
                Box::new(|d: &Path| {
                    edit_and_rehash(d, "commitment.json", |v| {
                        v["explanation"][0]["voter_verification"] =
                            v["explanation"][2]["voter_verification"].clone()
                    })
                }),
                "(an evaluation or a proposal) carries a voter verification record",
            ),
            (
                "a field 9 block",
                Box::new(|d: &Path| {
                    edit_and_rehash(d, "commitment.json", |v| {
                        v["selection_digest"] = "00".repeat(32).into()
                    })
                }),
                "'selection_digest' is present",
            ),
        ],
    );
}

#[test]
fn step_4_an_expired_tct_is_refused_against_the_injected_clock() {
    let err = seam_verify::verify_bundle(&fixture("full"), ISSUER, u64::MAX / 2).unwrap_err();
    assert!(
        matches!(&err, seam_verify::BundleError::Failed { step: 4, message } if message.contains("expired")),
        "{err}"
    );
}

#[test]
fn step_5_binding_tampers_are_refused() {
    assert_refused(
        "full",
        vec![
            (
                "binding names another decision",
                Box::new(|d: &Path| {
                    edit_and_rehash(d, "binding.json", |v| v["decision_id"] = D2.into())
                }),
                "step 5: binding.json: the signature does not verify",
            ),
            (
                "binding re-dated",
                Box::new(|d: &Path| {
                    edit_and_rehash(d, "binding.json", |v| v["bound_at"] = 1.into())
                }),
                "step 5: binding.json: the signature does not verify",
            ),
            (
                // A genuine binding, validly signed — by a key you did not pin.
                "binding from another issuer",
                Box::new(|d: &Path| {
                    let foreign =
                        std::fs::read(fixture("other-issuer").join("binding.json")).unwrap();
                    replace_and_rehash(d, "binding.json", foreign);
                }),
                "step 5: binding.json: it names issuer",
            ),
        ],
    );
}

#[test]
fn step_5_a_genuine_binding_for_a_different_commitment_is_refused() {
    // An empty `signed_artifact` is the spec's `identity: local-sealed` shape: no TCT, so step 4 has
    // no signature to check and the binding is the ONLY thing tying the Commitment to the chain. An
    // edited field must then be caught by the binding's recomputed commitment digest — the check a
    // verifier that trusted the TCT alone would never reach.
    let d = copy("full", "binding-digest");
    edit_and_rehash(&d, "commitment.json", |v| {
        v["signed_artifact"] = "".into();
        v["action"] = "REJECT".into();
    });
    let (code, out) = verify(&d, ISSUER);
    assert_eq!(code, FAILED, "{out}");
    assert!(
        out.contains("step 5: binding.json: it binds a different Commitment than commitment.json"),
        "{out}"
    );

    // And without the edit, a TCT-less Commitment still verifies on the binding alone, and says so.
    let d2 = copy("full", "binding-only");
    edit_and_rehash(&d2, "commitment.json", |v| v["signed_artifact"] = "".into());
    let (code, out) = verify(&d2, ISSUER);
    assert_eq!(code, VERIFIED, "{out}");
    assert!(out.contains("has no TCT"), "{out}");
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&d2);
}

#[test]
fn step_6_disclosure_tampers_are_refused() {
    assert_refused(
        "full",
        vec![
            (
                "context fidelity",
                Box::new(|d: &Path| {
                    edit_and_rehash(d, "context.json", |v| {
                        v["bindings"][0]["fidelity"] = "Value".into()
                    })
                }),
                "step 6: context.json does not recompute the chained context_digest",
            ),
            (
                "context binding dropped",
                Box::new(|d: &Path| {
                    edit_and_rehash(d, "context.json", |v| v["bindings"] = serde_json::json!([]))
                }),
                "step 6: context.json does not recompute",
            ),
            (
                "policy re-canonicalized",
                Box::new(|d: &Path| {
                    let v = read_json(&d.join("policy.json"));
                    replace_and_rehash(d, "policy.json", serde_json::to_vec_pretty(&v).unwrap());
                }),
                "step 6: SHA-256(policy.json) is not the chained policy_rules_digest",
            ),
        ],
    );
}

// ── exit 1: nothing was verified, nothing was refused ─────────────────────────────────────────

#[test]
fn usage_and_io_errors_exit_1() {
    let missing = std::env::temp_dir().join("seam-sdk-bundle-does-not-exist");
    assert_eq!(verify(&missing, ISSUER).0, USAGE);

    let empty = std::env::temp_dir().join(format!("seam-sdk-bundle-empty-{}", std::process::id()));
    std::fs::create_dir_all(&empty).unwrap();
    let (code, out) = verify(&empty, ISSUER);
    assert_eq!(code, USAGE, "{out}");
    assert!(out.contains("cannot read manifest.json"), "{out}");
    let _ = std::fs::remove_dir_all(&empty);

    let full = fixture("full");
    let full = full.to_str().unwrap();
    assert_eq!(run(&["bundle", full]).0, USAGE, "no --issuer");
    assert_eq!(
        run(&["bundle", full, "--issuer", ISSUER, "--issuer", OTHER]).0,
        USAGE,
        "two pins"
    );
    assert_eq!(
        run(&["bundle", full, "--issuer", ISSUER, "--from-anchor", "x"]).0,
        USAGE
    );
    assert_eq!(run(&["bundle", full, "--issuer", "not-an-aid"]).0, USAGE);
}

/// An AID whose key is a point of small order, and the one signature a plain check accepts under it over
/// every message.
const SMALL_ORDER_AID: &str = "aid:pubkey:AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
fn small_order_signature() -> [u8; 64] {
    let mut sig = [0u8; 64];
    sig[0] = 1;
    sig
}

#[test]
fn an_anchor_forged_under_a_small_order_issuer_is_refused() {
    use base64::Engine;
    let d = copy("full", "small-order-anchor");
    edit_manifest(&d, |m| {
        m["issuer"]["aid"] = SMALL_ORDER_AID.into();
        m["issuer"]["ed25519_public_key"] = format!("01{}", "00".repeat(31)).into();
    });
    edit_and_rehash(&d, "anchor.json", |a| {
        a["issuer_aid"] = SMALL_ORDER_AID.into();
        a["signature"] = base64::engine::general_purpose::STANDARD
            .encode(small_order_signature())
            .into();
    });
    let (code, out) = verify(&d, SMALL_ORDER_AID);
    assert_eq!(code, FAILED, "{out}");
    assert!(out.contains("step 2: ANCHOR REJECTED"), "{out}");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn an_erasure_certificate_forged_under_a_small_order_issuer_is_refused() {
    let cert = seam_verify::wire::Cert {
        subject: "s".into(),
        erased: vec![],
        held: vec![],
        erased_at: 1,
        chain_head: vec![0; 32],
        issuer_aid: SMALL_ORDER_AID.into(),
        signature: small_order_signature().to_vec(),
        v3: Default::default(),
    };
    let err = seam_verify::verify::erasure_certificate(SMALL_ORDER_AID, &cert).unwrap_err();
    assert!(err.contains("signature does not verify"), "{err}");
}
