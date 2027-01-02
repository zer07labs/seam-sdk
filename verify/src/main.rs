//! `seam-verify` — check Seam's claims **without trusting Seam**.
//!
//! Seam says: *"don't trust us — verify it yourself."* This is the tool that makes that sentence mean
//! something. It links **nothing of Seam's** (see `Cargo.toml`, where the dependency list is the argument):
//! it is written from the published specs, takes bytes and a public key, and answers yes or no.
//!
//! ```text
//! seam-verify chain <FILE>                         # the seam-event.v1 hash chain, from the stream alone
//! seam-verify chain <FILE> --issuer <AID>          # + AUTHENTICITY: every issuer-signed head verifies
//! seam-verify chain <FILE> --issuer <AID> --allow-uncovered  # diagnostic report; never exit 0 over one
//! seam-verify erasure-cert <FILE> --issuer <AID>   # a GDPR erasure certificate, from the issuer AID alone
//! seam-verify bundle <DIR> --issuer <AID>          # a seam-evidence-bundle.v3 directory, end to end
//! seam-verify commitment <FILE> --issuer <AID> [--decision <ID>] [--namespace <NS>]
//!                                                  # one sealed record: a REST proof or a record export
//! seam-verify decision <FILE> --archive-key <HEX> --issuer <AID> [--tsa-ca <PEM>] [--attachments <DIR>]
//!                      [--evidence <JSON> --settings-key <HEX>]
//!                                                  # one decision file: in the archive, and by whom
//! ```
//!
//! `FILE` is one event per line — the JSON projection or base64 protobuf; `-` reads stdin.
//!
//! # Exit codes
//!
//! `0` verified and complete · `1` usage/IO error · `2` **VERIFICATION FAILED** · `3`
//! **not an answer**: the v8 content is not complete (verified, but not a yes), or is erased (not
//! verified: `--json` gives `verified:false`), or a bundle does not carry the decision's
//! `commitment.json` at all; the last two lead their text output with NOT AN ANSWER (v8 SPEC §10 — the yes is verified AND complete);
//! for `decision`, something of the file was not checked · `4`
//! **not verified: unknown** — a critical item this build does not know (v8 SPEC §3.3), or, under
//! `chain --issuer`, an event whose content it cannot recompute while nothing else is wrong. Neither a pass
//! nor a forgery; a fault beside it is `2`.
#![forbid(unsafe_code)]

// The verification logic lives in `lib.rs` so it is EMBEDDABLE, not only invocable: an auditor
// running verification inside their own pipeline should not have to shell out and parse `--json`.
// This binary is a shell over that library, so the CLI and an embedding caller run exactly the same
// code — there is no second implementation here to drift.
use seam_verify::{verify, wire};

use std::process::ExitCode;
use wire::Event;

const FAILED: u8 = 2;
/// Verified, but the content is not complete: no answer to act on (v8 SPEC §10).
const NOT_AN_ANSWER: u8 = 3;
/// "Not verified: unknown": a critical item this build does not know (v8 SPEC §3.3), or an event whose
/// content it cannot recompute under `chain --issuer`.
const UNKNOWN_ITEM: u8 = 4;

fn usage() -> ! {
    eprintln!(
        "seam-verify — check Seam's audit chain and erasure certificates without trusting Seam\n\
         \n\
         USAGE:\n    \
             seam-verify chain <FILE> [--issuer <AID>] [--from-anchor <FILE>]\n                             \
             [--expect-anchor <FILE>] [--allow-uncovered] [--json]\n    \
             seam-verify erasure-cert <FILE> --issuer <AID> [--json]\n    \
             seam-verify bundle <DIR> --issuer <AID> [--stamp <FILE>] [--json]\n    \
             seam-verify commitment <FILE> --issuer <AID> [--decision <ID>] [--namespace <NS>] [--stamp <FILE>] [--json]\n    \
             seam-verify decision <FILE> --archive-key <HEX> [--archive-key <HEX>] --issuer <AID> [--tsa-ca <PEM>] [--attachments <DIR>]\n             \
                      [--evidence <JSON> --settings-key <HEX>]\n\
         \n\
         chain <FILE>\n    \
             Verify the seam-event.v1 hash chain from the stream ALONE. One event per line: the JSON\n    \
             projection or base64 protobuf ('-' reads stdin).\n\
         \n\
             An event is a link iff it carries `digest` and `checksum` — by FIELD PRESENCE, never by\n    \
             kind. Advisory events (LEARNING_*, BUDGET_BREACH, SESSION_LIFECYCLE, AUTHORIZE_EVALUATED,\n     \
             EVENT_REDRIVEN, AUTHORIZE_OUTCOME_RECORDED)\n    \
             and the off-chain `chain_anchor` carry neither, and do not advance the head.\n\
         \n    \
             A link whose `kind` this build does not model is STILL VERIFIED as a link and still\n    \
             advances the head — the link check needs no payload semantics, and skipping it would\n    \
             falsely report the chain broken at the NEXT link. What it costs is CONTENT coverage: the\n    \
             digest cannot be recomputed from a payload this build cannot parse. Those events are\n    \
             reported on the `unverified content` line (and as `unverified_content` under --json),\n    \
             never folded into a green claim.\n\
         \n\
             A non-advisory event with no digest/checksum FAILS the stream (exit 2): it is a\n    \
             stripped link or history this tool cannot check, and the two look the same.\n\
         \n    \
             --issuer <AID>  Upgrade integrity to AUTHENTICITY. Every CHAIN_HEAD_ATTESTATION must verify\n                      \
                       against a PINNED issuer key AND sit at the head it attests, and at least one must\n                      \
                       be present — a plain SHA-256 chain over a public genesis can be rebuilt by a\n                      \
                       transport-controlling forger, but an issuer-signed head cannot be minted without\n                      \
                       the key. A stream with no attestation is REFUSED, not passed. Additionally, every\n                      \
                       DECISION_SEALED's digest is RECOMPUTED under record digest v4 from its payload and\n                      \
                       compared to the wire digest (catching a payload rewrite in an unattested tail); a\n                      \
                       record missing a mandatory column (ciphertext_digest, context_digest,\n                      \
                       participation_digest, classification, participants_digest, trust_basis_commitment\n                      \
                       or auth_method) is REFUSED as a STRIP, distinctly from a digest mismatch. Any\n                      \
                       schema_version other than 4 is REFUSED as cannot-verify, never skipped.\n                      \
                       REPEATABLE: pass once per trusted issuer to verify a chain spanning a key ROTATION\n                      \
                       (an attestation passes iff it verifies against ANY pinned AID; one naming an issuer\n                      \
                       outside the pinned set is a FAIL).\n                      \
                       TENANT BINDING (seam-runtime #835 step 4): an attestation's\n                      \
                       payload tenant must EQUAL its envelope's, and its signature must verify under the\n                      \
                       one framing that tenant selects — v2 for a named tenant, v1 for the empty (system)\n                      \
                       partition. A tenant attestation minted before step 3 (v1) is REFUSED: verify that\n                      \
                       history from a v2 anchor onward.\n                      \
                       EVERY OTHER CHAINED ENTRY (AUDIT_ENTRY, CHAIN_HEAD_ATTESTATION, ERASURE_CERTIFICATE)\n                      \
                       is recomputed from its own fields too: a mismatch is an ENTRY REWRITE. One this\n                      \
                       build has no preimage for (an unknown action, fact_appended, an unknown kind) is\n                      \
                       UNCOVERED and REFUSED: its content was never checked. With no other fault that is\n                      \
                       exit 4, not verified: unknown, never exit 2. The report prints\n                      \
                       `entries recomputed` and `uncovered`, zero included.\n\
         \n    \
             --allow-uncovered  DIAGNOSIS ONLY (chain, with --issuer, never with --json): print the full\n                      \
                       report with each uncovered (event, tenant, kind, action) instead of refusing. It is\n                      \
                       NOT an authentication: the banner is AUTHENTICITY NOT ESTABLISHED and the exit is\n                      \
                       still 4. Over a stream with nothing uncovered it changes nothing.\n\
         \n    \
             --from-anchor <FILE>  ANCHORED START (spec clause (f)): seed the running head from an\n                      \
                       issuer-signed CHAIN_HEAD_ATTESTATION instead of genesis, and verify the window from\n                      \
                       there. FILE is one anchor: a bare anchor JSON object (one element of\n                      \
                       GET /v1/anchors) or a full seam-event.v1 CHAIN_HEAD_ATTESTATION event line.\n                      \
                       Requires --issuer: the anchor is verified against the pinned AID before it is\n                      \
                       trusted — an unsigned or wrong-issuer anchor is REFUSED, never silently seeded.\n                      \
                       It seeds exactly the tenant it names (its signed tenant); an anchor with no tenant\n                      \
                       is v1 and seeds only the system partition (\"\"), never a tenant's chain.\n\
         \n    \
             --expect-anchor <FILE>  TRUNCATION CHECK (seam-sdk#140): FILE is a later anchor you hold\n                      \
                       INDEPENDENTLY of this stream (fetch one from GET /v1/anchors — this tool makes no\n                      \
                       network call of its own). Same shape as --from-anchor; it does not need to appear\n                      \
                       in the stream. A window cut at the tail is internally consistent and verifies\n                      \
                       green on its own — that is what makes truncation undetectable from the stream\n                      \
                       alone. If the window's verified chain does not reach as far as this anchor attests,\n                      \
                       the stream is REFUSED as TRUNCATED; if it reaches far enough but the head there\n                      \
                       disagrees with the anchor, it is REFUSED as an ANCHOR DIVERGENCE (a cut-and-spliced\n                      \
                       tail can be as long as the real one). Requires --issuer, for the same reason\n                      \
                       --from-anchor does: an unvalidated anchor proves nothing either way.\n\
         \n\
         erasure-cert <FILE> --issuer <AID>\n    \
             Verify a signed GDPR erasure certificate against the issuer AID and NOTHING else. Get the\n    \
             AID out of band (Seam serves it at GET /v1/trust/issuer-aid). Pinning it is what makes the\n    \
             signature mean anything: a forged certificate verifies perfectly against its own forger.\n\
         \n\
         bundle <DIR> --issuer <AID>\n    \
             Verify a seam-evidence-bundle.v3 directory (docs/evidence-bundle.v1.md) against the pinned\n    \
             issuer AID, in the spec's order, refusing at the first failure: (1) the manifest: format,\n    \
             pinned issuer, every listed file's sha256 and size; (2) the window, exactly as `chain\n    \
             events.jsonl --issuer AID --from-anchor anchor.json`; (3) the decision's chained\n    \
             DECISION_SEALED and its checksum; (4) the Commitment's TCT and the seam-commitment-digest it selects (v5, v6 or v7);\n    \
             (5) the issuer's signed binding of that Commitment to the chain link; (6) the disclosed\n    \
             context.json and policy.json against the chained digests. Withheld items are printed.\n    \
             Exactly one --issuer: the bundle names its issuer, and that name is never trusted.\n\
         \n\
         commitment <FILE> --issuer <AID> [--decision <ID>] [--namespace <NS>]\n    \
             Verify ONE sealed record against the pinned issuer AID. FILE is seamd's REST proof JSON\n    \
             (GET /v1/decisions/{{id}}/proof) or a single-record export\n    \
             {{\"record_export\":{{version,entry,seal_key_cert,inclusion}}}}. The TCT's statement selects\n    \
             the commitment digest (v5/v6/v7; a v7 record binds its Gate body v2/v3 and chain env, v8 also v4).\n    \
             Then the reader rule for a person's decision (a person_decided seal, Gate body v3 kind 6 or v4 kind 7,\n    \
             and its one person_decision entry rebuilt from the record), every voter record under the\n    \
             bound decision's session, and option selection. --json prints `gate_v2`\n    \
             (\"bound_not_inspected\" when a Gate body is sealed), `gate_answer` (\"read\", \"not_read\" when the seal\n    \
             kind could not be checked against the answer, or null) and `route` (\"person_decided\",\n    \
             \"person_decided_in_outage\" when the server states that the model was out, or null); a failure's `error` leads with its rule name.\n\
         \n    \
             --decision <ID>  The decision the record is bound to. A proof names none of its own: ID\n                      \
                       binds only when the verified TCT's jti names it, and is REFUSED otherwise. A\n                      \
                       person_decided seal is read only under a bound decision\n                      \
                       (seal_person_decided_unchecked without one). An export's header names its\n                      \
                       decision; a different ID is refused.\n    \
             --namespace <NS>  The namespace a person's decision must name (else\n                      \
                       person_decision_content_mismatch).\n    \
             --stamp <FILE>  (also for `bundle`) The exact bytes of a rights stamp: says whether the decision\n                      \
                       names them among its contexts. The stamp itself is not checked.\n\
         \n\
         decision <FILE> --archive-key <HEX> --issuer <AID>\n    \
             Verify ONE decision from its decision file (seam.decision-file.v1): that the archive's signed\n    \
             statement covers it, and everything `commitment` checks of a record. The file holds the key of this\n    \
             one decision, so whoever has it can read the decision.\n\
         \n    \
             --archive-key <HEX>  A key of the archive, 64 lowercase hex digits. Repeatable. Take it and the issuer\n                      \
                       from the operator by another way than the file.\n    \
             --tsa-ca <PEM>  The roots of the time stamp authority, a PEM file of certificates. Repeatable. With it the\n                      \
                       time stamp in the file is checked and its time shown. Revocation is not checked. Without it\n                      \
                       a time stamp is reported as not checked. Take it by another way than the file too.\n    \
             --attachments <DIR>  The decision's attachments as <DIR>/<decision id>/<item>. Without it a decision\n                      \
                       with attachments is reported as not checked.\n    \
             --evidence <JSON>  The evidence file of this decision (seam.evidence.v1). With it the signed settings that\n                      \
                       the record names are checked, and the model's answer under the keys in them. Its outcomes\n                      \
                       are never checked, and nothing here says that a decision was correct.\n    \
             --settings-key <HEX>  A key that signs your settings, 64 lowercase hex digits. Repeatable, and needed with\n                      \
                       --evidence. Take it by another way than the evidence.\n\
         \n\
         EXIT CODES:\n    \
             0  verified and complete     1  usage/IO error     2  VERIFICATION FAILED\n    \
             3  not an answer (content not complete; a bundle erased or without commitment.json; a decision file\n       \
                of which something was not checked)\n    \
             4  not verified: unknown item or currency, or (chain --issuer) an event it cannot recompute"
    );
    std::process::exit(1);
}

fn read_lines(path: &str) -> Result<Vec<String>, String> {
    let raw = if path == "-" {
        use std::io::Read;
        let mut s = String::new();
        std::io::stdin()
            .read_to_string(&mut s)
            .map_err(|e| format!("stdin: {e}"))?;
        s
    } else {
        std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?
    };
    Ok(raw
        .lines()
        .map(str::to_owned)
        .filter(|l| !l.trim().is_empty())
        .collect())
}

fn q(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into())
}

/// A JSON array of strings, escaped by `serde_json` for the same reason [`q`] is: these come off the
/// WIRE. A `kind` is whatever the emitter — or, in this tool's threat model, a transport-controlling
/// forger — put on the stream, and hand-quoting it would let a crafted one break out of the report a
/// CI consumer parses.
fn q_arr(v: &[&str]) -> String {
    serde_json::to_string(v).unwrap_or_else(|_| "[]".into())
}

fn fail(msg: &str, json: bool, banner: &str) -> ExitCode {
    if json {
        println!("{{\"verified\":false,\"error\":{}}}", q(msg));
    } else {
        eprintln!("\n{banner}\n\n{msg}");
    }
    ExitCode::from(FAILED)
}

/// The exit-4 path: an authentic record holding a critical item this build does not know. It is
/// reported as v8 SPEC §3.3 words it, "not verified: unknown item", never as a signature failure.
fn unknown_item(msg: &str, json: bool) -> ExitCode {
    let verdict = seam_verify::record_v8::ContentState::UnknownItem.text();
    if json {
        println!(
            "{{\"verified\":false,\"content_state\":\"unknown_item\",\"answer\":false,\"verdict\":{},\
             \"error\":{}}}",
            q(verdict),
            q(msg)
        );
    } else {
        eprintln!("\n{verdict}\n\n{msg}");
    }
    ExitCode::from(UNKNOWN_ITEM)
}

/// The same for an amount in a currency this build does not know (v8 SPEC §3.4).
fn unknown_currency(msg: &str, json: bool) -> ExitCode {
    let verdict = "not verified: this reader can't read the amount";
    if json {
        println!(
            "{{\"verified\":false,\"answer\":false,\"verdict\":{},\"rule\":\"amount_currency_unknown\",\
             \"error\":{}}}",
            q(verdict),
            q(msg)
        );
    } else {
        eprintln!("\n{verdict}\n\n{msg}");
    }
    ExitCode::from(UNKNOWN_ITEM)
}

/// The decided amount for `--json`; the number is text, because many readers lose digits above 2^53.
fn amount_json(d: Option<&seam_verify::record_v8::DecidedAmount>) -> String {
    d.map_or_else(
        || "null".to_owned(),
        |d| {
            let amount = d.amount.as_ref().map(|a| {
                serde_json::json!({"number": a.number.to_string(), "decimals": a.decimals,
                    "unit": a.unit, "money": a.money()})
            });
            serde_json::json!({"action": d.action, "amount": amount}).to_string()
        },
    )
}

/// The contexts and the answer about a shown stamp, for `--json`.
fn stamp_json(names: Option<&[String]>, state: seam_verify::stamp::StampState) -> String {
    format!(
        "\"contexts\":{},\"stamp\":{}",
        serde_json::json!(names),
        q(state.as_str())
    )
}

fn print_stamp(label: &str, state: seam_verify::stamp::StampState) {
    use seam_verify::stamp::StampState as S;
    let what = match state {
        S::LookElsewhere => "not listed in this form; the seal event of the chain covers them",
        S::SealedHere => {
            "the decision names exactly the shown stamp; whether it gives the right is not checked"
        }
        S::NotInRecord => "the shown stamp is not one of them",
        S::NotShown => "sealed by name; show a stamp with --stamp to compare",
        S::None => "none, so no stamp",
    };
    println!("{label}{what} ({})", state.as_str());
}

/// What the server states of an outage in which a person decided, for `--json`.
fn outage_json(o: Option<&seam_verify::gate_v4::GateBodyV4>) -> String {
    o.map_or_else(
        || "null".to_owned(),
        |o| {
            serde_json::json!({
                "stated_by": "server", "reason": o.reason, "reason_text": o.reason_words(),
                "outage_since_ms": o.outage_since_ms, "given_up_at_ms": o.given_up_at_ms,
                "settings_confirmed_at_ms": o.settings_confirmed_at_ms, "terms_rev": o.terms_rev,
                "settings_digest": verify::hex(&o.settings_digest),
                "case_digest": verify::hex(&o.case_digest),
                "expired_answer_digest": o.expired_answer_digest.map(|d| verify::hex(&d)),
                "domain": o.domain,
            })
            .to_string()
        },
    )
}

fn print_outage(label: &str, o: Option<&seam_verify::gate_v4::GateBodyV4>) {
    if let Some(o) = o {
        println!(
            "{label}the server states that the model was out ({}) since {} ms; this is not checked",
            o.reason_words(),
            o.outage_since_ms
        );
    }
}

fn allocation_json(a: Option<&seam_verify::allocation::AllocationV2>) -> String {
    a.map_or_else(
        || "null".to_owned(),
        |a| {
            let (kind, rules) = a.case_kind.clone().unzip();
            let (experiment, snapshot) = a.test.clone().unzip();
            serde_json::json!({
                "signed": false, "mode": a.mode, "option": a.option,
                "option_version": a.option_version, "share_bp": a.share_bp,
                "decision_point": a.decision_point, "case_kind": kind,
                "case_kind_rules_version": rules,
                "unit_tag": a.unit.as_ref().map(|u| verify::hex(&u.tag)),
                "experiment_id": experiment, "snapshot_id": snapshot,
            })
            .to_string()
        },
    )
}

fn print_amount(label: &str, d: Option<&seam_verify::record_v8::DecidedAmount>) {
    if let Some(d) = d {
        let amount = d
            .amount
            .as_ref()
            .map_or_else(|| "no amount".to_owned(), ToString::to_string);
        println!("{label}{amount}, for {:?} (as the caller stated)", d.action);
    }
}

/// 0 for a yes; 3 for a verified record that is no answer (v8 SPEC §10).
fn verdict_code(state: seam_verify::record_v8::ContentState) -> ExitCode {
    if state.answer(true) {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(NOT_AN_ANSWER)
    }
}

/// The reason the manifest gives for withholding the Commitment.
fn commitment_withheld(withheld: &[(String, String)]) -> Option<&str> {
    withheld
        .iter()
        .find(|(item, _)| item == "commitment")
        .map(|(_, why)| why.as_str())
}

/// The headline of a verified run; a run that is no answer says so in the spec's words.
fn verified_headline(what: &str, state: Option<seam_verify::record_v8::ContentState>) -> String {
    match state {
        Some(s) if !s.answer(true) => format!("{what} — NOT AN ANSWER: {}", s.text()),
        _ => what.to_owned(),
    }
}

/// The exit-1 (usage/IO/parse) path. Under `--json` a CI consumer parses stdout — an error that left
/// stdout EMPTY would be indistinguishable from a crashed pipe, so the same `{"verified":false,"error"}`
/// shape as the exit-2 report is emitted there too. The human line stays on stderr either way.
fn io_error(msg: &str, json: bool) -> ExitCode {
    if json {
        println!("{{\"verified\":false,\"error\":{}}}", q(msg));
    }
    eprintln!("seam-verify: {msg}");
    ExitCode::from(1)
}

/// Load and validate the `--from-anchor` FILE, spec clauses (f1)/(f2), BEFORE anything is verified
/// from it — an unsigned, forged, or unpinned-issuer anchor must never seed a running head.
///
/// Returns `Ok(None)` when no anchor was requested (`--from-anchor` absent), `Ok(Some(attestation))`
/// on a validated anchor, or a pre-formed `ExitCode` on a load/validation failure — a parse failure
/// (bad file, wrong shape) is exit 1 (usage/IO), while a signature/pin/vacuous failure is exit 2 under
/// a banner naming which: `ANCHOR REJECTED` or `VACUOUS ANCHOR`.
fn load_anchor(
    from_anchor: Option<&str>,
    issuers: &[String],
    json: bool,
) -> Result<Option<wire::Attestation>, ExitCode> {
    let Some(anchor_path) = from_anchor else {
        return Ok(None);
    };
    let raw = std::fs::read_to_string(anchor_path)
        .map_err(|e| io_error(&format!("{anchor_path}: {e}"), json))?;
    let anchor = wire::Attestation::parse_document(&raw).map_err(|e| {
        // A full-event anchor whose payload tenant differs from its envelope's is a defect in the
        // anchor itself (exit 2, like ANCHOR REJECTED), not an unreadable input (exit 1).
        if e.starts_with(wire::ANCHOR_SELF_CONTRADICTS) {
            fail(
                &format!("{anchor_path}: {e}"),
                json,
                wire::ANCHOR_SELF_CONTRADICTS,
            )
        } else {
            io_error(&format!("{anchor_path}: {e}"), json)
        }
    })?;
    if let Err(e) = verify::verify_anchor(&anchor, issuers) {
        let banner = if e.contains("VACUOUS") {
            "VACUOUS ANCHOR"
        } else {
            "ANCHOR REJECTED"
        };
        return Err(fail(&e, json, banner));
    }
    Ok(Some(anchor))
}

#[allow(clippy::too_many_arguments)] // one parameter per CLI flag, each checked in main
fn cmd_chain(
    path: &str,
    json: bool,
    issuers: &[String],
    from_anchor: Option<&str>,
    expect_anchor: Option<&str>,
    allow_uncovered: bool,
) -> ExitCode {
    let anchor = match load_anchor(from_anchor, issuers, json) {
        Ok(a) => a,
        Err(code) => return code,
    };
    // Same loader as `--from-anchor`: parse + pin + signature + non-vacuous. `load_anchor`'s own
    // error text names no flag, so it reads correctly for either caller.
    let expect = match load_anchor(expect_anchor, issuers, json) {
        Ok(a) => a,
        Err(code) => return code,
    };

    let lines = match read_lines(path) {
        Ok(l) => l,
        Err(e) => return io_error(&e, json),
    };
    if lines.is_empty() {
        return io_error(
            &format!("{path}: no events — refusing to report a green chain over nothing"),
            json,
        );
    }

    let mut events = Vec::with_capacity(lines.len());
    for (i, l) in lines.iter().enumerate() {
        match Event::parse(l) {
            Ok(e) => events.push(e),
            Err(e) => return io_error(&format!("line {}: {e}", i + 1), json),
        }
    }

    // S10-O1: every event names its stream and carries the `{stream_id}/` id prefix.
    if let Err(e) = verify::require_streams(&events) {
        return fail(&e, json, "CHAIN VERIFICATION FAILED");
    }
    // Collapse retries BEFORE walking: the second of two copies of one event would otherwise read as a
    // second link on the same head.
    // FLOW_REF_CONFLICT (client-surfaces A9) is collected here and reported as a warning: exit 0.
    let (events, duplicates, warnings) = match verify::dedup_with_warnings(events) {
        Ok(d) => (d.events, d.duplicates, d.warnings),
        Err(e) => return fail(&e, json, "CHAIN VERIFICATION FAILED"),
    };
    // Stream order: no event carries an outbox position (tag 3 is reserved), so the walk takes the file's
    // order, and a file whose events are out of their chain's order fails as a BROKEN CHAIN.

    let report = match &anchor {
        Some(a) => verify::chain_anchored(&events, &a.tenant, a.attested_len, &a.attested_head),
        None => verify::chain(&events),
    };

    match report {
        Err(e) => fail(&e, json, "CHAIN VERIFICATION FAILED"),
        Ok(mut r) => {
            r.duplicates = duplicates;
            // Spec clause (f0): an anchor was given for a tenant this window has no chained event for —
            // including an untenanted (v1) anchor, which seeds only the `""` partition (#835 step 4), over
            // a window holding only tenant chains. `chain_by_tenant` itself does not refuse this (see
            // `ChainReport::unconsumed_anchors`'s own doc comment); this caller does, fail-closed (exit
            // 2), as seam-runtime's own seam-verify does: the operator asked for a start the window does
            // not contain, and verifying the window anyway would vouch for a start nobody chose.
            if let Some((t, len)) = r.unconsumed_anchors.iter().next() {
                return fail(
                    &format!(
                        "tenant {t:?}: NO VALID ATTESTATION — an anchor was given for this tenant \
                         (attested_len {len}), but the window has no chained event for it, so nothing \
                         was verified from that start.\n  \
                         An anchor seeds exactly the tenant it names: a tenant anchor must be v2 over \
                         that tenant, and an anchor with no tenant (v1) seeds only the system partition \
                         \"\" — never a tenant's chain (#835 step 4)."
                    ),
                    json,
                    "AUTHENTICITY VERIFICATION FAILED",
                );
            }
            // Truncation check (seam-sdk#140): independent of authenticity below — it compares the
            // verified window's own reach against an anchor the caller holds separately, and needs
            // nothing from `--issuer`'s in-stream attestation checking to do it.
            if let Some(e) = &expect {
                match verify::check_not_truncated(&r, e) {
                    Ok(()) => {}
                    Err(err) if err.starts_with("ANCHOR DIVERGENCE") => {
                        return fail(&err, json, "ANCHOR DIVERGENCE")
                    }
                    Err(err) => return fail(&err, json, "TRUNCATED STREAM"),
                }
            }
            // --issuer upgrades integrity → AUTHENTICITY: every chain-head attestation must verify against
            // the pinned key AND sit at the head it attests, and at least one covering attestation must be
            // present. Integrity has already passed (the head sequence in `r.heads` is trustworthy to
            // check positions against).
            //
            // A window spanning more than one tenant has no single running head to check attestations
            // against (§0's genesis-sentinel fallback on `r.heads`/`r.max_schema_by_link`) — it is
            // fanned out per tenant instead, via `tenant_issuer_reports` below. Under `--from-anchor`
            // that is the anchored tenant from its anchor (`tc.base_len`/`tc.heads[0]`) and every other
            // tenant from genesis — the anchor seeds exactly the tenant it names (#835 step 4).
            let multi_tenant = r.tenants.len() > 1;
            // Set, so that an uncovered entry comes back as data and every fault in any tenant still
            // refuses first (exit 2). What is left uncovered is answered below, never passed.
            let opts = verify::AuthOptions::allow_uncovered(true);
            let issuer_report = if issuers.is_empty() || multi_tenant {
                None
            } else {
                let (base_len, base_head): (u64, &[u8]) = match &anchor {
                    Some(a) => (a.attested_len, &a.attested_head),
                    None => (0, &verify::GENESIS),
                };
                match verify::verify_authenticity_anchored_with(
                    &events,
                    &r.heads,
                    &r.max_schema_by_link,
                    issuers,
                    base_len,
                    base_head,
                    &opts,
                ) {
                    Ok(ir) => Some(ir),
                    Err(e) => return fail(&e, json, "AUTHENTICITY VERIFICATION FAILED"),
                }
            };
            let tenant_issuer_reports = if issuers.is_empty() || !multi_tenant {
                None
            } else {
                match verify::verify_authenticity_by_tenant_with(&events, &r, issuers, &opts) {
                    Ok(m) => Some(m),
                    Err(e) => return fail(&e, json, "AUTHENTICITY VERIFICATION FAILED"),
                }
            };
            // Every report under `--issuer`, single or per tenant, and the uncovered entries across all
            // of them.
            let all_reports: Vec<&verify::IssuerReport> = issuer_report
                .iter()
                .chain(tenant_issuer_reports.iter().flat_map(|m| m.values()))
                .collect();
            let uncovered: Vec<&verify::Uncovered> =
                all_reports.iter().flat_map(|ir| &ir.uncovered).collect();
            let entries_recomputed: usize =
                all_reports.iter().map(|ir| ir.entries_recomputed).sum();
            if !uncovered.is_empty() && !allow_uncovered {
                return unknown_event(&uncovered, &warnings, json);
            }
            // Without --issuer nothing is recomputed: the same events are named, and the answer stays 0.
            let unchecked = if issuers.is_empty() {
                verify::uncovered_links(&events)
            } else {
                Vec::new()
            };
            let unchecked_json = if unchecked.is_empty() {
                String::new()
            } else {
                format!(",\"uncovered\":{}", uncovered_json(&unchecked))
            };
            // Additive: a window spanning more than one tenant (`r.tenants` — see [`ChainReport`]'s own
            // doc comment on its genesis-sentinel top-level fields in that case) reports each tenant's
            // OWN links/head/authenticity here. Absent entirely for `r.tenants.len() <= 1` — the one
            // existing caller shape — so neither output byte changes for it.
            let tenants_json = if multi_tenant {
                let entries: Vec<String> = r
                    .tenants
                    .iter()
                    .map(|(t, tc)| {
                        let auth = match tenant_issuer_reports.as_ref().and_then(|m| m.get(t)) {
                            Some(ir) => format!(
                                ",\"authenticated\":true,\"attestations\":{},\"covered_prefix\":{},\
                                 \"records_recomputed\":{}",
                                ir.attestations, ir.covered_prefix, ir.records_recomputed,
                            ),
                            None => String::new(),
                        };
                        format!(
                            "{{\"tenant\":{},\"links\":{},\"base_len\":{},\"head\":\"{}\"{}}}",
                            q(t),
                            tc.links,
                            tc.base_len,
                            verify::hex(&tc.head),
                            auth,
                        )
                    })
                    .collect();
                format!(",\"tenants\":[{}]", entries.join(","))
            } else {
                String::new()
            };
            let warnings_json = warnings_json(&warnings);
            // Anchored-only key, so JSON stays byte-identical to before this flag existed whenever
            // `--expect-anchor` is absent.
            let truncation_extra = match &expect {
                Some(e) => format!(",\"not_truncated_through\":{}", e.attested_len),
                None => String::new(),
            };
            if json {
                let authenticity = match &issuer_report {
                    Some(ir) => {
                        // Anchored-only keys, so genesis-mode JSON stays byte-identical to before this
                        // flag existed — `anchor_extra` is the empty string there.
                        let anchor_extra = match &anchor {
                            Some(a) => format!(
                                ",\"anchored\":true,\"base_len\":{},\"base_head\":\"{}\",\
                                 \"covering_attestations\":{},\"below_window\":{}",
                                a.attested_len,
                                verify::hex(&a.attested_head),
                                ir.covering,
                                ir.below_window,
                            ),
                            None => String::new(),
                        };
                        format!(
                            ",\"authenticated\":true,\"attestations\":{},\"covered_prefix\":{},\
                             \"records_recomputed\":{}{}",
                            ir.attestations, ir.covered_prefix, ir.records_recomputed, anchor_extra,
                        )
                    }
                    None => String::new(),
                };
                println!(
                    "{{\"verified\":true,\"events\":{},\"links\":{},\"advisory\":{},\"duplicates\":{},\
                     \"unverified_content\":{},\"unmodelled_kinds\":{},\
                     \"head\":\"{}\"{}{}{}{}{}}}",
                    r.events,
                    r.links,
                    r.advisory,
                    r.duplicates,
                    r.unmodelled.len(),
                    q_arr(&{
                        let mut k: Vec<&str> = r.unmodelled.iter().map(|(_, k)| k.as_str()).collect();
                        k.sort_unstable();
                        k.dedup();
                        k
                    }),
                    verify::hex(&r.head),
                    authenticity,
                    tenants_json,
                    truncation_extra,
                    unchecked_json,
                    warnings_json,
                );
            } else {
                // `--allow-uncovered` with something uncovered REPLACES the AUTHENTICATED banners: no
                // line of that report may read as a green claim (spec §Versioning, `:1679-1683`), and
                // it exits 4 below. The banner deliberately contains neither VERIFIED nor
                // AUTHENTICATED (nor UNVERIFIED, which contains VERIFIED).
                if uncovered.is_empty() {
                    println!(
                        "{}",
                        match (&anchor, &issuer_report, &tenant_issuer_reports) {
                            (Some(_), Some(_), _) => "WINDOW AUTHENTICATED (issuer-anchored start)",
                            (None, Some(_), _) =>
                                "CHAIN AUTHENTICATED (integrity + issuer-signed head)",
                            (Some(_), None, Some(_)) => {
                                "WINDOW AUTHENTICATED (issuer-anchored start, per tenant)"
                            }
                            (None, None, Some(_)) => {
                                "CHAIN AUTHENTICATED (integrity + issuer-signed head, per tenant)"
                            }
                            _ => "CHAIN VERIFIED",
                        }
                    );
                } else {
                    println!(
                        "AUTHENTICITY NOT ESTABLISHED: {} uncovered chained entr{} \
                         (--allow-uncovered diagnostic report)",
                        uncovered.len(),
                        if uncovered.len() == 1 { "y" } else { "ies" }
                    );
                }
                println!("  events            : {}", r.events);
                if multi_tenant {
                    println!(
                        "  links checked     : {} (top-level — N/A across {} tenants, see below)",
                        r.links,
                        r.tenants.len()
                    );
                } else {
                    println!("  links checked     : {}", r.links);
                }
                println!("  advisory (skipped): {}", r.advisory);
                // Spec §Versioning's MUST. Printed UNCONDITIONALLY, including the zero — the other
                // optional lines here (duplicates, below-window) are zero-suppressed because absence
                // and zero mean the same thing for them. They do not for this one: a coverage
                // disclosure that vanishes when it is zero cannot be told apart from a build that
                // never measured it, and "the stream carried none" is exactly the claim a reader
                // needs stated rather than inferred from a missing line.
                if r.unmodelled.is_empty() {
                    println!(
                        "  unverified content: 0 (every link's kind is modelled by this build)"
                    );
                } else {
                    let mut kinds: Vec<&str> =
                        r.unmodelled.iter().map(|(_, k)| k.as_str()).collect();
                    kinds.sort_unstable();
                    kinds.dedup();
                    println!(
                        "  unverified content: {} link(s) of unmodelled kind: {} (first event {})\n\
                         {:22}LINKAGE verified — folded into the head above, exactly as for a kind\n\
                         {:22}this build models. CONTENT not verified: no payload model, so the\n\
                         {:22}digest was not recomputed, and these are in NO recompute count.",
                        r.unmodelled.len(),
                        kinds.join(", "),
                        r.unmodelled[0].0,
                        "",
                        "",
                        "",
                    );
                }
                if !unchecked.is_empty() {
                    println!(
                        "  not checked       : {} (this build cannot recompute their content; --issuer \
                         answers 4 over them)",
                        unchecked.len()
                    );
                    for u in &unchecked {
                        println!("    {}", u.describe());
                    }
                }
                if let Some(ir) = &issuer_report {
                    println!("  attestations      : {} (issuer-signed)", ir.attestations);
                    println!("  covered prefix    : {} links", ir.covered_prefix);
                    println!(
                        "  records recomputed: {} (v4 record-digest recompute)",
                        ir.records_recomputed
                    );
                    if let Some(a) = &anchor {
                        println!(
                            "  anchored start    : base_len {} / base_head {}",
                            a.attested_len,
                            verify::hex(&a.attested_head)
                        );
                        println!(
                            "  covering (len > base_len): {} (these satisfy spec clause (f4))",
                            ir.covering
                        );
                        if ir.below_window > 0 {
                            println!(
                                "  below-window      : {} (skipped, reported — spec clause (f3))",
                                ir.below_window
                            );
                        }
                    }
                }
                // Spec (b′). Both printed UNCONDITIONALLY under --issuer, zero included, for the same
                // reason as `unverified content` above: a coverage disclosure that vanishes at zero
                // cannot be told apart from one never measured.
                if !issuers.is_empty() {
                    println!(
                        "  entries recomputed: {entries_recomputed} (audit, attestation and erasure \
                         entry digests)"
                    );
                    println!("  uncovered         : {}", uncovered.len());
                    for u in &uncovered {
                        println!("    {}", u.describe());
                    }
                }
                if r.duplicates > 0 {
                    println!(
                        "  duplicates        : {} (at-least-once retries)",
                        r.duplicates
                    );
                }
                for w in &warnings {
                    println!("  WARNING           : {w}");
                }
                if multi_tenant {
                    println!("  tenants           : {}", r.tenants.len());
                    for (t, tc) in &r.tenants {
                        println!(
                            "    {t:?}: links {}, head {}",
                            tc.links,
                            verify::hex(&tc.head)
                        );
                        if let Some(ir) = tenant_issuer_reports.as_ref().and_then(|m| m.get(t)) {
                            println!(
                                "      attestations {} (issuer-signed), covered prefix {} links, \
                                 records recomputed {}, entries recomputed {}, uncovered {}",
                                ir.attestations,
                                ir.covered_prefix,
                                ir.records_recomputed,
                                ir.entries_recomputed,
                                ir.uncovered.len()
                            );
                        }
                    }
                } else {
                    println!("  head              : {}", verify::hex(&r.head));
                }
                if let Some(e) = &expect {
                    println!(
                        "  not truncated thru: {} (checked against an independently-held anchor — \
                         seam-sdk#140)",
                        e.attested_len
                    );
                }
                if !uncovered.is_empty() {
                    // stderr, like every other refusal's prose: stdout is the report above.
                    eprintln!(
                        "\nNOT AN AUTHENTICATION: the {} entr{} listed under `uncovered` carr{} an \
                         action or kind this build cannot recompute, so {} content was never checked. \
                         --allow-uncovered prints this report for diagnosis and still exits 4, not \
                         verified: unknown. A newer producer needs a newer seam-verify.",
                        uncovered.len(),
                        if uncovered.len() == 1 { "y" } else { "ies" },
                        if uncovered.len() == 1 { "ies" } else { "y" },
                        if uncovered.len() == 1 { "its" } else { "their" },
                    );
                    return ExitCode::from(UNKNOWN_ITEM);
                }
            }
            ExitCode::SUCCESS
        }
    }
}

/// The other exit-4 path: the chain holds and the issuer signed for it, but these events' content cannot be
/// recomputed by this build. Reached only when no check found a fault, so it is neither a pass nor a sign
/// that anything was altered.
fn unknown_event(uncovered: &[&verify::Uncovered], warnings: &[String], json: bool) -> ExitCode {
    let msg = verify::uncovered_refusal(uncovered.iter().copied());
    if json {
        println!(
            "{{\"verified\":false,\"verdict\":\"unknown\",\"uncovered\":{}{},\"error\":{}}}",
            uncovered_json(uncovered.iter().copied()),
            warnings_json(warnings),
            q(&msg)
        );
    } else {
        for w in warnings {
            eprintln!("  WARNING           : {w}");
        }
        eprintln!(
            "\nREFUSED (--issuer): not verified, unknown event\n\n{msg}\n  \
             (`chain --issuer <AID> --allow-uncovered` prints a diagnostic report of them; it still \
             exits 4)"
        );
    }
    ExitCode::from(UNKNOWN_ITEM)
}

/// `,"warnings":[…]`, or nothing when there are none.
fn warnings_json(warnings: &[String]) -> String {
    if warnings.is_empty() {
        return String::new();
    }
    let w: Vec<&str> = warnings.iter().map(String::as_str).collect();
    format!(",\"warnings\":{}", q_arr(&w))
}

/// `[{"event_id":…,"tenant":…,"kind":…,"action":…|null}]`, every wire string escaped by `serde_json`.
fn uncovered_json<'a>(entries: impl IntoIterator<Item = &'a verify::Uncovered>) -> String {
    let rows: Vec<_> = entries
        .into_iter()
        .map(|u| {
            serde_json::json!({
                "event_id": u.event_id, "tenant": u.tenant, "kind": u.kind, "action": u.action,
            })
        })
        .collect();
    serde_json::Value::Array(rows).to_string()
}

fn cmd_cert(path: &str, issuer: &str, json: bool) -> ExitCode {
    let raw = match std::fs::read_to_string(path) {
        Ok(r) => r,
        Err(e) => return io_error(&format!("{path}: {e}"), json),
    };
    // Accept every shape a holder can plausibly have:
    //   * the whole `seam-event.v1` event  — what a webhook sink receives;
    //   * the bare certificate             — what `GET /v1/erasure/certificate` returns;
    //   * a `{ "cert": { ... } }` wrapper  — the published reference vector's shape.
    // A verifier that only accepts the form its author happened to test with is a verifier nobody can run.
    //
    // The shape-sniffing lives in `Cert::parse_document` rather than here, so the CLI and an embedding
    // caller share ONE parse. While it was inline in this binary, an embedder had to reimplement it to
    // accept the same files the CLI accepts — a second implementation of exactly the kind this crate
    // exists to avoid.
    let cert = match wire::Cert::parse_document(&raw) {
        Ok(c) => c,
        Err(e) => {
            return io_error(
                &format!(
                    "{path}: not a certificate in any recognised shape (a seam-event.v1 \
                     event, a bare certificate, or a {{\"cert\": ...}} wrapper): {e}"
                ),
                json,
            );
        }
    };

    match verify::erasure_certificate(issuer, &cert) {
        Err(e) => fail(&e, json, "ERASURE CERTIFICATE REJECTED"),
        Ok(()) => {
            if json {
                println!(
                    "{{\"verified\":true,\"subject\":{},\"erased\":{},\"held\":{},\"erased_at\":{}}}",
                    q(&cert.subject),
                    cert.erased.len(),
                    cert.held.len(),
                    cert.erased_at
                );
            } else {
                println!("ERASURE CERTIFICATE VERIFIED");
                println!("  subject   : {}", cert.subject);
                println!("  erased    : {} decision(s)", cert.erased.len());
                println!(
                    "  held      : {} (withheld under legal hold — NOT erased)",
                    cert.held.len()
                );
                println!("  erased_at : {}", cert.erased_at);
                println!("  issuer    : {}", cert.issuer_aid);
            }
            ExitCode::SUCCESS
        }
    }
}

/// The bytes of `--stamp`, for the commands that take it.
fn read_stamp(path: Option<&str>) -> Result<Option<Vec<u8>>, String> {
    path.map(|p| std::fs::read(p).map_err(|e| format!("{p}: {e}")))
        .transpose()
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn cmd_bundle(dir: &str, issuer: &str, shown: Option<&[u8]>, json: bool) -> ExitCode {
    let now = now_secs();
    match seam_verify::verify_bundle(std::path::Path::new(dir), issuer, now) {
        Err(seam_verify::BundleError::Usage(m)) => io_error(&m, json),
        Err(seam_verify::BundleError::Failed { step, message }) => fail(
            &format!("step {step}: {message}"),
            json,
            "EVIDENCE BUNDLE FAILED VERIFICATION",
        ),
        // Not a failure: the record is authentic, and this build is too old for it.
        Err(e @ seam_verify::BundleError::UnknownItem(_)) => unknown_item(&e.to_string(), json),
        Err(e @ seam_verify::BundleError::UnknownCurrency(_)) => {
            unknown_currency(&e.to_string(), json)
        }
        Ok(r) => {
            let stamp = match seam_verify::stamp::stamp_state(r.contexts.as_deref(), shown) {
                Ok(s) => s,
                Err(e) => return io_error(&format!("--stamp: {e}"), json),
            };
            if json {
                let checks: Vec<&str> = r.checks.iter().map(String::as_str).collect();
                let withheld: Vec<String> = r
                    .withheld
                    .iter()
                    .map(|(i, why)| format!("{{\"item\":{},\"reason\":{}}}", q(i), q(why)))
                    .collect();
                println!(
                    "{{\"verified\":{},\"format\":{},\"decision_id\":{},\"tenant\":{},\
                     \"events\":{},\"links\":{},\"attestations\":{},\"covering_attestations\":{},\
                     \"base_len\":{},\"head\":\"{}\",\"tct\":{},\"voters_verified\":{},\"stated_by\":{},\"selection\":{},\
                     \"content_state\":{},\"requester_not_shown\":{},\"decided_amount\":{},\"outage\":{},{},\"answer\":{},\"checks\":{},\
                     \"withheld\":[{}]}}",
                    // v8 SPEC §10: "erased" is not "verified"; as a boolean it is false.
                    r.content_state != Some(seam_verify::record_v8::ContentState::Erased),
                    q(seam_verify::bundle::FORMAT),
                    q(&r.decision_id),
                    q(&r.tenant),
                    r.window_events,
                    r.window_links,
                    r.attestations,
                    r.covering,
                    r.anchor_len,
                    verify::hex(&r.head),
                    match r.tct_verified {
                        Some(true) => "\"verified\"",
                        Some(false) => "\"absent\"",
                        None => "null",
                    },
                    r.voters_verified
                        .map_or_else(|| "null".to_owned(), |n| n.to_string()),
                    r.explanation
                        .as_deref()
                        .map_or_else(|| "null".to_owned(), stated_by_json),
                    // `null` = not a selection decision (or no Commitment disclosed), never "passed".
                    r.selection.as_ref().map_or_else(
                        || "null".to_owned(),
                        |s| format!(
                            "{{\"winner_proposal_id\":{},\"votes_linked\":{}}}",
                            q(&s.winner_proposal_id),
                            s.votes_linked
                        )
                    ),
                    r.content_state
                        .map_or_else(|| "null".to_owned(), |s| q(s.as_str())),
                    r.requester_not_shown,
                    amount_json(r.decided_amount.as_ref()),
                    outage_json(r.outage.as_ref()),
                    stamp_json(r.contexts.as_deref(), stamp),
                    r.answer,
                    q_arr(&checks),
                    withheld.join(","),
                );
            } else {
                let fmt = seam_verify::bundle::FORMAT;
                let what = format!("EVIDENCE BUNDLE VERIFIED ({fmt})");
                // Audit 188 F6: a bundle with nothing to answer with leads with NOT AN ANSWER, never
                // VERIFIED (v8 SPEC §10: "erased" is not "verified"); its links still verified.
                match (r.content_state, commitment_withheld(&r.withheld)) {
                    (Some(seam_verify::record_v8::ContentState::Erased), _) => println!(
                        "NOT AN ANSWER: erased ({fmt}) — the record's links verify, its content is gone"
                    ),
                    (None, why) => println!(
                        "NOT AN ANSWER: the decision is not in this bundle ({}) — {fmt} links verified",
                        why.unwrap_or("the bundle carries no commitment.json")
                    ),
                    (state, _) => println!("{}", verified_headline(&what, state)),
                }
                println!("  decision  : {}", r.decision_id);
                println!("  tenant    : {}", r.tenant);
                println!("  head      : {}", verify::hex(&r.head));
                match (&r.selection, r.voters_verified) {
                    (Some(s), _) => println!(
                        "  selection : winner {}, {} vote(s) linked",
                        s.winner_proposal_id, s.votes_linked
                    ),
                    (None, Some(_)) => println!("  selection : not a selection decision"),
                    (None, None) => {}
                }
                if let Some(entries) = &r.explanation {
                    println!("  explained : {} entr(y/ies)", entries.len());
                    print_entries(entries);
                }
                if let Some(state) = r.content_state {
                    print_content("  content   : ", state, r.requester_not_shown);
                }
                print_amount("  amount    : ", r.decided_amount.as_ref());
                print_outage("  outage    : ", r.outage.as_ref());
                if r.voters_verified.is_some() {
                    print_stamp("  contexts  : ", stamp);
                }
                for c in &r.checks {
                    println!("  - {c}");
                }
                for (item, why) in &r.withheld {
                    println!("  - withheld: {item} ({why})");
                }
            }
            // Exit 0 is verified AND complete: a bundle without its decision is no answer (v8 SPEC §10).
            if r.answer {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(NOT_AN_ANSWER)
            }
        }
    }
}

/// One member per explanation entry, in order: `"caller"` or null.
fn stated_by_json(entries: &[seam_verify::commitment::ExplanationEntry]) -> String {
    serde_json::json!(entries.iter().map(|e| e.stated_by()).collect::<Vec<_>>()).to_string()
}

/// One line per explanation entry. The texts are the record's own, so they are quoted.
fn print_entries(entries: &[seam_verify::commitment::ExplanationEntry]) {
    for e in entries {
        let by = match e.stated_by() {
            Some(who) => format!(": stated by the {who}"),
            None => String::new(),
        };
        println!(
            "  - {} {:?} by {:?}{by}",
            e.kind, e.proposal_id, e.participant
        );
    }
}

/// Only a complete content is an answer to act on, so the text says so where it is not.
fn print_content(label: &str, state: seam_verify::record_v8::ContentState, hidden: bool) {
    let act = if state.answer(true) {
        ""
    } else {
        " (no answer to act on)"
    };
    println!("{label}{}{act}", state.as_str());
    if hidden {
        println!("  - the record seals a requester that is not shown here");
    }
}

fn cmd_commitment(
    path: &str,
    issuer: &str,
    decision: Option<&str>,
    namespace: Option<&str>,
    shown: Option<&[u8]>,
    json: bool,
) -> ExitCode {
    use seam_verify::proof::{verify_commitment_document, ProofError};
    let raw = match std::fs::read_to_string(path) {
        Ok(r) => r,
        Err(e) => return io_error(&format!("{path}: {e}"), json),
    };
    let now = now_secs();
    let r = match verify_commitment_document(&raw, issuer, decision, namespace, now) {
        Ok(r) => r,
        Err(ProofError::Usage(m)) => return io_error(&m, json),
        Err(ProofError::Failed(m)) => return fail(&m, json, "COMMITMENT FAILED VERIFICATION"),
        Err(ProofError::UnknownItem(m)) => return unknown_item(&m, json),
        Err(ProofError::UnknownCurrency(m)) => return unknown_currency(&m, json),
    };
    let stamp = match seam_verify::stamp::stamp_state(r.contexts.as_deref(), shown) {
        Ok(s) => s,
        Err(e) => return io_error(&format!("--stamp: {e}"), json),
    };
    let c = &r.commitment;
    let outage = r.gate_v2.as_ref().and_then(|g| g.v4());
    let opt = |s: Option<&str>| s.map_or_else(|| "null".to_owned(), q);
    if json {
        println!(
            "{{\"verified\":true,\"input\":{},\"id\":{},\"committer\":{},\"explanation_entries\":{},\
             \"voters_verified\":{},\"stated_by\":{},\"explanation_digest\":\"{}\",\"governing_doc_sha256\":{},\
             \"selection\":{},\"env\":{},\"decision_id\":{},\"sealed_at_ms\":{},\"gate_v2\":{},\"gate_answer\":{},\
             \"route\":{},\"content_state\":{},\"requester_not_shown\":{},\"decided_amount\":{},\"outage\":{},\
             \"event\":{},\"waiting_case\":{},\"allocation\":{},{},\"answer\":{}}}",
            q(r.input.word()),
            q(&c.id),
            q(&c.committer),
            c.explanation.len(),
            r.voters_verified,
            stated_by_json(&c.explanation),
            verify::hex(&r.explanation_digest),
            c.governing_doc_sha256
                .as_deref()
                .map_or_else(|| "null".to_owned(), |d| q(&verify::hex(d))),
            r.selection.as_ref().map_or_else(
                || "null".to_owned(),
                |(w, n)| format!("{{\"winner_proposal_id\":{},\"votes_linked\":{n}}}", q(w))
            ),
            opt(r.env.as_deref()),
            opt(r.decision_id.as_deref()),
            r.sealed_at_ms
                .map_or_else(|| "null".to_owned(), |m| m.to_string()),
            // The runtime's word: the TCT binds the body; its answer is read only by the route rule.
            opt(r.gate_v2.as_ref().map(|_| "bound_not_inspected")),
            opt(r.gate_answer),
            opt(r.route.word()),
            q(r.content_state.as_str()),
            r.requester_not_shown,
            amount_json(r.decided_amount.as_ref()),
            outage_json(outage),
            r.event.as_ref().map_or_else(
                || "null".to_owned(),
                |(role, tag)| {
                    serde_json::json!({"role": role.as_str(), "tag": tag.to_string(),
                        "tag_checked": false, "signed": false})
                    .to_string()
                }
            ),
            r.waiting_case_id.as_ref().map_or_else(
                || "null".to_owned(),
                |id| serde_json::json!({"id": id.to_string(), "signed": false}).to_string()
            ),
            allocation_json(r.allocation.as_ref()),
            stamp_json(r.contexts.as_deref(), stamp),
            r.answer,
        );
    } else {
        println!(
            "{}",
            verified_headline(
                &format!("COMMITMENT VERIFIED ({})", r.input.word()),
                Some(r.content_state)
            )
        );
        println!("  id          : {}", c.id);
        println!("  committer   : {}", c.committer);
        if let Some(d) = &r.decision_id {
            println!("  decision    : {d} (bound by the TCT's jti)");
        }
        if let Some(e) = &r.env {
            println!("  env         : {e}");
        }
        if let Some(g) = &r.gate_v2 {
            println!(
                "  gate_v2     : sealed Gate body ({}) — bound by the TCT, answer not inspected",
                g.seal_kind().map_or("unavailable", |k| k.as_str())
            );
            if r.gate_answer == Some("not_read") {
                println!("  answer      : not read — the seal kind was not checked against it");
            }
        }
        if let Some(word) = r.route.word() {
            println!(
                "  route       : {word} — a person's signed decision on the case, rebuilt from the record \
                 for this decision"
            );
        }
        print_outage("  outage      : ", outage);
        if let Some((role, tag)) = &r.event {
            println!(
                "  event       : {} {tag} — the tag can be checked only with the customer's key",
                role.as_str()
            );
        }
        if let Some(case) = &r.waiting_case_id {
            println!("  case        : {case} — named by the header, not signed");
        } else if outage.is_some() {
            println!("  case        : case and event: not available");
        }
        if let Some(a) = &r.allocation {
            println!(
                "  option      : {:?} version {:?}, {} — recorded, not signed",
                a.option, a.option_version, a.mode
            );
        }
        print_content("  content     : ", r.content_state, r.requester_not_shown);
        print_amount("  amount      : ", r.decided_amount.as_ref());
        print_stamp("  contexts    : ", stamp);
        println!("  explanation : {} entr(y/ies)", c.explanation.len());
        print_entries(&c.explanation);
        println!(
            "  voters      : {} record(s) verified (one key, one voter; distinct keys, not distinct \
             parties)",
            r.voters_verified
        );
        match &r.selection {
            None => println!("  selection   : not a selection decision"),
            Some((w, n)) => println!("  selection   : winner {w:?}, {n} vote(s) linked"),
        }
        println!("  issuer      : {issuer}");
    }
    verdict_code(r.content_state)
}

/// `decision <FILE> --archive-key <HEX>… --issuer <AID> [--tsa-ca <PEM>] [--attachments <DIR>] [--evidence <JSON>
/// --settings-key <HEX>…]`.
fn cmd_decision(args: &[String]) -> ExitCode {
    use seam_verify::decision_file;
    let (mut file, mut issuer, mut attachments, mut evidence) = (None, None, None, None);
    let mut archive_keys = std::collections::BTreeSet::new();
    let mut settings_keys = std::collections::BTreeSet::new();
    let mut tsa_roots: Option<Vec<Vec<u8>>> = None;
    let refuse = |why: &str| -> ! {
        eprintln!("seam-verify: {why}");
        usage()
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let slot = match a.as_str() {
            "-h" | "--help" => usage(),
            "--archive-key" | "--issuer" | "--tsa-ca" | "--attachments" | "--evidence"
            | "--settings-key" => {
                let Some(v) = it.next() else {
                    refuse(&format!("{a} requires a value"))
                };
                match a.as_str() {
                    "--archive-key" | "--settings-key" => {
                        let Some(key) = decision_file::archive_key(v) else {
                            return io_error(&format!("{a} takes 64 lowercase hex digits"), false);
                        };
                        if a == "--archive-key" {
                            archive_keys.insert(key);
                        } else {
                            settings_keys.insert(key);
                        }
                        continue;
                    }
                    "--tsa-ca" => {
                        let roots = std::fs::read_to_string(v)
                            .map_err(|e| e.to_string())
                            .and_then(|pem| {
                                seam_verify::tsa::pem_certificates(&pem).map_err(|e| e.to_string())
                            });
                        match roots {
                            Ok(r) if !r.is_empty() => {
                                tsa_roots.get_or_insert_with(Vec::new).extend(r)
                            }
                            Ok(_) => {
                                return io_error(&format!("--tsa-ca {v}: no certificate"), false)
                            }
                            Err(e) => return io_error(&format!("--tsa-ca {v}: {e}"), false),
                        }
                        continue;
                    }
                    "--issuer" => (&mut issuer, v),
                    "--evidence" => (&mut evidence, v),
                    _ => (&mut attachments, v),
                }
            }
            o if o.starts_with('-') => refuse(&format!("unknown option '{o}'")),
            _ => (&mut file, a),
        };
        if slot.0.replace(slot.1.clone()).is_some() {
            refuse("decision takes one FILE, one --issuer, one --attachments and one --evidence")
        }
    }
    let (Some(file), Some(issuer)) = (file, issuer) else {
        refuse("decision requires a FILE and --issuer")
    };
    if archive_keys.is_empty() {
        refuse("decision requires at least one --archive-key")
    }
    if let Err(e) = verify::aid_to_key(&issuer) {
        return io_error(&format!("--issuer is not a usable AID: {e}"), false);
    }
    let attachments = attachments.map(std::path::PathBuf::from);
    if let Some(d) = attachments.as_ref().filter(|d| !d.is_dir()) {
        return io_error(
            &format!("--attachments {}: not a folder", d.display()),
            false,
        );
    }
    if evidence.is_some() == settings_keys.is_empty() {
        refuse("--evidence and --settings-key go together")
    }
    // One byte past the limit is enough for the check to refuse it.
    let most = decision_file::FILE_MAX as u64 + 1;
    let read = |name: &str| {
        let mut bytes = Vec::new();
        std::fs::File::open(name)
            .and_then(|f| std::io::Read::read_to_end(&mut std::io::Read::take(f, most), &mut bytes))
            .map(|_| bytes)
            .map_err(|e| format!("{name}: {e}"))
    };
    let bytes = match read(&file) {
        Ok(b) => b,
        Err(e) => return io_error(&e, false),
    };
    let evidence = match evidence.as_deref().map(read).transpose() {
        Ok(file) => file.map(|file| seam_verify::evidence::Evidence {
            file,
            settings_keys,
        }),
        Err(e) => return io_error(&e, false),
    };
    let pins = decision_file::Pins {
        archive_keys,
        issuer,
        tsa_roots,
        attachments,
    };
    let report = decision_file::check_with_evidence(&bytes, &pins, evidence.as_ref(), now_secs());
    print!("{report}");
    ExitCode::from(report.exit_code())
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = argv.first().map(String::as_str) else {
        usage()
    };
    if matches!(cmd, "-h" | "--help") {
        usage();
    }
    if cmd == "decision" {
        return cmd_decision(&argv[1..]);
    }

    let mut json = false;
    // Repeatable: one `--issuer` per trusted AID, so a chain spanning an issuer-key rotation (attestations
    // from the retired key AND the new one) can be authenticated end-to-end. One --issuer behaves as before.
    let mut issuers: Vec<String> = Vec::new();
    let mut positional: Option<String> = None;
    // Anchored start (spec clause (f)): exactly one anchor seeds a start, so a second `--from-anchor`
    // is refused loudly, the same shape as a second positional FILE below — silently keeping the LAST
    // one would seed a start the caller never actually asked for.
    let mut from_anchor: Option<String> = None;
    // Truncation check (seam-sdk#140): exactly one independently-held anchor to check the window's
    // reach against, same one-wins-loudly shape as `from_anchor` above.
    let mut expect_anchor: Option<String> = None;
    // `--allow-uncovered`: chain only, with `--issuer`, never with `--json` (checked below, before any
    // verification runs, so a rejected combination never reaches stdout).
    let mut allow_uncovered = false;
    // `commitment` only: the decision the record is bound to, and the namespace a person's decision names.
    let mut decision: Option<String> = None;
    let mut namespace: Option<String> = None;
    // `commitment` and `bundle`: a rights stamp to compare with the contexts the decision names.
    let mut stamp: Option<String> = None;

    let mut it = argv[1..].iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--json" => json = true,
            "--allow-uncovered" => allow_uncovered = true,
            "--issuer" => match it.next() {
                Some(v) => issuers.push(v.clone()),
                None => {
                    eprintln!("seam-verify: --issuer requires an AID");
                    usage();
                }
            },
            "--from-anchor" => match it.next() {
                Some(v) => {
                    if from_anchor.is_some() {
                        eprintln!(
                            "seam-verify: --from-anchor given twice — exactly one anchor seeds a start"
                        );
                        usage();
                    }
                    from_anchor = Some(v.clone());
                }
                None => {
                    eprintln!("seam-verify: --from-anchor requires a FILE");
                    usage();
                }
            },
            "--expect-anchor" => match it.next() {
                Some(v) => {
                    if expect_anchor.is_some() {
                        eprintln!(
                            "seam-verify: --expect-anchor given twice — exactly one anchor checks \
                             the window's reach"
                        );
                        usage();
                    }
                    expect_anchor = Some(v.clone());
                }
                None => {
                    eprintln!("seam-verify: --expect-anchor requires a FILE");
                    usage();
                }
            },
            "--decision" | "--namespace" | "--stamp" => {
                let slot = match a.as_str() {
                    "--decision" => &mut decision,
                    "--namespace" => &mut namespace,
                    _ => &mut stamp,
                };
                match it.next() {
                    Some(v) if slot.is_none() => *slot = Some(v.clone()),
                    Some(_) => {
                        eprintln!("seam-verify: {a} given twice");
                        usage();
                    }
                    None => {
                        eprintln!("seam-verify: {a} requires a value");
                        usage();
                    }
                }
            }
            "-h" | "--help" => usage(),
            o if o.starts_with('-') && o != "-" => {
                eprintln!("seam-verify: unknown option '{o}'");
                usage();
            }
            o => match positional {
                // A second input file is ambiguous — silently keeping the LAST one would verify a file
                // the caller never asked about, under a green banner. Refuse loudly instead.
                Some(ref first) => {
                    eprintln!(
                        "seam-verify: more than one input file given ('{first}' and '{o}') — \
                         exactly one FILE is accepted"
                    );
                    usage();
                }
                None => positional = Some(o.to_owned()),
            },
        }
    }

    if !matches!(cmd, "commitment" | "bundle") && stamp.is_some() {
        eprintln!("seam-verify: --stamp is a flag of commitment and bundle");
        usage();
    }
    let stamp = match read_stamp(stamp.as_deref()) {
        Ok(s) => s,
        Err(e) => return io_error(&e, json),
    };
    if cmd != "commitment" && (decision.is_some() || namespace.is_some()) {
        eprintln!("seam-verify: --decision / --namespace are commitment-only flags");
        usage();
    }
    match cmd {
        "chain" => match positional {
            Some(p) => {
                if from_anchor.is_some() && issuers.is_empty() {
                    eprintln!(
                        "seam-verify: --from-anchor requires --issuer — the anchor is verified against \
                         the pinned AID before it is trusted; an unsigned or wrong-issuer anchor is \
                         REFUSED, never silently seeded"
                    );
                    usage();
                }
                if expect_anchor.is_some() && issuers.is_empty() {
                    eprintln!(
                        "seam-verify: --expect-anchor requires --issuer — an unvalidated anchor \
                         proves nothing either way, so it is verified against the pinned AID before \
                         the window is checked against it"
                    );
                    usage();
                }
                // Never with --json: an automated caller must not be able to get a green, or a
                // parseable "verified", over an entry whose content was never checked.
                if allow_uncovered && json {
                    eprintln!(
                        "seam-verify: --allow-uncovered is a human diagnostic report only; it never \
                         pairs with --json"
                    );
                    usage();
                }
                // Stricter than the runtime, which accepts it as a no-op: without --issuer nothing is
                // recomputed, so there is nothing for it to allow.
                if allow_uncovered && issuers.is_empty() {
                    eprintln!(
                        "seam-verify: --allow-uncovered requires --issuer — only --issuer recomputes \
                         entries, so without it there is nothing uncovered to report"
                    );
                    usage();
                }
                cmd_chain(
                    &p,
                    json,
                    &issuers,
                    from_anchor.as_deref(),
                    expect_anchor.as_deref(),
                    allow_uncovered,
                )
            }
            None => {
                eprintln!("seam-verify: chain requires a FILE (or '-')");
                usage();
            }
        },
        "erasure-cert" => {
            if from_anchor.is_some() {
                eprintln!("seam-verify: --from-anchor is a chain-only flag");
                usage();
            }
            if expect_anchor.is_some() {
                eprintln!("seam-verify: --expect-anchor is a chain-only flag");
                usage();
            }
            if allow_uncovered {
                eprintln!("seam-verify: --allow-uncovered is a chain-only flag");
                usage();
            }
            // A certificate names exactly ONE signer; repeatable --issuer is a chain-only affordance for
            // key rotation. Anything but exactly one pin here is a usage error.
            let (Some(p), [i]) = (positional, issuers.as_slice()) else {
                eprintln!(
                    "seam-verify: erasure-cert requires a FILE and exactly one --issuer <AID>"
                );
                usage();
            };
            cmd_cert(&p, i, json)
        }
        "bundle" => {
            if from_anchor.is_some() || expect_anchor.is_some() {
                eprintln!(
                    "seam-verify: bundle takes its anchor from the bundle's own anchor.json; \
                     --from-anchor/--expect-anchor are chain-only flags"
                );
                usage();
            }
            // A bundle's chain step always refuses an uncovered entry; there is no diagnostic mode.
            if allow_uncovered {
                eprintln!("seam-verify: --allow-uncovered is a chain-only flag");
                usage();
            }
            // Like a certificate, a bundle names exactly ONE issuer, and the pin must be that issuer.
            let (Some(p), [i]) = (positional, issuers.as_slice()) else {
                eprintln!("seam-verify: bundle requires a DIR and exactly one --issuer <AID>");
                usage();
            };
            cmd_bundle(&p, i, stamp.as_deref(), json)
        }
        "commitment" => {
            if from_anchor.is_some() || expect_anchor.is_some() || allow_uncovered {
                eprintln!(
                    "seam-verify: --from-anchor, --expect-anchor and --allow-uncovered are chain-only flags"
                );
                usage();
            }
            let (Some(p), [i]) = (positional, issuers.as_slice()) else {
                eprintln!("seam-verify: commitment requires a FILE and exactly one --issuer <AID>");
                usage();
            };
            cmd_commitment(
                &p,
                i,
                decision.as_deref(),
                namespace.as_deref(),
                stamp.as_deref(),
                json,
            )
        }
        o => {
            eprintln!("seam-verify: unknown command '{o}'");
            usage();
        }
    }
}
