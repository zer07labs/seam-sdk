//! The evidence file beside one decision (`seam.evidence.v1`): the signed settings that the sealed record names, and the
//! model's answer under the keys of those settings.
//!
//! The service writes the file, so nothing in it is believed because it says so. What is looked for comes from the verified
//! record: its decision id (tenant, flow, environment), the hash of the governing document, and the hash of the settings in
//! the sealed answer. What signs a settings document comes from the caller (`--settings-key`).
//!
//! | document | named by | signed message before its bytes |
//! |---|---|---|
//! | governing | the record | `seam-config-tenant.v1\n<tenant>\n` |
//! | settings of the environment | the sealed answer, or the governing document (`decisions.envs.<env>.doc_sha256`) | `seam-config-decisions.v1\n<tenant>\n<env>\n` |
//! | gate policy of the flow | the governing document (`decisions.envs.<env>.gate_policies.<flow>`) | `seam-gate-policy.v1\n<tenant>\n<env>\n` |
//!
//! A document's name is the SHA-256 of its bytes, its signature is Ed25519, and the one who names it says which of the three
//! it is. The governing document holds the keys of the model's answers (`gate_response.envs.<env>`). The record does not say
//! the answer's domain, so each domain that the verified settings name for the flow is tried: the signature is over it.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::commitment::{b64url_strict, parse_no_duplicate_keys};
use crate::decision_file::{utc, Report, FILE_MAX};
use crate::gate_answer::sealable_answer;
use crate::gate_answer_v4::{
    compact_form, jcs, read_compact_gate_answer_v4, GateAnswerBinds, GateAnswerContext,
    GateAnswerKey, GateAnswerV4,
};
use crate::proof::hex_decode;
use crate::stage_b::VerifiedRecordEntryV7;
use crate::verify::{ed25519_verify_strict, hex};

const FORMAT: &str = "seam.evidence.v1";
/// The keys of the public examples, whose private halves anyone can have.
const EXAMPLE_KEYS: [&str; 2] = ["ed25519:7da4e6eb1ec4924e", "ed25519:3b1fe1ababe02d02"];

/// What the caller gives to check the model's answer and the settings of a decision.
#[derive(Debug, Clone)]
pub struct Evidence {
    /// The evidence file.
    pub file: Vec<u8>,
    /// The keys that may sign settings (Ed25519).
    pub settings_keys: BTreeSet<[u8; 32]>,
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Governing,
    Settings,
    GatePolicy,
}

impl Kind {
    fn words(self) -> &'static str {
        match self {
            Self::Governing => "the governing document",
            Self::Settings => "the settings of the environment",
            Self::GatePolicy => "the gate policy of the flow",
        }
    }

    fn signed(self, tenant: &str, env: &str, bytes: &str) -> String {
        match self {
            Self::Governing => format!("seam-config-tenant.v1\n{tenant}\n{bytes}"),
            Self::Settings => format!("seam-config-decisions.v1\n{tenant}\n{env}\n{bytes}"),
            Self::GatePolicy => format!("seam-gate-policy.v1\n{tenant}\n{env}\n{bytes}"),
        }
    }
}

/// Checks the evidence beside a verified record. The returned lines are for after the decision, and only when nothing failed.
pub(crate) fn check(v: &VerifiedRecordEntryV7, e: &Evidence, r: &mut Report) -> Vec<String> {
    let mut lines = Vec::new();
    let doc = match read(v, &e.file) {
        Ok(doc) => doc,
        Err(why) => {
            r.fail("evidence", why);
            return lines;
        }
    };
    let (tenant, flow) = (v.decision_id.tenant(), v.decision_id.flow_id());
    let env = v.decision_id.placement().env().as_str();
    let mut settings = match Settings::read(&doc["settings"], tenant, env, &e.settings_keys) {
        Ok(s) => s,
        Err(why) => {
            r.fail("evidence", why);
            return lines;
        }
    };
    lines.push("evidence: for this decision and this tenant".into());

    let gate = v.record.gate_v2.as_ref().map(|(g, _)| g);
    let sealed = gate
        .and_then(|g| g.block())
        .map(|(tag, payload)| sealable_answer(tag, payload).map(|b| (b, compact_form(b))));
    // `None`: no answer is in the record. The form of one under this tag was checked with the record.
    let answer = match &sealed {
        Some(Ok((bytes, Ok(answer)))) => Some((*bytes, answer)),
        _ => None,
    };

    let governing = v.record.commitment.governing_doc_sha256.as_deref().map(hex);
    let governing = match governing {
        Some(h) => settings.document(&h, "the record", Kind::Governing, r, &mut lines),
        None => {
            r.unchecked
                .push("settings: the record names no governing document".into());
            settings.whole = false;
            None
        }
    };
    let mut for_domains = Vec::new();
    let outage = gate.and_then(|g| g.v4());
    let of_answer = answer
        .and_then(|(_, a)| hash_name(&a["config"]["doc_sha256"]))
        .or_else(|| outage.map(|o| hex(&o.settings_digest)));
    if let Some(h) = of_answer {
        for_domains.push((
            settings.document(&h, "the record", Kind::Settings, r, &mut lines),
            "config",
        ));
    }
    if let Some(g) = &governing {
        let section = &g["decisions"]["envs"][env];
        for (name, kind, root) in [
            (&section["doc_sha256"], Kind::Settings, "config"),
            (&section["gate_policies"][flow], Kind::GatePolicy, "policy"),
        ] {
            if name.is_null() {
                continue;
            }
            let by = "the governing document";
            let found = match hash_name(name) {
                Some(h) => settings.document(&h, by, kind, r, &mut lines),
                None => {
                    r.fail(
                        "settings",
                        format!("{by} names {} by something that is no hash", kind.words()),
                    );
                    None
                }
            };
            for_domains.push((found, root));
        }
    }
    settings.not_named(r);

    match (answer, &sealed, outage) {
        (Some((bytes, answer)), ..) => {
            let all_held = for_domains.iter().all(|(d, _)| d.is_some());
            let mut domains = BTreeSet::new();
            for (d, root) in &for_domains {
                let Some(d) = d else { continue };
                domains.extend(names(match *root {
                    "config" => &d["config"]["flows"][flow]["domains"],
                    _ => &d["policy"]["domains"],
                }));
            }
            check_answer(v, bytes, &governing, &domains, all_held, r, &mut lines);
            certificates(&doc["certificate"], hash_name(&answer["certificate_id"]), r);
        }
        (None, Some(_), _) => r.unchecked.push(
            "answer: the record holds one in a form that this version does not read".into(),
        ),
        (None, None, Some(_)) => r.unchecked.push(
            "answer: there is none in the record; the server states that the model was out, and this is not checked"
                .into(),
        ),
        (None, None, None) if gate.is_some() => r
            .unchecked
            .push("answer: there is none in the record; the server states that the model gave none".into()),
        (None, None, None) => r
            .unchecked
            .push("answer: there is none in the record, which names no model".into()),
    }
    if answer.is_none() {
        certificates(&doc["certificate"], None, r);
    }
    lines.push(
        "note: the outcomes and the columns in the evidence are the service's own statement; they are not checked"
            .into(),
    );
    lines.push(
        "note: a signed answer shows what the model said and under which settings, not that it was correct"
            .into(),
    );
    lines
}

/// The evidence, when it is for the decision of the record.
fn read(v: &VerifiedRecordEntryV7, file: &[u8]) -> Result<Value, String> {
    if file.len() > FILE_MAX {
        return Err("larger than 64 MiB".into());
    }
    let doc = parse_no_duplicate_keys(file)?;
    if doc["format"] != FORMAT {
        return Err(format!("`format` is not {FORMAT}"));
    }
    let id = v.decision_id.to_string();
    if doc["decision_id"] != *id {
        return Err(format!("it is for another decision, not for {id}"));
    }
    let tenant = v.decision_id.tenant();
    if doc["tenant"] != *tenant {
        return Err(format!("it is for another tenant, not for {tenant}"));
    }
    Ok(doc)
}

/// `sha256:<64 hex>` as the 64 digits.
fn hash_name(v: &Value) -> Option<String> {
    let h = v.as_str()?.strip_prefix("sha256:")?;
    (hex_decode(h)?.len() == 32).then(|| h.to_owned())
}

/// The names of a list, or of an object's members.
fn names(v: &Value) -> Vec<String> {
    match v {
        Value::Object(m) => m.keys().cloned().collect(),
        Value::Array(a) => a
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

/// Why the writer left a part out, in its own words.
fn why(part: &Value) -> String {
    match part["why"].as_str() {
        Some(why) => format!("not in the evidence; its writer says: {why}"),
        None => "not in the evidence".into(),
    }
}

// ----- the settings ----------------------------------------------------------------------------------

struct Settings<'a> {
    tenant: &'a str,
    env: &'a str,
    keys: &'a BTreeSet<[u8; 32]>,
    given: BTreeMap<&'a str, &'a Value>,
    /// What was looked for and as what, and what it is when it holds.
    seen: BTreeMap<String, (Kind, Option<Value>)>,
    /// Every document that was looked for holds, so every name in them is known.
    whole: bool,
}

impl<'a> Settings<'a> {
    fn read(
        part: &'a Value,
        tenant: &'a str,
        env: &'a str,
        keys: &'a BTreeSet<[u8; 32]>,
    ) -> Result<Self, String> {
        let mut given = BTreeMap::new();
        let list = match &part["documents"] {
            Value::Null => &[][..],
            Value::Array(a) => a,
            _ => return Err("`settings.documents` is not a list".into()),
        };
        for d in list {
            let hash = d["sha256"].as_str().unwrap_or_default();
            if hex_decode(hash).is_none_or(|h| h.len() != 32) {
                return Err(
                    "a settings document has no `sha256` of 64 lowercase hex digits".into(),
                );
            }
            if given.insert(hash, d).is_some() {
                return Err(format!("the settings document {hash} is in it twice"));
            }
        }
        Ok(Self {
            tenant,
            env,
            keys,
            given,
            seen: BTreeMap::new(),
            whole: true,
        })
    }

    /// The document with this name, when it is given and holds. Says so, or what is wrong, once for each document.
    fn document(
        &mut self,
        hash: &str,
        by: &str,
        kind: Kind,
        r: &mut Report,
        lines: &mut Vec<String>,
    ) -> Option<Value> {
        let what = format!("settings {hash}");
        if let Some((as_kind, seen)) = self.seen.get(hash) {
            if *as_kind == kind {
                return seen.clone();
            }
            // Its signature was checked as the other one.
            let (one, two) = (as_kind.words(), kind.words());
            r.fail(&what, format!("it is named as {one} and as {two}"));
            self.whole = false;
            return None;
        }
        let about = format!("{}, named by {by}", kind.words());
        let given = self.given.get(hash).copied().unwrap_or(&Value::Null);
        let found = if given["here"] == true {
            match self.read_signed(hash, given, kind) {
                Ok((doc, key)) => {
                    lines.push(format!(
                        "{what}: OK, {about}, signed by the settings key {}",
                        hex(&key)
                    ));
                    Some(doc)
                }
                Err(why) => {
                    r.fail(&what, format!("{why} ({about})"));
                    None
                }
            }
        } else {
            r.unchecked.push(format!("{what}: {about}: {}", why(given)));
            None
        };
        self.whole &= found.is_some();
        self.seen.insert(hash.to_owned(), (kind, found.clone()));
        found
    }

    fn read_signed(
        &self,
        hash: &str,
        given: &Value,
        kind: Kind,
    ) -> Result<(Value, [u8; 32]), &'static str> {
        let bytes = given["bytes"].as_str().ok_or("it has no `bytes`")?;
        if hex(&Sha256::digest(bytes)) != hash {
            return Err("its bytes do not have this hash");
        }
        let sig = given["sig_hex"].as_str().and_then(hex_decode);
        let sig: [u8; 64] = sig
            .and_then(|s| s.try_into().ok())
            .ok_or("`sig_hex` is not a signature of 64 bytes")?;
        let message = kind.signed(self.tenant, self.env, bytes);
        let signed = |key: &&[u8; 32]| {
            ed25519_dalek::VerifyingKey::from_bytes(key)
                .is_ok_and(|k| ed25519_verify_strict(&k, message.as_bytes(), &sig))
        };
        let key = self.keys.iter().find(signed);
        let key = key.ok_or("its signature does not verify under --settings-key")?;
        let doc = parse_no_duplicate_keys(bytes.as_bytes())
            .map_err(|_| "its signature holds, but it is not JSON with each member once")?;
        Ok((doc, *key))
    }

    /// Documents that were given and that nothing here named.
    fn not_named(&self, r: &mut Report) {
        for hash in self.given.keys().filter(|h| !self.seen.contains_key(**h)) {
            let what = format!("settings {hash}");
            if self.whole {
                let why = "neither the record nor a document that it names names this one";
                r.fail(&what, why);
            } else {
                r.unchecked.push(format!(
                    "{what}: nothing that was checked names it, and a document that could is missing"
                ));
            }
        }
    }
}

// ----- the answer ------------------------------------------------------------------------------------

/// The keys of the model's answers in the governing document: `Ok(None)` when it has none for this environment. The whole
/// list is read, as its other readers do: something wrong in it leaves no key at all.
fn answer_keys(governing: &Value, env: &str) -> Result<Option<Vec<GateAnswerKey>>, &'static str> {
    const BAD: &str = "its list of answer keys is not in the one form of it";
    let section = &governing["gate_response"];
    if section["v"] != 1 {
        return Ok(None);
    }
    let envs = section["envs"].as_object().ok_or(BAD)?;
    if section.as_object().is_none_or(|m| m.len() != 2) {
        return Err(BAD);
    }
    let (mut ids, mut found) = (BTreeSet::new(), None);
    for (name, list) in envs {
        let list = list.as_array().filter(|l| (1..=8).contains(&l.len()));
        let known = matches!(name.as_str(), "live" | "sandbox");
        let mut keys: Vec<GateAnswerKey> = Vec::new();
        for k in list.filter(|_| known).ok_or(BAD)? {
            let k = answer_key(k).ok_or(BAD)?;
            if EXAMPLE_KEYS.contains(&k.key_id.as_str()) {
                return Err("it lists a public example key as a key of answers");
            }
            let order = |k: &GateAnswerKey| (k.not_before_ms, k.key_id.clone());
            let in_order = keys.last().is_none_or(|last| order(last) < order(&k));
            if !in_order || !ids.insert(k.key_id.clone()) {
                return Err(BAD);
            }
            keys.push(k);
        }
        if name == env {
            found = Some(keys);
        }
    }
    Ok(found)
}

fn answer_key(k: &Value) -> Option<GateAnswerKey> {
    let public_key: [u8; 32] = b64url_strict(k["public_key"].as_str()?)?.try_into().ok()?;
    let key_id = format!("ed25519:{}", &hex(&Sha256::digest(public_key))[..16]);
    let not_before_ms = k["not_before_ms"].as_u64()?;
    let not_after_ms = match k.get("not_after_ms")? {
        Value::Null => None,
        end => Some(end.as_u64().filter(|end| *end > not_before_ms)?),
    };
    (k.as_object()?.len() == 4 && k["key_id"] == *key_id).then_some(GateAnswerKey {
        key_id,
        public_key,
        not_before_ms,
        not_after_ms,
    })
}

fn check_answer(
    v: &VerifiedRecordEntryV7,
    bytes: &[u8],
    governing: &Option<Value>,
    domains: &BTreeSet<String>,
    all_held: bool,
    r: &mut Report,
    lines: &mut Vec<String>,
) {
    let (id, env) = (&v.decision_id, v.decision_id.placement().env().as_str());
    let Some(governing) = governing else {
        return r.unchecked.push(
            "answer: not checked, because the governing document with its keys was not".into(),
        );
    };
    let keys = match answer_keys(governing, env) {
        Ok(Some(keys)) => keys,
        Ok(None) => {
            return r.unchecked.push(format!(
                "answer: not checked, because the governing document has no list of answer keys for {env} that this \
                 version reads"
            ))
        }
        Err(why) => {
            let hash = v.record.commitment.governing_doc_sha256.as_deref();
            return r.fail(&format!("settings {}", hex(hash.unwrap_or_default())), why);
        }
    };
    let attempt_id = id.to_string();
    let mut refused = None;
    for domain in domains {
        let context = GateAnswerContext {
            tenant: id.tenant(),
            env,
            flow_id: id.flow_id(),
            domain,
            attempt_id: &attempt_id,
        };
        match read_compact_gate_answer_v4(bytes, &context, &keys) {
            Ok(a) => return show(&a, domain, v, lines),
            // A wrong domain is a wrong signature: another reason says more.
            Err(e) if refused.is_none() || e.rule() != "signature" => refused = Some(e),
            Err(_) => {}
        }
    }
    let rule = refused.map(|e| e.rule());
    // A key that is not there is not there for any domain.
    if !all_held && matches!(rule, None | Some("signature")) {
        return r.unchecked.push(
            "answer: it holds for no domain of the settings that were checked, and others that could name its domain \
             are missing"
                .into(),
        );
    }
    r.fail(
        "answer",
        match rule {
            None => "the signed settings name no domain for this flow".to_owned(),
            Some("signature") => {
                "its signature holds for none of the flow's domains under the keys in the signed settings".to_owned()
            }
            Some("key_not_in_force") => {
                "it names a key that the signed settings do not list for its time".to_owned()
            }
            Some(rule) => format!("signed, but not an answer that may be used ({rule})"),
        },
    );
}

/// What a verified answer says.
fn show(a: &GateAnswerV4, domain: &str, v: &VerifiedRecordEntryV7, lines: &mut Vec<String>) {
    let text = |v: &Value| v.as_str().unwrap_or("none").to_owned();
    let at = a.full.signature.signed_at_ms;
    lines.push(format!(
        "answer: OK, signed by {} at {} for the domain {domain}",
        a.full.signature.key_id,
        utc(at / 1000)
    ));
    let mut line = |name: &str, text: String| lines.push(format!("  {name:<12}: {text}"));
    let (ins, score) = (&a.answer["instruction"], &a.answer["score"]);
    let by = text(&ins["authority"]);
    line(
        "instruction",
        match &a.option {
            Some(option) => format!("{option} (by {by})"),
            None => format!("{} (by {by}); it names no option", text(&ins["kind"])),
        },
    );
    line(
        "binds",
        match a.binds {
            Some(GateAnswerBinds::Model) => "the model's option, inside the customer's limits",
            Some(GateAnswerBinds::Rule) => "the option of a rule",
            None => "nothing: no option was binding",
        }
        .into(),
    );
    line(
        "model",
        if score.is_null() {
            format!("no score ({})", text(&a.answer["no_score_reason"]))
        } else {
            let bar = match score["threshold"].as_f64() {
                Some(t) => format!(", threshold {t}"),
                None => String::new(),
            };
            format!(
                "{}, probability {}{bar}",
                text(&score["option"]),
                score["probability"]
            )
        },
    );
    line("release", text(&a.answer["model_release"]));
    let kind = v.record.gate_v2.as_ref().and_then(|(g, _)| g.seal_kind());
    line("sealed as", kind.map_or("none", |k| k.as_str()).to_owned());
    line(
        "certificate",
        match hash_name(&a.answer["certificate_id"]) {
            Some(h) => format!("sha256:{h}"),
            None => "none named".into(),
        },
    );
}

// ----- the certificates ------------------------------------------------------------------------------

/// The certificate of the answer is only looked up by its hash, over the canonical form of the whole document. Its signature
/// is the published `decision-cert` tool's.
fn certificates(part: &Value, named: Option<String>, r: &mut Report) {
    let given = match &part["certificates"] {
        Value::Null => &[][..],
        Value::Array(a) => a,
        _ => return r.fail("evidence", "`certificate.certificates` is not a list"),
    };
    let name = named.map(|h| format!("sha256:{h}"));
    if let Some(name) = &name {
        let what = format!("certificate {name}");
        let of_it: Vec<&Value> = given.iter().filter(|c| c["id"] == **name).collect();
        match of_it[..] {
            [c] if c["here"] == true => {
                let doc = c["document"].as_str().unwrap_or_default();
                if certificate_id(doc).as_ref() == Some(name) {
                    r.unchecked.push(format!(
                        "{what}: the evidence holds this document; its own signature is not checked here, use \
                         `decision-cert verify`"
                    ));
                } else {
                    r.fail(&what, "the document given does not have this hash");
                }
            }
            [] => r.unchecked.push(format!("{what}: not in the evidence")),
            [c] => r.unchecked.push(format!("{what}: {}", why(c))),
            _ => r.fail(&what, "it is in the evidence twice"),
        }
    }
    let is_named = |c: &Value| name.as_ref().is_some_and(|n| c["id"] == **n);
    let others = given.iter().filter(|c| !is_named(c));
    let others = others
        .filter(|c| c["here"] != false || !c["document"].is_null())
        .count();
    if others > 0 {
        r.unchecked.push(format!(
            "certificate: {others} more in the evidence that the answer does not name"
        ));
    }
}

fn certificate_id(document: &str) -> Option<String> {
    let doc = parse_no_duplicate_keys(document.as_bytes()).ok()?;
    let mut canonical = String::new();
    jcs(&doc, &mut canonical);
    Some(format!("sha256:{}", hex(&Sha256::digest(canonical))))
}
