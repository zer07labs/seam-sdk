//! The signed answer of decision-api, version 4 (`decision-api-gate-response.v4`): a full reader.
//!
//! It reads both forms, the full JSON one and the compact one that a record holds, checks the signature under
//! keys that the caller trusts, and then every rule of the format. An answer is returned only when all of it
//! holds; otherwise [`GateAnswerRefused`] names the first rule that failed. Vectors:
//! `conformance/answer-v4/vectors.json`:
//!
//! ```text
//! leaf    = SHA-256(JCS(answer))
//! node    = SHA-256(0x01 ‖ left ‖ right)                       (the tree has the shape of RFC 6962)
//! message = "decision-api-gate-response.v4" ‖ 0x0A ‖ root[32] ‖ u8(count) ‖ be64(signed_at_ms)
//! ```
//!
//! The compact bytes are decoded to the same answer and written as JCS again, so both forms go through the
//! same checks. **A model's option binds only inside the customer's signed limits.**

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::commitment::b64url_strict;
use crate::proof::hex_decode;
use crate::stage_b::DecisionIdV2;
use crate::verify::hex;

/// The answer's `format`, and the first bytes of the signed message.
pub const GATE_ANSWER_V4_FORMAT: &str = "decision-api-gate-response.v4";
/// The first two bytes of the compact form.
pub const GATE_COMPACT_PREFIX_V4: [u8; 2] = [0xD2, 0x04];

const MAX_INT: u64 = (1 << 53) - 1;
const MAX_WINDOW_MS: u64 = 3_600_000;
const INTERIM: &str = "interim_rule:";

/// An answer that is not decision-api's, or that nobody may use: the first check that failed. `compact_tag`,
/// `compact_form`, `envelope`, `anchor`, `key_not_in_force` and `signature` say that it is not decision-api's
/// answer; every other name, that it is one nobody may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateAnswerRefused(&'static str);

impl GateAnswerRefused {
    pub fn rule(self) -> &'static str {
        self.0
    }
}

impl std::fmt::Display for GateAnswerRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "gate answer refused: {}", self.0)
    }
}
impl std::error::Error for GateAnswerRefused {}

type Checked<T> = Result<T, GateAnswerRefused>;

/// One key the caller trusts for answers of this tenant and env. It is in force from `not_before_ms` until
/// just before `not_after_ms` (`None`: no end).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateAnswerKey {
    pub key_id: String,
    pub public_key: [u8; 32],
    pub not_before_ms: u64,
    pub not_after_ms: Option<u64>,
}

/// What the compact form leaves out, taken from the record that holds it. With a wrong value another answer
/// comes out, and its signature fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateAnswerContext<'a> {
    pub tenant: &'a str,
    pub env: &'a str,
    pub flow_id: &'a str,
    pub domain: &'a str,
    pub attempt_id: &'a str,
}

/// The full form of an answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateAnswerFull {
    pub answer_jcs: String,
    pub anchor: GateAnswerAnchor,
    pub signature: GateAnswerSignature,
}

/// The place of the answer in the batch it was signed in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateAnswerAnchor {
    pub leaf_index: u8,
    pub leaf_sha256: String,
    pub path: Vec<String>,
    pub root_sha256: String,
}

/// decision-api's signature over the batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateAnswerSignature {
    pub root_sha256: String,
    pub count: u8,
    pub signed_at_ms: u64,
    pub key_id: String,
    pub sig: String,
}

/// Whose option the agent must follow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateAnswerBinds {
    /// The model's, inside the customer's limits.
    Model,
    /// A rule's, under a certificate.
    Rule,
}

impl GateAnswerBinds {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Model => "model",
            Self::Rule => "rule",
        }
    }
}

/// An answer that passed every check. `answer` is the signed JSON object, `full` its full form, `option` what
/// the agent must do when something binds.
#[derive(Debug, Clone, PartialEq)]
pub struct GateAnswerV4 {
    pub answer: Value,
    pub reference: String,
    pub binds: Option<GateAnswerBinds>,
    pub option: Option<String>,
    pub full: GateAnswerFull,
}

fn need(ok: bool, rule: &'static str) -> Checked<()> {
    if ok {
        Ok(())
    } else {
        Err(GateAnswerRefused(rule))
    }
}

const KEYS: [&str; 35] = [
    "format",
    "tenant",
    "env",
    "flow_id",
    "domain",
    "attempt_id",
    "ask_id",
    "prepare_id",
    "inputs_hash",
    "unit",
    "action",
    "outcome",
    "route_reason",
    "path",
    "instruction",
    "status",
    "explore",
    "score",
    "model_release",
    "manifest_hash",
    "model_observed",
    "identity_binding",
    "certificate_id",
    "config",
    "policy_digest",
    "prereg_digest",
    "lifecycle",
    "hold_reason",
    "answered_at_ms",
    "execute_by_ms",
    "control_gen",
    "waiting_case",
    "no_score_reason",
    "limits",
    "subject_tags",
];
const NESTED: [(&str, &[&str]); 6] = [
    ("unit", &["source", "digest", "unit_key_id"]),
    ("instruction", &["kind", "option", "authority"]),
    ("explore", &["arm", "propensity_bp", "experiment_id"]),
    ("score", &["option", "probability", "threshold", "segment"]),
    ("config", &["rev", "doc_sha256"]),
    (
        "limits",
        &["result", "version", "key_id", "share_draw", "check_draw"],
    ),
];

// The compact form's lists. Their order is part of the format, and they never grow.
const SOURCES: &[&str] = &["decision_id", "business_event_id"];
const ACTIONS: &[&str] = &["automate", "advise", "route", "refused"];
const KINDS: &[&str] = &["delegate", "option", "escalate", "refuse"];
const PATHS: &[&str] = &["certified", "explore", INTERIM, "model_limits"];
const ARMS: &[&str] = &["explore", "control"];
const NO_SCORE: &[&str] = &[
    "scorer_failed",
    "rule",
    "draws_stopped",
    "refused",
    "not_asked",
];
const ROUTE_REASONS: &[&str] = &[
    "rule",
    "uncertified",
    "below_threshold",
    "cannot_tell",
    "option_not_automated",
    "drift_hold",
    "outcome_hold",
    "certificate_expired",
    "certificate_model_mismatch",
    "require_calibration",
    "cost",
    "cost_field_missing",
    "capacity_deferred",
    "model_failed",
    "outside_limits",
    "waiting_case",
];
const RULES: &[&str] = &["own_rule", "follow_model", "escalate"];
const AUTHORITIES: &[&str] = &[
    "certificate",
    "exploration",
    "interim_rule",
    "rule",
    "control",
    "model_limits",
];
const STATUSES: &[&str] = &[
    "answered",
    "score_unavailable",
    "explore_skipped",
    "cap_exhausted",
    "paused",
    "withdrawn",
];
const LIFECYCLES: &[&str] = &["setup", "settling", "certified", "held", "lapsed"];
const HOLDS: &[&str] = &["outcome_hold", "drift_hold"];
const BINDINGS: &[&str] = &["pinned", "alias", "unobservable"];
const RESULTS: &[&str] = &[
    "inside",
    "no_limits",
    "not_checked",
    "other_release",
    "answer_not_allowed",
    "below_bar",
    "over_amount",
    "amount_unreadable",
    "outside_share",
    "held_back",
];

fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
fn after<'a>(s: &'a str, prefix: &str) -> &'a str {
    s.strip_prefix(prefix).unwrap_or("")
}
fn is_id(s: &str) -> bool {
    let good = |b: u8| b.is_ascii_alphanumeric() || b"._:-".contains(&b);
    (1..=128).contains(&s.len()) && s.bytes().all(good)
}
fn is_reason(s: &str) -> bool {
    let good = |b: u8| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_');
    s.len() <= 64 && s.starts_with(|c: char| c.is_ascii_lowercase()) && s.bytes().all(good)
}
fn is_hash(s: &str) -> bool {
    lower_hex(after(s, "sha256:"), 64)
}
fn is_uuid7(s: &str) -> bool {
    let p: Vec<&str> = s.split('-').collect();
    p.len() == 5
        && p.iter().zip([8, 4, 4, 4, 12]).all(|(x, n)| lower_hex(x, n))
        && p[2].starts_with('7')
        && p[3].starts_with(['8', '9', 'a', 'b'])
}
fn is_tag(s: &str) -> bool {
    let parts = after(s, "hmac-sha256:").split_once(':');
    parts.is_some_and(|(number, tag)| lower_hex(number, 8) && lower_hex(tag, 64))
}
fn is_draw_key(s: &str) -> bool {
    lower_hex(after(s, "hmac-sha256:"), 16)
}
fn is_key_id(s: &str) -> bool {
    lower_hex(after(s, "ed25519:"), 16)
}
fn is_label(s: &str) -> bool {
    !s.is_empty() && s.chars().count() <= 128 && !s.chars().any(char::is_control)
}
fn is_path(s: &str) -> bool {
    matches!(s, "certified" | "explore" | "model_limits") || is_reason(after(s, INTERIM))
}

/// The answer's fields. A field that is not there, or is of another kind, reads as `None`.
#[derive(Clone, Copy)]
struct View<'a>(&'a Value);

impl<'a> View<'a> {
    fn sub(self, k: &str) -> View<'a> {
        View(&self.0[k])
    }
    fn text(self, k: &str) -> Option<&'a str> {
        self.0[k].as_str()
    }
    fn int(self, k: &str) -> Option<u64> {
        self.0[k].as_u64().filter(|n| *n <= MAX_INT)
    }
    fn share(self, k: &str) -> Option<f64> {
        self.0[k].as_f64().filter(|x| (0.0..=1.0).contains(x))
    }
    fn there(self, k: &str) -> bool {
        !self.0[k].is_null()
    }
    fn gone(self, keys: &[&str]) -> bool {
        keys.iter().all(|k| !self.there(k))
    }
    fn is(self, k: &str, good: fn(&str) -> bool) -> bool {
        self.text(k).is_some_and(good)
    }
    fn is_opt(self, k: &str, good: fn(&str) -> bool) -> bool {
        !self.there(k) || self.is(k, good)
    }
    fn word(self, k: &str, words: &[&str]) -> bool {
        self.text(k).is_some_and(|s| words.contains(&s))
    }
    fn within(self, k: &str, low: u64, top: u64) -> bool {
        self.int(k).is_some_and(|n| (low..=top).contains(&n))
    }
    fn has_keys(self, names: &[&str]) -> bool {
        self.0
            .as_object()
            .is_some_and(|m| m.len() == names.len() && names.iter().all(|k| m.contains_key(*k)))
    }
}

fn check_shape(a: View) -> Checked<()> {
    need(a.text("format") == Some(GATE_ANSWER_V4_FORMAT), "format")?;
    need(a.has_keys(&KEYS), "answer_keys")?;
    let nested = |v: View, names: &[&str]| {
        need(v.0.is_object(), "answer_value")?;
        need(v.has_keys(names), "answer_keys")
    };
    for (k, names) in NESTED {
        if a.there(k) || !matches!(k, "explore" | "score") {
            nested(a.sub(k), names)?;
        }
    }
    let limits = a.sub("limits");
    let mut draws = true;
    for k in ["share_draw", "check_draw"] {
        if limits.there(k) {
            let d = limits.sub(k);
            nested(d, &["value", "rate_bp"])?;
            draws &= d.within("value", 0, 9999) && d.within("rate_bp", 0, 10000);
        }
    }
    let (unit, ins, config) = (a.sub("unit"), a.sub("instruction"), a.sub("config"));
    let (explore, score) = (a.sub("explore"), a.sub("score"));
    let hashes = [
        "model_release",
        "manifest_hash",
        "certificate_id",
        "prereg_digest",
    ];
    let good = ["tenant", "flow_id", "domain", "attempt_id"]
        .iter()
        .all(|k| a.is(k, is_id))
        && ["inputs_hash", "policy_digest"]
            .iter()
            .all(|k| a.is(k, is_hash))
        && hashes.iter().all(|k| a.is_opt(k, is_hash))
        && ["status", "lifecycle"].iter().all(|k| a.is(k, is_reason))
        && ["route_reason", "identity_binding", "hold_reason"]
            .iter()
            .all(|k| a.is_opt(k, is_reason))
        && ["outcome", "model_observed"]
            .iter()
            .all(|k| a.is_opt(k, is_label))
        && ["answered_at_ms", "execute_by_ms", "control_gen"]
            .iter()
            .all(|k| a.int(k).is_some())
        && a.word("env", &["live", "sandbox"])
        && a.is("ask_id", is_uuid7)
        && a.is_opt("prepare_id", is_uuid7)
        && a.word("action", ACTIONS)
        && a.is_opt("path", is_path)
        && a.is_opt("waiting_case", |_| true)
        && (!a.there("no_score_reason") || a.word("no_score_reason", NO_SCORE))
        && unit.word("source", SOURCES)
        && unit.is("digest", |s| lower_hex(s, 64))
        && unit.is_opt("unit_key_id", |s| lower_hex(s, 8))
        && ins.word("kind", KINDS)
        && ins.is_opt("option", is_label)
        && ins.is("authority", is_reason)
        && (!a.there("explore")
            || explore.word("arm", ARMS)
                && explore.within("propensity_bp", 1, 9999)
                && explore.is("experiment_id", is_id))
        && (!a.there("score")
            || score.is("option", is_label)
                && score.share("probability").is_some()
                && (!score.there("threshold") || score.share("threshold").is_some())
                && score.is_opt("segment", is_label))
        && config.int("rev").is_some()
        && config.is("doc_sha256", is_hash)
        && limits.is("result", is_reason)
        && (!limits.there("version") || limits.int("version").is_some())
        && limits.is_opt("key_id", is_draw_key)
        && draws
        && a.0["subject_tags"]
            .as_array()
            .is_some_and(|tags| tags.iter().all(Value::is_string));
    need(good, "answer_value")
}

fn check_action(a: View) -> Checked<()> {
    let ins = a.sub("instruction");
    let (kind, option) = (ins.text("kind"), ins.text("option"));
    let authority = ins.text("authority").unwrap_or("");
    let (path, life) = (a.text("path"), a.text("lifecycle").unwrap_or(""));
    let interim = path.is_some_and(|p| p.starts_with(INTERIM));
    // Where nothing binds, a word that the format does not name is accepted.
    let by = |known: &[&str]| known.contains(&authority) || !AUTHORITIES.contains(&authority);

    need(option.is_some() == (kind == Some("option")), "action")?;
    let ok = match a.text("action") {
        Some("automate") => {
            let states: &[&str] = match path {
                Some("certified") => &["certified"],
                Some("explore") => &["settling"],
                Some("model_limits") => &["setup", "settling", "certified", "lapsed"],
                _ => &[],
            };
            let certified = path == Some("certified");
            option.is_some()
                && option == a.text("outcome")
                && !a.there("route_reason")
                && states.contains(&life)
                && (authority == "model_limits" || authority == "certificate" && certified)
                && certified == a.there("certificate_id")
        }
        Some("advise") => {
            interim
                && a.gone(&["outcome", "route_reason", "certificate_id"])
                && if kind == Some("option") {
                    authority == "model_limits"
                        && path == Some("interim_rule:follow_model")
                        && life != "held"
                } else {
                    kind == Some("delegate") && by(&["interim_rule"])
                }
        }
        Some("route") => {
            kind == Some("escalate")
                && a.there("route_reason")
                && a.gone(&["outcome", "certificate_id"])
                && if interim {
                    by(&["interim_rule"])
                } else {
                    path.is_none() && by(&["certificate", "rule"])
                }
        }
        Some("refused") => {
            let empty = [
                "outcome",
                "route_reason",
                "path",
                "certificate_id",
                "score",
                "explore",
            ];
            kind == Some("refuse") && a.gone(&empty) && by(&["control"])
        }
        _ => false,
    };
    need(ok, "action")
}

fn check_limits(a: View) -> Checked<()> {
    let limits = a.sub("limits");
    let result = limits.text("result").unwrap_or("");
    let inside = result == "inside";
    let version = limits.int("version");
    let mut ok = (result == "not_checked") != a.there("score")
        && match result {
            "no_limits" => version.is_none(),
            "not_checked" => true,
            _ => version.is_some(),
        }
        && version.is_none_or(|v| Some(v) <= a.sub("config").int("rev"))
        && limits.there("check_draw") == inside
        && limits.there("key_id") == limits.there("share_draw");
    if matches!(result, "inside" | "held_back" | "outside_share") {
        let draw = limits.sub("share_draw");
        ok &= matches!((draw.int("value"), draw.int("rate_bp")), (Some(v), Some(r)) if (v < r) == (result != "outside_share"));
    }
    if matches!(result, "no_limits" | "not_checked") {
        ok &= !limits.there("share_draw");
    }
    if matches!(result, "inside" | "below_bar") {
        let score = a.sub("score");
        let pair = (score.share("probability"), score.share("threshold"));
        ok &= matches!(pair, (Some(p), Some(bar)) if (p >= bar) == inside);
    }
    if a.text("route_reason") == Some("outside_limits") {
        ok &= !matches!(result, "inside" | "no_limits" | "not_checked" | "held_back");
    }
    need(ok, "limits")
}

fn check_waiting_case(a: View) -> Checked<()> {
    const RULE: &str = "waiting_case";
    let Some(case) = a.text("waiting_case") else {
        return need(a.text("route_reason") != Some(RULE), RULE);
    };
    let parse = |id: &str| DecisionIdV2::parse(id).map_err(|_| GateAnswerRefused(RULE));
    let named = parse(case)?;
    need(
        a.text("tenant") == Some(named.tenant()) && a.text("flow_id") == Some(named.flow_id()),
        RULE,
    )?;
    let own = parse(a.text("attempt_id").unwrap_or(""))?;
    need(
        (own.tenant(), own.flow_id(), own.placement())
            == (named.tenant(), named.flow_id(), named.placement()),
        RULE,
    )?;
    need(
        match a.text("action") {
            Some("route") => {
                a.text("route_reason") == Some(RULE)
                    && a.sub("instruction").text("authority") == Some("rule")
                    && a.gone(&["path", "score", "explore", "model_release"])
                    && a.text("no_score_reason") == Some("not_asked")
            }
            action => action == Some("refused"),
        },
        RULE,
    )
}

/// Every rule on the answer itself, in the format's order. Returns what binds.
fn check_answer(a: View, signed_at_ms: u64) -> Checked<Option<GateAnswerBinds>> {
    check_shape(a)?;
    let action = a.text("action").unwrap_or("");
    let status = a.text("status").unwrap_or("");
    let life = a.text("lifecycle").unwrap_or("");
    let why = a.text("no_score_reason").unwrap_or("");
    let scored = a.there("score");
    let ins = a.sub("instruction");
    let (Some(answered), Some(execute_by)) = (a.int("answered_at_ms"), a.int("execute_by_ms"))
    else {
        return Err(GateAnswerRefused("answer_value"));
    };

    need(
        answered < execute_by && execute_by - answered <= MAX_WINDOW_MS,
        "time_order",
    )?;
    need((answered..execute_by).contains(&signed_at_ms), "time_order")?;
    let unit = a.sub("unit");
    need(
        unit.there("unit_key_id") == (unit.text("source") != Some("decision_id")),
        "unit",
    )?;
    check_action(a)?;

    // A word that is not named here is accepted, except on `automate`.
    let status_fits = match status {
        "answered" => action != "refused",
        "score_unavailable" => {
            action == "advise" && ins.text("kind") == Some("delegate") && !scored
        }
        "explore_skipped" | "cap_exhausted" => action == "advise",
        "paused" | "withdrawn" => action == "refused",
        _ => action != "automate",
    };
    need(status_fits, "status")?;
    need(
        a.there("prereg_digest") == (life == "settling")
            && a.there("hold_reason") == (life == "held"),
        "status",
    )?;

    let arm = a.sub("explore").text("arm");
    let drawn = a.text("path") == Some("explore")
        || action == "advise" && matches!(status, "explore_skipped" | "cap_exhausted");
    need(
        (arm.is_none() || life == "settling")
            && drawn == (arm == Some("explore"))
            && (arm != Some("control") || matches!(action, "advise" | "route")),
        "explore",
    )?;

    let failed_or_not_asked = matches!(why, "scorer_failed" | "not_asked");
    let release = a.there("model_release");
    need(
        a.there("manifest_hash") == scored
            && (scored || !a.there("model_observed"))
            && if scored {
                release
            } else {
                !release || failed_or_not_asked
            }
            && a.there("identity_binding") == release,
        "score",
    )?;

    let reason = a.text("route_reason");
    need(
        why.is_empty() == scored
            && (why == "refused") == (action == "refused")
            && (status != "score_unavailable" || failed_or_not_asked)
            && (action != "automate" || scored || why == "rule")
            && (reason != Some("rule") || why == "rule")
            && (action != "route" || (why == "scorer_failed") == (reason == Some("model_failed"))),
        "no_score_reason",
    )?;

    check_limits(a)?;

    // A model's option binds only inside the customer's limits: all three together, or none of them.
    let option = ins.text("kind") == Some("option");
    let by_model = option && scored;
    need(
        by_model == (ins.text("authority") == Some("model_limits"))
            && by_model == (a.sub("limits").text("result") == Some("inside"))
            && (!by_model || ins.text("option") == a.sub("score").text("option")),
        "model_option",
    )?;

    check_waiting_case(a)?;
    let mut last = "";
    let tags = a.0["subject_tags"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    need(tags.len() <= 16, "subject_tags")?;
    for tag in tags {
        let tag = tag.as_str().unwrap_or("");
        need(is_tag(tag) && last < tag, "subject_tags")?;
        last = tag;
    }
    Ok(match (by_model, option) {
        (true, _) => Some(GateAnswerBinds::Model),
        (false, true) => Some(GateAnswerBinds::Rule),
        _ => None,
    })
}

/// A double as ES6 prints it (RFC 8785, 3.2.2.3).
fn jcs_number(x: f64) -> String {
    if x == 0.0 {
        return "0".to_owned();
    }
    let sign = if x < 0.0 { "-" } else { "" };
    let mut shortest = format!("{:e}", x.abs());
    // At a tie between two shortest forms ES6 takes the even digit, and `{:e}` may not.
    let after_point = shortest.find('e').unwrap_or(1).saturating_sub(2);
    let even = format!("{:.after_point$e}", x.abs());
    if even.parse() == Ok(x.abs()) {
        shortest = even;
    }
    let (mantissa, exp) = shortest.split_once('e').unwrap_or((&shortest, "0"));
    let digits = mantissa.replace('.', "");
    let e: i32 = exp.parse().unwrap_or(0);
    let (k, n) = (digits.len() as i32, e + 1);
    if k <= n && n <= 21 {
        format!("{sign}{digits}{}", "0".repeat((n - k) as usize))
    } else if 0 < n && n <= 21 {
        let (whole, rest) = digits.split_at(n as usize);
        format!("{sign}{whole}.{rest}")
    } else if -6 < n && n <= 0 {
        format!("{sign}0.{}{digits}", "0".repeat(-n as usize))
    } else {
        format!("{sign}{mantissa}e{e:+}")
    }
}

/// A JSON value in the canonical form of RFC 8785.
pub(crate) fn jcs(v: &Value, out: &mut String) {
    match v {
        Value::Number(n) => out.push_str(&jcs_number(n.as_f64().unwrap_or(f64::NAN))),
        Value::Array(list) => {
            out.push('[');
            for (i, x) in list.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                jcs(x, out);
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                jcs(&Value::from(k.as_str()), out);
                out.push(':');
                jcs(&m[k], out);
            }
            out.push('}');
        }
        // serde_json writes a string with exactly RFC 8785's escapes.
        _ => out.push_str(&v.to_string()),
    }
}

fn node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// The root that an audit path leads to (RFC 9162, 2.1.3.2), or `None` when its length is wrong.
fn root_of(leaf: [u8; 32], index: u8, count: u8, path: &[[u8; 32]]) -> Option<[u8; 32]> {
    let (mut i, mut last, mut at) = (index, count.checked_sub(1)?, leaf);
    for p in path {
        if last == 0 {
            return None;
        }
        if i & 1 == 1 || i == last {
            at = node(p, &at);
            while i & 1 == 0 && i != 0 {
                i >>= 1;
                last >>= 1;
            }
        } else {
            at = node(&at, p);
        }
        i >>= 1;
        last >>= 1;
    }
    (last == 0).then_some(at)
}

fn hash_text(b: &[u8]) -> String {
    format!("sha256:{}", hex(b))
}

/// Key, signature, then the answer. The anchor of `full` is already checked against `root`.
fn verify(
    full: GateAnswerFull,
    root: &[u8; 32],
    sig: &[u8; 64],
    keys: &[GateAnswerKey],
) -> Checked<GateAnswerV4> {
    let s = &full.signature;
    let answer: Value = serde_json::from_str(&full.answer_jcs).unwrap_or(Value::Null);
    let at = View(&answer).int("answered_at_ms");
    let (Some(key), Some(at)) = (keys.iter().find(|k| k.key_id == s.key_id), at) else {
        return Err(GateAnswerRefused("key_not_in_force"));
    };
    need(
        key.not_before_ms <= at && key.not_after_ms.is_none_or(|end| at < end),
        "key_not_in_force",
    )?;
    let mut message = format!("{GATE_ANSWER_V4_FORMAT}\n").into_bytes();
    message.extend_from_slice(root);
    message.push(s.count);
    message.extend_from_slice(&s.signed_at_ms.to_be_bytes());
    let signed = ed25519_dalek::VerifyingKey::from_bytes(&key.public_key)
        .is_ok_and(|vk| crate::verify::ed25519_verify_strict(&vk, &message, sig));
    need(signed, "signature")?;

    // A doubled key, a space or a number in another form does not come back as the same text.
    let mut canonical = String::new();
    jcs(&answer, &mut canonical);
    need(canonical == full.answer_jcs, "answer_json")?;
    let binds = check_answer(View(&answer), s.signed_at_ms)?;
    let option = View(&answer).sub("instruction").text("option");
    Ok(GateAnswerV4 {
        reference: format!("decision-api:{}", full.anchor.leaf_sha256),
        binds,
        option: option.map(str::to_owned),
        answer,
        full,
    })
}

/// Read the full form, the JSON `{"answer_jcs", "anchor", "signature"}`. `keys` are the ones the caller trusts
/// for this tenant and env.
pub fn read_gate_answer_v4(full: &str, keys: &[GateAnswerKey]) -> Checked<GateAnswerV4> {
    const ENVELOPE: GateAnswerRefused = GateAnswerRefused("envelope");
    // serde also reads a struct from a list of its values, which is no envelope.
    let v: Value = serde_json::from_str(full).map_err(|_| ENVELOPE)?;
    let objects = v.is_object() && v["anchor"].is_object() && v["signature"].is_object();
    need(objects, ENVELOPE.0)?;
    let full: GateAnswerFull = serde_json::from_str(full).map_err(|_| ENVELOPE)?;
    let (an, s) = (&full.anchor, &full.signature);
    let hashes = [&an.leaf_sha256, &an.root_sha256, &s.root_sha256];
    let steps: Option<Vec<[u8; 32]>> = an
        .path
        .iter()
        .map(|p| {
            hex_decode(after(p, "sha256:"))
                .filter(|_| is_hash(p))?
                .try_into()
                .ok()
        })
        .collect();
    let steps = steps.filter(|p| p.len() <= 8).ok_or(ENVELOPE)?;
    let good = hashes.into_iter().all(|h| is_hash(h))
        && an.leaf_index < s.count
        && s.signed_at_ms <= MAX_INT
        && is_key_id(&s.key_id);
    need(good, ENVELOPE.0)?;
    let sig: [u8; 64] = b64url_strict(&s.sig)
        .and_then(|b| b.try_into().ok())
        .ok_or(ENVELOPE)?;

    let leaf: [u8; 32] = Sha256::digest(&full.answer_jcs).into();
    need(hash_text(&leaf) == an.leaf_sha256, "anchor")?;
    let root = root_of(leaf, an.leaf_index, s.count, &steps).ok_or(GateAnswerRefused("anchor"))?;
    need(
        hash_text(&root) == an.root_sha256 && an.root_sha256 == s.root_sha256,
        "anchor",
    )?;
    verify(full, &root, &sig, keys)
}

/// The compact form's values. Anything that has a second spelling is `compact_form`.
struct Cursor<'a>(&'a [u8]);

const COMPACT_FORM: GateAnswerRefused = GateAnswerRefused("compact_form");

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Checked<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n).ok_or(COMPACT_FORM)?;
        self.0 = rest;
        Ok(head)
    }
    fn array<const N: usize>(&mut self) -> Checked<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| COMPACT_FORM)
    }
    fn u8(&mut self) -> Checked<u8> {
        Ok(self.array::<1>()?[0])
    }
    fn u16(&mut self) -> Checked<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }
    fn varint(&mut self) -> Checked<u64> {
        let mut v = 0u64;
        for k in 0..8 {
            let c = self.u8()?;
            v |= u64::from(c & 0x7F) << (7 * k);
            if c < 0x80 {
                need((k == 0 || c != 0) && v <= MAX_INT, COMPACT_FORM.0)?;
                return Ok(v);
            }
        }
        Err(COMPACT_FORM)
    }
    fn text(&mut self) -> Checked<String> {
        let n = usize::try_from(self.varint()?).map_err(|_| COMPACT_FORM)?;
        need(n > 0, COMPACT_FORM.0)?;
        let text = std::str::from_utf8(self.take(n)?).map_err(|_| COMPACT_FORM)?;
        Ok(text.to_owned())
    }
    fn pick(&mut self, words: &[&'static str]) -> Checked<&'static str> {
        let i = usize::from(self.u8()?);
        words.get(i).copied().ok_or(COMPACT_FORM)
    }
    fn sym(&mut self, words: &[&'static str]) -> Checked<String> {
        if self.0.first() != Some(&0xFF) {
            return self.pick(words).map(str::to_owned);
        }
        self.u8()?;
        let word = self.text()?;
        need(!words.contains(&word.as_str()), COMPACT_FORM.0)?;
        Ok(word)
    }
    fn hex(&mut self, n: usize) -> Checked<String> {
        self.take(n).map(hex)
    }
    fn hash(&mut self) -> Checked<String> {
        self.take(32).map(hash_text)
    }
    fn uuid(&mut self) -> Checked<String> {
        let h = self.hex(16)?;
        let text = [&h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]].join("-");
        need(is_uuid7(&text), COMPACT_FORM.0)?;
        Ok(text)
    }
    fn share(&mut self) -> Checked<f64> {
        let x = f64::from_be_bytes(self.array()?);
        need(
            (0.0..=1.0).contains(&x) && x.is_sign_positive(),
            COMPACT_FORM.0,
        )?;
        Ok(x)
    }
    fn draw(&mut self) -> Checked<Value> {
        let value = self.u16()?;
        Ok(json!({"value": value, "rate_bp": self.u16()?}))
    }
    /// A value that is there only when its bit says so.
    fn when<T: Into<Value>>(
        &mut self,
        there: bool,
        read: impl FnOnce(&mut Self) -> Checked<T>,
    ) -> Checked<Value> {
        if there {
            read(self).map(Into::into)
        } else {
            Ok(Value::Null)
        }
    }
}

fn decode(
    c: &mut Cursor,
    context: &GateAnswerContext,
) -> Checked<(GateAnswerFull, [u8; 32], [u8; 64])> {
    let bits = c.u16()?;
    let has = |n: u8| bits >> n & 1 == 1;
    let scored = has(5);
    let fits = if scored {
        !has(13)
    } else {
        !has(6) && !has(7) && !has(12)
    };
    need(!has(14) && fits, COMPACT_FORM.0)?;

    // The order of the reads below is the order of the bytes.
    let mut a = Map::new();
    let mut put = |k: &str, v: Value| {
        a.insert(k.to_owned(), v);
    };
    put("format", GATE_ANSWER_V4_FORMAT.into());
    put("tenant", context.tenant.into());
    put("env", context.env.into());
    put("flow_id", context.flow_id.into());
    put("domain", context.domain.into());
    put("attempt_id", context.attempt_id.into());
    put("ask_id", c.uuid()?.into());
    put("prepare_id", c.when(has(0), Cursor::uuid)?);
    put("inputs_hash", c.hash()?.into());
    let source = c.pick(SOURCES)?;
    let digest = c.hex(32)?;
    let unit_key_id = c.when(source == "business_event_id", |c| c.hex(4))?;
    put(
        "unit",
        json!({"source": source, "digest": digest, "unit_key_id": unit_key_id}),
    );
    put("action", c.pick(ACTIONS)?.into());
    put("outcome", c.when(has(1), Cursor::text)?);
    put("route_reason", c.when(has(2), |c| c.sym(ROUTE_REASONS))?);
    let path = c.when(has(3), |c| {
        let path = c.pick(PATHS)?;
        if path != INTERIM {
            return Ok(path.to_owned());
        }
        let path = format!("{path}{}", c.sym(RULES)?);
        need(is_path(&path), COMPACT_FORM.0)?;
        Ok(path)
    })?;
    put("path", path);
    let kind = c.pick(KINDS)?;
    let option = c.when(has(11), Cursor::text)?;
    let authority = c.sym(AUTHORITIES)?;
    put(
        "instruction",
        json!({"kind": kind, "option": option, "authority": authority}),
    );
    put("status", c.sym(STATUSES)?.into());
    let explore = c.when(has(4), |c| {
        let (arm, propensity) = (c.pick(ARMS)?, c.u16()?);
        Ok(json!({"arm": arm, "propensity_bp": propensity, "experiment_id": c.text()?}))
    })?;
    put("explore", explore);
    let score = c.when(scored, |c| {
        let (option, probability) = (c.text()?, c.share()?);
        let threshold = c.when(has(6), Cursor::share)?;
        let segment = c.when(has(7), Cursor::text)?;
        Ok(json!({
            "option": option, "probability": probability, "threshold": threshold, "segment": segment
        }))
    })?;
    put("score", score);
    put("model_release", c.when(scored || has(13), Cursor::hash)?);
    put("manifest_hash", c.when(scored, Cursor::hash)?);
    put("model_observed", c.when(has(12), Cursor::text)?);
    put(
        "identity_binding",
        c.when(scored || has(13), |c| c.sym(BINDINGS))?,
    );
    put("certificate_id", c.when(has(8), Cursor::hash)?);
    let rev = c.varint()?;
    put("config", json!({"rev": rev, "doc_sha256": c.hash()?}));
    put("policy_digest", c.hash()?.into());
    put("prereg_digest", c.when(has(9), Cursor::hash)?);
    put("lifecycle", c.sym(LIFECYCLES)?.into());
    put("hold_reason", c.when(has(10), |c| c.sym(HOLDS))?);
    let answered = c.varint()?;
    let execute_by = answered + c.varint()?;
    put("answered_at_ms", answered.into());
    put("execute_by_ms", execute_by.into());
    put("control_gen", c.varint()?.into());
    put("waiting_case", c.when(has(15), Cursor::text)?);
    put("no_score_reason", c.when(!scored, |c| c.pick(NO_SCORE))?);
    let result = c.sym(RESULTS)?;
    let parts = c.u8()?;
    need(parts < 16, COMPACT_FORM.0)?;
    let version = c.when(parts & 1 != 0, Cursor::varint)?;
    let draw_key = c.when(parts & 2 != 0, |c| Ok(format!("hmac-sha256:{}", c.hex(8)?)))?;
    let share_draw = c.when(parts & 4 != 0, Cursor::draw)?;
    let check_draw = c.when(parts & 8 != 0, Cursor::draw)?;
    put(
        "limits",
        json!({
            "result": result, "version": version, "key_id": draw_key,
            "share_draw": share_draw, "check_draw": check_draw
        }),
    );
    let mut tags = Vec::new();
    for _ in 0..c.u8()? {
        let number = c.hex(4)?;
        tags.push(format!("hmac-sha256:{number}:{}", c.hex(32)?));
    }
    put("subject_tags", tags.into());

    let index = c.u8()?;
    let mut steps = Vec::new();
    for _ in 0..c.u8()? {
        steps.push(c.array::<32>()?);
    }
    let count = c.u8()?;
    let signed_at_ms = answered + c.varint()?;
    let key_id = format!("ed25519:{}", c.hex(8)?);
    let sig: [u8; 64] = c.array()?;
    need(
        c.0.is_empty() && index < count && signed_at_ms.max(execute_by) <= MAX_INT,
        COMPACT_FORM.0,
    )?;

    let mut answer_jcs = String::new();
    jcs(&Value::Object(a), &mut answer_jcs);
    let leaf: [u8; 32] = Sha256::digest(&answer_jcs).into();
    need(steps.len() <= 8, COMPACT_FORM.0)?;
    let root = root_of(leaf, index, count, &steps).ok_or(COMPACT_FORM)?;
    use base64::Engine;
    let full = GateAnswerFull {
        answer_jcs,
        anchor: GateAnswerAnchor {
            leaf_index: index,
            leaf_sha256: hash_text(&leaf),
            path: steps.iter().map(|p| hash_text(p)).collect(),
            root_sha256: hash_text(&root),
        },
        signature: GateAnswerSignature {
            root_sha256: hash_text(&root),
            count,
            signed_at_ms,
            key_id,
            sig: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig),
        },
    };
    Ok((full, root, sig))
}

/// The answer in a compact form whose form alone is right; nothing else is checked. The five members that only
/// the record knows are empty texts.
pub(crate) fn compact_form(compact: &[u8]) -> Checked<Value> {
    let body = compact
        .strip_prefix(&GATE_COMPACT_PREFIX_V4)
        .ok_or(GateAnswerRefused("compact_tag"))?;
    let nobody = GateAnswerContext {
        tenant: "",
        env: "",
        flow_id: "",
        domain: "",
        attempt_id: "",
    };
    let (full, ..) = decode(&mut Cursor(body), &nobody)?;
    serde_json::from_str(&full.answer_jcs).map_err(|_| COMPACT_FORM)
}

/// Read the compact form, the bytes under Gate block tag `0x04`. `context` is what the record says; `keys` are
/// the ones the caller trusts for this tenant and env.
pub fn read_compact_gate_answer_v4(
    compact: &[u8],
    context: &GateAnswerContext,
    keys: &[GateAnswerKey],
) -> Checked<GateAnswerV4> {
    let body = compact
        .strip_prefix(&GATE_COMPACT_PREFIX_V4)
        .ok_or(GateAnswerRefused("compact_tag"))?;
    let (full, root, sig) = decode(&mut Cursor(body), context)?;
    verify(full, &root, &sig, keys)
}
