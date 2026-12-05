//! The two things worth verifying, implemented from the published specs alone.

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};

use crate::chain_key::ChainKey;
use crate::entry;
use crate::wire::{Attestation, Cert, Decision, Event};

/// The warning code for a flow-attribution disagreement (client-surfaces A9, spec §Flow attribution):
/// two copies of one event that differ only in `flow_ref` (tag 28), or an event whose `flow_ref` and
/// flow-kind `chain` (tag 29) name a different `flow_id`/`env`. A **warning, exit 0**: `flow_ref` is
/// unsealed, so this discloses an attribution disagreement; it is not a seal failure.
pub const FLOW_REF_CONFLICT: &str = "FLOW_REF_CONFLICT";

/// The chain's genesis head: 32 zero bytes (`seam-event.v1.md` §Ordering & integrity).
pub const GENESIS: [u8; 32] = [0u8; 32];

/// The chain link: `checksum = SHA256(prev_checksum ‖ digest)`.
pub fn link(prev: &[u8], digest: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(prev);
    h.update(digest);
    h.finalize().to_vec()
}

pub struct ChainReport {
    pub events: usize,
    pub links: usize,
    pub advisory: usize,
    pub duplicates: usize,
    /// **Spec §Versioning — unverified CONTENT.** `(seq, kind)` for every verified link whose `kind`
    /// this build does not model ([`wire::MODELLED_KINDS`]): a kind from a later additive revision of
    /// `seam-event.v1`. Their linkage is fully checked and they advance the head like any other link —
    /// the spec requires exactly that, since the link check needs no payload semantics. What cannot be
    /// checked is the *content*: there is no payload model to recompute the `digest` from, so the
    /// digest is known to commit to the head and not known to commit to anything in particular.
    ///
    /// §Versioning makes disclosing them a MUST ("MUST disclose such events as unverified content …
    /// and MUST NOT fold them into a green claim"), and this field is the only thing that can.
    /// `links - records_recomputed` cannot: that difference is ALREADY non-zero on a perfectly healthy
    /// stream, for two entirely benign reasons that have nothing to do with unmodelled kinds —
    /// `AUDIT_ENTRY`/`ERASURE_CERTIFICATE`/`CHAIN_HEAD_ATTESTATION` are chained kinds that legitimately
    /// never recompute, and v1 `DECISION_SEALED` records are link-only and deliberately skipped. A
    /// reader doing that subtraction cannot tell a kind we model and choose not to recompute from a
    /// kind we could not parse at all, which is the precise distinction the clause asks to be
    /// disclosed. So it is counted here, separately, at the point the link is verified.
    pub unmodelled: Vec<(u64, String)>,
    pub head: Vec<u8>,
    /// The running head after each link, in order: `heads[0]` is genesis, `heads[k]` is the head after
    /// `k` chained links. Its length is `links + 1`. This is what an attestation's `(attested_len,
    /// attested_head)` is checked against — `heads[attested_len]` must equal the attested head.
    pub heads: Vec<Vec<u8>>,
    /// The highest `DECISION_SEALED.schema_version` seen in the first `k` chained links, in order:
    /// `max_schema_by_link[0]` is 0 (empty prefix), `max_schema_by_link[k]` covers `k` links. Same
    /// length and same indexing as `heads`, deliberately — spec clause (e) is a statement about the
    /// **attested prefix**, exactly the span `heads` already indexes, so the two are maintained side by
    /// side in `chain()` rather than the max being re-derived in a second pass that could disagree
    /// about which events are links.
    ///
    /// A link carrying no decision (or a non-`DECISION_SEALED` chained kind) contributes 0, so a prefix
    /// with no sealed records has max 0 and clause (e) cannot fire on it — the rule is existential over
    /// the covered records, not a claim about the prefix's length.
    pub max_schema_by_link: Vec<u32>,
    /// **Spec clause (f) — the anchored start.** The absolute position this report's window begins
    /// at: `0` for a genesis start (produced by [`chain`]), or an anchor's `attested_len` for an
    /// anchored one (produced by [`chain_anchored`]). `heads`/`max_schema_by_link` are indexed
    /// **relative to this** — `heads[k]` is the head after `k` links PAST the start, at absolute
    /// position `base_len + k` — never by the absolute position itself.
    ///
    /// **Multi-tenant note (U-RT-1/U-RT-3):** this field, like `head`/`heads`/`links`/
    /// `max_schema_by_link` above, is the SINGLE-TENANT VIEW — it mirrors [`TenantChain::base_len`]
    /// for the one tenant present when [`ChainReport::tenants`] has exactly one entry (true for
    /// every window this crate verified before per-tenant chains existed, and for any genuinely
    /// single-tenant window today). For a window spanning more than one tenant these top-level
    /// fields fall back to the genesis sentinel (`0`, `[GENESIS]`, `0`, `[0]`) — a caller verifying a
    /// multi-tenant window must read [`ChainReport::tenants`] instead; the old scalar fields have no
    /// single honest value to report there.
    pub base_len: u64,
    /// **Per-tenant chain state (U-RT-1/U-RT-3), keyed by [`crate::wire::Event::tenant`].** The hash
    /// chain is walked independently per tenant — each tenant chains against its own prior entry,
    /// from its own genesis (or its own anchor), never against another tenant's. See
    /// [`chain_by_tenant`] for the walk itself and [`TenantChain`] for what each entry holds.
    pub tenants: BTreeMap<String, TenantChain>,
    /// **Spec clause (f0).** An anchor was supplied for a tenant that this window contains NO
    /// chained event for — i.e. a tenant in the anchors map passed to [`chain_by_tenant`] that never
    /// made it into [`ChainReport::tenants`]. Non-empty here means the caller asked to authenticate a
    /// start the window does not contain, and `cmd_chain` refuses outright rather than silently
    /// ignoring the anchor (`chain_by_tenant` itself does not refuse — its caller decides, the same
    /// division of labour genesis-vs-anchored validation already has between [`verify_anchor`] and
    /// [`chain_anchored`]). Maps tenant name to the anchor's `attested_len`, for the refusal message.
    pub unconsumed_anchors: BTreeMap<String, u64>,
    /// **Chain-keyed chains (`chain_bundle` v1, RTC C4).** One entry per [`ChainKey`] for every chained
    /// event that carries tag 29 — kept apart from [`ChainReport::tenants`], which holds only the
    /// legacy (`tenant`-scheme, no tag 29) chains. Each starts at `genesis(K)`, never at an anchor: an
    /// anchored keyed chain needs attestation v3 (`chain_bundle` v2, W5). Empty on every stream written
    /// today, since no producer emits tag 29 before W4.
    pub chains: BTreeMap<ChainKey, TenantChain>,
    /// **`CHAIN_MANIFEST`s (`chain_bundle` v2, D-163)**, `(seq, manifest)` in stream order. Each one here
    /// passed the walk's manifest checks: well-formed, its entry digest recomputed from its own fields,
    /// and (v2) sitting on its tenant chain at `tenant_len` right after `tenant_head`; a v1 manifest
    /// (before D-163) signs no tenant head and never follows a v2 one on its chain, so it does not
    /// cover the tenant chain: never count one toward tenant-chain coverage. Unless the window was
    /// verified with [`chain_selected`], each listed chain also has the head the manifest lists (V7).
    /// The signature is checked only against a pinned issuer ([`crate::manifest::verify_signature`]).
    pub manifests: Vec<(u64, crate::wire::ChainManifestPb)>,
}

/// One tenant's independent hash-chain state within a [`ChainReport`] — the per-tenant analogue of
/// the single running head this crate used before U-RT-1/U-RT-3 partitioned the chain. Every field
/// has the exact same meaning [`ChainReport`]'s own (now mirrored) fields always had, just scoped to
/// this one tenant's own chain instead of the whole interleaved stream.
#[derive(Clone)]
pub struct TenantChain {
    pub head: Vec<u8>,
    /// Chain POSITIONS walked: since S-3 every batch member is one position, so a batch of `n` adds `n`.
    pub links: usize,
    pub heads: Vec<Vec<u8>>,
    pub max_schema_by_link: Vec<u32>,
    pub base_len: u64,
    /// S-3: the Merkle batch whose later members are still due ([`OpenBatch`]).
    pub open: Option<OpenBatch>,
    /// S-3: the absolute chain position of the first batch member walked — the chain's history boundary
    /// as this window sees it. `None` while every link has been pre-S-3.
    pub first_batch: Option<u64>,
}

/// S-3 — a batch whose first member has linked and whose later members are still due. Every member of one
/// batch carries the same `prev_checksum`, `checksum` and folded entry digest (spec §Merkle batch link).
#[derive(Debug, Clone)]
pub struct OpenBatch {
    prev: Vec<u8>,
    checksum: Vec<u8>,
    entry: crate::merkle::Hash,
    count: u32,
    next: u32,
}

/// S-3 — one link step on `chain` for event `e` at absolute chain position `pos`. The rule is chosen by the
/// wire shape (spec §Merkle batch link, History boundary): `leaf_count` 0 is a pre-S-3 link over the event's
/// own `digest` (no tags 31/33 allowed), anything else a batch member whose proof must fold. The switch is
/// one way: the first batch member records the chain's walked boundary ([`TenantChain::first_batch`]), and a
/// pre-S-3 link after it is `PRE_S3_ABOVE_BOUNDARY`. The caller has already compared `prev_checksum` to the
/// running head unless a batch is open.
fn link_rule(
    chain: &mut TenantChain,
    e: &Event,
    digest: &[u8],
    checksum: &[u8],
    pos: u64,
    whom: &str,
) -> Result<(), String> {
    let entry = if e.leaf_count == 0 {
        if e.leaf_index != 0 || !e.inclusion_path.is_empty() {
            return Err(format!(
                "{}: BAD INCLUSION PROOF — a pre-S-3 link (leaf_count 0) {whom} carries proof fields \
                 (tag 31 or 33).",
                e.at()
            ));
        }
        if let Some(b) = chain.first_batch {
            return Err(format!(
                "{}: PRE_S3_ABOVE_BOUNDARY — a pre-S-3 (unbatched) link at chain position {pos} {whom}, \
                 at or above the chain's S-3 history boundary {b}.",
                e.at()
            ));
        }
        None
    } else {
        Some(
            crate::merkle::entry_digest(digest, e.leaf_index, e.leaf_count, &e.inclusion_path)
                .ok_or_else(|| {
                    format!(
                        "{}: BAD INCLUSION PROOF — leaf {} of {} with a {}-hash path does not fold to \
                         a root {whom}.",
                        e.at(),
                        e.leaf_index,
                        e.leaf_count,
                        e.inclusion_path.len()
                    )
                })?,
        )
    };
    if let Some(b) = chain.open.as_mut() {
        let Some(entry) = entry else {
            return Err(format!(
                "{}: BATCH MEMBER MISMATCH — a pre-S-3 link inside an open batch {whom}.",
                e.at()
            ));
        };
        if e.prev_checksum != b.prev
            || checksum != b.checksum.as_slice()
            || entry != b.entry
            || e.leaf_count != b.count
            || e.leaf_index != b.next
        {
            return Err(format!(
                "{}: BATCH MEMBER MISMATCH — member {} of {} does not prove the open batch {whom} \
                 (expected member {} of {}, the same prev, checksum and root).",
                e.at(),
                e.leaf_index,
                e.leaf_count,
                b.next,
                b.count
            ));
        }
        b.next += 1;
        if b.next == b.count {
            chain.open = None;
        }
        return Ok(());
    }
    let linked: &[u8] = entry.as_ref().map_or(digest, |h| h.as_slice());
    let expect = link(&e.prev_checksum, linked);
    if checksum != expect.as_slice() {
        return Err(format!(
            "{}: FORGED LINK — checksum != H(prev_checksum ‖ {}) {whom}.\n  \
             expected {}\n  got      {}\n  \
             This event's own digest does not produce the head it claims. Its body was rewritten.",
            e.at(),
            if entry.is_some() {
                "entry digest"
            } else {
                "digest"
            },
            hex(&expect),
            hex(checksum)
        ));
    }
    let Some(entry) = entry else {
        return Ok(());
    };
    if e.leaf_index != 0 {
        return Err(format!(
            "{}: BATCH MEMBER MISSING — a batch starts at member {} of {}, not 0, {whom}.",
            e.at(),
            e.leaf_index,
            e.leaf_count
        ));
    }
    chain.first_batch.get_or_insert(pos);
    if e.leaf_count > 1 {
        chain.open = Some(OpenBatch {
            prev: e.prev_checksum.clone(),
            checksum: checksum.to_vec(),
            entry,
            count: e.leaf_count,
            next: 1,
        });
    }
    Ok(())
}

/// Whether a walked chain agrees with a signed history boundary `claimed` for its first `len` positions:
/// a first batch at or past `len` is outside the claim, so it is not seen.
pub fn boundary_agrees(first_batch: Option<u64>, claimed: Option<u64>, len: u64) -> bool {
    first_batch.filter(|b| *b < len) == claimed
}

/// The refusal for a batch still open at the end of the window: members are missing.
fn incomplete(whom: &str, open: &OpenBatch) -> String {
    format!(
        "INCOMPLETE BATCH — the window ends after member {} of a {}-member batch {whom}.",
        open.next, open.count
    )
}

/// **Payload binds to kind** (spec §Ordering & integrity, code-health A4): *"each payload field belongs
/// to exactly one kind, so an event carries only its own kind's payload, and a known kind carries it. A
/// known advisory kind (or the chain anchor) that carries `digest`/`checksum` is refused, not linked."*
///
/// Three rules, in this order, mirroring the runtime verifier's `check_kind_payload` so the two refuse
/// the same streams with the same markers. One deliberate difference: tag 30 (`CHAIN_MANIFEST`) is a
/// payload owner here, per the spec, and is not in the runtime's table at rt#1910, so a manifest payload
/// on another kind (or a `CHAIN_MANIFEST` without one) is refused here and not there:
///
/// 1. No payload is present that belongs to a kind other than `e.kind` (`KIND/PAYLOAD MISMATCH`).
/// 2. A **known** kind — one of the eleven payload owners below — carries its own payload
///    (`KIND/PAYLOAD MISMATCH`). An unknown, future kind may carry none of the known ones (rule 1), and
///    carrying nothing is not a mismatch: it is a link like any other, disclosed as unmodelled.
/// 3. An [`Event::is_advisory`] event — a known advisory kind, or the `chain_anchor` audit entry —
///    carries neither `digest` nor `checksum` (`ADVISORY EVENT WITH CHAIN FIELDS`).
///
/// Without it, *"a sealed decision relabelled as an advisory kind would still count as a link"* — and
/// under `--issuer` as a recomputed seal. It runs in **every** mode, integrity included, because the
/// hole it closes is a linkage hole, not an authenticity one. It reads only presence: the five
/// unmodelled payloads are never decoded ([`crate::wire::PayloadPresence`]).
///
/// The field labels and the marker strings are the runtime's verbatim, so a differential harness can
/// map one side's diagnosis onto the other's.
pub fn check_kind_payload(e: &Event) -> Result<(), String> {
    let p = &e.presence;
    let fields: [(&str, bool, &str); 11] = [
        ("payload (tag 13)", e.decision.is_some(), "DECISION_SEALED"),
        (
            "learning_decision (tag 14)",
            p.learning_decision,
            "LEARNING_DECISION",
        ),
        (
            "learning_outcome (tag 15)",
            p.learning_outcome,
            "LEARNING_OUTCOME",
        ),
        ("audit_entry (tag 16)", e.audit.is_some(), "AUDIT_ENTRY"),
        ("budget_breach (tag 17)", p.budget_breach, "BUDGET_BREACH"),
        (
            "erasure_certificate (tag 18)",
            e.cert.is_some(),
            "ERASURE_CERTIFICATE",
        ),
        (
            "session_lifecycle (tag 21)",
            p.session_lifecycle,
            "SESSION_LIFECYCLE",
        ),
        (
            "chain_head_attestation (tag 22)",
            e.attestation.is_some(),
            "CHAIN_HEAD_ATTESTATION",
        ),
        (
            "authorize_evaluated (tag 23)",
            e.authorize.is_some(),
            "AUTHORIZE_EVALUATED",
        ),
        (
            "event_redriven (tag 26)",
            p.event_redriven,
            "EVENT_REDRIVEN",
        ),
        (
            "chain_manifest (tag 30)",
            e.manifest.is_some(),
            "CHAIN_MANIFEST",
        ),
    ];
    // Rule 1: "each payload field belongs to exactly one kind, so an event carries only its own kind's
    // payload".
    if let Some((field, _, owner)) = fields
        .iter()
        .find(|(_, present, owner)| *present && *owner != e.kind)
    {
        return Err(format!(
            "tenant '{}': {}: KIND/PAYLOAD MISMATCH — a {} event carries {field}, which only a {owner} \
             carries. A payload was grafted onto another kind (e.g. a sealed decision dressed as an \
             advisory row), or the producer is non-conforming.",
            e.tenant, e.at(), e.kind
        ));
    }
    // Rule 2: "and a known kind carries it". After rule 1 the only payload that can still be present is
    // the event's own, so its presence is the whole test.
    if let Some((_, present, owner)) = fields.iter().find(|(_, _, owner)| *owner == e.kind) {
        if !present {
            return Err(format!(
                "tenant '{}': {}: KIND/PAYLOAD MISMATCH — a {} event carries no {owner} payload.",
                e.tenant,
                e.at(),
                e.kind
            ));
        }
    }
    // Rule 3: "a known advisory kind (or the chain anchor) that carries `digest`/`checksum` is refused,
    // not linked". Either field alone is enough: a half-chained advisory row is no more a link than a
    // fully chained one.
    if e.is_advisory() && (e.digest.is_some() || e.checksum.is_some()) {
        return Err(format!(
            "tenant '{}': {}: ADVISORY EVENT WITH CHAIN FIELDS — a {} event is never a chain link, but \
             it carries digest/checksum. An advisory row cannot be promoted into the chain.",
            e.tenant, e.at(), e.kind
        ));
    }
    Ok(())
}

/// SB-F1 (spec `seam-event.v1.md` §Stage B position) — the three refusals a reader owes tag 34
/// (`chain_locator`), checked on every event that carries one:
///
/// 1. **Malformed** — the chain part breaks [`crate::stage_b::ChainKey::new`], the complete rule set (an
///    `env` other than `sandbox`/`live`/`""` is malformed too).
/// 2. **On a learning kind** — the runtime writes no locator on `LEARNING_DECISION`/`LEARNING_OUTCOME`.
/// 3. **Another tenant** — the locator's `tenant` is not the envelope's.
///
/// An absent locator is every event written before SB-F3 and every kind but a port-sealed
/// `DECISION_SEALED`: nothing to check.
pub fn check_locator(e: &Event) -> Result<(), String> {
    let Some(loc) = &e.chain_locator else {
        return Ok(());
    };
    if matches!(e.kind.as_str(), "LEARNING_DECISION" | "LEARNING_OUTCOME") {
        return Err(format!(
            "tenant '{}': {}: LOCATOR ON LEARNING KIND — a {} event carries chain_locator (tag 34), \
             which the runtime writes only on a port-sealed DECISION_SEALED.",
            e.tenant, e.at(), e.kind
        ));
    }
    if loc.tenant != e.tenant {
        return Err(format!(
            "tenant '{}': {}: LOCATOR TENANT MISMATCH — chain_locator (tag 34) names tenant {:?}, not \
             the event's.",
            e.tenant, e.at(), loc.tenant
        ));
    }
    let env = crate::stage_b::ChainEnv::parse(&loc.env).ok_or_else(|| {
        format!(
            "tenant '{}': {}: MALFORMED LOCATOR — chain_locator (tag 34) env {:?} is not \
             \"sandbox\", \"live\" or \"\".",
            e.tenant,
            e.at(),
            loc.env
        )
    })?;
    crate::stage_b::ChainKey::new(&loc.tenant, &loc.flow_id, env, loc.version, loc.stripe)
        .map_err(|rule| {
            format!(
                "tenant '{}': {}: MALFORMED LOCATOR — chain_locator (tag 34) (flow {:?}, env {:?}, \
                 version {}, stripe {}) names no Stage B chain ({rule}).",
                e.tenant, e.at(), loc.flow_id, loc.env, loc.version, loc.stripe
            )
        })?;
    Ok(())
}

/// S10-O1 (seam-runtime deep-cleanup) — refuse an event without a valid `stream_id` (tag 27) or whose
/// `event_id` is not `{stream_id}/{local}`. A bare `event_id` is the pre-#1488 legacy shape, which no runtime
/// writes any more (seam-event.v1 § stream_id "Required"); there is no history boundary to accept it under.
pub fn require_streams(events: &[Event]) -> Result<(), String> {
    for e in events {
        if !crate::chain_key::is_valid_stream_id(&e.stream_id) {
            return Err(format!(
                "{} ({}): no valid stream_id — every seam-event.v1 event names its delivery stream; \
                 a bare, unstamped event is not accepted",
                e.at(), e.event_id
            ));
        }
        let prefixed = e
            .event_id
            .strip_prefix(e.stream_id.as_str())
            .is_some_and(|rest| rest.starts_with('/') && rest.len() > 1);
        if !prefixed {
            return Err(format!(
                "{}: event_id {} is not prefixed by its stream '{}/' — a bare event_id is not accepted",
                e.at(), e.event_id, e.stream_id
            ));
        }
    }
    Ok(())
}

/// Collapse at-least-once duplicates.
///
/// A duplicate is **byte-identical**, full stop — that is precisely what a retried delivery is.
///
/// It is tempting to key this on `event_id` (the spec says *"event_id dedups"*), and it is wrong: an
/// `event_id` is only unique for **chained** events, whose id embeds the store's audit sequence. The
/// periodic chain anchor is `chain-anchor:{len}#{len}`, so two anchors emitted over a *quiet* stream —
/// nothing sealed between them, the normal case — share an id and differ only in their timestamp. Refusing
/// that stream as a forgery is a false alarm on a healthy chain, and a verifier that cries wolf is worse
/// than no verifier.
///
/// The impostor check — two *different* events wearing one identity — therefore applies **only to chained
/// events**, where uniqueness is real and a substitution would be a genuine attack.
pub fn dedup(events: Vec<Event>) -> Result<(Vec<Event>, usize), String> {
    let d = dedup_with_warnings(events)?;
    Ok((d.events, d.duplicates))
}

/// [`dedup_with_warnings`]'s result.
pub struct Dedup {
    pub events: Vec<Event>,
    pub duplicates: usize,
    /// [`FLOW_REF_CONFLICT`] warnings, in arrival order. Never a failure.
    pub warnings: Vec<String>,
}

/// [`dedup`], plus the flow-attribution comparison (client-surfaces A9).
///
/// `flow_ref` (tag 28) is outside the canonical identity, so two copies differing only in it are ONE
/// event: the copy is collapsed and counted once (as a duplicate), never as a second link and never as
/// the impostor error. Their stamps are then compared separately, and a difference is a
/// [`FLOW_REF_CONFLICT`] warning. Identical stamps (both absent included) warn nothing. A kept event
/// whose `flow_ref` disagrees with its flow-kind `chain` on `flow_id`/`env` warns the same way (the
/// spec's consistency rule). A copy differing in anything that IS identity — `stream_id`, `chain`, a
/// payload byte — is untouched by this and still fails as before.
pub fn dedup_with_warnings(events: Vec<Event>) -> Result<Dedup, String> {
    use std::collections::HashMap;
    let mut seen: HashMap<Vec<u8>, Option<crate::wire::FlowRefPb>> = HashMap::new();
    let mut chained: HashMap<String, Vec<u8>> = HashMap::new();
    let mut out = Vec::with_capacity(events.len());
    let mut duplicates = 0;
    let mut warnings = Vec::new();
    let show = |f: &Option<crate::wire::FlowRefPb>| match f {
        None => "absent".to_string(),
        Some(f) => format!(
            "{{flow_id {:?}, rev {}, env {:?}, version {}}}",
            f.flow_id, f.rev, f.env, f.version
        ),
    };

    for e in events {
        if let Some(first) = seen.get(&e.bytes) {
            duplicates += 1;
            if *first != e.flow_ref {
                warnings.push(format!(
                    "{FLOW_REF_CONFLICT} — event_id {} ({}) arrived twice with different flow_ref \
                     stamps: {} then {}. flow_ref is unsealed attribution, so the copy was counted \
                     once; which flow it belongs to is not established by the seal.",
                    e.event_id,
                    e.at(),
                    show(first),
                    show(&e.flow_ref)
                ));
            }
            continue;
        }
        if let (Some(f), Some(c)) = (&e.flow_ref, &e.chain) {
            // The version is compared on sandbox only: a live flow_ref carries the promoted version
            // (or 0 before Promote) while the live chain key never carries one.
            let version_differs = f.env == "sandbox" && f.version != c.version;
            if c.kind == 2 && (f.flow_id != c.flow_id || f.env != c.env || version_differs) {
                warnings.push(format!(
                    "{FLOW_REF_CONFLICT} — event_id {} ({}): flow_ref names flow {:?} env {:?} \
                     version {}, but its flow chain (tag 29) is flow {:?} env {:?} version {}.",
                    e.event_id,
                    e.at(),
                    f.flow_id,
                    f.env,
                    f.version,
                    c.flow_id,
                    c.env,
                    c.version
                ));
            }
        }
        if e.is_link() {
            if let Some(first) = chained.get(&e.event_id) {
                if *first != e.bytes {
                    return Err(format!(
                        "chained event_id {} appears TWICE with DIFFERENT content.\n  \
                         A chained event's id embeds the audit sequence, a primary key — it cannot \
                         legitimately repeat. These are two different events wearing one identity: one is \
                         a forgery, and which one you accepted would depend on arrival order.",
                        e.event_id
                    ));
                }
            }
            chained.insert(e.event_id.clone(), e.bytes.clone());
        }
        seen.insert(e.bytes.clone(), e.flow_ref.clone());
        out.push(e);
    }
    Ok(Dedup {
        events: out,
        duplicates,
        warnings,
    })
}

/// Verify the hash chain from the stream alone, **one running head per tenant** (spec §Ordering &
/// integrity, U-RT-1/U-RT-3): each tenant chains against its own prior entry, from its own start —
/// never against another tenant's, and never one chain over the whole interleaved outbox.
///
/// `anchors` seeds a tenant's start from an anchored position (spec clause (f)) instead of genesis —
/// `(base_len, base_head)` per tenant name, exactly as the single-tenant `base_len`/`base_head` pair
/// used to seed the one chain this crate had before U-RT-1/U-RT-3. A tenant absent from `anchors`
/// starts at genesis. This function does **not** validate any `base_head` — the caller must have
/// already verified every one against a pinned issuer key before seeding it here ([`verify_anchor`]);
/// seeding an unverified head is exactly the "bare `(len, head)` pair" shape spec clause (f1) forbids.
///
/// Per `seam-event.v1.md`: for each event **that carries a `digest`**, in `seq` order **within its own
/// tenant's subsequence**, assert `prev_checksum == running_head` and `checksum == H(prev_checksum ‖
/// digest)`, then advance that tenant's head. A consumer walking the raw interleaved stream with one
/// shared head across tenants would see spurious chain breaks the moment two tenants both have chain
/// activity — this function walks the stream once but keeps the heads apart.
///
/// **Chained-ness is by field PRESENCE, not by `kind`.** A verifier keyed on `kind` trips over the first
/// `LEARNING_DECISION` in an unfiltered stream, and over the deliberately off-chain `chain_anchor`.
/// This check (and `advisory` counting) is GLOBAL, never per-tenant — an event with no chain fields is
/// counted once, before any tenant lookup. A NON-advisory event with no chain fields fails the walk
/// (seam-runtime deep-cleanup S9-O7): it is a stripped link or history this tool cannot check.
///
/// **The cutover-backfill trap.** A tenant's first *attempted* link not matching its start (genesis,
/// since an anchored tenant's start was already validated and cannot itself be wrong) is ambiguous:
/// either tampering, or an honest export that begins mid-chain for that tenant (a window cut after
/// that tenant's genesis, or — the concrete historical case — a pre-tenant-partitioning backfill that
/// zeroed `tenant` on old rows without rewriting their chain fields). Fired only when this is the
/// tenant's OWN first attempted link and it is unanchored (`links == 0 && base_len == 0`) — every
/// subsequent break, and every anchored tenant's first link, is unambiguous tampering (an anchored
/// start was already signature-verified, so a mismatch there cannot be an honest gap) and gets the
/// ordinary `BROKEN CHAIN` message.
pub fn chain_by_tenant(
    events: &[Event],
    anchors: &BTreeMap<String, (u64, Vec<u8>)>,
) -> Result<ChainReport, String> {
    walk(events, anchors, true)
}

/// [`chain`] over a window holding **one selected chain** (`seam-verify chain --chain`): every check runs
/// except V7, a manifest's listed heads, because the chains a tenant manifest lists are outside the
/// selection by construction. A manifest in the window is still well-formed, recomputed and at its signed
/// tenant head (D-163).
pub fn chain_selected(events: &[Event]) -> Result<ChainReport, String> {
    walk(events, &BTreeMap::new(), false)
}

fn walk(
    events: &[Event],
    anchors: &BTreeMap<String, (u64, Vec<u8>)>,
    manifest_heads: bool,
) -> Result<ChainReport, String> {
    let mut tenants: BTreeMap<String, TenantChain> = BTreeMap::new();
    let mut unconsumed_anchors: BTreeMap<String, u64> = anchors
        .iter()
        .map(|(t, (len, _))| (t.clone(), *len))
        .collect();

    let mut r = ChainReport {
        events: events.len(),
        links: 0,
        advisory: 0,
        duplicates: 0,
        unmodelled: Vec::new(),
        head: GENESIS.to_vec(),
        heads: vec![GENESIS.to_vec()],
        max_schema_by_link: vec![0],
        base_len: 0,
        tenants: BTreeMap::new(),
        unconsumed_anchors: BTreeMap::new(),
        chains: BTreeMap::new(),
        manifests: Vec::new(),
    };
    let mut keyed: BTreeMap<ChainKey, TenantChain> = BTreeMap::new();
    // `(stream_id, tenant)` chains that already hold a v2 (D-163) manifest: a v1 one cannot follow.
    let mut covering_tenants: BTreeSet<(String, String)> = BTreeSet::new();
    // `(stream_id, tenant)` chains that already hold a v3 (S-3 history boundary) manifest.
    let mut v3_tenants: BTreeSet<(String, String)> = BTreeSet::new();

    for e in events {
        // First, before the link/advisory split and before the unchained refusal — as the runtime
        // does — so a relabelled or stripped event reports the binding, never a downstream symptom of
        // it. Every entry point (`chain`, `chain_anchored`, and `bundle` through it) inherits it here.
        check_kind_payload(e)?;
        check_locator(e)?;
        let (Some(digest), Some(checksum)) = (e.digest.as_ref(), e.checksum.as_ref()) else {
            if !e.is_advisory() {
                // A chained kind with no chain fields: a stripped link or history this tool cannot
                // check. It cannot tell them apart from bytes, and neither may green (S9-O7): a strip
                // of the LAST link has no next link to catch it.
                return Err(format!(
                    "UNCHAINED EVENT — {}: a {} event carries no digest/checksum and is not an \
                     advisory kind. It is a stripped link or history this tool cannot check, and the \
                     chain does not verify over it.",
                    e.at(), e.kind
                ));
            }
            r.advisory += 1;
            continue;
        };

        // `chain_bundle` v1 (RTC C4): a chained event carrying tag 29 is on the chain its key names, from
        // `genesis(K)`. Without tag 29 it is `tenant`-scheme and falls through to the legacy walk below.
        if let Some(cref) = &e.chain {
            let key =
                ChainKey::new(
                    cref.kind,
                    &e.stream_id,
                    &e.tenant,
                    &cref.flow_id,
                    &cref.env,
                    cref.version,
                )
                .map_err(|rule| {
                    format!(
                    "{}: INVALID CHAIN KEY — tag 29 (kind {}, flow {:?}, env {:?}, version {}) \
                     with stream_id {:?} and tenant {:?} names no chain ({rule}).",
                    e.at(), cref.kind, cref.flow_id, cref.env, cref.version, e.stream_id, e.tenant
                )
                })?;
            let genesis = key.genesis().to_vec();
            let chain = keyed.entry(key.clone()).or_insert_with(|| TenantChain {
                head: genesis.clone(),
                links: 0,
                heads: vec![genesis],
                max_schema_by_link: vec![0],
                base_len: 0,
                open: None,
                first_batch: None,
            });
            if cref.seq != chain.links as u64 {
                return Err(format!(
                    "{}: CHAIN POSITION MISMATCH — tag 29 says position {} on {key}, but it is \
                     entry {} of that chain in this window.",
                    e.at(),
                    cref.seq,
                    chain.links
                ));
            }
            if chain.open.is_none() && e.prev_checksum != chain.head {
                let what = if chain.links == 0 {
                    "NOT GENESIS — the first entry of a chain-keyed chain must link to genesis(K)"
                } else {
                    "BROKEN CHAIN — prev_checksum does not match the chain's running head"
                };
                return Err(format!(
                    "{}: {what} on {key}.\n  expected {}\n  got      {}\n  \
                     An entry relabelled into a sibling chain, re-stamped onto another stream, \
                     forged, inserted, reordered or dropped fails here.",
                    e.at(),
                    hex(&chain.head),
                    hex(&e.prev_checksum)
                ));
            }
            link_rule(
                chain,
                e,
                digest,
                checksum,
                chain.links as u64,
                &format!("on {key}"),
            )?;
            if let Some(m) = &e.manifest {
                check_manifest_entry(
                    e,
                    m,
                    cref,
                    digest,
                    chain.first_batch,
                    &mut covering_tenants,
                    &mut v3_tenants,
                )?;
                r.manifests.push((e.seq, m.clone()));
            }
            chain.head = checksum.clone();
            chain.links += 1;
            chain.heads.push(chain.head.clone());
            if !e.is_modelled() {
                r.unmodelled.push((e.seq, e.kind.clone()));
            }
            let prev = *chain.max_schema_by_link.last().unwrap_or(&0);
            chain.max_schema_by_link.push(
                e.decision
                    .as_ref()
                    .map_or(prev, |d| prev.max(d.schema_version)),
            );
            continue;
        }

        if e.manifest.is_some() {
            return Err(format!(
                "tenant '{}': {}: MANIFEST_TENANT_HEAD_MISMATCH — a CHAIN_MANIFEST with no ChainRef \
                 (tag 29): it belongs on its tenant's chain-keyed chain at the position it signs.",
                e.tenant, e.at()
            ));
        }
        let is_fresh_partition = !tenants.contains_key(&e.tenant);
        let chain = tenants.entry(e.tenant.clone()).or_insert_with(|| {
            let (base_len, base_head) = anchors
                .get(&e.tenant)
                .map(|(len, head)| (*len, head.clone()))
                .unwrap_or((0, GENESIS.to_vec()));
            unconsumed_anchors.remove(&e.tenant);
            TenantChain {
                head: base_head.clone(),
                links: 0,
                heads: vec![base_head],
                max_schema_by_link: vec![0],
                base_len,
                open: None,
                first_batch: None,
            }
        });

        if chain.open.is_none() && e.prev_checksum != chain.head {
            if is_fresh_partition && chain.links == 0 && chain.base_len == 0 {
                return Err(format!(
                    "{}: NON-GENESIS FIRST LINK — tenant {:?}'s first observed chained event does \
                     not start at genesis.\n  \
                     expected {}\n  got      {}\n  \
                     EITHER this event was forged/inserted/reordered, OR this is an honest export that \
                     begins mid-chain for this tenant (a window cut after this tenant's genesis, or a \
                     cutover-spanning export predating this tenant's chain partitioning). Re-run with \
                     --from-anchor over a validated anchor for this tenant to resolve the ambiguity; \
                     absent one, treat this as tampering.",
                    e.at(),
                    e.tenant,
                    hex(&chain.head),
                    hex(&e.prev_checksum)
                ));
            }
            return Err(format!(
                "{}: BROKEN CHAIN — prev_checksum does not match tenant {:?}'s running head.\n  \
                 expected {}\n  got      {}\n  \
                 An event was forged, inserted, reordered, dropped, or had its chain fields stripped at \
                 or before this point.",
                e.at(),
                e.tenant,
                hex(&chain.head),
                hex(&e.prev_checksum)
            ));
        }
        link_rule(
            chain,
            e,
            digest,
            checksum,
            chain.base_len + chain.links as u64,
            &format!("for tenant {:?}", e.tenant),
        )?;
        chain.head = checksum.clone();
        chain.links += 1;
        chain.heads.push(chain.head.clone());
        // §Versioning: this link is verified — the check above needed no payload semantics — but if
        // its kind is one this build has never seen, its CONTENT is not. Recorded here rather than
        // inferred downstream, because by the time the report is printed the kind is gone. GLOBAL,
        // like `advisory` — not scoped per tenant.
        if !e.is_modelled() {
            r.unmodelled.push((e.seq, e.kind.clone()));
        }
        // Clause (e): track the running max over the SAME span this tenant's `heads` indexes. Taken
        // from the decision this link actually carries — an event with no decision leaves the max
        // where it was.
        let max_schema = match e.decision.as_ref() {
            Some(d) => (*chain.max_schema_by_link.last().unwrap_or(&0)).max(d.schema_version),
            None => *chain.max_schema_by_link.last().unwrap_or(&0),
        };
        chain.max_schema_by_link.push(max_schema);
    }

    if let Some((t, c)) = tenants.iter().find(|(_, c)| c.open.is_some()) {
        return Err(incomplete(
            &format!("for tenant {t:?}"),
            c.open.as_ref().unwrap(),
        ));
    }
    if let Some((k, c)) = keyed.iter().find(|(_, c)| c.open.is_some()) {
        return Err(incomplete(&format!("on {k}"), c.open.as_ref().unwrap()));
    }
    r.tenants = tenants;
    r.unconsumed_anchors = unconsumed_anchors;
    r.chains = keyed;
    if manifest_heads {
        check_manifest_heads(&r)?;
    }
    // Single-tenant mirror (§0): every window this crate verified before U-RT-1/U-RT-3, and any
    // genuinely single-tenant window today, hits exactly one entry here — and the top-level scalar
    // fields below reproduce that one entry's values byte-for-byte, so this is NOT a behaviour change
    // for any existing caller. A window spanning more than one tenant has no single honest value for
    // these fields; they fall back to the genesis sentinel and the caller is expected to read
    // `r.tenants` instead.
    // A window whose only chain is one chain-keyed chain mirrors it the same way.
    let sole = match (r.tenants.len(), r.chains.len()) {
        (1, 0) => r.tenants.values().next(),
        (0, 1) => r.chains.values().next(),
        _ => None,
    };
    if let Some(only) = sole {
        r.head = only.head.clone();
        r.heads = only.heads.clone();
        r.links = only.links;
        r.max_schema_by_link = only.max_schema_by_link.clone();
        r.base_len = only.base_len;
    }
    Ok(r)
}

/// The per-entry `CHAIN_MANIFEST` checks, on a link that has already verified (spec §CHAIN_MANIFEST):
///
/// 1. the structural rules ([`crate::manifest::check_structure`]);
/// 2. the envelope `classification` is `Internal`, the signed `tenant` is the envelope's, and the stored digest is the manifest's entry digest
///    recomputed from its own fields — so the fields the next two checks read are the ones the chain
///    commits to (a rewritten manifest with its old digest left in place is refused here, not trusted);
/// 3. D-163, a v2 manifest: it sits on the tenant chain (`kind = 1`) at `tenant_len`, its `prev_checksum`
///    the signed `tenant_head` (`MANIFEST_TENANT_HEAD_MISMATCH`). A v1 manifest (sealed before D-163,
///    [`crate::manifest::is_v1`]) signs no tenant head, so it gets no tenant-head check, but once a v2
///    manifest is on its `(stream_id, tenant)` chain a v1 one is `MANIFEST_DOWNGRADE` (the runtime never
///    goes back, so it is a forgery or a rollback). As seam-runtime `crates/seam-verify/src/chains.rs`
///    checks it @ `253f4995`.
fn check_manifest_entry(
    e: &Event,
    m: &crate::wire::ChainManifestPb,
    cref: &crate::wire::ChainRefPb,
    digest: &[u8],
    first_batch: Option<u64>,
    covering_tenants: &mut BTreeSet<(String, String)>,
    v3_tenants: &mut BTreeSet<(String, String)>,
) -> Result<(), String> {
    crate::manifest::check_version(m)
        .map_err(|why| format!("tenant '{}': {}: {why}", e.tenant, e.at()))?;
    crate::manifest::check_structure(m).map_err(|rule| {
        format!(
            "tenant '{}': {}: MALFORMED MANIFEST ({rule}) — the CHAIN_MANIFEST's chain list breaks \
             §CHAIN_MANIFEST.",
            e.tenant, e.at()
        )
    })?;
    if e.classification != "Internal" {
        return Err(format!(
            "tenant '{}': {}: ENTRY REWRITE — a CHAIN_MANIFEST's envelope classification is {:?}, \
             not \"Internal\".",
            e.tenant,
            e.at(),
            e.classification
        ));
    }
    // The signed tenant is the envelope's (seam-runtime `crates/seam-verify/src/entry.rs` @ `253f4995`). A
    // v1 manifest signs no tenant head, so this is its only binding to the chain it sits on.
    if m.tenant != e.tenant {
        return Err(format!(
            "tenant '{}': {}: ENTRY REWRITE — the CHAIN_MANIFEST signs tenant {:?}, not its \
             envelope's.",
            e.tenant,
            e.at(),
            m.tenant
        ));
    }
    let expect = crate::manifest::entry_digest(m);
    if digest != expect.as_slice() {
        return Err(format!(
            "tenant '{}': {}: ENTRY REWRITE — the CHAIN_MANIFEST's fields do not recompute its \
             digest (seam.audit.chain-manifest-entry.v1 over the {} preimage and signature).\n  \
             expected {}\n  got      {}",
            e.tenant,
            e.at(),
            if crate::manifest::is_v1(m) {
                "v1"
            } else if crate::manifest::is_v3(m) {
                "v3"
            } else {
                "v2"
            },
            hex(&expect),
            hex(digest)
        ));
    }
    let tenant = (e.stream_id.clone(), e.tenant.clone());
    // S-3: once a v3 manifest (signed history boundaries) is on the tenant chain, an older one cannot follow.
    if crate::manifest::is_v3(m) {
        v3_tenants.insert(tenant.clone());
    } else if v3_tenants.contains(&tenant) {
        return Err(format!(
            "tenant '{}': {}: MANIFEST_DOWNGRADE — a pre-v3 manifest (no signed S-3 history boundary) \
             after a v3 manifest on the same tenant chain.",
            e.tenant, e.at()
        ));
    }
    if crate::manifest::is_v1(m) {
        if covering_tenants.contains(&tenant) {
            return Err(format!(
                "tenant '{}': {}: MANIFEST_DOWNGRADE — a v1 manifest (no signed tenant head) after a \
                 v2 manifest on the same tenant chain.",
                e.tenant, e.at()
            ));
        }
        return Ok(());
    }
    if cref.kind != 1 || m.tenant_len != cref.seq || m.tenant_head != e.prev_checksum {
        return Err(format!(
            "tenant '{}': {}: MANIFEST_TENANT_HEAD_MISMATCH — the manifest signs tenant chain length \
             {}, but it sits at chain kind {} position {} or after another head.",
            e.tenant, e.at(), m.tenant_len, cref.kind, cref.seq
        ));
    }
    // S-3: a v3 manifest signs where the tenant chain switched to batches below `tenant_len`; the walk
    // stands at exactly `tenant_len` positions here.
    if crate::manifest::is_v3(m)
        && !boundary_agrees(first_batch, m.tenant_batch_boundary, m.tenant_len)
    {
        return Err(format!(
            "tenant '{}': {}: MANIFEST_BOUNDARY_MISMATCH — the tenant chain does not switch to Merkle \
             batches at the S-3 history boundary {:?} the manifest signs (walked: {:?}).",
            e.tenant,
            e.at(),
            m.tenant_batch_boundary,
            first_batch.filter(|b| *b < m.tenant_len)
        ));
    }
    covering_tenants.insert(tenant);
    Ok(())
}

/// V7 over a walked window: each chain a manifest lists has at least `len` links and its head at `len`
/// (`genesis(K)` at 0) — `MANIFEST_HEAD_MISMATCH`; a listed non-empty chain with no link in the window is
/// `CHAIN_MISSING`. Chain-keyed chains always start at genesis, so `heads[len]` is the head at `len`.
fn check_manifest_heads(r: &ChainReport) -> Result<(), String> {
    for (seq, m) in &r.manifests {
        for c in &m.chains {
            let key = ChainKey::new(2, &m.stream_id, &m.tenant, &c.flow_id, &c.env, c.version)
                .map_err(|rule| format!("seq {seq}: MALFORMED MANIFEST ({rule})"))?;
            let at = match r.chains.get(&key) {
                Some(tc) => usize::try_from(c.len)
                    .ok()
                    .and_then(|n| tc.heads.get(n))
                    .cloned(),
                None if c.len == 0 => Some(key.genesis().to_vec()),
                None => {
                    return Err(format!(
                        "tenant '{}': seq {seq}: CHAIN_MISSING — the manifest lists chain {:?} {:?} v{} at \
                         length {}, but the stream holds none of it.",
                        m.tenant, c.flow_id, c.env, c.version, c.len
                    ))
                }
            };
            if at.as_deref() != Some(c.head.as_slice()) {
                return Err(format!(
                    "tenant '{}': seq {seq}: MANIFEST_HEAD_MISMATCH — chain {:?} {:?} v{} at length {} does \
                     not have the head the manifest lists.",
                    m.tenant, c.flow_id, c.env, c.version, c.len
                ));
            }
            // S-3: a v3 manifest signs where each chain switched to batches below `len`; the walk must agree.
            if crate::manifest::is_v3(m) {
                let walked = r.chains.get(&key).and_then(|tc| tc.first_batch);
                if !boundary_agrees(walked, c.batch_boundary, c.len) {
                    return Err(format!(
                        "tenant '{}': seq {seq}: MANIFEST_BOUNDARY_MISMATCH — chain {:?} {:?} v{} does not \
                         switch to Merkle batches at the S-3 history boundary {:?} the manifest signs.",
                        m.tenant, c.flow_id, c.env, c.version, c.batch_boundary
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Verify the hash chain from the stream alone, from an **anchored start** (spec clause (f)):
/// `base_len`/`base_head` seed the running head of `anchor_tenant`'s chain in place of genesis; every
/// other tenant in the window is walked from genesis. [`chain`] is the special case `base_len == 0,
/// base_head == GENESIS`.
///
/// **Attribution is the anchor's own signed tenant (#835 step 4).** `anchor_tenant` is the anchor's
/// payload `tenant` — pass `&anchor.tenant` after [`verify_anchor`] accepted it. Since step 4 a
/// non-empty tenant verifies under the v2 framing only, which signs it, so the tenant an anchor seeds
/// is the one its issuer signed over. An untenanted anchor is a v1 signature, which never binds a
/// tenant: it seeds **only** the `""` (system) partition. The pre-#835 fallback that attributed an
/// untenanted anchor to the window's sole chained tenant is gone — it seeded a tenant chain from a
/// signature that never named that tenant. An anchor whose tenant has no chained event in the window
/// is left in [`ChainReport::unconsumed_anchors`] for the caller to refuse (spec clause (f0)).
pub fn chain_anchored(
    events: &[Event],
    anchor_tenant: &str,
    base_len: u64,
    base_head: &[u8],
) -> Result<ChainReport, String> {
    let mut anchors: BTreeMap<String, (u64, Vec<u8>)> = BTreeMap::new();
    if base_len != 0 {
        anchors.insert(anchor_tenant.to_string(), (base_len, base_head.to_vec()));
    }
    chain_by_tenant(events, &anchors)
}

/// Verify the hash chain from the stream alone, from **genesis**. The common case; see
/// [`chain_anchored`] for the general form spec clause (f) adds.
pub fn chain(events: &[Event]) -> Result<ChainReport, String> {
    chain_anchored(events, "", 0, &GENESIS)
}

// ---- the erasure certificate -----------------------------------------------------------------------

/// The digest an erasure certificate signs over — `seam.erasure-certificate.v1`.
///
/// Transcribed from `erasure-certificate.v1.md`. Two details are easy to get wrong and both are load-bearing:
///
/// 1. the **domain tag is length-PREFIXED**, not NUL-terminated;
/// 2. the `erased`/`held` **counts are themselves `put()`** — i.e. `u32le(4) ‖ u32le(count)`, not a bare
///    count. Get that wrong and every signature fails, which at least fails loudly.
///
/// List ORDER is part of the signed content. If it were not, ids could be permuted freely — harmless
/// looking, but it would mean the signature does not actually pin the list it claims to.
fn erasure_payload(c: &Cert) -> [u8; 32] {
    let mut h = Sha256::new();
    let mut put = |part: &[u8]| {
        h.update((part.len() as u32).to_le_bytes());
        h.update(part);
    };
    put(b"seam.erasure-certificate.v1");
    put(c.subject.as_bytes());
    put(&(c.erased.len() as u32).to_le_bytes());
    for id in &c.erased {
        put(id.as_bytes());
    }
    put(&(c.held.len() as u32).to_le_bytes());
    for id in &c.held {
        put(id.as_bytes());
    }
    put(&c.erased_at.to_le_bytes());
    put(&c.chain_head);
    put(c.issuer_aid.as_bytes());
    h.finalize().into()
}

/// Extract the ed25519 public key from an AID.
///
/// Two textual forms are in use — `aid:pubkey:<base64url>` and the algorithm-tagged
/// `aid:pubkey:ed25519:<base64url>`. Both encode the same 32 bytes; verification binds at the KEY level,
/// so the text form is not security-relevant, only its stability is.
pub fn aid_to_key(aid: &str) -> Result<[u8; 32], String> {
    use base64::Engine;
    let b64 = aid
        .strip_prefix("aid:pubkey:ed25519:")
        .or_else(|| aid.strip_prefix("aid:pubkey:"))
        .ok_or_else(|| format!("not an AID: {aid}"))?;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|e| format!("AID does not decode: {e}"))?;
    raw.try_into()
        .map_err(|_| "AID does not embed a 32-byte ed25519 key".to_string())
}

/// Verify a certificate against a **pinned** issuer AID.
///
/// # The pin is the whole point — do not remove it
///
/// `pinned_aid` is what YOU obtained out of band (Seam serves it at `GET /v1/trust/issuer-aid`). It is
/// compared against the AID the certificate *names*, and a mismatch is rejected before any signature work.
///
/// Deriving the key from `cert.issuer_aid` alone would make this **tautological**: an attacker forges a
/// certificate, signs it with their own key, names their own AID — and it verifies perfectly, against
/// themselves. A signature only means something relative to a key you already trusted. This is where that
/// trust enters.
pub fn erasure_certificate(pinned_aid: &str, c: &Cert) -> Result<(), String> {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    // SB-P6.5: a v3 certificate (any of tags 12-14 set) signs a preimage this build does not have. It is
    // refused as unsupported before any signature work, never checked against the v1 payload — that
    // payload leaves 12-14 out, so a pass there would vouch for fields the signature check never saw.
    if c.is_v3() {
        return Err(
            "this is an erasure certificate v3 (it carries request_locator, pinned_items or \
             request_entry_digest), which this verifier does not support. It is refused, not checked \
             against the v1 payload."
                .to_string(),
        );
    }
    if pinned_aid != c.issuer_aid {
        return Err(format!(
            "the certificate names issuer '{}', but you pinned '{}'.\n  \
             A signature only means something relative to a key you already trusted.",
            c.issuer_aid, pinned_aid
        ));
    }
    let key = aid_to_key(pinned_aid)?;
    let vk = VerifyingKey::from_bytes(&key).map_err(|e| format!("bad issuer key: {e}"))?;
    let sig: [u8; 64] = c
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| "signature is not 64 bytes".to_string())?;

    vk.verify(&erasure_payload(c), &Signature::from_bytes(&sig))
        .map_err(|_| {
            "the signature does not verify against the issuer's public key. The certificate is forged, \
             or its contents were altered after signing."
                .to_string()
        })
}

// ---- the chain-head attestation (A14 authenticity, design-b) ---------------------------------------

/// The v1 chain-head attestation domain tag: `tenant` is not signed.
const CHAIN_HEAD_ATTESTATION_DOMAIN_V1: &[u8] = b"seam.audit.chain-head-attestation.v1";
/// The v2 domain tag (seam-runtime #835): the v1 frames, then `frame(tenant)`.
const CHAIN_HEAD_ATTESTATION_DOMAIN_V2: &[u8] = b"seam.audit.chain-head-attestation.v2";

/// The 32-byte digest a `CHAIN_HEAD_ATTESTATION` signs over. `tenant: None` is the **v1** framing
/// (`seam.audit.chain-head-attestation.v1`); `Some(tenant)` is **v2** (`…v2`, then `frame(tenant)`).
///
/// Transcribed verbatim from `seam-event.v1.md` §CHAIN_HEAD_ATTESTATION. `frame(x) = u32le(len) ‖ x`, and
/// the integers are framed **little-endian** (`le64`/`le32`) — the same length-prefixed discipline as the
/// erasure payload, and the same two easy-to-miss details: the domain tag is length-prefixed (not
/// NUL-terminated), and `attested_len`/`digest_schema` are the raw LE bytes wrapped in a frame, never a
/// bare number. The signature is `Ed25519` over **this digest**, not over the preimage. A new domain tag
/// rather than a frame appended under the old one, so a tag always names exactly one framing.
fn chain_head_attestation_payload(a: &Attestation, tenant: Option<&str>) -> [u8; 32] {
    let mut h = Sha256::new();
    let mut frame = |part: &[u8]| {
        h.update((part.len() as u32).to_le_bytes());
        h.update(part);
    };
    frame(match tenant {
        None => CHAIN_HEAD_ATTESTATION_DOMAIN_V1,
        Some(_) => CHAIN_HEAD_ATTESTATION_DOMAIN_V2,
    });
    frame(&a.attested_len.to_le_bytes());
    frame(&a.attested_head);
    frame(&a.attested_at.to_le_bytes());
    frame(&a.digest_schema.to_le_bytes());
    frame(a.issuer_aid.as_bytes());
    if let Some(tenant) = tenant {
        frame(tenant.as_bytes());
    }
    h.finalize().into()
}

/// Does `sig` verify over `a` under the ONE framing its payload `tenant` selects? The seam-runtime
/// #835 step-4 rule, mirrored exactly (`verify_chain_head_attestation` in `seam-trust-aitp`): an empty
/// `tenant` verifies under **v1 only** (the system partition — v2 is never minted over an empty
/// tenant, and a v2 signature over `""` is refused), and a non-empty `tenant` under **v2 only**, so the
/// tenant is always inside the signature and relabelling it breaks verification.
///
/// There is no fallback, grace period or toggle. A v1 attestation carrying a non-empty `tenant` —
/// what the runtime minted for every tenant before #835 step 3 — is refused: its `tenant` sits outside
/// the signature and could have been relabelled. History signed that way does not verify here; verify
/// it from a v2 anchor onward.
fn attestation_signature_verifies(
    vk: &ed25519_dalek::VerifyingKey,
    a: &Attestation,
    sig: &ed25519_dalek::Signature,
) -> bool {
    use ed25519_dalek::Verifier;
    let framing = (!a.tenant.is_empty()).then_some(a.tenant.as_str());
    vk.verify(&chain_head_attestation_payload(a, framing), sig)
        .is_ok()
}

#[non_exhaustive]
pub struct IssuerReport {
    /// The number of `CHAIN_HEAD_ATTESTATION`s that verified (signature + non-vacuous). In genesis
    /// mode this always equals `covering` (every valid attestation is, trivially, past position 0).
    /// In anchored mode it also counts below-window and at-anchor attestations (verified, but not
    /// covering — see [`ChainReport::base_len`]).
    pub attestations: usize,
    /// The longest `attested_len` of any valid attestation — **absolute**, i.e. not relative to
    /// `base_len`, unlike `heads`/`max_schema_by_link` indexing.
    pub covered_prefix: u64,
    /// The number of `DECISION_SEALED` records whose v4 record digest recomputed and matched the wire
    /// `digest` (design-a). Every other `schema_version` is refused outright rather than left
    /// uncounted.
    pub records_recomputed: usize,
    /// **Spec (b′).** The number of chained, non-`DECISION_SEALED` links whose own fields recomputed
    /// the digest the chain links: `AUDIT_ENTRY` under the domain its action selects,
    /// `CHAIN_HEAD_ATTESTATION` under `seam.audit.chain-attest-entry.v1` and `ERASURE_CERTIFICATE` under
    /// `seam.audit.erasure-cert.v2`, each with its envelope classification bound. A mismatch is refused
    /// as `ENTRY REWRITE`, never counted.
    pub entries_recomputed: usize,
    /// **Spec (b′).** Chained, non-`DECISION_SEALED` links this build has no preimage for — an unknown
    /// action, `fact_appended`, or a kind it does not recompute — in stream order.
    ///
    /// **Always empty in an `Ok` from the default entry points** ([`verify_authenticity`],
    /// [`verify_authenticity_anchored`], [`verify_authenticity_by_tenant`]): they REFUSE an uncovered
    /// entry (spec `:293`, "uncovered and REFUSED under `--issuer`"). It is non-empty only when the
    /// caller opted in with [`AuthOptions::allow_uncovered`], and such a report is **not an
    /// authentication**: the content of these links was never checked, and spec §Versioning forbids
    /// folding them into a green claim. The CLI maps it to exit 2.
    pub uncovered: Vec<Uncovered>,
    /// **Spec clause (f4).** The number of valid attestations whose `attested_len` is strictly greater
    /// than `base_len` — the ones that actually warrant the window, as opposed to the anchor (which
    /// never counts, clause (f4)) or a below-window straggler (clause (f3), which never counts either).
    /// At least one is required for an anchored start to pass — see [`verify_authenticity_anchored`].
    /// In genesis mode (`base_len == 0`) this equals `attestations`, and is what the old zero-attestation
    /// refusal already required.
    pub covering: usize,
    /// **Spec clause (f3).** The number of valid attestations whose `attested_len` is strictly less
    /// than `base_len` — signature-verified (a forged one anywhere still fails the whole chain), but
    /// their position is not checkable against a window that does not contain it, so they are skipped
    /// and reported here rather than silently dropped. Always `0` in genesis mode.
    pub below_window: usize,
}

/// Options for the `_with` authenticity entry points. [`Default`] is the strict behaviour every other
/// entry point has.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuthOptions {
    /// Return `Ok` over uncovered chained entries instead of refusing them, so a caller can print a
    /// diagnostic report of what this build could not recompute. An `Ok` whose
    /// [`IssuerReport::uncovered`] is non-empty is **not an authentication** and must never be shown as
    /// one (spec §Versioning: a verifier claiming recompute coverage "MUST NOT fold them into a green
    /// claim"). Every other check still refuses exactly as it does without this option. `bundle` never
    /// sets it.
    pub allow_uncovered: bool,
}

impl AuthOptions {
    /// The strict default with [`AuthOptions::allow_uncovered`] set as given. The struct is
    /// `#[non_exhaustive]`, so callers outside this crate build it here rather than by literal.
    pub fn allow_uncovered(allow_uncovered: bool) -> Self {
        Self { allow_uncovered }
    }
}

/// The marker every uncovered-entry refusal starts with, so a caller can name the refusal without
/// parsing its prose.
pub const UNCOVERED_ENTRY: &str = "UNCOVERED ENTRY";

/// The uncovered-entry refusal (spec `:293`): `entries` are every uncovered link in the call, in the
/// order they were found. Lists each one, so the refusal itself is the diagnosis.
fn uncovered_refusal<'a>(entries: impl IntoIterator<Item = &'a Uncovered>) -> String {
    let entries: Vec<&Uncovered> = entries.into_iter().collect();
    let n = entries.len();
    let mut msg = format!(
        "{UNCOVERED_ENTRY} — {n} chained entr{} carr{} an action or kind this build cannot recompute, \
         so {} content is unverified, and --issuer refuses to report a green chain over content it \
         never checked (spec (b′): uncovered is REFUSED under --issuer). A rewritten entry relabelled \
         to an unknown action would otherwise verify. A newer producer needs a newer seam-verify.",
        if n == 1 { "y" } else { "ies" },
        if n == 1 { "ies" } else { "y" },
        if n == 1 { "its" } else { "their" },
    );
    for u in entries {
        msg.push_str(&format!("\n  {}", u.describe()));
    }
    msg
}

/// One chained link [`verify_authenticity_anchored`] could not recompute (spec (b′)): see
/// [`IssuerReport::uncovered`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Uncovered {
    pub seq: u64,
    /// The envelope tenant.
    pub tenant: String,
    pub kind: String,
    /// The `AUDIT_ENTRY` action, when the link carries one.
    pub action: Option<String>,
}

impl Uncovered {
    /// `seq S, tenant "t", kind "K", action "a"` — every wire string `Debug`-quoted, since each is
    /// whatever the stream carried.
    pub fn describe(&self) -> String {
        format!(
            "seq {}, tenant {:?}, kind {:?}, action {}",
            self.seq,
            self.tenant,
            self.kind,
            match &self.action {
                Some(a) => format!("{a:?}"),
                None => "(none)".to_owned(),
            }
        )
    }
}

/// The only record-digest formula this build implements (P7). Every other `schema_version` is
/// refused as unknown — never skipped, never recomputed under a formula it was not sealed with.
pub const RECORD_DIGEST_SCHEMA: u32 = 4;

/// Every v4 sub-digest (tags 11, 12, 13 and 15) is a SHA-256, so exactly this many bytes. A wire
/// value of any other length is malformed, not a shorter digest.
const V4_DIGEST_LEN: usize = 32;

/// A mandatory v4 digest slot (wire tag 11, 12 or 15): present, and exactly 32 bytes.
///
/// Absent is a **strip**, and the spec is explicit that it must be reported *distinctly* from a
/// digest mismatch — "someone removed a field" and "someone rewrote one" are different events with
/// different responses. Wrong-length is refused rather than hashed for the same reason: hashing a
/// malformed field would produce a well-formed digest that fails the comparison, surfacing a
/// MALFORMED record as though it had been REWRITTEN.
fn v4_required_digest<'a>(
    name: &str,
    tag: u32,
    value: &'a [u8],
    decision_id: &str,
) -> Result<&'a [u8], String> {
    // `len == 0` IS absence here — a total mapping over any bytes a decoder can be handed, including
    // an explicitly-encoded zero-length field (spec §"Presence on the wire").
    if value.is_empty() {
        return Err(strip_message(name, tag, decision_id));
    }
    if value.len() != V4_DIGEST_LEN {
        return Err(format!(
            "a v4 DECISION_SEALED ({decision_id}) carries a MALFORMED {name} (wire tag {tag}): {} \
             bytes, not {V4_DIGEST_LEN}.\n  \
             Refused rather than hashed. Hashing it would yield a well-formed digest that fails the \
             comparison, reporting a malformed field as though the record had been rewritten.",
            value.len()
        ));
    }
    Ok(value)
}

/// A mandatory v4 string slot (wire tag 14, 16 or 17): present, i.e. non-empty. The spec makes every
/// one of them mandatory on a conforming payload (a trust-less seal stamps the `"none"` sentinel
/// rather than leaving a slot empty), so empty is a strip, refused distinctly from a mismatch.
fn v4_required_str<'a>(
    name: &str,
    tag: u32,
    value: &'a str,
    decision_id: &str,
) -> Result<&'a str, String> {
    if value.is_empty() {
        return Err(strip_message(name, tag, decision_id));
    }
    Ok(value)
}

fn strip_message(name: &str, tag: u32, decision_id: &str) -> String {
    format!(
        "a v4 DECISION_SEALED ({decision_id}) carries NO {name} (wire tag {tag}).\n  \
         The v4 record-digest formula requires it. This is a STRIP, not a digest mismatch: the \
         record is REFUSED — not defaulted to an empty value, and there is no older formula to fall \
         back to. Defaulting to empty is what makes 'nobody participated' indistinguishable from \
         'somebody deleted the field'."
    )
}

/// The optional v4 sub-digest (wire tag 13). Absent is LEGITIMATE — it means no policy was bound to
/// that commitment — so absence is data here, carried into the preimage by the `opt` presence byte
/// rather than refused. Present-but-wrong-length is still malformed.
fn v4_optional_digest<'a>(
    name: &str,
    tag: u32,
    value: &'a [u8],
    decision_id: &str,
) -> Result<Option<&'a [u8]>, String> {
    // Same total `len == 0` rule as `v4_required_digest`, but here absence frames as `opt(None)`: an
    // explicitly-encoded zero-length tag 13 verifies identically to an omitted one.
    match value.len() {
        0 => Ok(None),
        V4_DIGEST_LEN => Ok(Some(value)),
        n => Err(format!(
            "a v4 DECISION_SEALED ({decision_id}) carries a MALFORMED {name} (wire tag {tag}): \
             present but {n} bytes, not {V4_DIGEST_LEN}.\n  \
             Absent is legitimate (no policy was bound); present-and-wrong-length is not, and is \
             refused rather than hashed."
        )),
    }
}

/// The 32-byte record digest a v4 `DECISION_SEALED` commits to — `seam.audit.record-digest.v4`.
///
/// Transcribed from `seam-event.v1.md` §Record digest (v4). `frame(x) = le32(len) ‖ x`;
/// `opt(x) = 0x00` when absent, `0x01 ‖ frame(x)` when present — so `None` and `Some("")` are
/// DISTINCT, and the presence byte is RAW (never itself framed).
///
/// ```text
/// frame("seam.audit.record-digest.v4")
/// ‖ frame(decision_id) ‖ frame(tenant) ‖ frame(namespace)
/// ‖ frame(ciphertext_digest) ‖ frame(le64(sealed_at))
/// ‖ frame(outcome) ‖ opt(mode) ‖ opt(policy_version) ‖ opt(supersedes)
/// ‖ frame(context_digest) ‖ frame(participation_digest) ‖ opt(policy_rules_digest)
/// ‖ frame(classification) ‖ frame(participants_digest)
/// ‖ frame(trust_basis_commitment) ‖ frame(auth_method)
/// ‖ frame(le32(schema_version))
/// ```
///
/// The sub-digests and the trust-basis commitment arrive **opaque on the wire** (tags 11-17); their
/// internal formulas belong to the runtime and to auditors and are deliberately not reimplemented
/// here — this is a wire-input recompute. `trust_basis_commitment` is framed as its ASCII string,
/// never the HMAC bytes, so no key is needed. `schema_version` is always the last slot. Strips of
/// the mandatory slots leave through the error channel, distinct from a mismatch.
pub fn record_digest_v4(d: &Decision) -> Result<[u8; 32], String> {
    let id = d.decision_id.as_str();
    let context_digest = v4_required_digest("context_digest", 11, &d.context_digest, id)?;
    let participation_digest =
        v4_required_digest("participation_digest", 12, &d.participation_digest, id)?;
    let policy_rules_digest =
        v4_optional_digest("policy_rules_digest", 13, &d.policy_rules_digest, id)?;
    let classification = v4_required_str("classification", 14, &d.classification, id)?;
    let participants_digest =
        v4_required_digest("participants_digest", 15, &d.participants_digest, id)?;
    let trust_basis_commitment =
        v4_required_str("trust_basis_commitment", 16, &d.trust_basis_commitment, id)?;
    let auth_method = v4_required_str("auth_method", 17, &d.auth_method, id)?;

    let mut buf: Vec<u8> = Vec::new();
    let frame = |buf: &mut Vec<u8>, part: &[u8]| {
        buf.extend_from_slice(&(part.len() as u32).to_le_bytes());
        buf.extend_from_slice(part);
    };
    let opt = |buf: &mut Vec<u8>, x: Option<&[u8]>| match x {
        None => buf.push(0x00),
        Some(b) => {
            buf.push(0x01);
            buf.extend_from_slice(&(b.len() as u32).to_le_bytes());
            buf.extend_from_slice(b);
        }
    };
    frame(&mut buf, b"seam.audit.record-digest.v4");
    frame(&mut buf, d.decision_id.as_bytes());
    frame(&mut buf, d.tenant.as_bytes());
    frame(&mut buf, d.namespace.as_bytes());
    frame(&mut buf, &d.ciphertext_digest);
    frame(&mut buf, &d.sealed_at.to_le_bytes());
    frame(&mut buf, d.outcome.as_bytes());
    opt(&mut buf, d.mode.as_deref().map(str::as_bytes));
    opt(&mut buf, d.policy_version.as_deref().map(str::as_bytes));
    opt(&mut buf, d.supersedes.as_deref().map(str::as_bytes));
    frame(&mut buf, context_digest);
    frame(&mut buf, participation_digest);
    opt(&mut buf, policy_rules_digest);
    frame(&mut buf, classification.as_bytes());
    frame(&mut buf, participants_digest);
    frame(&mut buf, trust_basis_commitment.as_bytes());
    frame(&mut buf, auth_method.as_bytes());
    frame(&mut buf, &d.schema_version.to_le_bytes());
    Ok(Sha256::digest(&buf).into())
}

/// Verify every `CHAIN_HEAD_ATTESTATION` in a window against the **pinned** issuer AIDs (A14,
/// design-b), from an **anchored start** (spec clause (f)): `base_len`/`base_head` are the position
/// and head the window begins at — `0`/[`GENESIS`] for a plain chain, or a validated anchor's
/// `(attested_len, attested_head)` for an anchored one. [`verify_authenticity`] is the special case.
///
/// # Why every attestation, and why at least one covers the window
///
/// A plain SHA-256 chain over a public genesis (or a public anchor — `GET /v1/anchors` is
/// unauthenticated) is *unkeyed*: a transport-controlling adversary can rebuild a self-consistent
/// chain from any fork point, and integrity-only verification passes it. The signed head is the
/// keyed root that closes this — a forger cannot mint a valid attestation without the issuer key. So:
///   * **the pin is load-bearing** (as for the erasure cert): the key comes from the caller's `--issuer`
///     AID, never from the attestation's own `issuer_aid` (that would let a forgery verify against its
///     forger). A named issuer that differs from the pin is refused before any signature work.
///   * **head-at-position** is what kills an *authentic* attestation spliced into a forged chain: the
///     signature checks out, but it attests a head the fabricated chain never produced at that
///     position. Position is **anchor-relative** (clause (f3)): link *k* of the window sits at
///     absolute position `base_len + k`, so an attestation at absolute `attested_len = P` is checked
///     against `heads[P - base_len]`.
///   * **zero COVERING attestations ⇒ REFUSE** (clause (f4), which re-scopes plain clause (d)). A
///     covering attestation is one whose `attested_len` is strictly greater than `base_len` — the
///     anchor itself never counts (the anchor feed is public, so a fabricated window appended to a
///     genuine anchor would otherwise authenticate with zero issuer coverage of its own), and neither
///     does an attestation landing exactly on the anchor's own position. A forger cannot mint a
///     covering attestation, so its absence over a window the caller asked to authenticate is the
///     fabricated-window tell.
///   * **a vacuous attestation (`attested_len == 0`) ⇒ REFUSE, outright**, wherever it lands. It
///     claims nothing — a conforming producer never signs the empty chain — so its wire presence is
///     itself the non-conforming-producer tell (spec clause (d), second sentence), and no valid
///     attestation beside it can save the window. Checked before window classification, so it applies
///     uniformly (this can only actually fire when `base_len == 0`, i.e. genesis mode — an anchored
///     window's `base_len` is never 0, spec clause (f2), so `attested_len == 0` there is necessarily
///     `< base_len` and would otherwise read as a below-window straggler).
///   * **a below-window attestation (`attested_len < base_len`) is signature-verified but its
///     position is uncheckable** — the window holds no head for it (clause (f3)). It is skipped and
///     REPORTED (`IssuerReport::below_window`), never silently dropped and never counted toward
///     coverage: the read→sign→append race the spec permits can legitimately place such an
///     attestation inside a window cut right after it.
///
/// `heads`/`max_schema_by_link` are [`ChainReport::heads`]/[`ChainReport::max_schema_by_link`] from a
/// passing [`chain_anchored`] call with the SAME `base_len`/`base_head` (the caller runs integrity
/// first). Every attestation present must pass signature verification; a single failure aborts with
/// `Err` (a forged one in the mix is an attack, even if others pass).
///
/// # design-a — every record self-verifies (record digest v4, P7)
///
/// The attestation (design-b) covers a *prefix* and only exists if the runtime emitted one; a payload
/// rewrite in an unattested tail would slip past it. So under `--issuer` this ALSO recomputes each
/// `DECISION_SEALED`'s v4 digest from its structural columns (spec §Record digest) and compares it to
/// the wire `digest` (tag 19): a mismatch is a **payload rewrite** (a column changed after sealing; the
/// link's triple still hashes, but the digest no longer matches the payload). A record missing a
/// mandatory column (tag 10, 11, 12, 14, 15, 16 or 17) is REFUSED as a **strip**, distinct from a
/// mismatch. Any `schema_version` other than 4 is REFUSED as cannot-verify — never skipped, and never
/// recomputed under another formula.
///
/// # (b′) — every other chained entry recomputes, and an uncovered one is REFUSED
///
/// Each chained non-`DECISION_SEALED` link is recomputed from its own fields (an `ENTRY REWRITE` on a
/// mismatch). A link this build has no preimage for (an unknown action, `fact_appended`, an unknown
/// kind) is **uncovered**, and an uncovered link is REFUSED (spec `:293`) with an error starting
/// [`UNCOVERED_ENTRY`] that lists each one. That refusal comes last, after every attestation check and
/// the coverage check, so an attestation failure takes precedence over it (the runtime's order). Use
/// [`verify_authenticity_anchored_with`] and [`AuthOptions::allow_uncovered`] to get a diagnostic
/// report instead, which is not an authentication.
pub fn verify_authenticity_anchored(
    events: &[Event],
    heads: &[Vec<u8>],
    max_schema_by_link: &[u32],
    pinned_aids: &[String],
    base_len: u64,
    base_head: &[u8],
) -> Result<IssuerReport, String> {
    verify_authenticity_anchored_with(
        events,
        heads,
        max_schema_by_link,
        pinned_aids,
        base_len,
        base_head,
        &AuthOptions::default(),
    )
}

/// [`verify_authenticity_anchored`] with [`AuthOptions`]. With the default options the two are the same
/// call. With [`AuthOptions::allow_uncovered`] an uncovered entry no longer refuses: the `Ok` report
/// carries it in [`IssuerReport::uncovered`], and that report is **not an authentication**.
pub fn verify_authenticity_anchored_with(
    events: &[Event],
    heads: &[Vec<u8>],
    max_schema_by_link: &[u32],
    pinned_aids: &[String],
    base_len: u64,
    base_head: &[u8],
    opts: &AuthOptions,
) -> Result<IssuerReport, String> {
    use ed25519_dalek::{Signature, VerifyingKey};

    // `--issuer` is repeatable: a chain that spans an issuer-key ROTATION carries attestations from the
    // retired key AND the new one, and each must verify against SOME AID the caller pinned. Every pinned
    // AID must be well-formed up front — a typo'd pin silently matching nothing would weaken the gate.
    let keys: Vec<(&str, VerifyingKey)> = pinned_aids
        .iter()
        .map(|aid| {
            let key = aid_to_key(aid)?;
            let vk = VerifyingKey::from_bytes(&key).map_err(|e| format!("bad issuer key: {e}"))?;
            Ok((aid.as_str(), vk))
        })
        .collect::<Result<_, String>>()?;

    let mut attestations = 0usize;
    let mut covering = 0usize;
    let mut below_window = 0usize;
    let mut covered_prefix = 0u64;
    let mut records_recomputed = 0usize;
    let mut entries_recomputed = 0usize;
    let mut uncovered = Vec::new();

    // design-a: every DECISION_SEALED recomputes under v4. A version other than 4 is refused; a v4
    // record missing a mandatory column is a strip — reported distinctly from a mismatch.
    //
    // (b′): every OTHER chain link recomputes from its own fields, here, in this first loop. It runs to
    // completion before the attestation loop below starts, so no below-window or at-anchor `continue`
    // there can ever skip past a rewritten entry.
    for e in events {
        if e.is_link() && e.decision.is_none() {
            match entry::recompute(e) {
                entry::Body::Recomputed => entries_recomputed += 1,
                entry::Body::Uncovered => uncovered.push(Uncovered {
                    seq: e.seq,
                    tenant: e.tenant.clone(),
                    kind: e.kind.clone(),
                    action: e.audit.as_ref().map(|a| a.action.clone()),
                }),
                entry::Body::Rewritten(what) if what.ends_with("classification") => {
                    return Err(format!(
                        "{}: ENTRY REWRITE — the chained {what} ({:?}) is not the label its action \
                         or kind fixes.\n  The envelope classification sits outside the digest, so a \
                         relabel leaves the link hashing; it is bound to the action or kind instead, and \
                         this one was changed after the entry was chained.",
                        e.at(), e.classification
                    ));
                }
                entry::Body::Rewritten(what) => {
                    return Err(format!(
                        "{}: ENTRY REWRITE — the chained {what}'s fields do not recompute the \
                         digest the chain links.\n  A field (e.g. an actor, a session, an attested head or an \
                         erased id) was rewritten after the entry was chained: the link still hashes, but \
                         the entry no longer matches it.",
                        e.at()
                    ));
                }
            }
        }
        let Some(d) = e.decision.as_ref() else {
            continue;
        };
        // A version other than 4 is REFUSED, never skipped (spec §Record digest: "a verifier
        // recomputes v4 only and refuses every other schema_version as unknown").
        //
        // There is deliberately no older formula and no link-only exemption any more. Before P7 a v1
        // record was skipped as "not recomputable", and that skip was a hole the verifier had to guard
        // structurally (relabel a covered record to v1 and the recompute never ran). With one formula
        // there is nothing to downgrade INTO: a relabel to 1, 2 or 3 lands here and fails, and a newer
        // version is refused rather than misreported as a rewrite. "I cannot check this, so it passes"
        // is precisely the shape of a downgrade, so the only honest answer is to say so and fail.
        if d.schema_version != RECORD_DIGEST_SCHEMA {
            let relation = if d.schema_version > RECORD_DIGEST_SCHEMA {
                "NEWER THAN THIS VERIFIER"
            } else {
                "RETIRED (v1-v3 were retired by P7)"
            };
            return Err(format!(
                "CANNOT VERIFY: a DECISION_SEALED ({}) declares schema_version {}, which is {relation}.\n  \
                 This build implements only the v{RECORD_DIGEST_SCHEMA} record-digest formula; it cannot \
                 prove a record matches a digest computed under a formula it does not have. Refused \
                 rather than skipped — treating an unknown version as cannot-recompute-so-pass is how a \
                 downgrade gets through.",
                d.decision_id, d.schema_version
            ));
        }
        if d.ciphertext_digest.is_empty() {
            return Err(format!(
                "a v{} DECISION_SEALED ({}) carries NO ciphertext_digest (tag 10).\n  \
                 Every record is required to commit its SHA256(ciphertext); an absent tag 10 is a \
                 strip/downgrade attack (rewrite a field, drop the commitment, leave the \
                 (prev,digest,checksum) triple intact so the signed head still matches) — refused, not \
                 treated as cannot-recompute-so-pass.",
                d.schema_version, d.decision_id
            ));
        }
        // Compare against the event's own digest (tag 19). A chained DECISION_SEALED always carries it;
        // if it is absent the integrity pass already flagged the event UNVERIFIABLE, so there is nothing to
        // compare here (do not invent a pass).
        let Some(wire_digest) = e.digest.as_ref() else {
            continue;
        };
        // The `?` is what keeps a STRIP distinct from a MISMATCH — a strip leaves through the error
        // channel with its own wording, a mismatch is the inequality tested underneath.
        let recomputed = record_digest_v4(d)?;
        if wire_digest.as_slice() != recomputed {
            return Err(format!(
                "a v{} DECISION_SEALED ({}) does NOT match its own digest.\n  \
                 recomputed {}\n  wire       {}\n  \
                 A structural column (e.g. outcome) was rewritten after sealing: the chain link still \
                 hashes, but the record digest no longer matches the payload it commits to.",
                d.schema_version,
                d.decision_id,
                hex(&recomputed),
                hex(wire_digest)
            ));
        }
        records_recomputed += 1;
    }

    for e in events {
        let Some(a) = e.attestation.as_ref() else {
            continue;
        };
        // U-RT-3 Phase 3 — reader obligations on tenant, checked FIRST, before the pin and the
        // signature, exactly where seam-runtime's own seam-verify checks it. Since #835 step 4 the
        // payload tenant selects the one signed framing, so a relabelled or stripped tenant would also
        // fail the signature — but checking agreement first names the actual defect (the artifact
        // disagrees with itself) instead of a generic signature failure.
        //
        // The payload tenant must EQUAL the envelope's (#835 step 4). An empty payload tenant under a
        // named envelope — an attestation minted before U-RT-3 Phase 2 — used to be accepted on the
        // envelope's word and counted as "tenant-unbound"; it is now this same refusal, because its v1
        // signature never named the tenant whose chain it is attributed to.
        if a.tenant != e.tenant {
            return Err(format!(
                "ATTESTATION TENANT MISMATCH — a CHAIN_HEAD_ATTESTATION over len {} carries payload \
                 tenant '{}', but its own envelope tenant is '{}'.\n  \
                 The envelope is set by the transport, the payload tenant by the signer's own record \
                 of which tenant it was attesting (and, since #835 step 4, signed); a genuine \
                 attestation always agrees with itself. An empty payload tenant under a named \
                 envelope (minted before U-RT-3 Phase 2) is this same refusal. Refused outright, \
                 never silently trusted on either field alone.",
                a.attested_len, a.tenant, e.tenant
            ));
        }
        // The pin, before any signature work (as for the erasure cert): the attestation must NAME one of
        // the AIDs the caller pinned. An issuer outside the pinned set = FAIL, exactly as a single-pin
        // mismatch always was.
        let Some((_, vk)) = keys.iter().find(|(aid, _)| *aid == a.issuer_aid) else {
            return Err(format!(
                "a CHAIN_HEAD_ATTESTATION names issuer '{}', but you pinned [{}].\n  \
                 A signature only means something relative to a key you already trusted; deriving the key \
                 from the attestation's own issuer would let a forgery verify against its forger.",
                a.issuer_aid,
                pinned_aids.join(", ")
            ));
        };
        let sig: [u8; 64] = a
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| "attestation signature is not 64 bytes".to_string())?;
        if !attestation_signature_verifies(vk, a, &Signature::from_bytes(&sig)) {
            return Err(format!(
                "a CHAIN_HEAD_ATTESTATION over len {} (tenant {:?}) does not verify against the pinned \
                 issuer's key under the one framing its tenant selects (v1 for the empty tenant, v2 for \
                 a named one — #835 step 4, no fallback). The attestation is forged, or its (len, head, \
                 tenant) was altered after signing, or it is a v1 signature carrying a tenant (minted \
                 before #835 step 3: verify from a v2 anchor onward) — or it was signed under a framing \
                 newer than this verifier, in which case upgrade seam-verify before concluding forgery.",
                a.attested_len, a.tenant
            ));
        }
        // spec clause (d), second sentence, checked FIRST and unconditionally — before any window
        // classification — exactly as spec clause (f)'s position table orders it: an attestation whose
        // `attested_len` is 0 makes no claim (a conforming producer never signs the empty chain, spec
        // §Triggers), so its presence on the wire is itself the non-conforming-producer tell, and it
        // can never be the attestation that satisfies coverage. REFUSED outright and unconditionally,
        // even when valid attestations sit beside it. Checked after the signature so "the pinned
        // issuer really signed this nothing" is established fact, not conjecture, when refused.
        if a.attested_len == 0 {
            return Err(format!(
                "a CHAIN_HEAD_ATTESTATION is VACUOUS — attested_len is 0, a signed claim about the \
                 empty prefix.\n  \
                 It claims nothing (a conforming producer never signs the empty chain), so its very \
                 presence on the wire means a non-conforming or rolled-back producer signed with \
                 issuer '{}'. Refused outright per spec clause (d) — it can never be the attestation \
                 that authenticates a stream.",
                a.issuer_aid
            ));
        }

        attestations += 1;
        covered_prefix = covered_prefix.max(a.attested_len);

        // Spec clause (f3) — window positions are anchor-relative. `attested_len` is an ABSOLUTE
        // position; the window only holds heads for positions >= base_len.
        if a.attested_len < base_len {
            // Uncheckable against this window (it has no head there) — the signature above already
            // proved this is a genuine, issuer-signed artifact, so it is not a failure, just not
            // evidence FOR this window either. Skipped and reported, never counted toward coverage.
            below_window += 1;
            continue;
        }
        if a.attested_len == base_len {
            // Checkable against the anchor itself (or, in genesis mode with base_len == 0, this arm is
            // unreachable — attested_len == 0 already returned above). The head must match the start
            // this window began at; it does NOT count toward coverage (clause (f4)) — attesting the
            // anchor's own position warrants nothing IN the window.
            if a.attested_head.as_slice() != base_head {
                return Err(format!(
                    "a CHAIN_HEAD_ATTESTATION attests head {} at len {}, this window's anchor \
                     position, but the anchor's head there is {}.\n  \
                     The signature is authentic, so this is an issuer-signed head SPLICED onto a \
                     different (forged or diverged) chain — exactly what the position check exists to \
                     catch.",
                    hex(&a.attested_head),
                    a.attested_len,
                    hex(base_head)
                ));
            }
            continue;
        }

        // base_len < attested_len: a genuine in-window position. Relative index into THIS window's
        // heads/max_schema_by_link — `heads[0]` is the start, `heads[k]` is after k links past it.
        let rel = (a.attested_len - base_len) as usize;

        // Head-at-position: the attested head must be the running head after `rel` links past the
        // start. An attestation over a position the window never reaches has no head to check against
        // — a FAIL, not a silent pass (it cannot be attesting *this* window).
        let want = heads.get(rel).ok_or_else(|| {
            format!(
                "a CHAIN_HEAD_ATTESTATION attests len {}, but the window (anchored at {}) has only {} \
                 chained links — it cannot be covering this window.",
                a.attested_len,
                base_len,
                heads.len().saturating_sub(1)
            )
        })?;
        if want.as_slice() != a.attested_head.as_slice() {
            return Err(format!(
                "a CHAIN_HEAD_ATTESTATION attests head {} at len {}, but this window's head there is \
                 {}.\n  \
                 The signature is authentic, so this is an issuer-signed head SPLICED onto a different \
                 (forged or diverged) chain — exactly what the position check exists to catch.",
                hex(&a.attested_head),
                a.attested_len,
                hex(want)
            ));
        }
        // spec (e)/(f5): the CEILING check, re-scoped to the window. `digest_schema` asserts that
        // every record in the attested SPAN (from the start to `rel` links past it) has
        // `schema_version <= digest_schema`. Checked here — after the position check above, so we
        // already know this attestation really covers THIS window at THIS length, and a ceiling
        // failure is never reported for an attestation that was actually spliced.
        //
        // Indexed by `rel`, NOT a running max over everything seen so far, and never seeded from the
        // anchor's own `digest_schema` (clause (f5) — that field is a CEILING on the prefix below the
        // window, not the window's actual max; seeding from it would refuse a genuinely old in-window
        // attestation over an all-v4 span). A stale attestation legitimately covers a SHORTER prefix
        // than the window's current length (the head is read, signed, and appended without a lock, so
        // the chain advances underneath it) — comparing it against records sealed after it was signed
        // would refuse a valid attestation for a race the design explicitly permits.
        //
        // `>=`, never `==`: a ceiling only ever rises and attestations are never re-signed, so an
        // attestation's ceiling may legitimately sit above every record it covers.
        // FAIL-CLOSED on a short slice, never `unwrap_or(0)` — see [`verify_authenticity`]'s doc for
        // why (reachable by an embedder passing mismatched vectors, not by this crate's own CLI).
        let Some(max_covered) = max_schema_by_link.get(rel).copied() else {
            return Err(format!(
                "internal: max_schema_by_link has {} entries but an attestation covers len {} (window \
                 position {rel}).\n  \
                 This cannot happen for a report produced by `chain_anchored()` — the two vectors are \
                 built together and are always the same length. It means a caller passed a `heads` and \
                 a `max_schema_by_link` from different reports. Refusing rather than skipping the \
                 ceiling check: a verifier that silently drops a refusal is worse than one that stops.",
                max_schema_by_link.len(),
                a.attested_len
            ));
        };
        if a.digest_schema < max_covered {
            return Err(format!(
                "a CHAIN_HEAD_ATTESTATION claims digest_schema {} at len {}, but a DECISION_SEALED \
                 in the window it covers is schema_version {}.\n  \
                 The signature is authentic, so the ISSUER signed a false ceiling: the attestation \
                 understates the verification regime of the very records it attests. This is a \
                 SIGNED DOWNGRADE claim — distinct from a payload rewrite (the records are intact) \
                 and from a tag-10 strip (nothing is missing). The usual cause is a rolled-back \
                 producer whose CURRENT_SCHEMA_VERSION regressed while the chain ahead of it did not.",
                a.digest_schema, a.attested_len, max_covered
            ));
        }
        covering += 1;
    }

    if covering == 0 {
        return Err(format!(
            "--issuer was given, but the window carries NO chain-head attestation covering it \
             (attested_len strictly greater than {base_len}).\n  \
             An issuer-signed head cannot be minted without the issuer key, so its absence over a \
             window you asked to authenticate is the fabricated-window tell. The start's own anchor \
             cannot satisfy this by itself — spec clause (f4): the anchor feed is public, so a \
             fabricated window appended to a genuine anchor would otherwise authenticate with zero \
             issuer coverage of its own — refusing rather than reporting a green window no issuer \
             ever signed."
        ));
    }
    // Spec `:293`: an uncovered chained entry is REFUSED under `--issuer`. Last, after the attestation
    // and coverage checks, which keeps the runtime's precedence.
    if !uncovered.is_empty() && !opts.allow_uncovered {
        return Err(uncovered_refusal(&uncovered));
    }
    Ok(IssuerReport {
        attestations,
        covered_prefix,
        records_recomputed,
        entries_recomputed,
        uncovered,
        covering,
        below_window,
    })
}

/// Verify every `CHAIN_HEAD_ATTESTATION` in the stream against the **pinned** issuer AIDs, from
/// **genesis**. The common case; see [`verify_authenticity_anchored`] for the general form spec
/// clause (f) adds, and for the full rationale (every point below still applies here — genesis is
/// simply `base_len == 0, base_head == GENESIS`).
pub fn verify_authenticity(
    events: &[Event],
    heads: &[Vec<u8>],
    max_schema_by_link: &[u32],
    pinned_aids: &[String],
) -> Result<IssuerReport, String> {
    verify_authenticity_anchored(events, heads, max_schema_by_link, pinned_aids, 0, &GENESIS)
}

/// [`verify_authenticity_anchored`], fanned out **per tenant** over a [`ChainReport`] from
/// [`chain_by_tenant`]/[`chain_anchored`]/[`chain`] — U-RT-1/U-RT-3's chains are independent per
/// tenant, so authenticity is too: one tenant's attestations say nothing about another's, and running
/// every tenant's events through a single window's `heads`/`max_schema_by_link` (as pre-U-RT-1 code
/// did) would check records against the WRONG chain the moment more than one tenant is present.
///
/// Each tenant's events are its own (filtered by envelope `tenant`), its own window is
/// `tc.heads`/`tc.max_schema_by_link`, and its own start is `(tc.base_len, tc.heads[0])` — genesis for
/// an unanchored tenant, `chain_by_tenant`'s own seed for an anchored one (see that function: it stores
/// the start head as `heads[0]` before any link is appended). A tenant failing authenticity fails the
/// whole call — there is no such thing as "some tenants authenticated." That includes an uncovered
/// entry in any one tenant: it refuses the whole call, but only after every tenant's attestations have
/// passed, so an attestation failure in any tenant takes precedence (the runtime's order). The refusal
/// lists the uncovered entries of every tenant.
pub fn verify_authenticity_by_tenant(
    events: &[Event],
    report: &ChainReport,
    pinned_aids: &[String],
) -> Result<BTreeMap<String, IssuerReport>, String> {
    verify_authenticity_by_tenant_with(events, report, pinned_aids, &AuthOptions::default())
}

/// [`verify_authenticity_by_tenant`] with [`AuthOptions`]. With [`AuthOptions::allow_uncovered`] the
/// per-tenant reports carry their uncovered entries instead of refusing, and a map in which any of
/// them is non-empty is **not an authentication**.
pub fn verify_authenticity_by_tenant_with(
    events: &[Event],
    report: &ChainReport,
    pinned_aids: &[String],
    opts: &AuthOptions,
) -> Result<BTreeMap<String, IssuerReport>, String> {
    // Every tenant runs with uncovered allowed, so all attestation checks complete first; the refusal
    // is then taken over the whole call.
    let per_tenant = AuthOptions {
        allow_uncovered: true,
    };
    let mut out = BTreeMap::new();
    for (tenant, tc) in &report.tenants {
        let tenant_events: Vec<Event> = events
            .iter()
            .filter(|e| &e.tenant == tenant)
            .cloned()
            .collect();
        let base_head = tc.heads.first().map(Vec::as_slice).unwrap_or(&GENESIS);
        let ir = verify_authenticity_anchored_with(
            &tenant_events,
            &tc.heads,
            &tc.max_schema_by_link,
            pinned_aids,
            tc.base_len,
            base_head,
            &per_tenant,
        )
        .map_err(|e| format!("tenant {tenant:?}: {e}"))?;
        out.insert(tenant.clone(), ir);
    }
    if !opts.allow_uncovered && out.values().any(|ir| !ir.uncovered.is_empty()) {
        let mut all: Vec<&Uncovered> = out.values().flat_map(|ir| &ir.uncovered).collect();
        all.sort_by_key(|u| u.seq);
        return Err(uncovered_refusal(all));
    }
    Ok(out)
}

/// Validate an anchor `CHAIN_HEAD_ATTESTATION` against a **pinned** issuer AID, BEFORE it is trusted
/// as an anchored start (spec clauses (f1)/(f2)). Run standalone, ahead of [`chain_anchored`]: the
/// anchor seeds the window that function verifies, so it must be validated before that window is even
/// parsed — seeding an unverified head is exactly the "bare `(len, head)` pair" shape clause (f1)
/// forbids as an input.
///
/// This is deliberately a small, self-contained duplicate of the pin+signature+vacuous checks inside
/// [`verify_authenticity_anchored`]'s attestation loop, in the spirit of this crate's preference
/// for duplication over a shared helper across a control-flow seam: the anchor check runs at a different point in the caller's control
/// flow (before a `ChainReport` exists at all) and sharing a helper across that seam is not worth the
/// coupling.
pub fn verify_anchor(anchor: &Attestation, pinned_aids: &[String]) -> Result<(), String> {
    use ed25519_dalek::{Signature, VerifyingKey};

    let keys: Vec<(&str, VerifyingKey)> = pinned_aids
        .iter()
        .map(|aid| {
            let key = aid_to_key(aid)?;
            let vk = VerifyingKey::from_bytes(&key).map_err(|e| format!("bad issuer key: {e}"))?;
            Ok((aid.as_str(), vk))
        })
        .collect::<Result<_, String>>()?;

    let Some((_, vk)) = keys.iter().find(|(aid, _)| *aid == anchor.issuer_aid) else {
        return Err(format!(
            "the anchor names issuer '{}', but you pinned [{}].\n  \
             A signature only means something relative to a key you already trusted; deriving the key \
             from the anchor's own issuer would let a forged anchor verify against its forger.",
            anchor.issuer_aid,
            pinned_aids.join(", ")
        ));
    };
    let sig: [u8; 64] = anchor
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| "anchor signature is not 64 bytes".to_string())?;
    if !attestation_signature_verifies(vk, anchor, &Signature::from_bytes(&sig)) {
        return Err(format!(
            "the anchor's signature (tenant {:?}) does not verify against the pinned issuer's key under \
             the one framing its tenant selects (v1 for the empty tenant, v2 for a named one — #835 \
             step 4, no fallback). It is forged, or its (len, head, tenant) was altered after signing, \
             or it is a v1 signature carrying a tenant (minted before #835 step 3: use a v2 anchor) — \
             or it was signed under a framing newer than this verifier, in which case upgrade \
             seam-verify before concluding forgery.",
            anchor.tenant
        ));
    }

    // spec clause (f2): a vacuous anchor (attested_len == 0) claims the empty prefix — a conforming
    // producer never signs it (spec clause (d)), so accepting it as a start would re-create genesis
    // seeding through the back door, under an artifact no conforming producer emits. Checked AFTER the
    // signature, per (f1): "the anchor's signature MUST verify ... before anything is verified from
    // it" — so "the pinned issuer really signed this nothing" is established fact when refused.
    if anchor.attested_len == 0 {
        return Err(format!(
            "the anchor is VACUOUS — attested_len is 0, a signed claim about the empty prefix.\n  \
             It claims nothing (a conforming producer never signs the empty chain), so accepting it \
             as an anchored start would re-create genesis seeding through the back door, under an \
             artifact no conforming producer emits, signed by issuer '{}'.",
            anchor.issuer_aid
        ));
    }
    Ok(())
}

/// The truncation check (seam-sdk#140), unblocked by `seam-runtime`'s `GET /v1/anchors` feed
/// (seam-runtime#422, live since 2026-08-26).
///
/// A stream cut at the tail is **internally consistent and verifies green** — every link that
/// exists still chains correctly, so [`chain`]/[`chain_anchored`] alone can never tell "this is
/// the whole chain" from "this is a truncated prefix of it". That is not a bug in those
/// functions; it is a property of hashing alone, and it is why this is a SEPARATE check rather
/// than a flag on them. What closes the gap is an **independently-held** signed artifact the
/// caller did not get from the stream under test — fetched out of band (the anchor feed; this
/// crate makes no network calls of its own, see `lib.rs`'s own doc on why) and validated with
/// [`verify_anchor`] BEFORE it reaches here, exactly as `chain_anchored`'s start anchor is.
/// `expect` need not appear anywhere in `events` — the whole point is that it did not have to.
///
/// **Tenant attribution** is the anchor's own signed tenant, exactly as for [`chain_anchored`]'s start
/// anchor (#835 step 4): `expect.tenant` names the tenant directly, and since [`verify_anchor`]
/// accepted it, a non-empty one is inside its v2 signature. An untenanted anchor is a v1 signature and
/// is attributed to the `""` (system) partition only — the pre-#835 fallback to the window's sole
/// tenant is gone, for the same reason it is gone from [`chain_anchored`]: it attributed a tenant's
/// chain to a signature that never named that tenant.
///
/// **The length comparison.** `report.tenants[tenant]`'s covered length is `base_len + links` —
/// the absolute position its own chain walk actually reached, by construction identical to
/// `base_len + (heads.len() - 1)`. A tenant the window never saw at all counts as covered `0`,
/// deliberately folded into the same TRUNCATED verdict rather than a separate "tenant absent"
/// case: both mean this window does not reach as far as the anchor says the real chain does.
/// `expect.attested_len > covered` is truncation.
///
/// **The head comparison, when length alone passes.** Reaching far enough is not the whole
/// claim — a window that was cut and then spliced with a DIFFERENT, same-length-or-longer
/// fabricated tail would pass a length-only check while disagreeing with reality from the cut
/// point on. So whenever `expect.attested_len` falls inside this tenant's own window (at or
/// past `base_len`), the running head this tenant's chain walk actually had AT that position
/// (`tc.heads[expect.attested_len - tc.base_len]`) must equal `expect.attested_head` — the same
/// head-at-position pinning [`verify_authenticity_anchored`] already does for an attestation
/// found IN the stream, applied here to one that was not. An `expect.attested_len` older than
/// this window's own start (`< base_len`) has no head here to check against — skipped, not
/// failed, the same `below_window` posture `verify_authenticity_anchored` already has for that
/// case — and an unanchored tenant's `base_len` is always `0`, so this is unreachable there.
pub fn check_not_truncated(report: &ChainReport, expect: &Attestation) -> Result<(), String> {
    let tenant = expect.tenant.as_str();
    let tc = report.tenants.get(tenant);
    let covered = tc.map(|c| c.base_len + c.links as u64).unwrap_or(0);
    if expect.attested_len > covered {
        return Err(format!(
            "TRUNCATED STREAM — tenant {tenant:?}: an independently-held CHAIN_HEAD_ATTESTATION \
             (fetched separately, e.g. from GET /v1/anchors, and signature-verified against the \
             pinned issuer before this check ran) attests length {}, but this window's verified \
             chain only reaches {covered}.\n  \
             The window you verified is internally consistent — a truncated stream always is, \
             which is exactly what makes truncation undetectable from the stream alone. This \
             anchor proves events exist past where this stream stops.",
            expect.attested_len
        ));
    }

    if let Some(tc) = tc {
        if expect.attested_len >= tc.base_len {
            let rel = (expect.attested_len - tc.base_len) as usize;
            if let Some(want) = tc.heads.get(rel) {
                if want.as_slice() != expect.attested_head.as_slice() {
                    return Err(format!(
                        "ANCHOR DIVERGENCE — tenant {tenant:?}: an independently-held \
                         CHAIN_HEAD_ATTESTATION attests head {} at len {}, but this window's own \
                         chain walk reached head {} at that same position.\n  \
                         The window reaches far enough, but does not agree with the \
                         independently-held anchor from that point — it is long enough to pass a \
                         length-only check while having been cut and spliced with a different \
                         tail. The anchor's signature is valid, so this window diverges from the \
                         real chain, not the other way around.",
                        hex(&expect.attested_head),
                        expect.attested_len,
                        hex(want)
                    ));
                }
            }
        }
    }
    Ok(())
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// V7 over a synthetic report: one walked flow chain of two links, and a manifest listing it.
    fn v7(
        len: u64,
        head: Vec<u8>,
        extra: Option<crate::wire::ChainManifestEntryPb>,
    ) -> Result<(), String> {
        v7_bounded(len, head, extra, None)
    }

    /// [`v7`] with S-3: `Some((walked first batch, signed boundary))` makes the manifest v3.
    fn v7_bounded(
        len: u64,
        head: Vec<u8>,
        extra: Option<crate::wire::ChainManifestEntryPb>,
        boundary: Option<(Option<u64>, Option<u64>)>,
    ) -> Result<(), String> {
        use crate::wire::{ChainManifestEntryPb, ChainManifestPb};
        let key = ChainKey::new(2, "cell-a", "acme", "f", "live", 0).unwrap();
        let g = key.genesis().to_vec();
        let h1 = link(&g, &[1; 32]);
        let h2 = link(&h1, &[2; 32]);
        let mut r = chain(&[]).unwrap();
        r.chains.insert(
            key,
            TenantChain {
                head: h2.clone(),
                links: 2,
                heads: vec![g, h1, h2],
                max_schema_by_link: vec![0, 0, 0],
                base_len: 0,
                open: None,
                first_batch: boundary.and_then(|(walked, _)| walked),
            },
        );
        let mut chains = vec![ChainManifestEntryPb {
            flow_id: "f".into(),
            env: "live".into(),
            len,
            head,
            state: 1,
            version: 0,
            batch_boundary: boundary.and_then(|(_, signed)| signed),
        }];
        chains.extend(extra);
        r.manifests.push((
            9,
            ChainManifestPb {
                stream_id: "cell-a".into(),
                tenant: "acme".into(),
                chains,
                manifest_version: if boundary.is_some() { 3 } else { 0 },
                ..Default::default()
            },
        ));
        check_manifest_heads(&r)
    }

    /// V7 under a v3 manifest: each listed chain's signed S-3 boundary must be where the walk switched.
    #[test]
    fn v7_checks_each_listed_boundary() {
        let key = ChainKey::new(2, "cell-a", "acme", "f", "live", 0).unwrap();
        let h1 = link(&key.genesis(), &[1; 32]);
        let h2 = link(&h1, &[2; 32]);
        v7_bounded(2, h2.clone(), None, Some((Some(1), Some(1)))).unwrap();
        v7_bounded(2, h2.clone(), None, Some((None, None))).unwrap();
        // A first batch at or past the listed length is outside the claim.
        v7_bounded(1, h1.clone(), None, Some((Some(1), None))).unwrap();
        for (walked, signed) in [(Some(1), None), (None, Some(1)), (Some(1), Some(0))] {
            assert!(
                v7_bounded(2, h2.clone(), None, Some((walked, signed)))
                    .unwrap_err()
                    .contains("MANIFEST_BOUNDARY_MISMATCH"),
                "{walked:?} vs {signed:?}"
            );
        }
    }

    #[test]
    fn v7_checks_each_listed_head_at_its_length() {
        let key = ChainKey::new(2, "cell-a", "acme", "f", "live", 0).unwrap();
        let g = key.genesis().to_vec();
        let h1 = link(&g, &[1; 32]);
        let h2 = link(&h1, &[2; 32]);
        // A manifest may list a chain at any length the walk reached, genesis at 0 included.
        v7(2, h2.clone(), None).unwrap();
        v7(1, h1.clone(), None).unwrap();
        v7(0, g, None).unwrap();
        // Another head at that length, or a length past the walk, mismatches.
        assert!(v7(1, h2.clone(), None)
            .unwrap_err()
            .contains("MANIFEST_HEAD_MISMATCH"));
        assert!(v7(3, h2.clone(), None)
            .unwrap_err()
            .contains("MANIFEST_HEAD_MISMATCH"));
        // A listed chain with no link in the window: missing when non-empty, its genesis when empty.
        let sandbox = |len: u64, head: Vec<u8>| crate::wire::ChainManifestEntryPb {
            flow_id: "f".into(),
            env: "sandbox".into(),
            len,
            head,
            state: 1,
            version: 1,
            batch_boundary: None,
        };
        let sg = ChainKey::new(2, "cell-a", "acme", "f", "sandbox", 1)
            .unwrap()
            .genesis()
            .to_vec();
        v7(2, h2.clone(), Some(sandbox(0, sg))).unwrap();
        assert!(v7(2, h2.clone(), Some(sandbox(0, vec![0; 32])))
            .unwrap_err()
            .contains("MANIFEST_HEAD_MISMATCH"));
        assert!(v7(2, h2, Some(sandbox(1, vec![0; 32])))
            .unwrap_err()
            .contains("CHAIN_MISSING"));
    }

    /// Pin `chain_head_attestation_payload`'s framing byte-for-byte against the runtime's committed
    /// `chain_head_attestation` KAT (seam-client/tests/conformance_vectors.json): the precomputed signature
    /// must verify against the KAT issuer key over our recomputed digest. A single wrong `frame`/`le`/order
    /// makes the digest total-mismatch and the signature fail — so this catches any framing drift, and is
    /// the independent proof (nothing of Seam's is linked) that we transcribed the spec correctly.
    #[test]
    fn attestation_payload_matches_the_runtime_kat() {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};

        // KAT issuer AID (short form, as signed) and its precomputed signature.
        let issuer_aid = "aid:pubkey:6kpsY-KcUgq-9VB7Ey7F-ZVHdq6-vnuSQh7qaRRG0iw";
        let att = Attestation {
            attested_len: 1000,
            attested_head: vec![0xab; 32],
            attested_at: 1_700_000_000_000,
            issuer_aid: issuer_aid.to_string(),
            digest_schema: 2,
            signature: hex_to_bytes(
                "5169458689b92af81fbbfbd1bd07aff82cb68993919837232a1b54204a0e565e\
                 e58791b607c40a48dae6a9dbf8c6129e7028fdbd0e14095d7a4c0a99c775a90a",
            ),
            // Empty: this is the v1 KAT, and an empty tenant selects the v1 framing (step 4).
            tenant: String::new(),
        };
        let key = aid_to_key(issuer_aid).unwrap();
        let vk = VerifyingKey::from_bytes(&key).unwrap();
        let sig: [u8; 64] = att.signature.as_slice().try_into().unwrap();
        vk.verify(
            &chain_head_attestation_payload(&att, None),
            &Signature::from_bytes(&sig),
        )
        .expect("the KAT signature must verify against our recomputed digest — framing is correct");
    }

    /// A one-bit change to any framed field must break the KAT signature (proves the framing is not lax).
    #[test]
    fn attestation_payload_is_tamper_sensitive() {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};

        let issuer_aid = "aid:pubkey:6kpsY-KcUgq-9VB7Ey7F-ZVHdq6-vnuSQh7qaRRG0iw";
        let mut att = Attestation {
            attested_len: 1000,
            attested_head: vec![0xab; 32],
            attested_at: 1_700_000_000_000,
            issuer_aid: issuer_aid.to_string(),
            digest_schema: 2,
            signature: hex_to_bytes(
                "5169458689b92af81fbbfbd1bd07aff82cb68993919837232a1b54204a0e565e\
                 e58791b607c40a48dae6a9dbf8c6129e7028fdbd0e14095d7a4c0a99c775a90a",
            ),
            // Empty: this is the v1 KAT, and an empty tenant selects the v1 framing (step 4).
            tenant: String::new(),
        };
        att.attested_len += 1; // one field off
        let key = aid_to_key(issuer_aid).unwrap();
        let vk = VerifyingKey::from_bytes(&key).unwrap();
        let sig: [u8; 64] = att.signature.as_slice().try_into().unwrap();
        assert!(
            vk.verify(
                &chain_head_attestation_payload(&att, None),
                &Signature::from_bytes(&sig)
            )
            .is_err(),
            "a tampered attested_len must not verify"
        );
    }

    /// The vendored v2 KAT (`conformance/chain_head_attestation_v2_vector.json`, verbatim from
    /// seam-runtime's `conformance_vectors_extended.json`, #835 step 1): the runtime's v2 signature must
    /// verify over our v2 recompute, and the dispatch must pick v2 for its non-empty tenant.
    fn v2_kat() -> (ed25519_dalek::VerifyingKey, Attestation) {
        let raw = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../conformance/chain_head_attestation_v2_vector.json"
        ))
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let i = &v["inputs"];
        assert_eq!(i["domain"], "seam.audit.chain-head-attestation.v2");
        let order: Vec<&str> = v["frame_order"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        assert_eq!(
            order,
            [
                "domain",
                "attested_len",
                "attested_head",
                "attested_at",
                "digest_schema",
                "issuer_aid",
                "tenant"
            ],
            "the runtime's frame order moved — chain_head_attestation_payload must follow it"
        );
        let issuer_aid = v["issuer_aid"].as_str().unwrap();
        let att = Attestation {
            attested_len: i["attested_len"].as_u64().unwrap(),
            attested_head: hex_to_bytes(i["attested_head_hex"].as_str().unwrap()),
            attested_at: i["attested_at"].as_u64().unwrap(),
            issuer_aid: issuer_aid.to_string(),
            digest_schema: i["digest_schema"].as_u64().unwrap() as u32,
            signature: hex_to_bytes(v["signature_hex"].as_str().unwrap()),
            tenant: i["tenant"].as_str().unwrap().to_string(),
        };
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&aid_to_key(issuer_aid).unwrap()).unwrap();
        (vk, att)
    }

    fn sig_of(a: &Attestation) -> ed25519_dalek::Signature {
        ed25519_dalek::Signature::from_bytes(&a.signature.as_slice().try_into().unwrap())
    }

    #[test]
    fn attestation_v2_payload_matches_the_runtime_kat() {
        use ed25519_dalek::Verifier;
        let (vk, att) = v2_kat();
        vk.verify(
            &chain_head_attestation_payload(&att, Some(&att.tenant)),
            &sig_of(&att),
        )
        .expect("the v2 KAT signature must verify against our recomputed v2 digest");
        assert!(attestation_signature_verifies(&vk, &att, &sig_of(&att)));
    }

    /// v2 binds the tenant: relabelling it — to another tenant, or to the empty tenant (v1 only) —
    /// breaks the signature, as does any other field.
    #[test]
    fn attestation_v2_binds_the_tenant() {
        let (vk, att) = v2_kat();
        let tampers: [fn(&mut Attestation); 5] = [
            |a| a.tenant = "acmf".into(),
            |a| a.tenant = String::new(),
            |a| a.attested_len += 1,
            |a| a.digest_schema += 1,
            |a| a.signature[0] ^= 1,
        ];
        for (i, tamper) in tampers.iter().enumerate() {
            let mut t = att.clone();
            tamper(&mut t);
            assert!(
                !attestation_signature_verifies(&vk, &t, &sig_of(&t)),
                "tamper #{i} must fail"
            );
        }
    }

    /// The shared v1 conformance vector (`conformance/vectors.json`'s `chain_head_attestation`), whose
    /// tenant is empty — the system partition's framing.
    fn v1_vector() -> (ed25519_dalek::VerifyingKey, Attestation) {
        let issuer_aid = "aid:pubkey:6kpsY-KcUgq-9VB7Ey7F-ZVHdq6-vnuSQh7qaRRG0iw";
        let att = Attestation {
            attested_len: 1000,
            attested_head: vec![0xab; 32],
            attested_at: 1_700_000_000_000,
            issuer_aid: issuer_aid.to_string(),
            digest_schema: 2,
            signature: hex_to_bytes(
                "5169458689b92af81fbbfbd1bd07aff82cb68993919837232a1b54204a0e565e\
                 e58791b607c40a48dae6a9dbf8c6129e7028fdbd0e14095d7a4c0a99c775a90a",
            ),
            tenant: String::new(),
        };
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&aid_to_key(issuer_aid).unwrap()).unwrap();
        (vk, att)
    }

    /// #835 step 4 (strict, mirroring the runtime's `conformance_drift` test): the v1 vector verifies
    /// with its empty tenant, and relabelled to a non-empty tenant it is REFUSED — a v1 signature
    /// carries the tenant outside the signature, so there is no fallback for it.
    #[test]
    fn the_v1_vector_is_refused_under_a_non_empty_tenant() {
        let (vk, mut att) = v1_vector();
        assert!(attestation_signature_verifies(&vk, &att, &sig_of(&att)));
        att.tenant = "acme".into();
        assert!(
            !attestation_signature_verifies(&vk, &att, &sig_of(&att)),
            "a v1 signature carrying a non-empty tenant must be refused (#835 step 4)"
        );
    }

    /// #835 step 4: a v2 signature over the EMPTY tenant (never minted; hand-rolled here with the
    /// vector's own seed, 07×32) is refused — an empty tenant selects v1 only. The v1 signature over
    /// the same inputs verifies, so the refusal is the framing, not the key.
    #[test]
    fn a_v2_signature_over_the_empty_tenant_is_refused() {
        use ed25519_dalek::Signer;
        let sk = ed25519_dalek::SigningKey::from_bytes(&[0x07; 32]);
        let (vk, mut att) = v1_vector();
        assert_eq!(sk.verifying_key(), vk, "seed 07×32 is the vector's issuer");
        att.signature = sk
            .sign(&chain_head_attestation_payload(&att, Some("")))
            .to_bytes()
            .to_vec();
        assert!(!attestation_signature_verifies(&vk, &att, &sig_of(&att)));
        att.signature = sk
            .sign(&chain_head_attestation_payload(&att, None))
            .to_bytes()
            .to_vec();
        assert!(attestation_signature_verifies(&vk, &att, &sig_of(&att)));
    }

    #[test]
    fn the_v1_and_v2_payloads_differ() {
        let (_, att) = v2_kat();
        let v1 = chain_head_attestation_payload(&att, None);
        assert_ne!(v1, chain_head_attestation_payload(&att, Some("acme")));
        assert_ne!(
            v1,
            chain_head_attestation_payload(&att, Some("")),
            "the domain tag alone separates the framings"
        );
    }

    /// The `record_digest_v4` inputs of the runtime's committed KAT (seam-client
    /// `conformance_vectors.json`, block `record_digest_v4`), as a `Decision`.
    fn v4_kat_decision() -> Decision {
        Decision {
            decision_id: "dec:conformance".into(),
            tenant: "acme".into(),
            namespace: "fraud".into(),
            mode: Some("decision.v1".into()),
            policy_version: None,
            outcome: "Resolved".into(),
            supersedes: None,
            sealed_at: 1_700_000_000_000,
            schema_version: 4,
            ciphertext_digest: hex_to_bytes(
                "67d9f6952981d85f7a2cabb0d5468e6934dc63ec55b480f18339277afc7635a6",
            ),
            context_digest: hex_to_bytes(
                "206f43bde4db008ca2c9b648cd6782252cfd8dbbbd70f63e63765601c6e653cd",
            ),
            participation_digest: hex_to_bytes(
                "66c8ae346f5284cc62cf29e6681b16a98db7a3bba458a4d494273a267ba69c02",
            ),
            policy_rules_digest: vec![0x5a; 32],
            classification: "Internal".into(),
            participants_digest: hex_to_bytes(
                "58b8fac506c099ccb4af417df40f632c69e614fb03531e8e21570a90caf7fc4a",
            ),
            trust_basis_commitment:
                "hmac-sha256:0a1b2c3d:cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                    .into(),
            auth_method: "aitp-pinned-handshake".into(),
        }
    }

    /// Pin `record_digest_v4`'s framing byte-for-byte against the runtime's committed KATs, both the
    /// policy-bound block and `record_digest_v4_absent_policy` (tag 13 absent → `opt(None)`).
    ///
    /// `tests/conformance.rs` reads the same vectors from `../conformance/vectors.json`, but it is in
    /// `Cargo.toml`'s package `exclude`; these copies are what a standalone published crate tests.
    #[test]
    fn record_digest_v4_matches_the_runtime_kats() {
        let d = v4_kat_decision();
        assert_eq!(
            hex(&record_digest_v4(&d).unwrap()),
            "5af04d4b472bbd9f7c258392ad95bab82b6562d1904c086abf9f761968fbb241",
            "the digest-v4 framing must match the runtime KAT byte-for-byte"
        );
        let mut absent = d.clone();
        absent.policy_rules_digest = Vec::new();
        assert_eq!(
            hex(&record_digest_v4(&absent).unwrap()),
            "1e1cafdf76786feecbd18a83a74bfd65a2364b555f388d083abda431eaed6f8c",
            "an absent policy_rules_digest must frame as opt(None)"
        );
    }

    /// The KAT's `participants_digest_hex` is the spec's `seam.audit.participants.v4` over its
    /// `participants` roster. The verifier never recomputes it (tag 15 is opaque on the wire), but an
    /// auditor can — this pins that the formula the spec states is the one the vector carries.
    #[test]
    fn the_kat_participants_digest_follows_the_spec_formula() {
        let frame = |buf: &mut Vec<u8>, x: &[u8]| {
            buf.extend_from_slice(&(x.len() as u32).to_le_bytes());
            buf.extend_from_slice(x);
        };
        let digest = |ids: &[&str]| -> [u8; 32] {
            let mut buf = Vec::new();
            frame(&mut buf, b"seam.audit.participants.v4");
            buf.extend_from_slice(&(ids.len() as u32).to_le_bytes());
            for id in ids {
                frame(&mut buf, id.as_bytes());
            }
            Sha256::digest(&buf).into()
        };
        assert_eq!(
            digest(&["fraud-v3", "risk-v2"]).to_vec(),
            v4_kat_decision().participants_digest
        );
        // Stored order, never sorted: the reverse roster is a different digest.
        assert_ne!(
            digest(&["risk-v2", "fraud-v3"]),
            digest(&["fraud-v3", "risk-v2"])
        );
    }

    /// `opt(None)` is one byte and `opt(Some(""))` is five — a present-but-empty mode is DATA.
    #[test]
    fn record_digest_v4_distinguishes_none_from_empty_string() {
        let base = v4_kat_decision();
        let mut none = base.clone();
        none.mode = None;
        let mut empty = base.clone();
        empty.mode = Some(String::new());
        assert_ne!(
            record_digest_v4(&none).unwrap(),
            record_digest_v4(&empty).unwrap()
        );
    }

    /// An explicitly-encoded ZERO-LENGTH tag 13 must verify GREEN, identically to an omitted one.
    ///
    /// A conforming encoder never emits it, but proto3 obliges a decoder to accept an
    /// explicitly-encoded default, so `0x6a 0x00` can be handed to this verifier. On tags 10-17
    /// `len == 0` means absent however the bytes arose (spec §"Presence on the wire"); for tag 13
    /// absent is legitimate and frames as `opt(None)`. The first half asserts what the DECODER
    /// produces, so the second half asserts a behaviour rather than a premise.
    #[test]
    fn an_explicitly_encoded_zero_length_policy_rules_digest_is_absent_not_malformed() {
        use prost::Message;

        let d = v4_kat_decision();
        let pb = crate::wire::DecisionSealedPb {
            decision_id: d.decision_id.clone(),
            tenant: d.tenant.clone(),
            namespace: d.namespace.clone(),
            mode: d.mode.clone(),
            policy_version: d.policy_version.clone(),
            outcome: d.outcome.clone(),
            supersedes: d.supersedes.clone(),
            sealed_at: d.sealed_at,
            schema_version: 4,
            ciphertext_digest: d.ciphertext_digest.clone(),
            context_digest: d.context_digest.clone(),
            participation_digest: d.participation_digest.clone(),
            policy_rules_digest: Vec::new(),
            classification: d.classification.clone(),
            participants_digest: d.participants_digest.clone(),
            trust_basis_commitment: d.trust_basis_commitment.clone(),
            auth_method: d.auth_method.clone(),
        };

        let mut bytes = Vec::new();
        pb.encode(&mut bytes).expect("encode");
        bytes.extend_from_slice(&[0x6a, 0x00]);
        let decoded = crate::wire::DecisionSealedPb::decode(&bytes[..]).expect("decode");
        assert!(
            decoded.policy_rules_digest.is_empty(),
            "the crafted bytes must decode to an empty tag 13 — otherwise this test proves nothing"
        );

        let mut crafted = d.clone();
        crafted.policy_rules_digest = decoded.policy_rules_digest;
        let mut omitted = d;
        omitted.policy_rules_digest = Vec::new();
        assert_eq!(
            record_digest_v4(&crafted).expect("a zero-length tag 13 is ABSENT, not malformed"),
            record_digest_v4(&omitted).unwrap()
        );
    }

    /// Tag 13 is `opt`ed, so absent must NOT equal a 32-zero-byte digest.
    #[test]
    fn record_digest_v4_distinguishes_an_absent_policy_rules_digest_from_a_zeroed_one() {
        let base = v4_kat_decision();
        let mut absent = base.clone();
        absent.policy_rules_digest = Vec::new();
        let mut zeros = base.clone();
        zeros.policy_rules_digest = vec![0u8; 32];
        assert_ne!(
            record_digest_v4(&absent).unwrap(),
            record_digest_v4(&zeros).unwrap()
        );
    }

    /// Identically-framed adjacent slots are interchangeable under a swap unless their values bind to
    /// position. Each pair below is swapped and must change the digest.
    #[test]
    fn record_digest_v4_binds_each_column_to_its_own_slot() {
        let base = v4_kat_decision();
        let mut swapped = base.clone();
        std::mem::swap(
            &mut swapped.context_digest,
            &mut swapped.participation_digest,
        );
        assert_ne!(
            record_digest_v4(&base).unwrap(),
            record_digest_v4(&swapped).unwrap()
        );
        let mut swapped = base.clone();
        std::mem::swap(
            &mut swapped.participation_digest,
            &mut swapped.participants_digest,
        );
        assert_ne!(
            record_digest_v4(&base).unwrap(),
            record_digest_v4(&swapped).unwrap()
        );
        let mut swapped = base.clone();
        std::mem::swap(
            &mut swapped.trust_basis_commitment,
            &mut swapped.auth_method,
        );
        assert_ne!(
            record_digest_v4(&base).unwrap(),
            record_digest_v4(&swapped).unwrap()
        );
    }

    /// Each of the four v4 columns is bound: changing any one changes the digest.
    #[test]
    fn record_digest_v4_binds_the_four_new_columns() {
        let base = v4_kat_decision();
        let b = record_digest_v4(&base).unwrap();
        let mut d = base.clone();
        d.classification = "Financial".into();
        assert_ne!(record_digest_v4(&d).unwrap(), b);
        let mut d = base.clone();
        d.participants_digest = vec![0x01; 32];
        assert_ne!(record_digest_v4(&d).unwrap(), b);
        let mut d = base.clone();
        d.trust_basis_commitment.push('0');
        assert_ne!(record_digest_v4(&d).unwrap(), b);
        let mut d = base;
        d.auth_method = "aitp-tct".into();
        assert_ne!(record_digest_v4(&d).unwrap(), b);
    }

    /// A strip is an `Err`, a mismatch is an unequal `Ok` — the distinction is structural. Every
    /// refusal must NAME the field and its wire tag, and must NOT borrow a mismatch's vocabulary.
    #[test]
    fn a_stripped_or_malformed_v4_column_is_refused_not_hashed() {
        let base = v4_kat_decision();
        type Mutate = fn(&mut Decision);
        let cases: [(&str, u32, Mutate); 9] = [
            ("context_digest", 11, |d| d.context_digest = Vec::new()),
            ("participation_digest", 12, |d| {
                d.participation_digest = Vec::new()
            }),
            ("context_digest", 11, |d| d.context_digest = vec![0x11; 31]),
            ("policy_rules_digest", 13, |d| {
                d.policy_rules_digest = vec![0x33; 33]
            }),
            ("classification", 14, |d| d.classification = String::new()),
            ("participants_digest", 15, |d| {
                d.participants_digest = Vec::new()
            }),
            ("participants_digest", 15, |d| {
                d.participants_digest = vec![0x01; 16]
            }),
            ("trust_basis_commitment", 16, |d| {
                d.trust_basis_commitment = String::new()
            }),
            ("auth_method", 17, |d| d.auth_method = String::new()),
        ];
        for (field, tag, mutate) in cases {
            let mut d = base.clone();
            mutate(&mut d);
            let err = record_digest_v4(&d).expect_err(&format!("{field} must be refused"));
            assert!(
                err.contains(field),
                "the refusal must name the field: {err}"
            );
            assert!(
                err.contains(&format!("wire tag {tag}")),
                "the refusal must name the tag: {err}"
            );
            assert!(
                !err.contains("does NOT match its own digest"),
                "a strip/malformed field is being described as a mismatch: {err}"
            );
        }
        let mut rewritten = base.clone();
        rewritten.outcome = "Denied".into();
        assert_ne!(
            record_digest_v4(&rewritten).unwrap(),
            record_digest_v4(&base).unwrap()
        );
    }

    fn hex_to_bytes(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // ---- S-3: the Merkle batch link and the history boundary ------------------------------------------

    use base64::Engine as _;

    fn b64(b: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(b)
    }

    /// One `AUDIT_ENTRY` link of tenant `acme` at `seq`, with an optional batch proof.
    fn audit(
        seq: u64,
        prev: &[u8],
        digest: &[u8],
        checksum: &[u8],
        proof: Option<(u32, u32, &[crate::merkle::Hash])>,
    ) -> Event {
        let mut j = serde_json::json!({
            "schema_version": "seam-event.v1", "event_id": format!("e{seq}"), "seq": seq,
            "occurred_at": 1_700_000_000_000u64 + seq, "tenant": "acme", "namespace": "ns",
            "classification": "Internal", "kind": "AUDIT_ENTRY",
            "prev_checksum": b64(prev), "digest": b64(digest), "checksum": b64(checksum),
            "audit_entry": {"action": "config_install", "subject": format!("s{seq}"), "reason": "r"},
        });
        if let Some((i, n, path)) = proof {
            j["leaf_index"] = i.into();
            j["leaf_count"] = n.into();
            j["inclusion_path"] = path.iter().map(|h| b64(h)).collect::<Vec<_>>().into();
        }
        Event::parse(&j.to_string()).expect("a well-formed line")
    }

    /// Two pre-S-3 links, then a 3-member batch and a batch of one: the boundary is position 2.
    fn crossing() -> Vec<Event> {
        use crate::merkle::{
            batch_digest, leaf_hash,
            tests::{path, root},
        };
        let d: Vec<[u8; 32]> = (1u8..=6).map(|i| [i; 32]).collect();
        let h1 = link(&GENESIS, &d[0]);
        let h2 = link(&h1, &d[1]);
        let mut out = vec![
            audit(1, &GENESIS, &d[0], &h1, None),
            audit(2, &h1, &d[1], &h2, None),
        ];
        let leaves: Vec<_> = d[2..5].iter().map(|x| leaf_hash(x)).collect();
        let h3 = link(&h2, &batch_digest(&root(&leaves), 3));
        for m in 0..3 {
            let p = path(&leaves, m);
            out.push(audit(
                3 + m as u64,
                &h2,
                &d[2 + m],
                &h3,
                Some((m as u32, 3, &p)),
            ));
        }
        let h4 = link(&h3, &batch_digest(&leaf_hash(&d[5]), 1));
        out.push(audit(6, &h3, &d[5], &h4, Some((0, 1, &[]))));
        out
    }

    fn run(events: &[Event]) -> Result<ChainReport, String> {
        chain(events)
    }

    #[test]
    fn a_three_member_batch_verifies_across_the_boundary() {
        let r = match run(&crossing()) {
            Ok(r) => r,
            Err(e) => panic!("old → new verifies: {e}"),
        };
        let t = &r.tenants["acme"];
        assert_eq!(t.links, 6, "a batch of 3 is three positions");
        assert_eq!(
            t.heads[3], t.heads[5],
            "batch members share the entry's checksum"
        );
    }

    #[test]
    fn a_tampered_inclusion_path_is_refused() {
        let mut ev = crossing();
        let mut e = ev[3].clone();
        e.inclusion_path[0][0] ^= 1;
        ev[3] = e.with_identity_for_tests();
        let err = run(&ev).err().expect("refused");
        assert!(err.contains("BATCH MEMBER MISMATCH"), "{err}");
        let mut ev = crossing();
        let mut e = ev[2].clone();
        e.inclusion_path[1][5] ^= 1;
        ev[2] = e.with_identity_for_tests();
        assert!(run(&ev).err().expect("refused").contains("FORGED LINK"));
    }

    #[test]
    fn a_tampered_leaf_index_is_refused() {
        for (k, i) in [(2usize, 1u32), (3, 2), (4, 0), (3, 7)] {
            let mut ev = crossing();
            let mut e = ev[k].clone();
            e.leaf_index = i;
            ev[k] = e.with_identity_for_tests();
            assert!(run(&ev).is_err(), "member {k} as index {i}");
        }
    }

    #[test]
    fn a_wrong_leaf_count_is_refused() {
        for n in [0u32, 1, 2, 4] {
            let mut ev = crossing();
            let mut e = ev[2].clone();
            e.leaf_count = n;
            ev[2] = e.with_identity_for_tests();
            assert!(run(&ev).is_err(), "count {n}");
        }
        // The batch cut short by the end of the window.
        let ev = crossing();
        let err = run(&ev[..4]).err().expect("refused");
        assert!(err.contains("INCOMPLETE BATCH"), "{err}");
    }

    /// Two batches on one chain (a runtime group commit of `[ns1, ns2, ns1]` makes a 2-member and a 1-member
    /// batch: one per chain and namespace/flow attribution). One batch is open per chain, so the window must
    /// carry each batch's members contiguously: `[A0, A1, B0]` verifies, and the interleaved `[A0, B0, A1]`
    /// (chain positions T, T+2, T+1, what the runtime emitted before seam-runtime #2039's fix) is refused.
    /// Mirrors seam-runtime `chains::tests::two_batches_on_one_chain_verify_only_when_each_is_contiguous`.
    #[test]
    fn two_batches_on_one_chain_verify_only_when_each_is_contiguous() {
        use crate::merkle::{
            batch_digest, leaf_hash,
            tests::{path, root},
        };
        let a: Vec<[u8; 32]> = vec![[0xA0; 32], [0xA1; 32]];
        let b = [0xB0u8; 32];
        let a_leaves: Vec<_> = a.iter().map(|x| leaf_hash(x)).collect();
        let ha = link(&GENESIS, &batch_digest(&root(&a_leaves), 2));
        let hb = link(&ha, &batch_digest(&leaf_hash(&b), 1));
        let paths = [path(&a_leaves, 0), path(&a_leaves, 1)];
        let member = |seq: u64, which: (usize, usize)| match which {
            (0, m) => audit(seq, &GENESIS, &a[m], &ha, Some((m as u32, 2, &paths[m]))),
            _ => audit(seq, &ha, &b, &hb, Some((0, 1, &[]))),
        };
        let window = |order: [(usize, usize); 3]| -> Vec<Event> {
            order
                .iter()
                .enumerate()
                .map(|(k, &w)| member(k as u64 + 1, w))
                .collect()
        };
        let r = match run(&window([(0, 0), (0, 1), (1, 0)])) {
            Ok(r) => r,
            Err(e) => panic!("contiguous batches verify: {e}"),
        };
        assert_eq!(
            r.tenants["acme"].links, 3,
            "two batches cover three positions"
        );
        let err = run(&window([(0, 0), (1, 0), (0, 1)]))
            .err()
            .expect("interleaved batches are refused");
        assert!(err.contains("BATCH MEMBER MISMATCH"), "{err}");
    }

    #[test]
    fn the_switch_to_batches_is_one_way() {
        let ev = crossing();
        let Ok(r) = run(&ev) else {
            panic!("old → new verifies")
        };
        assert_eq!(
            r.tenants["acme"].first_batch,
            Some(2),
            "the walked boundary"
        );
        // A pre-S-3 link after the last batch: refused even though it links.
        let mut ev2 = ev.clone();
        let last = ev2.last().unwrap();
        let (prev, d) = (last.checksum.clone().unwrap(), [7u8; 32]);
        ev2.push(audit(7, &prev, &d, &link(&prev, &d), None));
        let err = run(&ev2).err().expect("refused");
        assert!(err.contains("PRE_S3_ABOVE_BOUNDARY"), "{err}");
        // A pre-S-3 link inside an open batch: the batch has already set the boundary.
        let mut ev3 = ev.clone();
        let m = &ev3[3];
        let (prev, sum) = (m.prev_checksum.clone(), m.checksum.clone().unwrap());
        ev3[3] = audit(4, &prev, &[3u8; 32], &sum, None);
        let err = run(&ev3).err().expect("refused");
        assert!(err.contains("PRE_S3_ABOVE_BOUNDARY"), "{err}");
        // A pre-S-3 link carrying proof fields.
        let mut ev4 = ev.clone();
        let mut e = ev4[1].clone();
        e.inclusion_path = vec![vec![0u8; 32]];
        ev4[1] = e.with_identity_for_tests();
        let err = run(&ev4).err().expect("refused");
        assert!(err.contains("BAD INCLUSION PROOF"), "{err}");
    }

    #[test]
    fn a_signed_boundary_must_match_the_walk() {
        assert!(boundary_agrees(Some(2), Some(2), 6));
        assert!(
            boundary_agrees(Some(6), None, 6),
            "a first batch at len is outside the claim"
        );
        assert!(boundary_agrees(None, None, 6));
        assert!(!boundary_agrees(Some(2), Some(3), 6), "moved up");
        assert!(!boundary_agrees(Some(2), Some(1), 6), "moved down");
        assert!(!boundary_agrees(Some(2), None, 6), "dropped");
        assert!(!boundary_agrees(None, Some(2), 6), "invented");
    }

    // ---- SB-F1: tag 34 (`chain_locator`) — identity and the three reader refusals ----------------------

    fn loc(
        tenant: &str,
        flow_id: &str,
        env: &str,
        version: u32,
        stripe: u32,
        flow_seq: u64,
    ) -> serde_json::Value {
        serde_json::json!({"tenant": tenant, "flow_id": flow_id, "env": env, "version": version,
                           "stripe": stripe, "flow_seq": flow_seq})
    }

    /// An `acme` event of `kind` carrying `locator`, with no `seq` and no `tenant_seq` (the post-T2 shape).
    fn located(kind: &str, locator: serde_json::Value) -> Event {
        let j = serde_json::json!({
            "schema_version": "seam-event.v1", "event_id": "dev/x1", "stream_id": "dev",
            "tenant": "acme", "kind": kind, "prev_checksum": "", "chain_locator": locator,
        });
        Event::parse(&j.to_string()).expect("a well-formed line")
    }

    #[test]
    fn a_well_formed_locator_is_accepted() {
        for l in [
            loc("acme", "_default", "live", 0, 0, 0),
            loc("acme", "payments", "live", 0, 3, 41),
            loc("acme", "payments", "sandbox", 2, 0, 7),
            loc("acme", "_control", "", 0, 0, 9),
        ] {
            let e = located("DECISION_SEALED", l.clone());
            assert_eq!(check_locator(&e), Ok(()), "{l}");
        }
        let mut bare = located("DECISION_SEALED", loc("acme", "_default", "live", 0, 0, 0));
        bare.chain_locator = None;
        assert_eq!(
            check_locator(&bare),
            Ok(()),
            "an absent locator is every pre-SB-F3 event"
        );
    }

    #[test]
    fn a_malformed_locator_is_refused() {
        for (l, why) in [
            (loc("acme", "payments", "staging", 0, 0, 0), "unknown env"),
            (
                loc("acme", "payments", "sandbox", 0, 0, 0),
                "sandbox at version 0",
            ),
            (
                loc("acme", "payments", "live", 1, 0, 0),
                "live at a version",
            ),
            (
                loc("acme", "_control", "live", 0, 0, 0),
                "_control off env \"\"",
            ),
            (
                loc("acme", "_default", "live", 0, 2, 0),
                "a striped _default",
            ),
            (
                loc("acme", "_reserved", "live", 0, 0, 0),
                "a reserved flow id",
            ),
        ] {
            let e = located("DECISION_SEALED", l);
            let err = check_locator(&e).expect_err(why);
            assert!(
                err.contains("MALFORMED LOCATOR") && err.contains("tag 34"),
                "{why}: {err}"
            );
        }
    }

    #[test]
    fn a_locator_on_a_learning_kind_is_refused() {
        for kind in ["LEARNING_DECISION", "LEARNING_OUTCOME"] {
            let e = located(kind, loc("acme", "_default", "live", 0, 0, 0));
            let err = check_locator(&e).expect_err(kind);
            assert!(err.contains("LOCATOR ON LEARNING KIND"), "{kind}: {err}");
        }
    }

    #[test]
    fn a_locator_naming_another_tenant_is_refused() {
        let e = located(
            "DECISION_SEALED",
            loc("globex", "_default", "live", 0, 0, 0),
        );
        let err = check_locator(&e).expect_err("another tenant");
        assert!(err.contains("LOCATOR TENANT MISMATCH"), "{err}");
    }

    /// The walk runs the check for every entry point (`chain`, `chain_anchored`, `bundle`).
    #[test]
    fn the_walk_refuses_a_malformed_locator() {
        let d = [1u8; 32];
        let h = link(&GENESIS, &d);
        let mut e = audit(1, &GENESIS, &d, &h, None);
        assert!(
            run(std::slice::from_ref(&e)).is_ok(),
            "the clean link verifies"
        );
        e.chain_locator = Some(crate::wire::ChainLocatorPb {
            tenant: "globex".into(),
            flow_id: "_default".into(),
            env: "live".into(),
            ..Default::default()
        });
        let err = run(&[e]).err().expect("refused");
        assert!(err.contains("LOCATOR TENANT MISMATCH"), "{err}");
    }

    /// Tag 34 is identity: two chained copies of one `event_id` that differ only in `flow_seq` are two
    /// claims on one id, and `dedup` refuses them as an impostor rather than collapsing one away.
    #[test]
    fn copies_differing_only_in_flow_seq_are_an_impostor() {
        let d = [1u8; 32];
        let h = link(&GENESIS, &d);
        let at = |flow_seq| {
            let mut e = audit(1, &GENESIS, &d, &h, None);
            e.chain_locator = Some(crate::wire::ChainLocatorPb {
                tenant: "acme".into(),
                flow_id: "_default".into(),
                env: "live".into(),
                flow_seq,
                ..Default::default()
            });
            e.with_identity_for_tests()
        };
        assert_ne!(
            at(4).bytes,
            at(5).bytes,
            "flow_seq reaches the identity bytes"
        );
        assert_eq!(at(4).bytes, at(4).bytes);
        let err = dedup(vec![at(4), at(5)])
            .err()
            .expect("two claims on one id");
        assert!(err.contains("TWICE with DIFFERENT content"), "{err}");
        let (kept, dups) = dedup(vec![at(4), at(4)]).expect("a true retry collapses");
        assert_eq!((kept.len(), dups), (1, 1));
    }

    /// P3: a refusal names the Stage B position when `seq` is gone, and is byte-for-byte today's text
    /// when it is not.
    #[test]
    fn a_refusal_names_the_stage_b_position_without_seq() {
        // A DECISION_SEALED with no decision payload: refused by the kind/payload rule.
        let e = located("DECISION_SEALED", loc("acme", "payments", "live", 0, 3, 41));
        let err = check_kind_payload(&e).expect_err("no payload");
        assert!(
            err.starts_with(
                "tenant 'acme': seq 0 (flow_seq 41 on acme/payments/live/v0/s3): KIND/PAYLOAD"
            ),
            "{err}"
        );

        let mut legacy = e.clone();
        legacy.chain_locator = None;
        assert_eq!(legacy.at().to_string(), "seq 0", "no locator: today's text");
        let mut both = e.clone();
        both.seq = 7;
        assert_eq!(
            both.at().to_string(),
            "seq 7",
            "seq present: today's text, locator or not"
        );
    }
}
