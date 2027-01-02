# `seam-verify` — check Seam's claims without trusting Seam

Seam says: *"don't trust us — verify it yourself."*

This is the tool that makes that sentence mean something. It takes bytes you already hold and a public key,
and answers **yes** or **no**.

## Download, compare, check

Ready programs are on the [release page](https://github.com/zer07labs/seam-sdk/releases) of each `verify/v…` tag, each
with its SHA-256: `seam-verify-linux-x86_64`, `seam-verify-linux-arm64` (both static: any Linux), `seam-verify-macos-arm64` and
`seam-verify-windows-x86_64.exe`. No account is needed.

```bash
TAG=verify/v0.24.0 FILE=seam-verify-linux-x86_64
curl -fLO "https://github.com/zer07labs/seam-sdk/releases/download/$TAG/$FILE"
curl -fLO "https://github.com/zer07labs/seam-sdk/releases/download/$TAG/$FILE.sha256"
sha256sum -c "$FILE.sha256"          # on macOS: shasum -a 256 -c
chmod +x "$FILE"

# A certificate to try it on. Exit 0; change one character of its "erased" list and it is exit 2.
curl -fLO "https://raw.githubusercontent.com/zer07labs/seam-sdk/$TAG/verify/fixtures/erasure_certificate_vector.json"
"./$FILE" erasure-cert erasure_certificate_vector.json --issuer aid:pubkey:6kpsY-KcUgq-9VB7Ey7F-ZVHdq6-vnuSQh7qaRRG0iw
```

The SHA-256 shows that the download is the file on the page. To trust no build of ours, build it yourself: `cargo build --release`
in this folder. The programs are not signed for macOS or Windows, which may ask before they run a file that a browser downloaded.
What no build can check is listed under [What it cannot tell you](#what-it-cannot-tell-you).

## Commands

With a downloaded program, write its name in place of `cargo run --`.

```bash
cargo run -- chain events.jsonl                                  # INTEGRITY — the hash chain links
cargo run -- chain events.jsonl --issuer aid:pubkey:ed25519:...  # AUTHENTICITY — + issuer-signed heads
cargo run -- erasure-cert cert.json --issuer aid:pubkey:ed25519:...
cargo run -- bundle ./evidence --issuer aid:pubkey:...           # an evidence bundle, end to end
cargo run -- commitment proof.json --issuer aid:pubkey:... --decision dec:...  # one sealed record (0.19.0)
cargo run -- decision decision.json --archive-key <64 hex digits> --issuer aid:pubkey:...  # one decision file
cargo run -- decision decision.json ... --evidence evidence.json --settings-key <64 hex digits>  # + its settings and the model's answer
```

Exit **0** = verified **and complete** · **1** = usage/IO error · **2** = **verification FAILED** ·
**3** = **not an answer** (v8 SPEC §10: the content is not complete — not shown, missing, not available
now, which is verified but not a yes — or erased, which is not verified; a `bundle` that does not carry the
decision's `commitment.json`, erased or withheld for any other reason, is here too, and its text output
leads with NOT AN ANSWER rather than VERIFIED; for `decision`, something of the file was not checked) · **4** = **not verified: unknown** (a critical item
this build does not know, or under `chain --issuer` an event whose content it cannot recompute while nothing
else is wrong).

---

## The dependency list is the argument

```
seam-verify
├── prost          decode protobuf
├── sha2           SHA-256 — the chain link, and the certificate's signed digest
├── ed25519-dalek  verify the issuer's signature
├── cms, der, x509-cert  read a time stamp token (RFC 3161) and its certificates
├── rustls-webpki  the path from its certificate to your roots, and its signature (with ring)
├── base64         the AID's key encoding, and the JSON projection's bytes
└── serde_json     the JSON projection
```

**Not one line of Seam's code.** No client, no SDK, no store, no server, no network call. A verifier that
linked Seam's own library would be *Seam checking Seam* — which is precisely what "don't trust us" says you
should not have to accept.

It is written from the specs in `docs/` (plus the runtime's `seam-commitment-digest.v5.md` with the `.v4.md` it builds on, and
`voter-verification.v1.md` and `selection-rule.v1.md`, which the bundle spec cites and the shared `conformance/` vectors pin), and nothing else.
`cargo tree` is the assertion: if a Seam crate ever appears in it, the claim has quietly stopped being true.

**The former exception: the (b′) entry preimages.** Spec clause (b′) requires `--issuer` to recompute every
chained `AUDIT_ENTRY`, `CHAIN_HEAD_ATTESTATION` and `ERASURE_CERTIFICATE`. Until seam-runtime#1699 (#1561) the
spec pointed at the runtime's own code for how, so five things were transcribed from it (`DECISIONS.md`
D-043). The vendored spec now carries them, in §"(b′) preimages: the closed entry tables": the action-entry
framing, the `seam.audit.chain-attest-entry.v1` and `seam.audit.erasure-cert.v2` framings, the action→domain
table, and the action→classification map. They matched the transcription row for row, so the carve-out is
retired (D-044) and a unit test pins `src/entry.rs` to the spec's table. They are still checked against
vectors the runtime's own code produced (`tests/goldens/entry_domains*.jsonl`).

**You do not have to use this program.** Everything it does is specified in `docs/`, precisely enough to
reimplement, apart from the exception above — that is the actual deliverable. This is a reference, and a
demonstration that the spec is sufficient.

---

## What it verifies

### 1. The audit chain — `chain <FILE>`

Seam's outbox is a hash chain. Each entry carries the head it extends (`prev_checksum`), its own digest,
and the head it produces (`checksum = SHA256(prev_checksum ‖ digest)`).

Give it the events you were sent — one per line, either the JSON projection (what a webhook delivers) or
base64 protobuf (what an outbox relay carries) — and it walks the chain from genesis:

```
CHAIN VERIFIED
  events            : 767
  links checked     : 767
  advisory (skipped): 0
  unverified content: 0 (every link's kind is modelled by this build)
  head              : 9f2c…
```

It detects a **forged, inserted, rewritten, reordered or dropped** event. Integrity alone cannot detect a
**fabricated** chain — a self-consistent chain a transport-controlling adversary rebuilt from a fork point,
whose links all hash correctly — nor a **payload rewrite** that keeps the `(prev, digest, checksum)` triple
intact. For those, add `--issuer` (below).

**Chained-ness is by field presence, never by kind.** Advisory events (`LEARNING_*`, `BUDGET_BREACH`,
`SESSION_LIFECYCLE`, `AUTHORIZE_EVALUATED`, `EVENT_REDRIVEN`, `AUTHORIZE_OUTCOME_RECORDED`) and the off-chain `chain_anchor` carry no
digest and do not
advance the head. A verifier that keys on `kind` instead breaks on the first advisory event in an
unfiltered stream.

**Payload binds to kind** (seam-event.v1, runtime A4). Each payload field belongs to exactly one kind, and
a known kind carries its own. An event carrying another kind's payload, or a known kind without its own,
is refused with `KIND/PAYLOAD MISMATCH`. An advisory event or the `chain_anchor` that carries
`digest`/`checksum` is refused with `ADVISORY EVENT WITH CHAIN FIELDS`, never linked. Both refusals apply
to `chain` (plain and `--issuer`) and to `bundle`, and exit 2; `erasure-cert` checks only the certificate
(D-041).

**A `kind` this build has never seen is still verified — and still disclosed.** `seam-event.v1` grows
kinds additively, so a stream can legitimately outrun the verifier reading it. Such an event is a link
like any other (the link check needs no payload semantics; skipping it would falsely report the chain
broken at the *next* link) — but its digest cannot be recomputed from a payload this build cannot parse.
That costs **content** coverage, not linkage, and the `unverified content` line above says so on every
run, zero included, naming the kinds:

```
  unverified content: 2 link(s) of unmodelled kind: GRAPH_COMMIT, RETENTION_HOLD (first event dev/e2)
                      LINKAGE verified — folded into the head above, exactly as for a kind
                      this build models. CONTENT not verified: no payload model, so the
                      digest was not recomputed, and these are in NO recompute count.
```

Do not try to infer this from `links` minus `records recomputed`: that difference is already non-zero on
a healthy stream, because `records recomputed` counts only `DECISION_SEALED`. Plain `chain` gives no
verdict on an entry digest. Under `--issuer`, `AUDIT_ENTRY`, `ERASURE_CERTIFICATE` and `CHAIN_HEAD_ATTESTATION`
are recomputed and counted on their own line, `entries recomputed` (below). Under `--json` the same
disclosure is `"unverified_content"` (a count) and `"unmodelled_kinds"` (the distinct names).

Under `--issuer`, a link of an unmodelled kind is **uncovered** as well, and refused (below): a build
that cannot read a payload cannot vouch for it.

`unverified content` is a claim about **kinds**, not actions. Without `--issuer`, an `AUDIT_ENTRY` whose
`action` this build does not know still shows `unverified content: 0`: its kind is modelled, and plain
`chain` gives no verdict on an entry, whatever its action (it names this one under `not checked`). The action-level claim, "every chained entry was
recomputed", exists only under `--issuer`, where such an entry is counted under `uncovered` and refused.

An unmodelled kind is **not** refused. What is refused is a different thing — a non-advisory event
carrying no chain fields at all — and a stream that merely outran your verifier is not the same failure
as a link nobody can check. The spec permits refusing (a MAY) and requires disclosing (a MUST); this tool
discloses, and leaves refusing to the caller, who has the number.

#### Flow attribution (`flow_ref`, tag 28) — NOT covered by the seal

An event may carry a `flow_ref` (`{flow_id, rev, env}`): which flow the runtime attributed it to. It is
**unsealed**. No digest covers it, so the chain, the attestations and `--issuer` say nothing about it, and
it is deliberately **outside the event's identity**: a redrive restamped after a flow revision is the same
event, not a forgery. Two copies of one event that differ **only** in `flow_ref` are counted once (as a
duplicate) and reported as a warning, exit 0:

```
  WARNING           : FLOW_REF_CONFLICT — event dev/d1#1 arrived twice with different flow_ref stamps: …
```

Identical stamps warn nothing. A copy that differs in anything inside the identity,
`stream_id` included, is still the hard `CHAIN VERIFICATION FAILED` (exit 2). Under `--json` the warnings
are a `"warnings"` array, present only when non-empty. A run that ends in exit 4 reports them too. Treat a `flow_ref` as a label you were told, never
as something this tool proved. (Checking `flow_ref.env` against the env a v6 Commitment seals needs the
record's env, which the event stream does not carry: not checked yet.)

#### Stage B position (`chain_locator`, tag 34) — 0.17.0

A port-sealed `DECISION_SEALED` may carry `chain_locator` (`{tenant, flow_id, env, version, stripe,
flow_seq}`): its Stage B chain and its gap-free position on it. The locator is unsealed but **inside the
event's identity**: two copies of one `event_id` that differ only in `flow_seq` are a hard failure, not a
duplicate. It is refused when it names no Stage B chain (`MALFORMED LOCATOR`), sits on a `LEARNING_*`
event, or names another tenant. In JSON, all six members are required when present. A refusal names an
event as `event <event_id>`, followed by ` (flow_seq F on tenant/flow/env/vV/sS)` when it carries a
locator.

#### No outbox position (`seq`, `tenant_seq`, `chain`) — 0.18.0

seam-runtime#2821 deleted envelope `seq` (tag 3), `tenant_seq` (tag 25) and `chain` (tag 29, `ChainRef`),
and `EventRedriven.original_seq` (tag 3); all are reserved. This build does not model them. On either
transport they are unknown fields: ignored, and outside the event's identity, so a copy that still
carries one is the same event as a copy that does not. An event's identity is its `event_id` and its
`chain_locator`, plus the rest of its content.

The walk takes the file's order: no event carries a position to sort by. Each tenant's links must appear
in chain order, and a file that has them out of order fails as `BROKEN CHAIN` (exit 2). Keep an export in
the order the stream delivered it.

There is no chain-keyed walk and no `--chain <SELECTOR>` any more (both read tag 29). Every chained event
is on its tenant's chain, from the zero genesis, as the runtime's own verifier walks it since the same
change.

`flow_ref.version` is required in JSON and must be `≥ 1` on sandbox (else the event is refused,
`flow_ref_sandbox_version_missing`); on live it is `0` before Promote or the promoted version after.

**`CHAIN_MANIFEST` is refused** (`OLD CHAIN SIGNING`, exit 2), by its payload (tag 30) or its kind. The old
chain signing that appended manifests is deleted (seam-runtime#2817) and this build verifies none. The
format stays in the library (`seam_verify::manifest`: preimage, digests, structure and
`verify_signature`), pinned by the runtime's vectors.

#### AUTHENTICITY — `chain <FILE> --issuer <AID>`

Integrity proves the chain is *internally consistent*. It does not prove Seam *wrote* it: an unkeyed
SHA-256 chain over a public genesis can be rebuilt by anyone who controls the bytes you receive. `--issuer`
closes that — it upgrades the check from integrity to **authenticity**, against a key **you** pinned out of
band (Seam serves it at `GET /v1/trust/issuer-aid`). Over `tests/goldens/entry_domains.jsonl`, a stream the
runtime's own code wrote with one entry from every audit writer, an erasure certificate, and signed heads for
three tenants:

```
seam-verify chain tests/goldens/entry_domains.jsonl --issuer aid:pubkey:1UIH2hlJd9z0atv-wrwudbUtWopCGE_t_cAAJPDj6No
```

```
CHAIN AUTHENTICATED (integrity + issuer-signed head, per tenant)
  events            : 25
  links checked     : 0 (top-level — N/A across 3 tenants, see below)
  advisory (skipped): 0
  unverified content: 0 (every link's kind is modelled by this build)
  entries recomputed: 19 (audit, attestation and erasure entry digests)
  uncovered         : 0
  tenants           : 3
    "": links 2, head ed218495295782755877f245fd62fde9881ed93258439ba9e68c8c26fc4f3aaf
      attestations 1 (issuer-signed), covered prefix 1 links, records recomputed 0, entries recomputed 2, uncovered 0
    "acme": links 19, head f1a9f53f8b5ed5c6d2ac43b080bbc603a88da339651c49d3c0f716948022faab
      attestations 1 (issuer-signed), covered prefix 18 links, records recomputed 5, entries recomputed 14, uncovered 0
    "beta": links 4, head 4d970cd71e545b68637f3a7bfdcc28d1dabe254ebe3e2e7aeca520aef0421f0c
      attestations 1 (issuer-signed), covered prefix 3 links, records recomputed 1, entries recomputed 3, uncovered 0
```

A single-tenant stream prints `attestations`, `covered prefix` and `records recomputed` as top-level lines
instead, and its `head`. `entries recomputed` and `uncovered` are printed on every `--issuer` run, zero
included, for the same reason as `unverified content`: a coverage line that disappears at zero cannot be
told apart from one that was never measured.

Three things a forger cannot fake:

* **Signed chain heads.** Seam periodically signs its audit-chain `(length, head)` with the issuer key
  (`CHAIN_HEAD_ATTESTATION`). `--issuer` verifies every one against the **pinned** AID *and* checks the
  attested head is the running head at that position — so a fabricated chain (which carries no valid
  attestation) is **REFUSED**, and an authentic attestation spliced onto a different chain fails the
  position check. A stream with no attestation at all is refused, not passed: its absence is the tell.
  **Each attestation is bound to its tenant** (seam-runtime #835 step 4): its payload `tenant` must
  equal its envelope's — an empty payload tenant under a named envelope included — or it is refused as
  `ATTESTATION TENANT MISMATCH`; and its signature must verify under the one
  framing that tenant selects, v2 (tenant inside the signature) for a named tenant and v1 for the empty
  system partition, with no fallback. A tenant attestation minted before the runtime signed v2 (#835
  step 3) is v1 and is therefore **refused**: verify that history from a v2 anchor onward
  (`--from-anchor`, below).
* **Recomputable record digests.** Every v2 and v3 `DECISION_SEALED` commits to its structural columns via
  `digest = SHA256(record-digest framing)`. `--issuer` recomputes it from the payload and compares — so
  a **payload rewrite** (flip an `outcome`, keep the triple) is caught even in an unattested tail, and a
  record stripped of its `ciphertext_digest` (a downgrade) is refused. v3 additionally binds what context
  the decision consumed, who participated, and which policy rules gated it; a v3 record missing its
  `context_digest` or `participation_digest` is refused as a **STRIP**, worded distinctly from a digest
  mismatch — "someone removed a field" and "someone rewrote one" call for different responses, so the
  verifier does not blur them. A `schema_version` this build does not implement is refused outright: a
  formula it does not have is not a record it can vouch for, and "cannot check, therefore fine" is the
  shape of a downgrade.
* **Recomputed entries** (spec clause (b′), runtime A4). Every other chained entry is recomputed from its
  own fields too: an `AUDIT_ENTRY` under the domain its `action` selects, a `CHAIN_HEAD_ATTESTATION` under
  `seam.audit.chain-attest-entry.v1`, and an `ERASURE_CERTIFICATE` under `seam.audit.erasure-cert.v2`. A
  field rewritten after chaining (an actor, a session, an attested head, an erased id) leaves the link
  hashing but no longer recomputes its digest, and is refused as `ENTRY REWRITE`. **The envelope
  classification is bound** too. It sits outside the digest, so the label is fixed by the action or kind
  instead (`Pii` for `gdpr_erasure` and the certificate; `Confidential` for `execute.scope_deny`, `commit.policy_deny` and
  `boundary.data_flagged`; `Internal` for every other action and the attestation; matched as exact,
  case-sensitive bytes), and a relabel is an `ENTRY REWRITE` as well. The recompute runs over the whole
  window before any attestation is checked, so an entry below an attested head is caught too. The
  `--from-anchor` / `--expect-anchor` document and the `erasure-cert` subcommand are not window links, and
  are not entry-recomputed: the anchor is checked by its signature, and `erasure-cert` checks the
  certificate's signature as it always has.

**An entry this build cannot recompute is refused, not passed.** An `AUDIT_ENTRY` with an action this
build has no domain for, a `fact_appended` entry (the runtime leaves it uncovered too), or a chained link
of a kind it does not model is **uncovered**: its content was never checked. Spec (b′) refuses it under
`--issuer`, and so does this build, in the library as well as the CLI and `bundle`. When nothing else is
wrong, `chain --issuer` exits **4**, not verified: unknown. Nothing was found altered, and nothing was passed;
a fault anywhere beside it is still exit 2, and `bundle` refuses it as a failed step 2, exit 2:

```
REFUSED (--issuer): not verified, unknown event

UNCOVERED ENTRY — 1 chained entry carries an action or kind this build cannot recompute, so its content is unverified, and --issuer refuses to report a green chain over content it never checked (spec (b′): uncovered is REFUSED under --issuer). A rewritten entry relabelled to an unknown action would otherwise verify. A newer producer needs a newer seam-verify.
  event "dev/legal-hold:hold_placed:d2#7", tenant "acme", kind "AUDIT_ENTRY", action "hold_extended"
  (`chain --issuer <AID> --allow-uncovered` prints a diagnostic report of them; it still exits 4)
```

(That is `entry_domains.jsonl` with one `hold_placed` relabelled `hold_extended`. Plain `chain` still
passes it, exit 0, with `unverified content: 0`: the link hashes and the kind is modelled. It names the event
under `not checked`, and in an `uncovered` list under `--json`.) One uncovered entry in any tenant refuses the
whole call.

**`--allow-uncovered` is a diagnosis, never a pass.** It is accepted only on `chain`, only with
`--issuer`, and never with `--json` (each is a usage error, exit 1). On the same stream it prints the full
report under a banner that says neither VERIFIED nor AUTHENTICATED, lists each uncovered entry, and **still
exits 4**:

```
AUTHENTICITY NOT ESTABLISHED: 1 uncovered chained entry (--allow-uncovered diagnostic report)
  events            : 25
  links checked     : 0 (top-level — N/A across 3 tenants, see below)
  advisory (skipped): 0
  unverified content: 0 (every link's kind is modelled by this build)
  entries recomputed: 18 (audit, attestation and erasure entry digests)
  uncovered         : 1
    event "dev/legal-hold:hold_placed:d2#7", tenant "acme", kind "AUDIT_ENTRY", action "hold_extended"
  tenants           : 3
    "": links 2, head ed218495295782755877f245fd62fde9881ed93258439ba9e68c8c26fc4f3aaf
      attestations 1 (issuer-signed), covered prefix 1 links, records recomputed 0, entries recomputed 2, uncovered 0
    "acme": links 19, head f1a9f53f8b5ed5c6d2ac43b080bbc603a88da339651c49d3c0f716948022faab
      attestations 1 (issuer-signed), covered prefix 18 links, records recomputed 5, entries recomputed 13, uncovered 1
    "beta": links 4, head 4d970cd71e545b68637f3a7bfdcc28d1dabe254ebe3e2e7aeca520aef0421f0c
      attestations 1 (issuer-signed), covered prefix 3 links, records recomputed 1, entries recomputed 3, uncovered 0
```

Over a stream with nothing uncovered the flag changes nothing: normal banner, exit 0. Here exit 0 means
verified and nothing else (D-042). **The runtime's verifier used to differ**: before seam-runtime#1699 (#1561)
its `--allow-uncovered` printed its AUTHENTICATED banner and exited 0 over an uncovered entry, a green claim
over content nobody checked, which spec §Versioning forbids. From #1699 it reports NOT VERIFIED and exits 2
there too; this build answers 4, so that an unknown event is not mistaken for an altered one. Under `--json` a
rewrite is `{"verified":false,"error":…}`, exit 2, and an uncovered entry is
`{"verified":false,"verdict":"unknown","uncovered":[{"event_id":…,"tenant":…,"kind":…,"action":…}],"error":…}`,
exit 4. A stream with nothing uncovered has no `uncovered` key.

**Three more places this build and the runtime's verifier differ**, all on purpose (D-042):

* **Unchained seals.** A `DECISION_SEALED` with no chain fields whose `schema_version` is not 4, or that
  lacks `ciphertext_digest`, is refused here under `--issuer` (exit 2). The runtime's verifier skips it: it
  checks only events carrying a payload, a digest and a checksum. Spec clause (c) and §Versioning refuse
  such a record with no link qualifier.
* **The first defect named.** This build recomputes every entry before it checks any attestation; the
  runtime does both per event, in stream order. On a stream with an attestation defect at its third
  event and a rewritten entry at its ninth, the runtime names the attestation and this build names the `ENTRY REWRITE`.
  Both exit 2, and on a single-defect stream they agree.
* **Library placement.** The uncovered refusal lives in the library, so an embedder and `bundle` get it
  too; the runtime refuses in its CLI only. An embedder can opt into the diagnostic with
  `AuthOptions::allow_uncovered`, and the `Ok` it gets back is a report, not an authentication.

**No `chain --bridge`.** The runtime's verifier has a bridge mode (verifying a tenant's chain across a cell move), with
A4 obligations of its own. This crate has no bridge mode, so there is nothing for them to attach to;
porting it is a separate feature, out of scope here.

The pin is load-bearing for exactly the reason it is on the erasure certificate (below): deriving the key
from the chain's own attestation would let a forgery verify against its forger. `--issuer` is strictly
stronger than plain `chain`, never weaker.

**`--issuer` is repeatable — key rotation.** A chain that spans an issuer-key rotation carries
attestations signed by the retired key *and* the new one. Pass `--issuer` once per trusted AID
(`--issuer <OLD> --issuer <NEW>`): an attestation verifies if it matches **any** pinned AID, and one
naming an issuer outside the pinned set is a **FAIL** — exactly as a single-pin mismatch always was. A
stream with zero valid attestations is still refused.

**A non-advisory event with no chain fields fails the stream.** An event with no `digest`/`checksum`
that is not advisory is either a stripped link or history this tool cannot check: the next link catches
an interior strip, but a *tail-strip* (chain fields stripped after the last attested head) has no next
link to catch it. The two look the same from bytes, so `chain` refuses it with `UNCHAINED EVENT` and exit
2, in every mode. There is no `--strict` flag and no lenient default (seam-runtime deep-cleanup S9-O7).

#### ANCHORED START — `chain <FILE> --issuer <AID> --from-anchor <FILE>`

Both checks above assume you hold the stream **from genesis**. A consumer often holds only a *window*
of it — a transport has a retention horizon, or an evidence bundle is deliberately scoped — and
`--from-anchor` verifies exactly that window, seeded from an issuer-signed `CHAIN_HEAD_ATTESTATION`
**anchor** instead of the public genesis constant:

```
seam-verify chain window.jsonl --issuer <AID> --from-anchor anchor.json
```

Over the runtime-produced window in `tests/goldens/`:

```
seam-verify chain tests/goldens/entry_domains.window.jsonl --issuer aid:pubkey:6kpsY-KcUgq-9VB7Ey7F-ZVHdq6-vnuSQh7qaRRG0iw --from-anchor tests/goldens/entry_domains.anchor.json
```

```
WINDOW AUTHENTICATED (issuer-anchored start)
  events            : 4
  links checked     : 4
  advisory (skipped): 0
  unverified content: 0 (every link's kind is modelled by this build)
  attestations      : 2 (issuer-signed)
  covered prefix    : 5 links
  records recomputed: 2 (v4 record-digest recompute)
  anchored start    : base_len 2 / base_head d87a7ef9f47d5040ae7bef93f4df00879d0b4a890ffb675cba9f63e47029a914
  covering (len > base_len): 1 (these satisfy spec clause (f4))
  entries recomputed: 2 (audit, attestation and erasure entry digests)
  uncovered         : 0
  head              : 8930c13a371a3e4bbe79bcababd4ba85c4f3014ad321d790c894d40a3a185442
```

`anchor.json` is one `CHAIN_HEAD_ATTESTATION` — either a bare anchor object (byte-for-byte one element
of the public `GET /v1/anchors` feed) or a full `seam-event.v1` event line carrying one (what an outbox
consumer already holds). **An anchored start relocates the trust root**, so it is validated before
anything is verified from it:

* the anchor's signature MUST verify against the **pinned** `--issuer` AID — an unsigned, forged, or
  wrong-issuer anchor is REFUSED (`ANCHOR REJECTED`), never silently seeded, and never falls back to
  genesis;
* a **vacuous** anchor (`attested_len == 0`) is REFUSED (`VACUOUS ANCHOR`) — it claims nothing, so
  accepting it would re-create genesis seeding through the back door;
* the anchor seeds **exactly the tenant it names** — the tenant inside its v2 signature — and every
  other tenant in the window is walked from genesis. An anchor with no tenant is a v1 signature and
  seeds only the system partition (`""`), never a tenant's chain; over a window with no `""` chain it
  is refused (`NO VALID ATTESTATION`). A full-event anchor whose payload tenant differs from its
  envelope's is refused (`ANCHOR SELF-CONTRADICTS`). The same attribution applies to
  `--expect-anchor`.

A forger cannot mint an issuer-signed anchor over a tampered prefix, so an anchored verdict is no
weaker than a genesis one *for the window it covers* — within-window truncation, insertion, and
reorder are caught exactly as from genesis. What is different is scope: `covered prefix`/`covering`
report the window's own coverage, and **the anchor itself never counts as the attestation that
authenticates the window** — at least one attestation strictly past the anchor's position is required,
the same "zero valid attestations ⇒ REFUSE" discipline plain `--issuer` applies, re-scoped to the
window. An attestation that lands *below* the window (a legitimate race: the head is read, signed, and
appended without a lock, so the chain can advance underneath it) is signature-verified but not
checkable against a window that does not contain it — it is skipped and reported (`below_window`),
never silently dropped and never treated as covering.

`docs/seam-event.v1.md` §"Anchored verification (clause (f))" is the full normative text this
implements.

### 2. A GDPR erasure certificate — `erasure-cert <FILE> --issuer <AID>`

When Seam erases a data subject, it destroys the encryption key (the ciphertext is unreadable forever) and
issues a **signed certificate**: what was erased, what was withheld under legal hold, when, and the
audit-chain head at that moment.

```
ERASURE CERTIFICATE VERIFIED
  subject   : aid:pubkey:ed25519:…
  erased    : 42 decision(s)
  held      : 3 (withheld under legal hold — NOT erased)
  erased_at : 1700000000000
```

**The `--issuer` pin is load-bearing.** Get the AID out of band — Seam serves it at
`GET /v1/trust/issuer-aid` — and pass it yourself.

A certificate is verified against the key it *names*. If you let the certificate supply its own issuer, the
check is **tautological**: an attacker forges a certificate, signs it with their own key, names their own
AID, and it verifies perfectly — against themselves. A signature only means something relative to a key you
already trusted. The pin is where that trust enters.

`fixtures/erasure_certificate_vector.json` is a real signature, produced by the real signer. Verify it, and
you have checked this tool against something you did not have to take on faith.

### 3. An evidence bundle — `bundle <DIR> --issuer <AID>`

An evidence bundle (`docs/evidence-bundle.v1.md`) is what an operator hands an **adverse party**: someone
who disputes a decision, has no runtime access, and has no reason to trust the operator. It is one flat
directory, produced by `seam-ops export-evidence --decision <id> --bundle <DIR>`:

| File | |
|---|---|
| `manifest.json` | the index: per-file SHA-256 and size, the decision's coordinates, what was disclosed and withheld. **Unsigned** |
| `events.jsonl` + `anchor.json` | the anchored window around the decision (the `chain --from-anchor` shape) |
| `commitment.json` | the decrypted Commitment and its TCT |
| `binding.json` | the issuer's signed statement that *this* Commitment is the content of *that* chain link |
| `context.json`, `policy.json` | opt-in disclosures of what the decision consumed and which rules gated it |

```
EVIDENCE BUNDLE VERIFIED (seam-evidence-bundle.v3)
  decision  : dec:d1
  tenant    : design-partner
  head      : f8c1…
  selection : not a selection decision
  content   : complete
  - manifest: seam-evidence-bundle.v3, issuer is the pinned AID, every listed file matches its SHA-256 and size
  - window authenticated from the issuer-signed anchor (base_len 2): 4 link(s), 1 covering attestation(s)
  - decision 'dec:d1' is a chained link of tenant 'design-partner' inside the authenticated window
  - 2 voter verification record(s) re-verify offline (seam-voter-pop-v1), all addressed to the pinned issuer from this decision's session
  - the Commitment's TCT verifies against the pinned issuer's certified seal key, binds its seam-commitment-digest:v5 and names the chained record (its decision_id and seal time)
  - the issuer's signed binding ties this Commitment to the decision's chain link
  - context.json recomputes the chained context_digest
  - SHA-256(policy.json) is the chained policy_rules_digest
  - withheld: participation (participation[].subject is the GDPR erasure predicate; …)
```

The six steps run in the spec's order and the first failure refuses with exit 2, naming the step. A
bundle that passes them all but does not carry `commitment.json` exits 3, NOT AN ANSWER: its links
verify, the decision is not in it. When the manifest withholds the commitment because the record is
erased, `content_state` is `erased` and `--json` says `"verified":false` (v8 SPEC §10).

The steps:

1. **Manifest** — `format` is `seam-evidence-bundle.v3` (any other is refused), `issuer.aid` is the AID
   **you** pinned, every listed file exists with its listed SHA-256 and size, `events.jsonl` and
   `anchor.json` are listed, `commitment.json`/`binding.json` come as a pair, and `disclosed` agrees with
   `files`. A listed member that is missing is a refusal, not an IO error.
2. **Chain** — the window, through exactly the code `chain events.jsonl --issuer <AID> --from-anchor
   anchor.json` runs: the anchor's signature, every link, every attestation, a covering one.
3. **Inclusion** — exactly one chained `DECISION_SEALED` for the manifest's decision, in its tenant, whose
   checksum is `inclusion.record_checksum`. S-3 (seam-runtime#2039): the manifest's `record_digest`,
   `leaf_index`, `leaf_count` and `inclusion_path` are the link's own and fold to the entry its checksum
   names (a pre-S-3 link: index 0, count 0, no path, the digest itself), and `chain_index` /
   `batch_boundary` put every window link of that chain on its side of the chain's S-3 history boundary.
4. **Commitment** — first the **voters** (seam-runtime#1687, D-045): every `vote`, `ballot` and
   `objection` carries a sealed voter verification record and no `evaluation` does; every record is
   addressed to the pinned issuer (compared by key); all come from one `(tenant, namespace, session,
   open time, audience)`, which is this decision's `dec:{tenant}:{session}`; and each re-checks from the
   record and its entry alone — the `seam-voter-pop-v1` input rebuilt, the window checked at
   `accepted_at_ms`, the signature verified under the key the `principal` embeds: Ed25519
   (`verify_strict`), or P-256 with a low `S`. Records are compared by that key, not by its text: one key
   under two spellings of its AID, or for two participants, is refused, so no voter counts twice. The
   declared-but-unserved `cp_signed` method is refused, not skipped. A record proves **distinct keys, not distinct parties**, and the vote content digest it signs is not
   re-derived (what it covers is not in the bundle). The JSON output carries `voters_verified`, and `stated_by`: one
   member per explanation entry, in order, `"caller"` for an evaluation or a proposal without a voter record
   (in the text its line ends in `stated by the caller`) and null for every other. Then the
   self-attestation TCT verifies against the pinned AID through its seal-key certificate (S-4, runtime
   0.123.0: the pinned issuer certifies a seal key, the seal key signs the TCT with `iss == sub == aud` = the
   seal AID, its `iat` lies in the certificate window and equals `floor(sealed_at / 1000)` of the chained
   record, and its `jti` is the TCT `jti` derivation over the chained record's `decision_id` and `sealed_at`
   (runtime 0.127.0 P4: another record's genuine seal is refused); grants exactly `["aitp.attestation"]`) and its `ext` statement selects the digest version (`seam-commitment-digest:v5`, `v6` or `v7`; any other
   domain is refused) and carries the digest recomputed under that version alone. `commitment.json` carries
   what the later versions frame: `gate` (hex Gate body v1), `gate_v2` (hex of the exact Gate body v2 or v3)
   and `env`. A v7 statement needs `gate_v2` and an `env` equal to the placement env of the chained decision
   id; `gate_v2` under v5/v6, and any of the three without a TCT, is refused. A `person_decided` Gate body
   takes the `person-decision.v1` reader rule, and the report names the route. The digest binds the whole
   Commitment (the
   sealed explanation, voter records included, under `seam-explanation-digest:v2`, so a re-worded reason
   fails; field 9 is framed only from this verifier's own `selection_digest` over the disclosed `selection`
   block (a stated `selection_digest` is refused), and field 10 must be absent; field 11,
   `governing_doc_sha256`, is the governing tenant document's SHA-256 as 64 lowercase hex, or `null` for an
   ungoverned decision, and any other spelling is refused, never read as ungoverned — seam-runtime#1711),
   and `supersedes` matches
   the chained record. Then **option selection** (seam-runtime 0.90.0, D-047): `commitment.json`'s
   `selection` is the sealed block's canonical body as lowercase hex (followed by `F(statement_digest)` when
   the votes were given for a stated case or unit), or `null`/absent. Absent is reported as
   `selection : not a selection decision` (JSON `"selection": null`) — never as passed. A present block is
   strictly decoded (uppercase hex, a non-string, or a body that does not decode is refused, never read as
   absent), and `selection-rule.v1` §5 steps 6-9 re-run: the winner recomputes from the sealed explanation
   (`selection_malformed`, `selection_no_winner_sealed`, `selection_winner_mismatch`), the action is the
   winner's option byte for byte (`selection_action_mismatch`), every vote's signed content digest links to
   the sealed option it credits, and to the stated case and unit when the block has their digest (`selection_vote_unverified`, `selection_content_link_mismatch`), and
   participants and principals pair one-to-one (`selection_principal_not_one_to_one`). The output names the
   winner and how many votes linked. A Commitment with no TCT (`identity: local-sealed`) is bound
   by step 5 alone, and the output says so.
5. **Binding** — the `seam.evidence-binding.v1` signature verifies against the pinned AID, and it names
   this decision, tenant, chain link and Commitment digest.
6. **Disclosures** — `context.json` recomputes the chained `context_digest`; `SHA-256(policy.json)` is the
   chained `policy_rules_digest`.

What was **withheld** is printed with the exporter's reason: it is part of what the adverse party is told.
The manifest is an index, never evidence — every claim in it that this tool reads is re-derived from the
other files, and trust enters only through `--issuer`. Exactly one `--issuer` is accepted.

`fixtures/evidence-bundle/` holds four bundles written by the runtime's own exporter (a full one, one with
no disclosures, one whose record was crypto-shredded, and one from another issuer). They also verify under
the runtime's internal oracle. `tests/bundle.rs` copies them and makes one edit per case, covering a
refusal at every step.

---

## What it cannot tell you

Stated plainly, because a verifier that oversells itself is worse than none:

* **It cannot prove you were sent everything.** A chain that verifies is internally consistent; if Seam
  never handed you events 500–600, the events you *do* hold still chain. `--issuer` narrows this — a signed
  head pins the length and content of the prefix it covers, so a truncation *below* an attestation is
  caught — but beyond the last attested head, the published anchor (`docs/audit-anchor.md`) is still what
  pins a head at a time so a truncated history fails to reach it.
* **It cannot read your decisions.** The digest is over the *sealed* record. The plaintext is not on the
  wire, by design — verification discloses nothing. A bundle is the exception the operator chooses: it
  discloses the Commitment, and the binding proves it is the sealed content of the link.
* **It cannot prove a bundle disclosed everything.** Withheld items are listed with a reason, and the
  participation list is always withheld. A v1 verifier also does not check a disclosure file the v1 spec
  does not define; an unknown `format` is refused.
* **It cannot verify an event with no chain fields** (see above). It refuses the stream rather than pretend.
* **It cannot tell you which flow an event belongs to.** `flow_ref` is unsealed attribution (see above);
  a `FLOW_REF_CONFLICT` warning means two stamps disagree, and no stamp is proved by the seal.
* **It cannot tell a newer entry domain from a rewrite.** No entry domain is carried on the wire, and the
  runtime plans no discriminator. If the runtime ever bumps one (a `seam.audit.chain-attest-entry.v2`, say),
  its entries will not recompute under this build's domain and are refused as `ENTRY REWRITE`, not as
  uncovered. The refusal is still correct (nothing green is claimed), but its wording is wrong for that
  case. If a stream from a newer runtime reads as `ENTRY REWRITE` on every entry of one kind, try a newer
  `seam-verify` before concluding it was tampered with.

### 4. Record format v7 — library only (Stage B F1, seamd-v0.162.0)

**Readers before writers.** seam-runtime 0.162.0 still writes record format v6; no seal path writes v7
before Stage B F3. This crate reads v7 now so a v7 record verifies the day one is written. The surface is
the library, and since 0.19.0 the `commitment` subcommand for one record (section 5):

- `record_v7::RecordV7::decode` — the v7 body, strictly: the format byte `0x07` and dictionary byte
  `0x00`, the TCT rebuilt from its stored header and the seal-key certificate its reference names
  (`seal_key_cert` member), the v6 trailers in order and a Gate body v2 (`gate::decode_gate_body_v2`) or,
  since 0.19.0, v3 (`gate_v3::decode_gate_body_v3`; pinned by `tests/gate_block_v3_vectors.rs`).
  Since 0.15.0 the body may carry the L0.5c Q1 bytes (`on_outage` 3 `escalate`; reasons 7, 8, 10).
- `gate_answer` — reads the answer in a Gate block. `sealable_answer` applies the tag rule: only an answer v4
  (tag `0x04`, prefix `0xD2 0x04`) is read; older answers are `gate_block_tag_retired`. `compact_answer_facts`
  reads what the record's own rules need of it, for its form alone: its signature is not checked here
  (`gate_answer_v4` does that, given the keys). `check_seal_kind` is the runtime's seal-kind rule over a v3
  body. Pinned by `tests/gate_answer_facts.rs`.
- `record_v7::verify_record_v7` — the TCT verified against a pinned AID, the statement selecting the
  version, and the digest recomputed under it only: `seam-commitment-digest:v7` with the **chain's** env
  (a v7 record verifies under its own env and under no other), v5/v6 as before for a v6 record
  re-expressed in format v7. Then person-decision.v1's route rule (`record_v7::check_record_person_rule`)
  with no bound decision: a bare record names none, so a `person_decided` seal (kind 6) is refused
  (`seal_person_decided_unchecked`), as are a `person_decision` entry on any other kind and an `answer`
  seal over `escalate`. `verify_record_v7_sealed_for` and `bound_seal_ms` run it under their decision id.
- `stage_b` — UUIDv7 session ids and their open window and UTC day, decision id v2
  (`dec:{tenant}:{flow_id}:{l|s<version>}:{uuidv7}`), the reserved flow ids, the Stage B chain key and
  placement, the entry envelope v1 and its `seam-entry:v1` digest, and the Record / Control entry
  payloads v1 (their refusal codes are the runtime's).
- `stage_b::verify_record_entry_v7` — one exported record from the issuer AID alone: the Record entry
  payload and its Control kind 7 (seal-key certificate) entry decoded strictly, the TCT verified under the
  env of the header's decision-id placement, and the header's decision id bound to the TCT's `jti`. Then,
  as the runtime's `verify_opened_record_entry_v7`, the route rule under that decision id and, for a record
  carrying a `person_decision` entry, its voter records from the decision's session
  (`RecordEntryV7Refusal::PersonRoute` / `PersonVoter`). Not checked: the entry's inclusion under its chain
  head (so `admitted_at_ms` is unauthenticated), the Gate block beyond its seal kind, unit reference and
  answer facts, and the voter records of a record without a person's decision.

Pinned by the hub-vendored vectors in `../conformance/v7/` (`tests/record_v7_vectors.rs`,
`tests/stage_b_vectors.rs`, not shipped in the crate package) and by unit tests in `src/record_v7.rs` and
`src/stage_b.rs`, which ship.

### 5. One sealed record — `commitment <FILE> --issuer <AID> [--decision <DEC>] [--namespace <NS>] [--stamp <FILE>] [--json]` (0.19.0)

One record, from the issuer AID alone. `<FILE>` is either seamd's REST proof
(`GET /v1/decisions/{id}/proof`, snake_case fields) or `{"record_export":{...}}`, the single-record export
(a hex `entry` and its `seal_key_cert`). The record's TCT is verified against the pinned AID, the commitment
digest recomputed under the version its statement selects (v7 with the chain's env), the voter records
re-checked, and option selection checked when there is one.

- **A proof is bound by `--decision`.** The proof's TCT must name that decision id (`jti`). Without
  `--decision`, a Gate `person_decided` seal cannot be read and is refused as `seal_person_decided_unchecked`.
  An export is bound by its header, and a `--decision` that names another decision is refused.
- **A person's decision (Gate seal kind 6, `person_decided`).** A record whose Gate body is v3 (`0x03`, and
  v2 as before, `gate_v3::GateSealBody`) and whose seal kind is `person_decided` must hold exactly one
  `person_decision` explanation entry. That entry's `person-decision.v1` record is checked: u32le framing,
  Ed25519 `verify_strict` or P-256 ES256 low-S (chosen by the voter AID), and the offline window. Its content
  digest must rebuild from the tenant, namespace, decision id, case digest and action. The route rule
  (`person::check_person_route`) uses the runtime's rule names and order. `--namespace` also requires the
  record's namespace, and a mismatch is `person_decision_content_mismatch`. A `person_decision` record's
  `issuer` must be the pinned AID's exact spelling, as the runtime compares it (votes compare the key).
- **A person's decision while the model was out (seal kind 7, `person_decided_in_outage`).** The Gate body is v4
  (`0x04`, under digest v8 only). The person's entry is checked in the same way, over the body's own case digest.
  The record proves that this person chose this action for this case. That the model was out is the server's
  statement, shown under `outage`, and nothing here proves it. An export's header must name the event and the
  waiting case (`outage_without_tag`, `outage_role`, `outage_without_case`); a proof has no header, and the
  output says "case and event: not available".
- **The decided amount** (`decided_amount`) is printed as the caller stated it. A currency that this build does not
  know is `amount_currency_unknown`, "not verified", exit 4: a newer build may read it.
- **What no signature of the record covers** is marked so: the event tag and the waiting case of an export's header
  (`event`, `waiting_case`), and the option that served the case (`allocation`), each with `"signed":false`. An event tag
  and a unit tag can be checked only by the holder of the customer's key (`"tag_checked":false`).
- **Who took part (`0x0B`)** is read by the library only (`RecordV7::took_part`). It is not signed, and an export does
  not have it, so the tool prints nothing about it.
- **`--stamp <FILE>`** (also for `bundle`) takes the exact bytes of a rights stamp and says in `stamp` whether the
  decision names them: `sealed_here`, `not_in_record`, `not_shown`, `none`, or `look_elsewhere` for a decision
  without a selection, whose contexts only the seal event covers. The stamp itself is not checked, and no answer
  changes whether the record is verified. A file that is no stamp is `not_a_stamp`, exit 1.
- **`--json`** prints `verified`, `input` (`proof`|`record_export`), `route` (`person_decided`,
  `person_decided_in_outage` or `null`),
  `gate_v2` (`bound_not_inspected`: the Gate body is bound by the digest, and only its seal kind and unit
  reference are read), `gate_answer` (`read`, `not_read` when the sealed answer is an older or unknown one, so the
  seal kind was not checked against it, or `null` without an answer), `decision_id`, `sealed_at_ms` and the counts. A failure prints
  `{"verified":false,"error":"<rule>: ..."}` and exits 2.

Not checked: the record's inclusion under its chain head, and the Gate block's payload beyond the seal kind,
unit reference and the answer facts the route rule reads. The library readers above run the same route rule
as this subcommand. An evidence bundle's
`commitment.json` carries no Gate body, so a `person_decision` entry in a bundle is refused as
`person_decision_without_route`. Pinned by `tests/person_decision_records.rs`,
`tests/person_decision_v1_vectors.rs` and `tests/gate_block_v3_vectors.rs` (not shipped in the crate
package), and by unit tests in `src/person.rs`, `src/gate_v3.rs` and `src/gate_answer.rs`, which ship.

### 6. One decision file — `decision <FILE> --archive-key <HEX> --issuer <AID> [--tsa-ca <PEM>] [--attachments <DIR>] [--evidence <JSON> --settings-key <HEX>]`

A decision file holds one decision, taken out of the archive, with everything that is needed to check it offline: no service,
no account, and not the rest of the archive.

**The file holds the key of this one decision. Whoever has the file can read the decision**, also after a later erasure.
Keep it like the decision itself.

You need two values, and you must get both **by another way than the file**, from whoever runs Seam for you:

- the **archive key**, 64 hex digits: who signed that the decision stands in the archive. Give `--archive-key` once for each
  key that you accept;
- the **issuer** AID: who signed the decision.

Try it on the example here:

```bash
cargo run -- decision fixtures/decision-file/good.json \
  --archive-key b533d8ad9fcfbdde0b481c1b334ddc3c53412fd614564e7e5afd020368d382c3 \
  --issuer aid:pubkey:6kpsY-KcUgq-9VB7Ey7F-ZVHdq6-vnuSQh7qaRRG0iw
```

It prints what was decided, when, by whom and why, and ends in one of three lines:

| Last line | Exit | |
|---|---|---|
| `RESULT: VERIFIED` | 0 | every part holds |
| `RESULT: FAILED` | 2 | a `FAIL:` line names the part that is wrong, and the decision is not shown |
| `RESULT: NOT ALL CHECKED` | 3 | nothing is wrong, but each `NOT CHECKED:` line says what was not looked at: this is **not a yes** |

Exit 1 is a wrong call or a file that can't be read. The names of the parts are `file` (not in the one form of the format),
`statement` (the archive's signature), `path` and `entry` (the decision is not the one the archive signed), `seal_key_cert`
(the issuer did not certify the key that sealed it), `record_key` (the key does not open it), `stamp` (the time stamp does not belong to it) and `record <decision id>` (the
record is whole, but an attachment or other content is not).

- **Attachments** are never in the file. Put them in a folder as `<DIR>/<decision id>/<item>` and give `--attachments <DIR>`.
  Each is compared with the signed record. One that is not given, and a file that the record does not name, is `NOT CHECKED`.
- **A time stamp** in the file says by when the decision was in the archive. A time stamp authority signed it, so you don't have
  to ask us. Give its root certificates with `--tsa-ca <PEM>` (repeatable), and take them by another way than the file as well.
  When the stamp holds, the answer has the line `time stamp: OK, the decision was in the archive by <time> (revocation not
  checked)`. Anything wrong in it is a `FAIL: stamp:`. Without `--tsa-ca` the stamp is `NOT CHECKED`, exit 3. With `--tsa-ca` and
  a file without a stamp the answer is the same.

Try it on an example, whose stamp was made by a throw-away authority for this test:

```bash
cargo run -- decision fixtures/decision-file-stamped/stamped.json \
  --archive-key b533d8ad9fcfbdde0b481c1b334ddc3c53412fd614564e7e5afd020368d382c3 \
  --issuer aid:pubkey:6kpsY-KcUgq-9VB7Ey7F-ZVHdq6-vnuSQh7qaRRG0iw \
  --tsa-ca fixtures/decision-file-stamped/tsa-root.pem
```

The time is the authority's own, in whole seconds (a part of a second is dropped). An authority may also state in its token how
exact its clock is, for example to one second; the program does not add that to the time it shows. A stamp is judged at its own time, so it still holds when the authority's certificate has expired since. That a certificate was
revoked is not looked up, because the check is offline. Which tokens are accepted is written out in `src/tsa.rs`.

#### The settings and the model's answer: `--evidence <JSON> --settings-key <HEX>`

The **evidence file** (`seam.evidence.v1`) of a decision is a download from Seam. It holds the signed settings that the
decision was made under. Give it beside the decision file, with the key that signs your settings (`--settings-key`, 64 hex
digits, repeatable). Take that key **by another way than the evidence**: the key that stands in the evidence is not used.

```bash
cargo run -- decision decision.json --archive-key <HEX> --issuer <AID> --evidence evidence.json --settings-key <HEX>
```

Four parts are checked. What is looked for comes from the sealed record, never from the evidence.

| Part in a `FAIL:` line | What holds when there is none |
|---|---|
| `evidence` | it is for this decision and this tenant |
| `settings <hash>` | the record, or a document that the record names, names this hash; the bytes have it; your settings key signed them |
| `answer` | the model's answer in the record is signed by a key that those settings list for its time, for one of the flow's domains |
| `certificate <hash>` | the document in the evidence has the hash that the answer names |

Then the program shows the answer: what it told the agent to do, whether that was binding and by whose rule, the model's option with its
probability, its release, and the certificate it names.

**Exit 3, not a yes,** when something could not be checked: the record has no answer of a model (none was asked, or the model was out), the
evidence does not hold a document that is named, or the answer names a certificate. The certificate's own signature is
**not checked here**: take its `document` out of the evidence and check it with the published `decision-cert` tool.

The outcomes and the record's columns in the evidence are the service's own statement and are never called checked. Nothing here says
that a decision, or the model's answer, was correct. The program does not compare the answer with the decision: both are shown. What is signed, and by what
name each document is found, is written out in `src/evidence.rs`. Pinned by `tests/decision_evidence.rs`, which makes and signs its examples itself.

What the file can't prove is printed each time as a `note:`: that the archive key was admitted and not withdrawn, that no later
decision or erasure undid this one, and when it was made. A time stamp that is shown as OK says by when it was
in the archive, not the moment it was decided.

The form of the file is written out in `src/decision_file.rs`. Pinned by `tests/decision_file.rs` over `fixtures/decision-file/` and
`fixtures/decision-file-stamped/`, and by the tokens in `fixtures/tsa/`.

---

## Layout

| | |
|---|---|
| `docs/seam-event.v1.md` | the wire format and the chain rule — **normative**, a verbatim pinned copy of the runtime's spec (see Drift) |
| `docs/erasure-certificate.v1.md` | the certificate signing framing — **normative** |
| `docs/evidence-bundle.v1.md` | the evidence bundle and its binding framing — **normative**, a verbatim pinned copy of the runtime's spec (see Drift) |
| `docs/audit-anchor.md` | the out-of-band anchor |
| `proto/seam/event/v1/seam_event.proto` | the canonical protobuf schema, a byte-verbatim copy of seam-runtime `crates/seam-api/proto/seam/event/v1/seam_event.proto` @ `1a98cc4e0` (seam-runtime#2821 merged: `seq` 3, `tenant_seq` 25, `chain` 29 and `ChainRef` deleted and reserved; before it, `8e579b2c`, seam-runtime#1959, `AuthorizeEvaluated` tag 10 `subject_digest` reserved) (it has no header to carry a pin, so the commit is recorded here; not checked by `check_vendored_spec.py`) |
| `fixtures/erasure_certificate_vector.json` | a real signed certificate to check against |
| `fixtures/evidence-bundle/` | four real bundles from the runtime's exporter (byte-exact: `.gitattributes` keeps git off them) |
| `fixtures/decision-file/` | decision files from the runtime, one good and one bad for each part, with the answer for each in `EXPECTED.json` (byte-exact as well). |
| `fixtures/decision-file-stamped/` | `good.json` from there with a time stamp that holds, and the root of the throw-away authority that made it |
| `fixtures/tsa/` | time stamp tokens over `data.bin`, good and bad, and their roots (test keys only) |
| `src/` | the reference implementation |

## Drift

The runtime carries a second implementation of this check, and a **differential test** drives both over the
same streams — including streams produced by Seam's real seal path — and fails if their verdicts ever
diverge. It covers **both** surfaces: integrity *and* `--issuer` authenticity (a genuine attested chain, a
fabricated one, a payload rewrite, a spliced attestation — the two verifiers must agree on all four). It
runs in the runtime's CI against this public verifier, so drift is caught at the source.

That test exists because a hand-transcribed verifier that quietly stops matching the encoder is worse than
no verifier at all: it becomes a rubber stamp that agrees with everything, including a forgery.

`docs/seam-event.v1.md` is the other half of the same problem, and it drifted for longer. It is a **pinned,
byte-identical copy** of `seam-runtime/docs/specs/seam-event.v1.md`, and its header names the commit — but
for a long time nothing checked that claim, and it went stale three times. Once it omitted an advisory event
kind, which shipped a real verifier bug. That matters here specifically: if you have no `seam-runtime`
checkout, this file is the spec you build against, so a stale copy describes a verifier other than the one
you are running.

`scripts/check_vendored_spec.py` now checks it against the real repository (the `spec-pin` CI job):
byte-identical at the pinned commit, that commit reachable from the ref the header names, and
byte-identical to that ref's tip. Drift is red and blocks the merge. Run it yourself with
`python scripts/check_vendored_spec.py --from local:../seam-runtime` if you have a sibling checkout, or
`--from gh` to read the repository directly. `docs/evidence-bundle.v1.md` is pinned and checked the same
way.

One honest limit: `seam-runtime` is private, so the job reads it with a short-lived App token and **skips**
on a pull request that cannot see the org's secrets (a fork). Drift introduced that way is caught on the
next push to `main` rather than at merge time. The job is also only triggered by pushes and pull requests here — if this repo goes quiet while the
runtime spec moves, nothing notices until the next push.

The copy may deliberately sit **ahead** of the runtime's default branch, which happens when this verifier
implements something whose spec text is still on an unmerged runtime branch. When it does, the header must
say so explicitly (`tracking <branch>`) and the gate refuses an undeclared one. The declaration expires by
itself, three ways: the branch stops existing, the pinned commit reaches the default branch, or the file
becomes byte-identical on both refs — the last being what catches a squash or rebase merge, where the
pinned commit never appears on the default branch at all.

## Licence

Apache-2.0.
