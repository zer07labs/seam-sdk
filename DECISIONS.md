# Decisions

> seam-experiments references: see seam-branchpoint/docs/history/seam-experiments/

The durable record of `/reconcile` passes over `ASSUMPTIONS.md`. Each entry: the original
assumption, the independent recommender's analysis, the human verdict, and the resulting status.
`/ship` and any later reconciliation read this file instead of replaying the conversation that
produced it.


## 2026-09-13 — issue #130: disclose unverified content, and do NOT overload `--strict`

A DESIGN record. `seam-event.v1` §Versioning states two obligations for an unmodelled `kind` and they
have different force: disclosing such events as unverified content is a **MUST**, and refusing the
stream outright is a **MAY** ("A `--strict` verifier MAY refuse the stream outright; that is a refusal
to attest, not a delivery failure"). The MUST is implemented. The MAY is declined, for now, on purpose.

**Why not fold it into `--strict`.** `--strict` has a documented, narrower meaning: refuse a stream
containing non-advisory events that carry no chain fields at all — pre-cutover history this tool
cannot verify. Unmodelled content is a different axis: those events carry chain fields, verify
perfectly as links, and are exactly what an additive spec revision is supposed to produce. Overloading
the flag would mean that the day `seam-runtime` adds a kind, every pipeline pinned to `--strict`
starts refusing healthy streams until its verifier is upgraded — converting a change the spec
explicitly blesses as additive into a hard outage in an audit pipeline. The clause's own authors made
refusal optional; inheriting that choice is cheaper than discovering it in production.

**What makes declining safe is that the disclosure is machine-readable.** A caller who does want the
refusal has `--json` → `unverified_content`, and one comparison. Had the number existed only in the
human report, this call would have gone the other way: a MAY you cannot act on is not a choice.

**Rejected alternative: report it as `links - records_recomputed` and print nothing new.** This is the
reading the previous report invited, and it is wrong. That difference is already non-zero on a healthy
stream — `AUDIT_ENTRY`, `ERASURE_CERTIFICATE` and `CHAIN_HEAD_ATTESTATION` are chained kinds that
legitimately never recompute, and v1 `DECISION_SEALED` records are link-only by schema. A reader doing
the subtraction cannot separate "a kind we model and choose not to recompute" from "a kind we could
not parse at all", which is the only distinction the clause actually asks about. The counter is
therefore taken at the point each link is verified, from the kind itself.

**The zero is printed.** `duplicates` and `below-window` are zero-suppressed in the human report
because for them absence and zero say the same thing. For a coverage disclosure they do not: a missing
line cannot be told apart from a verifier that never measured this, which is the silent pass the
clause exists to remove. Pinned by a test, not just by intent.

**Keying on `kind` here is not a contradiction of "never key on `kind`".** That rule governs
LINKAGE, and the spec states both in the same clause: chain verification does not key on `kind` at
all, and what an unmodelled `kind` costs is content coverage. `is_link()` stays presence-keyed and is
the only thing the chain walk consults; `is_modelled()` is consulted only for the disclosure.

**`MODELLED_KINDS` is pinned to the spec even though the counter is fail-safe without it.** Omitting a
kind is already the safe direction — it gets disclosed, which is correct. The reason for the tripwire
is that nothing would then ever go red to announce that the spec grew a kind: the verifier would
simply start reporting healthy production traffic as unverified content, and the first person to
notice would be an auditor reading a coverage number rather than a maintainer reading a red build.
The trigger is the vendored-copy refresh, and per this repo's standing rule for a surface the manifest
does not carry, the remedy is a DECISION — model the payload, or record why this SDK does not — never
a one-line append to silence the test.


## 2026-09-06 — `plans/registry-drift-check.md`: the calls worth not re-litigating

A DESIGN record rather than a `/reconcile` pass — the assumption reconciliation for this plan comes
later, and is a separate entry. These are the decisions whose reasoning is not visible from the diff,
written down because each one has an obvious-looking alternative that is wrong for a reason.

**One comparison, not two.** The check asks "is `main`'s declared version installable?" and never
"does every tag have a package?". `release-on-runtime.yml` pushes the version commit to `main`
BEFORE it tags, so the source-vs-registry comparison already covers both the tagged-but-unpublished
state and the never-tagged one. A tag-keyed check is strictly weaker: it cannot see a release whose
tag push failed. The tag is still read, but only for DIAGNOSIS — it selects which remediation text
the issue carries, never whether there is drift.

**Two-tier grace, and the tiers are sized off different things.** `SOFT = 90` minutes is silence
while a publish may still be indexing; it is sized on the declared retry ceilings in `publish.yml`.
`HARD = 360` is sized on the job time limit — past it, no publish job for that version can still be
alive. The middle band exists to be *said* once before anything escalates. The cron period is bounded
by `HARD - SOFT` (270 minutes), NOT by `SOFT`: nothing depends on a run landing inside the silent
tier, but a period wider than the warn band would let a release cross it between two runs, leaving
the middle tier as code that never executes in production. Note what the job limit does and does not
buy: it bounds DUPLICATION, not detection, because `release-outcome` already covers the hung-job case.

**The clock is `max(commit date, tag creator date)`,** not the commit date. `release-on-runtime.yml`
has a branch that makes no commit and tags anyway, so a re-dispatch would otherwise inherit the
original bump's date and get zero grace — reporting drift on a release that started two minutes ago.

**The canary is a three-entry roster that drops any entry equal to the target,** never a single
pinned version. The first draft pinned one, which happened to BE the current target; canary-first
ordering then made a real drift return an empty canary and exit 2, reporting "instrument broken" for
exactly the condition the instrument exists to catch. The roster passes if ANY candidate answers.

**The check never closes an issue.** A reporter that can retract its own reports is a much larger
authority than one that can only speak, and its failure mode is worse: a bug in the clean path erases
the record of a real outage rather than adding noise to it. When drift clears, it prints a
`::notice::` saying the issue can be closed, and stops there.

**Suppression is a label on a CLOSED issue, not a curated file** — and the grounds are not the ones
first written down. The original argument was that a curated file goes stale; that argument is wrong,
because a closed labelled issue goes stale in exactly the same way (if `main` ever returns to that
version it suppresses just as permanently). The real grounds are LOCALITY — the suppression sits on
the thing it suppresses, where anyone investigating already is — and TWO-ACT DELIBERATENESS: closing
alone is the ordinary "this is fixed" gesture and must not suppress, so it takes a close AND a label.
Because the staleness is symmetric, the `::warning::` on every run is not optional; it is what pays
for the choice.

**No `pull_request:` trigger,** and unlike the sibling `framework-coinstall.yml` this is not a
judgement about noise. Secrets are unavailable to a fork-PR-triggered workflow, so credential
resolution would find nothing and the job would exit 2 on every external contribution — permanently,
and correctly, which is the worst kind of permanent red. Nothing in a pull request can change this
answer in any case: it is a statement about the default branch and the registry.

**The watcher's own heartbeat asks whether the schedule FIRED, not whether it was green** —
`status=completed`, never `status=success`. The runs API matches a check run's status *or*
conclusion, so `success` filters on the VERDICT. This check exits 1 on drift, so every run of a real
incident would be invisible to it, and the first green run afterwards would measure across the whole
incident and announce a skipping schedule about a schedule that never missed a beat — crying wolf
immediately after the check did its job. Dropping `status` altogether is not the fix either: with no
filter the response carries `in_progress` runs, which on a scheduled trigger includes the current
run, so the measurement would quietly mean one thing on a scheduled run and another on a dispatched
one.

**It measures SILENCE since the newest completed run, not the gap between the two newest.** A gap
compares two points in the PAST, so a schedule that stops and never resumes leaves its last two runs
a nominal cadence apart forever and the gap arm stays quiet about it permanently. Silence reports the
same number one cron period earlier, needs one stamp instead of two, and is what lets a
`workflow_dispatch` run answer the question a human presses it to ask.

**The arm can never change the exit code, and that guarantee lives in a wrapper** with a blanket
`except Exception`. Not inside the arm's body, where it would swallow the named diagnostics the
`InfraError` handlers exist to print; and emphatically not around the reporting `try`, which returns
2 — that placement looks like tidying and converts a crash into a VERDICT, inverting the invariant
rather than restoring it. A blanket catch can hide a permanently-broken arm, so the positive path is
pinned by tests that require the arm to actually warn on real silence.

**Exit 2 is infrastructure and never a verdict, and 2 is the crash code too.** Python exits 1 on an
uncaught exception and 1 is the drift verdict here, so any crash would otherwise read as drift and
file a wrong issue. A top-level handler maps every unexpected exception to 2.


## 2026-09-05 — /reconcile over `plans/digest-correctness-and-gate-repair.md`

Closing pass for the whole plan. Most of the backlog was reviewed and re-dated during Phase 7, so
this records only what **moved** since, rather than restating fourteen unchanged entries.

### One assumption got its first real test, and it held

**"Phase 8 converts the vendored citation rather than grandfathering it"** was CONFIRMED on a
*prediction*, and the entry said so honestly: an earlier version claimed it was "vindicated within
the same run", which was vacuous — the converted citation had not moved because nothing had
refreshed the vendored file. The status was rewritten to rest on the durable reason instead: *"the
copy is refreshed whole-file on upstream's cadence, so the next refresh drifts any line anchor into
it, whenever that is."*

**This run performed that refresh.** Phase 8 re-pinned `verify/docs/seam-event.v1.md` to `ac325d7`,
whole-file and verbatim: **69 insertions, 5 deletions**. Every line number below the first insertion
moved. Nothing broke, because the citation had been converted to needle-based rather than
grandfathered — which is precisely the outcome the two alternatives differ on. Had it been
grandfathered with a `#73` comment, this refresh is the run that would have drifted it.

**Verdict: CONFIRM, and the evidence is upgraded** from "durable reason, not in-run evidence" to
measured. The prediction named an event that has now happened.

### One assumption changed shape rather than status

**"`contract/expected-local-lag.txt` is a window, not a permanent excuse"** stays `UNCONFIRMED`, but
what it is waiting on has changed. It was recorded against a five-field gap whose stated cause —
"the BSR has not caught up" — became false while nobody was looking. Phase 8 re-recorded it to seven
fields, corrected the cause (the BSR is *ahead*; the local stubs are old), and armed the trigger
explicitly: the **next** re-record, not this one, is the point at which curating the file stops being
the better trade and a one-time `buf registry login` on the workstation plus deleting the file
outright becomes it. That is now written in the file in capitals rather than inferred from
`git log`, which is what the entry's own honesty riders asked for.

### The rest

Fourteen entries stay `UNCONFIRMED`, each carrying a 2026-09-04 review note saying what the review
found. Three of them — the `tool_input` canonical-bytes entry, the JCS large-integer entry, and the
Cloudsmith quarantine entry — gained the **re-open trigger they had never had**, which is the
difference between an open question and scenery.

Nothing in the backlog is blocked on this repo. What remains needs a runtime answer, a consumer, a
credential, or a JDK this workstation does not have — and each entry names which.

### Plan status

All eight phases DONE. Phase 8 was written as BLOCKED and specified in advance; it landed on
operator go-ahead once the blocker dissolved upstream, and needed no design decisions because the
specification already existed. That is the argument for writing a blocked phase down rather than
deferring it, and it is worth carrying to the next plan.

---


## 2026-09-04 — ACDP P3 adoption: W4.3 re-answered, and the lag file re-recorded rather than left lying

Phase 8 was written as BLOCKED and specified in advance. Both halves of that turned out to matter:
the blocker dissolved (seam-runtime merged `ac325d7`, #531, and `buf push`ed it), and because the
specification was already written, the adoption needed no new design decisions — only execution.

### W4.3: do tags 12-13 enter the record-digest preimage? **No.**

W4.3's standing rule is that this must be **re-answered per regeneration and never inherited**, so
the previous "no" for the P1a/P2 fields does not carry. Re-answered by its own method — *not* "is
the field new?" but **"is it a sealed column?"** — and confirmed three independent ways:

1. **`seam.event.v1` never mentions `revocation`.** `grep` over the event proto: zero hits. The
   record digest is computed over `DECISION_SEALED`'s payload columns; a field absent from the
   event wire cannot be one.
2. **`verify/src/` does not mirror `ContextBinding` at all.** Zero hits across the crate. The
   verifier mirrors the event wire (`SeamEventPb`, `DecisionSealedPb`, …), and `ContextBinding` is
   not part of it.
3. **The runtime's own spec says so in a heading** — `docs/specs/seam-event.v1.md` §"`revocation`
   and `revocation_trust_class` — served only, never sealed", mirroring the wording it already used
   for P2 `retraction`.

Both fields are `seam.api.v1` **response** fields on `ResolveContext`. **Consequence:**
`verify/src/wire.rs` needs no change, `conformance/vectors.json` is untouched, and W7 does not
engage. Same structural answer as the P1a/P2 round, reached independently rather than assumed.

### The lag file: re-recorded to seven, with the trigger armed rather than reset

`contract/expected-local-lag.txt` is an **exact-match** recording — any superset, subset or other
deviation produces the full, un-downgraded refusal, whose wording, exit code and direction are
identical to a real field removal. Declaring tags 12-13 makes the local gap seven fields, so leaving
the file at five would have made every local run print that refusal. Training readers to scroll past
a refusal is the precise gate-blindness this file exists to prevent, so leaving it was not an option.

Re-recorded to seven in the same commit as the manifest declaration, which the file's own header
sanctions ("re-record deliberately… if a new, real local/BSR gap is expected after the next
regeneration"). This is not the case its warning targets: the warning is about *reacting to
unexplained new output*, whereas this gap was predicted in advance from a named upstream commit,
dated, and written down before the gate ever reported it.

**Two honesty riders travelled with it, both discharged:**

- **Bumping `EXPECTED-FROM` resets the 60-day scenery trigger**, which would hide how long this file
  has stood in for a regeneration nobody here can run. The file now carries an explicit
  **RE-RECORD HISTORY** block (2026-08-31 first recording, 2026-09-04 first re-record) so cumulative
  age survives the bump, and this entry carries the original date forward.
- **Counted correctly.** `git log --follow` on the file shows a single commit — its creation — so
  this is the **first** re-record and the **second** recording. The point at which the better trade
  becomes a one-time `buf registry login` on the workstation and deleting the file outright is the
  re-record *after* this one. The file says so in capitals, and deliberately does not fire it now.

### One thing the specification did not anticipate, and it was a defect in the file itself

The lag file's header explained the gap as "the BSR has not caught up". That was true when written
and is now **backwards**: the BSR is ahead — it republished P1a/P2 and then P3 — and it is the local
stubs that are old. The file was teaching a wrong cause on every local run, and the wrong cause
points at the wrong fix (wait for upstream, rather than regenerate). Corrected in the same commit,
with the correction called out in the file so the next reader knows the earlier framing was wrong
rather than merely differently worded.

### Not wired into the hand-written clients, and that is the recorded answer

The field-surface gate's refusal text requires a decision *before* the manifest moves: wire the
field into the hand-written clients, **or record why not**. Recording why not.

`revocation` and `revocation_trust_class` are pass-through `ContextBinding` slots, and the clients'
contract for that message is already pass-through — `resolve_context` returns the generated message
so every field the contract carries arrives without a per-field accessor. That is what the three
"ACDP receipt slots" docstrings promise, and Phase 6's guard enforces that they enumerate every
slot. Adding named accessors for these two would make them the only `ContextBinding` fields with a
bespoke surface, for no capability a caller does not already have.

The docstrings are updated to name both new slots — required, not optional: Phase 6's tripwire
derives its expected set from the manifest and goes red the moment the manifest declares a slot no
docstring names. That is the guard working as designed, on the first real field it ever saw.
---

## 2026-09-04 — promoting the enum-manifest assumption by executing `buf`, not by reading its config

`contract/field-manifest.txt` spells enum entries `<Enum>#<VALUE>` — names only, no tag numbers. The
recorded justification was that the tag is already protected upstream by `buf breaking`, so
duplicating it here would create a second copy to keep in sync. The assumption's re-open trigger was
"whoever next adds or reviews `buf breaking` config for `seam.api.v1`'s enums", and that review came
due this cycle.

**The config says what the plan said it says.** `../seam-runtime/buf.yaml:18-20` sets
`breaking: use: [WIRE_JSON]`, and `../seam-runtime/.github/workflows/ci.yml:173-181` runs
`buf breaking --against` a materialised `main` branch.

**That was not treated as sufficient.** "The config names a category that sounds like it covers
this" is the same reasoning this repo keeps finding defects in — a check whose result is assumed
from its name rather than observed. `buf` 1.66.0 is installed locally, so both forms of the gap were
run against a scratch module pair instead:

| mutation | what a delete-only rule would see | `buf breaking --against` (WIRE_JSON) |
|---|---|---|
| **renumber** — `FOO_A` keeps its name, tag `1` → `3` | number 1 deleted, number 3 added | **refused twice** — once for the deleted name, once for the deleted number |
| **swap** — `FOO_A`/`FOO_B` exchange tags `1`/`2` | *nothing*: no name and no number is deleted | **refused** — `Enum value "2" ... changed name from "FOO_B" to "FOO_A"` |

The swap is the case that matters. It is the only same-name renumber that survives a rule keyed on
deletion, and it is caught by a different rule (`ENUM_VALUE_SAME_NAME`) that binds number → name.
So `WIRE_JSON` protects the name↔number binding in **both** directions, and the assumption's
"if that upstream gate ... misses this case" clause is measured false rather than hoped against.

**Verdict: CONFIRM.** The name-only manifest spelling stays. Adding `=<tag>` would buy nothing the
upstream gate does not already provide, at the cost of a manifest line that churns on every
proto-side renumber.

**One thing changed, and it is a narrowing rather than a confirmation.** The entry's blast-radius
clause bundled two risks — "if that upstream gate is ever bypassed **or misses this case**". The
second half is now settled. The first is not, and is more specific than the entry implied: the
`buf breaking` step carries `if: github.ref != 'refs/heads/main'`, so it compares **PR heads only**,
and the same push to `main` that skips it is the push that publishes the BSR module this SDK
generates from. A change reaching `main` outside a PR is therefore never compared. That is a
question about the runtime's branch protection, not about `WIRE_JSON`'s coverage, and it is out of
this repo's reach — recorded here so the next reader inherits the narrowed risk rather than the
original bundled one.

**Not filed as an issue in `seam-runtime`.** It is a hypothesis about another repo's branch
protection that this repo cannot observe, and filing "your gate might be bypassable" without
evidence that it is would be noise. The record is here; if a same-name renumber ever does reach the
BSR, this entry is where the explanation already sits.

---

## 2026-09-04 — the remaining `UNCONFIRMED` backlog, reviewed and re-dated

Thirteen entries stay `UNCONFIRMED`. Each carries a one-line note dated 2026-09-04 saying what the
review found, so "unchanged" is a finding rather than an omission. Two moved in substance without
changing status:

- **`contract/expected-local-lag.txt` is a window, not a permanent excuse** — the window has begun
  closing on its own. seam-runtime merged its ACDP P3 key-revocation work and pushed the BSR, so a
  CI regeneration now emits two `ContextBinding` fields the manifest does not declare, so `main`
  fails on the gate's NOT-IN-THE-MANIFEST branch — a two-field **surplus**, which never consults
  the lag file at all. (Seven is the local-stub-vs-BSR delta; it becomes a recorded *gap* only
  once tags 12-13 are declared. An earlier wording here stated the direction backwards.) Local
  checkouts still show exactly the recorded five, so this checkout stays green while `main` does
  not. Resolving it needs BSR regeneration credentials this
  workstation lacks, which is the same blocker Phase 8 waits on.
- **Cloudsmith quarantine for the 0.7.39-0.7.43 band** — consolidated onto issue #43 on 2026-09-02
  so both known-bad bands get one answer. Re-verified that nothing can quietly create a third band
  while the decision waits: `.github/workflows/publish.yml:69-148` resolves every `ci-ok` check run
  for the release SHA through the check-runs API and treats an absent conclusion as a refusal, so
  today's red `main` blocks publication rather than repeating the pattern that produced the band.

The other eleven are unchanged for the reason each records: they need a runtime answer, a consumer,
a credential, or a JDK this workstation does not have.

---
## 2026-09-04 — adopting Go's `exp` rule as normative for all five SDKs

Five SDKs verified a TCT and five decoded its `exp` claim differently. That is not a style
difference: a capability token that verifies on two of five implementations and is refused by three
is a security boundary that depends on which language happens to be checking it. Something had to be
declared normative, and the candidates were the three rules actually in the tree:

| rule | implementations | accepts |
|---|---|---|
| `payload["exp"].(float64)` + `int64(exp)` | Go, Java, Kotlin | JSON numbers only, truncated toward zero |
| `int(payload.get("exp", 0))` | Python | the above, plus numeric strings and `true` |
| `now >= (payload.exp ?? 0)` | TypeScript | the above, plus `"1e10"`, fractions, objects, arrays |

**Go's rule was adopted.** Three reasons, in the order they carried weight:

1. **It was already the majority.** Java and Kotlin implement it independently (`instanceof Number`
   + `longValue()`, `as? Number` + `toLong()`). Adopting it moved two SDKs; adopting either other
   rule would have moved three, and would have loosened a verifier to do it.
2. **It is the strictest.** For a token verifier, the safe direction is to refuse what you do not
   understand. Both other rules reach their extra acceptances through *coercion* — `int("1e10")`,
   `ToNumber(true)` — and a coercion in a verifier is a value nobody supplied being treated as one
   that was.

**The rule had to be BOUNDED to be total, which verification caught and the first draft missed.**
Go's `int64(exp)` is implementation-defined when the value does not fit: measured, arm64 saturates
and `{"exp": 1e300}` verifies, while amd64 yields `INT64_MIN` and refuses the identical token. "Adopt
Go's rule" would therefore have meant different things on different machines, with CI's own
architecture as the accidental arbiter — a normative rule that is not one. All five now refuse `exp`
outside `[-2^63, 2^63)` explicitly. Python and TypeScript need no such bound alone; they carry Go's
constraint so the five agree, which is the same trade this whole decision is made of.
3. **It is the only one with a written rationale.** The type assertion that *is* the rule
   (`exp, ok := payload["exp"].(float64)`, in Go's `VerifyTCT` until 2026-12-21) and the truncation
   semantics below it were both argued in comments at the code; the other two rules were the shortest expression that worked in that language.

The alternative considered and rejected was **union semantics** — accept anything any SDK accepts,
so nothing that verifies today stops verifying. It is the compatible choice and it is the wrong one:
it would have made `{"exp": {"seconds": 2000000000}}` a valid token in all five languages, because
`0 >= NaN` is false in JavaScript and a guard whose false branch is the permissive one fails open on
every input it cannot parse. Compatibility with a bug is not a property worth preserving in a
verifier.

**What made the decision checkable rather than declarative** is
`conformance/tct_exp_extended.json` — 18 signed tokens, machine-emitted, whose expected verdicts are
computed from the *rule* by `scripts/emit_tct_exp_vectors.py` rather than read out of any
implementation. Go, Python and TypeScript each read it from their own test suite. A vector whose
expectations are recorded from the code it checks cannot fail; it only writes down what the code
already did.

One case in it is worth naming because the first draft got it wrong. `exp: true` coerces to `1` in
both Python and JavaScript, so the token **verified** at any clock below one second — and at a
realistic timestamp it reads as long expired. A vector written with a plausible `now` would have
asserted cross-language agreement that was entirely accidental, and would have stayed green through
the exact bug it was named after. Most type cases pin `now = 0`; the three that do not —
`boolean_false`, `null` and `absent` — pin `now_s: -1` deliberately, because at `now = 0` the
coercing rule refuses them too and the case would assert nothing. Each says so in its own `why`.

Java and Kotlin do **not** yet read the vector. They already implement the rule — that is why it was
adopted — but this workstation has no JDK, so a consumer written for them could not be run before
being committed, and an unverified test is how a vacuous one lands. Tracked as follow-up rather than
shipped blind.

**Status:** DECIDED. Recorded here rather than in `ASSUMPTIONS.md` because it is settled, not
pending: the rule is implemented in five languages and pinned by a vector in three.


## 2026-09-04 — `jcsCanonicalize` refuses non-plain objects by a RULE, not a denylist


**This is a breaking change to a public API.** Stated in those words because the phase's own
acceptance criterion requires them, and because the SDK does not choose its own version — it ships
under whatever number the runtime's history computes, so a consumer who reads only the version has
no way to know. `Map`, `Set`, `Date` and class instances previously canonicalized to `{}` and now
raise; a caller relying on that silent empty digest will break at the call, which is the point.
`Date`, `Map`, `Set`, `RegExp`, typed arrays, boxed primitives and class instances all satisfy
`typeof v === "object"`, so JCS walked them with `Object.keys` and emitted whatever own enumerable
properties they happened to have. For `Date`, `Map`, `Set` and boxed numbers that is nothing, so they
became `{}` — and `{ deadline: new Date(...) }` had the same `tool_input_digest` for every possible
deadline, with `callSig` signing it.

The other half needs stating, because the tidy version of that sentence is false: a `Uint8Array`
canonicalized to `{"0":1,"1":2}`, a boxed string to `{"0":"x"}`, and a class instance to its own
fields. Those did **not** lose their contents. Refusing them is a genuine narrowing of working
behaviour, taken because Python refuses every one of them and the property being bought is that the
two agree on what has a digest — not because those digests were meaningless.

The obvious fix is a denylist — refuse `Date`, `Map`, `Set`, and so on. It was rejected. An
enumeration is correct only until someone passes the exotic type it forgot, and the failure mode it
leaves open is not "an error" but "silently digests an object with none of its contents". This repo
has now found the same defect in three places (`u64le`'s wrap, the surrogate object key, this), and
the shape has never varied: **a rule living in more than one place, with one of the copies
incomplete.** A denylist is that shape by construction.

The rule adopted instead: an object is canonicalizable iff its prototype is a **root** — `null`, or
something whose own prototype is `null`. A plain `{}` and `Object.create(null)` qualify; everything
with a constructor between it and `Object.prototype` does not. It mirrors Python's `isinstance(v,
dict)`, which is a nominal check and has never had this bug.

Testing the chain's **depth** rather than `proto === Object.prototype` is deliberate and
load-bearing. An object from a `vm` context or another frame has its own `Object.prototype`, so an
identity check would refuse a perfectly ordinary data bag; its prototype's prototype is still
`null`. A test pins this specifically, and reverting to the identity check reddens exactly that test.

Two behaviours were left as they are, and both are decisions rather than omissions:

- **`toJSON` is not honoured.** An object carrying one currently raises, because the walk reaches the
  function value. `JSON.stringify` would call it. Honouring it would mean the canonical bytes depend
  on a method the digest cannot see, and Python has no equivalent — so a `toJSON` that changed would
  silently change a signed digest in one language only. Refusing is the cross-language-safe answer.
  Logged UNCONFIRMED in `ASSUMPTIONS.md`, since it rests on no caller relying on it.
- **Symbol keys are still dropped silently.** `Object.keys` skips them, as `JSON.stringify` does, and
  Python cannot express a symbol key at all. This one is genuinely a JSON-standard behaviour rather
  than a hole in the guard, but it is worth writing down that it was looked at and not an oversight.

**Status:** DECIDED.


## 2026-09-04 — `verifyChainHeadAttestation` raises on a caller bug instead of returning `false`


**This is a breaking change to a public API.** Same wording, same reason as the entry above: a
wrong-typed `attested_head` that previously returned a clean `False` now raises, so a caller that
treated `False` as "did not verify" now sees an exception instead. That is the correction — the two
were never the same answer — but it is a break, and it ships under a number that cannot say so.
A verifier that throws is normally a bad verifier: a caller writing `if (!verify(...)) reject()`
crashes where it should have rejected. That is why the blanket `catch { return false }` was there,
and it is the strongest argument against this change.

It loses to a sharper one. **`false` is not a neutral answer here — it is a specific claim**, and the
claim is "this attestation did not verify". A caller who passed a string `attestedLen`, or the hex of
an `attestedHead`, was told the audit chain was bad. An operator handed that goes looking for a
compromise. Python's twin already documented this as "the one outcome worse than the crash", and had
implemented it for five of its six arguments; `signature` was the hole.

**`signature` is also the one place this is a narrowing rather than a repair**, and the first draft of
this entry got it backwards — worth recording, because the error was the easy kind to make. TypeScript
did not answer `false` to a hex-string signature: it answered `true`, correctly, because
`@noble/curves` types the parameter as `Hex = Uint8Array | string` and decodes it. So a JavaScript
caller passing hex had working verification and now gets a `TypeError`. Only Python's `False` there
was a lie.

Refusing it anyway is the deliberate call. The alternative is one language silently coercing a string
the other refuses — the divergence this phase exists to close — and closing it toward the stricter
side is the same choice made for `exp`. It is a real cost, disclosed as one in `COMPATIBILITY.md` §10
under "What this costs you", not counted as a bug fixed.

What makes raising safe is that **a wrong type cannot arrive from an attacker.** Attacker-controlled
bytes decode, through protobuf, into correctly-typed values with hostile *contents*. So this never
converts an attack into a crash; it converts a programming error into a visible programming error.
Everything genuinely untrusted — out-of-range integers, a malformed AID, a wrong-length or forged
signature, a tampered head — still returns `false`, in both languages, measured over 20,000
randomized well-typed inputs against `HEAD` with 0 verdict changes.

The boundary needed one non-obvious call. TypeScript's `uintSlot` refuses a `number` above 2^53
because its *neighbours* are not representable — but `2 ** 60` itself is exact, and Python holds it
as an ordinary integer, digests it, and answers `false`. Hoisting that check out with the type checks
would have made TypeScript throw where Python returns `false`: **closing one divergence by opening
another.** It stays inside the catch, so both reach the same `false`. The split is therefore not
"type checks out, value checks in" but "could this have arrived over the wire?" — a string, a
boolean, a `null` and a fractional number could not; a large integer could.

Error *classes* still differ across the two languages for one input: a fractional `attestedLen`
raises `RangeError` in TypeScript and `TypeError` in Python, because JavaScript has one number type
and "not a whole number" is a fact about the value there. Both refuse, which is the property that
matters. Identical exception classes across two languages is not a promise this SDK makes.

**Status:** DECIDED.

## 2026-09-03 — refusing a `number` above 2^53 in the v2 record digest: a narrowing, not a fix

Three of the four TypeScript changes in this phase close a demonstrated **alias** — two distinct
inputs reaching one digest — and need no justification beyond that. `recordDigestV2` with
`sealedAt: 2n**64n + 5n` produced the same 32 bytes as `sealedAt: 5n`, byte-for-byte, because
`DataView.setBigUint64` applies ToBigUint64 and wraps in silence. A digest that does that is not
doing the one thing a digest is for.

The fourth is different and is recorded here because it would otherwise pass as part of the same
sweep. **A `number` above 2^53 is now refused in the v2 and chain-head-attestation framings**, where
it was previously accepted. There is no collision *within* TypeScript: `2**60` is exactly
representable as a double and hashes deterministically. Nothing was broken for a caller who only
ever used TypeScript.

It is refused anyway, because the value the caller *meant* and the value that gets hashed have
already parted company by the time it reaches the digest. Above 2^53 a JS `number` is the nearest
double, so `2**60 + 1` silently is `2**60`; Python's exact integers and the `verify/` crate's `u64`
carry the value the caller wrote. A digest computed in TypeScript would disagree with the same
record digested anywhere else — the cross-language divergence this whole phase exists to close, in
the one arm where it does not present as a same-language collision. `bigint` is how TypeScript says
an integer it means, and the error message says so.

The rule was already written and already argued, for v3 only, in the function then called `v3Uint`.
Its reasoning is entirely about `DataView` and IEEE doubles, neither of which knows which framing it
is serving, so it always applied to v2 and the attestation preimage too. Renamed to `uintSlot` and
routed `u64le`/`u32le` through it, rather than writing a second copy of the rule: two copies of a
rule about which inputs have a digest is a divergence waiting for someone to fix only one of them,
and a function named `v3Uint` that v2 depends on is a lie a reader has to discover for themselves.

**Rejected: normalising or truncating out-of-range values.** That preserves the alias with extra
steps. The entire point is that two different inputs must not reach one digest; mapping them onto a
canonical representative is that failure, spelled deliberately.

**Rejected: leaving v2 alone because "no in-range value changes by a single byte" covers it.** That
sentence is true and it is about *bytes*. Acceptance and bytes are different things, and a phase
that quietly narrows what it accepts under a heading about what it emits is how a breaking change
ships as a patch. Hence this entry, `COMPATIBILITY.md` §9, and its own acceptance criterion.

**What it costs:** a caller passing `sealedAt` as a `number` above 2^53 gets a `RangeError` where
they previously got a digest. That digest was already wrong — it covered the nearest double, so any
record it sealed disagreed with the runtime's — which makes this a narrowing that reveals a bug
rather than one that creates work. Not reversible in the usual sense: widening back would re-admit
values whose digests we know to be wrong.

**Re-open trigger:** a caller who genuinely needs `number` above 2^53 and cannot use `bigint`.
Nothing in this repo or its known consumers does; the shims are the only callers and they were
written against `bigint`.

### The same argument, applied back to Python, after verification found the asymmetry

The first cut of this phase fixed Python by range comparison alone. A verification round pointed out
that this left `verify_chain_head_attestation(attested_len=True)` digesting as `1` — because `bool`
subclasses `int`, so `0 <= True < 1 << 64` is simply true — while TypeScript's `uintSlot` refused
`true` outright. The phase had **created** a cross-language divergence in the course of closing
three, and the draft of `COMPATIBILITY.md` §9 claimed TypeScript had "changed to match what Python
already did", which was not true of that row.

The same round found a second answer hiding in the same guard: `attested_len=5.0` passed the range
comparison and then hit `struct.pack`, which raised `struct.error`. A verifier that can return
`True`, return `False`, raise `TypeError` **or** raise `struct.error` has a contract no caller can
be written against.

Both closed by sharing `_uint_slot` — the validator `record_digest_v3` has used since it was
written, formerly `_v3_uint` — instead of a bespoke comparison. Recorded rather than done silently,
because it is a real narrowing of a public function: `True` used to reach a verdict (`False`, having
been digested as `1`) and now raises; `5.0` used to raise `struct.error` and now raises `TypeError`.
Nothing in this repo passed either — the only callers are the tests and the public export.

A second verification round then found the same defect one function over: `record_digest_v2` still
digested `sealed_at=True` as `1`. Both languages had agreed on that *before* this phase and would
have disagreed *after* — the phase would have closed three cross-language divergences by opening a
fourth, in the sibling function, with a `COMPATIBILITY.md` row asserting the opposite. Closed the
same way, by sharing the one validator across all three framings rather than writing a third copy.
That is the actual lesson of both rounds: the bug was never the missing check, it was the rule
existing in more places than one.

The asymmetry that remains is deliberate: Python refuses `5.0`, TypeScript accepts `sealedAt: 5.0`.
JavaScript has no separate float type, so `5.0` **is** `5` and there is nothing to refuse. Closing
that would mean inventing a distinction the language does not have.

## 2026-09-03 — the wire-framing latch: a gate may not be watched by a field that goes stale with it

`contract/wire-framing.json` carries `runtime_emits_version`, an adoption latch. While it is false,
a release dispatch that carries **no** `wire_framing_version` is downgraded to a `::warning::` and
the release tags anyway. That is correct only while the runtime genuinely does not emit the field.

seam-runtime#418 landed the field and closed COMPLETED on **2026-08-26**. The latch stayed `false`
until **2026-09-03**. For that week the one gate that *prevents* a 0.7.17 — rather than reporting
one afterwards — could not refuse anything, and every release dispatch in the window carried
`wire_framing_version: 2` while the file said the runtime had not adopted the handshake. The file's
own comment names the required action ("Flip it to true in the PR that confirms the runtime emits
the field"); nothing enforced it, and `scripts/test_release_gate.py` checked step ordering and file
existence only.

### The rejected design, recorded because it is the intuitive one

The first draft of the guard asserted a consistency property *inside* `contract/wire-framing.json`:
if `runtime_emits_version` is `false`, then the issue named in `runtime_adoption_issue` must still
be open. It is hermetic, needs no network, and is worthless. Both fields are hand-maintained and
they went stale **together** — on 2026-08-26 the latch became wrong and the recorded issue state
became wrong in the same instant, and neither was touched for a week. The test would have been green
throughout the exact failure it was named after. It converts "someone remembers to flip the latch"
into "someone remembers to record the closure": the same reliance, moved one field sideways.

This is the repo's own vacuity class — a check whose result is decided by something other than the
property it names — and it is worth recording that it was reached by drafting, not by carelessness.
A review round caught it.

### What was done instead

The check lives in the gate itself, keyed on the dispatch: **a payload that carries
`wire_framing_version` while the latch reads `false` is refused.** The dispatch is proof the runtime
emits the field, so the latch is provably stale at that moment — detected from live data that cannot
itself go stale, at the only point where the truth is available, with nothing to keep updated by
hand. Had it existed, it would have fired on the first release after 2026-08-26.

The latch is now `true`, and `scripts/test_release_gate.py` executes the gate's real script against a
synthetic contract file rather than pinning its text, so every *behavioural* branch is asserted by
running it and reading the exit code — not by text-matching the YAML. The load-bearing assertions were
demonstrated red against the pre-fix workflow before the fix landed.

### Assertions that do read the YAML, and why that is not the same thing

Executing the script proves what the script does. It cannot prove that the workflow still *hands it*
what it needs, because the harness supplies those values itself. Deleting the `wire_framing_version`
input declaration, or the `|| github.event.inputs.wire_framing_version` fallback that reads it, or the
`EVENT: ${{ github.event_name }}` line the trigger-type branches key on, left every behavioural test
green — each is a cell of plumbing outside the executed text, so the gate would have gone back to
refusing every manual release with the whole suite still passing. Four structural assertions now read
those cells out of the parsed workflow — the three above plus the `repository_dispatch` trigger the
stale-latch branch is scoped to — each verified by deleting the cell and watching exactly one
assertion fail. The distinction is deliberate: behaviour is asserted by execution, wiring by
structure, and neither substitutes for the other. Found by this phase's second verification round.

A fourth round found the fifth cell of that shape, and it is the one worth remembering: the gate's
refusal when `contract/wire-framing.json` **cannot be read** rests entirely on `set -e` aborting the
`python3` substitution. Drop the `-e` and `LATCHED` becomes the empty string, which is not `"true"`,
so the gate takes the staged-adoption branch and tags a release having compared nothing at all. That
cell was harmless until this phase: while the latch was false it warned and tagged anyway, so nothing
turned on `-e`. Arming the gate is what made a shell option load-bearing — a reminder that hardening
one path can silently promote an adjacent one into the trusted computing base. Pinned by behaviour
(run the gate with no contract file, assert non-zero) rather than by grepping for `set -e`, since
what matters is that it refuses, not which option makes it.

### The cost of flipping the latch, which the first cut of this phase missed

Arming the gate broke the recovery path. `workflow_dispatch` — the documented *"manual fallback: run
it yourself with an explicit version if the dispatch is ever missed"* — has no `client_payload`, so
the framing version is empty on every manual run. With the latch true and no special case, that lands
on the "a field that stopped being emitted is a REGRESSION" branch: **every manual release refuses,
unconditionally**, and the operator is sent to investigate the runtime when the real fix is a form
field. It fires on the path reached precisely *because* the automatic dispatch already failed, and
`test_release_gate.py`'s own header warns about this shape — "a gate that always refuses looks, from
the outside, like a gate that is working".

Fixed by giving `workflow_dispatch` an optional `wire_framing_version` input and diagnosing that case
separately, before the latch checks, so the message asks for the input instead of blaming the runtime.
The manual path still refuses a genuine mismatch, so it is not an escape hatch around the gate. Caught
by this phase's verification round, not by the author.

### A PR-time assertion that the latch is true was written, then dropped

It asserted `runtime_emits_version is True` in the committed file. That is the design this entry's
own rationale rejects one notch milder — it swaps "someone remembers to flip the latch" for "someone
remembers to revisit this guard" — and the phase spec had already rejected asserting the latch
unconditionally true, because it forecloses the staged-adoption mode the file documents. Dropped
rather than justified. The consequence of not having it is that setting the latch back to false lands
at release time instead of PR time, where it **blocks a release** rather than shipping a bad SDK:
failing closed, in the direction that costs minutes rather than a bad publish.

### Giving `$DISPATCHED` a second source broke the claim the branch rests on

The manual-fallback fix above introduced its own defect, caught by the second verification round.
Once `$DISPATCHED` could also come from a `workflow_dispatch` input, the stale-latch branch fired on
manual runs too — and there its message is a false premise. "The dispatch IS the proof that the
runtime emits the field" is true only when the *runtime* sent it; on a manual run the value came from
a form field an operator typed, which proves nothing. Worse, the refusal instructs them to flip the
latch, so following it during a legitimate staged-adoption window arms the gate on no evidence, and
every automatic dispatch for the rest of that window then hits the REGRESSION branch.

The branch is now scoped to `repository_dispatch`. A manual release during staged adoption falls
through to the ordinary comparison, which is what it should have done.

The lesson is narrow and worth keeping: widening a variable's provenance silently widens every
condition that reads it. The branch's correctness never depended on the value, only on *who sent it*,
and that distinction stopped being encoded the moment a second sender existed.

**Status:** DECIDED. The staged-adoption window is preserved on both trigger paths — the branch keys
on the presence of a *runtime-sent* field, not on a date, so the next framing that lands SDK-side
first still works the way the file documents. One residual, accepted: a manual run's framing version
is an operator assertion, so someone who simply types this SDK's own `supported` value bypasses the
comparison. That is inherent to any manual fallback — the same trust already placed in the
operator-supplied `version` — and the gate's purpose is to stop an *automatic* release from
outrunning the shims, which it does.


## 2026-09-01 — issues #91 and #92: how a bare `:NNN` binds, and what a guard's corpus may not be

Not a `/reconcile` pass — two standing issues closed directly, each of which forced one decision
worth recording because both were argued the wrong way in the issue that raised them.

### A bare `:NNN` binds same-line, and a table row's subject outranks any citation inside it

Issue #91 proposed that a bare line reference means "the file named in the previous full citation".
Measured against the real corpus, that rule is wrong twice, and both failures produce *confident*
wrong answers rather than misses:

- **In a table row the subject wins.** `PROGRESS.md`'s repo-map row for `python/seam_sdk/crypto.py`
  names `python/seam_sdk/admin.py:153` mid-sentence and then continues with four more bare
  references, all of which are crypto.py. Binding them to the nearer citation reports
  `python/seam_sdk/crypto.py:1152` as past-EOF — it is `_opt_bytes`, and the claim is true.
- **Inheritance must not cross a line.** `PROGRESS.md` writes `p1a:103-107` followed by bare
  companions, where `p1a` is a shorthand alias for a sibling-repo spec and not a path at all. A
  paragraph-scoped resolver walks past it and binds those references to whatever file the previous
  line happened to mention.

So: same line only, subject cell first, and an alias with no extension binds nothing. The rule is in
`python/tests/test_compatibility_citations_resolve.py:1306`, and both failure modes are pinned by
mutation tests rather than described in prose.

**The 94 references that bind to nothing are not a backlog.** They are mostly two kinds that must
*not* be checked against HEAD: historical records (this file's own repoint table is a column of the
values one citation held at each PR) and the notation quoted as data. They are held under a ratchet
that may only be lowered, which is the part that actually answers #91 — the complaint was never that
some references are unchecked, it was that nothing knew how many.

**Rejected: forbidding the bare form.** It was the issue's own alternative and it is worse. It would
rewrite ~180 sites, and the repo-map rows it would make unreadable are exactly the ones the
same-line rule already checks for free.

### A guard may not calibrate itself against a corpus it wrote

Issue #92 said the live-suite detector's positive corpus is generated by `_deadopt`, which injects
the very tokens the detector keys on. Measuring it produced a sharper result than the issue claimed:
`_deadopt`'s output contains **zero** `terminate`/`kill` calls, so the detector for "teardown never
waited" — one of the three defects behind #85 — had no real positive at all.

The four pre-#85 fixtures are now vendored from `960cf81` as inert `.txt` data, AST-extracted and
unedited (`python/tests/fixtures/pre-85/test_integration.py.txt:1`). 389 lines, not the ~1000 the
issue priced, because only the imports and the defect-carrying functions are kept.

**A vendored corpus is necessary and not sufficient**, which is the part worth recording. Those
fixtures really did discard their server's output, so they satisfy the discard signal and the
connect signal equally — and the mutation #92 demonstrated (swap `CONNECT_NAMES` for
`DISCARD_NAMES`) still passes against them. What separates the two signals is a live suite that
*captures* output, which is what `python/tests/live_server.py:1` does today. That probe, not the
corpus, is what closes §2.


## 2026-09-01 — `/reconcile` over `plans/consumer-decoders-and-event-surface.md` (7 entries)

All five phases are DONE. Phases 1-2 shipped in #90, Phases 3-4 in #93, Phase 5 in #94. Seven
`ASSUMPTIONS.md` entries were open across this plan and the two before it: **two confirmed** — one on
evidence this cycle produced, one on re-measuring the condition it named — **three reviewed and left
unchanged** with the reasoning recorded, and **two deferred** to triggers that live outside this repo.
Those three numbers are the count of the seven sub-sections below, and they are stated once here so
they cannot disagree with the summary at the bottom, as an earlier draft of both did.

### `seam.event.v1` gets its own manifest file, not a partition of the api one — CONFIRMED

- **Recommender (Opus):** CONFIRM, and note that the decisive reason came back stronger than the
  entry claimed. The argument was mechanical: `manifest_fields`' stripper is a NEGATIVE filter
  ("everything that is not an enum line"), so no delimiter can carve out a third partition. Phase
  5's verification round tested the consequence rather than the argument, and found that
  `manifest_event_fields`' deliberately-absent second `grep -v '#'` makes the event side **strictly
  safer**: a `#`-bearing field line is reported MISSING and exits 8, where the shared api stripper
  would silently drop it. Measured, 90 against 91. A shared file would have inherited that drop.
- **Verdict:** Confirm.
- **Status:** CONFIRMED.

### Testing (not just building) `verify/` at its declared MSRV — CONFIRMED

- **Recommender (Opus):** CONFIRM on re-measurement, not on the original reasoning holding by
  default. `verify/Cargo.toml`'s dev-dependencies are `sha2`, `base64` and `serde_json` — still a
  strict subset of its normal dependencies — so the test profile resolves nothing a consumer does
  not already compile and cannot raise the floor. The declared `rust-version` still derives from
  normal dependencies only, and `verify/tests/msrv.rs` recomputes it from `cargo metadata` on every
  run, so the divergence this entry guards against fails a test rather than waiting to be noticed.
- **Verdict:** Confirm. One job, not two.
- **Status:** CONFIRMED.

### `plans/` stays outside the citation guard; `PROGRESS.md` does not — UNCHANGED

- **Recommender (Opus):** Leave the line where it is. Phase 5's verification round found three stale
  line references inside `PROGRESS.md` that the guard cannot see, which looks at first like evidence
  the guard cuts in the wrong place. It is not: all three were **bare** `:NNN` refs carrying no
  path, and the guard matches backticked `file:line`, so a pathless number is invisible in every
  guarded document — `PROGRESS.md` included. That is a different gap in the same guard, orthogonal
  to the `plans/` boundary, and one of the three had been wrong since the line it named moved.
- **Verdict:** No change to the guard. Closed at the source instead — those refs now name what they
  point at rather than where it sits, which is the form that cannot rot.
- **Status:** UNCONFIRMED (reviewed, unchanged).

### `contract/expected-local-lag.txt` is a window, not a permanent excuse — DEFERRED

- **Recommender (Opus):** Too early to settle — `EXPECTED-FROM` is 2026-08-31 and the re-open
  trigger is 60 days out. Worth recording that this cycle produced the first hard evidence for the
  **social** failure mode the entry names rather than the technical one. The NOTE this file drives
  ended "so this STILL exits 6 below" unconditionally, which is false whenever the event surface
  also disagrees — and it survived a full phase plus four verification rounds precisely because that
  block is the one every local run prints and nobody re-reads. The sentence is now conditional with
  both branches pinned by tests, but the mechanism is the one to watch at day 60.
- **Verdict:** Defer to the trigger. Not a blocker for `/ship`.
- **Status:** UNCONFIRMED (deferred deliberately).

### The enum manifest carries names only, not numeric tags — UNCHANGED

- **Recommender (Opus):** No new evidence either way. The event surface added in Phase 5 carries
  **zero enums** — asserted by `assert_event_surface_preconditions` rather than assumed — so it
  produced no second case to test the name-only rule against. The trigger still sits in
  `seam-runtime`'s `buf breaking` config.
- **Verdict:** No change.
- **Status:** UNCONFIRMED (reviewed, unchanged).

### `PolicyEnforcement` and `CollectiveOutcome` stay off `ts/src/index.ts`'s named export list — UNCHANGED

- **Recommender (Opus):** No change. Phase 4 shipped and merged without either type reaching the
  named export list and without a consumer needing it; the count of decoders of this shape is still
  two, not three. Nothing this cycle tested the assumption, which is the right outcome for one whose
  evidence can only come from a consumer.
- **Verdict:** No change. Widening a public surface later is additive; narrowing it is breaking.
- **Status:** UNCONFIRMED (reviewed, unchanged).

### `policy_enforcement_of`'s presence enumeration is orientation, not contract — DEFERRED

- **Recommender (Opus):** Not answerable from this repo. The enumeration is a claim about runtime
  behaviour and the only evidence that could settle it is seam-runtime#526's matrix, which is why
  the docstring cites the issue rather than a line of code. The docstring already says the list
  describes the runtime as measured rather than a guarantee to branch on, so the cost of being wrong
  stays bounded to trust — which is what the entry records.
- **Verdict:** Defer, open against seam-runtime#526.
- **Status:** UNCONFIRMED (deferred deliberately).

---

**Summary of the seven:** **2 confirmed** · **3 reviewed and unchanged** · **2 deferred** to
triggers outside this repo.

Three further entries are open and are deliberately **not** counted among those seven, because none
of them was settleable in this pass:

- **The Cloudsmith quarantine question** for the 0.7.39-0.7.43 band. The plan's only genuine one-way
  door in the harmful direction — quarantining breaks builds that work today and cannot be undone for
  anyone whose CI ran in the interim — so it stays with the human.
- **Whether the runtime validates caller-supplied canonical bytes**, and **how its JCS renders an
  integer at or above `10**21`.** Both need the runtime's Rust, which this repo's clean-room
  constraint does not read, so neither is answerable here by construction.

No code work is outstanding before the next `/ship`.


## 2026-08-31 — `/reconcile` over `plans/post-adoption-hardening-and-acdp-readiness.md` (3 entries)

All ten phases are DONE and merged (#79, #80, #81, #82, #83, #84). Three `ASSUMPTIONS.md` entries
carry this plan's tag. Two of them were **logged retroactively during this pass** rather than while
the phase ran, which is itself the finding worth recording first.

### `/implement` logged one of the three assumptions it was told to log

- **What happened.** The plan's Open questions named two entries `/implement` should write as
  `UNCONFIRMED` while implementing — the field-manifest spelling rule (Phase 5) and Phase 8's
  grandfathering choice. Neither was written. Only the Phase 10 quarantine entry made it in, and
  only because that phase's own text demanded it.
- **Why it matters more than it looks.** `ASSUMPTIONS.md` is the *input* to this pass. An entry that
  is never written is not reconciled, is not surfaced, and leaves no trace of having been skipped —
  so the reconcile reports complete coverage of a list that was silently short. That is the same
  shape as this plan's other findings: a check that passes because it never saw the thing.
- **Decision.** Both entries are written now and marked as retroactive rather than back-dated. The
  process gap is recorded here rather than quietly repaired, because the next run will have the same
  gap unless someone reads this.

### Field-manifest spelling: names only, `<Message>/<field_name>` — **CONFIRMED**

- Held in practice across the whole phase: both extractors agreed at 223 on local stubs and 228 in
  CI, zero diff in either direction, and the two keyword-named fields that break a `__slots__`
  reading are declared and matched. The lowercasing is forced by protoc's `MYFIELD_FIELD_NUMBER`
  emission, not chosen. The manifest header states what the spelling does *not* check, so the
  coverage limit is declared rather than inferred.
- **Verdict:** Confirm. **Status:** CONFIRMED.

### Phase 8 converts rather than grandfathers — **CONFIRMED on the reason, NOT on the evidence first given**

- **Both halves of the original write-up were wrong, and the final whole-feature verify caught them.**
  The stated reason — "Phase 9 refreshes that same vendored file" — is counterfactual: the refresh
  (`c7331b6`, PR #80) preceded Phase 8 by about two hours, and Phase 9's regeneration commit never
  touched the file. The stated vindication — "the converted citation did not move while the
  `CHANGELOG.md` one drifted" — is vacuous: it did not move because *nothing refreshed the file*, and
  a grandfathered anchor would equally not have moved. Comparing against `CHANGELOG.md` compares a
  different file with a different cause, one this rule explicitly does not reach.
- **What survives is the durable reason**, which needs no named trigger: the copy is refreshed
  whole-file on upstream's cadence, so the next refresh drifts any line anchor into it. That is
  sufficient on its own and was always the real argument.
- **The choice is not yet exercised.** The first upstream refresh after this is its actual test. A
  confirmation should say what it rests on, and this one rests on reasoning rather than on an
  observed event.
- **Verdict:** Confirm the decision; retract the evidence offered for it. **Status:** CONFIRMED.

### The three pre-existing UNCONFIRMED entries this pass was told to look at

- **The plan directed it and the first draft of this pass ignored it** — caught by the final verify,
  which is a second instance of this section's headline finding rather than a separate one.
  `ASSUMPTIONS.md` carries three UNCONFIRMED entries from *earlier* plans, and the plan's Open
  question 7 addressed one of them explicitly.
- **`ASSUMPTIONS.md:177` — testing rather than only building `verify/` at its declared MSRV.**
  Settleable in-repo but unrelated to anything this plan touched, and the plan already decided:
  **not inherited.** Left UNCONFIRMED, owned by whoever next changes `verify/`'s job matrix.
- **`ASSUMPTIONS.md:327`/`:352` — the runtime's caller-derived canonical bytes, and its JCS rendering
  of integers ≥ `10**21`.** Both were filed as questions upstream and neither is answerable from this
  repo. Both remain UNCONFIRMED, correctly: this plan changed nothing either depends on, and closing
  them would mean inventing an answer about another service's behaviour.
- **Decision.** All three stay UNCONFIRMED and stay tagged to their own plans. Recorded here so the
  next pass finds a statement rather than a silence — an entry nobody mentions is indistinguishable
  from an entry nobody read, which is the same defect this section opened with.

### Cloudsmith quarantine for the 0.7.39-0.7.43 band — **DEFERRED, and deliberately not settled here**

- **Why this one does not get settled unilaterally.** Every other entry in this pass is reversible in
  a commit. This one is not symmetric: choosing *not* to quarantine is fully reversible — the
  versions stay installable and quarantine remains available, and `yank.yml` now actually
  authenticates (Phase 10). Choosing *to* quarantine breaks builds that work today, and cannot be
  undone for anyone whose CI ran in the interim.
- **The current state is the safe one**, which is why this defers rather than blocks: the band is
  documented in `COMPATIBILITY.md`, nothing is removed, and no consumer's install changes. Issue #52
  recommended yanking; Phase 10 documented instead and recorded why.
- **What an owner would actually be deciding:** whether a consumer who is *currently fine* on one of
  those five versions should have their next install fail in order to stop a new consumer from
  arriving on them. The no-yank reasoning turns on harm to the working consumer, not on whether the
  act is reversible — so quarantine's reversibility does not answer the objection, it only softens
  the cleanup.
- **Re-open trigger and owner**, which the first draft of this entry omitted — a deferral without
  either is just a decision nobody made. **Trigger:** evidence that a consumer has newly *arrived*
  on one of the five versions (a lockfile pinning one, or a bug report against one) — that is the
  only harm documentation does not already address. **Owner:** the repo maintainer; this is a
  publishing-policy call about other people's builds, not an implementation detail, and it wants a
  human decision rather than an agent's default. **Standing default until then: no quarantine** —
  matching the plan's own Open question 1.
- **Verdict:** Defer, with the reversible option in force. **Status:** UNCONFIRMED — carried, not
  closed. Nothing in this plan depends on it.


## 2026-08-31 — `plans/post-adoption-hardening-and-acdp-readiness.md` Phase 8 (issue #73): citations into vendored files are quoted, never line-anchored

### Citations into vendored files are quoted, never line-anchored

- **Context.** `verify/docs/seam-event.v1.md` is a byte-verbatim copy of seam-runtime's
  `docs/specs/seam-event.v1.md`, refreshed **whole-file** by policy — `scripts/check_vendored_spec.py`
  asserts the copy is upstream's bytes under a header, so a refresh replaces the entire body rather
  than patching it. One `DECISIONS.md` citation pointed into that body at a line number.
- **The failure, five times over — measured, not recalled.** Every upstream insertion above the
  cited sentence shifts it, so the citation went stale on *every* refresh. Walking the history of
  `DECISIONS.md` against the history of the vendored copy gives the whole run:

  | PR | date | cited | needle really at | |
  |---|---|---|---|---|
  | #58 | 2026-08-24 | `:271-272` | 271 | introduced, correct |
  | #63 | 2026-08-25 | `:271-272` | **276** | **merged stale — never repointed** |
  | #66 | 2026-08-25 | `:295-296` | 295 | repoint 1 (silently absorbs #63's drift) |
  | #71 | 2026-08-26 | `:332-333` | 332 | repoint 2 |
  | #72 | 2026-08-27 | `:338-339` | 338 | repoint 3 |
  | #74 | 2026-08-27 | `:381-382` | 381 | repoint 4 |
  | #80 | 2026-08-31 | `:388-389` | 388 | repoint 5 |

  **Six refreshes, five repoints.** The gap is the finding. #63 refreshed the vendored copy, moved
  the sentence five lines, left the citation where it was — and merged, because `DECISIONS.md` did
  not come under the citation test until #67. So a citation sat on `main` pointing at a plausible
  wrong line, indistinguishable from a correct one to any reader. That is not the churn this entry
  set out to describe; it is the failure the churn was a symptom of, and nobody had it until the
  history was walked rather than recalled. **Issue #73 recorded two of these, the test file's own
  comments said "three, in one session", and this entry's first draft said five-one-per-refresh —
  three successive undercounts of the same evidence, in a record whose subject is claims that look
  checked.** The rest is structural, not carelessness: a line number is a claim about a file's
  *layout*, a vendored copy has no stable layout by design, and the rot rate is set by upstream's
  commit cadence, which this repo does not control and cannot slow down.
- **Decision.** No checked document may line-anchor into a vendored path. Enforced mechanically by
  `VENDORED` in `python/tests/test_compatibility_citations_resolve.py:128`, over every document in
  `DOCS`, with a red-first test proving the guard fires on a line anchor and leaves both sanctioned
  alternatives alone (`python/tests/test_compatibility_citations_resolve.py:202`).
- **What to do instead**, in preference order:
  1. **Cite the upstream file** with its `seam-runtime/` prefix. It is the actual source of the
     sentence, and `SIBLING_PREFIXES` already skips it when the sibling repo is not checked out. The
     line number still rots there, but it rots in the repo that owns the file and can see the edit.
  2. **Quote the sentence** and register it in `QUOTED`
     (`python/tests/test_compatibility_citations_resolve.py:411`). The check asserts the needle is
     unique in the target, that the document quotes it verbatim, and that the document still
     attributes it to that path — no line number on either side.
- **Widening `CITATION_SLACK` was considered and rejected.** Slack large enough to absorb a
  whole-file refresh is slack that no longer distinguishes a correct citation from a wrong one, and
  it would weaken every non-vendored anchor to buy tolerance for the one case that should not be
  line-anchored at all. Issue #73 rules it out for the same reason.
- **The one existing anchor was converted, not grandfathered — and the reason first given for it was
  wrong.** The plan permitted either. The justification written here, and repeated in the plan and
  `ASSUMPTIONS.md`, was *"Phase 9's regeneration half refreshes that same vendored file again."* It
  does not. `verify/docs/seam-event.v1.md` was last touched by `c7331b6` (18:26, PR #80 — Phase 9's
  **spec** half), roughly two hours **before** this phase landed at 20:14; Phase 9's regeneration
  commit `27dda87` does not touch it at all. The refresh being guarded against had already happened.

  Recording that rather than quietly restating it, because asserting an unchecked justification is
  the exact defect this entry is about, committed by the entry itself. The decision still stands on
  the durable reason, which needs no specific event: the file is refreshed **whole-file on upstream's
  cadence**, so the *next* refresh drifts any line anchor into it, and a rule that waits for a named
  trigger is a rule that arrives after the drift it was meant to prevent. The quoted
  form is a **trade, not a superset**, and calling it "strictly stronger" would be the same
  comfortable overstatement this entry is otherwise about. Dropped: the line-position claim. Gained:
  the document must quote the sentence verbatim, so a refresh that silently reworded it fails here
  while satisfying a dutifully-repointed anchor — and the anchor never checked the document's own
  text at all, only where it pointed. The trade is worth taking only because the dropped half is
  exactly the half a whole-file refresh makes unkeepable.
- **Scope, and what remains open in #73.** The rule names `verify/docs/seam-event.v1.md`
  file-by-file rather than the `verify/docs/` directory, and the distinction is load-bearing: that
  directory also holds `audit-anchor.md` and `erasure-certificate.v1.md`, which
  `scripts/check_vendored_spec.py` deliberately excludes from its registry because they were
  **authored here** and have no upstream to compare against. A directory prefix would have forbidden
  line-anchoring into two files this repo edits itself — the exact case argued below as one that
  *should* stay line-anchored. The two lists of what-is-vendored are now asserted equal against that
  registry (`python/tests/test_compatibility_citations_resolve.py:173`), on this repo's own stated
  principle that a value stored twice must not be able to disagree with itself. It does **not**
  convert the eight pre-existing `ANCHORED` entries into non-vendored files; those point into files
  this repo edits itself, where a line number is a claim about our own layout and a drifting one is
  a real signal. `ANCHORED` in fact *grew*, to twelve — the four references repaired below were
  added to it, because repointing them without content-checking them would have fixed the instance
  and left the class. The adjacent case is recorded here rather than fixed: `COMPATIBILITY.md`'s "No yank"
  citation into `CHANGELOG.md` drifts because a changelog grows at the top, so *every* new entry
  moves it. Measured across `git rev-list --all`, it has held **twelve distinct values since
  2026-08-23**: `:227-231` → `:277-281` → `:317-321` → `:419-424` → `:466-471` → `:521-526` →
  `:523-528` → `:538-543` → `:540-545` → `:563-568` → `:586-591` → `:610-615`, the last seven of
  them on 08-31 alone. The twelfth was added by Phase 9's own CHANGELOG entry, after this paragraph
  was written — so the paragraph had to be updated by the very drift it describes, which is the
  clearest statement of the problem available. (Two earlier drafts of this paragraph were wrong in two different ways — one omitted
  `:523-528` while still calling the chain five repoints, an enumeration disagreeing with its own
  count; the next said "twelve since 08-24", counting a *different* CHANGELOG citation that a
  last-match grep had swept in. Third time measured properly, by matching the citation rather than
  taking the last one on the line.) Same zero-information churn as the vendored case, with a
  different cause — an append-only file rather than a refreshed one — and the same conversion would
  fix it. It is deliberately out of scope here: `CHANGELOG.md` is ours,
  the fix is a mechanism change to a check that is currently working, and #73 has not decided whether
  the rule should widen from "vendored" to "any file whose line numbers are structurally unstable".

  A second open half, found while writing this entry: **a citation can opt out of being checked by
  being written unusually.** `CITATION` needs a path and a plain `:N`, so `` `:878` `` (bare
  shorthand continuing an earlier path) and
  `` `seam-runtime/docs/specs/seam-event.v1.md:372,379,399` `` (a comma list) match nothing at all.
  They are not skipped like a sibling path — they are never seen. Four such citations existed in
  these two documents; the three bare ones had all rotted, silently, inside a document whose every
  citation is supposedly verified. They are repointed above, but the class remains: the regex should
  arguably *reject* a citation-shaped string it cannot parse rather than ignore it, so that writing
  a reference unusually is a failure rather than an exemption. That is the second question on #73.


## 2026-08-31 — `plans/post-adoption-hardening-and-acdp-readiness.md` Phase 10 (issue #52): the 0.7.39-0.7.43 band is documented, not deleted

### A whole-surface field manifest, not an ACDP-shaped probe

- **Context.** `contract/rpc-manifest.txt` closed "a new verb landed and nobody wired it". It is blind
  one level down. That blindness is not theoretical: `collective_outcome` regenerated in and sat
  unread on `DecisionResponse` and then on `SessionStep`, and the four ACDP D3 receipt slots plus P2
  `retraction` landed on `ContextBinding` with every gate green — CI regenerates from the BSR on every
  run, so the SDK had already *built* against all five and noticed nothing.
- **The narrower option, and why it lost.** An `ACDP=1` flag mirroring the `STREAM=1`/`EVENTS=1`
  pattern (`scripts/check-contract.sh:53`) would have caught these five fields and nothing else. It
  treats ACDP as special when the defect is general — the gate had never watched fields at all — and
  it has to be *remembered* at each change, which is the exact property `rpc-manifest.txt` was
  introduced to remove. A probe you must remember to add is a probe that will be missing on the change
  that matters.
- **Decision.** Mirror the RPC manifest exactly one level down: a committed declaration
  (`contract/field-manifest.txt`), set-compared per language in both directions
  (`scripts/check-contract.sh:845`), exiting 6 with the field named (`scripts/check-contract.sh:1198`). `STREAM`/`EVENTS` stay as
  they are — they gate *event* fields for a different reason (BSR publication lag) and are not what
  this replaces. Scope is `seam.api.v1` only; `seam.event.v1` is already covered by those probes and
  by the vendored-spec gate, and duplicating it would mean two gates failing for different reasons on
  one cause.
- **Two extraction traps, both live in the stubs today rather than hypothetical.**
  1. **Do not read `__slots__`.** `ResumeRequest.raise` and `AdminResumeRequest.raise` are real
     fields, but `raise` is a Python keyword, so the `.pyi` generator emits neither an attribute nor a
     `__slots__` entry — only `RAISE_FIELD_NUMBER`. Measured: `__slots__` gives 221, protobuf-es gives
     223. A `__slots__`-derived manifest is permanently red on two fields the documented escape can
     never clear, and blind to any future field named `class`, `from`, `import`, `lambda`, `return`…
     Reading `*_FIELD_NUMBER` lowercased reconciles both sides at 223 = 223, zero diff.

     The lowercasing has a second edge, found in verification: protoc emits `MYFIELD_FIELD_NUMBER` for
     a `myField` proto field, so the Python side can only ever produce `myfield`. An un-folded TS side
     yields `myField`, and the two diverge permanently — again unclearable by the escape. Both sides
     now fold case. Two spellings cannot coexist in one message, so nothing is lost, and it is a no-op
     for every snake_case field, which today is all 228. Note the two hazards have OPPOSITE fixes:
     `__slots__` would have carried `myField` correctly and drops `raise` entirely.
  2. **Exclude synthetic map entries by *nesting*, never by the name `*Entry`.** Python emits
     `AuthorizeRequest.FeaturesEntry` and `RunDecisionRequest.FeaturesEntry`; protobuf-es emits no type
     for either. Filtering on the name looks equivalent and is not: **`AuditEntry` is a real top-level
     message** with `seq` and `decision_id`, and a name filter drops it from *both* sides — symmetric,
     so the gate stays green while going blind to a real message. That is this manifest's own failure
     mode, reintroduced by the fix for a different one. The exclusion is structural on BOTH sides:
     Python keys on indentation (top-level classes at column 0, their fields at four spaces, a nested
     class's at eight and never collected, `contract/field-manifest.txt:48-50`); TypeScript keys on the
     **dot** in protobuf-es's nested type name. Verification caught that the TS half was missing: the
     top-level pattern cannot match `seam.api.v1.Outer.Inner`, so `cls` silently retained the PREVIOUS
     message and a nested type's fields were attributed to it — not excluded, *misattributed*, which is
     worse, and unclearable by a Python-authoritative escape. It was latent only because protobuf-es
     emits no type for map entries, which is an accident of this contract rather than an exclusion.
     Pinned by `python/tests/test_field_manifest_gate.py:292`.
- **The escape names its authoritative side.** `--write-manifest` writes **both** manifests from
  **Python** (`scripts/check-contract.sh:666`), with TypeScript as the cross-check
  (`scripts/check-contract.sh:638`) — one command to document, not two. If it wrote from a side that cannot see every field, it
  would produce failures the documented escape could never clear, which is exactly what `raise` does
  under a `__slots__` extractor.
- **The refusal deliberately puts the escape second.** It says decide first, then run it
  (`scripts/check-contract.sh:1127`). A failure message that leads with the fix trains the reader to
  run the fix, which turns the gate back into the silent pass it replaced.
- **What it does NOT check: names only, not tags or types.** A field retagged or retyped is
  wire-breaking and invisible here, exactly as the RPC manifest records names and not signatures.
  `buf breaking` covers that; a green gate here is not a wire-compatibility claim.
- **The cost, stated rather than discovered.** Every additive proto field now reddens CI until someone
  decides and runs the escape. That is the same trade already accepted for verbs. Measured churn is
  low — zero fields were added across the last 78 runtime commits before ACDP — and the first thing
  the gate did was refuse five real ones, which is the trade paying out immediately.
- **Both extractors and the manifest reader pin `LC_ALL=C`.** A bare `sort` follows the ambient locale,
  and under `en_US.UTF-8` the documented escape reordered eight lines with zero contract change. The
  gate's verdict was never affected (both sides re-sort at compare time), but a one-command escape
  whose diff is full of phantom moves is not the reviewable diff the plan requires it to be.
- **The five ACDP fields are declared and deliberately NOT interpreted.** The gate refused them (exit
  6, naming all five in both languages); that refusal forced a decision, and the decision is recorded
  in the manifest header itself rather than only here. They are carried — `resolve_context` returns
  `pb.ContextBinding` directly — but not read: this SDK does not compute `context_digest`, and
  `verify/src/verify.rs` does not read these slots. `key_status` is a closed PascalCase vocabulary and
  `resolved_status` an open lowercase one, both byte-identical to the digest preimage, so any SDK-side
  re-spelling silently breaks third-party recomputation. Declaring without interpreting is what stops
  that happening by accident. **Phase 9 settled this rather than reversing it:** the fields are
  carried and never wired, because `verify/` does not compute `context_digest` and a projection
  would only add a second spelling of a wire commitment.
- **Falsifiability.** Both directions are driven red in `python/tests/test_field_manifest_gate.py:158`
  and `python/tests/test_field_manifest_gate.py:183`, against temporary copies so no test can corrupt
  the gitignored stub trees.
- **Status:** ACCEPTED.

### The decision

**Do not yank 0.7.39 through 0.7.43. Document them.** `COMPATIBILITY.md:222` carries the row and
`COMPATIBILITY.md:189-216` the disposition; this entry is the reasoning behind it, and exists
because a decision that is only implied gets re-litigated by the next person to read the issue.

`yank.yml` stays available and has been repaired (below) so that it would work if this is ever
revisited. Nothing was deleted from any registry, and no workflow was dispatched to reach this
conclusion.

### The rule this follows

**Delete when a defect corrupts silently or is a security hazard. Document when it fails loud.**

The distinction is **corruption and security — not diagnosability.** A wheel that writes wrong
bytes, or accepts a signature it should reject, gives nobody anything to notice: the damage is done
before anyone knows to look, and the only remedy is to make the artifact unobtainable. A wheel that
fails, even confusingly, leaves untouched the thing you would have had to undo. Deleting the second
class buys no protection a document does not already provide, and costs the one thing deletion
always costs — it breaks whoever was working.

Diagnosability cannot be the line, and the precedent below is why: 0.7.16-0.7.19 failed with an
actively misleading error, and was documented rather than deleted. It corrupted nothing. That this
band is *also* self-diagnosing makes it an easier call, not a differently reasoned one.

### Issue #52 recommended the opposite, and it deserves the argument, not silence

#52 recommends yanking, on two grounds. Both are answered here rather than passed over.

**"Unlike the 0.7.13-0.7.19 window, 0.7.43 is hours old and unlikely to be in anyone's lock yet, so
the blast radius of yanking is much smaller than it was there. That was the stated reason not to
yank before, and it does not apply here."** The last sentence is aimed squarely at the precedent
this entry leads with, so it goes first: it is **right**. *"A floor already in wide use"* does not
describe this band, and that limb is not relied on — `COMPATIBILITY.md:189-216` scopes it to the
first two bands for exactly this reason. What the precedent bullet below turns on is **defect
severity**, which the objection leaves untouched: the milder defect would be deleted while worse
ones stay installable.

On the blast radius itself: that was true when written and has since inverted. A week on,
the absence of locks no longer means *nobody has it* — it means anyone who installed it resolved
`protobuf` freely, got 7.36.0, and **is working right now**. Deleting turns a working install into
a hard resolution failure at their next `pip install`. The fact that nothing pins the version is
what makes deletion cheap for us and expensive for them.

**"(1) alone leaves a wheel published whose metadata is untrue, which is a different and worse
thing than a wheel that is honestly broken."** This is the stronger point and it is conceded in
part: the metadata *is* untrue. What makes it survivable is that it is **self-detecting**.
protobuf's generated preamble calls `ValidateProtobufRuntimeVersion`, which raises on the first
`import seam_sdk`, naming both versions. The wheel cannot quietly do the wrong thing — the untrue
metadata is caught by the very mechanism the metadata is about, at the earliest possible moment,
before any call reaches a runtime. An honestly-broken wheel and a wheel whose lie fails closed on
first use are closer together than the framing suggests.

**And the action #52 sized no longer exists.** It weighed deleting *one* release, hours old. The
measured band is **five** — 0.7.39 through 0.7.43 — because the lower edge turned out to be
recoverable from CI history (see the divergence note below). Deleting five releases published over
four days is a materially different act from deleting one, and the case for it was never made.

Its third option — re-release with a corrected floor — is already satisfied: **0.7.47 shipped the
fix**. The remedy #52 wanted is available to every consumer today. What remains is only whether to
destroy the bad artifacts, which is the narrower question answered above.

### The evidence, each checked rather than assumed

- **Both edges of the band, with the run ids so a reader can re-check rather than take it on
  trust.** This claim is asserted in several documents and until now named one run id behind one of
  its data points, which is thinner than "proven" implies. The `ci` runs on each tagged commit,
  failing or passing `test_the_declared_floor_is_at_least_the_gencode_in_the_generated_stubs`:

  | tag | commit | `ci` run | result |
  |---|---|---|---|
  | `v0.7.38` | `3b15b4ac1` | `32410597866` | **green** — last good |
  | `v0.7.39` | `8086a9842` | `32557539171` | **red** — first bad, the lower edge |
  | `v0.7.43` | `ff0139a26` | `32682442846` | **red** — last bad, the upper edge |
  | `v0.7.47` | `860db039a` | `32805064452` | **green** — the fix (`f68572f`, PR #51) |

  0.7.40-0.7.42 are red the same way. The lower edge was originally written as *unprovable* — "the
  stubs are gitignored, so per-tag gencode is not recoverable" — which was true of the working tree
  and false of the project: every tagged commit has a CI run, and that test *is* this defect. The
  hedge was deleted rather than softened because the evidence made it false.
- **The precedent that covered worse has since been reversed.** This bullet is amended rather than
  deleted, because the reversal removes its *support* without touching its *conclusion*. As
  originally written it argued: `CHANGELOG.md:3302-3329` records no-yank for 0.7.13-0.7.19, which
  failed *harder* — 0.7.13-0.7.15 were unimportable for everyone, and 0.7.16-0.7.19 failed every
  `authorize()` with an actively misleading "admission ticket is not valid" when the ticket was
  fine — so deleting the milder defect while documenting the worse ones would invert the precedent
  without saying so. On **2026-09-05** that harder-failing band was deleted (#43), so the asymmetry
  it relied on no longer exists and this argument now supports nothing either way. **The
  disposition for 0.7.39-0.7.43 is unchanged**, and now rests solely on the reasons beside it: the
  defect is conditional (it bites only where something caps `protobuf` below 7.36.0), it is
  self-detecting at first import, and a consumer who resolved `protobuf` freely is working today.
  Whether that remains the right call once the harder band is gone is genuinely reopened rather
  than settled — tracked in `ASSUMPTIONS.md`, not decided here.
- **No lockfile in the workspace pins it.** Checked 2026-08-31 across every `uv.lock`,
  `package-lock.json` and requirements/constraints file in the sibling repos: no pin on any version
  in the band. The only `seam-sdk` entry in `seam-adapters/uv.lock` is `0.7.9` via an editable path
  source. The other workspace matches for "0.7.43" are prose in documents and tests, not
  dependencies. (Read alongside the inversion above — this fact cuts toward *not* deleting.)
- **Deletion would destroy a healthy artifact.** The defect is Python-only: v0.7.43's
  `ts/package.json` depends on `@bufbuild/protobuf` at `^2.12.1`, a caret range, and protobuf-es
  has no analogue of Python's gencode/runtime hard gate. But `yank.yml` deletes python **and** npm
  together — the format filter is a fixed allowlist with no input to narrow it. Running it as
  written would break registry lockstep between the two published languages for a defect only one
  of them has.
- **The harm is asymmetric.** A consumer with the band installed and `protobuf` unconstrained is
  unaffected today. Documentation costs them nothing and warns the ones who are affected; deletion
  costs the unaffected ones a broken build and gives the affected ones nothing they do not already
  get from a `VersionError` naming the fix.

### Rejected alternatives

- **A dry-run probe first, to see whether the artifacts are still there.** It would answer a
  question the recommendation does not turn on: present or absent, the reasoning above is
  unchanged. It buys a workflow dispatch and no information.
- **Python-only deletion.** `yank.yml` cannot express it — there is no format input, by design
  (`.github/workflows/yank.yml:74`), and adding one widens what a destructive tool can do. That is
  its own reviewed change, not a side effect of a decision record.
- **Cloudsmith quarantine** — blocks download, retains the artifact, reversible. This is the
  genuinely better middle path *if* blocking installs is ever wanted, and it is the one option
  worth raising rather than settling unilaterally. Not taken now: it has the same cost to a working
  consumer as deletion, without deletion's finality to justify it. Logged in `ASSUMPTIONS.md` as
  the open question.

### Divergence from the phase as planned

The plan asked this entry to record the band as **"at least" 0.7.40-0.7.43**, with the reason the
lower bound is unrecoverable: `_gen/` is gitignored, so no per-tag gencode survives. **That premise
was wrong and the phase before this one corrected it.** The evidence is not in the tree but in CI:
`v0.7.38` is green on the floor-vs-gencode test and `v0.7.39` is the first red, through 0.7.43,
returning to green at 0.7.47. Both edges are proven, the band is five releases rather than four,
and no hedge is recorded because none is warranted.

That correction strengthens the no-yank case in one direction and weakens it in another, which is
worth stating plainly: five artifacts is a larger footprint than four, but it also means #52's
"one hours-old release" framing no longer describes the choice.

### The `yank.yml` token fix, and why a latent bug in a safety tool matters

`yank.yml` resolved its credential as `${CLOUDSMITH_API_KEY:-$CARGO_REGISTRIES_ZER07LABS_TOKEN}`,
without stripping the `"Bearer "` prefix the org Cargo token carries — a strip `.github/workflows/publish.yml:390`
has always done. The effect: Cloudsmith receives `X-Api-Key: Bearer …`, returns 401, and `curl -sf`
under `set -euo pipefail` aborts before any DELETE.

**It fails closed, which is exactly why it is worth fixing.** No wrong deletion was ever possible.
What was not possible either was the tool working at all — including in dry run — unless the
dedicated secret happened to be set. A safety tool that silently does not work is worse than one
known to be broken: the defect is discovered during the incident, by the person who needed it.

The fix resolves both sources with the prefix stripped (`.github/workflows/yank.yml:55-60`), written
as an explicit `if` rather than `publish.yml`'s `&&` one-liner because this step runs under
`set -euo pipefail`, where an AND-list's exit status is a rule most readers do not hold. Fail-closed
is preserved, and precisely: a source that is *only* the prefix strips to empty and is skipped —
refused outright when it is the sole credential (`.github/workflows/yank.yml:62`), and otherwise
falling through to the other source. The inputs this refuses are a **superset** of what it refused
before the fix, so no shape that previously refused can now proceed.

The scoping was **not** touched. Exact version equality, the python+npm format allowlist, and the
exact-name match that keeps the org's Cargo crates unreachable are all unchanged — and are now
pinned by `scripts/test_yank_gate.py`, which executes the credential resolution rather than reading
it and asserts the three filters. It runs in `workflow-guards` (`.github/workflows/ci.yml:713-714`),
needs no credential, and was proved falsifiable three ways: restoring the original one-liner,
widening the format filter, and flipping the dry-run default each turn it red.

## 2026-08-31 — `plans/post-adoption-hardening-and-acdp-readiness.md` Phase 6 (issue #52): the publish path re-derives the floors it ships

### The mechanism, and why a green `ci-green` could never have closed it

`v0.7.43` declared `protobuf>=7.35.1,<8` in metadata while bundling gencode emitted by protoc
7.36.0. protobuf's generated preamble calls `ValidateProtobufRuntimeVersion`, which raises when the
*installed* runtime is older than the gencode — so the wheel's own stated minimum was a version at
which it could not be imported. It shipped anyway — and, correcting this entry's own first
telling, **CI was red when it did**: all three `ci` runs at `ff0139a` failed, on that exact
floor test. Which mechanism this phase closes turns on that, so it is worth being exact.

**There are two separate paths to shipping this defect, and `v0.7.43` took the first.**

*Path one — publish past a red gate.* The floor test was failing and `publish.yml` never consulted
the result. That is what happened, five times over four days: 0.7.39 through 0.7.43 each published
while `ci` was red on it. `ci-green`, added in #51, closes this path.

*Path two — a genuinely green CI, then a skew at publish time.* `ci.yml` runs
`python/tests/test_protobuf_floor.py`, which derives the required floor **from the stubs generated
in that run** and compares it to `python/pyproject.toml:50`. The publish job then regenerates the
stubs from scratch — against buf's *unpinned* remote plugins (`buf.gen.yaml:29`) — and nothing
re-checked the floor against **those** stubs. The two runs measure different artifacts, and only one
of them is the artifact that ships. **No release is known to have taken this path, and until this
phase nothing closed it** — which is why the phase exists.

This is why Phase 6 could not be discharged by strengthening the CI gate, and why `ci-green` is
necessary but **not sufficient**: it answers *did CI pass for this commit?*, which closes path one
completely, while path two lives entirely in the gap between what CI measured and what publish
built — where the honest answer to that question is *yes*. The headroom is currently **zero**: the declared floor and the emitted gencode
are both `7.36.0`, so the very next remote-plugin roll between a CI run and a publish reproduces it.

### Why a floor-pinned install, rather than pinning the buf plugins

Pinning `buf.gen.yaml` to fixed plugin versions is the obvious alternative and it is the wrong
trade. The floor is **derived** precisely because the codegen moves on its own schedule; pinning the
plugins converts a self-correcting derivation into a number someone must remember to bump, and the
failure mode of forgetting is silent — old gencode, indefinitely, with no signal. It also would not
answer the question that matters. Both existing smokes install `protobuf` unconstrained, so they
resolve the *newest* runtime, which by construction satisfies any gencode; neither could have caught
`0.7.43`, and neither could catch its successor.

So the publish job does two things instead. It re-runs the floor guards against the stubs it just
generated (`.github/workflows/publish.yml:359`), and it installs the built wheel into a clean venv
with `protobuf` pinned at the floor the wheel itself declares, then imports the generated module
there (`.github/workflows/publish.yml:433`). The second is the one that asks *is this metadata
true?* — it reproduces exactly the resolution a consumer gets when their dependency closure caps
protobuf at our stated minimum. The floor is parsed out of the wheel's own `pyproject.toml` rather
than hardcoded, and an unparseable pin **refuses to publish** rather than falling back to an
unconstrained install; a silent fallback would restore the blind spot the step exists to remove.

### Accepted trade-off: a failure here can half-publish, and that is the safer half

The floor check runs inside the `python` job, after `python -m build` and before `twine upload`, and
the `npm` job publishes independently. So a wheel that fails the floor check leaves npm published and
PyPI not — a version live in one registry and absent from the other.

The alternative was a shared validation job gating both uploads. It was rejected: the `python` job
already builds, smokes, and uploads the *same* `dist/*.whl` in one step, so extracting validation
would mean rebuilding the wheel in the gate — introducing a validated-vs-published skew of exactly
the kind this phase exists to remove. Between the two failure modes, a half-published version is
recoverable by a patch release and is visible immediately; a wheel whose declared floor is a lie is
neither, and it fails in the consumer's process rather than ours. The half-publish is accepted
deliberately, not overlooked.

### The guards are executed, not read — which caught a defect in this very change

`scripts/test_publish_gate.py` drives both new steps against stub trees rather than asserting on
their text: a stub `pyproject.toml` whose floor trails a stub gencode constant must fail the real
extracted step (`scripts/test_publish_gate.py:330`), and a matching floor must pass it, so the red
case is red for the floor rather than for a broken harness. The same file drives the tag-ancestry
guard against throwaway git repos (`scripts/test_publish_gate.py:510`).

That was not ceremony. The first draft of the ancestry step ran `git fetch --no-tags --depth=0`,
which git rejects outright — *"depth 0 is not a positive number"* — and would have failed every
publish. It survived a read-through and died the first time it was executed, which is the same
argument the `ci-green` tests in that file already make (`.github/workflows/ci.yml:702-703`).

A third defect was subtler and is worth stating as a rule. `test_protobuf_floor.py` **skips** when
the generated tree is absent, and pytest exits **0** when every selected test skips — only *zero
collected* is exit 5. So a `make generate` that succeeded while writing `_gen` somewhere the package
cannot import from would have left the re-derivation step green having measured nothing, which is
the same "green because it never ran" shape the step exists to remove. Writing `_gen` unimportably
is not a hypothetical failure here — it is what this job did when it ran raw `buf generate`. The
step now asserts the file is present before invoking pytest, and a test drives that case red. **The
rule: a guard that delegates to a suite which can skip must assert its own preconditions, because a
skip and a pass are the same exit code.**

### The tag-ancestry assertion, filed under the same phase

`publish.yml` triggers on a tag push, and a tag can be created from any local commit. `ci-green` then
resolves *that commit's* check runs, which a pushed branch happily has. Nothing asserted the tagged
commit was ever on `main`. `version-check` now refuses a tag whose commit is not an ancestor of
`origin/main` (`.github/workflows/publish.yml:176`), and its checkout takes full history because
`merge-base --is-ancestor` cannot answer in a depth-1 clone.

## 2026-08-25 — `plans/authorize-single-canonicalization.md` (issue #60): one derivation, and the integer rule that is not a magnitude test

### Widen the integer arm rather than narrow the float arm

The two arms disagreed about one number: `1e16` was accepted, `10**16` refused. Narrowing the float
arm would have made the Python SDK refuse `{"t": 1e16}` — a legal RFC 8785 value TypeScript accepts
and the runtime-owned vector's own `1e21` case shows the runtime handles — turning working calls into
failures. Wrong direction. The int arm was the one describing reality incorrectly.

### The predicate is "does JCS render this integer as itself", not "is it exactly representable"

This is the decision worth recording, because the obvious alternative is wrong in the expensive
direction and the first draft of this work shipped it.

`int(float(v)) == v` — exact representability — reads as equivalent and is not. `2**60` is exactly
representable, but ES6 `Number::toString` prints the **shortest round-tripping** digits, so JCS
renders it `1152921504606847000`, not `1152921504606846976`. Under that predicate the SDK would have
accepted `2**60` and signed a digest over a number the caller never supplied — silent corruption, in
a value `call_sig` signs, in the direction nothing downstream can detect.

The two predicates diverge from about `2**55`, not at the `10**21` decimal-to-exponential boundary
intuition suggests, and they **agree on every power of ten**. That last fact is why this nearly
shipped: the verification behind the first draft sampled powers of ten and boundary values, which is
exactly the sample on which the wrong rule looks right. A randomized corpus separates them
immediately — the wrong predicate breaks 1,996 of the committed corpus's 2,000 round trips. The test that proves the
property is therefore randomized on purpose (`python/tests/test_jcs_roundtrip_stability.py:120`), and
a companion test asserts the tidy corpus would *not* have caught it.

The chosen rule also carries its own safety argument for an irreversible widening: every byte string
the integer path can emit is one the float arm could already emit, so no new wire shape exists for a
conformant runtime to disagree with. The `10**21` cap falls out for free — a plain decimal form can
never match an exponential rendering — rather than being a separate rule anyone has to maintain.

### The `int.__repr__` hardening is the int arm only, and the other arms stay spoofable

Rendering the integer through unbound `int.__repr__` closes one real hole: on Python 3.10, this
package's floor, `str(SomeIntEnum.MEMBER)` is `"Color.RED"`, so the previous `str(v)` put invalid
JSON inside a signed digest. It must be `__repr__` and not `__str__` — `int` defines no `__str__`, so
the unbound `int.__str__` falls through to `object.__str__` and re-enters the subclass's `__repr__`,
which is strictly worse than the bug.

**It does not generalise, and saying so is the point of this entry.** JCS reads every value through
overridable methods, and the other arms are still spoofable by a subclass that *lies* rather than
raises: a `float` subclass overriding `__abs__` (`python/seam_sdk/crypto.py:503` renders
`repr(abs(v))`), a `str` subclass overriding `__iter__` (`python/seam_sdk/crypto.py:475`), a `dict`
subclass overriding `__iter__` to drop keys. `CanonicalizationError` covers subclasses that raise;
nothing covers ones that lie.

That is judged acceptable rather than overlooked. It is a caller attacking its own input, under its
own signature — the same trust model `canonical=` operates in, and the caller could simply pass
different values instead. The int arm was hardened because a *non-malicious, stdlib* type hits it by
accident; no stdlib type lies in the other arms. If that stops being true, the fix is the same shape
and belongs here.

### The SDK does not validate `canonical=`, and that is the design

Re-canonicalizing the caller's bytes to check them would reinstate the second derivation the
parameter exists to remove. Only what is checkable *without* re-deriving is checked — `bytes`,
non-empty (`python/seam_sdk/_authorize.py:147`). `bytearray` and `memoryview` are refused with the
rest: a mutable buffer could change between the digest being taken and the bytes being assembled onto
the request, which is the same two-derivations-disagree bug in a place nobody would look for it.

What this permits is bounded. A caller can only misrepresent its own input, which it already
controls, under its own signature, and the digest stays self-consistent — so the runtime sees nothing
different. Two consequences are real and are recorded in `COMPATIBILITY.md` rather than waved off:
with `digest_only` a signature can be bound to a digest of bytes never revealed, and non-canonical
bytes in an advisory audit row break third-party re-derivation. Whether the runtime validates
canonicality at all is filed upstream; it cannot be answered from this repo under the clean-room
constraint.

### `CanonicalizationError` lives in `errors.py` and is raised from `_authorize.py`, because it cannot be both

Ask 3 of #60 wanted canonicalization failures typed as `SeamError`. The obvious implementation —
raise it from `jcs_canonicalize` — is unavailable, and the reason is a genuine collision between two
existing cross-repo contracts rather than an oversight:

- the whole `SeamError` tree must be defined in `errors.py`, because `seam-adapters` loads that one
  file standalone and diffs its hierarchy against classification rosters
  (`python/tests/test_errors_is_import_light.py:513`);
- `crypto.py` may import `cryptography` and nothing else, with no relative imports, because
  seam-runtime's `sdk-digest-parity` gate loads *that* one file standalone
  (`python/tests/test_errors_is_import_light.py:86`). `errors.py` imports `grpc`.

So `crypto.py` cannot import the taxonomy. This is the same tension that already made
`RecordDigestStripError` a bare `ValueError` living in `crypto.py`; repeating that trick here would
have defeated the purpose, since a non-`SeamError` is invisible to the adapters roster and lands in
the transport bucket exactly as the builtins did. The typed error is therefore raised at the
`_authorize.py` boundary, through a new public `canonicalize_tool_input()`, and the residual — direct
`jcs_canonicalize` callers still get builtins — is stated in `COMPATIBILITY.md` and on seam-sdk#54,
where the import-light contract is owned.

The wrap catches `Exception`, not `BaseException`, and that breadth is the point rather than
defensiveness: the motivating failure, `RuntimeError: dictionary changed size during iteration`, is
raised by CPython's dict iterator, and a `str`/`int` subclass can raise anything from the dunders JCS
reads it through. It also means a genuine SDK bug — an `AttributeError` in our own code — now
surfaces as an input error; `__cause__` is what keeps that diagnosable, and is asserted.


## 2026-08-25 — `plans/record-digest-v3.md` (Phases 6a/6b/8): a tag-10 strip stays `False`; only tags 11/12 raise

**Confirmed.** `verify_streamed_record_digest` / `verifyStreamedRecordDigest` return `False` for a
`DECISION_SEALED` (v2 or v3) missing its `ciphertext_digest`, and raise the typed
`RecordDigestStripError` only for a v3 record missing `context_digest` (11) or `participation_digest`
(12).

**Why this is the right reading, not a convenience.** The spec's per-tag table (`seam-event.v1.md`
§"Presence on the wire") marks a tag-10 strip **refuse** and cites §Ordering & integrity Verification
(c) — which is written for the chain verifier, where REFUSE means the record *fails*. A helper whose
whole answer is "does this verify?" expresses a failure as `False`. The requirement that a refusal be
"reported distinctly from a digest mismatch" is attached in the spec to tags 11/12 and to nothing
else, and that distinctness is what the exception exists to carry.

**What was weighed against it.** Raising on a tag-10 strip too, for a richer diagnostic. Rejected: it
would change shipped v2 behaviour — which the standing "`record_digest_v2` must stay byte-identical
forever" constraint covers behaviourally as well as byte-wise — and would invent a distinction the
contract does not ask for. Inventing distinctions in a verifier is how two implementations stop
agreeing.

**Corroborated after the fact, in two ways this cycle.** Phase 8's gate walked the spec independently
and reached the same reading. And Phase 8's cross-language table now shows Rust, Python and TypeScript
returning the same verdict on identical spliced bytes for all six absence cases — so the choice is not
merely defensible, it is the one all three implementations actually make.

**Known consequence, accepted.** A v3 record stripped of tags 10 *and* 11/12 reports `False` rather
than the strip raise: an adversary who strips both gets the quieter diagnostic. The record fails
either way, so nothing verifies that should not; the cost is diagnostic richness, not integrity. It is
documented in both helpers' source rather than left to be rediscovered. Reversible in one line.

## 2026-08-24 — reconcile `plans/record-digest-v3.md`'s ASSUMPTIONS.md (4 entries)

Issue #56, Phases 3–4.5. The owner delegated the call on all four to a Fable reviewer rather than
taking it personally; it verified each against the code, the spec and the tests rather than against
the entries' own reasoning, which matters here because every entry was written by the person who
made the choice and is therefore an argument for itself. **All four CONFIRMED; none blocked the
merge.** One entry's stated reasoning was corrected in the process — recorded below as corrected,
not as written.

### v3 validates every input; v2 deliberately still does not
- **Reviewer (Fable):** CONFIRM, with the reasoning corrected. The alias argument is empirically
  true **in TypeScript** — verified by execution, not by reading: a 32-character string frames
  byte-identically to 32 zero bytes (`Uint8Array.set` coerces each char ToNumber→NaN→0), and
  `setBigUint64(2**64+5)` writes the same eight bytes as `5`. **In Python those same two inputs
  raise rather than alias**, so the entry's unscoped "three of these coercions produce an alias" was
  over-generalized. Python's validation still earns its place by a different route: v2 accepts a
  `memoryview(array("I", [0]*32))` and produces a digest whose length prefix claims 32 while 128
  bytes are hashed — the exact injectivity break framing exists to prevent — and v3 refuses it
  (`python/seam_sdk/crypto.py:677-714`).
- **Correction to the entry's blast-radius claim:** "every such digest was wrong, so no correct
  caller breaks" is too strong. A proto3-JSON int64-as-string (`sealedAt: "123"`) coerced
  *correctly* through `BigInt` under the old TS behavior and is now refused. The refusal is loud, at
  the first record, and names the fix (`ts/src/bytes.ts:58-62`) — and accepting strings reopens
  `BigInt("")→0n` and `BigInt([5])→5n`. The choice stands; the justification does not extend to
  "nothing that used to work stops working."
  *(Citation corrected 2026-09-03. It named lines 509-522, which then held `v3Text` — the string slot
  validator — for a claim about a coerced integer. Wrong function even when written, and Phase 2's
  insertions then moved it onto an unrelated error message. It now names `uintSlot`, which is also
  where the fix genuinely lives for v2 as of that phase, since `u64le`/`u32le` route through it.)*
- **v2 freeze held:** `git diff main...HEAD` shows zero removed lines in `crypto.py` and a purely
  additive `vectors.json`.
- **Verdict:** Confirm. **Status:** CONFIRMED.

### The v1 skip is a downgrade hole, closed structurally rather than documented
- **Superseded by the protocol pass (seam-sdk#265, `verify/DECISIONS.md` D-038).** The runtime's
  P7 retired record digests v1-v3 with no dual-verify, so there is no v1 skip left to guard: every
  `schema_version` other than 4 is cannot-verify. A genuine v1 record is now refused as retired, not
  link-verified (`verify/tests/authenticity.rs:252`, `a_v1_record_is_refused_as_retired_not_link_verified`).
  A relabel-to-v1-v3 lands on the same refusal with its columns present or absent; that case is
  `verify/tests/authenticity.rs:810`, `every_retired_schema_version_is_refused_never_skipped`.
  With one formula there is nothing to
  downgrade into, which is the structural close this entry argued for, taken to its end. The record
  below is kept as history; the tests it named were deleted with v1-v3, so its references are no
  longer line-anchored.
- **Reviewer (Fable), historical:** CONFIRM. Every load-bearing claim resolved at the time. The guard
  keyed on the four columns and never on the version alone; a genuine v1 record fell through to
  `continue` and was tested twice (`a_v1_record_is_link_verified_but_not_recomputed` and
  `a_genuine_v1_record_is_still_skipped_not_refused`). A per-column parametrization exercised each
  column with the other three removed, and the comment above it recorded the decoy that forced it:
  "a decoy that guarded only on tag 10 passed an earlier version of this test, leaving the three v3
  columns unchecked with a green suite."

  **Correction, found while writing the entry above.** Three of those references were written as
  bare `:N` shorthand — `` `:878` ``, `` `:843-875` ``, `` `:841` `` — continuing the full path in
  the same sentence. `CITATION` requires a path, so a bare `:N` matches nothing: those three were
  never resolved and never content-checked, in a document every citation of which is supposedly
  verified. All three had rotted, by 5 to 66 lines. `:878` was cited for skipped-not-recomputed and
  sat inside a different test entirely; `:843-875` was cited as the per-column parametrization and
  is a comment block plus record construction. The substance was right and every pointer was wrong,
  which is this entry's own subject arriving by a third route — not a stale anchor, not an unstable
  file, but a citation *format* the checker silently declines to see. Repointed above with full
  paths so they are checkable at all, and added to `ANCHORED` so the content is checked and not
  merely the range — repointing alone would have repaired the instance and left the class. The class
  itself is recorded on #73.

  The spec sentence the decision rested on ("is absent (no wire bytes) only on `schema_version = 1`
  payloads") left the vendored spec with the protocol pass. What replaces it is quoted verbatim from
  `verify/docs/seam-event.v1.md`: "Every payload **must** carry `ciphertext_digest`". That
  quote is checked by content rather than by line number — see *Citations into vendored files are
  quoted, never line-anchored* in this file for why this one carries no `:N`.
- **Verdict:** Confirm. **Status:** CONFIRMED.

### `frame`'s `len() as u32` truncates above 4 GiB, in Rust only
- **Reviewer (Fable):** CONFIRM, and the three-way divergence (Python raises, TS wraps, Rust
  truncates) is moot because all three are **fail-closed**: a truncated prefix still appends the full
  bytes, so the preimage cannot equal the runtime's, the recompute mismatches, and the record FAILS.
  A false *pass* would need a SHA-256 second preimage. Reaching it at all needs a multi-gigabyte
  single field parsed out of one JSONL line, and a JS string cannot hold 2^32 characters.
- **Why not fix it here:** an asymmetric length guard inside v3's `frame` breaks the "v3 framing is
  v2's framing plus three slots" transcription property for zero security gain. A guard in **both**
  versions, as its own change, remains the right shape if anyone wants it — and does not need this
  entry held open to exist.
- **Verdict:** Confirm. **Status:** CONFIRMED.

### The v3 conformance cases live in a second file, not in `conformance/vectors.json`
- **Reviewer (Fable):** CONFIRM **now**, not pending seam-runtime's answer — overriding the
  suggestion that this wait on them. The factual core is verifiable today and independent of the
  outcome: `sdk-digest-parity.sh` byte-diffs the *entire* file against a fresh runtime emit, so
  SDK-authored cases in it redden runtime CI as fake drift, exactly as assumed. The extended file is
  loaded by all three suites (`python/tests/test_conformance.py:240`,
  `ts/tests/conformance.test.ts:256`, `verify/tests/conformance.rs:73`).
- **The deciding argument:** all three of seam-runtime#433's options leave the current arrangement
  correct — adopt means copy-and-delete at the same rendering, decline means the file stays. Nothing
  waits on their call, and deferring would leave `ASSUMPTIONS.md` shadowing a GitHub issue that
  already tracks the follow-up.
- **Verdict:** Confirm. **Status:** CONFIRMED. #433 owns the remainder.


## 2026-08-24 — `plans/archive/close-out-w1-w7-loose-ends.md` Phase 3: framework co-installability is a probe, not a table of versions

### Scope: the frameworks are the ones `seam-adapters` ships a shim for

Four, and no more: `crewai`, `langchain` (+`langgraph`), `strands-agents`, `claude-agent-sdk`
(`seam-adapters/crewai/pyproject.toml:13`, `seam-adapters/langchain/pyproject.toml:18`, `seam-adapters/strands/pyproject.toml:11`,
`seam-adapters/claude_agent/pyproject.toml:11`). `seam-aegis` adds nothing — it reaches frameworks only through
`seam-langchain`. A framework with no shim is out of scope; adding a shim is what adds a row.

### The mechanism, generalised past CrewAI

Issue [#48](https://github.com/zer07labs/seam-sdk/issues/48) is about CrewAI, but CrewAI is an
*instance*, not the rule. Our `protobuf` floor is **derived** from unpinned buf remote plugins, so it
moves on its own; protobuf then refuses a runtime older than the gencode. Any framework whose closure
caps `protobuf` below our floor is un-co-installable — in practice, **one that exact-pins or
`~=`-pins `opentelemetry-exporter-otlp-proto-http` below the release where `opentelemetry-proto`
lifted its own `protobuf<7` cap.**

The generalisation is worth stating because it is *not* "OpenTelemetry is incompatible": OTel lifted
the cap. `strands-agents` depends on the exporter by **range** and rides over the change; `crewai`
pins with `~=` and cannot. Same ecosystem, opposite outcome, and the difference is the pin style.

### The record is a probe, because a table of versions is stale on arrival

`COMPATIBILITY.md` §4a carries the table; `scripts/probe_framework_coinstall.py` **reads that table
as its input** and resolves each row against live PyPI, so doc and check cannot disagree. Run via
`make probe-frameworks`, weekly in `.github/workflows/framework-coinstall.yml`, and on any PR
touching the floors, the table, the probe or `buf.gen.yaml`.

It fails in both directions, and the second is the one that matters: **a row flipping to
`compatible` means the upstream fix landed**, and nothing else in this org watches for that —
`seam-adapters`' resolution-probe installs its shims *without* the `[sdk]` extra, so it stays green
either way.

**Two implementation facts, both learned by getting them wrong first:**
1. **Resolve with the shim's declared constraint, never the bare name.** Bare `crewai` resolves fine
   — by backtracking to **1.6.1**, a release predating the conflict — and reports a false
   `compatible`. With `crewai>=1.15.3,<2` the same resolver proved it unsatisfiable *at the time of
   writing*; as of `crewai` 1.15.21 (2026-09-09) both spellings resolve, for different reasons, and
   only the constrained one would have caught the years the answer differed. The lesson outlives the
   example: a probe that confidently reports the wrong answer is worse than no probe.
2. **Exit codes cannot classify the outcome.** uv exits non-zero for an unsatisfiable graph, a
   missing package *and* a disabled network, and all three say "unsatisfiable". The probe classifies
   on the message and treats anything it cannot positively identify as **infrastructure (exit 2)**,
   never as a verdict.

*Rejected:* generating the table into the doc. The generator needs a staleness guard, the guard needs
the network to know what stale means, and that forces either network in the default suite or a
skip-when-offline path — both of which this repo rejects elsewhere. Doc-as-input gets the
no-disagreement property without either.

*Rejected:* a pytest in the default suite. Same skip-when-offline objection. The suite stays offline
and honest; the probe is a script with its own workflow.

### Widening our own protobuf floor: considered and rejected

It is not a metadata edit. The floor is derived, so widening means **pinning `buf.gen.yaml`'s remote
plugins** to emit older gencode — and protobuf's same-major rule (enforced by
`python/tests/test_protobuf_floor.py`) means the result is `>=6.x,<7`, not a wide `>=6,<8`.

- It **relocates** the incompatibility rather than removing it: `<7` co-installs with CrewAI and
  conflicts with everything on the current line.
- It freezes the codegen pipeline on the release source of record, indefinitely, with no owner for
  the "when do we unpin" decision.
- It does not fix the root cause — CrewAI's pin breaks it against *any* protobuf-7 neighbour.
- The 6.x line stops receiving fixes, and a `<7` cap forbids consumers from taking them.

The strongest counter — that a derived floor exports churn to consumers — is real and is stated
plainly in `COMPATIBILITY.md` §4. But the remedy for exported churn is the loud derived-floor
machinery that already exists, not a pin that converts churn into stagnation. **One upstream PR
against CrewAI's exporter pin is cheaper than a permanent pipeline pin**, and the probe is what
notices when it lands.

**Status:** RECORDED. Re-answer if a second framework becomes incompatible, or if the pin-style
generalisation above stops explaining the cases.

### 2026-09-10 update — the row flipped, and the probe is how anyone found out

`crewai` **1.15.21**, released 2026-09-09, widened `opentelemetry-exporter-otlp-proto-http` from
`~=1.42.0` to `<2,>=1.42`. It therefore takes OTel's `protobuf<7` lift, and `crewai>=1.15.3,<2`
now resolves against this SDK's floors. `COMPATIBILITY.md` §4a's row reads `compatible`.

Two things about how that arrived are worth keeping, because both were reasoned about above:

* **The mechanism held exactly as designed.** This entry says a row flipping to `compatible` means
  the upstream fix landed "and nothing else in this org watches for that" — `seam-adapters`'
  resolution probe installs its shims without the `[sdk]` extra, so it stays green either way. That
  is what happened. The flip was caught 2026-09-10 by `framework-coinstall.yml` firing on a PR that
  touched the probe script; the last **scheduled** run (2026-09-07) was green, and the next was not
  due until Monday 2026-09-14. Nothing else in the org would have said a word.
* **The specific prediction was wrong.** Both this entry and the table's own Tracking cell named
  `crewAIInc/crewAI#7103` as what would end the row — "one upstream PR against CrewAI's exporter pin
  is cheaper than a permanent pipeline pin". **That PR is still open.** The pin widened through some
  other change. The decision was right and the forecast inside it was not, which is the argument for
  a probe that measures the state rather than a watcher subscribed to the event — the same
  state-versus-event distinction seam-sdk#100 turns on.

The rejection of widening our own protobuf floor stands and is now moot for this framework.

**Status:** RESOLVED for `crewai` (2026-09-10). The generalisation and the probe remain in force for
the other three rows and for whatever framework is next.

## 2026-08-23 — `plans/archive/sdk-exec-w1-w7.md` Phase 8 (W7): the digest dual-verify obligation

Written **before** v3 exists, because the failure this prevents is unrecoverable and the moment to
agree the rule is not the moment someone is mid-migration.

### W7.1 is DONE UPSTREAM — do not re-file it

The source plan's headline W7 defect was `compute_record_digest`'s catch-all: `1 => v1, _ => v2`,
meaning a record stamped `schema_version == 3` would be **silently hashed with the v2 framing**.

`seam-runtime` `d7f27c7` (#408, 2026-08-23) already fixed it. `seam-runtime/crates/seam-store/src/lib.rs:357-380`
now reads `1 => …`, `2 => …`, `_ => None`, with the comment *"No catch-all. An unknown stamp is
refused so it can never verify green under the wrong formula"*, and `recompute_sealed_digest` is
symmetric. **Verified directly, not taken from the plan.** Filing it would be filing a fixed bug.

### The rule, for when v3 lands

1. **Every verifier verifies v1, v2 and v3 simultaneously, selected by the record's own
   `schema_version`.** Never "latest wins", never a global flag. The version is in-band precisely so
   it can be dispatched per record.
2. **v2 code is never deleted.** A record sealed under v2 must verify in 2126. Removing a live path
   is the one irreversible mistake available here. The same applies to `compute_record_digest_v1`,
   which looks like dead code and is the only way a `schema_version == 1` record verifies.
3. **Both implementations move together** — `seam-sdk/verify/src/verify.rs` and
   `seam-runtime/crates/seam-verify` — and the differential harness must be extended to drive
   **mixed-version streams**, not just a homogeneous one. A harness that only ever sees one version
   cannot catch a dispatch bug.
4. **A KAT per version, generated from the Rust**, and the v2 vector stays forever.
5. **A mixed-version chain test** — one stream containing v1, v2 and v3 records verifying end to
   end — is the acceptance test for the whole item. A version bump that cannot produce a passing
   mixed stream is not ready.

### Two mechanics the source plan could not have known

- **Item 4 is already enforced from the runtime side.** `seam-runtime`'s `sdk-digest-parity`
  discovers vector blocks by **`record_digest_v*` prefix** (`seam-runtime/scripts/sdk-digest-parity.sh:90`), so
  the day a `record_digest_v3` block exists the gate covers it automatically rather than silently
  continuing to check only v2. Point at that rather than restating it.
- **The gate resolves the Python function by EXACT NAME** (`getattr(crypto, name)`), so
  `python/seam_sdk/crypto.py` must expose `record_digest_v3` under precisely that name. TypeScript
  (`recordDigestV2`, camelCase) and Rust (`verify/src/verify.rs`'s private `record_digest_v2`) are
  **not** checked by it — their parity rests only on this repo's own suites. **That asymmetry is
  where drift would hide**, and it is the reason item 3 says both implementations move together
  rather than trusting the cross-repo gate to notice.

### The commitment digest carries the same obligation and worse fan-out (W7.3)

`seam-commitment-digest:v1` is at v1 with no v2 planned, and is mirrored byte-for-byte in **all five**
SDK shims. Any change to what it binds costs **six coordinated edits** (five shims + the runtime), a
bumped domain label, and a permanent dual-verify obligation.

**When the need is additive, add a SEPARATE digest — do not extend v1's field tuple.** A second
digest costs one new thing; extending the tuple costs every past artifact a migration.

**Superseded in the runtime 0.44.0 contract train (seam-runtime#1255, #802/#804; seam-sdk#227).** The
tuple was extended anyway, as `seam-commitment-digest:v2` (adds `committer` and the 32-byte
`seam-explanation-digest:v1` of the sealed explanation), and the advice above was followed in its own
way: the explanation is its own separate digest, bound as one field. The "permanent dual-verify
obligation" did not apply: under the owner's pre-GA no-backward-compatibility policy deployments are
recreated, so no v1 record survives to be verified, and **v1 is deleted from all five shims, not
dual-verified**. The six coordinated edits were made together, against the runtime's reference vector.

`verify/` was **not** a sixth mirror when this was recorded. *Superseded since seam-sdk#225:*
`verify/` implements `seam-commitment-digest:v2` in `verify/src/commitment.rs`, as step 4 of `bundle`,
and `python/tests/test_framing_rationale_is_documented.py` now asserts that it does.

**Status:** RECORDED. Java and Kotlin gained the length-prefix rationale they lacked (Go, Python and
TypeScript already had it), and a grep-guard keeps all five honest.

## 2026-08-23 — `plans/archive/sdk-exec-w1-w7.md` Phase 6 (W1): publishing `verify/` — to Cloudsmith, not crates.io

Three decisions, taken together because publishing is irreversible and they interact.

### `verify/` ships as a LIBRARY as well as a binary

- **The question.** `verify/` was bin-only — `[[bin]]` and no `src/lib.rs`. A published bin-only
  crate is installable but **not embeddable**: an auditor who wants
  verification inside their own pipeline must shell out and parse `--json`.
- **Verdict: lib + bin.** `src/lib.rs` holds the logic; `main.rs` is a shell over it, so the CLI and
  an embedding caller run **exactly the same code** and there is no second implementation to drift.
  A parse step between the answer and the decision is somewhere a wrong answer can be introduced,
  and embeddability is most of the reason to publish at all.
- **Accepted cost:** a public Rust API surface with its own semver obligations.
- **Consequence taken while doing it:** the CLI's certificate shape-sniffing moved into
  `Cert::parse_document`. While it was inline in the binary, an embedder had to reimplement it to
  accept the same files the CLI accepts — a second implementation of exactly the kind this crate
  exists to avoid.
- **Status:** DONE. A doctest verifies the shipped fixture **through the library API** (not the
  CLI), and asserts a wrong issuer fails closed.

### `verify/` keeps its own version, independent of the SDK's

- **The question.** `verify/` is `0.1.0` while the SDK is `0.7.42`. Publishing locks that in.
- **Verdict: deliberate — keep it independent.** `verify/` is its own cargo workspace with zero Seam
  dependencies, and an independent version lets it express **real semver**, which this SDK
  explicitly **cannot**: *"this SDK cannot express its own semver. A breaking change here ships under
  whatever number the runtime's history computes, which may be a patch"* (`CHANGELOG.md:9-12`).
  Binding the verifier to that would inherit a defect for the sake of a slogan.
- **Status:** CONFIRMED.

### The MSRV is derived, and the first number written down was wrong

- `rust-version` was **absent**, which a registry accepts silently — a published crate without one
  gives a consumer no signal and they find out from a compile error.
- It was first written as **1.74**, from recalling `ed25519-dalek`'s floor. **That was wrong.** The
  resolved graph requires **1.85** (`prost` 0.14.4, `base64ct` 1.8.3, `zeroize` 1.9.0). A floor that
  is too low is worse than none: absent is honestly silent, a wrong number reads as a checked
  promise.
- **Verdict:** declare 1.85, and **derive rather than pin it** — `verify/tests/msrv.rs` reads
  `cargo metadata` and fails when a dependency outruns the declared floor, the same discipline
  `python/tests/test_protobuf_floor.py` applies to the protobuf floor and for the same reason
  (third-party crates raise their MSRVs on their own schedule, with nobody editing this manifest).
- **Status:** DONE, and the guard was driven red (declaring 1.74 fails, naming `base64ct`).

### It goes to Cloudsmith, not crates.io — and that changes what publishing buys

**Decision (owner directive, 2026-08-23): binaries and packages for this org stay on Cloudsmith.**
`verify/Cargo.toml` therefore declares `publish = ["zer07labs"]`, the same private Cargo registry
(`sparse+https://cargo.cloudsmith.io/zer07labs/internal/`) the runtime crates use.

**The allow-list form is load-bearing, not stylistic.** A bare `publish = true` permits
`cargo publish` to default to crates.io, and this crate shares a package name with
`seam-runtime/crates/seam-verify`. Naming the registry makes an accidental public publish a *cargo
error* rather than an irreversible namespace claim — verified: `cargo publish --dry-run` now reports
*"found `zer07labs` as only allowed registry"*, and `--registry crates-io` is refused outright
(*"The registry `crates-io` is not listed in the `package.publish` value"*). Precisely: dependency
resolution still reads the crates.io **index** — that is where the six dependencies come from — but
nothing is ever *published* there.

**What this does NOT buy, said plainly so it is not overstated later.** Cloudsmith `internal` is
private, so **an external auditor cannot install the verifier from it.** Their path is what it always
was: clone this **public, Apache-2.0** repository and build. `verify/` is a standalone cargo
workspace with zero Seam dependencies precisely so that works anywhere, and the claim is a **CI
gate** (`.github/workflows/ci.yml:559-560` runs `scripts/check-independence.sh`, which renders
`cargo tree -e normal`), not a comment.

So publishing is **distribution convenience for internal and partner consumers** — *not* a
trust-anchoring improvement and *not* the thing that makes the verifier independently obtainable.
The earlier framing in this entry said "distribution and trust-anchoring"; against a private
registry only the first half survives, and §9's rule against overclaiming applies to our own ADRs
too.

**Consequence for the name collision.** With this crate on Cloudsmith and the runtime's copy at
`publish = false`, the two never meet in a shared namespace. The rename
([`seam-runtime#419`](https://github.com/zer07labs/seam-runtime/issues/419)) drops from **blocker to
hygiene** — worth doing so two crates in one org do not share a package name, but no longer gating
anything here.

A build-time check confirms the registry declaration does not compromise the standalone claim:
`cargo build` and `cargo test` pass with no registry access and no credentials, because every
dependency comes from crates.io. The private registry is reachable only on the publish path.

## 2026-08-23 — `plans/archive/sdk-exec-w1-w7.md` Phase 3 (W4.3): does a new field enter the record-digest preimage?

W4.3 requires an **explicit, written** answer per new field, because "an unanswered question here is
how v1→v2 happened." Answering it in a PR comment and moving on is what this entry exists to prevent.

### None of the four landed contract changes enters the record-digest preimage

- **The question.** The batched regeneration added `DecisionResponse.policy_enforcement` (7),
  `.participant_verdicts` (8), `.collective_outcome` (9), `SessionStep.policy_enforcement` (3), and
  the quorum verbs. Does any of them change what `verify/` must hash — which would make this a
  digest **version bump**, not an additive field, and pull in the whole of W7?
- **Answer: no, and the reason is structural rather than a judgment call.** Every one of those
  fields is on a `seam.api.v1` **response** message. The record digest is computed over
  `DECISION_SEALED`'s payload columns — specified byte-exactly at
  `seam-runtime/docs/specs/seam-event.v1.md` §"Record digest" (v2 and v3 both) — and
  `verify/src/wire.rs` mirrors the
  **event** wire only (`SeamEventPb`, `DecisionSealedPb`, `ErasureCertificatePb`, …). A response
  field is not a sealed column and never reaches the preimage.
- **The one event-wire addition in the same window** is `seam.event.v1 LearningOutcome.policy_key`
  (tag 3), found by the descriptor diff rather than by the PR list. `verify/` does not mirror
  `LearningOutcome` at all (grep: zero hits), so it does not reach the verifier either.
- **Consequence:** `verify/src/wire.rs` needs no change, `conformance/vectors.json` is untouched,
  and W7 does not apply to this regeneration.
- **The method, which outlives this answer:** the test is not "is the field new?" but **"is it a
  sealed column?"** Ask it against the event proto and `verify/src/wire.rs`, per field, every
  regeneration. `GetDecision`/`ReplayDecision` deliberately do **not** carry the three new response
  fields precisely because that *would* require a `DecisionRecord` schema + archive-format
  migration — the proto says so itself. The day a field lands on `DecisionSealed`, the answer flips
  and W7 engages.
- **Status:** RECORDED. Re-answer per regeneration; do not inherit this conclusion without redoing
  the check.

## 2026-08-16 — reconcile `plans/archive/adopt-runtime-2026-07.md`'s ASSUMPTIONS.md (8 entries)

Ranked by blast radius, highest first. The two dependency-floor entries are genuine one-way
doors (already-published breaking changes); the rest are low-stakes/reversible.

### The `protobuf` floor is derived from the generated stubs, not chosen
- **Recommender (Fable):** CONFIRM as-is. Verified `python/pyproject.toml`, `test_protobuf_floor.py`,
  and `CHANGELOG.md`'s 0.7.13 section directly: the floor (`protobuf>=7.35.1,<8`,
  `requires-python>=3.10`) shipped exactly as chosen, and the "confirm release framing before
  publishing" concern is moot — it published with an explicit breaking-change warning block
  already written up, since a minor bump was structurally impossible under "one version
  everywhere."
- **Verdict:** Confirm.
- **Status:** CONFIRMED.

### The `grpcio` floor is derived the same way, and needs the LATER of two versions
- **Recommender (Fable):** CONFIRM as-is. Same release-framing resolution as the protobuf floor;
  `grpcio>=1.64` and `test_grpcio_floor.py` still match, and the 1.64-not-1.63 reasoning (needs
  both halves of the registered-method convention) is empirically verified in the test itself.
- **Verdict:** Confirm.
- **Status:** CONFIRMED.

### `timeout` means per-RPC, not an overall call budget
- **Recommender (Opus):** CONFIRM as-is, plus a correction — the entry's own text said `authorize()`
  "can make up to four" wire calls, but its own enumeration (2 admit + 1 + 2 refresh + 1) sums to
  six, matching what `client.py`'s doc comment actually says. Verified TS carries the mirrored
  doc; no second consumer (checked `seam-aegis`) needs an overall budget yet — its production path
  already gets one via `seam-agent-core`.
- **Verdict:** Confirm + fix the "four" → "six" typo in the assumption record.
- **Status:** CONFIRMED. `ASSUMPTIONS.md` corrected.

### check-contract default mode is RPC-only; streamed-payload fields gate under STREAM=1
- **Recommender (Opus):** CONFIRM, but correct stale text. Verified `ci.yml` and `check-contract.sh`
  directly: CI already runs `STREAM=1 EVENTS=1` as permanent hard gates — the escalation this
  entry named as the eventual target already happened. The entry's "CI runs the default mode"
  clause is now false; the env-flag split design itself is unchanged and correct.
- **Verdict:** Confirm + correct the stale "CI runs default mode" text.
- **Status:** CONFIRMED. `ASSUMPTIONS.md` corrected.

### generate-local is the development baseline; the BSR is the release source
- **Recommender (Opus):** CONFIRM as-is. Verified `Makefile`, `ci.yml`, `publish.yml`, `README.md`,
  and `test_workflows_generate_through_the_makefile.py` — the dev/release split is intact and
  test-enforced (workflows can never silently fall back to raw `buf generate`).
- **Verdict:** Confirm.
- **Status:** CONFIRMED.

### The live attestation valid-case pins the runtime's chain_head_attestation KAT
- **Recommender (Opus):** CHANGE (mechanism only, not the underlying decision). Verified: Phase 5
  did add this KAT to `conformance/vectors.json` (byte-identical), but
  `python/tests/test_verify_attestation.py` and `ts/tests/verify_attestation.test.ts` were never
  rewired to load it — a runtime KAT regen would redden `test_conformance.py` while silently
  leaving the two hardcoded copies stale in any environment without the live-test binary. (A
  ship-gate verifier later noted `verify/src/verify.rs`'s Rust unit tests carry two more
  independent hardcoded copies of the same KAT — out of scope for this entry, which was
  specifically about the Python/TS live-attestation test; see the amended note in
  `ASSUMPTIONS.md`.)
- **Verdict:** Change now — rewire both attestation test files to load the KAT from
  `conformance/vectors.json`, matching the loader pattern `test_conformance.py`/`conformance.test.ts`
  already use, and delete the duplicated literals.
- **Status:** CONFIRMED (amended). Code changed: `python/tests/test_verify_attestation.py` and
  `ts/tests/verify_attestation.test.ts` now load `_VECTOR`/`VECTOR` from `conformance/vectors.json`
  instead of hand-copied literals. Verified: `pytest tests/test_verify_attestation.py` (2 passed, 1
  skipped — env-gated live test) and `tsc --noEmit` + `node --test tests/verify_attestation.test.ts`
  (2 passed, 1 skipped) both green after the rewire.

### The verify/ authenticity goldens are pinned to a runtime commit
- **Recommender (Opus):** CONFIRM as-is. Verified `verify/tests/goldens/` is populated and
  byte-for-byte identical (SHA-256) to seam-runtime commit `fd633c9`'s fixtures, that commit is
  real/reachable in the sibling checkout, and there's been no runtime-side drift since.
- **Verdict:** Confirm.
- **Status:** CONFIRMED.

### The streamed digest-recompute helper lives on the admin module, keyed to a single record
- **Recommender (Opus):** CONFIRM as-is. Verified `verify_streamed_record_digest`/
  `verifyStreamedRecordDigest` are behaviorally equivalent in both languages, both tested, and
  documented. No consumer has asked for the broader `verify_streamed_chain` since Phase 6 shipped.
- **Verdict:** Confirm.
- **Status:** CONFIRMED.

---

**Summary:** 7 confirmed as-is (2 corrected in text: timeout typo, check-contract stale claim), 1
confirmed-amended with a real code change (KAT pinning rewired to the shared conformance vector,
duplicated literals deleted). 0 changed in substance, 0 deferred. No follow-up code work needed
before the next `/ship` beyond what's already in this pass.


---

## 2026-09-06 — reconcile `plans/registry-drift-check.md`'s ASSUMPTIONS.md (7 entries)

Ranked by blast radius, highest first: the two that could produce a **false exit 1** on a published
version lead, because exit 1 files an issue and 1 is the drift verdict — a wrong one there is the
confident-wrong-verdict failure this whole check exists to avoid. Then the two that could take the
watcher down (no verdict, indefinitely), then the three that cost a person a confused minute.

None of the seven turned out to be a genuine one-way door: each is reversible in a commit, and every
blast radius is bounded by exit 2, which is infrastructure and never a verdict. So all seven were
Opus's to decide *and* settle, per the ladder. Four independent Opus analyses ran in parallel, one
per cluster; I re-derived every load-bearing claim against the code and the run logs before applying
any of them, and two of the analyses corrected me rather than the other way round.

### Cloudsmith ERRORS on an unrecognised `version:` qualifier rather than ignoring it
- **Recommender (Opus):** CHANGE the code. The entry's stated mechanism — "wrong-version rows make a
  published target look absent" — is **unreachable**: `registry_formats`
  (`scripts/check_registry_drift.py:499`) re-applies `.version == version` client-side, so
  wrong-version rows are inert. Only truncation can hide a published target, and the existing guard
  at `scripts/check_registry_drift.py:614` tests `len(rows) == PAGE_SIZE` — an **equality**, blind to
  every window size except exactly 50. A server-side page cap *below* 50 leaves it permanently
  silent, and then a canary inside the window certifies the instrument while the target outside it
  exits 1 for a published version.
- **Verdict:** Change. Added a server-side positive control to `fetch_registry`
  (`scripts/check_registry_drift.py:637`): if a response carries `seam-sdk` rows but none at the
  version asked for, raise `InfraError` naming the versions that came back. That is a statement about
  the *server* which no client-side filter can restate; it costs zero extra requests and fires on the
  first canary query, before the target is ever fetched. I tightened the analysis's draft in one
  place — it built the membership test with `str()` coercion while `registry_formats` compares raw,
  which is two different notions of "matches the version"; the shipped guard reuses
  `registry_formats`' exact clause so the two cannot diverge.
- **Why this direction is safe:** if the qualifier is ever genuinely broken, this makes the check exit
  2 permanently rather than sometimes answering correctly. That is the right trade under this repo's
  own rule — exit 2 is infrastructure, never a verdict — and the message is self-diagnosing. It also
  is not a new behaviour class: the >50-row case already exits 2 permanently today.
- **Status:** No longer an assumption — checked at runtime on every run. Four tests added, including
  the two failure directions that matter: an empty response must still read as drift (or the check
  could never report anything), and a yanked canary must still fall through to the next candidate.

### The three canary versions are actually published
- **Recommender (Opus):** CONFIRM, with one roster change. Settled from recorded evidence without a
  live query: `registry-smoke` is green on each version's publish run, and
  `.github/workflows/publish.yml:795-799` states in the repo's own voice why that is the only job whose
  success proves a release landed.
- **Verdict:** Confirm + change the roster to `("0.7.71", "0.7.50", "0.7.65", "0.7.75")`
  (`scripts/check_registry_drift.py:185`). 0.7.71 goes **first** because it is the only version in
  this repo's history observed through the canary's own endpoint, query shape and credential — yank
  run 33969742508 printed both required formats and deleted nothing, which is
  `assert_live_instrument_healthy` passing for real. Every other candidate rests on a *different*
  surface (`dl.cloudsmith.io` / `npm.cloudsmith.io`) from the list API the canary actually queries.
  Order is free and load-bearing: the loop returns on the first healthy candidate.
- **Correction to the code's own rationale:** the comment justified the age spread as a hedge against
  a **retention** sweep. No retention sweep has ever run here. The real yank predicate is "named in an
  advisory as unconditionally broken" — `yank.yml`'s 27 runs deleted only 0.7.7 and 0.7.13–0.7.19, the
  exact scope of issue #43, and `CHANGELOG.md:3336` records that the *older* 0.7.39–0.7.43 band was
  deliberately not deleted. A wrong reason in that comment is how the next editor re-points the roster
  badly; it now states the real predicate.
- **Status:** CONFIRMED from recorded evidence. Present-tense presence remains inferred, not observed.

### The Cloudsmith `?query=` shape returns the rows it is asked for
- **Recommender (Opus):** CONFIRM with corrected wording — and it overturned a caveat I had recorded
  as unresolvable.
- **Verdict:** Confirm. I had written that the 27 `yank.yml` runs could not settle whether the
  `version:` qualifier is applied, because yank re-filters client-side too, so an EMPTY result is
  consistent with both. That holds for the empty results — but the **non-empty** ones discriminate,
  which I had missed. A query for 0.7.71 returned rows at 0.7.71; two minutes later, queries for
  0.7.13 and 0.7.19 each returned rows at their own version. With ~200 `seam-sdk` rows and
  `page_size=50`, an ignored qualifier would have returned the same fixed window every time, and no
  window holds both ends. I verified this directly from the run logs rather than accepting it.
- **Status:** CONFIRMED as reworded. Explicitly **not** evidence for the sibling entry above: under
  `curl -sf`, "honoured" and "silently ignored" both return 2xx. Run IDs are cited in the entry
  because GitHub expires logs and all 27 runs are from two days.

### The offline positive control is "the response mentions seam-sdk at all"
- **Recommender (Opus):** CONFIRM the behaviour; change three strings.
- **Verdict:** Confirm. `--packages-json` is provably not a production path, and the one case where
  the rule could be accused of refusing a true report — every version genuinely gone — is answered
  the same way by the live path, which also exits 2. The two rules are opposite in mechanism and
  identical in that outcome, which is a stronger defence than the entry gave itself.
- **Residual, fixed rather than deferred:** the flag's real contract is "an UNSCOPED
  `?query=seam-sdk` dump", and nothing said so. A human capturing the check's own version-scoped
  response during an incident gets refused — correctly, but with a message blaming the query shape,
  the credential or the file, never the actual mistake. The help string, the refusal text
  (`scripts/check_registry_drift.py:514`) and the module Usage block now name the required shape.
- **Status:** CONFIRMED, with the contract documented.

### Five minutes is the boundary between clock skew and a broken clock
- **Recommender (Opus):** CONFIRM with corrected wording.
- **Verdict:** Confirm. `CLOCK_SKEW_TOLERANCE_MINUTES` (`scripts/check_registry_drift.py:119`) has
  three orders of magnitude of headroom over real NTP jitter between GitHub-hosted runners, and costs
  at most five minutes against a ninety-minute soft window. Exit 2 is the only response to a
  future-dated release that neither lies nor goes quiet: exit 1 would let an author-settable tag date
  force a permanent false DRIFT, and clamping would let it force renewable silence.
- **Correction:** the entry's blast-radius bullet said "a scheduled run exits 2" — singular. The dates
  come from git objects in the clone, so a bad date is persistent and the check exits 2 on *every*
  run until a human fixes it. The cost is a watcher that is down, not a run that is noisy. The entry
  now also records the `max(landed, tag_date)` asymmetry — the less trustworthy date wins — and the
  shape the eventual fix should take if it ever fires.
- **Status:** CONFIRMED.

### The `deliberately-unpublished` label exists in the repository
- **Recommender (Opus):** the assumption is FALSE; the choice it justified is still right.
- **Verdict:** Confirm the code, resolve the fact. `gh label list -R zer07labs/seam-sdk` returns
  exactly GitHub's nine untouched defaults — the label did not exist. The code needs no change and is
  built for the absence: nothing filters by label server-side, `--label` is never passed to `gh` (the
  failure that would have hurt, since it would error on every filing), and an absent label makes
  suppression unreachable, so the reporter can only fail toward speaking. Rather than leave a
  provisioning fact recorded as an open judgement, I created the label with a description naming its
  reader. Two reasons: *applying* a label needs triage but *creating* one needs write, so a
  triage-level collaborator could not have followed the issue's own instructions; and with nothing to
  autocomplete against, the next person hand-types it, and a case or underscore slip silently fails
  the exact membership test.
- **Status:** SETTLED-FALSE, then CONFIRMED and RESOLVED.

### The blind-spot citation must fit on one line
- **Recommender (Opus):** CONFIRM the window; change the failure message.
- **Verdict:** Confirm. The one-line window is right for two reasons stronger than convenience: it is
  fail-safe in one direction only (narrowing can produce more "no pointer found" verdicts, never
  fewer, and every historical defeat went the other way), and the boundary is not editable from the
  file under test — a paragraph boundary was defeated, a sentence boundary was defeated, but a line
  is a property of the text the guard receives, not one a prose author can renegotiate.
- **Change:** the message told authors to name the issue "in that sentence" while the guard's unit is
  the **line**. An author whose citation is in the promise sentence but wrapped onto line 2 would read
  that and conclude they had complied — and the natural fix for a confused author is to widen the
  window back to the sentence, which is the defeat this guard already suffered once. Message corrected
  at `scripts/test_release_notice_gate.py:414-421`; the only assertion on it matches "nowhere to go",
  which is preserved, so no test changed.
- **Also recorded:** the wrap the entry said nobody has needed has already happened.
  `.github/workflows/publish.yml:769` carries the promise and issue pointer at 100 characters, and
  `.github/workflows/publish.yml:770` carries the workflow pointer *outside* the window. The guard
  passes today only because a redundant pointer shares the promise line.
- **Status:** CONFIRMED on the window, message corrected.

---

**Summary:** 7 settled, all by Opus, none escalated — 5 confirmed (4 of them with corrected wording),
1 settled-false-then-resolved by provisioning the label, and 1 changed in substance by adding a
runtime guard that removes the assumption entirely. 0 deferred. Two of my own recorded claims were
overturned in the process and are corrected in place rather than quietly dropped: the `version:`
qualifier *is* demonstrably applied (the non-empty yank results discriminate, which I had said they
could not), and the qualifier entry's blast radius was wrong in the safe direction.

**Found outside the seven, and it matters more than any of them:** `release-outcome` — the merged
first half of seam-sdk#100 — has never been able to file an issue. It has no `actions/checkout` step
and its `gh` calls pass no `-R`, so `gh` cannot resolve the repository and the job dies with
`fatal: not a git repository`. It was only ever observed on the success path, where it exits before
touching `gh` — the same unfalsifiable-green shape this workstream keeps finding. Six consecutive
failed releases (v0.7.76 through v0.8.0) reported nothing. Filed as seam-sdk#112 rather than fixed
here, to keep this PR's scope honest.

**Consequence for the first scheduled run:** the in-tree version is **0.9.0** — it was 0.7.77 when
this was written, and the gap only widened while the outage ran — and the newest version that
actually published is 0.7.75. Every tag from v0.7.76 through v0.9.0 failed at `ci-green` with all
three publishing jobs skipped. So the first real run of this check will exit **1** and file a drift
issue, far past the hard grace window. That is a true positive, not a misconfiguration: it is
exactly the blind spot seam-sdk#100 describes, and it was invisible precisely because the
event-based half could not report it. Read the first red run as the instrument working.

**The CI outage that caused the gap is fixed (#117), but the gap is not.** Green CI only means the
*next* release can publish; the tags that already failed stay unpublished until someone re-dispatches
them or a newer release supersedes them. Closing the registry gap is a deliberate release action and
is deliberately not part of this PR.

---

## 2026-09-07 — adopt the two contract changes `main` had been failing on, and close the local/CI split

`main`'s CI had been red on every run since `f177cfb`, and stayed red through five more release
commits up to v0.9.0. None of it was any open pull request. One upstream change caused all three
failing jobs, and the gates were doing their job: the runtime published `seam.api.v1`
`CollectiveOutcome.effective_threshold` and the whole of `seam.event.v1` `PolicyDenied` (tag 24),
and this SDK had not decided whether it carries them. `python` and `typescript` both fail at
`make check-contract` (exit 8); `spec pin` fails because the vendored `seam-event.v1.md` predates
POLICY_DENIED. Decisions below; every one is recorded because a manifest write without a recorded
decision is the silent pass the gate exists to remove.

### `CollectiveOutcome.effective_threshold` — the SDK carries it, on both decoded DTOs

- **Decided by:** Opus.
- **The field:** `optional uint32 effective_threshold = 7` — how many APPROVE ballots a QUORUM round
  actually needed, after any bound policy override REPLACED the wire's `required_approvals`.
- **Verdict:** ADOPT, and wire it into the hand-written clients rather than leaving it to the stubs.
  Not a close call. The proto states that `stated_value_contradicted_tally` must be judged against
  `effective_threshold` whenever it is present, and that reading `declared_participant_count` as
  quorum's denominator "is what let a round that MISSED its bar seal with an APPROVED verdict while
  nothing in this message could contradict it". `seam_sdk.CollectiveOutcome` and TS
  `CollectiveOutcome` are the forms callers are told to use instead of the raw stub — so omitting
  the field from them reproduces that exact defect one layer up, in the layer we own.
- **Presence, not value.** `None`/`undefined` means NOT APPLICABLE and never zero. Decision mode has
  no threshold concept, so a bare proto3 read returning `0` would be a fabricated claim — and the
  dangerous direction of the two, because "zero approvals needed" is a bar every round clears.
  Python reads `HasField`; TypeScript carries protobuf-es's `number | undefined` through untouched.
  Both are pinned by a test that sets an EXPLICIT zero and asserts it survives as zero: that is the
  one case a truthiness check passes every other test while getting wrong.
- **Status:** ADOPTED. `contract/field-manifest.txt` declares it;
  `python/seam_sdk/_collective.py` and `ts/src/client.ts` decode it; 3/3 and 2/2 mutations killed.

### `seam.event.v1` `PolicyDenied` (tag 24) — carried, and the verifier had to change with it

- **Decided by:** Opus.
- **Verdict:** ADOPT. `seam.event.v1` has no hand-written client layer here — it reaches consumers as
  generated stubs plus the Rust verifier — so "what carries it" is answered in `verify/`, and the
  answer was not "nothing".
- **The part that was not optional:** `POLICY_DENIED` is ADVISORY in the spec's `enum EventKind`, and
  `verify/src/wire.rs`'s `ADVISORY_KINDS` must equal that set or `--strict` refuses a healthy stream
  carrying one. That is the `AUTHORIZE_EVALUATED` regression verbatim — the one a stale copy of this
  same spec shipped once already — except louder: this kind is emitted per REFUSED COMMITMENT, so
  under a strict bound policy a missing entry refuses real streams at a material rate rather than
  once. Re-pinning the spec without this would have been the shape of that bug with the document
  updated to prove it.
- **Also decoded into the canonical identity** (tag 24 on the pb envelope, `policy_denied` on the
  JSON one, both mapped in `with_identity`), for the reason tag 23 is: identity is the RE-ENCODED
  event, so a payload left undecoded is a payload outside the dedup identity.
- **Status:** ADOPTED. `contract/event-field-manifest.txt` declares all four entries;
  `KNOWN_KINDS` gains it in both SDKs; `verify/docs/seam-event.v1.md` re-pinned verbatim to
  seam-runtime `cfffb90`; 4/4 verifier mutations killed, each by a distinct test.

### The Rust spec-sync check was reading a working tree, and mostly not running at all

- **Decided by:** Opus. Found by the change above: adding `POLICY_DENIED` to `ADVISORY_KINDS` turned
  `advisory_kinds_are_pinned_to_the_spec` red locally.
- **Why it went red:** layer 2 read `../../seam-runtime/docs/specs/seam-event.v1.md` — a sibling
  *working tree*, whatever branch someone last checked out. It was current here; the sibling was not.
- **The direction that matters is the other one.** A working tree can also make it PASS: a stale
  `ADVISORY_KINDS` against an equally stale sibling agrees with itself. And in CI, where no sibling
  is ever checked out, the layer skipped entirely — so the arm billed as "the spec itself" reached
  no pull request, ever.
- **Verdict:** read the VENDORED copy (`verify/docs/seam-event.v1.md`) instead. Always present,
  ships inside the crate so a third-party standalone build gets it too, and separately proven
  byte-identical to the runtime's file at a named commit AND at the tracked ref's tip by
  `scripts/check_vendored_spec.py` in the `spec-pin` job. Not circular: `ADVISORY_KINDS` and the
  markdown are independent artifacts, and what keeps the markdown honest lives outside the crate.
  `SEAM_RUNTIME_DIR` still overrides, and a set-but-wrong one is still a hard failure. The silent
  skip path is gone.
- **Status:** CHANGED.

### `contract/expected-local-lag.txt` — deleted, and the split it papered over is closed

- **Decided by:** Opus. This settles the `ASSUMPTIONS.md` entry "a window, not a permanent excuse".
- **The premise was false.** The entry said resolving it "needs the BSR regeneration credentials this
  workstation lacks". `buf registry whoami` answers; `make generate` pulls the module clean. Nobody
  re-checked the claim for four days, and while it stood the file recorded a seven-field lag that a
  single regeneration erased.
- **Verdict:** regenerate, DELETE the file, per its own escalation clause — a third re-record was
  the trigger to do the login and stop curating it, and the third re-record is exactly what these
  new fields would have required.
- **What it cost, while it stood:** the local gate and CI stopped comparing the same things. Local
  printed a NOTE about a known lag; CI failed on a NOT-IN-THE-MANIFEST surplus and never read the
  file at all. A gate that is red in CI and green-with-a-footnote locally trains readers to stop
  looking, which is the failure this repo names most often and found again here.
- **Status:** RESOLVED. Absence is asserted, not merely true —
  `test_this_repo_records_no_standing_local_lag` refuses a silent re-record. The downgrade mechanism
  is untouched and still fully tested against scratch fixtures.

---

**Summary:** 4 decisions, all by Opus, none escalated — 3 adoptions and 1 removal. Two were forced
by the first two (the verifier's advisory set, and the spec-sync source); neither was in scope when
the work started, and both are cases where making the gate green without them would have shipped
the defect the gate exists to catch. `main`'s three failing jobs are the acceptance criteria, and
all three pass locally against the same inputs CI uses — including `check_vendored_spec.py --from gh`
against the live GitHub API, which is the backend CI runs.

## 2026-09-30 — `GetEscalationDelivery` lands on the contract; the SDK does not carry it yet

### `SeamAuthorization/GetEscalationDelivery` — manifest records it, hand-written clients do not wire it

- **Decided by:** Opus, alongside wiring `GetEscalation` and the `seam-request-call-v1` per-request
  credential into both SDKs (same PR). `seam-runtime` shipped `GetEscalationDelivery` the same day
  (#847, "Escalation-inbox read: durable model, retention, tenant scope, wire surface (A1-A4)"),
  landing on `buf.build/zer07labs/seam` while this PR was already in flight, so `check-contract.sh`
  caught it as a second NOT-IN-THE-MANIFEST surplus alongside `GetEscalation` itself.
- **What it is.** A bodyless read, same `EscalationRef` request `GetEscalation` already takes:
  `(authorize_id) → EscalationDeliveryView { authorize_id, delivered, reporters_seen }`, answering
  "has this escalation's outbox event been consumed by every relay that must see it?" as a boolean,
  scoped by the same `authorize_escalation_read` authorization `GetEscalation` uses. It is on the
  runtime's `#508` credentialed-read allowlist, same as `GetEscalation`.
- **Why not wire it in the same PR.** This PR's own scope was already two features
  (`GetEscalation`, and the `#508` credential wired across 15 verbs) discovered and built in the same
  sitting as a second, unrelated SDK-gap investigation. `GetEscalationDelivery` was not part of
  either originating ask (seam-sdk#157 named `GetEscalation` specifically; #508's plan predates this
  verb entirely) — taking it on here would be a third, undiscussed feature riding the same PR, not a
  continuation of either.
- **Nothing regresses by deferring it.** No SDK client sends this call today; a caller wanting
  delivery status has no way to ask for it either before or after this PR, so the capability simply
  stays unavailable, exactly the posture #508's own plan already uses for the credential itself
  before being wired (`plans/request-credential.md`).
- **What the manifest entry means, precisely.** `contract/rpc-manifest.txt` records every RPC the
  *generated stubs* carry — it is not a claim about hand-written client coverage. Adding
  `SeamAuthorization/GetEscalationDelivery` here says only "this repo has seen this verb and made a
  decision about it," which this entry is that decision. The gate that actually tracks hand-written
  coverage is a human reading this file, same as it is for every other verb — there is no automated
  "wired vs. not" check, by design (`contract/expected-local-lag.txt`'s removal earlier in this file
  is the precedent for not building one: a second, softer bookkeeping file split what CI enforces
  from what a human reads, and the split itself was the defect).
- **Re-open trigger and owner.** **Trigger:** a consumer asks for it (mirroring how `GetEscalation`
  itself was triggered by seam-adapters#213 / seam-sdk#157), or a maintainer picks it up
  unprompted as a small follow-up — the shape is a near-exact copy of `GetEscalation`'s own wiring
  (same request type, same bodyless-read credential shape) in `python/seam_sdk/client.py`,
  `python/seam_sdk/aio.py` and `ts/src/client.ts`. **Owner:** whoever next touches escalation-read
  surface in this SDK.
- **Verdict:** Defer wiring; record the decision; add the manifest line so the gate's two directions
  agree again. **Status:** CONFIRMED-DEFERRED — the manifest change is itself the confirmed action;
  the wiring is the open follow-up, tracked here rather than left implicit.

---

**Summary:** 1 decision, by Opus, not escalated — a deferral, not an adoption: the manifest is
brought current with the published contract; the hand-written clients are deliberately left as they
are. Forced by CI going red on `main` itself (identical failure reproduced against an unmodified
`origin/main` tip, independent of and pre-dating this PR's own changes) rather than by anything this
PR set out to do.

## 2026-10-04 — `VerifyAnchorRequest.tenant` lands on the contract; the SDK does not carry it yet

### `VerifyAnchorRequest/tenant` — manifest records it, hand-written clients do not wire it

- **Decided by:** Opus, alongside wiring `SeamAdmin.RevokeTenant` into both SDKs (same PR). While
  tracing `RevokeTenant`'s contract surface, `check-contract.sh` also named `VerifyAnchorRequest.tenant`
  as a field the generated stubs carry (the `VerifyAnchorRequest` message in `seam_pb2.pyi` /
  `seam_pb.ts`) that `contract/field-manifest.txt` did not yet record — an unrelated second gap,
  discovered rather than asked for.
- **What it is.** A read-side filter on `verify_party_anchor`/`verifyPartyAnchor`: narrowing anchor
  verification to a specific tenant's view of a party, alongside the existing `party_id`/`anchor`
  fields.
- **Why not wire it in the same PR.** The write side is not on the contract — the `RegisterPartyRequest`
  message carries only `party_id`/`pubkey` (same generated stubs, no `tenant` field), so no SDK caller
  can create a tenanted party today. Wiring the read-side filter alone would expose a parameter
  nothing can populate — dead client code, settable but never reachable from a real call path.
- **Nothing regresses by deferring it.** Proto3 scalar fields default to `""` when unset, so leaving
  `tenant` unwired changes no existing caller's behavior. `verify_party_anchor`/`verifyPartyAnchor`
  continue to work exactly as before.
- **Re-open trigger and owner.** **Observable trigger:** `check-contract.sh` itself, refusing with
  exit 6 on `+ RegisterPartyRequest/tenant` the day that field actually lands on the BSR contract —
  automatic and CI-enforced, so this does not depend on anyone watching an issue. **Context:** the
  generated stub's own doc comment on the `VerifyAnchorRequest.tenant` field (in `seam_pb.ts` and
  its Python twin) labels the write-side work "`#903` Phase 3" — but `seam-runtime#903`
  ("seam-event.v1: refuse tenant-less events at the producer, and publish the legacy cutoff seq",
  confirmed OPEN) does not itself describe a party-registration phase anywhere in its body; treat
  "#903 Phase 3" as the proto comment's own label for work not yet visible in the issue, not as a
  checklist item to find there. **Owner:** whoever next touches party-registration or
  anchor-verification surface in this SDK; re-open and wire both halves (write-side `tenant` on
  `RegisterParty`, read-side filter on `VerifyAnchor`) together when the gate fires.

  **(Amended 2026-10-05.) This observable trigger will never fire.** The write side did not arrive
  as a new `RegisterPartyRequest.tenant` field — `RegisterPartyRequest` still carries only
  `party_id`/`pubkey` on seam-runtime's current `main`, unchanged. It arrived instead via the
  *authenticated operator's token claim*: `register_party`/`registerParty`'s gRPC/facade layer binds
  the tenant from `self.binding.require_scoped("register_party")`, never from a request field
  (`seam-runtime#922`, merged, "fix(#903): close register_party/remove_party fleet-wide ... (Phase
  1)"), and now refuses a fleet-wide (no-tenant-claim) operator outright. `check-contract.sh` has no
  way to observe that — there is no new field for it to flag — so the trigger as written is
  permanently dead, not merely slow. See the 2026-10-05 entry below for what actually happened and
  what this SDK did about it. This bullet's original text is kept rather than rewritten, per this
  file's own established practice (compare the amendment at "The precedent that covered worse has
  since been reversed" above) — the trigger mechanism was wrong, not the underlying deferral
  decision, which the new entry below also preserves rather than re-litigating.
- **Verdict:** Defer wiring; record the decision; add the manifest line so the gate's two directions
  agree again. **Status:** CONFIRMED-DEFERRED — the manifest change is itself the confirmed action;
  the wiring is the open follow-up, tracked here and on seam-sdk#172 rather than left
  implicit.

---

**Summary:** 1 decision, by Opus, not escalated — a deferral discovered as a side effect of wiring
an unrelated RPC (`RevokeTenant`), not something either ask named. The manifest is brought current
with the published contract; the hand-written clients are deliberately left as they are until the
write side exists.

## 2026-10-05 — `VerifyAnchorRequest.tenant` wired into both clients; the 2026-10-04 trigger corrected

### Both halves the deferral above was waiting on turned out to already be live — just not the way the trigger expected

- **Decided by:** Opus, running `/plan` → `/implement` for `plans/verify-anchor-tenant.md`, following
  up directly on the entry immediately above.
- **What actually happened, vs. what the trigger expected.** The 2026-10-04 entry's re-open trigger
  — `check-contract.sh` refusing on a new `+ RegisterPartyRequest/tenant` field — predicted the write
  side would arrive as a request field. It did not. `register_party`/`registerParty` still take only
  `party_id`/`pubkey`; the tenant binding comes from the *authenticated operator's own token claim*
  (`self.binding.require_scoped("register_party")`), confirmed live on seam-runtime's current `main`
  and shipped in `seam-runtime#922` ("fix(#903): close register_party/remove_party fleet-wide ...
  (Phase 1)", merged). That mechanism needed no new SDK parameter at all — `SeamAdminClient.connect`
  already accepts any pre-minted bearer token — so the write side was never blocked on this SDK; it
  was blocked on nothing, and the trigger that was supposed to announce it could never have fired.
  `seam-sdk#172`'s own title ("once party registration carries a tenant on the write side") carried
  the same wrong framing and is equally stale for the same reason.
- **What this PR did.** Wired the read side the deferral was pairing it with:
  `verify_party_anchor`/`verifyPartyAnchor` both grow an optional `tenant` (Python: keyword-only
  `tenant: str = ""`; TypeScript: inline `opts.tenant?: string`), forwarded to the already-manifested
  `VerifyAnchorRequest.tenant`. Additive and wire-compatible — proto3's empty-string default is
  byte-identical to every existing caller's request, proven directly (serializing with `tenant=""`
  emits zero extra bytes), not merely argued. See `CHANGELOG.md`'s Unreleased entry
  `(seam-sdk #172, seam-runtime #922)` for the full behavior description.
- **The 2026-10-04 entry's trigger bullet is amended in place** (above, "This observable trigger will
  never fire") rather than rewritten — its original text, and the deferral's original conclusion, are
  both preserved; only the mechanism prediction gets the dated correction. This file is not
  append-only — see the precedent this PR's own planning pass cited: `DECISIONS.md:1220-1221`,
  `DECISIONS.md:1551`, `DECISIONS.md:1952`.
- **Verdict:** Wire both hand-written clients' read side; correct the stale trigger in place; close
  `seam-sdk#172` via the PR. **Status:** CONFIRMED — shipped and verified (fresh-Opus gate, both
  language phases PASS on round 1).

---

**Summary:** 1 decision, by Opus, not escalated — closing out a deferral this same file recorded the
day before, once the write side it was waiting on turned out to already be live in a form its own
trigger couldn't detect. No new ambiguity introduced; the prior entry's conclusion stands, only its
stated trigger mechanism was wrong.

## 2026-09-30 — `verify/` walks one hash chain per tenant, not a global one (seam-sdk #144)

### A third `main`-red CI job turned out not to be a doc-refresh — the vendored spec was describing a real bug

- **Decided by:** the user, escalated to for exactly this reason. The `spec-pin` job
  (`verify/docs/seam-event.v1.md` vs. `seam-runtime`'s current spec) was the third of three CI
  failures found red on `main` itself while trying to unblock this PR (see the entry above). The
  other two were mechanical (a manifest decision, two stale citations); this one was not — the
  diff between the pinned copy and the runtime's current spec documented that the runtime's audit
  hash chain has been **per-tenant** since an earlier phase (U-RT-1), while `verify/`'s own
  `chain`/`chain_anchored` still walked one global running head over the whole interleaved stream.
  That is not a documentation lag, it is a live correctness gap in the **published, externally-run**
  verifier: `seam-runtime-52` confirmed the public `GET /v1/anchors` endpoint already returns
  interleaved multi-tenant attestations today, so a real export spanning two tenants would already
  be checked against the wrong prior head.
- **Why this wasn't decided unilaterally.** Implementing real per-tenant chain verification is a
  security-adjacent Rust rewrite of this crate's core verification logic — well beyond what "fix
  the CI job" implies, and the wrong kind of call for an agent to make alone. Asked the user
  directly: defer-and-document (the same posture as `GetEscalationDelivery` above), or implement.
  **The user chose to implement in full** ("yes we need everything to per-tenant").
- **What grounded the implementation, rather than inventing one from the spec diff alone.**
  `seam-runtime` had already filed a cross-repo handoff for exactly this
  (`seam-runtime/plans/cross-repo/seam-sdk-chain-head-attestation-tenant.md`, pinned at
  `c11973c3`) and an open tracking issue with acceptance criteria (seam-sdk#144, 3 comments). Both
  predate this session's discovery of the gap — this is a known, scoped, already-triaged piece of
  work, not a novel finding. `seam-runtime-52` (the peer session on that repo) additionally supplied
  nuances not fully spelled out in either document: `--strict`-equivalent refusal is global, not
  per-tenant; advisory kinds never enter the per-tenant map; and the cutover-backfill trap (a
  pre-partitioning migration left envelope `tenant` unset on old rows, so an honest export spanning
  that cutover can show a tenant's first chained event not starting at genesis — indistinguishable
  from tampering by inspection alone).
- **Scope actually delivered: Part 1 + Part 1.5 of #144, not Part 2.** Per-tenant chain walk
  (`chain_by_tenant`, `ChainReport.tenants: BTreeMap<String, TenantChain>`, a distinct
  `NON-GENESIS FIRST LINK` diagnosis for the cutover case) and the unsigned `tenant`
  field's agreement/legacy rules (`ATTESTATION TENANT MISMATCH` refusal;
  `IssuerReport::tenant_unbound` counted and `--strict`-refused). Part 2 (binding `tenant` into the
  *signed* preimage) is genuinely blocked on `seam-runtime`'s own Phase 4, not yet started there —
  `chain_head_attestation_payload` is deliberately untouched, and #144 stays open for it.
- **The one gap review found, not the implementing pass: single-tenant output was byte-identical
  but silently under-reported.** `IssuerReport.tenant_unbound` was computed and correctly gated
  `--strict`'s refusal, but for the common case today (a single-tenant stream, non-strict, carrying
  a legacy attestation) neither the text nor JSON success output disclosed it — a clean run gave no
  signal that some attestations were unverifiable on the tenant dimension at all, unlike this
  crate's own stated convention for `unverifiable` (zero-suppressed disclosure, never silent
  omission — see this file's own reasoning on that exact principle). Fixed by adding the same
  zero-suppressed line/JSON key the multi-tenant path already had, in both
  `main.rs`'s single-tenant text and JSON branches.
- **Verified, not taken on the implementing pass's own report:** every re-vendored golden fixture
  (`attested_chain.jsonl`, `payload_rewrite.jsonl`, the new `two_tenant_chain.jsonl`) diffed
  byte-identical against `seam-runtime`'s own current copies at the same path — a genuine
  re-vendor, not fabricated test data. The re-vendored spec body diffed byte-identical against a
  direct `git show 2ea9f93:docs/specs/seam-event.v1.md` fetch, and `scripts/check_vendored_spec.py`
  passes both `--from local:../seam-runtime` and `--from gh` (the actual CI backend). Full crate
  suite (103 tests across 8 files, up from 95 pre-change) passes, `cargo clippy --all-targets -- -D
  warnings` and `cargo fmt --check` both clean, citation drift this change caused across
  `COMPATIBILITY.md`/`DECISIONS.md`/`PROGRESS.md`/the citation test's own `CLAIM_LINES` needle text
  closed by the same baseline-verification methodology used elsewhere in this session.
- **Status:** IMPLEMENTED. Part 1/1.5 done and verified; Part 2 open, tracked on seam-sdk#144, not
  actionable until `seam-runtime` U-RT-3 Phase 4 lands.

---

## 2026-10-05 — reconcile `plans/verify-anchor-tenant.md`'s ASSUMPTIONS.md (1 entry)

- **Assumed (`ASSUMPTIONS.md:1284-1320`):** that this file has a single settled insertion
  convention — either strict reverse-chronological at the top, or append-only at the bottom —
  and that Phase 3's new 2026-10-05 entry (`DECISIONS.md:2350`) should follow it. Chose
  "topical adjacency" instead — placing it immediately after the 2026-10-04 entry
  (`DECISIONS.md:2294`) it amends and cross-references — reasoning that the file has no
  consistent chronological order to follow in the first place.
- **Recommender (Opus):** CONFIRM the placement as-is, but narrow and correct the stated
  reasoning — "topical adjacency" alone is too permissive and the blast-radius claim backing
  it was wrong in two places. The factual premise holds: `2026-09-30` genuinely appears both
  before and after the 2026-10-04 entry, and there are six consecutive `2026-09-04` entries.
  But the file isn't structureless. A separator at `DECISIONS.md:1980` splits it into two
  internally-consistent, OPPOSITE blocks: everything above it (back to line 9) is perfectly
  reverse-chronological with zero violations and is now effectively frozen (nothing in it is
  newer than 2026-09-13); everything from `DECISIONS.md:1982` on is append-at-end, growing
  forward, which is where every date inversion in the file actually lives. The new entry sits
  in Block B, correctly below the separator — it was never at risk of violating Block A's
  order.

  The real reason to keep it adjacent rather than moving it to true EOF isn't "the file has no
  rule" — it's that `PROGRESS.md:225-237` already recorded what the *wrong* alternative costs:
  a prior 75-line prepend to the top of this file "silently invalidated anchors throughout
  this file's repo map and the plan," because `python/tests/test_compatibility_citations_resolve.py`'s
  structural check on `DECISIONS.md` only asserts a cited line is within the file's length —
  it does not re-verify content at that line the way the `ANCHORED`-tier checks on
  `COMPATIBILITY.md`/`PROGRESS.md` do — so a reorder that preserves file length passes clean
  while every citation above the insertion point silently points at the wrong paragraph. A
  tail-adjacent insertion inside Block B shifts almost nothing cited; a header prepend shifts
  everything. That asymmetry, not reader convenience alone, is why adjacency-near-the-tail is
  the right default and a top-of-file rewrite is not.

  Two corrections to the `ASSUMPTIONS.md` entry's own claims, found while verifying rather than
  trusting them: its blast-radius line ("a future pass would only need to move this entry, not
  rewrite it") is false — the entry's own prose carries three positional references to its
  neighbors, so moving it means rewriting it, not just relocating it. And "no citation depends
  on this entry's position" is too broad — the entry itself line-cites `DECISIONS.md:1220-1221`,
  `DECISIONS.md:1551`, and `DECISIONS.md:1952`, and `DECISIONS.md:1551` is itself the record of
  an anchor that broke once already when an earlier insertion moved it.

  **House rule going forward, narrower than bare "topical adjacency":** default is append at
  true EOF. The one exception is an entry amending or directly continuing an existing entry's
  own text, which may be inserted immediately after that entry — but only when the target sits
  below `DECISIONS.md:1980`. Never insert above that separator; never reorder Block A. A
  heading's date is the decision date, not a sort key — tail-side date inversions are expected
  going forward and aren't defects to fix later. This rule isn't written into the file's own
  header (`DECISIONS.md:1-7`) because doing so would itself shift every citation that targets
  this file by the line count of whatever gets added there; recording it here, appended at true
  EOF, shifts nothing.
- **Verdict:** Confirm placement; correct and narrow the stated rule and the two false claims.
- **Status:** CONFIRMED (2026-10-05). `ASSUMPTIONS.md:1284-1320`'s entry updated to match — see
  that file for the resulting `Status:` line.
- **Decided by:** Opus (low blast radius — cosmetic/organizational, no code or test depends on
  this entry's position — auto-settled per `/reconcile`'s Autonomy ladder, not escalated).

---

**Summary:** 1 entry reconciled, CONFIRMED as-is with its reasoning corrected and narrowed into
a house rule (append at true EOF; in-place insertion only for amendments to entries below
`DECISIONS.md:1980`). 0 changed in substance, 0 deferred, 1 settled without escalation. No
follow-up code work needed before the next `/ship`.

## 2026-10-18 — reconcile `plans/partner-registry-drift.md` and `plans/partner-newest-release.md` (7 entries)

Both plans are DONE and merged (#252 `179a7fa`, closes #203; #259 `05a084b`, closes #253). The `/sweep` of
2026-10-18 held them back from archiving only because these seven `ASSUMPTIONS.md` entries were still `UNCONFIRMED`.
None is a one-way door. All seven live in `scripts/check_registry_drift.py` and `.github/workflows/registry-drift.yml`,
a read-only checker, and each can be reversed inside one block of code. So each one got an independent Opus analysis,
and that analysis is the decision. Each analyst checked the `Chose` against the code and the tests that pin it, then
asked whether it is still the strongest long-term choice. All seven are confirmed as-is, and no analyst escalated.

Ranked by blast radius, highest first:

### One credential reads both registries
- **Evidence:** `.github/workflows/registry-drift.yml:119-123,174-196` resolve one token, the dedicated key with the
  org Cargo token as fallback. `scripts/check_registry_drift.py:253` derives the partner URL by swapping only the slug.
  Losing partner read gives exit 2 naming partner (`test_a_broken_partner_instrument_is_infrastructure_when_internal_is_clean`).
  The last 10 scheduled `registry-drift.yml` runs (2026-10-16 → 2026-10-18) all succeeded.
- **Analysis:** the check only asks whether a version is present. A separate partner-read secret would answer the
  same question and add one more thing to rotate and to leak. If partner ever gets its own access policy, the
  `partner_error` path flags the first run that needs a second secret, and adding it is a local change.
- **Verdict:** confirm. **Status:** CONFIRMED (2026-10-18). **Decided by:** Opus.

### A partner fault never hides an internal finding
- **Evidence:** `scripts/check_registry_drift.py:1831-1841` captures partner faults. `scripts/check_registry_drift.py:2079-2084`, `scripts/check_registry_drift.py:2155-2162` and
  `scripts/check_registry_drift.py:2308-2312` map the four cases. Tests at `scripts/test_registry_drift_gate.py:1747,3875,3898`.
- **Analysis:** exit 1 has to mean "a finding was delivered". Under "any fault ⇒ 2", one dead partner credential
  would blind every internal drift for as long as nobody rotated it. This rule matches how `_with_newest` treats a
  newest-question fault, so all three questions share one exit-code vocabulary. `plans/archive/partner-registry-drift.md:57`
  still states the original rule, but the plan's own deviation note at `plans/archive/partner-registry-drift.md:101-102` corrects it.
- **Verdict:** confirm. **Status:** CONFIRMED (2026-10-18). **Decided by:** Opus.

### When both registries are short, one issue is filed: the internal one
- **Evidence:** `scripts/check_registry_drift.py:2077-2086` routes the subject. `_partner_cell` (`scripts/check_registry_drift.py:1253-1275`) records
  partner's observed state. `PARTNER_DRIFT_TITLE` (`scripts/check_registry_drift.py:341`) gives partner issues their own suppression scope.
- **Analysis:** the build is stronger than the assumption needs. It reports partner as it really is, rather than
  assuming "missing from internal means missing from partner", and it flags a format internal serves but partner lacks
  as a separate promotion lag. One narrow gap remains: under a *suppressed* internal drift, a partner own-lag on a
  half-published version gets no issue. The newest-version question covers the release that actually shipped.
- **Verdict:** confirm. **Status:** CONFIRMED (2026-10-18). **Decided by:** Opus.

### A newest-version finding is never filed from a broken run
- **Evidence:** `scripts/check_registry_drift.py:2034-2047` handles a git-clock fault: it prints, exits by D3, and
  makes no gh call. `scripts/check_registry_drift.py:2292-2299` returns 2 when GitHub is down beside a newest drift.
- **Analysis:** a partial body would write the broken checkout's missing or wrong tag row into a durable issue. It
  would also break the invariant that no infrastructure fault reaches GitHub. The cost is about one cron period of
  delay, and the job stays red throughout. One wording nit: a comment in the outage handler words the exit-1 rule more
  narrowly than the git-fault path behaves. That is doc polish, not a task.
- **Verdict:** confirm. **Status:** CONFIRMED (2026-10-18). **Decided by:** Opus.

### Internal's `sort=-version` ordering is checked, never trusted
- **Evidence:** `NEWEST_QUERY` at `scripts/check_registry_drift.py:258-271` is pinned by
  `test_the_newest_query_is_pinned_word_for_word` (`scripts/test_registry_drift_gate.py:5155`). The ordering and
  floor guards are in `fetch_newest` (`scripts/check_registry_drift.py:930-946`), and every one of them raises `InfraError`, which means exit 2.
- **Analysis:** trusting the sort would let a misspelt parameter fall back to sorting by date and silently pick the
  latest upload. Paging every row makes the cost grow with history and proves nothing the canary and declared floors
  don't. The residual needs a server-side fault plus an out-of-order backfill, which is cheaper to accept than to close.
- **Verdict:** confirm. **Status:** CONFIRMED (2026-10-18). **Decided by:** Opus.

### The newest question's clock is internal's `uploaded_at`
- **Evidence:** `newest_upload_clock` at `scripts/check_registry_drift.py:1011-1031`. Strict parse in
  `_parse_upload_stamp` (`scripts/check_registry_drift.py:980-1008`). The skew guard reuses `CLOCK_SKEW_TOLERANCE_MINUTES` (`scripts/check_registry_drift.py:1893-1922`).
- **Analysis:** internal finishing its upload is exactly what promotion waits on. The clock comes from the same
  response as the newest version, with no dependency on tag depth or main's history. It can only file early, and the
  soft window absorbs that. A re-upload in place would delay a lag by at most one grace window, and this repo doesn't
  re-push versions.
- **Verdict:** confirm. **Status:** CONFIRMED (2026-10-18). **Decided by:** Opus.

### Offline runs check partner only when given a partner dump
- **Evidence:** `scripts/check_registry_drift.py:1778-1783` refuses a partner dump without an internal one.
  `scripts/check_registry_drift.py:1806-1823` and `scripts/check_registry_drift.py:2059-2060` handle and print NOT CHECKED, and the clean line at `scripts/check_registry_drift.py:2112-2118` never claims partner.
  `test_the_scheduled_run_never_passes_a_saved_response` (`scripts/test_registry_drift_gate.py:3016`) keeps the
  scheduled path online.
- **Analysis:** only the scheduled path files issues, and it never runs offline. Requiring both dumps would put a
  partner fixture into every offline test and hide the tested not-checked branch. An offline exit 0 also skips the
  newest question, and that is printed and pinned too (`scripts/test_registry_drift_gate.py:5464`).
- **Verdict:** confirm. **Status:** CONFIRMED (2026-10-18). **Decided by:** Opus.

---

**Summary:** 7 entries reconciled: 7 confirmed, 0 changed, 0 deferred, all 7 settled by Opus without escalation. No
code follow-up is needed before the next `/ship`. Both plans now meet the archive bar: every phase DONE, merged to
`main`, and no `UNCONFIRMED` entries left.

## 2026-10-18 — protocol pass 2026-10: scope, pins and the judgement calls (seam-sdk#265)

- **Scope is the scoped plan's items 1-15; B7 (P-256) is out.** The brief said items 1-9. Item 7
  requires `conformance/vectors.json` to be byte-identical to the runtime's, and that file now carries
  the commitment v3 digest and the self-attestation JWS, so items 10 and 11 come with it. Items 12 and
  13 are what a green PR against the branch needs, and 14-15 are docstrings. B7 needs nothing in this
  SDK (the scoped plan's "Checked, not needed") and is a separate later pass.
- **Runtime pin:** `protocol-pass-2026-10` @ `1ac5de5f8a50180bf0c4d6f4c0e9184f74fddc4c` (the contract freeze; first pinned at
  `e4c01ad`, re-pinned in the reland — see the entry below).
- **The TCT shape comes from the vectors, not the spec prose.** At the pin,
  `seam-commitment-digest.v3.md` still describes the digest travelling in `grants`. The vector's JWS
  carries `grants: ["aitp.attestation"]` and the digest in `ext["com.zer07labs.seam"]`, matching the
  owner plan's B5. All six implementations follow the vector.
- **The extended vectors file is `conformance/vectors_extended.json`**, the runtime's
  `conformance_vectors_extended.json` vendored whole under the runtime's own shape (keyed by case name);
  it replaces `record_digest_v3_extended.json`, and the readers changed shape with it.
- **`contract/wire-framing.json` stays `supported: 3`**, in lockstep with the runtime, which still
  dispatches `WIRE_FRAMING_VERSION: "3"` at the pin. The framing changes would justify 4 by that
  file's own rules; a bump must happen on both sides at once, so it is left as a cross-repo item.
- **Event field manifest +4 (`DecisionSealed` 14-17).** The gate refused the four new fields; they are
  carried, not waived: both streamed recomputes (`verify_streamed_record_digest`, TS twin) bind them
  under v4. The manifest was written after that, and the gate exits 0.
- **Live session ids carry a suffix.** P4 refuses short session ids, so every live test id gained a
  22+ character suffix. No client-side pre-validation was added: the helpers are opt-in, and the
  runtime is the authority.
- **CI pins.** `Makefile` `BUF_MODULE` → `buf.build/zer07labs/seam:git-1ac5de5f8a50180bf0c4d6f4c0e9184f74fddc4c` and
  `SEAM_RUNTIME_BUILD_REF` → the pin (timeout 45), precedent 0.45.0 (#237). Both revert at the un-pin.
  The label (runtime's `git-<sha>` convention, `main` untouched) was pushed 2026-10-18 from a
  `git archive` of the pinned commit, owner-approved; BSR commit `82b16f2b` (the first pin's label,
  `git-e4c01ad…`, was BSR commit `a8b6fbf15b0146058940ab032886ff0c`).

## 2026-10-18 — reland #270 and re-pin to 1ac5de5 (seam-sdk#265)

- **Why a reland.** #270 merged to `main` ahead of the runtime and was reverted (#271). This PR is the
  revert of that revert plus the re-pin, held as a draft for the release window (B11 order).
- **Pin frozen at `1ac5de5`.** Between `e4c01ad` and `1ac5de5` the proto gained
  `ContextBinding.receipt_key_status = 14` and a comment on `IssueChallengeRequest`;
  `seam_event.proto` and the hub goldens did not change. `conformance/vectors.json` and
  `vectors_extended.json` moved (only `context_digest_hex` and `digest_hex`) and are re-copied
  byte-identical; the other vendored vectors are byte-unchanged.
- **`receipt_key_status` is carried and framed, not interpreted.** The contract gate refused it (exit 6);
  the decision is in `contract/field-manifest.txt`. `context_digest_v4` / `contextDigestV4` are new:
  the spec says SDKs treat sub-digests as opaque, but `seam-verify` already recomputed
  `context_digest` for bundles, so Python and TS gain the same recompute for callers holding the
  bindings. Pinned against the runtime reference's four vectors in both languages.
- **Item 16 needs no new code.** `retry_after` already reads `RetryInfo` on any status, so an
  `UNAVAILABLE` `CHALLENGE_REFUSED` surfaces its delay; tests and docstrings now pin that. Go, Java and
  Kotlin have no admission or retry logic to change. The SDK still never retries (entry below).

## 2026-10-18 — reconcile the protocol pass assumptions (seam-sdk#265, 2 entries)

Both are reversible additive choices inside the SDK; neither is a one-way door, so Opus decided them.

### A load-shed is surfaced, never retried
- **Evidence:** no SDK verb retries anywhere (`python/seam_sdk/errors.py` maps `RESOURCE_EXHAUSTED` to
  `ResourceExhaustedError` with `retry_after`; TS `retryAfter`), pinned by `python/tests/test_error_details.py`
  and `ts/tests/error_details.test.ts`.
- **Analysis:** an SDK-internal backoff would hide load from the caller's own budget and deadline logic and
  would be the only retry loop in five SDKs. Carrying `RetryInfo` is the part only the SDK can do; when to come
  back is the caller's call. A bounded helper can be added later without breaking anyone.
- **Verdict:** confirm. **Decided by:** Opus.

### Opt-in id helpers, not client-side refusal
- **Evidence:** the runtime refuses a bad id with `INVALID_SESSION_ID` (observed live while lengthening the test
  ids), which arrives as `InvalidArgumentError` with `macp_code`.
- **Analysis:** pre-validating on every call duplicates the runtime's rule on the hot path and goes stale the day
  the runtime widens it; the cost of not doing it is one round trip on a caller bug.
- **Verdict:** confirm. **Decided by:** Opus.

## 2026-10-19 — un-pin the protocol pass (seam-sdk#265, B11 step 6)

- **Trigger:** seam-runtime#1365 (release train 0.48.0, protocol pass 2026-10) squash-merged as `32f8196`; its
  post-merge CI moved BSR `main` to commit `5442d8c273164707bd1fbf9076d33873`.
- **Evidence:** `git diff 1ac5de5f 32f8196` over `crates/seam-api/proto`, both vendored specs, both conformance
  vector files and `crates/seam-verify/tests/goldens` is empty, so the freeze and runtime `main` are the same contract.
- **Change:** `Makefile` `BUF_MODULE` back to the bare module; `.github/workflows/ci.yml` `SEAM_RUNTIME_BUILD_REF`
  back to `""` and the integration timeout back to 20; both `verify/docs` pin headers re-pointed to `32f8196`
  (precedent #244). The `git-<sha>` BSR labels pushed for the pins stay; they are inert.
- **Order:** agreed with the runtime coordinator (4' → 5 → 6): runtime CI tested this branch's pinned head `97eb017b`
  through `SEAM_SDK_REF`, then the runtime merged, then this un-pin. The SDK release (0.48.0) is cut by
  `release-on-runtime.yml` only after this merges. **Decided by:** owner (pre-approved).

## 2026-10-19 — Go ships the 0.48.0 train as `go/v0.48.1`, and `go/v0.48.0` is retracted

- **What happened:** the runtime's seam-release dispatch arrived before #272 merged. `release-on-runtime.yml`
  tagged `v0.48.0` and `go/v0.48.0` at `0953410`, which predates the protocol pass. The publish refused at
  `ci-ok`, so `v0.48.0` was re-cut on #272's merge `9690e25` and published (#276). `go/v0.48.0` could not
  move: proxy.golang.org and sum.golang.org already held it (`h1:CL6PaoCR…`), and a moved tag would give every
  Go consumer a checksum-mismatch error.
- **Options:** a Go-only `go/v0.48.1` with `retract v0.48.0`; waiting for the next runtime train; retracting only.
- **Verdict:** `go/v0.48.1` on main, with `retract v0.48.0` in `go/go.mod`. Go is one patch ahead of the
  runtime for this train only. The next runtime release tags `go/v{runtime}` as usual. **Decided by:** owner.

## 2026-10-19 — refresh-once on the credentialed reads and `report_outcome` (#275, post-onboarding Phase 1)

Plan: `plans/post-onboarding-sdk-asks.md` (Phase 1, B-SDK-REFRESH). Python (sync and aio) and TS. Go, Java and
Kotlin have no client and no ticket cache, so there is nothing to extend there.

### Supersedes the "never retries" line at `DECISIONS.md:2660`
- **What changes:** the 2026-10-18 entry says "The SDK still never retries". That was already loose, since
  `authorize` has always refreshed a rejected ticket once. From #275 the same single refresh also covers the
  five credentialed reads and `report_outcome`. What still holds without exception: a **load-shed**
  (`RESOURCE_EXHAUSTED`, `UNAVAILABLE` `CHALLENGE_REFUSED`) is never retried. That includes when it is the
  refresh's own admission, which propagates typed. No other status is retried, and no call is ever sent
  more than twice.
- **The old entry is left as written** (append-only); this entry is the current rule.

### D-READ-RETRY — refresh once, resend once, for the five reads and `report_outcome`
- **Chose:** on `UNAUTHENTICATED`, `get_escalation`, `session_status`, `get_decision`, `replay_decision`,
  `get_commitment_proof` (so `verify_decision`) and `report_outcome` refresh the signer's ticket through
  `authorize`'s coalescing `_refresh_ticket` / `refreshTicket` (adopt a ticket another caller already
  refreshed in, else invalidate and re-admit). They then re-sign the same request under the new ticket and
  resend exactly once. The shared helper is `_credentialed_call` (Python, sync and aio) / `credentialedCall` (TS).
  A rejected read and a rejected `authorize` on one AID share one re-admit (pinned by
  `test_mixed_authorize_and_read_rejections_coalesce_to_one_readmit_{sync,aio}` and the TS twin).
  `report_outcome` qualifies because it is idempotent by contract (`idempotency_key`) and exempt from the
  replay guard. The resent body is byte-identical (pinned by `test_report_outcome_resends_a_byte_identical_body`).
- **Alternatives:** (a) leave the reads one-shot and make every caller wrap them. That is the friction #275
  reported. (b) A read-local refresh that does not share `authorize`'s per-AID lock. That would give two re-admits
  per revocation where one suffices, which is the stampede the 2026-10 refresh fix removed.
- **Blast radius:** at most one extra admission handshake and one extra RPC per rejected call, each under the
  caller's per-RPC deadline, so the worst case is six deadline-bounded calls (the `authorize` bound). The
  change is observable: a caller that counted on the first `UNAUTHENTICATED` now sees it only on the second
  rejection. It is reversible behind the helper's `retry` flag.
- **Status:** DECIDED (plan, owner); implemented in Phase 1.

### D-NO-CRED-NO-RETRY — no resolved credential, no refresh
- **Chose:** with no `credential=` and no bound agent, nothing is signed and there is no ticket, so the call is
  sent once and its `UNAUTHENTICATED` propagates. No admission is attempted (pinned by
  `test_no_credential_means_no_refresh_and_no_retry` and `test_grpc_no_credential_is_one_call_zero_admits`).
- **Alternatives:** admit some identity to recover. There is none to admit as, and a deny plane refuses the bare
  read for exactly this reason.
- **Blast radius:** none beyond today's behaviour for unbound calls.
- **Status:** DECIDED (plan, owner); implemented in Phase 1.

### D-WRITES-EXCLUDED — `open_session`, `cancel_session`, `expire_session` get no retry
- **Chose:** these three stay one-shot. Nobody asked for a retry. `open_session`'s `UNAUTHENTICATED` may come
  from its single-use presentation, which a ticket refresh does not fix. A repeated terminal transition has no
  dedupe evidence. In Phase 1 the seven `submit_*` verbs are also still one-shot, because D-SUBMIT-RETRY is
  Phase 2. The guard `test_the_ten_writes_still_make_exactly_one_call` (Python, sync and aio) and its TS twin
  pin all ten at one call. Phase 2 narrows that guard to these three.
- **Alternatives:** retry every credentialed write. That would resend a terminal transition without
  idempotency evidence.
- **Blast radius:** a caller of these three still handles a rejected ticket itself. Adding a retry later is
  additive.
- **Status:** DECIDED (plan, owner); implemented in Phase 1 by leaving these verbs on the one-shot path.

## 2026-10-19 — refresh-once on the seven `submit_*` steps (#275, post-onboarding Phase 2)

Plan: `plans/post-onboarding-sdk-asks.md` (Phase 2). Python (sync and aio) and TS, through the Phase 1 helper
(`_credentialed_call` / `credentialedCall`) with `retry=True`. Go, Java and Kotlin have no client.

### D-SUBMIT-RETRY — the seven `submit_*` steps refresh a rejected ticket once and resend the same body
- **Chose:** on `UNAUTHENTICATED`, `submit_proposal`, `submit_vote`, `submit_evaluation`, `submit_objection`,
  `submit_commit`, `submit_approval_request` and `submit_ballot` refresh the signer's ticket (the same coalesced
  per-AID refresh as D-READ-RETRY), re-sign the **same request object** under the new ticket, and resend
  exactly once. Safety rests on four runtime facts (plan, *What the runtime guarantees*):
  1. a refused credential has no effect — the credential layer refuses before the handler, so no engine step,
     audit append, outbox row or debit is reachable (fact 1);
  2. the replay digest is burned in that same layer, so a resend must be re-signed under a different ticket —
     which the refresh guarantees (fact 2);
  3. credentialed writes are single-use, so an application's own resend of a write that already landed is
     refused as `request_replayed`, which surfaces as the uniform `UNAUTHENTICATED` (fact 6);
  4. the engine dedupes a step by content — `message_id = SHA-256(session‖sender‖type‖payload)`, and `usage`
     is not in the payload — so the refreshed resend of that write applies nothing (fact 7).

  Within one SDK call the retry cannot double-apply (1). Across calls, the laundering path — lost response →
  app resend → `request_replayed` → refresh → resend → engine dedupe — ends where the spec's own prescribed
  client retry (`authorize.v1.md`, "retry a write under a fresh ticket") ends: success, no second effect.
  Proven live against `seam-grpc` in the credential-only posture:
  `test_submit_retry_lands_once_and_resends_are_deduped` and `test_submit_retry_debits_the_vote_exactly_once`
  (`python/tests/test_integration.py`) and their two TS twins (`ts/tests/integration.test.ts`). The proof is
  the **exactly-once debit**: one vote is sent three times (the third with a different `usage`) at 600 tokens
  each, and the same flow resolves under a 1000-token hard limit but suspends under a 600-token one — a
  second debit would have tripped the 1000 gate. The commit's `approve_count == 1` is NOT independent
  evidence: the mode allows one vote per voter, so it would read 1 even if the resends had been applied.
  Dedupe is therefore proven live for **`submit_vote` and `submit_commit` only** (the commit's identical resend
  is refused as a replay, refreshed, and returns the sealed id). The other five verbs rely on the same engine
  path — `Precheck::Duplicate` in `macp_modes` — which is **unverified at source** here.
- **Two observable consequences, documented on every `submit_*`** (shared paragraph `_SUBMIT_RETRY_NOTE` in
  Python, inline in TS), in the README and in `COMPATIBILITY.md`:
  - `SessionStep` has no disposition, so "deduped" cannot be told from "applied". A duplicate of a
    **non-resolving** step returns `decision_id`, `policy_enforcement` and `collective_outcome` all unset. A
    resend after the session **sealed** (resolved, cancelled or expired by a client call) takes the sealed
    early return: the sealed `decision_id`, **no `collective_outcome`**, `policy_enforcement` only if the
    session is `sealed_attestable`. After a retried write, read `get_decision` for the outcome. Pinned live by
    the resolving-commit resend in `test_submit_retry_lands_once_and_resends_are_deduped` and by
    `test_submit_retry_after_client_seal_returns_sealed_id` (the session cancelled between rejection and
    resend); the SDK's pass-through by the unit twin of that name.
  - A deduped resend whose `reason` trips the boundary guard appends one more `boundary.data_flagged` audit
    row. That is already true of an application's own resend; not a correctness issue.
- **A swept session** (or one with an Expire/Cancel seal pending) refuses the resend `FAILED_PRECONDITION`
  (`session_not_open`); it propagates typed and is not retried
  (`test_submit_retry_failed_precondition_propagates_typed_and_is_not_retried`). The live twin
  `test_submit_retry_after_sweeper_expiry_raises_failed_precondition` is **skipped with its reason**: the session
  TTL is the runtime's fixed 30 min, with no override, so no session can be swept between a rejection and its
  resend.
- **Alternatives:** (a) **invalidate, then raise** — not materially safer: the caller's own retry crosses the
  identical path to the identical dedupe. It stays reachable as `retry=False` (the flip-back point is the
  explicit `retry=True` at each call site). (b) **No retry and no invalidate** — the dead ticket stays cached
  until 80% of its TTL (up to ~240 s on the 300 s default), so every write fails that long while the reads
  self-heal. (c) **Detect `request_replayed` client-side** and answer it differently — impossible: every
  ticket failure carries one byte-identical message (fact 3), by design.
- **Blast radius:** a rejected step costs at most one extra admission handshake and one extra RPC, each under
  the caller's deadline. A caller that relied on the first `UNAUTHENTICATED` from a step now sees it only on
  the second. A caller that resends a step after a lost response now gets success (deduped) instead of
  `UNAUTHENTICATED`, and must read `get_decision` rather than trust `collective_outcome` on that response.
- **Status:** DECIDED (plan, owner); implemented in Phase 2.

### D-WRITES-EXCLUDED — narrowed to its three verbs
- The Phase 1 guard `test_the_ten_writes_still_make_exactly_one_call` is now
  `test_the_three_excluded_writes_still_make_exactly_one_call` (Python, sync and aio) and its TS twin asserts
  the non-retrying set **is** `{OpenSession, CancelSession, ExpireSession}`. The reasoning in the Phase 1
  entry stands unchanged.

## 2026-10-19 — the bootstrap file records its `aid` (#274, post-onboarding Phase 3)

Plan: `plans/post-onboarding-sdk-asks.md` (Phase 3, B-CORE-FACTS SDK half). All five languages.

### D-AID-RECORD — new files carry `"aid"`; a recorded `aid` is verified only when present
- **Chose:** every writer (`create_identity_file`, `createIdentityFile`, `identity.CreateIdentityFile`,
  `IdentityFile.create` in Java and Kotlin) appends the derived AID as the last key, `"aid"`, and keeps
  `version: 1`. Every full loader, after its existing checks (version, `seed_hex`, required fields), refuses a
  present `aid` that is not a string matching `^aid:pubkey:ed25519:[A-Za-z0-9_-]{43}$` (`"aid is malformed"`;
  that covers empty, `null`, numbers and lists) or that differs from the seed-derived AID (`"recorded aid does
  not match seed_hex"`). A file without `aid` loads unchanged and is never rewritten. Python and TS pin the
  exact bytes against `ts/tests/fixtures/identity_v1_aid_python.json` (Python's real writer with the seed
  pinned; TS's `identityFileBody`); Go, Java and Kotlin pin key order and the `aid` value, since their
  serializers differ in whitespace and escaping. Backward compatibility is checked, not argued:
  `test_a_file_that_records_aid_loads_in_the_pre_aid_release` loads the `f1d112d` `python/seam_sdk/identity.py`
  as `seam_sdk._identity_f1d112d` and reads the new fixture through it. The loader is vendored byte-exact as
  `python/tests/fixtures/identity_f1d112d.py.txt` and pinned by its git blob id, so the test also runs in CI's
  shallow clone.
- **Alternatives:** (a) a version-2 schema — breaks every older loader for an additive fact. (b) a
  `public_key_hex` key — the AID *is* the encoded public key and is what consumers display, so `aid` needs no
  crypto to read back. (c) a sidecar `.pub` file — a second custody artefact. (d) backfilling existing files —
  rewriting a secret file is a custody operation for its own issue (Open question 4).
- **Blast radius:** on disk this is a one-way door, but additive and ignorable: every loader since #201 ignores
  unknown keys. Observable: a created file has six keys, not five, and a hand-edited or mismatched `aid` is now
  refused by the full loader. seam-adapters (#262) is told the schema gained an optional key.
- **Status:** DECIDED (plan, owner); implemented in Phase 3.

## 2026-10-19 — read a bootstrap file's facts without a signing key (#274, post-onboarding Phase 4)

Plan: `plans/post-onboarding-sdk-asks.md` (Phase 4, B-CORE-FACTS SDK half). All five languages.

### D-FACTS-API — a second loader returning a capability-free value type
- **Chose:** a separate loader, `load_identity_facts` (TS `loadIdentityFacts`, Go `identity.LoadIdentityFacts`,
  Java/Kotlin `IdentityFile.loadFacts`), returning `IdentityFacts` with exactly four string fields: `agent_id`,
  `tenant`, `endpoint`, `aid` (each language's naming idiom). It never constructs an `Agent`. On a file that
  records `aid` it returns that value as the file's **claim**, shape-checked but not verified, and the seed is
  never hex-decoded. The full loader remains the verifier. Every docstring says so, and a test pins that a
  mismatched `aid` is returned by the facts loader and refused by the full loader.
- **Alternatives:** (a) a `public_only=True` flag on the full loader, which gives one function two return types.
  (b) Make `LoadedIdentity.agent` lazy, which keeps a signing path reachable from the value. (c) Verify the
  recorded `aid` in the facts loader too, which needs the seed decoded and the public key computed on every
  call, so the facts loader is no longer seed-free on new files.
- **Blast radius:** additive, with new names on every public surface (Python `__all__`, the TS root export
  list, Go's `identity` package, Java's nested record, Kotlin's top-level data class). A consumer that displays
  facts can show a hand-edited `aid`. One that will sign must load with the full loader, which refuses it.
- **Status:** DECIDED (plan, owner); implemented in Phase 4.

### D-LEGACY-AID — a file without `aid` gets one derived transiently
- **Chose:** for a pre-#274 file the facts loader decodes the seed, derives the Ed25519 public key, and returns
  only `aid_from_pubkey(pub)`. The key never leaves the call and no `Agent` is built. So `aid` is a required
  string on `IdentityFacts`, never optional.
- **Alternatives:** (a) return `aid=None` for legacy files, which pushes a crypto step onto every consumer.
  (b) Refuse legacy files, which breaks every file written before #274. (c) Backfill `aid` into the file on
  read, which rewrites a secret file and is a custody operation (Open question 4).
- **Blast radius:** the seed is decoded for legacy files only. The no-decode test covers files that record
  `aid`; the same test shows a legacy file does decode.
- **Status:** DECIDED (plan, owner); implemented in Phase 4.

### D-FACTS-CHECKS — one shared validator, same checks, same order, same messages
- **Chose:** each language has one private validator (`_read_and_validate`, `readAndValidate`) that both
  loaders call. It resolves, reads and parses the file and requires an object. It then checks `version`, then
  `seed_hex` (a string of length 64, else the "64 hex chars" message; then `^[0-9a-fA-F]{64}$`, else
  `"seed_hex is not valid hex"`). Then it checks the required fields and shape-checks a present `aid`. It
  returns `seed_hex` as an opaque string, so only the full loader, and the facts loader on a legacy file, decode
  it, through one hookable decoder per language (Python `_decode_seed`, TS `seedCodec.decodeSeed`, Go
  `decodeSeed`, Java/Kotlin `IdentityFile.seedDecoder`). A parametrized test per language asserts both loaders
  refuse each bad file with the identical message.
- **Alternatives:** (a) a lighter facts validator, which lets a file load for display that the signer refuses.
  (b) Decode the seed in the validator, which breaks no-decode for files that record `aid`.
- **Blast radius:** one observable change, in Python only. A 64-character seed containing whitespace (e.g.
  `"00"*31 + "  "`) was refused with the "64 hex chars" message, because `bytes.fromhex` skips whitespace and
  decoded it to 31 bytes. It is now refused with `"seed_hex is not valid hex"`. The file is refused either way.
  TS, Go, Java and Kotlin already said "not valid hex". The plan's own example, `"00 "*21 + "0"`, already
  failed with "not valid hex" before this change, since the trailing lone digit makes `fromhex` raise. Both
  inputs are tested, and `test_a_whitespace_seed_changed_message_and_only_message` pins the old message
  against the vendored f1d112d loader.
- **Status:** DECIDED (plan, owner); implemented in Phase 4.


## 2026-10-19 — reconcile the post-onboarding coalesced-refresh assumption (#275, 1 entry)

A reversible, SDK-internal retry bound; not a one-way door, so Opus decided it.
**Decided by:** Opus (/reconcile, reversible tier).

### A coalesced refresh can hand a caller an already-dead ticket; it fails typed rather than refreshing again
- **Assumption:** when a credentialed call adopts a ticket another caller just refreshed in and that ticket is
  also rejected, the single resend fails with `UnauthenticatedError`; there is no second refresh
  (`ASSUMPTIONS.md`, "A coalesced refresh can hand a caller a ticket that is already dead").
- **Evidence:** `python/seam_sdk/client.py` `_refresh_ticket` (adopt-if-different under the per-AID lock) and
  `_credentialed_call` (refresh once, resend once); the `aio.py` twins; `ts/src/client.ts` `refreshTicket` /
  `credentialedCall` (adopt-if-different plus `admit`'s in-flight map). Pinned by
  `python/tests/test_credential_refresh.py` (`test_a_second_rejection_propagates_typed`, the four
  `test_grpc_n_concurrent_rejected_*_coalesce_to_one_readmit_*` tests).
- **Analysis:**
  - *Refresh storms.* The adopted ticket being dead means revocation is still in progress, i.e. the admission
    endpoint is under the most load it will see. A second refresh per caller turns N callers into up to 2N
    admit attempts on exactly that endpoint; even coalesced, it doubles the serialized lock-hold chain. The
    current bound (one admit attempt per caller, at most six wire calls per verb, identical to `authorize`) is
    the property worth keeping.
  - *Retry amplification.* Callers routinely wrap SDK calls in their own retry. An inner 2-refresh loop under
    an outer N-retry loop multiplies admits; a single inner refresh keeps the product predictable.
  - *Recovery.* The adopter's failed resend leaves the dead ticket cached, so its next call sends once more on
    it, is rejected, and `_refresh_ticket` now finds `current == failed` and re-admits fresh. Recovery is
    automatic on the next call at the cost of one extra rejected send; no caller-side invalidation is needed.
  - *Frequency.* The failure needs a second revocation inside one refresh round trip, which outside a genuine
    revocation storm does not happen; inside one, surfacing typed is the correct signal.
  - *Reversibility.* Moving to a bounded second refresh later would only turn some typed failures into
    successes: no signature, type or exported name changes, so it is additive and non-breaking. Tightening
    back after loosening would not be, which favours starting at the tighter bound.
- **Verdict:** confirm as written. No code change. A bounded second refresh stays available as an additive
  change if production evidence shows adopters failing outside revocation storms.
- **Status:** CONFIRMED (2026-10-19).

## 2026-10-27 — partner-gated distribution is intended; `build-agent-ingress` closes (sweep)

- **Question:** `plans/build-agent-ingress.md` §D required that "a stranger, with no access to any private
  repo" could evaluate Seam end to end. Every path today needs partner credentials: a private BSR module,
  Cloudsmith `internal`/`partner`, and a private `seamd` image. Build a public evaluation path, or amend the DoD?
- **Decision:** amend the DoD. **Partner-gated distribution is the intended model.** The partner compose,
  quickstart and nightly quickstart CI in `seam-adapters/compose/` satisfy the amended DoD. A public
  evaluation path, if ever wanted, is a new product decision with its own plan, not residue of this one.
- **Also settled:** §B (the MCP server) is superseded by the `seam-mcp` repo. seam-sdk#40 was transferred
  to zer07labs/seam-mcp#27, now closed. With §A and §C already shipped (`seam-adapters` PR #42), the plan
  is archived, and so is `consolidation-2026-08-14.md`, whose only surviving backlog was §B and §D.
- **Decided by:** owner (interactive, /sweep 2026-10-27). Reversible: reopening a public path means
  writing a new plan, and nothing here deletes or blocks one.
- **Status:** CONFIRMED (owner).

## 2026-10-27 — DPoP proof inputs are restricted to printable ASCII (plans/archive/operator-dpop-signer.md)
- **Assumption:** no real management call needs a non-ASCII `htu`, `jti` or `aud`. Every SDK refuses one
  locally, so the signed JSON is byte-identical across the five encoders by construction.
- **Analysis (Opus, /reconcile):**
  - The vendored spec does not require ASCII (the vendored `docs/specs/mgmt-dpop.md` bounds `jti` only as "non-empty, at most 256 bytes"). The SDK
    only produces proofs, so being stricter than the spec is safe.
  - The runtime accepts any non-empty `SEAM_RUNTIME_AUD` (seamd reads it with only a non-empty filter),
    but every deployed value is ASCII (`seam-runtime`). A compact-JWS token is base64url.
  - All five SDKs apply the same rule with the same messages.
  - Loosening later is additive.
- **Decision:** confirm. A small correction was applied in the same change: the URL refusal now says to
  percent-encode any other character and to send to that same encoded URL, in all five SDKs.
- **Decided by:** Opus (reversible tier).
- **Status:** CONFIRMED.

## 2026-10-27 — a `DpopError` base with `DpopKeyError` for key and binding faults (plans/archive/operator-dpop-signer.md)
- **Assumption:** callers want to tell "this key or token can never work" apart from "this one call's input
  is out of range". Every local refusal is a `DpopError` (Python `ValueError`, Java/Kotlin
  `IllegalArgumentException`, Go `ErrDpop`, TS `Error`), and key or binding faults are its subclass
  `DpopKeyError` (Go `ErrKey`, which also matches `ErrDpop` under `errors.Is`).
- **Analysis (Fable, /reconcile):** the classification is the same in all five SDKs (bad `aud` string, a
  non-JWS token and a nil key were spot-checked), each SDK's idiom matches its existing local-fault errors,
  and the base class keeps a later signer-side error additive. Nesting under `SeamError` is a non-breaking
  widening that no consumer needs yet. Recommended: confirm as-is, and widen the `DpopKeyError` docstrings
  to the full cause list (docs only).
- **Decision:** confirm as-is. The docstrings were widened in the same change.
- **Decided by:** owner (interactive, one-way door: a public exception contract in five SDKs).
- **Status:** CONFIRMED.

## 2026-10-28 — /reconcile for plans/archive/record-explain.md (seam-sdk#273)

### Q1: an unknown verdict inside a recorded seal attestation raises
- **Assumption:** `seal_attestation_of` / `sealAttestationOf` raise `UnknownCollectiveVerdictError` (with the view's `decision_id`) on an UNSPECIFIED or unknown verdict under RECORDED + COMMIT. Unknown availability and seal reason never raise.
- **Analysis (fresh Opus):** the proto makes the attestation's growth policy "normative, as CollectiveVerdict's" (seam.proto:1111-1113), and that policy routes an unrecognized verdict to FailPolicy, never to allow (:527-529). Degrading to `None` would drop that signal. The sealed path uses the same decoder as the immediate response (`python/seam_sdk/_seal.py:157-158` → `python/seam_sdk/_collective.py:174`). The raise is narrow. seam-mcp P4b needs one `except` to still show the rest. Loosening to `None` later is additive.
- **Decided by:** Opus (reversible tier). **Verdict:** CONFIRM. **Status:** CONFIRMED.

### Q2: record reads send no `x-seam-clearance`
- **Assumption:** no clearance option on `get_decision` / `getDecision`; a restricted record reads `CLEARANCE_DENIED`.
- **Analysis (fresh Opus):** P4b reads only the partner's own records under its own identity, and no consumer asks for restricted reads. The proto returns `CLEARANCE_DENIED` on the view, never an error (seam.proto:1101-1104). A keyword-only Python argument or a TS `opts` field can be added later without breaking callers. The deferral is in `DEFERRED.md`.
- **Decided by:** Opus (reversible tier). **Verdict:** CONFIRM. **Status:** CONFIRMED. **SUPERSEDED 2026-11-20** by #384 (the record reads now take an opt-in clearance; see "#384: clearance on the decision reads" at the end of this file).

## 2026-10-29 — No version-comparison helper beside `server_info` (plans/archive/server-info.md, Q2)
- **Assumption:** the one consumer parses versions itself, so the SDK returns the string verbatim and validates nothing.
- **Analysis (Opus):** seam-mcp parses in `common/src/seam_mcp_common/compat.py` (PEP 440 normalisation, its own refusal, a bundled matrix) and today reads the version from CP discovery, not the SDK. An SDK helper would be a second parser across five languages that could disagree on pre-release ordering. Adding one later is purely additive.
- **Decided by:** Opus (reversible tier). **Verdict:** CONFIRM. **Status:** CONFIRMED.

## 2026-10-29 — `server_info` returns a plain string (plans/archive/server-info.md, Q1)
- **Assumption:** `ServerInfoResponse` stays single-field, so `server_info() -> str` / `serverInfo(): Promise<string>` is the right public shape.
- **Analysis (Fable):** confirm. Precedent: multi-field responses return raw pb, single scalars unwrap (`issuer_aid`). The runtime owner decided on 2026-10-28 to serve only the version on this unauthenticated read (`seam-runtime/crates/seamd/src/build_info.rs:3-6`), although `commit()` exists. A new field cannot arrive silently, because `contract/field-manifest.txt` pins the surface and the gate exits 6. seam-mcp needs only the string. Strongest counter: the RPC name is generic, so a reversal would leave a `str` verb beside a future raw-response verb.
- **Decided by:** the owner (one-way door: public API). **Verdict:** CONFIRM, plain string. **Status:** CONFIRMED.

## 2026-10-29 — CI's integration lane does not pass an expected runtime version (plans/archive/server-info.md, Q3)
- **Assumption:** CI cannot know the runtime version it lifts, so only the local live run asserts exact equality.
- **Analysis (Opus):** the `seamd:main` lift is a moving tag, and `seam-grpc` has no `--version` flag. The SDK version is no proxy (0.63.1 ↔ 0.63.0). The from-source branch could read `workspace.package.version` with tomllib, but `SEAM_RUNTIME_BUILD_REF` is empty, so the branch never runs and a step there would be untested. The release-time local run asserts equality.
- **Decided by:** Opus (reversible tier). **Verdict:** CONFIRM; the trigger is the next PR that sets `SEAM_RUNTIME_BUILD_REF`, which adds the tomllib export to `$GITHUB_ENV`. **Status:** CONFIRMED.

## 2026-10-29 — /reconcile over every remaining UNCONFIRMED entry (14)

Ranked by blast radius. The two possible one-way doors (a public exception API, and an external registry action) went to Fable and then the owner. The other twelve were analysed by fresh Opus agents in four topic groups, and each conclusion is the decision.

### `SeamRpcError` carries trailing metadata as normalized pairs
- **Analysis (Fable):** confirm. seam-adapters consumes exactly this shape (`transport_grpc.py` `_wire_trailers`, `_seam_error_info`) and relies on the `None`/`()` distinction. The SDK's own `reason`/`error_metadata`/`macp_code`/`retry_after` read the same pairs. Storing the grpc object would have put `grpc.aio.Metadata` into adapters' `__reduce__` path for nothing.
- **Decided by:** the owner (one-way door: public API). **Verdict:** CONFIRM. **Status:** CONFIRMED.

### Cloudsmith 0.7.39–0.7.43 stays installable (both entries)
- **Analysis (Fable):** confirm. Issue #43 closed on 2026-09-05 with this band out of scope. partner never held it. No consumer resolves into it (adapters `>=0.62.0,<0.63`, mcp `==0.62.0`, aegis via agent-core). The band could not be re-read on internal, because no Cloudsmith token was in the session. The trigger moves from #43 to the 2026-08-31 entry above: a consumer newly arrived on the band.
- **Decided by:** the owner (an external registry action). **Verdict:** CONFIRM, no quarantine. **Status:** CONFIRMED.

### Runtime-behaviour claims (`tool_input` canonical bytes; JCS `10**21`; `policy_enforcement_of` presence list)
- **Analysis (Opus):** seam-runtime origin/main `11ec62cb` settles all three. `validate_input` deliberately checks the digest pair, not canonicalization. `jcs_integer_faithfulness_table` pins `1e+21`, and the authorize spec endorses refusing unfaithful integers. seam-runtime#526 closed via #564, and a runtime test pins the presence sites; the SDK docstring already reflects #561.
- **Decided by:** Opus (reversible tier). **Verdict:** CONFIRM ×3. **Status:** CONFIRMED.

### Repo process (`plans/` outside the citation guard; appending workstreams to `PROGRESS.md`)
- **Analysis (Opus):** `plans/` holds only archived plans, so guarding it buys churn and nothing else. PROGRESS.md grew to 10 workstreams with the guard holding throughout. The PROGRESS trigger is replaced by "a stale workstream read as current state on a resumed run".
- **Decided by:** Opus (reversible tier). **Verdict:** CONFIRM ×2. **Status:** CONFIRMED.

### SDK caller and API choices (TS export list; duck-typed integers; `toJSON`; `engines.node >=20`)
- **Analysis (Opus):** no consumer reaches any of these paths, and each choice keeps the languages agreeing. The export-list entry's premise was stale: both DTOs already reach the root through `export *`, so the entry was corrected rather than just confirmed. Node 20's end of life is a separate floor-raise question, a breaking change not decided here.
- **Decided by:** Opus (reversible tier). **Verdict:** CONFIRM ×4 (one with a corrected premise). **Status:** CONFIRMED.

### Gate and test coverage
- **RPC manifest covers one package.** Analysis (Opus): the contract gate exits 0, and `seam.event.v1` declares no services; the exit-7 tripwire stays the trigger. Verdict: CONFIRM. **Status:** CONFIRMED.
- **Java/Kotlin do not read the `exp` vector.** Analysis (Opus): JDK 17 is available and CI runs both JVM legs, so the "no JDK" trigger is moot. The source still matches the rule, and no divergence is shown. Writing the test is new work, not a defect fix. Verdict: DEFER. **Trigger:** the next change to either file's `exp` handling. **Status:** UNCONFIRMED.
- **Decided by:** Opus (reversible tier).

## 2026-10-30 — `now_millis` is removed from the admin clients, not kept as a dead parameter (seam-sdk#315)
- **Context:** runtime 0.67.0 (code-health A1, seam-runtime#1557) removed `ErasureRequest.now_millis` and `RetentionRequest.now_millis` and reserved the tags. Over gRPC it ignores a stale tag; over HTTP it rejects the key with 422. The regenerated stubs no longer carry the field, so the hand-written clients failed on the v0.67.0 commit (#317).
- **Chose:** remove the parameter. Python callers passing `now_millis=` get a `TypeError` before any call is made. In TS, `opts` moves into the freed positional slot, so a stale `nowMillis` argument or a five-argument call fails to typecheck.
- **Rejected:** keeping a deprecated parameter that is silently ignored, because a time override that does nothing is worse than a loud failure. Keeping a placeholder positional slot in TS would leave a permanent dead argument to protect untyped JS callers that pass `opts` fifth.
- **Evidence it is safe:** no sibling consumer calls these methods with a run time. seam-control-plane refuses the key in its own proxy (`src/http/routes/mgmt.ts`); seam-adapters, seam-mcp and seam-aegis never pass it.
- **Decided by:** Opus (forced by the contract; nothing to choose but the error shape). **Status:** CONFIRMED.

## 2026-10-31 — seam-sdk#316 reconcile (plans/verify-a4-parity.md)

### Test helpers (v4 seals from the spec; one shared `attest_entry_digest`)
- **Analysis (Opus):** confirm both.
  - `verify/tests/support/mod.rs` imports only `base64` and `sha2` and writes its own framing. No test imports a `seam_verify::` digest or framing function, so the tests are not circular. D-035's clean-room intent holds.
  - The framings are proven against the runtime-produced vectors (`entry_vectors.rs`), not against the helper.
- **Decided by:** Opus (reversible tier: tests only). **Verdict:** CONFIRM ×2. **Status:** CONFIRMED.

### `mod entry` stays private
- **Analysis (Opus):** confirm.
  - Only the verdicts are re-exported. Nothing in the README, DECISIONS or the plan promises a public preimage API.
  - D-043 makes the preimages a transcription that expires with seam-runtime#1561, so publishing them would freeze something meant to retire. Opening the module later is additive.
- **Decided by:** Opus (reversible tier). **Verdict:** CONFIRM. **Status:** CONFIRMED.

### seam-verify 0.5.0 public API additions
- The additions: `verify_authenticity_by_tenant_with`, `UNCOVERED_ENTRY`, `Uncovered::describe()`, and `#[non_exhaustive]` on `AuthOptions`, `IssuerReport` and `Uncovered`.
- **Analysis (Fable):** confirm; reversible at low cost, so it dropped a tier.
  - 0.5.0 is unpublished.
  - The crate goes to Cloudsmith only.
  - No sibling repo depends on `seam-verify` (the runtime's crate is `seam-verify-internal`, `publish = false`).
  - Under 0.x semver a reshape costs one minor bump.
  - The shape is consistent with every existing `Result<_, String>` entry point. `describe()` must be public because the binary links the library as an external crate.
  - A typed error enum would be an orthogonal break and is no cheaper now.
- **Decided by:** Opus on Fable's analysis (not a one-way door). **Verdict:** CONFIRM. **Status:** CONFIRMED.

## 2026-11-02 — BP-2 outcome fields on the hand-written clients (plans/outcome-reward-metrics.md)

- **D-W3-1 — merge order.** The proto has carried the fields since 0.71.0, so this PR is green against BSR main
  on its own. But any runtime tag stamps an SDK release, so the PR merges only once seam-runtime#1591 (0.73.0,
  BP-2c) is green and final. The vendored `seam-event.v1.md` is pinned `tracking feat/bp-2c`, and the runtime's
  squash-merge turns that pin into a notice rather than a red, so the release commit's CI stays green. If
  `release-on-runtime` refuses anyway, re-run it by hand with `workflow_dispatch` at 0.73.0. **Decided by:** Opus (reversible).
- **D-W3-2 — `report_outcome` keeps returning `bool`.** The `ReportOutcomeResponse.wire_features` echo is not
  surfaced, because changing the return type would break every caller. The supported check is
  `server_wire_features()` before sending, per `wire-features.md`. **Decided by:** Opus (additive; a richer return can be added later).
- **D-W3-3 — `observed_at` accepts an aware `datetime` / `Date` or integer ms.** A naive `datetime` is refused
  rather than guessed. Values are truncated to the ms, never rounded, matching the runtime's u64 ms. **Decided by:** Opus (still-private API shape, pre-release).

## 2026-11-04 — v0.74.0 re-cut after a refused publish (#332, #334)

- **D-W13-1: move the root `v0.74.0` tag; leave `go/v0.74.0` in place.** This is a one-time exception to the
  rule in `release-on-runtime.yml` that a tag which never published cannot be re-cut.
  - **The problem.** `v0.74.0` sat at ba7c78c, and that commit's own vendored spec failed `spec pin` against
    live runtime main. A re-run there could never go green.
  - **Why the exception is safe here.** The rule exists for two things:
    - **The Go proxy's cache.** index.golang.org showed `go/v0.74.0` was never fetched. The `go/` tree is also
      byte-identical between ba7c78c and the fix commit 2eeeeca, so `go/v0.74.0` stays put and no Go checksum
      can change.
    - **Published bytes.** Nothing was ever published under 0.74.0, so no registry artifact is replaced.
  - **Result.** Root `v0.74.0` was re-pushed at 2eeeeca, and publish run 41898305455 was green end to end.
  - **When it applies again.** Only when the same three facts hold: no artifact under that version in any
    registry, the Go index has no fetch of `go/vX.Y.Z`, and `go/` is unchanged. Otherwise, take the next
    runtime version.
  - **Decided by:** the owner (one-way door), 2026-11-04.
- **Process gap, not fixed here.** The runtime 0.74.0 train (#1600) amended `seam-event.v1.md` with no SDK
  pre-vendor, so the release commit's CI was always going to fail `spec pin`. A train that touches the spec
  needs a seam-sdk re-pin PR merged right after the runtime merge and before the dispatch (the same order as a contract train).

## 2026-11-05 — `ci.yml` push runs on main only; superseded PR runs are cancelled

- **D-CI-PUSH-MAIN: `push:` is `branches: [main]`, with no `tags:`.** A bare `push:` ran the full suite twice for
  every push to a PR branch and once more per release tag (`v*` and `go/v*` each fire a push event). Over
  2026-10-19..11-05 `ci` push runs cost $20.81, of which $7.84 was on main; the rest (feature branches and the
  `v0.74.0` tags) was about $15, roughly $26 a month.
  - **Why tags are not kept.** No `ci.yml` job reads a tag or a branch ref. The two consumers of `ci-ok`,
    `publish.yml`'s `ci-green` and `release-on-runtime.yml`'s main-is-green gate, read it by commit SHA, and the
    release commit is pushed to main before it is tagged, so its main push run supplies that `ci-ok`. The
    `v0.74.0` re-cut (D-W13-1) tagged 2eeeeca, a commit merged to main through #334, so it had a main run too.
  - **What would break it.** Tagging a commit that was never the head of a main push (an intermediate commit
    of a multi-commit push) now finds no `ci-ok`, and `ci-green` times out and refuses. That fails closed;
    tag a commit that was the head of a main push. `ci.yml` has no `workflow_dispatch:`, so CI cannot be
    started on an arbitrary commit by hand.
  - **Required checks.** The `main` ruleset requires only `ci-ok`, which every `pull_request` run reports.
- **D-CI-CONCURRENCY: cancel superseded `pull_request` runs only.** The group is the PR ref for `pull_request`
  and the run id for everything else, so a main push never cancels or replaces another main push's pending
  run. A shared group with `cancel-in-progress: false` would still drop a pending run when a newer one queues,
  leaving that commit without a `ci-ok` for the release gates.

## 2026-11-08 — BP-8 `AllocationView` on the SDK (plans/bp8-allocation-view.md)

- **D-BP8S-1 — carry the field, and decode it.** `DecisionRecordView.allocation` (tag 13) is wired into both
  hand-written clients as `allocation_of` / `allocationOf`, not just recorded in `contract/field-manifest.txt`.
  BP-9 will start writing the trailer with no wire change, and a client that already decodes it then needs no
  release. **Decided by:** Opus (additive public surface, mirrors `SealAttestation`).
- **D-BP8S-2 — the seal attestation's reading rules, unchanged.** Absent means `None`/`undefined`. `UNSPECIFIED`
  and any unknown availability read `"UNRECOGNIZED"` (the proto's normative WITHHELD growth policy). The payload is
  read only under `RECORDED`, whatever else the wire carries. Nothing raises: the allocation has no fail-closed
  enum, so there is no raising path. **Decided by:** Opus (the proto states the rule; the SDK only follows it).
- **D-BP8S-3 — `mode` stays a raw string; `budget_epoch` keeps full uint64.** The proto gives `mode` no enum and no
  growth policy, so a closed set here would break on the first new mode. `budget_epoch` is an `int` in Python and
  a `bigint` in TS, never a `number`. **Decided by:** Opus (reversible: a typed accessor can be added later).
- **D-BP8S-4 — `RECORDED` without the inner message reads `allocation = None`.** Recorded as A-BP8S-1; absence
  makes no claim, which is the fail-closed direction. **Decided by:** Opus, pending `/reconcile`.
- **D-BP8S-5 — AC6 is proved with a real exported bundle, not with vendored trailer bytes.**
  `verify/fixtures/evidence-bundle/allocated/` is the runtime's own export at 3645c10f2. Its provenance and the one
  export-only patch are in `verify/tests/bundle.rs`. The trailer is commitment plaintext that `verify/` never
  sees, so vendoring `ALLOCATION_TRAILER_HEX` would prove nothing about the verifier. **Decided by:** Opus.
- **D-BP8S-6 — J3 train 2's `decision_point` / `allocation_unit` request fields are out of scope.** They wait for
  J4-a. Only the read-side `AllocationView` ships here. **Decided by:** the plan (seam-experiments
  `joint/shared-substrate.md` §J3).

## 2026-11-08 — CI-cost pass 2: the smallest runner that fits (docs/ci-cost.md)

- **D-CI-RUNNER: every `ci.yml` job but `integration` runs on `blacksmith-2vcpu-ubuntu-2404`**, as do
  `registry-drift.yml` and `framework-coinstall.yml`. Each job finishes in under a minute on 4vcpu and bills one
  started minute, so 2vcpu halves the rate: about $8 a month off the ~$26 left after #336.
  - `integration` stays on 4vcpu: a cache miss builds `seamd` from source under a 45-minute timeout.
  - `publish.yml`, `release-on-runtime.yml`, yank and promote are untouched. `ci-ok`'s `needs` and the required
    check set are unchanged.
  - A job that regularly crosses 60 s on 2vcpu bills 2 minutes; move that one job back. The PR run's durations
    are in `docs/ci-cost.md`.
  - **Decided by:** Opus (reversible, one label per job).
- **D-CI-PATHS: no path filter.** There is no merge queue, so the brief's `merge_group.base_sha` filter has
  nothing to attach to. The `pull_request` analogue (a `changes` job gating go, java, kotlin, verify and
  verify-msrv) saves about 145 min per 30 days (≈$1 a month after D-CI-RUNNER). It would add skip-means-success
  logic to `ci-ok`, which `publish.yml` and `release-on-runtime.yml` read by SHA as a full-suite green, and the
  Python suite reads across the whole repo, so it could never gate the expensive jobs. Revisit if a merge queue
  is adopted. **Decided by:** Opus, logged as A-BP8S-2 pending `/reconcile`.

## 2026-11-08 — BP-8 reconcile (plans/bp8-allocation-view.md)

### A-BP8S-1 — RECORDED without the inner Allocation reads `allocation=None`
- **Analysis (Opus):** confirm.
  - The proto states the inner message is present iff RECORDED, and states a reading rule, not a FailPolicy, so raising has no basis.
  - `seal_attestation_of` already reads an absent collective under RECORDED+COMMIT the same way, so one rule holds across both decoders.
  - Absence makes no claim: a caller that tests `view.allocation is not None` gets the fail-closed answer.
- **Decided by:** Opus (reversible tier: one documented branch in two decoders). **Verdict:** CONFIRM. **Status:** CONFIRMED.

### A-BP8S-2 — no CI path filter
- **Analysis (Opus):** confirm. There is no merge queue to filter. The `pull_request` analogue saves about $1 a month and puts skip-means-success logic into the `ci-ok` the release workflows read by SHA. Adding it later is one PR.
- **Decided by:** Opus (reversible tier: CI config). **Verdict:** CONFIRM. **Status:** CONFIRMED.

## 2026-11-10 — aegis-v2 D7: sibling-quotes no longer verifies seam-aegis

- **Decision:** remove seam-aegis from the sibling-quotes gate, its App-token scope, and the verified
  compatibility consumer table. A demo app's dependency pin is not a platform compatibility promise.
  seam-adapters remains checked, including its SDK constraint and editable-source caveat.
- **Decided by:** owner, aegis-v2 D7 (wave A0). Historical references remain unchanged.

## 2026-11-18 — publish seam-verify 0.5.0

- **Decision:** publish `seam-verify` 0.5.0 to Cloudsmith internal by the manual `publish-verify` dispatch
  (run 44221756900, main `421eb40`). 0.5.0 had been in `verify/Cargo.toml` since #321 (2026-10-31) and
  never dispatched. `plans/verify-a4-parity.md` named the dispatch an owner step. It is the first
  published verifier with entry recompute, the uncovered refusal under `--issuer`, and `session_cancelled`
  (#378). The previous published verifier was 0.4.0.
- **Why now:** the RT3 sequencing (runtime dormant → verifier covers `session_cancelled` → control plane
  grants `session:cancel`) assumed a published verifier. Tag pushes never publish the verifier, so
  SDK v0.94.0 alone did not provide one.
- **Decided by:** owner, 2026-11-18 (interactive prompt). One-way: a published crate version is permanent.

## 2026-11-19 — RT4 `requester`: Python and TS wire it, the enum is request-only (#381)

- **Decision:** carry `OpenSessionRequest.requester` (runtime 0.95.0). Python (sync and aio) and TS take an
  optional id and send `{REQUESTER_KIND_HUMAN, id}`, and validate it locally against the runtime rule
  without echoing it. Go, Java and Kotlin carry it through the stubs only, since they have no session
  builders (the cert-ref precedent).
- **The enum-value refusal:** `RequesterKind` appears in no response message, so the fail-closed verdict
  readers the gate names (`_collective.py`, `errors.py`) cannot receive it. No change there is the correct
  answer, not an omission. If a response ever carries `Requester`, the field gate refuses again at that
  message's field, which is the moment to add a reader.
- **Kind surface:** the clients take the id only. HUMAN is the only kind the runtime accepts. Another kind
  would be an additive parameter, so taking a kind now would expose a value the runtime refuses.
- **Decided by:** Opus (reversible tier: additive optional parameter). **Verdict:** CONFIRM. **Status:** CONFIRMED.

## 2026-11-19 — `SessionStep.decided_value` (runtime 0.98.0, seam-runtime#1785): carried through the stubs, no wrapper

- **The field:** `optional string decided_value = 7` on `seam.api.v1.SessionStep`. It is set only on the step whose
  commit applied this call's own commitment envelope and freshly sealed the session, with the same presence rule as
  `collective_outcome`. Every other step withholds it, including a resubmit, a seal retry, a non-fresh seal and the
  expiry seal. seam-adapters core reads it from the step instead of calling `ReplayDecision` (seam-adapters#296).
- **Decision:** the SDK carries it. Every hand-written `submit_*` wrapper returns the generated `SessionStep`
  unchanged, so the field reaches callers in all five languages with explicit presence: Python `HasField`, TS
  `decidedValue === undefined`, and Go/Java/Kotlin `Has…`. A wrapper would only re-encode presence the stub already
  states correctly, and an empty string is a real sealed value, so the SDK must never collapse absence into `""`.
- **Pinned by:** `python/tests/test_commit_supersedes.py` (sync and aio) and `ts/tests/unit_plumbing.test.ts`.
  Each test checks that a present value, an empty value and an absent value stay distinct.
- **Decided by:** Opus (reversible tier: additive optional response field). **Verdict:** CONFIRM. **Status:** CONFIRMED.

## 2026-11-20 — `SeamAdmin.CancelSession`, the gRPC tenant stop (runtime 0.102.0, RT3/#1771): wired into both admin clients

- **The verb:** `rpc CancelSession(AdminCancelRequest) returns (AdminCancelResponse)` on `SeamAdmin`. It is the gRPC
  twin of `POST <mgmt>/v1/sessions/:id/admin-cancel`: an operator cancels a live session, and the runtime seals a
  `Cancelled` record after one chained `session_cancelled` audit entry. It needs the `session:cancel` scope, and it is
  destructive (a fresh `jti` per call, burned on first use).
- **Decision:** Python `SeamAdminClient.cancel_session(session_id, reason, *, tenant="", namespace="")` and TS
  `SeamAdminClient.cancelSession(sessionId, reason, {tenant, namespace})`. Each returns the generated
  `AdminCancelResponse` unchanged.
  - **One call, no retry.** The DPoP interceptor mints the fresh `jti` per call, and a retry under a destructive verb
    is exactly what the burned `jti` exists to refuse.
  - **No local validation of `reason` or the both-or-neither scope rule.** The runtime owns both rules and answers
    `INVALID_ARGUMENT`. A local copy would drift from the server's bound.
  - **Named like `resume_session`,** the other management-plane session verb. It lives on the admin client, so it never
    collides with the data-plane `SeamClient.cancel_session` (a participant's own cancel); the docstrings say which is which.
- **Not added:** Go/Java/Kotlin carry the verb through their stubs only. Those SDKs have no hand-written admin client,
  as with every other `SeamAdmin` verb.
- **Pinned by:** `python/tests/test_admin.py` (wire shape, empty scope), `ADMIN_CALLS` deadline tables in
  `python/tests/test_lifecycle_and_timeouts.py` and `ts/tests/unit_plumbing.test.ts`, and the TS wire test.
- **Decided by:** Opus (reversible tier: additive wrapper). **Verdict:** CONFIRM. **Status:** CONFIRMED.


## #384: clearance on the decision reads (2026-11-20, plans/384-clearance.md)

- **Context:** the runtime reads the caller's decrypt clearance from `x-seam-clearance` on `GetDecision`,
  `ReplayDecision` (0.101.0+) and `GetCommitmentProof`, mapping absent or unknown to `Public`. The SDK sent none (#273
  Q2, above), so a restricted record could be neither replayed nor explained. This supersedes Q2.
- **D1, GetDecision is included** alongside replay and proof in Python and TS. Q2's deferral was about exactly that
  read, and leaving it out would let the SDK replay a record it cannot explain. Go/Java/Kotlin helpers are per call.
- **D2, a closed set validated client-side before any RPC** (admission included): `Public`, `Internal`,
  `Confidential`, `Financial`, `Pii`, `Phi`, exact and case-sensitive. An unknown value would silently become
  `Public` at the runtime: fail-closed but undiagnosable. Errors: Python `ValueError`, TS `InvalidArgumentError`, Go
  `ErrClearance`, Java/Kotlin `IllegalArgumentException`.
- **D3, the default is byte-identical:** no header, and Python metadata stays `None` / TS headers `undefined`.
- **D4, `Public` is sent when asked for,** not elided, so the wire matches the caller's request.
- **D5, Java/Kotlin:** a `Clearance` enum with `parse` and `interceptor()`, which removes any earlier value before
  putting its own (one header, however interceptors stack). Not `MetadataUtils` (grpc-stub is test-only here) and not
  `CallCredentials` (that is for auth).
- **D6, Go:** package `go/clearance`, `NewContext(ctx, c)` copies the outgoing metadata and `Set`s the key (replaces,
  never appends); per call, so no channel-wide interceptor.
- **Caveat recorded in COMPATIBILITY.md:** honoured only on an `allow` subject-header plane; `deny` and peer-cert
  planes strip it. Not part of the #508 signature.
- **Decided by:** Opus (reversible tier: additive opt-in surface, default unchanged). **Status:** CONFIRMED.

## 2026-11-21 — `SessionStep.selection`, the live option-selection view (runtime 0.105.0, seam-runtime#1834, #399): carried through the stubs, no wrapper

- **The fields:** `optional SelectionView selection = 8` on `seam.api.v1.SessionStep` (field 7 is `decided_value`) and
  `message SelectionView { bool has_winner = 1; string winner_proposal_id = 2; }`. The runtime sets it on every step of a
  selection session, from the open response on, and on no other session. `has_winner` is the selection rule's verdict over the
  entries accepted so far, with no scores or per-option counts. Presence means "this is a selection session", never "the
  threshold is met". It is not sealed.
- **Decision:** the SDK carries it. Every hand-written session wrapper in Python (sync and aio) and TS returns the generated
  `SessionStep` unchanged, so callers read it with presence: Python `step.HasField("selection")`, TS
  `step.selection !== undefined`. Go, Java and Kotlin have no session client, so their generated stubs carry it as is.
  This follows the `decided_value` precedent above. A wrapper would only re-encode presence the stub already states.
- **Not verifier input:** the view is a live, unsealed hint. The winner a verifier trusts is the one `verify_selection` /
  `verifySelection` recomputes from the sealed `SelectionRecord` (`Commitment.selection = 12`). All six ports have done that
  since 0.90.0 / 0.104.0, against `conformance/selection_rule_v1_vectors.json`, which #1834 left byte-identical.
- **Pinned by:** `python/tests/test_selection_view.py` (wire field 8 from hand-encoded bytes; sync and aio presence) and
  `ts/tests/unit_plumbing.test.ts` (wire round trip; `submitProposal` presence).
- **Decided by:** Opus (reversible tier: additive optional response field). **Verdict:** CONFIRM. **Status:** CONFIRMED.

## 2026-11-21 — `seam.event.v1` tags 28 `flow_ref` and 29 `chain` (Flows W1 R3, CL C6): carried through the stubs, decoded in W2

- **The fields:** `FlowRef flow_ref = 28` and `ChainRef chain = 29` on `SeamEvent`. Both are top-level messages:
  `FlowRef { string flow_id = 1; uint64 rev = 2; string env = 3; }` and
  `ChainRef { string flow_id = 1; string env = 2; uint64 seq = 3; uint32 kind = 4; }`. Nine manifest lines in all.
  They are UNSEALED: no digest, checksum or signature covers them (the runtime's `seam-event.v1.md` §Flow attribution).
  There is **no writer until W4**. In W1 and W2 every emitted event has both absent.
- **Tag 30 is not a field yet.** `seam-event.v1.md` reserves it by a comment only, for `ChainManifest chain_manifest`
  in chain_bundle v2. It is neither a placeholder field nor proto `reserved`, so the stubs carry nothing and there is no
  manifest line to write. The W1 exit test's "tags 28–30" is therefore met by 28 and 29 plus the reservation. Tag 30
  gets its own decision when chain_bundle v2 lands.
- **Decision:** ADOPT into `contract/event-field-manifest.txt`. The generated Python and TS stubs carry both fields
  as-is. This is the SDK's HUB Q2 role: it is not a golden holder, and this manifest decision is how it takes tag 28.
- **Why no hand-written decoding in W1:** `seam.event.v1` has no hand-written client layer here. What carries it is
  `verify/`, as for `PolicyDenied` above, and the verifier's treatment is specified work for W2:
  - A9 decodes tag 28 and keeps it **out of** `with_identity()`, unlike tags 25 and 27. Two copies differing only in
    `flow_ref` are a `FLOW_REF_CONFLICT` warning, not a forgery.
  - A9/C4 also decode tag 29 and check `chain.seq` by walking.

  W1 is safe without them. The JSON envelope structs (`verify/src/wire.rs`) do not use `deny_unknown_fields`, and prost
  skips unknown tags, so an event carrying either field still decodes. A tag 29 cell `ChainRef` can arrive as an empty
  message (`EA 01 00`), which prost skips as an unknown length-delimited field. And until the W4 writer, no event
  carries either field anyway.
- **Gate shape:** both messages are top-level and `ChainRef.kind` is a `uint32`, not an enum. So
  `assert_event_surface_preconditions` (exit 7: zero enums, zero nested messages) holds. Before this change,
  `STREAM=1 EVENTS=1 ./scripts/check-contract.sh` exited 8, naming these nine lines in both languages. After it,
  against the BSR following seam-runtime#1847 (01a09caf, the hub H3 re-vendor that landed both tags), it exits 0.
- **Vendored spec re-pinned** in the same change: `verify/docs/seam-event.v1.md` is now the runtime's file at
  01a09caf, verbatim, so the `spec-pin` job stays green.
- **Decided by:** Opus (reversible tier: additive, unsealed, writerless fields; the decode work is already planned in
  client-surfaces A7/A9). **Verdict:** ADOPT. **Status:** ADOPTED.

## 2026-11-22 — Flows W2 readers: commitment digest v6 + Gate block v1 in six ports, flow attribution, keyed chains (plans/flows-w2-clients.md)

- **Scope:** CL A18 (v6 in Python, TS, Go, Java, Kotlin, `verify/`), S4/A7 (`flow_ref_of`), S5/A9 and RTC C4
  readers in `verify/`. Readers only: the runtime writes v5 and no event carries tags 28/29 until W4.
- **One cross-port rule for absent trailers (decided at integration):** the five ports first differed —
  Go/TS framed field 11 from a `governing_doc_sha256` given beside absent trailers, Python refused absent
  trailers, Java/Kotlin/Rust read them as none. Settled on the last: under v6, fields 10-12 come from the
  trailers only, absent trailers are a record with neither trailer, and any value beside them must agree.
  It is the spec's VG1 ("never framed from a value beside the body") applied uniformly, and it is the
  strict side: relaxing later is additive, tightening later would break callers. Pinned in each port's
  signed-vector test.
- **Same strictness in every port, beyond the spec text:** `trailers` carries only `0x05`/`0x06` (other
  markers refuse; field 9 still comes from the selection block as in v5); under v6 a stated
  `certificate_digest` refuses (field 10 is only a recomputed Gate digest); `verify_tct` keeps v5's
  one-namespace `ext` rule, while selection on its own tolerates other namespaces (the vector's
  `ext_v6_beside_other_namespace` row).
- **Deferred, with the blocker:**
  - A7 in Go, Java and Kotlin: none of those modules compiles against generated stubs (their CI jobs run
    no codegen), so there is no `SeamEvent` type to take — CL A17 (generated stubs per language).
  - A7's record overload and the proto-to-v6 mapping: `seam.api.v1` has no `flow_ref`, `Commitment.gate`
    or `Commitment.env` yet.
  - S5 (v), `flow_ref.env` against the v6-sealed env: the event stream does not carry the record's env
    (S13/S16).
  - C5 (attestation v3, manifest helpers), tag 30, keyed-chain anchors and the full V-checks: chain_bundle
    v2 and W5.
  - The signed v6 vector carries no sealed voter records, so its cases verify over the published
    explanation digest; each port pins that passing the entries fails closed.
- **Decided by:** Opus (reversible tier: additive verify-side code, v5 byte-unchanged, no contract change).

## 2026-11-22 — Runtime 0.112.0's ten `seam.api.v1` fields (Flows W2 R3, seam-runtime#1850): carried, `flow_ref` read

- **The fields:** `Commitment.gate = 13` (`GateRecord { bytes body = 1 }`, the exact `0x05` body) and
  `Commitment.env = 14`; `FlowAssertion { flow_id, env }` as `expected_flow` on `OpenSessionRequest` (11) and
  `RunDecisionRequest` (9); and `seam.event.v1.FlowRef flow_ref` on `DecisionRecordView` (14), `SessionStep` (9)
  and `WhoAmIResponse` (5). The runtime sets none of them in this release.
- **`flow_ref` (three lines): WIRED.** `flow_ref_of` (Python) / `flowRefOf` (TS) take the three api messages
  as well as `SeamEvent`, which closes the A7 record overload W2 deferred. Same reading: attributed, unsealed,
  absence normal. Python refuses a message outside the carrier set with `TypeError`, so a wrong object never
  reads as "no flow".
- **`Commitment.gate` / `env`, `GateRecord.body`: carried through the stubs, no wrapper yet.** No writer
  exists, and the v6 verifiers already take the raw trailers. Mapping `gate.body` and `env` into those
  trailers is a byte-level choice (`GateRecord.body` is a number array over HTTP but lowercase hex in the
  evidence bundle and seam-verify, A-FW2-3), so it lands with the writer wave, against a real v6 record.
- **`expected_flow`, `FlowAssertion`: carried through the stubs, no client parameter.** The proto says a
  client sends it only to a runtime that announces `flow_assertion` in discovery, and no runtime does yet. A
  parameter now would send it to runtimes that do not announce it. It is wired when discovery announces it.
- **Gate:** before, `STREAM=1 EVENTS=1 ./scripts/check-contract.sh` exited 6 naming these ten lines; after,
  it exits 0.
- **Decided by:** Opus (reversible tier: additive fields, no writer, no contract change here).

## 2026-11-22 — `seam-verify` chain_bundle v2: chain key version, genesis v2, FlowRef version (Flows W4 train 1, seam#264)

- **What:** `verify/` reads the train-1 freeze (seam-runtime#1864 @ 9223b384, hub seam#264): the
  `ChainKey` version part (`P("")` for 0, else `P(u32le(version))`, framed last), the genesis domain
  `seam.audit.chain-genesis.v2`, the refusals `live_key_has_version` / `sandbox_version_missing`, tag 28/29
  `version` fields, and `flow_ref_sandbox_version_missing` at decode. Pinned by the hub's vectors (sha256
  matches `contract/golden-manifest.json`).
- **Only `verify/` changes.** No other port has a chain key, and `flow_ref_of` (Python/TS) returns the
  `FlowRef` message as-is, so `version` arrives with the next `make generate` once the runtime publishes
  the event proto to the BSR. That regeneration will make `check-contract` exit 8 on the new event fields.
  It is a decision for whoever regenerates, not a chore.
- **`CHAIN_MANIFEST` is a recorded gap, not modelled.** The vendored spec gains the kind. Its payload check
  is W5 multi-chain verify, so `modelled_kinds_are_pinned_to_the_spec` names it in `RECORDED_UNMODELLED`
  and the verifier discloses it as unverified content. Attestation v3 and erasure certificate v2 are also
  W5.
- **A sandbox `flow_ref` without a version refuses the event**, as the runtime reader does. A missing
  JSON member already refused it, so this follows the existing rule.
- **Decided by:** Opus (reversible tier: reader-side code following a frozen, hub-pinned contract).


## 2026-11-23 — `seam.event.v1` W4 surface (chain_bundle v2, runtime 0.115.0, seam-runtime#1897): carried, not verified

- **The fields:** 36 manifest lines, now in the BSR after seam-runtime#1873 landed. They cover `SeamEvent.chain_manifest`
  (tag 30), the `ChainManifest`, `ChainManifestEntry`, `ChainHead` and `ErasureItem` messages, the attestation v3
  fields on `ChainHeadAttestation` (`chain_kind`, `env`, `flow_id`, `stream_id`, `version`), the erasure certificate v2
  fields on `ErasureCertificate` (`erased_items`, `heads`, `held_items`, `stream_id`), and `FlowRef.version` /
  `ChainRef.version`. Before: CI's `STREAM=1 EVENTS=1 check-contract` exited 8 on these lines (Python). After, against
  the BSR, it exits 0.
- **Decision:** ADOPT into `contract/event-field-manifest.txt` as **carried, not verified**. The generated stubs carry
  them as-is. `verify/` reads `FlowRef`/`ChainRef.version` (chain_bundle v2, #416). It does not check attestation v3,
  erasure certificate v2 or chain manifests. Whether it will is a W5 decision, and nothing here pre-empts it.
- **Same change:** `verify/src/entry.rs` adds `hold_carried` to `seam.audit.legal-hold.v1`, matching the vendored spec
  (df24d05c) and the runtime verifier. The gate's `probe_event_field` stops using `grep -q` under `pipefail`: the
  bigger TS extraction made `sort` die of SIGPIPE, and CI then read `AuditEntryEvent.actor` as ABSENT (exit 2).
- **Decided by:** owner (flows leader relay, 2026-11-23). **Verdict:** ADOPT, carried-not-verified. **Status:** ADOPTED.

## 2026-11-23 — Flows W5 clients: served v6 commitments verify (#420); seam-verify 0.6.0 with `--chain` (#421) (plans/flows-w5-clients.md)

**#420: the served projection IS the trailers, rebuilt; no runtime contract change.** The issue offered
two remedies: count the served projection as the trailers, or have the runtime serve raw trailers on
`Commitment`, which is a published-API change. We took the first, because it is exact rather than an
approximation. `GateRecord.body` is the `0x05` body byte for byte, and the `0x06` body v2 is fully
determined by `(doc, env)` (`0x02 ‖ doc ‖ presence ‖ F(env)`). So the rebuilt run is the sealed run, and
the signed-vector tests assert that byte for byte in every port.

VG1 still holds. Fields 10-12 come only from a trailer run that every v6 decode rule reads:
- the Gate digest is recomputed over the body;
- a stated `gate_digest`/`certificate_digest` beside it must agree, so with no body it refuses;
- `gate_env_binding` holds.

Nothing served is trusted, because each value lands in the digest the TCT signs. Two consequences:
- The rebuild is v6-only. Under v5 the doc is framed from `governing_doc_sha256` beside, exactly as
  before, and a served Gate block or env refuses (`v5_refuses_gate_block` / `v5_refuses_env`).
- A projection beside raw trailers is refused in every port (`served_projection_beside_trailers`;
  Python and TS fail the TCT), so there is never a second source to reconcile.

Rust has no served-commitment caller (`verify_commitment_tct` takes trailers explicitly; `bundle`
verifies v5), so it gains the helper only, for parity. Reversible: helpers and fields are additive.

**#421: `--chain` filters on the key's fields as carried, and keeps every entry whose key is invalid.**
That way an entry with an invalid tag-29 key fails the run under `--chain` exactly as it would without
it, never silently dropped. A selection with no events, or one that spans two streams, exits 1.

Attestation v3 under `--issuer` stays "carried, not verified". It is about 150-250 lines plus a
per-chain authenticity fan-out, and matching the runtime's `--issuer` rule also needs `CHAIN_MANIFEST`
verification. The runtime spec still marks v3 "NO WRITER YET". It was not cheap, so it is not in this
release.

**v6 voter-vector step 3** was already done in seam-runtime #1859 (`SEAM_SDK_REF` 14cf4ceb,
`FIXTURE_PAIRS` row for `commitment_digest_v6_voter_vector.json`). The vector is byte-identical on runtime
main, at that pin, and here. seam-sdk has nothing left to do for it.

## 2026-11-24 — Flows W5 pre-vendor for seam-runtime#1910 (0.117.0): `CHAIN_MANIFEST` domain v2 verified in `verify/` (plans/flows-w5-prevendor-1910.md)

**Carry and verify tag 30, including `tenant_len`/`tenant_head` (D-163).** The event-field gate refused the two
new fields (exit 8), which is the decision #88 asks for. `verify/` now models the payload and checks it in
the integrity walk: structure, the entry digest recomputed from its fields (envelope `Internal`), the
D-163 position (`tenant_len` = `chain.seq`, `tenant_head` = `prev_checksum`, tenant chain), and V7 over
the walked chains. The hand-written clients have no chain verifier, so they carry the fields only in the
generated stubs. Reversible. The integrity walk here is stricter than the runtime's in four ways: the
structural rules, the `Internal` classification, the entry-digest recompute (the runtime checks all three
under `--issuer` only), and the tag-30 kind binding (not in the runtime's `check_kind_payload` at rt#1910).
The reason: the fields V7 and D-163 read must be the ones the chain commits to. An honest writer passes
all four.

**The signature is a library check, not a CLI one.** `manifest::verify_signature` checks it against a
pinned issuer and is pinned by the runtime vectors. The CLI still refuses `--issuer` over keyed chains,
because attestation v3 is not verified here (DECISIONS 2026-11-23). V9 `CHAIN_UNDECLARED` and V10 are not
ported: V9 needs a manifest in every flow-env window, and the existing keyed-chain vectors carry none.

**`--chain` skips V7** (`verify::chain_selected`): the chains a tenant manifest lists are outside a
one-chain selection by construction, so V7 there would refuse every selected tenant chain.

**Not carried: `fixtures/seam_event_descriptor.json` and `golden_seam_events_pb.b64`.** Nothing in this
repo reads either.

**Merge order: after rt#1910, not before.** The contract job builds stubs from BSR `main`, which gains
fields 10/11 only when #1910 merges and pushes. Before that, CI's event gate refuses the manifest lines
(stubs MISSING them, exit 8). A merge before the runtime is impossible on green, and a merge without the
manifest lines would turn main red at the BSR push and lose the dispatch. This is the order DECISIONS
2026-11-04 names for a spec-touching train: merge right after the runtime merge, then re-fire the
dispatch if it was refused. Locally, against `a196a6c1` (`make generate-local` from an export), the full
gate set is green and `STREAM=1 EVENTS=1 ./scripts/check-contract.sh` exits 0. Decided by: Opus
(reversible), under the waves flows W5 brief.

## 2026-11-26 — Authorize D2 verifier row (`plans/authorize-d2-verify-policy-deny.md`, seam-sdk#453)

Opus-settled, reversible.

- **The D2 vector is a second golden, not a re-capture of `entry_domains.jsonl`.** Runtime `stream()` @
  `08503f90e` no longer writes `ciphertext_evicted` (retention E0 retired the archiver), and the verifier still
  accepts that domain for older chains. Replacing the file would leave that domain without a runtime vector.
  `entry_domains.d2.jsonl` is pinned beside it and is the first runtime-produced S-3 entry stream here.
- **seam-verify 0.8.0, not 0.7.2.** Main carries unpublished breaking verifier changes since 0.7.1 (#438,
  #441, #445, #448), so this is a pre-1.0 minor. It stays internal-only (`promote-to-partner.sh` allowlist).
- **"All languages" is the Rust verifier only.** No other lane recomputes (b′) audit digests. The D3 kind
  removal and the R5 `call_sig` v4 / `RefusalUnrecorded` work are later waves of #453.
- `verify/docs/evidence-bundle.v1.md` is re-vendored in the same PR. Runtime E0 (#2101) made it stale on main,
  and the currency gate would otherwise fail this PR.

## 2026-11-27 — Authorize D3 (seam-runtime#2118): `REFUSAL_UNRECORDED` drops the burned ticket and is retryable

**The question.** The cross-repo spec's first draft said the SDK should not route `REFUSAL_UNRECORDED`
through `with_session_retry` and should not drop the ticket. The runtime disagrees with that by construction:
`authorize.rs` `replay_guarded` burns the request proof at admission, and the only un-burn (`forget`) covers a
failed durable burn. So a replay-guarded write refused `REFUSAL_UNRECORDED` has already spent its signature.
A retry under the same ticket re-signs the same bytes and is refused `request_replayed`, which is not
retryable. The refusal would then be permanent in practice, and the caller would never get an answer.

**The call (approved by the waves leader, seam-runtime-31; the runtime spec was corrected to match at
`5a204622c`: the runtime's error-model spec and its cross-repo SDK plan for Authorize D3, line 18).**
- It is matched on `FAILED_PRECONDITION` + `ErrorInfo` reason `REFUSAL_UNRECORDED` only, never on the message.
- It is `is_retryable` / `isRetryable` on its `RetryInfo`, with no session-lease semantics
  (`is_session_unavailable` stays false).
- The Python and TS clients drop the burned ticket on replay-guarded writes exactly as for `TENANT_MOVING`.
  The drop now keys on `is_retryable`, so a fourth retryable reason cannot be added without it.
- It is never an allow. No fail policy runs the action on it, and the runtime never sends it as
  `UNAVAILABLE`/`INTERNAL`, which a FAIL_OPEN client would treat as an allow.

**The leader's acceptance.** A test per language shows the retry carrying a new ticket and never meeting
`request_replayed`: `python/tests/test_refusal_unrecorded.py` (sync and aio, every guarded verb) and
`ts/tests/unit_plumbing.test.ts`. Go, Java and Kotlin ship no ticketed client, only the routing predicates,
so they carry predicate tests only.

**Two more calls in the same change.**
- `SEAL_REASON_EXPIRE_MAX_AGE` (retention E2a, seam-runtime#2112) is wired into the seal-attestation names
  and `contract/field-manifest.txt`. BSR main already carries it and SDK main was red on the enum gate
  against it, so it is a blocker for this PR, not scope creep. The SDK carries it because a sealed session's
  attestation must name why it sealed, not read `UNRECOGNIZED`.
- `PolicyDenied/*` and `SeamEvent/policy_denied` leave `contract/event-field-manifest.txt`. The tag is
  reserved upstream, and the cutover resets history, so no SDK path decodes it.

## 2026-11-26 — TCT `jti` bound to the chained record (seam-sdk#461, seam-runtime#2122 P4)

Security fix, reviewed by Fable before merge. The API choices below are Opus-settled and reversible.

- **The `jti` match is an exact string compare** against the lowercase hyphenated `derived_uuid` the
  runtime mints. The runtime parses both sides as UUIDs; the SDK is stricter, so a token the runtime
  accepts could only be refused here if the runtime minted a non-canonical spelling, which it never does.
  Fails closed.
- **`decision_id` is a required companion of `sealed_at_ms`** in every evidence-grade API. Python and TS
  verify `false` when exactly one of the two is given, rather than silently degrading to the `iat`-only
  check. Go, Java and Kotlin take both positionally. `verify_decision` / `verifyDecision` pass the
  `decision_id` they were called with, so their signatures do not change.
- **`decision_id` is the chained payload's record id, never `Commitment.id`**, and it is never taken from the
  manifest. The vector pins this (`commitment_id_is_not_the_record_id`).
- **`seam-verify` 0.10.0**, a pre-1.0 minor: the library signatures of `verify_tct_sealed_at` /
  `verify_commitment_tct_sealed_at` change. It follows 0.9.0 (Authorize D3, #460).
- **Merge order:** after seam-runtime#2122 (merged as `1603764cb`; the vendored `evidence-bundle.v1.md` is pinned there).

## 2026-11-28 — `call_sig` v4 replaces v3 (runtime R5a, seam-runtime#2076)

A DESIGN record. The waves leader (seam-runtime-31) settled the release questions. The API choices are
Opus-settled and reversible.

- **No v3 path is kept.** The owner ruled no compatibility on 2026-11-28. Every v3 builder and the v3 vector
  are deleted in all five languages.
- **`contract/wire-framing.json` `supported` is 4** (leader decision). Every SDK release is held until a runtime
  release dispatches framing 4. R5's train changes runtime `publish.yml`'s `WIRE_FRAMING_VERSION` to `"4"`. This
  supersedes the cross-repo plan's "publish the v4 SDK first": that would have published an SDK signing v4
  under a version that claims to match a v3-only runtime.
- **`integration` builds seamd from R5's lane branch** (leader decision). `seamd:main` accepts only v3, so
  `SEAM_RUNTIME_BUILD_REF` is set to `lanes/lane-1-r5`, which the leader names stable and forward-only. That
  branch verifies v4 only, and it refuses a verified decision with PERMISSION_DENIED `DECISION_NOT_ACCEPTED`
  until records go live (R4). The live decision test expects exactly that refusal. Live tests are neither
  skipped nor xfailed. The build ref is cleared once R5 is on main. The merge waits for the leader's word
  that R5 is in the queue.
- **CI builds seamd without `--features postgres`.** The feature was removed in seam-runtime #1949 (postgres
  is always on), so the old recipe fails to build any ref past it. The command now matches the runtime
  Dockerfile.
- **`AuthorizeRequest.decision` is wired into the Python and TypeScript clients**, as the field-manifest gate
  requires. v4 signs the decision, so a v4 signer that cannot set the field would sign half its framing.
  Validation happens client-side against the proto's limits and is advisory: the server is authoritative.
  Go, Java and Kotlin are crypto shims, so they get the payload builder only.
- **Presence decides the framing, in every language's type:** Python `None`, TS `undefined`, Go `nil`, Java
  and Kotlin `null`. An empty outcome is a present decision, so its digest frame is 32 bytes.

## 2026-11-28 — `AuthorizeEvaluated` outcome/record_stored are carried as dedup identity (R5, seam-runtime#2166)

The two R5 event fields land in the event manifest because this SDK carries them:

- `verify/` decodes both and folds them into the dedup identity, as it does every other `AUTHORIZE_EVALUATED`
  field. Leaving them out would collapse two rows that differ only in a recorded outcome into one.
- The fields stay unverified, because the payload is advisory and unsealed.
- No hand-written client reads them, so the generated stubs are the whole client surface.
- The 0.145.0 release was refused at exactly this gate (exit 8). This change is the remedy. The waves leader
  approved one PR that also clears `SEAM_RUNTIME_BUILD_REF` (closes #479).


## 2026-11-29 — `GetAuthorizeRecord` lands in the clients and the manifests (runtime R5b, seam-runtime#2174)

A DESIGN record. The waves leader (seam-runtime-31) approved the shape. The API choices are Opus-settled and
reversible.

- **Python and TypeScript wire the verb**, as the RPC-manifest gate requires: it is a subject-scoped
  data-plane read, the read-back of the decision `authorize(..., decision=)` already sends. It is a
  credentialed read, with the same refresh-once rule as `get_escalation`.
- **Go, Java and Kotlin get classifiers, not a client.** They are crypto shims that never compile against
  the generated transport, so the generated stub is the call. The classifiers sit beside `WRONG_CELL` and
  `REFUSAL_UNRECORDED`, and they read the status code only.
- **NOT_FOUND is one typed error, selected on the code.** The runtime collapses every miss into one fixed
  message on purpose. A subclass of `NotFoundError` keeps existing catches working.
- **UNAVAILABLE is retryable on this read only, and bounded.** The runtime's answer is `KEY_ACCESS_DENIED`
  with no `RetryInfo`. The read writes nothing, so a re-invoke is safe. The leader's condition: retries stay
  under the helpers' existing attempt and budget caps, and the docs say the refusal may be permanent,
  because a key can stay revoked or disabled indefinitely. A crypto-shredded tenant is not this answer on
  this read: its `KeyUnavailable` is a miss, so `NOT_FOUND` (runtime `authorize_record.rs`
  `open_authorize_record`, spec "Reading an Authorize record back"). seam-runtime#2178 changes subject calls
  through `refuse_if_erased` to `FAILED_PRECONDITION`, not this read, and that maps to its own class. `KEY_ACCESS_DENIED` is
  not made globally retryable: on a write, the side effects are the call's to judge.
- **The retype happens inside the call's `send`,** so a failure of the credential's refresh `Admit` keeps
  its own class (`CHALLENGE_REFUSED` is not a record outage).
- **No vendored record fixture.** The runtime ships none at 4ee4d273a. The decode tests build the view
  from the generated message and pin its field numbers.


## 2026-11-30 — Stage B T1 on runtime 0.162.0 (wave 12, `plans/w12-stage-b-t1.md`)

Settled by Opus at reconcile. Each is reversible in a later release.

- **No client-side ±5-minute window check on a UUIDv7 timestamp.** The runtime measures that window on the
  leader's clock, so a client check would only disagree with it under clock skew. `session_id_unix_ms` exposes
  the timestamp for a caller that wants one.
- **The step journal is opt-in and caller-owned.** The adapters core owns the protocol choreography and one
  journal per session; an implicit journal in the client would hold calls the caller never meant to replay.
- **Go, Java and Kotlin get the id primitives and refusal predicates, not the retry arms.** They have no
  session client to wrap, so "all five languages" holds at the primitive level.
- **No re-order refusal is modelled.** The runtime defines `STEP_GAP` only; no reason name is invented.
- **Record format v7 in the verifier ships as a second PR** on seam-sdk#493 (leader ruling A, 2026-11-30).

## 2026-12-01 — security-q1: Python TLS-by-default (not refusal) and the libpq key-file rule

**Python transport.** `connect()` with no `credentials` opens verified TLS (system roots) to any
non-loopback target; plaintext only for loopback/unix targets or `allow_insecure=True`; both
`credentials` and `allow_insecure=True` raise `ValueError`. Refusal (adapters' choice) was weighed:
it fails louder, but the owner's Q1 decision reads "TLS by default", and a remote endpoint that does
serve TLS now just works. Known cost: a plaintext remote server reached with no opt-in fails at the
handshake as `UnavailableError`, which a fail-open caller (seam-adapters FAIL_OPEN, whose
`allow_insecure=True` forwards `credentials=None`) treats as availability. Adapters must forward
`allow_insecure=True`; filed there as a security issue, to land before its pin raise. TS has no
default to flip (scheme is in the URL), so it refuses `http://` to non-loopback hosts.

**Key-file mode.** libpq rule in all five languages: a file owned by the current user is refused
for any `0o077` bit; a root-owned file is refused for any `0o037` bit (group-read allowed), so a k8s
Secret mounted with `defaultMode: 0400` under `fsGroup` (arrives 0440, root:fsGroup) loads, while
world-readable files (docker secrets 0444) are always refused. No opt-out flag. Skipped where POSIX
modes do not exist (Windows; untested — no Windows CI lane).

## 2026-12-01 — L0.5c contract surface recorded, not wired (seam-runtime#2236, 0.165.0; waves L1-R/seam-sdk-sync)

The contract gate refused `SeamCoordination/PrepareDecision` (exit 5), so main's release and
registry-drift jobs went red. Behind it, the same regeneration adds 49 `seam.api.v1` fields, 14 enum
values and 20 `seam.event.v1` fields. Each is a decision, and this is the recorded answer. Settled by
Opus; reversible in any later release.

- **`PrepareDecision` is not wired into `client.py`, `aio.py` or `client.ts`.** The runtime refuses it
  outright with `GATE_LIFECYCLE_NOT_BUILT` (`seam-runtime/docs/specs/decision-lifecycle-api.v1.md`
  §PrepareDecision), so a client method could only ever return that refusal. The client work is
  L1-sdk wave 7, after L1-D, where the verb is served (decision-lifecycle-2026-12 plan). The manifest
  line lands now so the gate tracks the verb from here on.
- **The Gate request fields (`RunDecisionRequest`/`CommitRequest` tags for case, unit, prepare id,
  prepared answer, decision id; `ReportOutcomeRequest`'s `label`, `label_class`, `source_event_id`,
  `decision_context`) get no named client
  parameters.** The runtime refuses each one if set. Same wave 7.
- **The response and event fields are generated-message passthrough.** That covers `GateOutcome`,
  `DecisionResponse`/`SessionStep`/`PrepareDecisionResponse` `decision_context`, `ReportOutcomeResponse` labels, the `LearningOutcome` labels,
  `DecisionSealed.gate` and `subject_commitments`. The clients already return the generated messages,
  so a caller sees each field the runtime ever sets. The Gate block v2 **reader** stays behind
  Train2b and is out of scope here.
- **`CertificateRef.provenance` 2 (`GATE_SEALED`) still reads as `UNSPECIFIED`.** No runtime produces
  it before L1, and the spec names `UNSPECIFIED` as the safe reading for a consumer that predates it.
  Adding the constant belongs with the L1 reader.
- **The vendored spec is re-pinned to runtime 65cfddc, whole-file.** The diff touches none of the
  record digest, the commitment digests or any vector this crate checks (the new fields are stated
  to be outside them), so `seam-verify` is unchanged. The file is not in the golden slice, so it is
  this repo's to refresh.

## 2026-12-02 — Gate block v2 reader in all six ports (decision lifecycle L1-R, `plans/l1r-gate-block-v2-readers.md`)

Scope is the §4.6 contract-matrix row `gate_block_vector` v2 for the sdk (decode, compact only). Settled by Opus.
All of these are reversible in a later release.

- **Every port carries the answer-binding walk, not only Python.** The brief asks every port to replay every case
  in `gate_block_tag02_vectors`. Its `mutations` section can be replayed only by walking the compact answer
  to `policy_digest`. The walk is about 100 lines, and that is cheaper than a vector section that five ports
  skip. "Reader only outside Python" (plan §4.6) is kept in the sense that matters: no port writes or seals a
  block, and no hand-written client calls any of it yet. The client result matrix is L1-sdk.
- **The binding check has no domain comparison.** A compact answer carries no domain, because the domain is
  decode context (gate-response v2 §5.2). The runtime's `check_answer_binding` skips the domain check for
  the compact form, and so does every port. The sdk reads no full-form answer, because a full-form answer
  is never sealed (L0.5c Q2).
- **`gate_block_not_answered` is an sdk-local rule name.** `sealable_answer` takes a decoded body. An
  `unavailable` body has no block, so asking for its answer is refused under this name. The runtime has no
  equivalent, because its tag rule takes an `OpaqueGateBlock`.
- **`DecisionRef` and the `decision_ref_vectors` semantic tests are not here.** The L1 brief
  (`l1-seam-sdk-adapters.md`) assigns them to the L1-sdk wave, with `GATE_SEALED`. The vectors stay
  vendored, and the test is still owed before L1-D.
- **seam-sdk#511 (verifier HISTORY_RESET / chain_locator) is not folded in.** It is off this path.
- **`seam-verify` goes to 0.15.0.** Its decoder now accepts the Q1 bytes, so a record that 0.14.0 refused
  decodes. That is a reader-visible change, so the crate takes a version (verify `DECISIONS.md` D-050).

## 2026-12-03 — The Gate request half, wired dark (L1-sdk-req, `plans/l1-sdk-req.md`)

This supersedes the 2026-12-01 entry "L0.5c contract surface recorded, not wired" for `PrepareDecision` and the
five Gate request fields. The `ReportOutcomeRequest` label fields and the response half are unchanged by it.
Settled by Opus. Every item is reversible in a later release, unless it says otherwise.

- **D-REQ-8: wired now, ahead of L1-D.** The wave plan sequences L1-adapters-req on this release, so the
  parameters must exist before the runtime serves them. They are dark: absent parameters keep the bytes
  identical, and every runtime before L1 refuses a set field with `GATE_LIFECYCLE_NOT_BUILT`. Until L1 the
  tests run against fake stubs, pinned to the runtime's proto and `decision-lifecycle-rules.v1.md` §2 check 3,
  and one live test per language (`test_integration.py`, `integration.test.ts`) asserts the refusal against
  `seamd:main`. That test is deliberately not guarded on a version or wire feature: L1 has not named its feature
  yet, and the integration lane is lockstep with runtime main by design, so the lane going red when L1 lands is
  the signal to replace the test with the served behaviour, not a flake to skip.
- **D-REQ-1: `ask_id` is minted client-side when absent** (a UUIDv7), once per call, and reused on a
  credential-refresh resend, so the replay guard's body digest is stable.
- **D-REQ-2: the client checks only wire-pinned shapes**: the case grammar, the unit `oneof`, UUIDv7, the v2
  id and its cap, and the `prepare_id`/`decision_id` pairing. It does not mirror the domain's case schema,
  act-by or policy rules, which are the server's.
- **D-REQ-3: no `expected_flow` on `prepare_decision`.** No SDK verb exposes `FlowAssertion` yet. Adding it
  to every verb at once is an additive later change.
- **D-REQ-4: the frozen table wins for a known code.** For an unknown `GATE_*` code, `gate_retry_class`
  takes the wire `retry_class` only if it is one of the eight words.
- **D-REQ-5: the response half (`gate_outcome`) is out of scope.** seam-adapters already decodes it.
- **D-REQ-6: `decision_id` and `unit_ref` take a v2 id only.** The runtime's lifecycle unit names a v2 id.
- **D-REQ-7: with no signer, `prepare_decision` sends unsigned**, as `submit_commit` does (the peer-cert
  route). It is not refused client-side, because prd peer-cert callers carry no credential.
- **The cap is a narrowing, shipped as a fix.** `parse_decision_id` refusing an over-long v2 id matches
  what the runtime has refused since 0.165.0, so no id that a runtime accepts is lost. `seam-verify` takes
  0.16.0 for the new error variant (verify `DECISIONS.md` D-051).
- **Go, Java and Kotlin get the primitives only.** None of them has a session client, so there is nowhere to
  wire the verb. That is unchanged from the 2026-11-30 Stage B T1 entry (`DECISIONS.md:3618`) for those ports.

## 2026-12-03 — `VERSION_DRAINED` (seam-runtime DC2 S5, 0.185.0): one automatic reopen of `RunDecision` / `OpenSession`

Ported from the 2026-11-26 draft (seam-sdk#451, built on 0.124.0) onto 0.181.0. Unchanged in substance; the
reopen now wraps the request build that main gained since (the `validate_session_id` check and the Gate
lifecycle fields stay outside it, checked once, before the first challenge).

### D-VERSION-DRAINED — reopen once on the two admitting verbs; classify everywhere, retry nowhere
- **The wire (leader-confirmed):** `FAILED_PRECONDITION` / HTTP 409, `ErrorInfo` reason `VERSION_DRAINED`,
  metadata `admitted_generation` and `floor_generation` (decimal strings), no `RetryInfo`. Returned only by
  `OpenSession` (at registration, so the session never opened) and `RunDecision` (at its one-shot seal, so
  nothing sealed). Never mid-session and never at a session's seal. The SDK reads `ErrorInfo` only; no proto
  field is involved.
- **What "reopen on the current version" means here.** Neither `OpenSessionRequest` nor `RunDecisionRequest`
  carries a version or a pin. The runtime resolves each participant's Active pin from its installed tenant
  snapshot at admission (seam-kernel `admit_composition`, rule 1). A draining version is never admitted
  again once that snapshot installs (seamd `in_flight_pins.rs` step 2). So the reopen is the same call
  re-admitted: a fresh `IssueChallenge` and presentation. Then the runtime picks the current version.
- **Chose:** `run_decision` / `runDecision` and `open_session` / `openSession` (Python sync and aio, TS) reopen
  ONCE by themselves (`_reopen_once_on_drain` / `reopenOnceOnDrain`). Each attempt rebuilds the request with
  a new presentation and keeps the caller's session id. There is no wait, because the refusal carries no
  `RetryInfo`. A second refusal propagates typed. This is sound for four reasons:
  1. nothing was registered or sealed;
  2. on `RunDecision` the session id is the idempotency key, so a resubmit of an already-sealed decision
     returns the stored record (seam-runtime #882);
  3. one-shot voter proofs bind the session id with `opened_at_millis` 0 and a server-resolved policy
     (`docs/specs/voter-verification.v1.md`), not a version, so the same votes verify on the reopen;
  4. the reopen's body differs (its presentation is new), so a credentialed `OpenSession` re-signs new bytes
     under the cached ticket. Nothing is replayed, and the ticket is kept.
- **Not `is_retryable`.** `with_session_retry` / `withSessionRetry` and `load_shed_retry_classifier` never
  re-send it, and no other verb reopens. The leader confirmed that the runtime never sends it there.
  Elsewhere it is classified (`is_version_drained`) and propagates.
- **Go, Java, Kotlin:** no client, so `routing.IsVersionDrained` / `TenantRouting.isVersionDrained` classify
  and document the reopen for the caller.
- **Amends D-WRITES-EXCLUDED and the "never retries on its own" rule, narrowly.** `open_session` still never
  resends a refused call. The reopen is a new admission and a new body. `RunDecision` was never a credentialed
  resend path. Leader requirement: "each SDK client handles it and reopens on the current version".
- **Alternatives:**
  - Typed error only, with an opt-in `with_version_reopen` helper. This is consistent with D79, but every
    adapter would re-implement the same one-line reopen, and an un-upgraded caller fails on every drain.
  - A bounded loop. A second drain within one call means the control plane is draining faster than an
    admission. Surfacing it beats spinning.
- **Wire assumptions the runtime must match:**
  - a refused `RunDecision` / `OpenSession` leaves its session id unused, so the reopen is not
    `ALREADY_EXISTS`;
  - the refusal is `FAILED_PRECONDITION`, never `UNAVAILABLE`, so it does not trigger the
    `SESSION_UNAVAILABLE` ticket drop;
  - a refused `RunDecision` carrying the dark Gate lifecycle fields (`prepare_id`, `prepared_answer`) has not
    consumed the prepared answer, so the reopen may present it again. The lifecycle is refused
    `GATE_LIFECYCLE_NOT_BUILT` on every runtime today, so this is moot until L1 lands.

  If any breaks, the reopen fails typed, and it never double-seals.
- **Unarmed.** Nothing changes on a runtime that never sends the reason. It arms with seam-runtime 0.185.0
  (DC2 S5, seam-runtime#2382, 508f2babc), whose proto change is comment-only.
- **Status:** DECIDED (Opus, reversible; leader-confirmed wire). Re-checked 2026-12-04 against 508f2babc: the
  wire matches, and its tests reopen under the SAME session id (`live_fence.rs` drain-floor tests).

## 2026-12-05 — The Gate request half's checked values in Go, Java and Kotlin (L5-dx-sdk, `plans/l5-dx-sdk.md`)

### D-L5DX — values, not a client; one oracle for five languages

- **Context:** INTEGRATION-PLAN r10.1 §4 kept the Gate convenience API to Python (and TS, which mirrors it)
  "for the pilot … convenience APIs on pull"; L5 lifts that. Go, Java and Kotlin still have no session client
  and no generated stubs (`DECISIONS.md:3618`, `:3724`), so there is no `run_decision` to add parameters to.
- **Decision:** port the checked value layer: `GateCase`, `GateUnit`, `GateAnswer`, the RunDecision / Commit
  pairing check and the PrepareDecision id check (minting `ask_id`), refusing exactly what Python refuses,
  for a caller building its own request. The retry-classifier arm stays out: no client loop to classify for.
- **One oracle:** `conformance/gate_request_vectors.json`, accept/refuse only, replayed by all five languages
  (Python and TS included), so a port cannot drift from the reference silently.
- **One case reader:** each of the three ports carries the same strict flat-object scanner (no standard reader
  there refuses both a repeated key and a lone-surrogate escape). Integer literals are compared exactly with
  2^53-1; other literals are read as an IEEE double that must be finite.
- **Port idioms:** Go reads `""` as absent (proto3 has no other absence for a string), so an empty `ask_id` is
  minted rather than refused there; Java and Kotlin use null for absent, as Python uses `None`.
- **Status:** DECIDED (Opus, reversible: additive, dark, nothing on the wire).

## 2026-12-05 — Tag 34 (`chain_locator`) is part of seam-verify's dedup identity (plans/w12-stage-b-t2.md)

- **Assumption:** `with_identity` (`verify/src/wire.rs`) re-encodes tag 34, so two copies of one `event_id`
  that differ only in `flow_seq` are refused as an impostor, not collapsed as a duplicate.
- **Analysis (fresh Opus):** `seam-event.v1` §Stage B position gives one writer, which stamps the entry's own
  committed, gap-free position. The chain link binds that position, so it cannot be re-stamped as tag 28
  can. A redrive wraps the original unchanged. The runtime's own seam-verify dedups on the full event
  encoding, tag 34 included, so this crate matches it on tag 34.
- **Reopen if:** SB-F7's locator-keyed redrive ever re-emits one `event_id` with a new `flow_seq`.
- **Status:** CONFIRMED (Opus, 2026-12-05; reversible, a one-line change and a patch release).

## 2026-12-05 — decision-api's deferred acknowledgement: a value layer, the vectors as oracle (`l5-deferred`)

### D-L5DEF — read the draft format, change nothing on the wire

- **Context:** decision-api added `decision-api-gate-deferred.v1` (its `docs/specs/decision-api-gate-deferred.v1.md`,
  draft, not pinned, dark behind `deferred.enabled`). The runtime half that would seal the `requested` and
  `decided` records is PLAN-LATER, the proto has no deferred mode, and no SDK code calls decision-api.
- **Decision:** a value layer only, in Python and TS: the request's checked values, the acknowledgement's decode,
  checks and strict Ed25519 verification, and the decided-answer link. No stub, wire or client change, and no new
  dependency. The link reads the v2 answer's JSON form, because the compact walk (`GateAnswerFacts`) does not
  carry the tenant, env, flow, `answered_at_ms`, `control_gen` or the draw that the link compares.
- **Oracle:** `conformance/gate_deferred_v1_vectors.json`, a byte copy of decision-api's bundle (source and sha256
  in COMPATIBILITY.md §2). Every case replays in both languages, and a case of an unknown shape fails the suite.
- **Not ported:** Go, Java, Kotlin and `seam-verify`; they have no session client, and nothing seals a deferred
  record yet.
- **Reopen if:** the hub freezes the format (re-copy the pinned bundle; a changed format is a new bundle version),
  or the runtime half lands and a client needs to send the ask.
- **Status:** DECIDED (Opus, reversible: additive, dark, nothing on the wire).


## 2026-12-09 — carry the G1-RT-B gate fields as passthrough; erasure fields likewise (#540)

The SDK carries `GateSeal.ask_id`, `GateSeal.domain` and `GateSeal.prereg_digest` (seam-event.v1 tags 12-14,
seam-runtime#2550, 0.235.0) and `Commitment.gate_v2` (seam.api.v1, v7 gated seal) as generated-message
passthrough, exactly like the L0.5c `GateSeal` surface (2026-12-01): present in both manifests, not wired into
the hand-written clients, not read by `seam-verify`. The vendored `seam-event.v1.md` and `evidence-bundle.v1.md`
are re-pinned to runtime main (`8704aad92` / `5367a23a5`).

Why passthrough: a client that does not read a field loses nothing by carrying it, and wiring it is a separate
decision with its own consumer. Why now: runtime main moved three times after #541, and the contract gate refuses a
new field until someone decides, so the decision has to be written down, not just a manifest diff.

The earlier erasure-certificate decision (`pinned_items`, `request_entry_digest`, `request_locator`, #540) was only
on that closed issue. It is the same rule: carry as passthrough, do not verify offline yet.

Lasting fix still open: nothing makes a runtime release refresh these pins, so this drifts again on the next
runtime change that touches either spec or a manifest-tracked message. Tracked in the PR description.


## 2026-12-15 — `PersonDecision` lands on the contract; the SDK records it and does not carry it yet (old-engine-gone/sdk-release)

- **Decided by:** Opus, while regenerating #562 against `buf.build/zer07labs/seam` after seam-runtime#2821.
  The same BSR push carried seam-runtime#2816 ("The runtime's readers check a person's decision from the
  record"), so `check-contract.sh` refused four fields and two enum values as NOT IN THE MANIFEST:
  `CommitRequest/person_decisions`, `PersonDecision/{participant,proof,reason}`,
  `ExplanationKind#EXPLANATION_KIND_PERSON_DECISION`, `SealStatus#SEAL_STATUS_PERSON_DECIDED`.
- **What it is.** An opt-in Commit input: a routed (`escalate`) case may carry one signed `PersonDecision`, and
  the runtime then seals it as `person_decided` with one `person_decision` explanation entry.
- **Why not wire it here.** This PR removes the outbox `seq` surface; a person-decision feature is a third,
  unrelated change, and its signing input (`seam-person-decision-v1`) needs its own vectors in five
  languages. Scope is frozen to the removal.
- **What deferring costs, precisely.** No client can SEND a person decision yet (the capability is just
  unavailable, the `GetEscalationDelivery` posture above). A READER that recomputes the
  `seam-explanation-digest:v2` frame of a record carrying a `person_decision` entry fails CLOSED:
  `EXPLANATION_KINDS` in every language does not list the word, so the digest is refused as an unknown
  kind, never silently accepted. Nothing verifies wrongly; one new kind of record does not verify offline
  until the word lands.
- **Re-open trigger and owner.** Trigger: the first consumer that commits or verifies a person decision.
  Owner: whoever next touches the explanation digest. Add `person_decision` to `EXPLANATION_KINDS` in
  every language with the runtime's vectors, and wire `person_decisions` into the Commit builders.

## 2026-12-15 — the SDK carries `PersonDecision`, and a reader binds the person's namespace to the caller's (person-after-route/sdk-six-readers)

- **Closes the entry above.** Its re-open trigger fired: decision-api and the adapters commit and verify a
  person decision (plan `commit-a-route` T5). `person_decision` joins the explanation kinds with the
  runtime's vectors (`conformance/person_decision_v1_vector.json`, `conformance/v7/gate_block_v3_vector.json`,
  15 runtime-minted records), and `person_decisions` is wired into Python `submit_commit` (TypeScript
  `submitCommit` in the second PR).
- **Namespace.** The person's content signs tenant AND namespace. A record header carries no namespace
  (RecordHeaderV1), so a reader cannot compare the entry's namespace with the record's. The tenant is bound to
  the bound decision id's; the namespace is compared with the caller's expected namespace when one is given
  (`--namespace` / `namespace=`) and is otherwise only inside the person's signature. Same as the runtime's
  reader, which has no namespace to compare either.
- **A v5/v6 token never carries a person decision.** `verify_tct` stays v5/v6; v7 records are read by
  `verify_commitment_proof` / `seam-verify commitment`, which run the route rule.

## 2026-12-21 — the runtime's token rule replaces Go's `exp` rule, and the stricter reading decides the rest (finish-raft/sdk-readers)

- **Supersedes** "2026-09-04 — adopting Go's `exp` rule as normative for all five SDKs". That entry picked a
  majority among the SDKs. The runtime itself has a rule, and six readers that agree with each other but not
  with the runtime still give a caller the wrong answer.
- **The rule.** `exp` and `iat` are JSON integers in int64 (Go: `exp, ok := jsonInt64(rawClaims["exp"])`,
  `go/crypto/crypto.go:661`). A token is expired iff `exp < now - 30` and not yet
  valid iff `iat > now + 30`. `ver` is exactly `aitp/0.3`. Source: `aitp-0.25.2/src/tct/verifier.rs`, which the
  runtime calls.
- **Where the runtime has no rule, the stricter reading wins.** Examples: the runtime's proof parser reads the
  decimal strings `+5` and `05`, and does not compare `env` with the environment in the decision id. The readers
  refuse both. An offline reader sees documents the runtime never wrote.
- **Rejected: keep the differences and document them.** A proof that verifies in one language and not in another
  is worth nothing in a dispute.
- **Shared cases, not per-language tests, hold this.** Each rule has a case in
  `conformance/v7/commitment_proof_cases.json` or `conformance/tct_exp_extended.json`, and every language replays
  every case.
- **Left open:** the other token checks of the runtime (unknown claims, `jti` as a UUID v4, unknown header
  members), and the plain signature checks outside the commitment path.

## 2026-12-21 — a v8 proof read with no decision named, as the runtime reads it (finish-raft/sdk-readers)

- **Decision.** Every language reads a v8 commitment proof without a named decision, as it reads v5–v7. With no
  id there is nothing to bind the token's `jti` to, so `record_v7_decision_binding` is not checked. A person's
  decision (seal kind 6) is still refused without one (`seal_person_decided_unchecked`, sealed-entry-v8 SPEC.md
  line 774).
- **Why.** The rule is "what the runtime does; else the stricter one". The runtime's public check reads a v8
  commitment with no decision: `verify_sealed_commitment` in seam-client passes `decision = None` (seam-runtime
  v8 codec branch, not yet merged). The format agrees (SPEC.md line 903: a missing `decision_id` means the
  caller named none). Python, Go, Kotlin and Rust already did this. TS and Java refused, and now read it.
- **Rejected: refuse in all six.** That is stricter, but the stricter reading applies only where the runtime has
  no rule. Here it has one. A proof the runtime verifies must not be refused by an SDK for the same input.

## 2026-12-21 — a yes/no verifyTct on v8 says yes only for complete content (finish-raft/sdk-readers)

- **Decision.** `verifyTct` / `verify_tct` / `VerifyTCT` and the clients' `verifyDecision` answer yes on a v8 record
  only when it verifies and its content state is `complete` (sealed-entry-v8 SPEC.md line 613, "Content states"
  line 782): items without their body, or with a held item `0x8001` among the critical types, are a no. A
  requester shown by its hash alone leaves the content complete. `verifyCommitmentProof` still says which state.
- **Why.** The runtime's reader (`verify_sealed_commitment` in seam-client, seam-runtime v8 codec branch) says yes only on complete.
  Go, Java and Kotlin said yes to `hashes_only`; Python already followed the rule; TS said no to every v8 record.
- **TS is stricter.** A TS `Commitment` carries the items' hash, never their body, so only a record that sealed
  no items can be complete there: `raw_items_only` is a yes in the runtime and a no in TS. The served stubs carry
  no fields 16 and 17, so every client's `verifyDecision` reads a served record as sealing none, as Python did;
  the digest then holds only for a record that sealed none.
- **Rust** has no bare v8 yes/no: `verify_commitment_tct` refuses v7 and v8 statements, which go through the
  record and proof reports that carry the content state.

## 2026-12-21 — v8 proof refusals kept where the runtime's full reader refuses (finish-raft/sdk-readers)

- **The eight refusals** of accepted public_form cases (three `Missing` content, five `selection_malformed`)
  match the runtime's full `verify_sealed`, which checks the voters (#1687) and the selection; its admission
  check alone accepts them. The SDKs keep them.
- **`person_not_asked`** is refused as `seal_unit_ref_mismatch`: the runtime runs `check_seal_kind` at
  admission but not in the reader's `check_person_route`. The stricter reading is kept, and the vector point is
  reported to the format owner; the frozen vectors are unchanged.
- **An unknown critical item** is a refusal in the SDKs and the state `unknown_item` in the runtime
  (`content_state` in seam-trust-aitp, same branch). Neither is a yes.

## 2026-12-21 — audit 185's seven reader traps, checked in every language (finish-raft/sdk-readers)

- **Two faults on one public form, an unknown item one of them.** The page orders step 3 (route, selection,
  voters) before step 6 (unknown item); the runtime raises `unknown_item` while the digest is computed
  (`sealed_v8.rs`), and Go, TS, Java, Kotlin and Python meet it there too. All SDKs keep the runtime's order;
  either answer is a refusal, never `not_shown` and never a bad signature. A Python reorder to the page's order
  was tried and dropped: it changed eight frozen public_form cases away from their `digest_mismatch`.
- **A `raw` of JSON null** in `items` or `requester` is `json_field` in Python too (it read as left out).
- **Rust CLI exit codes.** `seam-verify` exits 3 for a verified record that is not an answer (`not_shown`) and
  4 for an unknown critical item; 2 stays the signature and form failure, 0 only verified and complete.
- **An empty cert or a sig not 64 bytes.** A record that resolves a listed certificate built this way is
  `record_v7_cert_splice` in Rust: the library checks it (`replay_record_without_binding`), as the page says
  (sealed-entry-v8 SPEC.md:533), the runtime does (audit-185 F6), and vector `certificate_signature_63_bytes`
  expects. A certificate entry with such a body stays `record_v7_cert_entry`, as the runtime's entry reader
  answers. The other five languages read no record body.

## 2026-12-22 — audit 188's repairs: version-bound fields, the v8 header, and an erased bundle (finish-raft/sdk-readers)
- **A field a caller gives either has its content checked or is refused.** A v8 `gate_digest_v2` with no Gate body is
  refused as `gate_digest_without_body` (Python, TS; Go refuses it the same; Java and Kotlin under their slot-10 rule;
  Rust never reads a caller's gate digest). The three v8 public fields (items hash, critical types, requester hash) on
  v5 to v7 are `public_field_needs_v8` in all six. The sweep added, as the stricter reading: `gate_digest` on v7/v8
  (Python), `gate_digest_v2` on v5/v6 (`gate_body_v2_outside_v7`, Python and TS), `certificate_digest` on v7/v8
  (`certificate_digest_outside_v5`, Python and TS). Left as it is: an empty-but-present v6 gate digest in Go (legacy, PARK).
- **Exact header bytes for v8 statements only** (`{"alg":"EdDSA","typ":"aitp-tct+jwt"}`, SPEC §9), refused as
  `tct_header` in Python, TS, Go, Java, Kotlin, as Rust does. v5 to v7 tokens keep the JSON header reading.
- **An erased bundle is no answer.** seam-verify reports `content_state` erased, `verified` false, headline
  NOT AN ANSWER, exit 3; a bundle whose commitment is missing for any other reason also exits 3. Exit 0 means verified
  AND complete (SPEC §10). The runtime uses its own exit 2 for a no and never says erased for a bundle; this CLI's
  exit codes are its own (0 yes, 1 usage, 2 refused, 3 not an answer, 4 unknown item).
- **Unknown item has its own Rust variant** (`RecordEntryV7Refusal::UnknownItem`, code `unknown_item`).
- **Same verdict, a different first code (left as is).** Rust never reads a caller's gate digest, so audit 188's F1
  case reaches it as `commitment_digest_mismatch`, not `gate_digest_without_body`. Go checks the v8 header after the
  ext and member checks, so a token with more than one fault may name another code first. Both are refusals.
- **Number forms (correction of an earlier PR note).** On JSON text all six refuse `1.0`, `1e0` and `-0`. Only an
  object the caller has already parsed differs: Python takes `-0`, TypeScript takes `1.0`/`1e0` (both are the same
  JavaScript number once parsed).
