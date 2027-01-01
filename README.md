# Seam SDKs

Open-source client SDKs for the [Seam](https://github.com/zer07labs) decision-boundary runtime, generated
from the **`seam.api.v1`** protobuf contract. Languages: **Go, Java, Kotlin, Python, TypeScript**.

Licensed Apache-2.0. The Seam runtime itself is a separate, private repository — these SDKs depend only on
the public contract, never on the runtime internals.

> **Using the SDK end-to-end?** See the [SDK guides](https://github.com/zer07labs/seam/blob/main/docs/sdk/README.md)
> in `zer07labs/seam` — separate internal-developer and partner guides over a shared base, plus how to
> request access. This README stays focused on building, generating, and releasing the SDK itself.

> ⚠️ **If you are pinned below 0.7.20, upgrade — and if you are on 0.7.39–0.7.43, upgrade to
> 0.7.47.** 0.7.13–0.7.15 published an unimportable wheel; 0.7.16–0.7.19 import fine but fail every
> `authorize()` call against a current runtime (`UNAUTHENTICATED: admission ticket is not valid` —
> the ticket is fine); 0.7.39–0.7.43 declare a `protobuf` floor below their own bundled gencode, so
> `import seam_sdk` raises `VersionError` for anyone whose closure caps `protobuf` below 7.36.0.
> None of the three is visible from the version number. **0.7.13–0.7.19 was deleted from the
> registry on 2026-09-05, so a pin inside that band now fails to resolve rather than installing
> something broken; 0.7.39–0.7.43 is still installable.** Full detail and root cause:
> [`CHANGELOG.md`](CHANGELOG.md) and [`COMPATIBILITY.md`](COMPATIBILITY.md) §3.

> **Before you pin a version, read [`COMPATIBILITY.md`](COMPATIBILITY.md).** This SDK takes the
> runtime's version and therefore **cannot express its own semver** — a breaking change here can ship
> as a patch. That document carries the verified compatibility rows, the permanently known-bad
> bands, which languages are actually published (two of five), the derived dependency floors, and —
> importantly — what "independently verifiable" does **not** cover: the published verifier detects a
> truncated chain only when you supply a later anchor (`chain --issuer … --expect-anchor`), and checks the
> commitment digest (`seam-commitment-digest:v5`, with every sealed voter record and the governing document digest) only inside an evidence bundle (`bundle`). It has no
> standalone Commitment check.

## Architecture

The single source of truth is the `seam.api.v1` protobuf contract, published as the buf module
**`buf.build/zer07labs/seam`**. Each SDK has two layers:

1. **Generated transport** — gRPC client stubs + message types, produced by `buf generate` (see
   `buf.gen.yaml`). Never hand-edited.
2. **A small crypto shim** (hand-written, per language) — the client-side crypto the server can't own:
   - **Pinned-key proof-of-possession** — answer the admission challenge by signing the issued nonce with
     the agent's Ed25519 key (the seed never leaves the client).
   - **AID derivation** — derive the `aid:pubkey:ed25519:` identity from the agent's public key.
   - **Independent TCT/JWS verification** — verify a sealed decision's rooted commitment offline, with
     zero server trust, from the issuer AID + the signed artifact. `verify_decision`/`verifyDecision`
     returns `false` for an ordinary invalid decision, but raises a **distinct** `IssuerMismatchError`
     when the server's proof carries a different issuer AID than the one the caller pinned — a
     key-substitution signal that is never downgraded to a bland `false` (matching the Rust reference's
     distinct `ClientError::Crypto`).

   The Rust reference implementation of this shim lives in the runtime repo (`seam-client`). **Python and
   TypeScript** mirror its full surface (`Agent`, `SeamClient`, verification) and add the ergonomic
   clients documented below; **Go, Java, and Kotlin** ship the crypto shim only (`BuildPresentation`/
   `VerifyTCT`/AID derivation, the `seam-voter-pop-v1` voter proofs, plus the D123 `x-seam-tenant` gRPC interceptor — see the Status table), by ADR.

## Generate

Requires [`buf`](https://buf.build/docs/installation) and a one-time `buf registry login` (remote plugins
run codegen on the BSR — no local `protoc-gen-*` toolchains needed).

```sh
buf registry login
make generate          # all languages, from the published contract module
# or, against a local runtime checkout:
make generate-local RUNTIME=../seam-runtime
```

Generated stubs are git-ignored (regenerated on release). They land per language where each package
consumes them: **Python → `python/seam_sdk/_gen/`** (so the wheel ships the transport), **TypeScript →
`ts/gen/`** (so it resolves the package's `node_modules`), and **Go/Java/Kotlin → `gen/<language>/`**.

**BSR vs. local — which contract to build against.** `make generate` pulls the **published BSR module**
(`buf.build/zer07labs/seam`) — the immutable release of record that shipped packages are built from.
`make generate-local` pulls a **runtime checkout's working tree** — always current with the runtime, so SDK
development is never blocked waiting on a BSR push. The BSR is updated on a runtime **main-merge**, and only
when that CI has `BUF_TOKEN` set; publishing to the BSR is immutable per label, so it is a **runtime-side,
user-gated** step this repo never performs. Rule of thumb: **`generate-local` for iteration, `generate`
(BSR) for release**. When a contract change has landed in the runtime but not yet been pushed to the BSR,
only `generate-local` sees it.

**`STREAM=1 EVENTS=1 ./scripts/check-contract.sh`** turns "what surface does the active contract
expose?" into a verifiable fact
(the SDK's analogue of the runtime's published-surface gate). It runs after a `generate`/`generate-local`
and probes the emitted stubs:
- **`SeamTrust.VerifyPartyAttestation`** (the A4 RPC the attestation client calls) — a **hard gate**;
  a stale contract missing it exits non-zero.
- the **streamed-payload mirror fields** (`session_lifecycle` tag 21, `chain_head_attestation` tag 22,
  `DecisionSealed.ciphertext_digest` tag 10, `AuditEntryEvent.actor` tag 4) — a **permanent hard gate**
  (`STREAM=1`, set in CI). The `ReportEventsConsumed` probe retired with the RPC (exit 4 is never reused).
  Each probe checks the Python and TypeScript stubs **independently**, so a partial regen that leaves one
  language stale fails loudly.

> **BSR state (re-probed 2026-08-31, `buf build buf.build/zer07labs/seam` → descriptor, module commit
> `4bf014bd5b194010b569ec6bbc006d60`):** the BSR carries the full surface — `VerifyPartyAttestation`,
> and all four streamed-payload mirror fields. Their absence is now a
> regression, which is why the gates above are permanent.
>
> It also carries the coordination surface: `PolicyEnforcement`
> (`DecisionResponse.policy_enforcement = 7`, `SessionStep.policy_enforcement = 3`),
> `ParticipantVerdict` (`participant_verdicts = 8`), `CollectiveOutcome` + `CollectiveVerdict` on
> **both** `DecisionResponse` (`collective_outcome = 9`) and `SessionStep`
> (`collective_outcome = 4`), the quorum verbs `SeamCoordination.SubmitApprovalRequest` /
> `SubmitBallot` with `ApprovalRequestRequest`, `BallotRequest` and `BallotChoice`, the evaluation
> verbs `SeamCoordination.SubmitEvaluation` / `SubmitObjection` with `EvaluationRequest` and
> `ObjectionRequest`, and `AuthorizeRequest.subjects = 12`. Since runtime 0.61.0 (seam-runtime#1361) it
> also carries the record-explain surface on `DecisionRecordView`: `policy_version = 9`,
> `policy_rules_digest = 10`, `policy_enforcement = 11` and `seal_attestation = 12`
> (`SealAttestation`, `SealAttestationAvailability`, `SealReason`). Since runtime 0.63.0
> (seam-runtime#1360) it also carries `SeamTrust.ServerInfo` → `ServerInfoResponse.runtime_version = 1`.
>
> `EvaluationRequest.confidence` is **`optional`** on the wire (`proto3_optional`), which is the one
> property worth stating rather than assuming: absent means *declined to claim*, and a client that
> zero-filled it would manufacture an input to a governed decision. Both Python clients and the
> TypeScript client map an omitted value to field-absent, never to `0.0`.
>
> It further carries ACDP D3 receipt provenance — `ContextBinding` tags 7–10 (`content_hash`,
> `receipt_hash`, `key_status`, `resolved_status`) — and P2 `retraction` (tag 11). All five are
> **declared and deliberately not interpreted**: they are in `contract/field-manifest.txt`, so the
> gate knows about them and a sixth would be refused by name, and they arrive on the generated
> `ContextBinding` that `resolve_context` / `resolveContext` return — no wrapper stands between a
> caller and them. What this SDK does *not* do is read them, and that is a decision rather than a
> gap: `verify/` does not compute `context_digest`, so there is nothing here to check them against.
>
> Two of the five carry vocabularies that are **wire commitments**: `key_status` is a closed,
> PascalCase set; `resolved_status` is an open, lowercase one. Both are byte-identical to what
> *enters* the `context_digest` preimage — which is how the spec frames it, and the reason the exact
> bytes matter. This SDK passes both through verbatim. Do not case-fold, normalise or map them: a
> re-spelling silently breaks a third party's digest recomputation, and nothing in this repo would
> notice, because nothing in this repo recomputes that digest.
>
> **Additive:** `buf breaking` against the previously recorded probe
> (`7a28eb9417894fe29e33390bf2eccfaf`, 2026-08-23) is clean under `FILE` — buf's strictest ruleset,
> covering source compatibility and not just the wire — with zero removals and no reused field tags.
> Re-derived on 2026-08-31, not inherited from the line above it. The module commit was read
> immediately before *and* after the descriptor build and was unchanged, so the stamp and the surface
> it describes come from the same module state rather than from two moments either side of a push.

## Build & test

Python and TypeScript wrap the generated stubs with their crypto shims and are the two published
packages (private Cloudsmith — see *Internal distribution*). Go/Java/Kotlin are standalone crypto shims
(no generated transport in-package); Go resolves by module path + `go/vX.Y.Z` tags, Java/Kotlin build
from source. Generate first (above), then:

```sh
# Python — an installable wheel that ships the generated transport.
pip install ./python              # or: pip install -e "./python[dev]" && (cd python && pytest)

# TypeScript — compiles to dist/ (JS + d.ts); `npm pack`/publish runs the build via prepack.
cd ts && npm ci && npm run build  # npm test runs the conformance + (gated) live round-trip
```

CI (`.github/workflows/ci.yml`) regenerates from the contract and runs both: Python (`ruff` + `pytest`)
and TypeScript (`tsc` typecheck + build + `node --test`). A gated job builds `seam-grpc` and runs the live
round-trip **and the management-plane (erasure/auth) suite** end-to-end (it needs a runtime-checkout token,
so it self-skips when unset).

## Layout

```
buf.gen.yaml         # codegen for all five languages (remote plugins)
Makefile             # generate / generate-local / clean / lint
.github/workflows/   # CI: ruff+pytest, tsc+build+test, gated live integration
gen/{go,java,kotlin}/             # generated stubs without an in-package home (git-ignored)
python/seam_sdk/_gen/, ts/gen/    # generated transport, inside each package (git-ignored)
python/, ts/         # first-class SDKs: crypto shim + ergonomic clients + packaging
go/, java/, kotlin/  # crypto shims + conformance tests only (ADR; ergonomic clients are demand-driven)
```

## Internal distribution (private — Cloudsmith `zer07labs/internal`)

The SDK is **not** published to public npmjs / PyPI. It ships to the org's **private Cloudsmith** repo
`zer07labs/internal` — the *same* registry the Rust crates use ([seam-runtime
`docs/deployment.md` § Publishing](https://github.com/zer07labs/seam-runtime)). One registry hosts all
formats: Cargo, **npm**, **Python**.

> `internal` is for employees and CI only — it holds the private runtime crates, and Cargo crates ship
> source. Design partners get [`zer07labs/partner`](#partner-distribution-private--cloudsmith-zer07labspartner)
> instead, which the allowlisted packages are copied into after each verified release.

**Cutting a release — one version everywhere.** The SDK version tracks the **seam-runtime** version: a
runtime release fires a `repository_dispatch` here ([`release-on-runtime.yml`](.github/workflows/release-on-runtime.yml)),
which bumps `ts/package.json` + `python/pyproject.toml` to match, commits, and tags `vX.Y.Z` — that tag
triggers [`publish.yml`](.github/workflows/publish.yml) (transport regenerated from the BSR, both packages
pushed to Cloudsmith). So you don't cut the SDK release by hand; releasing the runtime releases the SDK at
the same version. A `workflow_dispatch` fallback exists if a dispatch is missed; it takes the version **and** the
runtime's `wire_framing_version`, because the framing gate normally reads that from the dispatch
payload, which a manual run has no equivalent of.
Immutable per version — a re-cut needs a bump. The `version-lockstep` CI guard keeps py == ts.

*Credentials.* `BUF_TOKEN` (read the contract from the BSR — already set) plus two Cloudsmith keys. The upload
jobs push with `CLOUDSMITH_PUBLISH_API_KEY`, a secret of this repo's GitHub environment **`cloudsmith`**.
`publish.yml` reads what is already published with the org secret `CLOUDSMITH_API_KEY`. Both are raw values,
with no `Bearer ` prefix. **No per-format setup is needed** — Cloudsmith
repos are format-agnostic; the same repo that holds the Cargo crates accepts an npm package or a wheel on
first push (verified: `npm.cloudsmith.io/zer07labs/internal/` already answers, like the Cargo endpoint).

*Is the released version actually installable?* [`registry-drift.yml`](.github/workflows/registry-drift.yml)
asks that every two hours, comparing `main`'s declared version against what Cloudsmith serves in **both**
formats (wheel and npm — one landing without the other is drift, not a partial success), in **both**
repositories: `zer07labs/internal`, where a release lands, and `zer07labs/partner`, where design partners
install from. A version on internal but missing from partner is a promotion lag, filed under its own issue
title ("… is not on partner") whose remediation is `promote-partner-backfill.yml` or
`./scripts/promote-to-partner.sh <version>` — after confirming `registry-smoke` passed for it. Partner is
also checked against the newest release internal serves, so a declared version that never shipped cannot
hide a promotion lag on the one that did. One credential reads both repositories. It exists because
`publish.yml`'s own notifier can only report a publish that RAN and failed; a release that was never
dispatched at all is invisible from inside the workflow that never started. **Exit 2 is infrastructure —
a missing credential, an unreachable registry, an unparseable answer — and never a verdict**; exit 1 is
drift. A fresh release gets a two-tier grace window (silent for 90 minutes while a publish may still be
indexing, then a warning) before anything is filed. Run it yourself read-only with
`python/.venv/bin/python scripts/check_registry_drift.py` (it needs Python 3.11+); `--report` is what files
an issue, and only CI passes it. Offline, `--packages-json FILE` reads internal's answer from a file, and
partner is checked only if `--partner-packages-json FILE` is given too — the output says so when it is not.

To record a version that is *deliberately* never going to be published — `v0.7.69`, `v0.7.70` and
`v0.7.72` are permanent gaps of exactly this kind — close its drift issue and label it
**`deliberately-unpublished`**. Both acts are required, and the check still prints a `::warning::`
naming that issue on every run: a suppression that has outlived its reason must not become silence.
The label suppresses only the issue it is on: suppressing a version's internal issue does not silence
its partner issue, nor the reverse.

**Consuming it** — point the consumer at Cloudsmith and add the dependency:

```sh
# npm (e.g. the control plane): .npmrc
@zer07labs:registry=https://npm.cloudsmith.io/zer07labs/internal/
//npm.cloudsmith.io/zer07labs/internal/:_authToken=${CLOUDSMITH_API_KEY}
#   package.json → "dependencies": { "@zer07labs/seam-sdk": "^0.7" }  # version follows the runtime release

# Python: pip. NOTE the pip index host (dl.cloudsmith.io/basic/…/python/simple/) is DIFFERENT from the
# twine upload host (python.cloudsmith.io/…/) — Cloudsmith serves install and upload from separate hosts.
# Fetch seam-sdk from this index ONLY, into an empty folder, then install the file; its dependencies come
# from PyPI. Never give pip both indexes at once: it treats them as one pool.
pip download seam-sdk --no-deps --only-binary :all: --dest seam-wheel --index-url \
  https://token:${CLOUDSMITH_API_KEY}@dl.cloudsmith.io/basic/zer07labs/internal/python/simple/
pip install seam-wheel/seam_sdk-*.whl
```

> Endpoint hosts follow the per-format Cloudsmith convention (`cargo.cloudsmith.io/…` → `npm.`/`python.`).
> If a call 4xx's on a URL, confirm it against Cloudsmith → the repo → **Set Me Up**.

## Partner distribution (private — Cloudsmith `zer07labs/partner`)

**`zer07labs/internal` is never partner-accessible, and no permission grant changes that.** It holds the
thirteen private runtime crates (`seam-kernel`, `seam-crypto`, `seam-store`, `seam-kms-vault`, `seamd`)
and `seam-learning-keys` alongside the SDK. Cargo crates ship **source**, so a token that can read
`internal` can read the closed half of the product. There is no read scope that lets a partner see the
wheel and not the crates.

So partner-facing packages are **copied into a second repo, `zer07labs/partner`**, which contains only what
a design partner installs. A partner gets an entitlement token to `partner` and never to `internal`.

| | `zer07labs/internal` | `zer07labs/partner` |
|---|---|---|
| Who holds a token | employees / CI only | design partners |
| Contents | everything — SDK **and** the private runtime crates | the allowlist below, nothing else |
| How things arrive | `publish.yml` uploads | copied from `internal` after a verified release |

**What gets promoted is an explicit allowlist**, literal in
[`scripts/promote-to-partner.sh`](scripts/promote-to-partner.sh):

```
@zer07labs/seam-sdk|npm
seam-sdk|python
```

There are no globs and no "everything except". A package that is not on this list by **name and format**
is never copied — and a name on the list that matches nothing in `internal` is a **refusal**, not a skip,
so a half-promoted release cannot report success. Format is part of the key because `internal` already
carries a crate called `seam-verify`: a name-only match would put Rust source in a partner's hands the
day something publishes a crate named `seam-sdk`. Adding a package means editing that list in a reviewed
commit.

**When it runs.** `publish.yml`'s `promote-partner` job, gated on `registry-smoke` — the only job whose
success shows the release actually *landed* (it installs the published artifact back out of Cloudsmith and
runs the conformance vectors). Promoting on "npm and python both succeeded" would forward a version that
uploaded and never became installable. Nothing about where the SDK publishes has changed: `internal` is
still the upload target and still what every internal consumer resolves.

**Backfilling already-published versions** — [`promote-partner-backfill.yml`](.github/workflows/promote-partner-backfill.yml),
`workflow_dispatch`, taking either one `version` or a `since` floor. Locally:

```sh
CLOUDSMITH_PARTNER_API_KEY=… ./scripts/promote-to-partner.sh 0.14.3
CLOUDSMITH_PARTNER_API_KEY=… ./scripts/promote-to-partner.sh --since 0.7.47
```

Safe to re-run and safe to resume after a timeout: the script checks the destination before every copy.
That check is load-bearing, not defensive — **`cloudsmith copy` is not idempotent.** Copying a package
that is already in the destination exits **0** and creates a *second* copy under a new slug, so
"tolerate the already-exists error" (how the publish jobs handle re-runs) cannot work here; there is no
error to tolerate.

> **The CLI verb is `copy`.** `cloudsmith promote` is an alias for **`move`** — it would take the version
> *out* of `internal`, where every internal consumer resolves it, with no undo. Both workflows pin
> `cloudsmith-cli==1.11.1` so that stays true.

*Credentials.* A **separate** key, `CLOUDSMITH_PARTNER_API_KEY`, a secret of this repo's GitHub environment
**`cloudsmith-partner`**, backed by the Cloudsmith service account **`ci-partner-promote`** — `partner` Write,
`internal` Read, nothing else. The same value is mirrored to **Doppler `shared-ci/prd`**, which is where you read it back
from: a GitHub secret is write-only, and the backfill above is meant to be runnable by hand, so a value
that exists *only* in GitHub cannot be used locally. `CLOUDSMITH_API_KEY` is stored the same way, for the
same reason.

> **Rotating it means updating BOTH stores.** Cloudsmith's API returns a service key **masked**
> (`****xxxx`) after creation — the real value is shown once, at creation or at
> `POST /orgs/zer07labs/services/ci-partner-promote/refresh/`, and that endpoint **rotates the key as a
> side effect of being called**. So a rotation is: call `refresh`, capture the response body, write it to
> the GitHub environment `cloudsmith-partner` *and* to Doppler. Skip either and promotion starts failing with a
> 401 that reads like a permissions problem. Deliberately **not** the publishing key: that one can push to `internal`, and promotion has
no business being able to. Raw value, **no `Bearer ` prefix** (that prefix belongs to the Cargo token; the
script refuses a prefixed key rather than letting it surface as a confusing 401).

> **The explicit grant is not what makes it safe — the repository default is.** A Cloudsmith repo has a
> `default_privilege` that applies to every org member and service account *on top of* any explicit grant,
> and `internal` was set to **`Admin`**. So `ci-partner-promote`, holding an explicit `Read`, could still
> push a package into `internal` — measured, not theorised. `internal.default_privilege` is now **`None`**
> (matching `partner` and `internal-staging`), which costs nobody access because every real consumer holds
> an explicit grant: team `seam` Write, service `ci-seam-runtime` Write, `ajit-koti` Admin. **If that
> default is ever set back to `Admin`, the partner token silently regains write on `internal` and nothing
> in CI will notice.**

**Onboarding a partner.** Each partner gets **their own** entitlement token on `partner` — never a
shared one, and never an API key. Mint it:

```sh
curl -sS -w '\nHTTP %{http_code}\n' -X POST \
  -H "X-Api-Key: $CLOUDSMITH_API_KEY" -H "Content-Type: application/json" \
  -d '{"name":"acme-corp"}' \
  https://api.cloudsmith.io/v1/entitlements/zer07labs/partner/
```

Print the status. `CLOUDSMITH_API_KEY` lives in Doppler (`shared-ci/prd`), not in anyone's shell profile,
so the common way to run this is with the variable unset — which returns `401
{"detail":"Incorrect authentication credentials."}`. Under a bare `-s`, with the body piped into a parser
expecting `token`, the only thing that surfaces is a `KeyError: 'token'` from the parser, which reads like
a response-shape problem rather than an auth failure. Prefix the command with
`doppler run -p shared-ci -c prd --` or export the key first.

The response comes back with `token` **masked** (`****************`), exactly as service keys do — piping
it straight to `["token"]` yields asterisks, not a credential. Read the real value back from the
`slug_perm` the create returned:

```sh
curl -s -H "X-Api-Key: $CLOUDSMITH_API_KEY" \
  "https://api.cloudsmith.io/v1/entitlements/zer07labs/partner/<SLUG>/?show_tokens=true" \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])'
```

Per-partner matters for revocation and attribution: `POST …/<SLUG>/disable/` cuts off one partner without
touching the others, and each token carries its own `downloads`/`clients` counters. The two entitlements
Cloudsmith auto-creates on any repo — `Default` and one named for the creating user — are **not** for
handing out: `Default` is shared by everything that doesn't name a token, and the user-bound one inherits
its owner's account and, like all user tokens, **cannot be edited or scoped** (`400 {"detail": "User
tokens cannot be edited!"}`). Only deactivation constrains those.

There is nothing to store on our side. The token is readable from the API whenever it is needed, so it
does not belong in Doppler or a GitHub secret.

**What the partner configures.** The two ecosystems use **different hosts and different auth shapes**,
which is the step that reliably costs an afternoon:

```sh
# npm: .npmrc — host is npm.cloudsmith.io, token as _authToken
@zer07labs:registry=https://npm.cloudsmith.io/zer07labs/partner/
//npm.cloudsmith.io/zer07labs/partner/:_authToken=${SEAM_PARTNER_TOKEN}

# Python: pip — host is dl.cloudsmith.io, token as the basic-auth password
# Fetch seam-sdk from this index ONLY, into an empty folder, then install the file; its dependencies come
# from PyPI. Never give pip both indexes at once: it treats them as one pool.
pip download seam-sdk --no-deps --only-binary :all: --dest seam-wheel --index-url \
  https://token:${SEAM_PARTNER_TOKEN}@dl.cloudsmith.io/basic/zer07labs/partner/python/simple/
pip install seam-wheel/seam_sdk-*.whl
```

The entitlement token also works in pip's path form —
`https://dl.cloudsmith.io/<TOKEN>/zer07labs/partner/python/simple/` — which keeps it out of a userinfo
field that some tools log. The literal `token:` in the basic form is the username and is not a
placeholder; `<TOKEN>:` with an empty password is a **401**. For npm there is no path form at all: every
`dl.cloudsmith.io/<TOKEN>/…/npm/…` spelling returns 404, including the registry root.

> **`CLOUDSMITH_PARTNER_API_KEY` is not the credential to paste here** — and the reason this warning
> exists is that it *works*. Drop the service key into either snippet above and the install succeeds, so
> nothing signals a mistake. That key also reads `internal`: fetching a private runtime crate with it
> returns **200**, measured. Handing it to a partner ships them the closed half of the product. The
> variable above is deliberately named `SEAM_PARTNER_TOKEN`, not `…_API_KEY`, so the two are not
> interchangeable at a glance. A partner-repo entitlement token, by contrast, is structurally confined:
> against `internal` it returns 404 for cargo and pip and 401 for npm — and that 404 is a real denial, not
> a missing object, since the same URL returns 200 under a token that is allowed to read it.

## Contract changes

The contract is versioned and **backward-compatibility-checked** in the runtime repo's CI (`buf breaking`),
so a change there can never silently break a generated client. Regenerate after a contract release.

**Regenerating is not adopting.** Two committed manifests declare the surface this SDK expects, and
`check-contract` set-compares each against the generated stubs **per language, in both directions**:

| Manifest | Declares | Catches |
|---|---|---|
| `contract/rpc-manifest.txt` | every `seam.api.v1` RPC | a new **verb** landing unwired |
| `contract/field-manifest.txt` | every `seam.api.v1` message **field** | a new **field** landing unwired |

The field manifest exists because the RPC one is blind a level down, and that blindness has already
cost real surfaces: `collective_outcome` regenerated in and sat unread, and the four ACDP D3 receipt
slots plus P2 `retraction` landed on `ContextBinding` with every gate green.

Both directions fail loud, and they mean different things — a symbol **missing** from the stubs is a
stale generation or a *removed* (breaking) contract change; a symbol **not in the manifest** is
something new that landed, and that refusal is the moment someone decides whether this SDK carries it.

**The escape is one command, and it comes second:**

```sh
scripts/check-contract.sh --write-manifest   # rewrites BOTH manifests, from the Python stubs
```

Decide first — wire the verb/field into the hand-written clients, or record in the PR why not — then
run it and commit the manifest diff alongside that decision. Running it first turns a deliberate
refusal back into the silent pass the manifests replaced. TypeScript is the cross-check, never the
source, so the two stub trees are read independently and neither can vouch for the other.

Both manifests record **names only** — not tags, not types. A field retagged or retyped is a
wire-breaking change and is invisible to them; `buf breaking` is what covers that.

## Session lifecycle & budgets (enterprise 6.2)

Python and TypeScript expose the **incremental session** path — `open_session` → `submit_proposal`/
`submit_vote` → `submit_commit`, with `cancel_session`/`expire_session`/`session_status` — alongside the
one-shot `run_decision`. The R9 **resume** is the exception: it moved to the **management** plane (rt-D),
so it is `SeamAdminClient.resume_session(session_id, approver, …)`, not a data-plane call (the data-plane
`resume_session` tombstone is removed). The multi-dimension budget surface is first-class; all three clients
(Py/TS + the Rust `seam-client`) document **identical** semantics:

| Rule | Behavior |
|---|---|
| Legacy `budget` (int) | The message-count limit. `0` ⇒ the server default (32). The SDK entry points default to `0` — they never bake the server's default client-side. |
| `limits.messages` | Overrides the legacy `budget` when set. |
| Absent `limits` dimension | Unlimited on that dimension (`tokens`/`cost_micros`/`wall_ms`). |
| `soft_pct` | Soft-warning threshold as % of any limit (server default 80). |
| Per-step `usage` | Absent ⇒ zero; the orchestrator reports what the agent runtime spent. |
| **Suspended** | A hard breach returns a step with `state == "Suspended"` — an **ok step, not an error**. |
| `resume` with a raise | The R9 approver (on the **management** plane: `SeamAdminClient.resume_session`) raises any dimension; the session then continues. |
| Scope-floor denial | Surfaces as gRPC **`PERMISSION_DENIED`** (distinct from `INVALID_ARGUMENT`). |

`uint64` budget dimensions are `bigint` in TypeScript and `int` in Python. The live 6.2 suspend→raise→resume
loop is covered by `test_budget_suspend_resume_loop` (Python) and the "6.2 budget loop" test (TS).

### Requester (RT4, runtime 0.95.0)

`open_session(…, requester="p_…")` (TS: `openSession(agent, { …, requester: "p_…" })`) names the human
principal the session was opened for, as the control plane's **pseudonymous** principal id. It is
optional: omitted, the request carries no `requester` and behaves exactly as before. It is
caller-asserted metadata, enters no digest or event, and the runtime stores it sealed as personal data.

- The SDK sends `requester { kind: REQUESTER_KIND_HUMAN, id }`, the gRPC/proto spelling (proto JSON:
  `"REQUESTER_KIND_HUMAN"` or `1`). The runtime's own HTTP `POST /v1/sessions` route spells the kind
  `"human"` and refuses the proto spelling; this SDK speaks gRPC only, so that never applies to it.
- The id must be `p_` followed by `[A-Za-z0-9._:-]`, 3–128 bytes in total. A raw email or IdP subject is
  refused. The SDK checks this before any RPC (Python `ValueError`, TS `RangeError`), and the runtime
  refuses it again with `INVALID_ARGUMENT`. Neither error echoes the id. `valid_requester_id` /
  `validRequesterId` exposes the check.
- Go, Java and Kotlin have no hand-written session builders. They set `OpenSessionRequest.requester`
  on the generated stubs, and only the runtime checks the id.

## Request features (advisory serving)

`run_decision`/`runDecision` take an optional `features` map (`dict[str, str]` / `Record<string, string>`).
The runtime's advisory learning classifier keys `context_class` on them; they **never** affect the sealed
record — a decision seals identically with or without features (mirrors the Rust reference's
`run_decision_with_features`). Default absent ⇒ no features (non-breaking). Covered by the
"features never affect the sealed record" test in both Py + TS.

## Many decisions on one stream (`RunDecisions`)

`run_decisions`/`runDecisions` (Python sync and aio, TS) is a thin pass-through over the `RunDecisions` stream:
you send `DecisionStreamRequest` frames and read one `DecisionStreamResponse` per frame, matched by `id`, in
completion order. A frame asks for a block of admission nonces or for one decision. You build each decision's
presentation yourself (`build_presentation`/`buildPresentation`) with one nonce of a block, spent once.

- A refused frame is an **answer** (`refusal`: status code, message, details); the stream goes on. Only the
  stream's own failure raises, typed, while you iterate. A frame not answered by then has an unknown result.
- Nothing is checked, resent or reopened for you, unlike `run_decision`.
- There is no deadline unless you pass one, and it bounds the whole stream. Bound one frame with its
  `timeout_ms`.
- Go, Java and Kotlin have no hand-written client; they call `RunDecisions` on the generated stubs.

## Management plane — GDPR erasure & governance (`SeamAdminClient`)

The governance surface (`SeamAdmin`) is served on a **separate management listener**
(`SEAM_GRPC_MGMT_LISTEN`), never the data plane, and is gated by an **operator token** — a compact-JWS
credential the control plane mints against the runtime's `operator_keys` trust root, enforcing a per-verb
scope (the deprecated shared `SEAM_MGMT_TOKEN` bearer was removed in seam-runtime #175). The Py + TS SDKs
expose it as a **distinct `SeamAdminClient`** you point at the management endpoint:

```python
admin = SeamAdminClient.connect("mgmt.host:8443", token="…")   # omit token only against a dev server
preview = admin.preview_erasure("tenant", subject)             # non-destructive
cert = admin.erase_subject("tenant", subject, len(preview.would_erase))   # or: erase_subject_confirmed(...)
```

**Erasure is preview → confirm → erase** (runtime audit P0.1): `preview_erasure`/`previewErasure` is
non-destructive (returns `would_erase` / `held` / `already_erased` / `subject_enrolled` — directory
state only, whether `subject` currently has an active enrollment in `tenant`, absent on servers
predating it); `erase_subject`/`eraseSubject` requires
a **non-empty `tenant`** scope (erasure never crosses tenants) and a `confirm_count` that must **equal the
preview's `would_erase` count**, and returns a signed, chain-anchored `ErasureCertificate`.
`erase_subject_confirmed`/`eraseSubjectConfirmed` does both in one call. The client also wraps the governance
RPCs (`enroll_tenant`, `revoke_tenant`, `list_tenants`, `register_party`, `place`/`release_legal_hold`, `enforce_retention`,
`audit_trail`). The live preview→confirm→erase flow (+ empty-tenant / wrong-count rejections + bearer-auth)
is covered by `test_admin.py` (Python) and `admin.test.ts` (TS).

Party/grant lifecycle is symmetric: `register_party` has its inverse `remove_party`, cross-namespace
grants are managed with `place_grant` / `revoke_grant` / `list_grants`, and `enroll_tenant` has its
inverse `revoke_tenant` (same wrappers in TS).

`SeamAdminClient` also **streams sealed events** (`seam-event.v1`) via `stream_events` /
`streamEvents`: **drain** mode (`follow=False`) yields what is there now and closes; **live-tail** mode
(`follow=True`) yields the backlog then keeps yielding new events (resume by position, below; dedup by
`event_id`; ends cleanly on server shutdown, or deliberately — Python returns an `EventStream` handle with
`.cancel()`, TS takes an `AbortSignal`). For streamed `DECISION_SEALED` events,
`verify_streamed_record_digest` / `verifyStreamedRecordDigest` recomputes the v2 **or v3** record
digest client-side (a v3 record stripped of its mandatory `context_digest`/`participation_digest`
raises `RecordDigestStripError` rather than returning a mismatch — a strip and a rewrite are
different events); `KNOWN_KINDS` lists the event kinds the SDK types (unknown kinds always pass through
opaque). Sealing a decision emits a `DECISION_SEALED` event — asserted live in both SDKs.

Events have no outbox `seq` (deleted from the contract), so both calls go by **position** (a `ChainLocator`: the chain plus
`flow_seq`, read off an event with `locator_of` / `locatorOf`). Resume with one position per chain, each
naming the *next* `flow_seq` to deliver: `stream_events(from_locators=...)` / `streamEvents({ fromLocators })`.
Re-drive with `redrive_events_at(tenant, locator, to_flow_seq=...)` /
`redriveEventsAt(tenant, locator, { toFlowSeq })`.

### Bound (DPoP) operator tokens

An operator token minted with a **key binding** (runtime ≥ 0.54.0; its claims carry `cnf.jkt`) is refused as
Bearer. Every management call must carry `authorization: DPoP <token>` and a fresh RFC 9449 proof, signed by
the Ed25519 key the token is bound to, over that call's exact request bytes. aws-stg's management plane
requires it (runtime ≥ 0.55.0 refuses an unbound token on a non-loopback listener without a client CA). All
five SDKs sign these proofs. One shared vector, `conformance/mgmt_dpop_vector.json`, pins them byte for byte.
The grammar is `docs/specs/mgmt-dpop.md`, a pinned copy of the runtime's.

**The key comes from the management console's one-time reveal.** When you mint a token with DPoP on, the
console shows the token and, next to it, a private JWK, **once**:

```json
{"kty":"OKP","crv":"Ed25519","x":"IVL40Zt5HSRFMkLhXy6rbLfP-ntqXtMAl5YOBpiB2xI","d":"QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI"}
```

That is the **public test vector's key** (seed `0x42` × 32), shown only for its shape. Never use it. Treat
your reveal like the token, or more carefully:
- Copy the JSON exactly as shown into your secret manager, or into an environment variable read at start-up.
- Never commit it, and never write it to a log. Each SDK's key object prints only its thumbprint (`jkt`).
- It cannot be shown again. If it is lost, mint a new token.

`d` is the private half, and `x` is checked against it on load, so a mistyped reveal fails at load, by name.

**Python**:

```python
import os

import grpc
from seam_sdk import OperatorDpopKey, SeamAdminClient

key = OperatorDpopKey.from_jwk(os.environ["SEAM_OPERATOR_DPOP_JWK"])
admin = SeamAdminClient.connect(
    os.environ["SEAM_MGMT_TARGET"],
    token=os.environ["SEAM_OPERATOR_TOKEN"],
    dpop_key=key,
    credentials=grpc.ssl_channel_credentials(),
)
tenants = admin.list_tenants()
```

**TypeScript** (`OperatorDpopKey` and `SeamAdminClient` from `@zer07labs/seam-sdk`):

```ts
const dpopKey = OperatorDpopKey.fromJwk(process.env.SEAM_OPERATOR_DPOP_JWK!);
const admin = SeamAdminClient.connect(process.env.SEAM_MGMT_URL!, {
  token: process.env.SEAM_OPERATOR_TOKEN!,
  dpopKey,
});
const tenants = await admin.listTenants();
```

**Go** (`github.com/zer07labs/seam-sdk/go/mgmtdpop`). `creds` is your TLS transport credentials:

```go
key, err := mgmtdpop.ParseJWK([]byte(os.Getenv("SEAM_OPERATOR_DPOP_JWK")))
if err != nil {
	return err
}
opts, err := mgmtdpop.DialOptions(key, os.Getenv("SEAM_OPERATOR_TOKEN"), "")
if err != nil {
	return err
}
cc, err := grpc.NewClient(target, append(opts, grpc.WithTransportCredentials(creds))...)
```

**Java** (`com.zer07labs.seam.MgmtDpop`). `channel` is your TLS channel to the management listener:

```java
MgmtDpop.Key key = MgmtDpop.Key.fromJwk(System.getenv("SEAM_OPERATOR_DPOP_JWK"));
Channel signed = ClientInterceptors.intercept(
        channel, MgmtDpop.interceptor(key, System.getenv("SEAM_OPERATOR_TOKEN"), null));
```

**Kotlin** (`com.zer07labs.seam.MgmtDpop`):

```kotlin
val key = MgmtDpop.Key.fromJwk(System.getenv("SEAM_OPERATOR_DPOP_JWK"))
val signed = ClientInterceptors.intercept(channel, MgmtDpop.interceptor(key, System.getenv("SEAM_OPERATOR_TOKEN")))
```

Python and TS sign through `SeamAdminClient`. Go, Java and Kotlin have no management client, so they install
an interceptor on the channel your generated `SeamAdmin` stubs use, like `routing` / `TenantRouting`.

**Mistakes fail when you connect, not on the first call.** These pairings are refused before any call,
because the runtime would refuse every call with the same opaque 401:
- a key without a token, and (Python and TS, which also send unbound tokens) a bound token without its key;
- an unbound token with a key;
- a key that is not the one the token names;
- a token whose `aud` is a list (pass `aud` explicitly).

`aud` defaults to the token's own `aud`, which is right for every token made for the runtime you call. It must equal
that runtime's `SEAM_RUNTIME_AUD`, `seam-runtime:<cell>`: a runtime takes only tokens made for its own audience. A
token without an `aud` signs for `seam-runtime`, the audience of a development runtime.

**Other rules:**
- **Clock.** The runtime accepts a proof whose `iat` is within **60 s** of its own clock. A host that has
  drifted further gets `UNAUTHENTICATED` on every call, so check the host clock (NTP) first.
- **Retries.** The runtime burns each proof on first use, so every attempt is signed anew. Retry by making
  the call again. Never use a transport retry policy that resends a call's metadata.
- **Streams.** A server-streaming call's one request is signed. A proof binds exactly one request message, so
  Go, Java and Kotlin refuse a client-streaming call, and TS refuses any call that sends other than one
  message. No management RPC streams requests, and Python's interceptor signs only the unary and
  server-streaming shapes.
- **The HTTP management plane.** `mgmt_dpop_http_headers` / `mgmtDpopHttpHeaders` / `mgmtdpop.HTTPHeaders`
  / `MgmtDpop.httpHeaders` return both headers for one request. The proof binds the method, the URL (as
  `https://<host>[:port]<path>`, with the query dropped) and the body. Send exactly that body to exactly that
  URL, and call the helper again for every request.

## Data-plane surface

Beyond decisions & sessions, `SeamClient` wraps the rest of the data plane: independent proof retrieval +
local verification (`get_commitment_proof`, `verify_decision`), server-side trust
(`verify_commitment`, `verify_party_anchor`, `verify_party_attestation` — the A4 signed chain-head
check, boolean verdict, tamper/unknown/wrong-tenant ⇒ `False` never an exception;
`verify_party_anchor`/`verifyPartyAnchor` take an optional `tenant`, scoping the lookup — omitted, it
defaults to the untenanted partition), context binding
(`register_context`, `resolve_context`), and advisory outcome reporting (`report_outcome`, Plan R —
emits a `LEARNING_OUTCOME`, never mutates the sealed record). It says right (`True`), wrong (`False`) or not given
(`None`, in TypeScript `null`); a report that says "not given" needs a reward, a metric or (Python) a label.

**Context binding needs a credential (runtime 0.72.0+, B1 Phase 2).** `RegisterContext` and
`ResolveContext` (`seam.api.v1.SeamContext`, also `POST /v1/context` and `POST /v1/context/resolve`) serve
only a proven subject: the #508 request credential (`x-seam-ticket-bin` + `x-seam-call-sig-bin`) or a
cert-bound mTLS identity. `register_context` / `resolve_context` (`registerContext` / `resolveContext`) take
`credential=` (`opts.credential`) like the credentialed reads, default to the bound agent, sign the
**bodied** gRPC framing (empty resource id, `sha256:` digest of the whole request message) and refresh a
rejected ticket once. `RegisterContext` is replay-guarded, so a resend re-signs under a fresh ticket;
`ResolveContext` is a read and is not. An unbound client with no credential is refused `UNAUTHENTICATED` by
a 0.72.0 runtime; an older runtime passes the headers through unchecked. Go, Java and Kotlin carry no
client for these verbs: send the same two headers yourself — `RequestCredentials` (Java/Kotlin) and
`go/crypto`'s `RequestSig` already sign any verb, bodied included.

**Runtime version (runtime 0.63.0+, seam-sdk#307).** `server_info()` / `serverInfo()` return the runtime's
version, a semver string such as `"0.63.0"`, verbatim. Like `issuer_aid` the call is credential-free (no
ticket, no agent) and never retried. A runtime older than 0.63.0 raises `UnimplementedError`; fall back to
an explicitly configured version or to control-plane discovery. The SDK does not compare versions: feed the
string to your own compatibility resolver (seam-mcp's `compat.resolve` is one). The value is server-asserted
and unsigned, so use TLS on any non-loopback endpoint and treat it as a compatibility input, never a trust
signal. Go, Java and Kotlin generate the verb from the BSR module and carry no client for it.

**`authorize` — the 1-RTT advisory tool-call gate.** Both clients expose the pre-tool-call
`Authorize` verb: a ticketed call (admission handshake amortized across calls, refreshed at 80% TTL,
revocation-stampede-safe, and on an `UNAUTHENTICATED` refreshed once and resent once — the same
single refresh the credentialed reads `get_escalation`, `get_authorize_record`, `session_status`, `get_decision`,
`replay_decision`, `get_commitment_proof` (so `verify_decision`), `report_outcome` and the seven
`submit_*` steps take when they carry a credential, #275; `open_session`, `cancel_session` and
`expire_session` make exactly one call. `report_outcome` also waits about 5 s for a decision the runtime cannot read
yet, and marks a lost reply `may_have_happened`. A `submit_*` resend after a step that sealed the session returns
the sealed `decision_id` with no `collective_outcome`; the record's own copy is
`seal_attestation_of(get_decision(...))`, which on runtime 0.61.x reads `NOT_RECORDED` (see
*Explaining a sealed record* below), and `usage` is not part of a step's identity) returning a typed `AuthorizeResult` with the closed verdict set
ALLOW / DENY / TRANSFORM / ESCALATE; an unrecognized verdict raises `UnknownVerdictError` (never an
implicit allow), and a TRANSFORM without a transformed input raises `ProtocolViolationError`. The
offline helpers `record_digest_v4` (with `RecordDigestStripError` and
`UnsupportedRecordDigestVersion`) and
`verify_chain_head_attestation` are exported at top level for consumers verifying exported streams
without the `verify/` binary.

**Explaining a sealed record (runtime 0.61.0+, seam-sdk#273).** `get_decision` / `getDecision` return
the raw `DecisionRecordView`. Read it through three decoders rather than the raw fields:

- `policy_enforcement_of(view)` / `policyEnforcementOf(view)`, the same decoder as for a
  `DecisionResponse` or `SessionStep`, answers "was this gated, and by what?". On a record it is derived
  from the record's own columns, so it is always present on 0.61.0+ and answers even after crypto-shred.
  `None`/`undefined` means a runtime older than 0.61.0.
- `seal_attestation_of(view)` / `sealAttestationOf(view)` returns `SealAttestation(availability,
  seal_reason, collective_outcome)` — why the record was sealed and, for a commit, the runtime's own
  collective outcome — or `None`/`undefined` on a runtime older than 0.61.0. `availability` is one of `RECORDED`, `NOT_RECORDED`, `KEY_UNAVAILABLE`, `ARCHIVED`,
  `CLEARANCE_DENIED`, `UNAVAILABLE` or `UNRECOGNIZED`, and only `RECORDED` carries a payload. On runtime
  0.61.x every record reads **`NOT_RECORDED`**; attestations are written from runtime 0.62.0 with no SDK
  change. `UNRECOGNIZED` (UNSPECIFIED included) means this SDK does not know the value: read it as
  withheld. Neither availability nor seal reason ever raises; an unknown verdict inside a `RECORDED`
  collective raises `UnknownCollectiveVerdictError`, as on the immediate response. The state meanings
  are the `SealAttestationAvailability` comments in `seam.api.v1`.
- `allocation_of(view)` / `allocationOf(view)` (runtime 0.76.0+, Branchpoint BP-8) returns
  `AllocationView(availability, allocation)` — which experiment arm the decision was allocated to — or
  `None`/`undefined` on a runtime older than 0.76.0. `availability` takes the same seven values and the same
  reading rule as the seal attestation's, and only `RECORDED` carries an `Allocation` (mode, experiment and
  variant ids, intended and served action, the allocation propensity, budget and budget epoch, config
  snapshot id, unit tag and digest, bucket version, commitment kid, decision point; `budget_epoch` is an `int` / `bigint`, full uint64). `mode` is a
  raw string (`split`, `none`, `router` or `holdout` today), never a closed set. Nothing raises. **A runtime after 0.247.0
  writes an allocation on every decision that it seals**: `none` and `router` are decisions in no experiment, and with `router` the
  allocation propensity is `None` / `undefined`, because the share is not known. `NOT_RECORDED` stays a normal state: an older
  runtime sealed the record outside an experiment, or the allocation could not be made.

  ```python
  view = allocation_of(client.get_decision(decision_id))
  if view is not None and view.allocation is not None:  # set only under RECORDED
      option = view.allocation.variant_id  # the arm of a split, else the policy; empty for a holdout
  ```

The attestation and the allocation are chain-bound but **not client-verifiable**: neither is a TCT input, so
`verify_decision` covers neither, and of these `verify/` sees only the chained `ciphertext_digest`, never the contents. Reads go at clearance **PUBLIC** unless you pass
`clearance=` (below), so a record whose handling rule needs more reads `CLEARANCE_DENIED`, never an
error. Participant verdicts are not on the view: read them from `get_commitment_proof`.
`policy_version` and `policy_rules_digest` are display values with no presence, not
`record_digest_v4` inputs. Go, Java and Kotlin carry the generated fields only, with no decoders.

**Clearance on the decision reads (#384).** `get_decision`, `replay_decision`, `get_commitment_proof`
and `verify_decision` take an opt-in `clearance=` (TypeScript: `{ clearance }`), sent as
`x-seam-clearance`. It must be exactly `Public`, `Internal`, `Confidential`, `Financial`, `Pii` or `Phi`
(`CLEARANCES`); anything else raises before any call, because the runtime would quietly read an unknown
label as `Public`. Omitted, nothing is sent. On `get_decision` it decides whether the seal attestation
and allocation read `CLEARANCE_DENIED`; on replay (runtime 0.101.0+) and proof it decides
`PERMISSION_DENIED`. The runtime honours it only on a plane in `allow` subject-header posture (behind a
trusted gateway); a `deny` or peer-cert plane strips it. Go: `clearance.NewContext`; Java/Kotlin:
`Clearance.X.interceptor()`. Details: `COMPATIBILITY.md` §4.

```python
from seam_sdk import CLEARANCE_FINANCIAL

view = client.replay_decision(decision_id, credential=agent, clearance=CLEARANCE_FINANCIAL)
```

**Async (Python).** `seam_sdk.aio` mirrors the full data-plane `SeamClient` for `asyncio` (same
signatures, shared ticket core). The management plane is **sync-only by design** — an async operator
runs `SeamAdminClient` in a thread.

## Errors & transport security

- **`IssuerMismatchError`** (Py + TS) is the one client-side semantic error — a key-substitution signal
  raised by `verify_decision`/`verifyDecision`, never downgraded to `false`.
- **Typed server errors.** Server failures are mapped to a status-code taxonomy under `SeamError`:
  `SeamRpcError` and subclasses `InvalidArgumentError` (empty tenant / wrong `confirm_count`),
  `PermissionDeniedError` (scope-floor denial), `UnauthenticatedError` (bad/missing management token),
  `NotFoundError`, `ResourceExhaustedError`, `UnavailableError`, … The mapping is **non-breaking**: in
  Python each is *also* a `grpc.RpcError` (so `except grpc.RpcError` and `.code()` still work); in TypeScript
  each *extends* `ConnectError` (so `instanceof ConnectError` and `.code` still work). Catch a specific
  subclass, or keep catching the raw transport error — both work.
- **TLS by default (BREAKING, security-q1).** Plaintext is used only where it cannot cross a network,
  or where you ask for it. Python `connect(...)` (sync, `aio`, `SeamAdminClient`) with no `credentials=`
  opens verified TLS with the system roots, unless the target is loopback (`localhost`, `127.0.0.0/8`,
  `::1`, a `unix:` socket) or you pass `allow_insecure=True`. Passing both `credentials=` and
  `allow_insecure=True` raises `ValueError`. TypeScript: an `https://` base URL is always accepted;
  `http://` only to a loopback host or with `{ allowInsecure: true }`; anything else throws
  `InsecureTransportError` before a socket opens. Hostnames are never resolved to decide "loopback".
- **Key files are owner-only (BREAKING, security-q1).** Every language's identity loader
  (`load_identity_file` / `loadIdentityFile` / `identity.LoadIdentityFile` / `IdentityFile.load`, and
  the facts loaders) refuses a bootstrap file that group or others can access, with
  `bootstrap file <path> is accessible by group or others (mode 0644); it holds a private key — run: chmod 600 <path>`.
  The rule is libpq's: `0600` or `0400` for any owner; a root-owned file may also be group-readable
  (`0440`/`0640`), which is what a Kubernetes Secret mounted with `defaultMode: 0440` and an `fsGroup`
  gives you — or mount it `defaultMode: 0400`. Windows is not checked (no POSIX mode bits).
- **The TS `Agent` seed is private (BREAKING, security-q1).** It lives in a `#seed` field: read it with
  `agent.seed()` (a copy), never `agent.seed`. `JSON.stringify(agent)` is `{"aid": …}` and
  `util.inspect` / `String()` show only the AID.
- **Deadlines.** Every unary call is bounded in both SDKs: ~2 s on the data plane, 30 s on the
  management plane (destructive calls must not hang forever), streams unbounded. Override per call
  (`timeout=` in Python, `timeoutMs` in TS); a breach maps to the typed `DeadlineExceeded` error.
- **Lifecycle.** Both clients expose idempotent `close()` (Python also context-manages). The data-plane
  `resume_session` tombstone is removed; resume is `SeamAdminClient.resume_session` on the management
  plane.

## Status

| Language | Transport (generated) | Crypto shim + ergonomic client |
|---|---|---|
| **Python** | ✅ | ✅ **complete** — one-shot + **sessions & budgets** + **features** + **management plane** (`SeamAdminClient`: erasure/governance) + context/trust/outcome + identity file (#201) + seed-free identity facts (#274); round-trips live |
| **TypeScript** | ✅ | ✅ **complete** — one-shot + **sessions & budgets** + **features** + **management plane** (`SeamAdminClient`: erasure/governance) + context/trust/outcome + identity file (#201) + seed-free identity facts (#274); round-trips live |
| Go | ✅ | ✅ **shim** — conformance-tested (Ed25519 PoP, AID, TCT verify, request credential) + identity file and seed-free facts (`go/identity`); ergonomic client over gen transport is a follow-up |
| Java | ✅ | ✅ **shim** — conformance-tested (Bouncy Castle) + `Agent`, `IdentityFile` (incl. seed-free `loadFacts`, #274), `RequestCredentials`; client is a follow-up |
| Kotlin | ✅ | ✅ **shim** — conformance-tested (Bouncy Castle) + `Agent`, `IdentityFile` (incl. seed-free `loadFacts`, #274), `RequestCredentials`; client is a follow-up |

The admission/TCT crypto is byte-identical across all five languages — pure stock Ed25519/SHA-256/JOSE,
conformance-tested against `conformance/vectors.json` (`admission` + `tct` sections). The wider crypto
surface (JCS/call-sig framing for `authorize`, `record_digest_v4`, chain-head attestation verify) exists
in **Python and TypeScript only** — its "every SDK MUST" vectors are scoped to languages with an
authorize surface, and wiring them is a named precondition of any future Go/Java/Kotlin ergonomic
client. Python (`python/`) is the reference each other language mirrors.


### Typed governing refusals and opt-in load-shed retry

Python exports `NOT_GOVERNED_REASON` and `is_not_governed(error)`; TypeScript exports the
same constant and `isNotGoverned(error)`. With seamd >= 0.82.0 they recognise the
`INVALID_ARGUMENT` refusal by reason first, then `COORDINATION`'s `cause` metadata.
Neither helper matches message text or changes the error. Older runtimes without these
structured markers are not recognised.

The retry helpers keep their existing session-only defaults. Opt in per call:

```python
from seam_sdk import load_shed_retry_classifier, with_session_retry

result = with_session_retry(
    lambda: client.report_outcome(
        decision_id, correct, idempotency_key=report_key, credential=agent,
    ),
    classifier=load_shed_retry_classifier,
    refresh_challenge=lambda: client.admit(agent),
)
```

```typescript
import { loadShedRetryClassifier, withSessionRetry } from "@zer07labs/seam-sdk";

const result = await withSessionRetry(
  () => client.reportOutcome(decisionId, correct, { idempotencyKey: reportKey, credential: agent }),
  {
    classifier: loadShedRetryClassifier,
    refreshChallenge: () => client.admit(agent),
  },
);
```

For Python async clients use `await with_session_retry_async(...)`; both the call and
`refresh_challenge` must return fresh awaitables. The built-in classifier retains session retries
(which include `FAILED_PRECONDITION / REFUSAL_UNRECORDED`), and adds `RESOURCE_EXHAUSTED /
QUOTA_EXCEEDED` and `FAILED_PRECONDITION / CONFIG_STALE`. Since seam-runtime#2761 those are what the
seal-tier verbs answer: a full admission nonce store is `QUOTA_EXCEEDED` (it was `UNAVAILABLE /
CHALLENGE_REFUSED`, HTTP 503; now HTTP 429 + `Retry-After`), a nonce-store fault or any fail-open fault
of `RunDecision` / `OpenSession` is `REFUSAL_UNRECORDED` (the same call is re-sent; a landed seal is
returned again), and a stale replica directory is `CONFIG_STALE` (5s). A session id already in use is
`INVALID_ARGUMENT / COORDINATION` (it was `ALREADY_EXISTS / SESSION_ALREADY_EXISTS`) and is never
retried: use a new id.
It waits for RetryInfo plus the existing exponential jitter (missing RetryInfo means zero server
delay). A runtime from before #2761 may still answer `UNAVAILABLE / CHALLENGE_REFUSED`; that refusal
requires the explicit callback: obtain a new challenge and complete admission, then retry the
original call once. A second challenge refusal or a failed recovery
propagates unchanged. No callback means no challenge retry. Recovery runs at most once per helper
invocation, within the attempt and wait limits; call/recovery durations retain their own RPC timeouts.

Custom classifiers replace the default policy: return `RetryDecision(delay_s=..., fresh_challenge=...)`
in Python, or `{ delayMs, freshChallenge }` in TypeScript; `None` / `undefined` refuses retry.
Delay must be finite and nonnegative. Python delays are seconds; TypeScript delays are milliseconds.
Only wrap unary operations safe to reissue, preserving any application idempotency key. Each
attempt must make a new SDK call so it signs fresh bytes; do not replay signed requests.

### Stage B ids and the chain locator (runtime 0.162.0)

Mint session ids with `new_session_id()` / `newSessionId()` (UUIDv7). **Any other form is refused before
the RPC** (`InvalidSessionIdError`), including the v4 and token ids that earlier releases accepted.
`parse_decision_id` / `parseDecisionId` reads both v1 `dec:{tenant}:{session}` and v2
`dec:{tenant}:{flow_id}:{l|s<version>}:{uuidv7}`; `validate_flow_id` refuses a leading `_`.
`locator_of(step)` returns the seal-ack chain locator and `step_position(step)` the server-assigned
`step_no` / `last_step_held`; both read absent or 0 until the runtime writes them (Stage B F3 / F6). See
COMPATIBILITY §1 for what is live at 0.162.0.

### Stage B retry arms (runtime 0.162.0, opt-in)

`stage_b_retry_classifier()` (TS `stageBRetryClassifier()`) adds three arms ahead of the default
classification; nothing changes without it. Send each step through a per-session `StepJournal` so a
`STEP_GAP` can re-send this participant's steps after `last_step_held`, then retry:

```python
from seam_sdk import StepJournal, stage_b_retry_classifier, with_session_retry

journal = StepJournal()  # one per session; clears itself on the seal ack
step = journal.wrap(lambda: client.submit_proposal(session_id, me, proposal_id, option, credential=agent))
with_session_retry(step, classifier=stage_b_retry_classifier(), journal=journal,
                   refresh_challenge=lambda: client.admit(agent))

commit = journal.wrap(lambda: client.submit_commit(session_id, commitment_id, action, credential=agent))
with_session_retry(commit, classifier=stage_b_retry_classifier(gate=True), journal=journal,
                   on_retry=lambda kind, attempt: log.info("retry %s after attempt %d", kind, attempt))
```

```typescript
import { StepJournal, stageBRetryClassifier, withSessionRetry } from "@zer07labs/seam-sdk";

const journal = new StepJournal();
const commit = journal.wrap(() => client.submitCommit(sessionId, commitmentId, action, undefined, { credential: agent }));
await withSessionRetry(commit, { classifier: stageBRetryClassifier({ gate: true }), journal });
```

- `STEP_GAP` (from SB-F6): re-send the journal's later and unacked steps in send order, then retry.
  Without a journal the call is retried once as-is.
- A refused admission challenge (`UNAUTHENTICATED`): `refresh_challenge` re-admits, then the call is
  re-invoked, once.
- `gate=True` only, around the commit of an incremental session: `GATE_ANSWER_EXPIRED` re-seals and
  `GATE_ANSWER_LOST` re-asks as a new attempt, both by re-issuing the commit. Neither is ever the Gate
  outage: `GATE_UNAVAILABLE` propagates to your own fallback. Do not wrap `run_decision` with it.

The `STEP_GAP` and Gate arms each get `arm_budget` rounds (default 1; the two Gate codes share one), and
the challenge arm is once-only, so a persistent refusal raises the runtime's typed error. An error from a
resend itself propagates (a `STEP_GAP` there raises the original refusal). Callers that treat an unclassified error as an outage must classify
`AbortedError` (`GATE_ANSWER_LOST`) first; it was `InternalError` before 0.162.0.

### Decision lifecycle, the Gate request half

`prepare_decision` (TS `prepareDecision`) asks the Gate ahead of the commit. `run_decision` and
`submit_commit` take the matching keyword parameters. **A runtime up to 0.246.0 refuses every one of them**
with `GATE_LIFECYCLE_NOT_BUILT`. A later one takes `gate_case` and `unit` on `run_decision`: a business event is then
decided once, and a second call about it gets the first decision's id in `earlier_decision`. `prepare_decision`, and the
parameters on `submit_commit`, are refused until the runtime has them switched on. Leaving them out changes nothing on the wire.

```python
from seam_sdk import GateCase, GateUnit, SeamRpcError, gate_retry_class, is_lifecycle_not_built

case = GateCase("payments.refund", {"amount_minor": 1250, "currency": "EUR", "first_party": True})
unit = GateUnit.business_event("evt-42")
# The open states both, and every vote is signed with them: vote_content_digest(…, gate_case=case, unit=unit).
client.open_session(agent, session_id, participants, gate_case=case, unit=unit)
...  # proposals and votes
try:
    prepared = client.prepare_decision(session_id, case, unit=unit,
                                       decision_id=decision_id, credential=agent)
except SeamRpcError as e:
    if is_lifecycle_not_built(e):
        ...  # the runtime does not serve the lifecycle yet: use the Gate path you use today
    else:
        cls = gate_retry_class(e)  # GateRetryClass.WAIT, FIX_INPUT, …: how to recover
```

The case is a flat JSON object: keys `[A-Za-z0-9_]{1,64}`, and each value a non-empty string, a bool or a
number within ±(2^53−1). Pass `bytes` to send an encoding of your own exactly. `decision_id` and a
`GateUnit.first_decision` reference must be v2 ids within `DECISION_ID_V2_PARTS_MAX`; `prepare_id` and
`decision_id` go together. A broken rule raises `InvalidGateRequestError` before any RPC.

**Go, Java and Kotlin** have no session client, so they carry the same checks as values for a caller that
builds its own `seam.api.v1` request from its own generated stubs (L5-dx-sdk): Go package `lifecycle`
(`GateCaseFromJSON` / `NewGateCase`, `BusinessEvent` / `FirstDecision`, `NewFullAnswer` /
`NewCompactAnswer`, `CheckGateFields`, `CheckPrepare`, `*InvalidGateRequestError`) and Java / Kotlin
`GateRequest` (`GateCase.fromJson` / `of`, `GateUnit.businessEvent` / `firstDecision`,
`GateAnswer.ofFullJson` / `ofCompact`, `checkFields`, `checkPrepare`, `InvalidGateRequestException`). Set the
checked values field for field on your request (`GateCase{Domain, CaseJson}` and so on); `CheckPrepare`
returns the `ask_id` to send, minting one when none is given. All five languages replay
`conformance/gate_request_vectors.json`. In Go an empty string is absent, as in proto3.

