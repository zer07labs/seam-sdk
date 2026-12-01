# security-q1 — SDK TLS by default, private TS seed, key-file permission check

Owner decision Q1 (security-hardening, 2026-11-30). Brief:
`/Users/Shared/zer07labs/.waves/security-hardening/briefs/s0-seam-sdk.md`; evidence:
`research/audit-findings.md:100-102`, `research/codex-3.md:3-19`. Anchors re-verified on main `44e1373`.

## Context

Three findings, all still present on main:

1. **Plaintext by default (HIGH).** Python `SeamClient.connect` (`python/seam_sdk/client.py:385-407`),
   its async twin (`python/seam_sdk/aio.py:160-177`) and `SeamAdminClient.connect`
   (`python/seam_sdk/admin.py:435-476`) call `grpc.insecure_channel(target)` whenever `credentials` is
   `None`, for **any** target, and the admin client then attaches `authorization: Bearer <operator
   token>` (admin.py:226-237). A remote target without explicit credentials sends the operator token in
   cleartext. TS takes a URL (`ts/src/client.ts:1140`, `ts/src/admin.ts:338`), so the scheme already
   chooses; but nothing stops `http://` to a remote host either. Go/Java/Kotlin have **no client and
   construct no channel** (grep: only `_test.go` files dial), so item 1 is Python + TS.
2. **TS seed is a public enumerable field (MED).** `export class Agent { constructor(public readonly
   seed: Uint8Array) }` (`ts/src/client.ts:257-260`); `SeamClient` keeps the agent on a TS-`private`
   (runtime-enumerable) field, and `LoadedIdentity` holds it too, so `JSON.stringify` / `util.inspect`
   of an `Agent`, a `LoadedIdentity` or a bound `SeamClient` prints the seed. Java/Kotlin/Go agents already
   keep the seed private with an AID-only `toString`; Python's default `repr` does not print it. TS only.
3. **Key files loaded regardless of mode (MED).** Every loader reads the bootstrap file without a mode
   check: Python `_read_and_validate` (`python/seam_sdk/identity.py:142-153`), TS `readAndValidate`
   (`ts/src/identity.ts:198-215`), Go `readAndValidate` (`go/identity/identity.go:177-191`), Java
   (`java/.../IdentityFile.java:227-241`), Kotlin (`kotlin/.../IdentityFile.kt:172-184`). Writers already
   create 0600. All five loaders share one validator per language ("same checks, same order, same
   messages", D-FACTS-CHECKS), so the facts loaders inherit the check.

All edits are in hand-written layers; no generated code (`_gen/`, `ts/gen/`, `gen/`) is touched.

## Phases

### P1 — Python: TLS by default, plaintext only to loopback or on explicit opt-in
- **Status:** DONE
- **Delivers:** `connect()` on `SeamClient`, `aio.SeamClient`, `SeamAdminClient` picks the channel as:
  `credentials` given → `secure_channel(credentials)`; else loopback target **or** `allow_insecure=True`
  → `insecure_channel`; else → `secure_channel(grpc.ssl_channel_credentials())` (verified TLS, system
  roots). `credentials` together with `allow_insecure=True` raises `ValueError` before any channel exists.
- **Depends on:** —
- **Files:** new `python/seam_sdk/_transport.py`; `client.py`, `aio.py`, `admin.py` (connect + docstrings);
  new `python/tests/test_transport_security.py`.
- **Approach:** one module owns the decision (`is_loopback_target(target)`,
  `channel_credentials_for(target, credentials, allow_insecure)` returning `Optional[ChannelCredentials]`
  where `None` means plaintext) so the three call sites cannot drift. The loopback classifier is the
  rule seam-adapters already ships and tested (`seam-adapters/core/seam_agent_core/transport_grpc.py:1405-1499`):
  `unix:` / `unix-abstract:` are local; any address list (literal or percent-encoded `,`, decoded to a
  bounded fixpoint) is remote; scheme prefixes `dns:///`, `ipv4:`, `ipv6:` stripped; host is local only
  if it is the literal `localhost` or an `ipaddress` loopback literal; hostnames are **never resolved**;
  unknown schemes are remote. Ported (not imported — the SDK must not depend on adapters), with the same
  case table as tests. **Why default-to-TLS rather than refuse** (adapters refuses): the owner's decision
  is literally "TLS by default"; refusing would also be acceptable security-wise, but a remote endpoint
  that does serve TLS (every Railway public endpoint) then just works with no code change, while a
  plaintext remote fails loudly at the handshake. The error-raising path is kept for the one genuinely
  contradictory input. **No env-var opt-in**: an ambient switch would let a deploy env silently downgrade
  every client in the process; the opt-in is a per-call keyword the reviewer sees. No new `SeamError`
  subclass: `errors.py` is diffed by seam-adapters' roster lane (errors.py:12-18) and a new non-RPC
  `SeamError` would need a downstream classification; a construction-time `ValueError` needs none.
- **Edge cases:** `[::1]:8090`, bare `::1`, `127.0.0.2`, `localhost:1`, `LOCALHOST`, `dns:///localhost:1`,
  `ipv4:127.0.0.1:1` → plaintext. `127.0.0.1.evil.com`, `localhost.evil.com`, `ipv4:127.0.0.1:1,10.0.0.1:1`,
  `%2C` / `%252C` variants, `seam-runtime:8090`, `x.railway.internal:8090`, `foo:///bar` → TLS. Empty
  target → TLS (grpc then fails; not ours to special-case). Interceptors (tenant, mgmt auth) still wrap the
  chosen channel exactly as today.
- **Acceptance criteria:**
  - A-1.1 For each of the three `connect`s, a non-loopback target with no credentials produces a
    `secure_channel` with `ssl_channel_credentials()` (asserted by monkeypatching `grpc.secure_channel` /
    `grpc.insecure_channel` / `grpc.aio.*` and recording which was called).
  - A-1.2 A loopback target with no credentials produces `insecure_channel` (existing live tests on
    `127.0.0.1` stay green unchanged).
  - A-1.3 `allow_insecure=True` + remote target → `insecure_channel`.
  - A-1.4 `credentials=X, allow_insecure=True` → `ValueError`, and no channel constructor is called.
  - A-1.5 The classifier table (≥ the edge cases above) passes.
- **Tests:** `python/tests/test_transport_security.py` (parametrized classifier table; per-`connect`
  channel-choice tests for sync/aio/admin, incl. the admin one with `token=` set — "http refused" for the
  bearer path means it rides TLS).
- **Docs:** connect docstrings; README "Errors & transport security" TLS bullet (P5).

### P2 — TS: refuse `http://` to a non-loopback host unless `allowInsecure: true`
- **Status:** DONE
- **Delivers:** `SeamClient.connect` and `SeamAdminClient.connect` validate `baseUrl` before any session:
  `https:` → ok; `http:` → ok only if the host is loopback or `allowInsecure: true`; any other scheme or an
  unparsable URL → refuse. Refusal throws exported `InsecureTransportError` naming both fixes.
- **Depends on:** —
- **Files:** new `ts/src/transport_security.ts`; `ts/src/client.ts` (`SeamClientOptions.allowInsecure`,
  connect); `ts/src/admin.ts` (`AdminConnectOptions.allowInsecure`, connect); `ts/src/index.ts` (export);
  new `ts/tests/transport_security.test.ts`.
- **Approach:** parse with WHATWG `new URL()` — the same parser connect-node hands the URL to, so the
  check sees the host the transport will dial (it normalises `127.1`/`0x7f.1` to `127.0.0.1`, which is
  then a correct loopback). Loopback = hostname `localhost` (exact, lower-cased by URL), an IPv4 in
  `127.0.0.0/8`, or `[::1]`. No DNS. TS has no "default" to flip: the scheme is explicit in the URL, so
  the TS form of "TLS by default" is "plaintext only where the brief allows it". Silently rewriting
  `http`→`https` was rejected: it changes an explicit caller input. Validation runs before
  `tenantHeaderInterceptor`/`managementAuth` so a refused URL opens nothing.
- **Edge cases:** `http://localhost.evil.com`, `http://127.0.0.1.nip.io`, `http://[::ffff:127.0.0.1]`
  (URL normalises to `[::ffff:7f00:1]` — treated remote; safe direction), `http://10.0.0.1`, `ftp://…`,
  `not a url`, `https://anything` ok, `HTTP://LOCALHOST:1` ok.
- **Acceptance criteria:**
  - A-2.1 `SeamClient.connect("http://seam.example.com:8090")` and the admin twin (with and without
    `token`) throw `InsecureTransportError`; the message contains `https://` and `allowInsecure`.
  - A-2.2 `http://127.0.0.1:…`, `http://localhost:…`, `http://[::1]:…`, any `https://` connect without error.
  - A-2.3 `allowInsecure: true` permits `http://` remote.
  - A-2.4 `InsecureTransportError` is exported from the package index.
- **Tests:** `ts/tests/transport_security.test.ts` (URL table + both connects).
- **Docs:** connect JSDoc; README TLS bullet (P5).

### P3 — TS: the Agent seed lives in a `#seed` private field
- **Status:** DONE
- **Delivers:** `Agent` stores a private copy in `#seed`; `seed(): Uint8Array` returns a fresh copy
  (parity with Java `Agent.seed()` / Kotlin `seed()`); `toJSON()` returns `{ aid }`;
  `[Symbol.for("nodejs.util.inspect.custom")]` renders `Agent { aid: '…' }`. Every internal reader
  (`client.ts:213`, `:285`, `:1173`, `:1265`, `identity.ts:304`) switches to `seed()`.
- **Depends on:** —
- **Files:** `ts/src/client.ts`, `ts/src/identity.ts`, any `ts/tests/*` reading `.seed`; new
  `ts/tests/agent_seed_privacy.test.ts`.
- **Approach:** ECMAScript `#private` is the only TS privacy that holds at runtime (TS `private` is
  enumerable). A getter named `seed` was rejected: it keeps the raw key one property-access away and
  invites logging `agent.seed`. Breaking change (`agent.seed` becomes a method) — allowed ("no backward
  compatibility"), called out in CHANGELOG; workspace sweep found no external TS reader of `agent.seed`.
  Constructor copies its input so a caller's later mutation cannot change the identity.
- **Edge cases:** `structuredClone(agent)` drops `#seed` (structured clone does not copy private fields and
  yields a plain object) — acceptable, no key leaks; `Object.keys`, spread, `JSON.stringify` of
  `LoadedIdentity` and of a bound `SeamClient` must carry no seed bytes.
- **Acceptance criteria:**
  - A-3.1 For a distinctive seed, neither its hex nor its byte values appear in `JSON.stringify(agent)`,
    `JSON.stringify(loadedIdentity)`, `JSON.stringify(boundClient)`, `util.inspect(x, {showHidden: true,
    depth: Infinity})` for each of those three, nor in `Object.keys(agent)`.
  - A-3.2 `agent.seed()` equals the input bytes and mutating the returned array does not change
    `agent.aid` or a later `seed()`.
  - A-3.3 All existing TS tests (signing, conformance vectors, identity round-trip) pass unchanged in result.
- **Tests:** `ts/tests/agent_seed_privacy.test.ts`.
- **Docs:** CHANGELOG breaking note (P5).

### P4 — All five languages: refuse a key file readable or writable by group or others
- **Status:** DONE
- **Delivers:** the shared validator in Python, TS, Go, Java and Kotlin refuses a bootstrap file whose
  mode has any bit in `0o077`, with one identical message:
  `bootstrap file <path> is accessible by group or others (mode 0644); it holds a private key — run: chmod 600 <path>`.
  Checked after open/not-found handling, before the content is parsed. Skipped where POSIX modes do not
  exist (Windows), mirroring the writers' own `fchmod` skip.
- **Depends on:** —
- **Files:** `python/seam_sdk/identity.py`, `ts/src/identity.ts`, `go/identity/identity.go`,
  `java/.../IdentityFile.java`, `kotlin/.../IdentityFile.kt`, and their tests
  (`python/tests/test_identity_file.py`, `ts/tests/identity_file.test.ts`, `go/identity/identity_test.go`,
  `java/.../IdentityFileTest.java`, `kotlin/.../IdentityFileTest.kt`), plus any test that loads a
  committed fixture (git stores fixtures 0644 — those tests copy to a temp file and chmod 0600).
- **Approach:** check the mode of **what is actually read**: Python `os.open` + `os.fstat` then
  `os.fdopen`; TS `fs.openSync` + `fs.fstatSync` + `fs.readFileSync(fd)`; Go `os.Open` + `f.Stat()` +
  `io.ReadAll`; Java/Kotlin have no descriptor stat in NIO, so `Files.readAttributes(path,
  PosixFileAttributes.class)` (follows links, like the read) immediately before the read, skipped when
  the `posix` view is unsupported. Descriptor-based checks close the swap-between-check-and-read window;
  the JVM residual window is documented. Symlinks are followed (as today) so the **target's** mode is
  judged — that is the mode that decides who else can read the key. Bits `0o077` (not just read bits):
  group/other write lets another user replace the identity. As built (diverges from the first draft):
  the libpq rule — a root-owned file may carry group read (`mode & 0o037`, so a k8s secret at
  `defaultMode` 0440 + fsGroup loads); any other owner gets `mode & 0o077`. No opt-out (Q-3).
- **Edge cases:** 0600 / 0400 accepted; 0640, 0604, 0620, 0644, 0666 refused; symlink → 0600 target
  accepted, → 0644 target refused; ENOENT still reports "bootstrap file not found" (order unchanged);
  facts loader refuses identically (shared validator).
- **Acceptance criteria:**
  - A-4.1 In each language, a 0644 file is refused by both the identity loader and the facts loader with
    the exact message above (path and octal mode substituted).
  - A-4.2 In each language, 0600 and 0400 load; 0640 and 0620 are refused.
  - A-4.3 The message is byte-identical across the five languages for the same path and mode.
  - A-4.4 Every pre-existing identity/conformance test passes (fixtures copied to 0600 where loaded).
- **Tests:** a perm-mode table per language in its identity test file.
- **Docs:** README identity-file paragraph + go/README.md bootstrap line (P5).

### P5 — Docs, CHANGELOG, compatibility, rollback floor
- **Status:** DONE
- **Delivers:** README "Errors & transport security" TLS bullet rewritten; README/go README identity
  file note (0600 required); CHANGELOG `## Unreleased` entry with **BREAKING** call-outs (TS `agent.seed`
  → `seed()`; TS `http://` remote refused; Python remote no-credentials now TLS; 0644 key files refused,
  all languages); COMPATIBILITY.md row; `CLAUDE.md` rollback-floor line.
- **Depends on:** P1–P4.
- **Files:** `README.md`, `go/README.md`, `CHANGELOG.md`, `COMPATIBILITY.md`, `CLAUDE.md`.
- **Acceptance criteria:** A-5.1 no doc in the repo still says "plaintext by default" for the clients
  (`grep -rn -i "plaintext by default"` outside `plans/`/CHANGELOG history is empty); A-5.2 CHANGELOG
  Unreleased lists all four breaking changes.

## Long-term posture
- Public-API changes (one-way-ish, but allowed: owner rule "no backward compatibility"): TS
  `agent.seed` property → `seed()` method; new `allow_insecure` / `allowInsecure` options; new exported
  `InsecureTransportError` (TS). The SDK cannot express semver (COMPATIBILITY.md:19-32) — CHANGELOG
  call-outs are the contract.
- Rollback floor: an SDK at or after this release refuses group/other-accessible key files and
  plaintext-to-remote; rolling back the SDK restores the old behaviour, no data involved.

## Enterprise concerns
- Failure mode: refusal at construction (TS, Python conflict, key file) or a TLS
  handshake failure on first RPC (Python plaintext remote, surfacing as `UnavailableError`) — a caller that treats Unavailable as fail-open (seam-adapters FAIL_OPEN) must forward `allow_insecure=True` instead of `credentials=None`; tracked by the adapters security issue (R2).
- Deployed consumers: see Open questions (sweep result).

## Open questions
- Q-1 (decided, Opus): default-to-TLS in Python vs. refusal — TLS (owner wording); refusal only for the
  contradictory input.
- Q-2 (decided, Opus): TS accessor is `seed()` (copy), mirroring Java/Kotlin.
- Q-3 (decided, Opus, after the consumer sweep): strict `mode & 0o077` refusal, **no opt-out**. The sweep
  found no k8s/helm/Railway bootstrap-Secret mount anywhere in the workspace (seam-runtime helm sets
  `fsGroup` but mounts no bootstrap file), so no deployed consumer is refused. An opt-out would recreate
  the exact hole the brief closes; a future Secret mount sets `defaultMode: 0400` (documented in README). Refined at P4: the libpq root-owned exception (`0o037`) admits a root-owned 0440 + fsGroup mount too.
- Q-4 (sweep consequences, cross-repo — issues, not writes): (a) seam-adapters compose seeds
  (`compose/dev/docker-compose.yml:196`, `compose/partner/docker-compose.yml:245`) write `/bootstrap/agent.json`
  with the default umask (0644) and `council/tests/test_selection_smoke.py:279` /
  `tests/test_support_modules.py:95` write fixtures with `write_text` — all refused once adapters takes
  this SDK; (b) adapters' `allow_insecure=True` opt-in (`core/seam_agent_core/transport_grpc.py:1527`)
  forwards `credentials=None` (:1645), which this SDK now turns into TLS for a remote target — adapters
  must forward `allow_insecure=True`. Neither bites until adapters raises its SDK pin; one seam-adapters
  issue (category: blocker for its next pin raise) carries both. Every other consumer is safe: TS callers
  are loopback/https (control-plane pins 0.89.0), no TS reader of `agent.seed`, aegis/mcp writers 0600.

## Plan review
Round 1 (fresh Opus, source-sweep): **REVISE** — applied:
- R1 `LoadedIdentity` already guards `toJSON`/inspect (`ts/src/identity.ts:76-83`); only the bare `Agent`
  and a bound `SeamClient` leak. A-3.1 keeps `LoadedIdentity` as a regression guard; the `identity.ts:80`
  comment is updated in P3.
- R2 "no silent downgrade" was false for one consumer: adapters' `allow_insecure=True` passes
  `credentials=None`; against a plaintext remote server the SDK's TLS handshake fails as
  `UnavailableError`, which adapters' FAIL_OPEN treats as availability (`transport_grpc.py:1377`) → ungated.
  **Decision (Opus, recorded in DECISIONS.md): keep TLS-by-default** — it is the owner's wording, and the
  same adapters call breaks under refusal too; the fix is identical either way (adapters forwards
  `allow_insecure=True`). The adapters issue is filed as a **security issue** and must land with (before)
  adapters' pin raise onto this SDK. Leader informed.
- R3 Q-4 anchor is `core/tests/test_support_modules.py:95`.
- R4 P3 readers also include `client.ts:268` (`aid` getter) and the tests reading `.seed`
  (`identity_file`, `unit_plumbing`, `clearance`, `who_am_i`, `enroll_pop`, `integration`); A-3.3 reads
  "pass after the mechanical `.seed` → `.seed()` edit". Precedent: `ts/src/dpop.ts:91` `readonly #seed`.
- R5 P4: every validation test that writes a bootstrap body without a mode gets the permission refusal
  first — each language gets a 0600 write helper (Python, TS, Java, Kotlin test files; Go already writes
  0600), committed fixtures are copied to 0600 temp files, and permission tests chmod explicitly (never
  rely on umask).
- R6 k8s `fsGroup` (seam-runtime chart `values.yaml:65`) turns a Secret's `defaultMode: 0400` into 0440.
  **Decision (Opus): the libpq rule** — owner-owned file: refuse `mode & 0o077`; **root-owned** file:
  refuse `mode & 0o037` (group-read allowed, nothing else). World access is refused always, so docker
  secrets (0444) are still refused. Same rule in all five languages.
- R7 the mode is printed as `mode & 0o777` in 4-digit octal (`0644`); one literal message pinned in
  every language's test.
- R8 JVM: `NoSuchFileException` from the attribute read maps to "bootstrap file not found"; POSIX support
  is checked on `path.getFileSystem()`.
- R9 `[::ffff:127.0.0.1]` not pinned in the Python table; `unix-abstract:` is exempt in addition to adapters' `unix:`
  (both are local sockets); unknown `scheme://` targets are remote (stricter than adapters).
- R11 no Windows CI lane — the Windows skip is untested, stated here.
- R12 `JSON.stringify(boundClient)`: verified in P3's test (if the transport makes it circular, the
  criterion is restated as "throws or contains no seed").
- R13 `python/seam_sdk/tenant.py:106` docstring example updated in P5.
