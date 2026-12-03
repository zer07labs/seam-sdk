# L1-sdk-req: the Gate request half (PrepareDecision, typed case, unit, prepare_id), the decision-id cap, the 11-code Gate refusal table

Wave `decision-lifecycle-2026-12` / `L1-sdk-req`. Brief: `.waves/decision-lifecycle-2026-12/briefs/l1-sdk-req.md`.
Branch `dl-sdk-req` off main `0ba2cc1` (v0.180.0). One PR. **Dark:** every new parameter defaults to absent, so
an unchanged call sends identical bytes. Runtime 0.180 refuses each new field and the verb with
`INVALID_ARGUMENT GATE_LIFECYCLE_NOT_BUILT`.

## Context

seam-adapters v0.46.0 deferred the request half of the decision lifecycle (`seam-adapters/DEFERRED.md:9,12`),
because seam-sdk exports none of it:
- **Not wired.** seam-sdk#506 (f4e0bd1) recorded `PrepareDecision` and the L0.5c request fields in the manifests
  (`contract/rpc-manifest.txt:58`, `contract/field-manifest.txt:452-463`) but deliberately did not wire them
  (`DECISIONS.md:3641-3655`: "no named client parameters"). The stubs carry them after `make generate` (BSR, clean
  here).

**The contract**, read at runtime `origin/main`:
- **Request fields.** `RunDecisionRequest` carries `gate_case`=10, `unit`=11, `prepare_id`=12, `prepared_answer`=13
  and `decision_id`=14 (`seam.proto:639-669`). `CommitRequest` carries `gate_case`=6, `unit`=7, `prepare_id`=8,
  `prepared_answer`=9 and `decision_id`=10 (`seam.proto:1376-1406`).
- **Messages.** `GateCase{domain, case_json bytes}`, `GateUnit oneof{business_event_id, unit_ref}` and
  `GateAnswer oneof{full_json, compact}` are at `seam.proto:1931-1960`.
- **The verb.** `PrepareDecisionRequest{session_id, gate_case, unit?, decision_id?, expected_flow?, ask_id?}` and its
  response `{decision_id, prepare_id, execute_by_ms, answer, seal_status, decision_context?}` are at
  `seam.proto:2005-2032`.
- **Spec.** `docs/specs/decision-lifecycle-api.v1.md`:
  - `PrepareDecision` is a credentialed, replay-guarded write verb, `body_digest` over the whole request (`:104-115`).
  - It is gRPC only.
  - In this release the verb is refused outright, and each Gate field is refused when set (`:128-145`).
  - The rule on `decision_id`: "Required with `prepare_id`, absent without it" (`seam.proto:666-667`, rules §2 check 3).

**Findings that change the brief's picture** (code is right; brief/docs stale):
1. **The refusal table is out of date.** The SDK's Gate refusal table is the SB-F1 **seven**:
   - Python `errors.py:684-705`, TS `ts/src/errors.ts:444-465` and Go `go/refusal/refusal.go:23-38` all list seven,
     and so do Java and Kotlin `Refusals`.
   - The runtime's frozen contract is **eleven** codes plus a `retry_class` and a closed metadata vocabulary
     (`seam-traits/src/lib.rs:827-857`, `GateRetryClass` `:770-805`, `GateMetaKey` `:905-955`; `error-model.md:549-593`).
   - `PAUSED` and `INVALID_CASE` are **unprefixed**, so `gate_refusal()`'s `startswith("GATE_")` (`errors.py:729-738`)
     returns `None` for them. That is a real misclassification once the lifecycle is built.
   - `GATE_LIFECYCLE_NOT_BUILT` is already returned raw by the prefix rule, but the SDK has no named constant, no
     `retry_class` (`upgrade`) and no `field` accessor.
   - "Map NOT_BUILT through the existing gate_refusal helpers" therefore means bringing the table to the eleven codes.
2. **The cap.** The "decision_id cap" is the runtime's `DECISION_ID_V2_MAX = 128` and `DECISION_ID_V2_PARTS_MAX = 85`
   (tenant + flow id + placement bytes), refused as `TooLong` in `DecisionIdV2::new`/`parse`
   (`seam-types/src/ids.rs:308-320,380-384`). It is pinned by `conformance/v7/decision_ref_vectors.json`
   `decision_id_cap` (4 cases, expect `accept` or `decision_id_too_long`).
   - `parse_decision_id` in Python (`ids.py:275-324`) and in every other language accepts 86+ parts today.
   - No SDK test reads `decision_ref_vectors.json` (it is only in `contract/golden-manifest.json`).
3. **Language rule.** No "Python first" rule is written down.
   - The contract gate's refusal text names Python sync + aio + TS as the client verbs to wire
     (`scripts/check-contract.sh:1066-1067`).
   - `DECISIONS.md:3618` says Go, Java and Kotlin "get the id primitives and refusal predicates", with no session client.
   - So: the verb and parameters go in Python sync, aio and TS; the cap and refusal table go in all five languages.
   - `test_client_parity.py:28,64` enforces sync/aio verb and parameter equality.
4. **The pin row.** `COMPATIBILITY.md:171` (§2 verified rows) reads `seam-sdk>=0.162.0,<0.163`. seam-adapters v0.46.0
   pins `seam-sdk>=0.179.0,<0.180` (`seam-adapters/core/pyproject.toml`; re-anchor the line at implementation).
5. **Expected flow.** No SDK client exposes `FlowAssertion`/`expected_flow` today, though seamd enforces it on
   `OpenSession`/`RunDecision` since 0.115 (seamd CHANGELOG:933, `build_info.rs:121-123` `flow_assertion`; the
   `seam.proto:630-632` "never enforced" comment is stale runtime-side). `prepare_decision` does not add it (D-REQ-3).
6. **Replay guard.** `PrepareDecision` is replay-guarded runtime-side (`grpc_credential.rs:200`,
   `authorize.rs:1007-1023`), but the SDK's `_REPLAY_GUARDED` (`client.py:77-95`) and TS `REPLAY_GUARDED`
   (`client.ts:90-105`) do not list it, so `_forget_burned_ticket` (`client.py:700`) would not fire for it.
7. **The case grammar.** `case_json` has a wire-pinned grammar (`decision-lifecycle-api.v1.md:28`): flat; keys 1-64 of
   `[A-Za-z0-9_]`; values a non-empty string, a number of magnitude at most 2^53−1, or a boolean; no `null`. Anything
   else is refused `INVALID_CASE`.
8. **The verifier.** The Rust verifier (`verify/src/stage_b.rs` ~:466-500) has a sixth `DecisionIdV2` parse, also with
   no cap.
9. **No adapters dependency.** seam-adapters re-implements the eleven-code table itself
   (`core/seam_agent_core/gate_refusal.py:31-32,94`) and imports no Gate helper from seam-sdk, so the SDK's table change
   breaks no downstream caller.

## Phases

### P1 — Python primitives: decision-id cap + the 11-code Gate refusal table
- **Risk:** complex
- **Status:** DONE (1 verify round; boundary tests live in `test_decision_id_cap_vectors.py`, not `test_ids.py`; the COMPATIBILITY adapters pin row moved here from P5 because the citation test reads the sibling checkout)
- **Delivers:**
  - `DECISION_ID_V2_MAX = 128` and `DECISION_ID_V2_PARTS_MAX = 85` in `ids.py`, exported. `parse_decision_id`
    refuses a v2 id whose tenant+flow+placement exceed 85 bytes with `InvalidDecisionIdError("decision_id_too_long: …")`.
    The v1 3-part form is not capped (the runtime caps v2 only).
  - In `errors.py`: the constants `GATE_STALE_ANSWER_REASON`, `GATE_PAUSED_REASON = "PAUSED"`,
    `GATE_INVALID_CASE_REASON = "INVALID_CASE"` and `GATE_LIFECYCLE_NOT_BUILT_REASON`.
    `GATE_REFUSAL_REASONS` becomes the eleven in runtime declaration order.
  - `class GateRetryClass(str, enum.Enum)`: comply, escalate, retry_later, fix_input, reask, fallback, wait, upgrade.
  - `gate_retry_class(exc) -> Optional[GateRetryClass]`: a known code uses the frozen table. An unknown `GATE_*`
    code uses the wire `retry_class` if that is in the vocabulary, else `None`.
  - `gate_refusal_field(exc) -> Optional[str]`: metadata `field` (INVALID_CASE / NOT_BUILT).
  - `is_lifecycle_not_built(exc) -> bool`.
  - `gate_refusal()` also recognises exactly `PAUSED` and `INVALID_CASE`. An unknown reason without `GATE_` is still `None`.
  - All exported in `__init__.__all__`.
- **Depends on:** none.
- **Files:** `python/seam_sdk/ids.py`, `python/seam_sdk/errors.py`, `python/seam_sdk/__init__.py`,
  `python/tests/test_ids.py`, `python/tests/test_refusals.py`, new `python/tests/test_decision_id_cap_vectors.py`.
- **Approach:**
  - Mirror the runtime's table, which is frozen ("codes are added, never renamed or re-classed"), so a client-side
    table cannot drift silently; it is pinned by a test that lists all eleven rows.
  - Keep `GateRetry` (`RESEAL`/`NEW_ATTEMPT`) and `gate_retry` working, since they are public API. Mark their
    docstrings **superseded by `GateRetryClass`** (both act-by codes are `reask` on the wire) and say so in the
    CHANGELOG. Adding no runtime `DeprecationWarning` keeps them byte-quiet. The CHANGELOG also notes that the three
    inserted codes move positions in the public `GATE_REFUSAL_REASONS` tuple.
  - `errors.py` is import-light and roster-diffed by seam-adapters (PROGRESS security-q1 map): add **no** `SeamError`
    subclass, only constants, an enum and functions.
  - **Rejected:** reading the wire `retry_class` unconditionally, since a known code's class is frozen and the table
    is the oracle. Also rejected: capping v1 ids, which the runtime does not do.
- **Edge cases:** a `PAUSED` reason in a non-Seam domain (`SeamRpcError.reason` is already Seam-domain only,
  `errors.py:242-250`); a missing or non-vocabulary `retry_class` on an unknown code (`None`); a `field` absent (`None`);
  a placement `s4294967295` (10 digits) in the cap arithmetic; multibyte input cannot occur (the grammar is ASCII,
  checked first).
- **Acceptance:**
  - (a) `GATE_REFUSAL_REASONS` equals the runtime's eleven in order.
  - (b) For each of the eleven, a synthetic `SeamRpcError` makes `gate_refusal` return the code and
    `gate_retry_class` return the error-model class.
  - (c) `is_gate_outage` is true only for `GATE_UNAVAILABLE`.
  - (d) All four `decision_id_cap` vector cases pass, read from `conformance/v7/decision_ref_vectors.json`
    (`accept` parses; `decision_id_too_long` raises with that token).
  - (e) A v1 id with a 128-char tenant still parses.
  - (f) `ruff` is clean, and pytest is green.
- **Tests:** the table test (11 rows × reason/class/outage), an unknown `GATE_FOO` with and without a wire
  `retry_class`, `PAUSED` recognised, `NOT_PAUSED` not recognised, the `field` accessor, and the vector-driven cap test
  plus boundary units (85 accept / 86 refuse for live and sandbox).
- **Docs:** CHANGELOG Unreleased (in P5).

### P2 — Python request half: `prepare_decision` + Gate parameters on `run_decision` / `submit_commit` (sync + aio)
- **Risk:** complex
- **Status:** DONE (3 verify rounds, Opus). Divergences from the approach below:
  - A non-str Mapping key raises `InvalidGateRequestError` (a `ValueError`), not `TypeError`: it is a case-grammar
    refusal like every other key rule, so one class covers the grammar.
  - `submit_commit` does not newly call `validate_session_id`. On main it never did, and adding it would change an
    existing verb's behaviour for callers who pass no Gate argument, which "dark only" rules out. `prepare_decision`
    validates the session id, and `run_decision` already did.
  - Exported beyond the plan's list: `InvalidGateRequestError`, `CASE_NUMBER_MAX` and `BUSINESS_EVENT_ID_MAX_BYTES`.
  - `GateCase` keeps a private copy of the case (a plain dict, or bytes; not a read-only view, which would break
    `deepcopy`, `pickle` and `asdict`) and compares and hashes on `(domain, case_json)`. `GateAnswer` keeps its form
    as `bytes`.
  - Case bytes past the interpreter's int-digit or recursion limit are refused as `InvalidGateRequestError`.
- **Delivers:**
  - A new module `python/seam_sdk/_lifecycle.py` with frozen dataclasses, exported:
    - `GateCase(domain: str, case: Mapping | bytes)` with `to_pb()`.
    - `GateUnit.business_event(id)` / `GateUnit.first_decision(unit_ref)` with `to_pb()`.
    - `GateAnswer(full_json=… | compact=…)` with `to_pb()` / `from_pb()`.
  - `SeamClient.prepare_decision(session_id, gate_case, *, unit=None, decision_id=None, ask_id=None, credential=None,
    timeout=…) -> pb.PrepareDecisionResponse`, the same in `aio.SeamClient`.
  - `run_decision(…, gate_case=None, unit=None, prepare_id=None, prepared_answer=None, decision_id=None)` and
    `submit_commit(…, the same five)`, in sync and aio.
- **Depends on:** P1 (`DECISION_ID_V2_*`, v2 parse with the cap).
- **Files:**
  - `python/seam_sdk/_lifecycle.py` (new), `client.py`, `aio.py` (class `aio.SeamClient`, `aio.py:126`), `__init__.py`.
  - `client.py:77-95`: add `/seam.api.v1.SeamCoordination/PrepareDecision` to `_REPLAY_GUARDED`, and extend
    `python/tests/test_credential_wiring.py:627-634`, which pins that set.
  - New `python/tests/test_lifecycle_request.py`.
  - `test_client_parity.py` passes unchanged.
- **Approach:**
  - **Transport.** `prepare_decision` goes through `_credentialed_call(credential, "/seam.api.v1.SeamCoordination/PrepareDecision", "", req, …, retry=True)`.
    This is the `submit_commit` pattern: a credentialed, replay-guarded write verb with `body_digest` over the whole
    request.
  - **Retries.** The one UNAUTHENTICATED resend re-signs the identical body, so it carries the same `ask_id` and is
    the same ask (spec rule 3).
  - **`ask_id` default.** When the caller passes none, the client **mints** a UUIDv7 (`ids.new_session_id()` grammar),
    so a transport resend inside the call is a retry, never a second ask. A caller re-asking after
    `GATE_ANSWER_EXPIRED`/`LOST` passes a new `ask_id` (or none) with the same `decision_id`.
    Rejected: leaving it absent, which makes the internal resend a new ask.
  - **Validation before any RPC**, in all three calls. Each check below raises `ValueError`/`TypeError`, or the
    existing `Invalid*Error` where noted, and only for rules the wire contract pins:
    - `session_id` uses the existing validator.
    - `GateCase.domain` must be 1-128 of `[A-Za-z0-9._:-]` (`seam.proto:1933`).
    - The case is checked against the v2 typed-case grammar (`decision-lifecycle-api.v1.md:28`):
      - flat (no nested objects or arrays);
      - keys 1-64 of `[A-Za-z0-9_]`;
      - each value a non-empty `str`, a `bool`, or a number (`int`, or a finite `float`) of magnitude at most
        2^53−1, with `bool` checked before `int`;
      - no `None`.
    - How the case is encoded:
      - A Mapping is copied with `dict(...)`, checked, then serialised `json.dumps(..., ensure_ascii=False,
        separators=(",",":"), allow_nan=False)`.
      - Bytes must decode as UTF-8 and parse to a `dict` that passes the same check, and are then sent as given.
        The parse is `json.loads` with:
        - an `object_pairs_hook` that refuses duplicate keys (I-JSON);
        - a `parse_constant` that refuses NaN and Infinity.

        An overflow like `1e400` parses to `inf`, which the magnitude check refuses.
      - A lone surrogate (U+D800-U+DFFF) in any key or value is refused. This covers a Mapping `str` and a decoded
        `\ud800` escape (v2 §4, I-JSON). `{}` is a valid case (v2 §4).
      - The digest is the server's (JCS); the client never computes it.
    - A `GateUnit` has exactly one member. `business_event_id` is 1-256 UTF-8 bytes. `unit_ref` must parse as a v2
      decision id.
    - `prepare_id` and `ask_id` must be canonical lowercase UUIDv7 (reuse `ids._v7_refusal`).
    - `decision_id` and `unit_ref` must parse as **v2** via `parse_decision_id` (cap included); a v1 id is refused
      here. v2 is "the only decision-id form the runtime writes or reads (SB-F3 P4)" (`seam-types/src/ids.rs`,
      the `DecisionIdV2` doc), so a lifecycle unit can only name a v2 id (D-REQ-6).
    - With no signer, `prepare_decision` behaves exactly like `submit_commit`: it sends with no call-sig. prd's
      peer-cert callers carry none, and the runtime's `grpc_credential.rs` `resolve()` passes such a request through
      (D-REQ-7).
    - `prepare_id` without `decision_id`, or `decision_id` without `prepare_id`, raises on `run_decision` and
      `submit_commit` (rules §2 check 3). `prepared_answer` requires `prepare_id`.
    - `GateAnswer` has exactly one form. `compact` must start `0xD2 0x02` (`seam.proto:1958`).
  - **Byte identity.** An absent parameter leaves the field unset: `HasField` is false, and the serialised request is
    byte-identical to today's.
  - **Rejected:**
    - Exposing raw `pb.GateCase`: the `case_json` byte contract is easy to get wrong, and a Mapping is the natural input.
    - Computing `case_digest` client-side: that is a second JCS to keep in sync, and nothing consumes it here.
    - Exposing `expected_flow` (D-REQ-3).
- **Edge cases:**
  - Floats or big integers in the case: Python ints serialise exactly; `NaN` is refused.
  - A non-str Mapping key raises `TypeError` before the RPC.
  - A `prepared_answer` given as a raw `pb.GateAnswer` is accepted too (normalised via `GateAnswer.from_pb`).
  - The runtime's `GATE_LIFECYCLE_NOT_BUILT` surfaces as the typed `InvalidArgumentError`, with
    `is_lifecycle_not_built()` true and `gate_refusal_field()` naming the field on `run_decision`/`submit_commit`.
    On `prepare_decision` the field is `None`, because the verb is "refused outright, with no `field`" (spec :130).
  - A `SESSION_UNAVAILABLE`, `TENANT_MOVING` or `REFUSAL_UNRECORDED` on `prepare_decision` drops the burned ticket.
    This works only once `PrepareDecision` is in `_REPLAY_GUARDED`.
  - A burned ticket follows the existing `_forget_burned_ticket` path.
- **Acceptance:**
  - (a) With no new arguments, `run_decision`/`submit_commit` send byte-identical requests to `main` (a captured-request
    test compares `SerializeToString()`).
  - (b) Each new argument sets exactly its proto field; the test covers all five on both requests.
  - (c) `prepare_decision` calls `PrepareDecision` with call-sig metadata over the full body, and the resend after
    UNAUTHENTICATED carries the same `ask_id`.
  - (d) Every validation rule above has a refusing test that makes **no** RPC (a fake stub asserts it was not called).
  - (e) A fake stub raising `INVALID_ARGUMENT` + ErrorInfo(`GATE_LIFECYCLE_NOT_BUILT`, `retry_class=upgrade`,
    `field=gate_case`) yields `is_lifecycle_not_built`, `gate_retry_class == UPGRADE` and `gate_refusal_field == "gate_case"`.
  - (f) The aio twin passes the same cases, and the parity test is green.
  - (g) `_REPLAY_GUARDED` contains `PrepareDecision`. A burned-ticket error on `prepare_decision` makes the next call
    re-admit (the existing `_forget_burned_ticket` test pattern).
  - (h) Each case-grammar rule has a refusing test, and each is boundary-tested:
    - key length 64/65;
    - an int at 2^53−1 and at 2^53;
    - `True` accepted as a bool;
    - `""`, `None`, a nested dict and a list refused;
    - NaN refused.
  - (h') The case grammar also has tests that:
    - accept `{}`, `1.0` and `9007199254740991`;
    - refuse a duplicate key in the bytes form;
    - refuse a lone surrogate in a key and in a value, in both forms;
    - refuse `1e400` in the bytes form.
  - (i) `prepare_decision` with no signer sends with no call-sig metadata, as `submit_commit` does. Its NOT_BUILT
    refusal has `gate_refusal_field() is None`.
- **Tests:** `python/tests/test_lifecycle_request.py` (sync + aio parametrised), with the fake-stub harness the
  existing `submit_commit` tests use.
- **Docs:** README client section (P5), CHANGELOG (P5).

### P3 — TypeScript: the same verb, parameters and primitives
- **Risk:** complex
- **Status:** DONE (3 verify rounds, Opus, complex, solo). Divergences from the approach below:
  - `runDecision` takes the Gate options in its existing 7th parameter, widened from `UnaryCallOptions` to
    `RunDecisionOptions` (a superset: backward compatible). `submitCommit` takes them in `SubmitCommitOptions`.
  - Extra exports: `GATE_RETRY_CLASSES`, `RunDecisionOptions`, `PrepareDecisionOptions` and `GateRequestOptions`;
    `gateFields`/`prepareRequestInit` stay internal. The hand-written `GateCase`/`GateUnit`/`GateAnswer` shadow the
    generated names at the root (`pb.*` keeps them), recorded in `ts/src/index.ts`'s list, now twelve.
  - JS-only rules: byte inputs are copied element by element (a Node `Buffer`'s `slice` shares memory); the
    stored bytes are private and every read returns a copy; a symbol or non-enumerable key is refused, since
    `JSON.stringify` would drop it silently; `null` options are absent, as Python's `None` is; a received
    `pb.GateAnswer` is recognised by its `$typeName` and re-checked. A literal `{__proto__: "x"}` is
    `{}` to JS before the SDK sees it, which cannot be detected; an own `__proto__` key from JSON is accepted.
  - An over-range integer gets the same refusal text as a float (JS has one number type).
  - The cap vectors are read in a new `ts/tests/decision_id_cap.test.ts`; the case-grammar tests use inline
    lists, as Python's do.
- **Delivers:**
  - `SeamClient.prepareDecision(...)`, and the new optional fields on `runDecision`/`submitCommit` options (`gateCase`,
    `unit`, `prepareId`, `preparedAnswer`, `decisionId`).
  - The `GateCase`/`GateUnit`/`GateAnswer` helpers.
  - The 11-code table: `GATE_*` constants, `GateRetryClass`, `gateRetryClass`, `gateRefusalField`, `isLifecycleNotBuilt`,
    and `gateRefusal` recognising `PAUSED`/`INVALID_CASE`.
  - `DECISION_ID_V2_MAX`/`DECISION_ID_V2_PARTS_MAX` and the cap in `parseDecisionId`.
  - Everything exported from `ts/src/index.ts`.
- **Depends on:** P1 and P2 (the semantics are fixed there; TS mirrors them name for name in camelCase).
- **Files:** `ts/src/client.ts` (`runDecision` ~:1557, `submitCommit` ~:1871, `credentialedCall` ~:1460),
  `ts/src/errors.ts:434-500`, `ts/src/ids.ts`, a new `ts/src/lifecycle.ts`, `ts/src/index.ts`, and tests
  `ts/tests/lifecycle_request.test.ts`, `ts/tests/refusals*.test.ts` and `ts/tests/ids*.test.ts` (re-anchor names).
- **Approach:**
  - The Python design is mirrored, with the same validation rules and messages, and the same case grammar: `{}`
    accepted; duplicate keys refused in string input; lone surrogates refused, checked on the JS string before
    `JSON.stringify`.
  - `PrepareDecision` is added to `REPLAY_GUARDED` (`client.ts:90-105`), pinned in `ts/tests/unit_plumbing.test.ts`.
  - The case is serialised with `JSON.stringify` of a plain object. Anything that is not a plain object, a non-finite
    number, a number of magnitude above 2^53−1 or a bigint is refused.
  - The tests read the same vector file.
- **Acceptance:** `npm run typecheck`, `npm run build` and `npm test` are green, with tests mirroring P1 (a)-(e) and
  P2 (a)-(e).
- **Edge cases:** as P2. Numbers above 2^53−1 are refused by the grammar in every language, so JS precision is not a
  gap.

### P4 — Go / Java / Kotlin / Rust-verifier primitives (no session client)
- **Risk:** simple
- **Status:** DONE (Opus, simple, batched with P5). Divergences:
  - `verify/CHANGELOG` does not exist. The change is recorded in `verify/DECISIONS.md` D-051 and the root CHANGELOG,
    as D-050 did for 0.15.0. `seam-verify` goes to 0.16.0 (`Cargo.toml`, `Cargo.lock`).
  - The cap tests are new files: `go/ids/decision_id_cap_test.go`, `DecisionIdCapTest.{java,kt}`, plus two tests in
    `verify/tests/stage_b_vectors.rs`. Rust has no v1 parse (`DecisionIdV2` only), so "v1 is uncapped" is tested in
    Go/Java/Kotlin only.
  - Go spells the class type `RetryClass` (with `RetryClasses()`), because `GateRetryClass` is the classifier
    function's name. Its constants are `RetryClassComply` … `RetryClassUpgrade` (finalization, Fable review: bare
    `Comply`/`Wait` in package `refusal` read as verbs at the call site).
- **Delivers:**
  - In each language: the decision-id v2 cap constants plus the refusal in the v2 parse.
  - The 11-code table, with a `GateRetryClass` mapping, a `field` accessor, `IsLifecycleNotBuilt`, and `PAUSED` and
    `INVALID_CASE` recognised.
  - Tests reading `conformance/v7/decision_ref_vectors.json` `decision_id_cap`.
  - The Rust verifier (`verify/`, which links nothing of Seam's): the same cap in its `DecisionIdV2` parse
    (`verify/src/stage_b.rs:477-500`), with a vector test.
    - The cap is checked last, after the reserved-flow check, in the runtime's order (`seam-types/src/ids.rs:380-384`).
    - It adds a `TooLong` variant to the public `DecisionIdV2Error` (`stage_b.rs:430`), whose `Display` carries
      `decision_id_too_long`. The enum is not `#[non_exhaustive]`, so this is an API change for seam-verify. Record it
      in `verify/CHANGELOG`; it ships in the next seam-verify minor, which is breaking-allowed at 0.x.
    - The verifier gets no refusal table, since it has no RPC surface.
- **Depends on:** P1.
- **Files:** `go/ids/ids.go`, `go/ids/ids_test.go`, `go/refusal/refusal.go`, `go/refusal/refusal_test.go`; Java
  `SeamIds.java`, `Refusals.java` and their tests; Kotlin `SeamIds.kt`, `Refusals.kt` and their tests.
- **Approach:** the same table and cap, in each language's existing style. No verb (`DECISIONS.md:3618`).
- **Acceptance:**
  - `go test ./...` and `./gradlew test` (Java and Kotlin, JDK 17) are green.
  - In `verify/`: `cargo test`, `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check` pass.
  - Named tests exist and fail if a row or case is dropped:
    - in each of Go, Java and Kotlin: a refusal-table test asserting all eleven (reason, class, outage) rows, plus
      `PAUSED`/`INVALID_CASE` recognition;
    - in each of Go, Java, Kotlin and Rust: a `decision_id_cap` vector test over all four cases, asserting
      `parts_max == 85` and `id_max == 128` from the file.

### P5 — Docs, compatibility row, decisions
- **Risk:** simple
- **Status:** DONE (Opus, simple, batched with P4). Divergences:
  - The lifecycle row went into the §2 "Runtime ↔ SDK" table, where every comparable feature row lives; §1 holds
    prose sections only.
  - The CHANGELOG insert shifted every later line by 47, so the `CHANGELOG.md:N` citations in COMPATIBILITY,
    DECISIONS, PROGRESS and ASSUMPTIONS were moved by +47. Past narrative lines in PROGRESS that record an earlier
    re-pointing were left as written.
- **Delivers:**
  - `COMPATIBILITY.md` §2 row: `seam-sdk>=0.179.0,<0.180`, verified at seam-adapters v0.46.0 (`core/pyproject.toml:192`).
  - `COMPATIBILITY.md` gets a §1 lifecycle row: "Gate request half (`prepare_decision`, `gate_case`/`unit`/
    `prepare_id`/`prepared_answer`/`decision_id`) — sent; refused `GATE_LIFECYCLE_NOT_BUILT` until a runtime advertises
    the L1 wire feature".
  - CHANGELOG Unreleased entry, naming every exported symbol.
  - README client section.
  - DECISIONS entry D-REQ-1..n, superseding `DECISIONS.md:3648-3655` "not wired".
- **Depends on:** P1-P4.
- **Files:** `COMPATIBILITY.md`, `CHANGELOG.md`, `README.md`, `DECISIONS.md`, `PROGRESS.md`.
- **Acceptance:** the full Python suite is green (citation tests break on line shifts: memory
  `workflow-edits-need-full-python-suite`), and `STREAM=1 EVENTS=1 ./scripts/check-contract.sh` exits 0.

## Long-term posture

- **One-way doors.**
  - The public names `prepare_decision`, `GateCase`, `GateUnit`, `GateAnswer` and `GateRetryClass` and the parameter
    names are public SDK API.
  - Reversal is possible only by a deprecation cycle, since the SDK cannot express semver (CHANGELOG preface).
  - The names follow the proto 1:1 (`gate_case`, `unit`, `prepare_id`, `prepared_answer`, `decision_id`, `ask_id`),
    which is the lowest-regret choice: it matches what seam-adapters already reads on the response side
    (`GateResult.gate_decision.prepare_id`, `unit_ref`).
  - The wire contract itself is the runtime's and frozen; this PR adds no format.
- **Behaviour change.** `gate_refusal()` now returns `PAUSED`/`INVALID_CASE`, which were `None`. No runtime emits them
  before L1, so nothing observable changes today; it is the correct contract reading.
- **Cap.** The v2 cap makes `parse_decision_id` stricter. The runtime never mints an id over 128 (`DecisionIdV2::new`
  refuses), so no real id is newly refused.

## Enterprise concerns

- **Dark.** Defaults are absent, which keeps the bytes identical (P2 a). Activation is the runtime's L1 wire feature
  (decision-lifecycle-api.v1 §1: "L1 implements them behind a `ServerInfoResponse.wire_features` entry"), then the
  adapters request half (L1-adapters-req) passing them.
- **Retry safety.** `ask_id` is minted per call, so the internal resend is idempotent at decision-api, while a re-ask
  is explicit.
- **Observability.** The refusal metadata (`retry_class`, `field`, `decision_id`) is exposed, so callers can log the
  class instead of the text.
- **Release.** The SDK version follows the runtime (`release-on-runtime.yml` via `seam-release` dispatch). This PR
  lands under `## Unreleased` and ships with the next runtime tag; nothing in this repo can tag it.

## Plan review

- **Round 1** (fresh Opus, against the code): REVISE, 10 items, all applied:
  1. `PrepareDecision` added to the replay-guarded set;
  2. the aio class name;
  3. the `expected_flow` rationale;
  4. `field` is `None` on the verb refusal;
  5. the case grammar is validated client-side;
  6. the Rust verifier is added to P4;
  7. `unit_ref` is v2-only (D-REQ-6);
  8. the no-signer refusal (D-REQ-7);
  9. `GateRetry` is superseded, not kept as an equal;
  10. early-wiring rationale (D-REQ-8).

  Also: P4's acceptance names its tests, and P5's anchor is `core/pyproject.toml:192`.

  Confirmed sound as written: the transport choice, the eleven-code table, the 128/85 cap and its vectors, the pairing
  rule (PrepareDecisionRequest.decision_id is unpaired), no `PAUSED`/`INVALID_CASE` collision, and no breakage in
  adapters.

- **Round 2** (fresh Opus, changed parts only): REVISE, 5 items, all applied. The plan is final; there is no third
  round.
  1. D-REQ-7 reversed: there is no no-signer refusal, because prd peer-cert callers carry no credential.
  2. `{}` is accepted.
  3. Duplicate keys are refused in the bytes form.
  4. Lone surrogates are refused.
  5. The verifier: a `TooLong` variant checked in the runtime's order, plus a CHANGELOG note.

  The number handling (an integer exact, otherwise the nearest double; `1.0` accepted) was confirmed correct.

## Open questions (decided, reversible; logged as UNCONFIRMED at implementation)

- **D-REQ-1.** `ask_id` is minted client-side when absent (see P2).
- **D-REQ-2.** The client validates only wire-pinned shapes (grammars, oneof, UUIDv7, v2 id + cap, the
  prepare_id↔decision_id pairing). It does not mirror the case schema, act-by or policy rules (the server's).
- **D-REQ-3.** No `expected_flow` on `prepare_decision`: no SDK verb exposes `FlowAssertion` yet (the runtime does
  enforce it on OpenSession/RunDecision). Adding it to every verb at once is an additive later change.
- **D-REQ-6.** `decision_id` and `unit_ref` accept a v2 id only (see P2).
- **D-REQ-7.** With no signer, `prepare_decision` sends unsigned, as `submit_commit` does (the peer-cert route); it is
  not refused client-side.
- **D-REQ-8.** Wiring now, ahead of L1-D, supersedes `DECISIONS.md:3648-3651` ("after L1-D, where the verb is
  served"):
  - The wave plan sequences L1-adapters-req on this SDK release, so the parameters must exist before the runtime serves
    them.
  - The code is dark, and absent parameters keep the bytes identical.
  - Until L1 the tests run against fake stubs. The pairing and unit semantics are pinned to the runtime's proto and
    `decision-lifecycle-rules.v1.md` §2 check 3.
  - Vendoring the runtime's `fixtures/prepare_decision_vectors.json` would need a hub golden-slice change in `seam`,
    which is a cross-repo write. That gets one line in `DEFERRED.md`, not a task.
- **D-REQ-4.** For a known code, `gate_retry_class` trusts the frozen table over the wire `retry_class`. For an unknown
  code it takes the wire value only if that value is in the vocabulary.
- **D-REQ-5.** The response half (`gate_outcome` reading) is not in scope. seam-adapters already decodes it; the brief
  scopes the request half.
