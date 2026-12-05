# L5-dx-sdk: the Gate request half's convenience values in Go, Java and Kotlin

Board: `decision-lifecycle-2026-12`, wave `L5-dx-sdk` (brief `l5-challengers-learning.md` unit 7, without
`seam-mcp onboard`). INTEGRATION-PLAN r10.1 §4 (line 255): "Python SDK + agent-core only for the pilot … other ports
get the block v2 reader only (wire compatibility), convenience APIs on pull"; L5 row: "more SDK ports' convenience
APIs". Dark: no stub, wire, client or contract change; nothing calls the new code but the caller.

## What exists (read from code, 253a61c)

- Python `python/seam_sdk/_lifecycle.py` and TS `ts/src/lifecycle.ts` (rule for rule) hold the request half:
  `GateCase`, `GateUnit`, `GateAnswer`, `gate_fields`, `prepare_request`, `InvalidGateRequestError`, wired into
  `run_decision` / `prepare_decision` / `submit_commit` (`client.py:809`, `:1128`, `:1181`; `client.ts:1617`, `:1936`,
  `:1975`). TS already matches Python: nothing to port there.
- Go, Java and Kotlin have the refusal predicates (`go/refusal`, `Refusals.java`, `Refusals.kt`), the id primitives
  (`go/ids`, `SeamIds.java`, `SeamIds.kt`) and the block v2 reader, and **no session client and no generated stubs**
  (`go/go.mod` imports no `seam.api.v1`; the Java/Kotlin builds compile no `gen/`). `DECISIONS.md:3618`, `:3724`.
- So the "convenience API" these three ports can carry is the **checked value layer**: the same grammars, refused
  before the caller builds its own request from its own generated stubs. The retry-classifier arm stays out: there
  is no client loop to classify for (`DECISIONS.md:3618` unchanged).

## Decisions (Opus, reversible; logged in DECISIONS.md at P5)

- D1 One shared vector file, `conformance/gate_request_vectors.json`, is the oracle for all five ports: Python and TS
  replay it too (tests only), so a port cannot drift from the reference silently. Outcomes are accept/refuse, not
  reason text (each port words its own reason).
- D2 No standard JSON reader in these three ports refuses both a repeated key and a lone-surrogate escape
  (Go's `encoding/json` keeps the last duplicate and turns `\ud800` into U+FFFD; gson's lenient and strict
  modes differ in ways the vectors would have to chase), so each carries the same small flat-object scanner:
  the case grammar is one flat object of scalars, and anything nested is refused anyway. Java and Kotlin decode
  UTF-8 with a `REPORT` decoder first (refuses CESU-encoded surrogates too). One algorithm, three languages.
- D3 Number rule as Python: an integer literal (no fraction, no exponent) is compared exactly with 2^53-1; any other
  literal is parsed as an IEEE double (overflow → refused) and must be finite with magnitude ≤ 2^53-1.
- D4 The map form serializes compact JSON in the port's own map order (the digest is the server's JCS, never the
  client's); the bytes form is sent exactly as given. Both kept as private copies.
- D5 Names follow each port's existing style: Go package `lifecycle` (`NewGateCase`, `GateCaseFromJSON`,
  `BusinessEvent`, `FirstDecision`, `NewFullAnswer`, `NewCompactAnswer`, `CheckGateFields`, `CheckPrepare`,
  `*InvalidGateRequestError`); Java `GateRequest` holder with nested `GateCase`, `GateUnit`, `GateAnswer`, `Fields`,
  `Prepare` and `InvalidGateRequestException extends IllegalArgumentException`; Kotlin the same in `GateRequest.kt`.
  `CheckPrepare` mints an `ask_id` (UUIDv7) when none is given, as `prepare_request` does.

## Phases

### P1 — shared vectors, replayed by Python and TS
`conformance/gate_request_vectors.json`: domain, case (bytes via `case_utf8`/`case_hex`, map via `case_object`),
unit, answer, field pairing, prepare ids. Loaders: `python/tests/test_gate_request_vectors.py`,
`ts/tests/gate_request_vectors.test.ts`. Gate: pytest + `npm test` green; any divergence found is a bug fixed here.

### P2 — Go `go/lifecycle`
`lifecycle.go` + `lifecycle_test.go` (vector replay + copy/immutability + Go-specific map types). Gate: `go test ./...`,
`go vet`, `gofmt -l`.

### P3 — Java `GateRequest.java`
+ `GateRequestTest.java` (vector replay). Gate: `./gradlew test --no-daemon` (JDK 17).

### P4 — Kotlin `GateRequest.kt`
+ `GateRequestTest.kt`. Gate: `./gradlew test --no-daemon`.

### P5 — docs and finalization
`go/README.md`, Java/Kotlin README sections, root `README.md` ports table if it lists per-port surfaces,
`COMPATIBILITY.md` if it has a per-port feature table, `CHANGELOG.md` Unreleased, `DECISIONS.md` entry (D1–D5),
`PROGRESS.md`. Gate: every CLAUDE.md local command (python lint/test, ts typecheck/build/test, go, java, kotlin,
`STREAM=1 EVENTS=1 ./scripts/check-contract.sh` exit 0).

## Out of scope
- A Go/Java/Kotlin session client or generated stubs in those modules (no such client exists; adding one is not L5).
- `seam-mcp onboard` (PLAN-LATER row 4). The adapters rename is a separate PR in seam-adapters.
