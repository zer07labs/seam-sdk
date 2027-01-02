# Changelog

seam-sdk does not choose its own version. The seam-runtime release is the version authority: it
fires a `seam-release` dispatch, `release-on-runtime.yml` stamps `ts/package.json` and
`python/pyproject.toml` to match, and tags — so the SDK is always the same version as the runtime
("one version everywhere"). Entries here therefore accumulate under **Unreleased** and are retitled
to the runtime version that carries them once it ships.

One consequence is worth knowing when reading these entries: **this SDK cannot express its own
semver.** A breaking change here ships under whatever number the runtime's history computes, which
may be a patch. Where that happens it is called out at the top of the version's section rather than
left for a consumer to discover.

Client-facing changes only. The protobuf contract is `seam.api.v1`; read it at the source rather
than trusting a summary here.

## Unreleased

### `seam-verify` — the model's answer and the settings beside one decision

- **`seam-verify decision … --evidence <JSON> --settings-key <HEX>`** takes the evidence file of the decision (`seam.evidence.v1`) and checks the
  signed settings that the sealed record names, and the model's answer under the keys in those settings. Then it shows the answer.
- **Not checked, and said so:** the signature of a certificate that the answer names (use `decision-cert`; exit 3), and the outcomes. Nothing says that a
  decision was correct. Without `--evidence` the command answers as before. It is not in a released version yet.

### `seam-verify` 0.24.0 — one decision in one file, checked offline

- **New command: `seam-verify decision <FILE> --archive-key … --issuer …`** checks a `seam.decision-file.v1` and prints what was
  decided, when, by whom and why. Exit 0: every part holds. Exit 2: a part is wrong. Exit 3: something was not checked, and says what.
- **It checks the file's time stamp too**, against the authority's root certificates that you give with `--tsa-ca`.
- **Take it before your runtime sends `AUTHORIZE_OUTCOME_RECORDED`:** an older `seam-verify` fails a healthy stream that holds one.

### Added — the contract declares a report of what came of an Authorize call

- **Generated types only:** `ReportAuthorizeOutcome` and `GetAuthorizeOutcomes` with their messages, `CpApproval` and its parts, and the
  event `AuthorizeOutcomeRecorded` with `NamedResult`. A report has an `order_number`, and a later one can take it back. The runtime's main
  serves both calls and sends the event; the Python and TypeScript clients have no method for them yet. Those come separately.
- `seam-verify` knows the event as an advisory one: it is no chain link, and the program does not read what it says. The page is copied again.

### Docs: a runtime takes only operator tokens made for its own audience (seam-runtime#3296)

- Nothing changes in the clients. Every signer names the token's own `aud`, `seam-runtime:<cell>`. `seam-runtime`, the
  default for a token without one and of the bare `htu` helpers, is a development runtime's audience; the docs now say so.
- `docs/specs/mgmt-dpop.md` is re-pinned verbatim at runtime `add4b451`; the grammar and Golden vectors are unchanged.

## 0.250.0 — 2026-12-31

### Added — a vote covers the case it is given for

- **`gate_case` and `unit`** on `vote_content_digest` (Python), **`gateCase` and `unit`** on `voteContentDigest` (TypeScript, Java, Kotlin),
  **`GateCase` and `Unit`** in `VoteContent` (Go), `statement` in `seam-verify`'s library. Give exactly what the call states. With one of
  them the voter signs `seam-vote-content-v2`, which counts for that case and that unit and no other. With neither it is
  `seam-vote-content-v1`, as before. **Needs runtime 0.250.0** (COMPATIBILITY.md, "Runtime ↔ SDK"): an earlier one refuses
  such a vote as `voter_proof_invalid`.
- **`open_session`** (Python, both clients) takes **`gate_case`** and **`unit`**, **`openSession`** (TypeScript) **`gateCase`** and **`unit`**.
  Both are fixed at the open, and every vote, ballot and objection of the session is signed with them.
- **`vote_statement_digest`** and its spellings: the digest of the case and the unit alone. The bytes of the case count as sent.
- **Selection blocks of layout 2.** A block's new last member `statement_digest` says what its votes were given for; the Python and
  TypeScript clients read it from a served record. The verifiers compute
  every vote again with it, and refuse a vote for something else. `selection_block_digest` (Java, Kotlin: `selectionDigest(block)`; Rust:
  `block_digest`) takes a block of either layout.
- **`seam-verify` 0.23.0** has these changes. In its library `vote_content_digest` has one more parameter, the last, and `SelectionBlock` one more field.

### Added — a verified record says which entries the caller stated

- **`stated_by`** (Python, `seam-verify`), **`statedBy`** (TypeScript, Java, Kotlin), **`StatedBy`** (Go) on the commitment proof report:
  one member per explanation entry, in order. It is `"caller"` for an evaluation or a proposal without a voter record, and null (Go: `""`)
  for every other entry. No verdict changes.
- **`seam-verify commitment` and `bundle`** print one line per explanation entry; such an entry's line ends in `stated by the caller`.
- **Java, Kotlin:** the constructor of `CommitmentProofReport` has one more parameter, the last.

### Added — a one-shot decision can name its flow

- **`expected_flow` / `expectedFlow`** on `run_decision` and `run_decision_resending` (Python, sync and async) and on `runDecision` and
  `runDecisionResending` (TypeScript): the id and the environment (`sandbox` or `live`) of the flow the decision must run in. The whole
  request is then signed by the deciding agent. The runtime decides nothing when the caller's namespace is of another flow. Another
  environment name is refused before anything is sent.
- **`credential`** on the same calls signs the request with the agent you give. With neither option a call is sent as before, unsigned.
- **`flow_refusal` / `flowRefusal`** gives the name of the refusal: `FLOW_MISMATCH` or `FLOW_ASSERTION_UNSIGNED`.

## 0.249.0 — 2026-12-31

### Added — a question can name the case that waits for a person

- **`waiting_case_id` / `waitingCaseId`** on `prepare_decision` / `prepareDecision`: the decision id of the first question about a case
  that already waits for a person. It must be a v2 decision id; anything else is refused before any call. The runtime checks that it is
  the same case (`INVALID_CASE` otherwise). A runtime up to 0.248.0 ignores the field, so send it only when every server is newer.
- **`GateOutcome.waiting_case_id`**: the waiting case that the sealed record names. Go, Java and Kotlin have both in the generated types.

## 0.248.0 — 2026-12-31

### Added — the runtime's contract after 0.247.0

- **`split_unit` / `splitUnit`** on `open_session` / `openSession`, as on `run_decision`: sent as given, fixed at the open, and it never
  refuses the open. A runtime up to 0.247.0 does not know the field and ignores it. Go, Java and Kotlin have it in the generated types.
- **`SESSION_FROM_OLD_RELEASE_REASON`** (Python and TypeScript): the runtime refuses a session that an earlier release opened and did
  not seal (`FAILED_PRECONDITION`, HTTP 409). Final: open a new session with a new id. **Let open sessions end before you upgrade the
  runtime past 0.247.0.**
- **A runtime after 0.247.0 writes an allocation on every decision that it seals**, in an experiment or not. `allocation_of` /
  `allocationOf` then reads `RECORDED` with mode `none` or `router`, where it read `NOT_RECORDED`. To find decisions in an experiment, look at
  the mode or `experiment_id`, not at the availability.
- **In the generated types, only the comments changed:** the share of a `LearningDecision` is `allocation_propensity`; `propensity` is the
  learned router's own estimate and never the share.
- `verify/docs/seam-event.v1.md` is copied again, word for word.

## 0.247.0 — 2026-12-31

### Added — one business event, one decision; and `split_unit`

- **`split_unit` / `splitUnit`** on `run_decision` / `runDecision` and `run_decision_resending` / `runDecisionResending`: the value of the
  thing that a comparison divides by, such as the customer's id. It is sent as given and never refuses a decision. A runtime up to
  0.246.0 does not know the field and ignores it. Go, Java and Kotlin have it in the generated types.
- **A runtime after 0.246.0 takes `gate_case` and `unit` on `run_decision`.** Before, it refused them with `GATE_LIFECYCLE_NOT_BUILT`.
  A second call about the same business event decides nothing, and its `earlier_decision` is the id of the first decision. **Read
  `earlier_decision` when you send a business event.** The other lifecycle fields are refused as before.
- **Only in the generated types:** the event `OutcomeWithdrawn` (no runtime sends it yet), and in `LearningDecision` the fields
  `opened_at_ms`, `features_not_carried`, `no_routing_opinion`, `seal_kind` and `settings_id`. A missing one is not known.
- **A new seal reason, `"EXPIRE_GATE_REFUSED"`**, in `seal_attestation_of` / `sealAttestationOf`: decision-api refused the session for
  good, so it ended. No runtime sends it yet. Before this, it would read `"UNRECOGNIZED"`.
- `verify/docs/seam-event.v1.md` is copied again, word for word.

### Breaking — an answer of version 2 is no longer read, in a record or anywhere else

- **0.246.0 is the last version that reads an answer of version 2.** From here a sealed record's answer is read only when it is
  version 4 (block tag `0x04`, bytes that start `0xD2 0x04`). Versions 1, 2 and 3 are not read. Keep 0.246.0 (`seam-verify`
  0.21.0) if you must check old records against their answers.
- **An old record still verifies, but a person's decision over an answer of version 2 is refused** with
  `seal_person_decided_unchecked`: without the answer nobody can tell that a person was asked.
- **A record whose seal kind contradicts its answer is refused also when the caller names no decision id.** Before, those rules ran
  only beside a decision id. Without one, only the two rules that compare `unit_ref` with the record's own id are left out.
- `gate_answer` is about the Gate body of a v7 or v8 record. It stays empty for a v6 record, whose Gate body is covered by the digest only.
- The lists `INSTRUCTION_KINDS` and `EXPLORE_ARMS` and the tables `SEAL_KINDS` and `OUTAGE_REASONS` can no longer be changed from outside in a way that changes how an answer is read.
- **Whole sealed records are read by Rust only** (`seam-verify`). Python, TypeScript, Go, Java and Kotlin read the commitment proof of
  a record, its digests and its Gate body.
- **New: the report says whether the answer was read.** `gate_answer` (Python, Rust, `seam-verify --json`), `gateAnswer` (TypeScript,
  Java, Kotlin), `GateAnswer` (Go) is `read`, `not_read`, or empty for a record without an answer. With `not_read` the record is
  sealed as shown, but what it says of the answer was not checked against it. Only the form of the answer is read here; its signature
  is checked by the reader of version 4 below, with keys that you pass.
- **Removed in all six languages**, in each one's spelling: `check_answer_binding`, `GateSealFacts` (Rust `SealFacts`),
  `GATE_COMPACT_PREFIX`, and `GATE_BLOCK_TAG_DECISION_API_V2`, which is now `GATE_BLOCK_TAG_DECISION_API_V4`. `sealable_answer` and
  `compact_answer_facts` keep their names and read version 4. New refusals: `gate_block_tag_retired` (tags 2 and 3) and
  `gate_block_tag04_prefix`, in place of `gate_block_tag02_prefix`.
- **`GateAnswer(compact=…)`** takes only bytes that start `0xD2 0x04`, and `check_decided_link` / `checkDecidedLink` links only an
  answer of version 4.
- **`seam-verify` 0.22.0** has these changes; `check_seal_kind` takes the record's id as an `Option`. It also knows the reason `expire_gate_refused` in a sealed record.

### Added — a full reader of decision-api's answer, version 4

- **All six languages and `seam-verify`'s library** read `decision-api-gate-response.v4` in both forms, the full JSON one and the
  compact one that a record holds: `read_gate_answer_v4` / `read_compact_gate_answer_v4` (Python, Rust), `readGateAnswerV4` /
  `readCompactGateAnswerV4` (TypeScript), `ReadGateAnswerV4` / `ReadCompactGateAnswerV4` (Go), `GateAnswerV4.read` / `readCompact`
  (Java, Kotlin).
- They check the signature under the keys that you pass, then every rule of the format, and refuse with the name of the first rule
  that failed. You get those keys from a source you trust: the answer only names its key.
- **`binds`** says whose option the agent must follow: `model`, `rule`, or nothing. A model's option binds only when the answer says
  that it is inside the customer's own limits. A word that this version does not know never binds.

## 0.246.0 — 2026-12-30

### Added — the answer to a random check

- **`ENROLMENT_KIND_CHECK_REPORTER`** (`check_reporter`) in Python and TypeScript: a system that brings the answers of people to
  random checks. Enrolling one also needs the scope `person:enroll`.
- **Only in the generated types:** the answer itself, in `ReportOutcomeRequest` and in the event `LearningOutcome`
  (`nothing_by_deadline`, `suggestion_shown`, `other_rulings_shown`, `marks_stated_by`, `checker_id`). `report_outcome` /
  `reportOutcome` do not send it. `PersonDecision` has the two marks and
  `marks_stated_by` too; the runtime refuses them for now.
- **Readers of the event `LearningOutcome`:** an answer to a check (`reporter_class` `check`) has `correct = false` and no `result`.
  That is not "wrong": its `label` says what the person chose. A missing mark is not known and counts as shown.

### Added — an outcome says right, wrong or not given

- **`report_outcome` / `reportOutcome`** take `None` / `null` as `correct`: nobody said. It needs a `reward`, `metrics` or, in
  Python, a label or `label_class`. Send it only while the runtime lists `outcome.result` (`WIRE_FEATURE_OUTCOME_RESULT`):
  an older runtime records it as wrong. `True` and `False` mean the same as before, also with an older runtime.
- **Update the SDK before the runtime if you report wrong outcomes.** An SDK up to 0.245.0 sends only `correct = false`, and the
  runtime that lists `outcome.result` cannot tell that from no answer: it refuses the report, or counts it as not given.
- **Go, Java, Kotlin and callers of the generated types** set `result` themselves: `false` alone no longer means wrong.
- In TypeScript a `correct` that is not `true`, `false` or `null` is refused before the call.
- **Send one final value per measure.** A report without a label can't be corrected yet. The documentation said that a
  correction only needs a new key; such a second report counts beside the first one.
- **Only in the generated types:** `order_number` in the answer of `ReportOutcome`, and `source_event_ref`, `order_number` and
  `reporter_id` in the event `LearningOutcome`. **Breaking for readers of that event:** the runtime no longer writes
  `source_event_id`; `source_event_ref` replaces it with a keyed value. `order_number` tells which outcome of one decision came later.

## 0.245.0 — 2026-12-29

### `seam-verify` 0.21.0 — it reads what a decision can newly record

- **The decided amount** (`decided_amount` in `--json`): the action and the amount as the caller stated them. A currency
  this build does not know is exit 4, "not verified", never a failure.
- **A person who decided while the model was out** (route `person_decided_in_outage`): the person's decision is rebuilt and
  its signature checked. That the model was out is shown as the server's statement (`outage`), because nobody else can prove it.
- **The event, the waiting case and the option** of an exported record (`event`, `waiting_case`, `allocation`). No
  signature of the record covers them, and the output says so. An event tag can be checked only with the customer's key.
- **Who took part** and who sent each message (`RecordV7::took_part`, record trailer `0x0B`), in the library only. No
  signature covers the names. A build before this one refuses a record that has them.
- **`--stamp <FILE>`** for `commitment` and `bundle`: whether the decision names exactly these bytes among its `contexts`.
- For library users this is a breaking change: `GateSealBody`, `SealKind`, `PersonRoute`, `ProofError`, `BundleError`,
  `PayloadError` and `RecordEntryV7Refusal` have new variants, and `on_outage()` and `requested_at_ms()` give an `Option`.

### Added — Python and TypeScript send what a decision is about

- **`items`** on `run_decision` / `runDecision`, `run_decision_resending` / `runDecisionResending` and `open_session` /
  `openSession`: references, other decisions, the caller's own data and the decided amount. The runtime checks them. A
  runtime that does not take an amount yet refuses the request with `decided_amount_not_served`; nothing is decided then.

### Added — Python and TypeScript read which option a decision used

- **`allocation_of` / `allocationOf`** give the version of the option, the kind of case, the version of its rules, and
  whether the caller named no unit. **Breaking:** the share (`allocation_propensity` / `allocationPropensity`) is `None` /
  `undefined` with mode `router`, because it is not known. The runtime sends 0 there.
- **Only in the generated types:** the same fields of the event `LearningDecision`, the event tag and the waiting case of
  the decision events, and `earlier_decision` in three answers. The runtime sets the event tag, the waiting case and
  `earlier_decision` in no release yet.

### Added — Python, TypeScript, Go, Java and Kotlin read what a decision can newly record

- **The report of a verified proof has three new parts:** the decided amount as the caller stated it, what the server
  states of an outage of the model, and the names of the documents sent with the decision (`contexts`).
- **A person who decided while the model was out** verifies with the route `person_decided_in_outage`, a word of its own.
  The person's choice is proven; that the model was out is the server's statement. Code that tests for `person_decided`
  does not take the new route by accident.
- **`amount_currency_unknown`** refuses a record whose currency is younger than this SDK. It says nothing against the
  record: show it as "not verified", never as forged.
- **`stamp_state` / `stampState` / `CompareStamp` / `RightsStamp.compare`** say whether a decision names exactly the bytes of
  a rights stamp. They never say that the stamp gives the right.
- **Breaking for some callers:** a Go `CommitmentProofReport` can no longer be compared with `==`, because it holds a
  list. In Java the records `CommitmentProofReport` and `GateSealBody` have new members, and `SealedItems.Item` permits one
  more type; the Kotlin classes and the sealed interface changed in the same way.

## 0.244.0 — 2026-12-29

### `seam-verify` 0.20.0 — the voter rules of 0.243.0

Only the version of `seam-verify` changes here; its code came with #597. 0.20.0 is the first published build with it:
P-256 votes, one key for one participant, exit 4 of `chain --issuer`, `uncovered_links` and `uncovered_refusal`. All of
it is described under 0.243.0. For library users it is a breaking change: `VoterFailure` has two new variants.

## 0.243.0 — 2026-12-29

### Changed — one key is one voter, in every reader

- **Votes signed with a P-256 key verify** in Python, TypeScript, Go, Java, Kotlin and `seam-verify`, by the check that
  a person's decision has: the voter id chooses the algorithm, a high `S` is refused, and the id must decode strictly.
- **One key counts for one participant, in one spelling.** `aid:pubkey:<id>` and `aid:pubkey:ed25519:<id>` name the same
  key. A record that holds one key in both spellings is refused as `KeyInTwoSpellings`, one key signing for two
  participants as `KeyOfTwoParticipants`. One participant may sign several entries with one key, and a record that uses
  only the short spelling verifies. Selection step 9 (`selection_principal_not_one_to_one`) follows the same rule.
- **`verify_enroll_pop` / `verifyEnrollPop`** (Python, TypeScript) accept a P-256 proof and refuse the untagged
  `aid:pubkey:<id>`: a key is enrolled in its full form only.
- **`seam-verify chain --issuer` exits 4, not 2, over an event whose content it cannot recompute** when nothing else is
  wrong. `--json` says `"verified":false`, `"verdict":"unknown"` and lists the events under `uncovered`; `--allow-uncovered`
  exits 4 too. A fault beside such an event is still exit 2, and so is a `bundle` that holds one. Without `--issuer` the
  exit stays 0 and the events are named, under `uncovered` in `--json`.
- **`seam-verify` library:** `uncovered_links` and `uncovered_refusal` are new. `VoterFailure` has the two new variants, so an
  exhaustive `match` on it needs them.

### Added — `order_one_call_votes` / `orderOneCallVotes`

Python and TypeScript. In a one-call decision every voter signs the first vote's value, and the runtime refuses a call
whose first vote is not the verdict. This puts such a vote first. Call it before signing: it refuses a vote that already
carries a proof.

### Changed — `report_outcome` / `reportOutcome` waits for a decision the runtime cannot read yet

- Right after a decision the runtime can refuse its outcome with `FAILED_PRECONDITION`, reason `RECORD_UNAVAILABLE`.
  Python and TypeScript now send the same report again, with the same idempotency key, for about 5 seconds. A call can
  therefore last that long on top of `timeout`, which still bounds each attempt. No other refusal is waited for;
  a rejected ticket is still refreshed once.
- The error raised says whether the report may have been recorded: `may_have_happened` (Python) and `mayHaveHappened`
  (TypeScript) are true when the reply was lost, and false when the runtime refused the report. A lost reply is not
  tried again; sending the same report with the same key is safe.

## 0.242.4 — 2026-12-23

### Added — all six SDKs read v8 sealed records

The runtime now seals records in format v8. Up to 0.242.3 the readers stop at v7, so `verify_decision` answers
`False` for a valid v8 decision. This release reads v8 in Python, TypeScript, Go, Java, Kotlin and Rust (#576).

### Not wrapped yet — `ReadItems`

`SeamCoordination.ReadItems`, which reads a sealed decision's items and attachments back, is in the generated stubs.
The Python and TypeScript clients have no method for it yet (DEFERRED.md). The same goes for the new request fields
`items` (`RunDecisionRequest`, `OpenSessionRequest`) and `requester` (`RunDecisionRequest`): set them on the generated
messages.

### Changed

- `verify/docs/seam-event.v1.md` is re-pinned to runtime 5629e1249 (text only for `seam-verify`).

## 0.242.3 — 2026-12-21

### Added — Python `report_outcome` sends the outcome label fields

`SeamClient.report_outcome` and its async twin take four new keyword-only arguments, the
`ReportOutcomeRequest` tags 8-11 of the decision lifecycle: `label`, `label_class`, `source_event_id` and
`decision_context`. Python only in this release.

- **Absent is today's bytes.** Each argument left at `None` stays off the wire, so a call without them sends
  the same request as before (byte comparison in `python/tests/test_report_outcome_labels.py`).
- **`label_class` takes the `LabelClass` number or its full enum name** (`"LABEL_CLASS_SETTLED"`).
- **Checked before any network call** (`TypeError`/`ValueError`, no caller text echoed): `UNSPECIFIED` sent
  explicitly and an unknown class are refused; `label` is 1-128 characters, none in Unicode category Cc;
  `source_event_id` is 1-256 UTF-8 bytes; a label is required with `SETTLED`, `PROVISIONAL` and
  `ADJUDICATION` and refused with `EXECUTION`. With no `label_class` the runtime decides from the domain.
  `decision_context` is opaque.
- **The runtime is off by default.** A runtime without the decision lifecycle, or with its
  `SEAM_OUTCOME_LABELS` switch off, refuses a report that sets any of these fields with `INVALID_ARGUMENT`
  `GATE_LIFECYCLE_NOT_BUILT`; it never drops them. Runtime 0.242.0 is such a runtime. Labels are accepted
  only from a runtime that carries seam-runtime#2952, with the switch on, and only on a gated decision.

### Changed — every Ed25519 check is the strict one, and the env rule holds in every v7 reader

- **Strict Ed25519 everywhere.** Voter signatures, chain-head attestations, enrolment proofs, seal-key certificates, tokens, and in `seam-verify` the anchor, `binding.json`, erasure certificates and chain manifests are checked with ed25519-dalek `verify_strict` semantics: a key or `R` of small order is refused, as the runtime refuses it. A plain check accepts the signature `01 00..00 || 00..00` under the key `01 00..00` over every message. One helper per language; `scripts/check_strict_ed25519.py` fails CI when a plain verify is called anywhere else.
- **The env rule in every v7 reader.** `verify_tct` / `verifyTct` / `VerifyTCTSealedAt` / `verifyTctSealedAt` / `verify_decision` / `verifyDecision` now refuse a v7 record whose env is not its placement's whenever a decision id is bound, through the same content check `verify_commitment_proof` runs. A `selection_digest` without its block is refused under v7.
- **Rule order and names.** `seam-verify` checks voters before the person route, as the runtime does; `person_decided` reached by exploration is refused as `seal_person_decided_with_explore` in every language. A parsed proof is held to what JSON text can carry (depth, finite numbers, no lone surrogates).
- **Shared cases.** `conformance/v7/commitment_proof_cases.json` has 178 cases (small-order voter keys for vote, ballot and objection; voters before the person route; exploration under `person_decided`), run as text and as parsed input.

### Added — every language reads a v7 sealed record

TypeScript, Go, Java and Kotlin stopped at `seam-commitment-digest:v6` and refused v7. They now recompute the
v7 digest, beside Python and `seam-verify`, against the same vectors in `conformance/v7/`.

- **The digest.** `seamCommitmentDigestV7` (TS), `CommitmentDigestV7` (Go), and the v7 selection in Java's and
  Kotlin's `verifyTct`. The signed statement picks the version and nothing falls back to another one. An unknown
  domain is refused as before (`statement_domain_not_v6`), and so is an extra member (`statement_member_set`).
- **The proof document.** `verifyCommitmentProof` (Go `VerifyCommitmentProof`, Java and Kotlin
  `CommitmentProof.verifyCommitmentProof`) reads a commitment proof document as Python's
  `verify_commitment_proof` does. A refusal carries the rule name.
- **Python `verify_tct` and `verify_decision`** check a v7 record; they stopped at v6.
- **`seam-verify`** reads record header 2 and evidence bundles whose TCT is sealed under v6 or v7; `bundle`
  stopped at v5.
- **A person-decided v7 record needs its decision id.** Without it the seal is
  `seal_person_decided_unchecked` or `false`. In Java call `verifyTctSealedAt`; the plain `verifyTct` answers
  `false` for such a record.

### Fixed — found by replaying one set of proof cases in all six languages

`conformance/v7/commitment_proof_cases.json` holds 160 good and bad proofs with one expected result each.

- `seam-verify` accepted a Gate seal kind that contradicts the answer it seals, for example `explore_refused`
  over an answer without `explore`. A proof and a bundle are now refused with the rule the other languages name.
- Go overflowed its stack, and Kotlin and Java threw `StackOverflowError`, on deeply nested JSON inside a
  token. All three refuse it now. Kotlin and Java also accepted an `exp` of `1e300`.
- The Java and Python token parsers are stricter for v5 and v6 tokens too, not only for v7.
- A commitment token signed under a small-order seal key is refused in every language, as the runtime refuses it.
  Such a key accepts a signature nobody made.

### Changed — every reader refuses what the runtime refuses

All six languages now give one verdict on every shared case. COMPATIBILITY §11 has the full list and what it
costs you.

- **Token times.** `exp` and `iat` are whole numbers written as integers. Both have the runtime's 30 seconds of
  clock skew: a token is expired once `exp` is more than 30 seconds in the past, and refused while `iat` is more
  than 30 seconds in the future. `ver` must be `aitp/0.3`. This replaces the older `now >= trunc(exp)` rule.
- **Commitment proofs.** `gate_v2`, `env` and `explanation_digest` are required on a v7 proof, and `env` must be
  the environment the decision id names. A REST proof carries `selection` as an object, an evidence bundle as
  lowercase hex.
- **One written form.** Doubled JSON names, uppercase or padded encodings and rounded integers are refused.
- **Strict Ed25519.** Commitment and voter signatures are checked strictly, as in the runtime. Go, Java and
  Kotlin now also check the voter records of v5 and v6 tokens.
- **New names.** TypeScript exports `TCT_VER`, `TCT_CLOCK_SKEW_S` and `ed25519VerifyStrict`. Java
  `verifyCommitmentProof` also takes the proof as text.

### Added — `RunDecisions`, many decisions on one stream

- **`run_decisions`** (Python sync and aio) and **`runDecisions`** (TS) pass your `DecisionStreamRequest` frames
  through and yield one `DecisionStreamResponse` per frame, by `id`, in completion order. A refused frame is an
  answer, not an error; the stream's own failure is typed. Nothing is resent or reopened. Go, Java and Kotlin
  carry the call on their generated stubs. See the README, "Many decisions on one stream".

### Fixed — the tenant header on an aio channel's streams

- `grpc.aio` registers one interceptor object for one call kind, so `AioTenantInterceptor` only ever covered
  unary calls. No streaming call existed on the async client before `run_decisions`. `SeamClient.connect(tenant=)`
  now covers every kind. On your own aio channel, pass `interceptors=aio_tenant_interceptors(tenant)`: `AioTenantInterceptor` is now unary only and lost `intercept_unary_stream`, `intercept_stream_unary` and `intercept_stream_stream`.

### Changed

- The Python `protobuf` floor is raised to `>=7.37.1`: the regeneration emitted 7.37.1 gencode.
- `verify/docs/seam-event.v1.md` is re-pinned to runtime 1e61e1b0d (text only for `seam-verify`).
- `COMPATIBILITY.md` re-quotes seam-adapters' pin, now `seam-sdk>=0.242.2,<0.243` (adapters 0.50.0).

## 0.242.2 — 2026-12-15

### Added — a person's decision (Gate seal kind 6) read in Go, Java, Kotlin and TypeScript

The same reader rule 0.242.1 brought to Python and `seam-verify`, in the four other languages. Each one
replays `conformance/person_decision_v1_vector.json`, `conformance/v7/gate_block_v3_vector.json` and the 15
runtime-minted records in `conformance/v7/person_decision_records.json`.

- **Gate body v3 and the seal kind.** Each language decodes Gate body v3 (`0x03`, seam-gate-digest:v2) and
  runs `check_seal_kind` with the runtime's rule names. The compact answer reads `instruction`, `explore_arm`
  and `revealed_draw`.
- **The person's record.** A `person_decision` voter record is re-checked: Ed25519 strict or P-256 ES256
  low-S, chosen by the AID, and the offline window with 60 s skew. The issuer must match the pinned AID by
  its exact spelling. Java and Kotlin encode every framed string strictly, so a lone surrogate refuses.
- **The route rule.** `checkPersonRoute` (Go `CheckPersonRoute`) refuses `route_without_person`,
  `person_decision_without_route`, `seal_answer_on_escalate`, `person_decision_malformed` and
  `person_decision_content_mismatch`. The content is bound to the record's tenant and session and, when the
  caller gives one, to the expected namespace. A kind 6 with no bound decision is
  `seal_person_decided_unchecked`. Go also has `CheckPersonDecisionRecord`, which runs both the voter check
  and the route rule. In TS, Java and Kotlin the caller runs the person-aware voter check and then
  `checkPersonRoute`.
- **The plain voter check refuses a `person_decision` entry, and so does `verifyTct` (v5/v6)**: a person's
  decision only exists in a v7 record.
- **Signing.** Go `SignPersonDecision` / `SignPersonDecisionP256` and TS `signPersonDecision`. TS
  `submitCommit` takes `personDecisions` (at most one, and only with a `prepareId`), checked before any RPC.

## 0.242.1 — 2026-12-15

### `seam-verify` 0.19.0 — a person's decision (Gate seal kind 6) and a `commitment` subcommand

Only `seam-verify` changes here (verify `DECISIONS.md` D-054).

- **Gate body v3 decoded** (`gate_v3`, `0x03`): seal kind and unit reference, with the runtime's refusal rules. A
  record v7 `0x05` trailer reads v2 or v3. `gate_answer::check_seal_kind` is the runtime's seal-kind rule.
- **A person's decision is checked.** A `person_decision` entry's `person-decision.v1` record is checked with
  Ed25519 or P-256 ES256 low-S (new dependency `p256` 0.13, not a Seam crate) and the offline window. The route
  rule (`person::check_person_route`) uses the runtime's rule names and order.
- **New subcommand: `commitment <FILE> --issuer <AID> [--decision <DEC>] [--namespace <NS>] [--json]`** verifies
  one record, from seamd's REST proof or a `{"record_export":{...}}`. Exit 0 verified, 2 failed, 1 usage.
- **Every library reader of a v7 record runs the route rule**, as the runtime's `verify_opened_record_entry_v7`:
  `stage_b::verify_record_entry_v7` under the header's decision, `record_v7::verify_record_v7` under none (a kind
  6 seal is `seal_person_decided_unchecked`), `verify_record_v7_sealed_for` and `bound_seal_ms` under theirs. A
  `person_decision` record's `issuer` must be the pinned AID's exact spelling (`WrongIssuer`, as the runtime).
- An API change: `RecordV7::gate_v2` is now a `GateSealBody`, and `AnswerFacts`, `VoterFailure` and
  `RecordEntryV7Refusal` (`PersonRoute`, `PersonVoter`) gain members.

### Added — a person's decision and record format v7 readers (Python)

- **Gate body v3:** `decode_gate_body_v3`, `decode_gate_seal_body` (v2 or v3 by the first byte; any other is
  `gate_seal_body_unknown_version`), `gate_seal_digest`, and `check_seal_kind(kind, record_id, unit_ref,
  sealed_action, answer)`, which uses the runtime's rule names. `compact_answer_facts` now also returns
  `instruction`, `explore_arm` and `revealed_draw`.
- **person-decision.v1:** `person_decision_content`, `person_decision_signed`, `person_decision_signature_ok`
  (Ed25519, or P-256 ES256 with low-S only) and `person_decision_offline_window_holds`.
  `sign_person_decision(key, *, tenant, namespace, decision_id, case_digest, action, issuer, participant, ...)`
  returns a `PersonDecisionProof` with `to_pb()` and `to_rest()`. It signs for five minutes by default and
  refuses a window over 15 minutes. `check_person_route(gate_body, commitment, decision_id, *, namespace=None)`
  is the reader rule.
- **`submit_commit(..., person_decisions=[...])`** (sync and aio) sets `CommitRequest.person_decisions`. It is
  refused before any RPC without `prepare_id` (`person_decision_without_prepare`) or with more than one
  (`person_decisions_too_many`).
- **`seam-commitment-digest:v7`:** `commitment_digest_v7`. The statement with domain `:v7` now selects v7 in
  `select_commitment_version` (it was refused `statement_domain_not_v6`), and `commitment_view` carries `gate_v2`.
  `verify_tct` still verifies `False` on a v7 statement (it runs no reader rule): `verify_commitment_proof` reads v7.
- **`verify_commitment_proof(issuer_aid, proof, *, decision_id=None, namespace=None, now_s=None)`** verifies
  seamd's REST proof JSON. It returns a report with `route` (`"person_decided"` or `None`), `participant` and
  `person_action`. A failure raises `CommitmentProofRefused` with `.rule`; a member of the wrong JSON type is
  `proof_malformed`, never a raw exception. An absent or `null` `explanation` is the empty one, so the published
  `explanation_digest` is never trusted alone.
- **Fails closed:** `verify_commitment_voters` and `verify_tct` refuse a `person_decision` entry and a
  `person_decided` seal. Only `verify_commitment_voters(..., person_reader=True)` (together with
  `check_person_route`) or `verify_commitment_proof` reads them. A `gate_v2` under a v5 or v6 statement is
  refused (`gate_body_v2_outside_v7`).

### Removed (BREAKING) — the outbox `seq` event surface (Python, TypeScript; every language's stubs)

The runtime deleted the global outbox numbering from the public contract (task old-engine-gone/sdk-removal). An
event's position is its `chain_locator` (chain + `flow_seq`). Each removed tag is `reserved`, never reused:

- `seam.event.v1.SeamEvent`: `seq` (3), `tenant_seq` (25), `chain` (29) and the `ChainRef` message;
  `EventRedriven.original_seq` (3).
- `seam.api.v1`: `StreamEventsRequest.from_seq` (1) and `ack` (2); `RedriveEventsRequest.from_seq` / `to_seq`
  (2, 3); `RedriveOutcome.seq` / `redrive_seq` (1, 4); the `ReportEventsConsumed` RPC and `ReportConsumedRequest`;
  the `GetEscalationDelivery` RPC and `EscalationDeliveryView` (its answer came from `ReportEventsConsumed`
  witnesses; this SDK never wrapped it).

Shipped by seam-runtime#2821 (1a98cc4e0). Pair this SDK with a runtime image built from that commit or later
(COMPATIBILITY.md §1, "Your runtime image pin must move with your SDK pin"): an older runtime still answers,
but nothing here can ask it for an outbox position any more.

Client changes, with no compatibility path (pin the previous SDK to keep them against an older runtime):

- `stream_events` / `streamEvents` lose `from_seq` / `fromSeq`: resume with `from_locators` / `fromLocators`.
- `stream_events` / `streamEvents` lose `ack`: the publisher owns delivery and a stream read marks nothing.
  Passing it is a `TypeError` (Python) and a compile error (TypeScript); untyped JS has it ignored.
- `report_events_consumed` / `reportEventsConsumed` are deleted.
- The seq-form `redrive_events` / `redriveEvents` are deleted: use `redrive_events_at` / `redriveEventsAt`.
- `verify/` (seam-verify) drops tags 3, 25 and 29 in its own PR, seam-sdk#565, which merges after this one.
- The contract manifests record `PersonDecision` / `CommitRequest.person_decisions` and the
  `PERSON_DECISION` / `PERSON_DECIDED` enum values (seam-runtime#2816) without wiring them: no client sends
  one yet, and an offline explanation digest over a `person_decision` entry is refused as an unknown kind
  (DECISIONS.md, 2026-12-15).
- `scripts/check-contract.sh` retires its `ReportEventsConsumed` probe; exit code 4 is retired and never
  reused. `EVENTS=1` is accepted and no longer changes anything.

### `seam-verify` 0.18.0 — reads seam-event.v1 without `seq`, `tenant_seq` and `chain`, and refuses a `CHAIN_MANIFEST`

seam-verify follows the runtime's own verifier in seam-runtime#2821 (1a98cc4e0), against the spec re-pinned
there. 0.18.0 was never published (the last Cloudsmith publish is 0.15.0), so the 0.200.0 entry's changes
and these ship together. No compatibility path: pin an earlier crate to read the old shape.

- **Tags 3, 25 and 29 are gone from the event model**, on both transports and in the dedup identity. A
  stray one is an unknown field, ignored: a copy that still carries one is the same event. Identity is
  `event_id` and `chain_locator` plus the rest of the content.
- **No sorting.** `chain` and `bundle` walk the file's order. A file whose links are out of their chain's
  order fails as `BROKEN CHAIN` (exit 2).
- **The chain-keyed walk is gone**, with `--chain <SELECTOR>`, `ChainSelector`, `chain_selected`,
  `ChainReport::chains` and the `FLOW_REF_CONFLICT` check against tag 29. Every chained event is on its
  tenant's chain, from the zero genesis.
- **A `CHAIN_MANIFEST` event is refused** (`OLD CHAIN SIGNING`, exit 2), by its payload or its kind, as the
  spec says: the old chain signing is deleted (seam-runtime#2817). The manifest walk goes with it
  (`ChainReport::manifests`, `boundary_agrees`); the format stays in `seam_verify::manifest`.
- **Refusals name `event <event_id>`**, plus `(flow_seq F on …)` when the event has a locator.
  `Uncovered` carries `event_id` instead of `seq`.
- Goldens: the four runtime chain goldens and `authorize_evaluated.{json,pb}` are re-copied from
  1a98cc4e0 and pinned by sha256. `entry_domains.*` and `session_cancelled_chain.jsonl` keep their bytes:
  their `seq`/`tenant_seq` keys are now ignored, and they still verify.

### Changed — the retry tables read the seal-tier error classes of seam-runtime#2761 (Python, TypeScript)

seam-runtime#2761 (c4e0ab0eb) changed what `IssueChallenge`, `RunDecision` and `OpenSession` answer. The
proto edit is comment-only, so no generated code moved; the hand-written docs and retry tables follow:

- A full admission nonce store is `RESOURCE_EXHAUSTED` `QUOTA_EXCEEDED` + `RetryInfo` (HTTP 429 +
  `Retry-After`), no longer `UNAVAILABLE` `CHALLENGE_REFUSED` (HTTP 503). `is_overloaded` /
  `isOverloaded`, the opt-in resend and `load_shed_retry_classifier` / `loadShedRetryClassifier` already
  treat it as overload, so nothing new is needed to resend it.
- A nonce-store fault, and every fail-open fault of a seal verb, is `FAILED_PRECONDITION`
  `REFUSAL_UNRECORDED` (1s, or jittered 0.5–1.5s on the seal verbs). It is `is_retryable` / `isRetryable` already: `with_session_retry` re-sends
  the same call, and a landed seal is returned again.
- **New:** `CONFIG_STALE_REASON` and `is_config_stale` / `isConfigStale` — a replica whose directory is
  stale refuses with `FAILED_PRECONDITION` `CONFIG_STALE` + `RetryInfo` 5s, also on every admission. The
  load-shed classifier now waits its hint and re-sends the same call; it is deliberately not in
  `is_retryable`. A guarded write refused `CONFIG_STALE` drops its burned ticket, so the re-send re-admits.
- A session id already in use is `INVALID_ARGUMENT` `COORDINATION` with no `RetryInfo` (it was
  `ALREADY_EXISTS` `SESSION_ALREADY_EXISTS`). No helper retries it: the remedy is a new id.
- `GATE_UNAVAILABLE` stays `UNAVAILABLE`.
- **Compatible with an earlier runtime:** `UNAVAILABLE` `CHALLENGE_REFUSED` is still recognised
  (`CHALLENGE_FULL_REASON`, `is_overloaded`, and the classifier's one fresh-challenge recovery), now
  documented as the pre-#2761 answer. Go, Java and Kotlin carry no retry table and do not change.

### Added — opt-in resend of a decision refused for overload (`burst/resend-when-full`)

- **Python** `SeamClient.run_decision_resending(agent, session_id, participants, votes, *, deadline_s,
  resend=ResendWhenFull())` (and the aio twin); **TypeScript** `SeamClient.runDecisionResending(agent,
  sessionId, participants, votes, { deadlineMs, resend })`. When the runtime sheds a decision for lack
  of room (`RESOURCE_EXHAUSTED` `QUOTA_EXCEEDED` + `RetryInfo`, or `UNAVAILABLE` `CHALLENGE_REFUSED` on
  the challenge — `is_overloaded` / `isOverloaded`), it sends the decision again with the **same session
  id** (the idempotency key) and a fresh challenge, after a random, growing wait (full jitter over a
  doubling window, capped by the server's hint). `deadline_s` / `deadlineMs` bounds the whole call:
  each wire call's timeout is the time left, a wait that would reach the deadline is not taken, and
  nothing is sent after it. Only an overload refusal is resent, one attempt at a time, so one id never
  makes two decisions. `ResendWhenFull(enabled=False)` / `{ enabled: false }` switches it off.
- Nothing changes for existing callers: `run_decision` / `runDecision` still make one attempt and
  raise the refusal. The SDK never resends on overload by itself.

## 0.242.0 — 2026-12-13

### Resume and redrive events by position, for a Raft cell (Python, TypeScript)

A Raft cell has no outbox `seq` and refuses one (`offset_cursor_on_raft_cell`), so these clients could
neither resume an event stream nor re-drive an event there. Both now take a `ChainLocator` (runtime 0.217.0,
SB-U1). Additive: the `seq` forms are unchanged, for a cell that keeps an outbox.

- **`stream_events(from_locators=...)`** / **`streamEvents({ fromLocators })`**: one position per chain, each
  the *next* `flow_seq` to deliver. A chain not listed starts at 0.
- **`redrive_events_at(tenant, locator, *, to_flow_seq=None, event_id=None)`** /
  **`redriveEventsAt(tenant, locator, { toFlowSeq, eventId })`**: one position, or an inclusive range on its
  chain. `redrive_events` / `redriveEvents` are untouched.
- A malformed position, two kinds of cursor together, or a chain named twice is refused before the wire.

## 0.241.0 — 2026-12-12

## 0.237.0 — 2026-12-09

## 0.233.0 — 2026-12-09

## 0.231.0 — 2026-12-09

## 0.229.0 — 2026-12-08

## 0.224.0 — 2026-12-08

## 0.201.0 — 2026-12-06

## 0.200.0 — 2026-12-05

### `seam-verify` 0.18.0 — control payload v2, and an erasure certificate v3 is refused (SB-P6.5)

The runtime's SB-P6.5 adds control payload v2 on the `_control` chain and a v3 erasure certificate. Only
`seam-verify` changes; the hub re-vendored `entry_control_vectors` (seam#355), which now carries v2 cases.

- **Control payload v2 decoded** (`ControlV2`, `ControlEntry`): kind 8 `audit` (`AuditBodyV1`) and the kind-1
  `certificate` (`CertificateBodyV1`, request id `cert:<request id>`), both plain. Two new refusal codes,
  `control_body_field` and `certificate_request_id`. `ControlV1::decode` still refuses every v2 payload by its
  version byte, so the seal-key certificate path is unchanged.
- **An erasure certificate v3 is refused as unsupported.** Any of `request_locator` (12), `pinned_items` (13) or
  `request_entry_digest` (14) set means v3. `erasure-cert` rejects it before any signature work, and a chained v3
  certificate is counted uncovered (never a pass). Neither is ever checked against the v1 payload or the
  `seam.audit.erasure-cert.v2` digest, which leave 12-14 out. This is the same ruling as seam-connectors.
- `Cert` gains a public field, `v3`. Code that builds a `Cert` literal needs it, which is why this is a minor
  version (verify `DECISIONS.md` D-052).

## 0.199.0 — 2026-12-05

## 0.198.0 — 2026-12-05

### `seam-verify` 0.17.0 — reads a seam-event.v1 stream without `seq`/`tenant_seq` (Stage B T2, PR 1)

seam-event.v1 retires envelope `seq` (tag 3) and `tenant_seq` (tag 25) at T2. Events carry their Stage B
position, `chain_locator` (tag 34: tenant, flow, env, version, stripe, `flow_seq`). This release reads
both today's stream and the post-T2 shape. Only `seam-verify` changes: the Python and TypeScript clients
already read `chain_locator`, and no client reads the retiring fields.

- **Tag 34 decoded on both transports, and part of the event's identity** (like tag 29). Two copies of one
  `event_id` that differ only in `flow_seq` are refused as a forgery, not collapsed into one.
- **Three new refusals, per the spec:** a locator that names no Stage B chain (`MALFORMED LOCATOR`),
  one on a `LEARNING_*` event, or one naming another tenant. A JSON locator must carry all six members.
- **Evidence bundles:** the decision link is found in its window by reference. With `seq` absent, the
  old `seq` match picked the window's first link and misjudged `batch_boundary`.
- **Refusal messages** add `(flow_seq F on tenant/flow/env/vV/sS)` after `seq 0` when the event carries
  a locator. Every other message is unchanged.
- `Event` gains a public field, `chain_locator`. Code that builds an `Event` literal needs it, which is
  why this is a minor version (verify `DECISIONS.md` D-052).

### Added — decision-api's deferred acknowledgement, value layer (dark, draft format, not pinned)

decision-api added a draft `decision-api-gate-deferred.v1` format: a signed `requested` acknowledgement for a
deferred decision, and a rule that links a later plain v2 Gate answer to it. This release reads it. Nothing
sends a deferred ask and nothing seals one: the runtime half is not built, and the hub has not frozen the format.

- Python (`seam_sdk`) and TS: check a deferred request's values (`check_deferred_request` /
  `checkDeferredRequest`), check an acknowledgement (`check_deferred_ack` / `checkDeferredAck`), verify its
  envelope (`verify_deferred_ack` / `verifyDeferredAck`: exact keys, the leaf, a strict Ed25519 signature over
  the 70-byte message, `ack_jcs` as the JCS of its own parse, the signing time), and link a decided v2 answer
  (`check_decided_link` / `checkDecidedLink`). Refusals carry the spec's class (`signature` or `binding`), or
  decision-api's status and code for a request.
- `conformance/gate_deferred_v1_vectors.json`: a byte copy of decision-api's bundle, replayed in full in both
  languages. Go, Java, Kotlin and `seam-verify` are not ported.
- No new dependency (`cryptography` in Python, `@noble/*` in TS), and no stub, wire or client change.

## 0.197.0 — 2026-12-05

## 0.196.0 — 2026-12-05

### Added — the Gate request half's checked values in Go, Java and Kotlin (L5-dx-sdk)

- Go `lifecycle`, Java and Kotlin `GateRequest`: `GateCase`, `GateUnit`, `GateAnswer`, the
  `prepare_id` / `decision_id` pairing check and the `PrepareDecision` id check (with `ask_id` minting),
  refusing exactly what the Python and TS clients refuse before any RPC. These ports have no session
  client, so the values are for a caller building its own `seam.api.v1` request; nothing is sent by them.
- `conformance/gate_request_vectors.json`: one accept/refuse oracle replayed by all five languages.
- Dark and additive: no stub, wire or client change.

## 0.195.0 — 2026-12-05

## 0.194.0 — 2026-12-05

## 0.193.0 — 2026-12-05

## 0.192.0 — 2026-12-04

## 0.191.0 — 2026-12-04

## 0.190.0 — 2026-12-04

## 0.189.0 — 2026-12-04

## 0.188.0 — 2026-12-04

## 0.187.0 — 2026-12-04

## 0.186.0 — 2026-12-04

### Added (paired with seam-runtime 0.185.0: DC2 S5, seam-runtime#2382)
- **`VERSION_DRAINED`: classified, never retried as the same call, and reopened once by the two verbs that
  get it. Unarmed until the runtime sends it.** When the control plane drains a pinned agent version and
  the drain floor passes the snapshot generation an open or a one-shot decision was admitted under, the
  runtime refuses `OpenSession` (before the session registers) and `RunDecision` (before it seals) with
  `FAILED_PRECONDITION` / HTTP 409, `ErrorInfo` `admitted_generation` / `floor_generation`, and no
  `RetryInfo`. Nothing is registered or sealed. No request names a version (the runtime resolves the Active
  pin at admission), so the remedy is a reopen: the same call re-admitted with a fresh challenge.
  - Python (sync and aio) and TS: `run_decision` / `runDecision` and `open_session` / `openSession` reopen
    ONCE by themselves, with a fresh challenge and presentation and the same session id. On `RunDecision`
    the session id is the idempotency key (seam-runtime #882). A second refusal propagates typed. The
    reopen signs new bytes, so the cached ticket is kept. Their per-RPC worst case doubles.
  - `VERSION_DRAINED_REASON` / `is_version_drained` (Python) and `VERSION_DRAINED_REASON` /
    `isVersionDrained` (TS). Not in `is_retryable` / `isRetryable`, so `with_session_retry` /
    `withSessionRetry` and `load_shed_retry_classifier` never re-send it.
  - Go `routing.VersionDrainedReason` / `routing.IsVersionDrained`, Java/Kotlin
    `TenantRouting.VERSION_DRAINED_REASON` / `isVersionDrained`. These have no client: the caller reopens.
  - It reads `ErrorInfo` only and needs no new proto field. A runtime that never sends the reason (every
    release before 0.185.0) changes nothing: no call is reopened.

## 0.185.0 — 2026-12-04

## 0.184.0 — 2026-12-04

## 0.183.0 — 2026-12-04

## 0.182.0 — 2026-12-03

## 0.181.0 — 2026-12-03

### Decision lifecycle, the Gate request half (L1-sdk-req): wired, dark

Nothing switches on. Every runtime up to L1 refuses each new field and the new verb with
`INVALID_ARGUMENT` `GATE_LIFECYCLE_NOT_BUILT`, and a call that leaves the new parameters out is
byte-identical to before. Python carries the session client; TypeScript mirrors it; Go, Java and
Kotlin take the primitives only (the cap and the refusal table), and they have no session client.

- **New verb `PrepareDecision`.** Python `prepare_decision(session_id, gate_case, *, unit=None,
  decision_id=None, ask_id=None, credential=None, timeout=…)` on `SeamClient` and `seam_sdk.aio.SeamClient`.
  TypeScript `prepareDecision(sessionId, gateCase, { unit?, decisionId?, askId?, … })`. It is a credentialed,
  replay-guarded write: the body digest covers the whole request, and `ask_id` is minted (UUIDv7) when
  absent and reused on a refresh resend.
- **Five Gate request parameters on `run_decision` and `submit_commit`** (keyword-only in Python; in
  TypeScript `RunDecisionOptions` and `SubmitCommitOptions`): `gate_case` / `gateCase`, `unit`, `prepare_id` /
  `prepareId`, `prepared_answer` / `preparedAnswer`, `decision_id` / `decisionId`. Each is checked before any
  RPC (and before a challenge is spent): `prepare_id` and `decision_id` go together, `prepared_answer`
  needs `prepare_id`, `prepare_id` is a UUIDv7, and `decision_id` is a v2 id within the cap.
- **New request types:** `GateCase(domain, case)` (a flat JSON object, or its bytes, sent as given),
  `GateUnit.business_event(id)` / `GateUnit.first_decision(v2_id)` (TS `businessEvent` / `firstDecision`),
  and `GateAnswer(full_json=… | compact=…)`, both keyword-only (TS `{ fullJson } | { compact }`; `from_pb` / `fromMessage`). A
  request that breaks a wire-pinned rule raises `InvalidGateRequestError` (a `ValueError` in Python). Limits:
  `CASE_NUMBER_MAX` (2^53−1) and `BUSINESS_EVENT_ID_MAX_BYTES` (256). In TypeScript the root
  `GateCase`/`GateUnit`/`GateAnswer` are the hand-written classes; the generated messages stay `pb.*`.
- **The decision id v2 cap, in every port and in `seam-verify`:** `DECISION_ID_V2_MAX` (128),
  `DECISION_ID_V2_PARTS_MAX` (85) and the refusal word `DECISION_ID_TOO_LONG` (`decision_id_too_long`; Go
  `DecisionIDV2Max` / `DecisionIDV2PartsMax` / `DecisionIDTooLong`). **This is a narrowing.**
  `parse_decision_id` now refuses a v2 id whose tenant, flow id and placement pass 85 bytes together, as
  the runtime has since 0.165.0. The cap is checked last; v1 ids are not capped.
- **`seam-verify` 0.16.0:** `DecisionIdV2::parse` refuses such an id with the new variant
  `DecisionIdV2Error::TooLong` (also exported: `DECISION_ID_V2_MAX`, `DECISION_ID_V2_PARTS_MAX`). The enum is now
  `#[non_exhaustive]`, so a downstream `match` needs a wildcard arm (verify `DECISIONS.md` D-051).
- **The Gate refusal table grows from seven codes to eleven** (L0.5c): `GATE_STALE_ANSWER_REASON`,
  `GATE_PAUSED_REASON` (`"PAUSED"`), `GATE_INVALID_CASE_REASON` (`"INVALID_CASE"`) and
  `GATE_LIFECYCLE_NOT_BUILT_REASON`, in every port. Three were inserted after `GATE_REJECTED`, so **the
  positions of `GATE_ANSWER_EXPIRED` and `GATE_ANSWER_LOST` in `GATE_REFUSAL_REASONS` moved**: key on the value.
- **`gate_refusal` / `gateRefusal` now also recognises `PAUSED` and `INVALID_CASE`** (exact match; they are
  unprefixed on the wire). A caller that treated "no Gate refusal" as the fallthrough for those two now sees
  them as Gate refusals.
- **New classifiers:** `GateRetryClass` (the eight wire words `comply`, `escalate`, `retry_later`,
  `fix_input`, `reask`, `fallback`, `wait`, `upgrade`; Python `str()` is the wire word; TS
  `GATE_RETRY_CLASSES`; Go type `RetryClass`, constants `RetryClassComply` … `RetryClassUpgrade`, and
  `RetryClasses()`), `gate_retry_class` / `gateRetryClass` / `GateRetryClass(err)`, `gate_refusal_field` /
  `gateRefusalField` / `GateRefusalField` (the `field` metadata, set for a refused field and never for the
  verb), and `is_lifecycle_not_built` / `isLifecycleNotBuilt` / `IsLifecycleNotBuilt`. A known code answers
  from the frozen table; an unknown `GATE_*` code answers with the wire `retry_class` only if it is a known word.
- **`GateRetry` (`RESEAL` / `NEW_ATTEMPT`) is superseded** by `GateRetryClass`, which covers all eleven codes.
  It is kept, unchanged, for existing callers.

## 0.180.0 — 2026-12-03

## 0.179.0 — 2026-12-03

### Runtime 0.178.0 (seam-runtime#2337, security hardening SH-PR3): nothing changes in a client

- **Operator DPoP, per-cell audience.** The runtime's gRPC management `htu` authority is now the operator
  audience the token verified under: `seam-runtime:<cell>` for a per-cell token, `seam-runtime` for a legacy
  one. Every signer already takes that audience as an argument (Python `mgmt_dpop_grpc_htu(method, aud=…)`,
  default `seam-runtime`), so a caller holding a per-cell token passes its `aud`; nothing else moves.
  `docs/specs/mgmt-dpop.md` is re-pinned verbatim at runtime `94d906e`; the grammar and Golden vectors are
  unchanged.
- **Test fixture only.** A 0.178.0 runtime refuses a governing root without `cp_keys` (H1, #2335).
  `python/tests/governing_root.py` now lists the root's own signer as its one live `doc` key, as the
  runtime's own integration harness does. Production roots come from the control plane, which already
  emits the section.

## 0.177.0 — 2026-12-03

## 0.176.0 — 2026-12-03

## 0.175.0 — 2026-12-03

### Gate body v2 and the tag-0x02 block: a reader in all six ports (decision lifecycle L1-R)

Readers only. Nothing in a client sends or seals a Gate block; these read one. Specs (seam-runtime):
`docs/specs/seam-gate-block.v2.md` (the body, `seam-gate-digest:v2`, the tag registry and the L0.5c Q1
prefix bytes) and `docs/specs/decision-lifecycle-rules.v1.md` §2 "Answer binding".

- **Decode.** A strict Gate body v2 decoder, including the v2-only bytes: `on_outage` 3 (`escalate`) and
  the unavailable reasons 7 (`clock_fault`), 8 (`window_violation`) and 10 (`stale_answer`). All eleven
  `gate_v2_*` / `gate_block_*` refusals keep the runtime's check order.
- **Digest.** `seam-gate-digest:v2` over the whole body, prefix and block. A body that does not decode is
  refused, never hashed.
- **Tag rule (compact only).** Only tag `0x02` whose payload starts `0xD2 0x02` (decision-api's compact
  answer) is sealable. Refusals: `0x03..=0xFE` are `gate_block_tag_unassigned`, `0xFF` is
  `gate_block_tag_test`, and a tag-`0x02` payload without the prefix is `gate_block_tag02_prefix`.
- **Answer binding.** A walk of the compact answer up to `policy_digest`, and the binding rule:
  `answer_case_digest_mismatch`, `answer_unit_mismatch`, `answer_policy_digest_mismatch`,
  `answer_prepare_id_mismatch`, `answer_explore_missing`, `answer_unreadable`. It does not verify
  decision-api's signature or anchor, and it does not check canonical form.

Names: Python `decode_gate_body_v2`, `gate_digest_v2`, `sealable_answer`, `compact_answer_facts`,
`check_answer_binding` and `GateBlockRefused` (a `CommitmentRefused` subclass). TypeScript, Go, Java and
Kotlin use each language's spelling of the same names. In `seam-verify`, `gate::decode_gate_body_v2`
accepts the Q1 bytes, and the new `gate_answer` module holds the tag rule and the walk. The verifier's
record path still never reads a block's payload, and `seam-verify` is 0.15.0. Every port replays every
row of `conformance/v7/gate_block_tag02_vectors.json` (blocks, mutations, q1, tag_rule) and
`gate_block_v2_vector.json`. This is the sdk's §4.6 contract-matrix row `gate_block_vector` v2 (the
activation barrier is L1-D).

**Wire:** no proto, manifest or framing change.

## 0.174.0 — 2026-12-02

## 0.173.0 — 2026-12-02

## 0.170.0 — 2026-12-01

### Docs — `REFUSAL_UNRECORDED`'s retry hint is jittered on Authorize and Admit (w61, seam-runtime#2279)

seam-runtime FAILOPEN-2 (0.170.0) draws the `RetryInfo` of a `REFUSAL_UNRECORDED` refusal on `Authorize`
and `Admit` per refusal from [0.5 s, 1.5 s) instead of a constant 1 s. HTTP `Retry-After` therefore reads
`1` or `2`. Other `REFUSAL_UNRECORDED` paths, and every other retry hint, are unchanged. The doc comments
that stated a fixed 1 s now say this, in all five languages. **No behaviour change:** every client already
waits for whatever delay the server sends.

## 0.169.0 — 2026-12-01

### Security hardening Q1 — **BREAKING** in four places (security-q1)

This ships under whatever version the runtime computes, which may be a minor or a patch. Each item
below breaks a caller that relied on the old behaviour; there is no compatibility switch.

- **Python: TLS by default.** `SeamClient.connect`, `aio.SeamClient.connect` and
  `SeamAdminClient.connect` with no `credentials=` used to open a plaintext channel to *any* target —
  and the admin client then sent its operator token in the clear. They now open verified TLS
  (`grpc.ssl_channel_credentials()`) unless the target is loopback (`localhost`, `127.0.0.0/8`, `::1`,
  `unix:`) or you pass the new `allow_insecure=True`. A remote plaintext server now fails at the TLS
  handshake. `credentials=` together with `allow_insecure=True` raises `ValueError`.
- **TypeScript: plaintext `http://` to a non-loopback host is refused.** `SeamClient.connect` and
  `SeamAdminClient.connect` throw `InsecureTransportError` (exported) unless the host is `localhost`,
  `127.0.0.0/8` or `[::1]`, or you pass `{ allowInsecure: true }`. Non-`http(s)` URLs are refused too.
- **TypeScript: `agent.seed` → `agent.seed()`.** The seed lives in a `#seed` private field; `seed()`
  returns a copy. `JSON.stringify(agent)` is `{"aid": …}`; `util.inspect` and `String(agent)` print the
  AID only.
- **All languages: a key file accessible by group or others is refused.** Python, TS, Go, Java and
  Kotlin identity loaders (full and facts) refuse it with one message:
  `bootstrap file <path> is accessible by group or others (mode 0644); it holds a private key — run: chmod 600 <path>`.
  libpq rule: no group/other bits for any owner; a root-owned file may be group-readable (a Kubernetes
  Secret with `defaultMode: 0440` + `fsGroup`). Files written by `create_identity_file` are already
  `0600`; a hand-written or `COPY`-ed file may not be. Windows is not checked.

## 0.168.0 — 2026-12-01

### L0.5c decision-lifecycle contract surface (seam-runtime#2236, 0.165.0) — carried, not wired

The contract gained `SeamCoordination/PrepareDecision`, the Gate request/response fields
(`GateCase`, `GateUnit`, `GateAnswer`, `GateOutcome`, `SealStatus`, the label fields and enums on
`ReportOutcome`), and on `seam-event.v1` the `LearningOutcome` label fields (tags 8-14),
`DecisionSealed.gate`/`subject_commitments` (tags 20/21) and `CertificateRef` provenance
`GATE_SEALED` (2). The runtime refuses every one of the request fields and the verb
(`GATE_LIFECYCLE_NOT_BUILT`) and produces none of the event fields, so the hand-written clients add no
method for them yet: they arrive only as generated-message passthrough. `certificate_provenance` still
reads 2 as `UNSPECIFIED`. The vendored `verify/docs/seam-event.v1.md` is re-pinned to runtime 65cfddc;
`seam-verify` is unchanged.

## 0.164.0 — 2026-11-30

## 0.163.0 — 2026-11-30

### `seam-verify` 0.14.0 — record format v7 (Stage B F1, seamd-v0.162.0)

**Readers before writers:** runtime 0.162.0 still writes record format v6, and no seal path writes v7
before Stage B F3. Every v6 record and stream verifies exactly as under 0.13.0. The SDKs (Python, TS,
Go, Java, Kotlin) stay v6-only for commitment selection.

- **`record_v7`** — the v7 body decoded strictly: format byte `0x07`, dictionary byte `0x00`, the TCT
  rebuilt from its stored header and the seal-key certificate it references, the v6 trailers, and the
  Gate body v2 (`gate::decode_gate_body_v2`, `gate_digest_v2`). `verify_record_v7` recomputes
  `seam-commitment-digest:v7` with the chain's env, so a v7 record verifies under its own env and no
  other. `verify_record_v7_sealed_for` and `bound_seal_ms` bind it to the record it seals.
- **`stage_b`** — UUIDv7 session ids (open window, UTC day), decision id v2, the reserved flow ids, the
  Stage B chain key and placement, the entry envelope v1 and its `seam-entry:v1` digest, and the Record
  / Control entry payloads v1, with the runtime's refusal codes. `verify_record_entry_v7` verifies one
  exported record from the issuer AID alone.
- **Selection:** a `seam-commitment-digest:v7` statement now selects v7 (it was refused).
  `verify_commitment_tct` refuses it and points at `record_v7::verify_record_v7`. The v6 vector's
  `domain_v7` row is asserted as v7, as the runtime's own v6 test does.
- **Tests:** pinned by the hub-vendored `conformance/v7/` vectors (seam-sdk#493). The Python and TS id
  tests also run the `session_uuid_v7`, `decision_id_v2` and `reserved_flow_id` vectors.

## 0.162.0 — 2026-11-30

**Breaking, whatever number this ships under** (see the top of this file): `validate_session_id` /
`validateSessionId` (and the new Go / Java / Kotlin twins) accept **UUIDv7 only**, and a gRPC
`ABORTED` now arrives as the new `AbortedError` in Python and TypeScript (it was `InternalError`). Both
are called out below.

### Stage B T1 — ids, locator, refusals and retry arms (runtime 0.162.0, write-path Stage B §7)

- **Breaking — session ids are UUIDv7, minted here.** `new_session_id()` / `newSessionId()` /
  `ids.NewSessionID()` / `SeamIds.newSessionId()` mint a CSPRNG UUIDv7 (RFC 9562). The session-id
  validators refuse every other form (v4, opaque tokens, uppercase), and the Python and TS clients run
  that check in `open_session` / `run_decision` **before any RPC**, so a refused id spends no nonce.
  Runtime 0.162.0 still accepts v4 and token ids; it becomes v7-only at Stage B F3, so mint with
  `new_session_id()` now. `session_id_unix_ms` reads the embedded timestamp.
- **Breaking — `ABORTED` is `AbortedError`** (Python, TS), a `SeamRpcError` that is not retryable. Code
  that caught `InternalError` for it must catch `AbortedError`. Go / Java / Kotlin classify by status
  code and `ErrorInfo`, so no new type there.
- **Decision id v2.** `parse_decision_id` / `parseDecisionId` accept v1 `dec:{tenant}:{session}` and v2
  `dec:{tenant}:{flow_id}:{l|s<version>}:{uuidv7}`, returning `DecisionId` or `DecisionIdV2`. The v1 form
  keeps the legacy session rule (v4, v7 or token) so pre-Stage-B records stay addressable. The runtime
  writes v1 until F3.
- **Reserved flow ids.** `validate_flow_id` checks `^[A-Za-z0-9_-]{1,128}$` and refuses a leading `_`
  (`_default`, `_control` are the runtime's); `is_reserved_flow_id` names them.
- **The chain locator.** `locator_of(step | event)` returns the seal-ack `ChainLocator` (chain,
  `flow_seq`), and `step_position(step)` the server-assigned `step_no` / `last_step_held`. Both read
  absent or 0 until F3 / F6.
- **Refusal classifiers, all five languages.** Keyed on `ErrorInfo.reason` in `seam.zer07labs.com`,
  never the status alone: `gate_refusal`, `gate_retry` (`GATE_ANSWER_EXPIRED` → re-seal with a fresh
  answer, `GATE_ANSWER_LOST` → re-ask as a new attempt), `is_gate_outage` (only `GATE_UNAVAILABLE`;
  EXPIRED and LOST are never the outage path), `step_gap` (`last_step_held`, a canonical decimal u32
  only) and `is_refused_challenge` (`UNAUTHENTICATED`; the runtime text is a hint).
- **Retry arms, opt-in (Python, TS).** `StepJournal` records this participant's steps with the
  `step_no` each reply reported, and clears on a sealed reply. `stage_b_retry_classifier(gate=…)` plus
  `with_session_retry(…, journal=, arm_budget=1, on_retry=)` re-send from `last_step_held` on
  `STEP_GAP`, refresh the challenge once on a refused nonce, and (with `gate=True`) re-seal or start a
  new attempt, the two Gate arms sharing one budget. `run_decision` is not wrapped. A re-order refusal
  is not modelled: the runtime has only `STEP_GAP`.
- **Regenerated stubs** from the BSR, byte-identical to `seamd-v0.162.0`; **seam-verify 0.13.0**
  recognises `epoch_commit` (retention E5w). Record format v7 in the verifier follows in a second PR.

## 0.159.0 — 2026-11-30

## 0.158.0 — 2026-11-30

## 0.157.0 — 2026-11-30

## 0.156.0 — 2026-11-30

## 0.155.0 — 2026-11-29

## 0.154.0 — 2026-11-29

## 0.153.0 — 2026-11-29

### `GetAuthorizeRecord` in all five languages (runtime 0.153.0, R5b, seam-runtime#2174)

- **Python / TypeScript.** `get_authorize_record(authorize_id, *, credential=)` (sync and async) and
  `getAuthorizeRecord(authorizeId, { credential })` read one Authorize record back by the `authorize_id` its
  recording call returned. They return the generated `AuthorizeRecordView` whole, with `proof` always
  `PROOF_NONE`. The calls are credentialed reads: they take the same in-band credential and the same
  refresh-once-on-`UNAUTHENTICATED` rule as `get_escalation`.
- **Typed results.** Every `NOT_FOUND` is `AuthorizeRecordNotFoundError` (a `NotFoundError`), selected on
  the status code and never the message. Every `UNAVAILABLE` is `AuthorizeRecordUnavailableError` (an
  `UnavailableError`). `is_retryable` / `isRetryable` now count it, bounded by the retry helpers' attempt
  and time caps. It may be permanent: a key can stay revoked. A crypto-shredded tenant's records read as not-found. A refresh `Admit`'s own
  `CHALLENGE_REFUSED` keeps its class. `KEY_ACCESS_DENIED_REASON` is exported, and stays non-retryable on
  every other call.
- **Go / Java / Kotlin.** These have no RPC client: call the generated `GetAuthorizeRecord` stub and
  classify with `routing.IsAuthorizeRecordNotFound` / `IsAuthorizeRecordUnavailable` and
  `TenantRouting.isAuthorizeRecordNotFound` / `isAuthorizeRecordUnavailable`. The status code is read,
  never the text. `KeyAccessDeniedReason` / `KEY_ACCESS_DENIED_REASON` are exported.
- **Advert.** `WIRE_FEATURE_AUTHORIZE_RECORDS = "feature_flag.authorize_records"`, read from
  `server_wire_features()` / `serverWireFeatures()`.
- Stubs regenerated from the BSR (`seam.api.v1` at seam-runtime 4ee4d273a). `contract/rpc-manifest.txt` and
  `contract/field-manifest.txt` gain the verb, `AuthorizeRecordRef`, `AuthorizeRecordView` and `Proof`.
  `seam-verify` is unaffected, because R5b changes no event and no sealed byte.
- **Minimum runtime 0.153.0** for this call. See `COMPATIBILITY.md`.

## 0.145.0 — 2026-11-28

### `seam.event.v1` `AuthorizeEvaluated` outcome (12) and record_stored (13); seam-verify 0.12.0 (runtime R5, seam-runtime#2166)

- **What changed.** `verify/` decodes both R5 fields on both transports and carries them in the dedup identity. Two
  rows that differ only in either field are two events, and an unset row keeps its pre-R5 identity.
  - The payload is advisory and unsealed, so nothing is verified.
  - The Python and TS event stubs carry the fields, regenerated from the BSR. No hand-written client decodes them.
- **Pinned by** the runtime's own `fixtures/seam-event.v1/authorize_evaluated.{json,pb}` @ `363d45fbd`, copied byte
  for byte into `verify/tests/goldens/` and pinned by its `corpus-index.json` sha256. Both transports reach one
  identity.
- `verify/docs/seam-event.v1.md` and `verify/proto/seam/event/v1/seam_event.proto` are re-vendored @ `363d45fbd`.
  `contract/event-field-manifest.txt` gains the two lines.
- CI: `integration` is back on `seamd:main`, which R5 built. `SEAM_RUNTIME_BUILD_REF` is cleared and the timeout is
  20 again.

### Breaking (wire) — `Authorize` `call_sig` v4 replaces v3, no v3 path (runtime R5a, seam-runtime#2076)

- **What changed.** Every `Authorize` call is now signed with `call_sig` v4 (`seam-authorize-call-v4`), in all
  five languages, mirroring the runtime reference builder `seam_api::call_sig::call_sig_payload_v4`
  (runtime `docs/specs/authorize.v1.md`, "`call_sig` v4"). v4 is the v3 body without the retired `subject`
  slot, plus two frames binding `AuthorizeRequest.decision`: the outcome, and the raw SHA-256 of the data.
  The decision's presence selects the framing, never an empty outcome. The v3 builders are gone:
  `call_sig_v3` / `callSigV3` / `CallSigV3` and their payload builders and field types. In their place:
  `call_sig_v4`, `call_sig_v4_payload`, `CallSigDecision` (Python); `callSigV4`, `callSigV4Payload`,
  `CallSigV4Fields`, `CallSigDecision` (TypeScript); `CallSigV4`, `CallSigV4Payload`, `CallSigV4Fields`,
  `CallSigDecision` (Go); `SeamCrypto.callSigV4`, `callSigV4Payload`, `CallSigV4Fields`, `CallSigDecision`
  (Java, Kotlin).
- **Pinned by** `conformance/call_sig_v4_payload_vector.json`, copied byte for byte from runtime `97f38c09`
  (`crates/seam-api/tests/fixtures/call_sig_v4_payload_vector.json`). All 15 cases pass in every language.
  `conformance/call_sig_v3_payload_vector.json` is deleted.
- **`decision` on `authorize()`.** Python takes `authorize(..., decision=CallSigDecision(outcome, data))`
  (sync and aio, and `build_authorize_request`). TypeScript takes `authorize(..., { decision: { outcome, data } })`.
  - Both validate client-side against the proto's limits: outcome 1–64 of `[a-z0-9_.-]`, data at most
    65536 bytes. An empty outcome is refused, never read as "no decision".
  - TypeScript snapshots `data` before signing. Python requires immutable `bytes`.
  - Regenerated from the BSR at runtime R5a. The three new fields are in `contract/field-manifest.txt`:
    `AuthorizeRequest.decision`, `AuthorizeDecision.outcome`, `AuthorizeDecision.data`.
- **Version lock, both ways.** A runtime that accepts only v3 refuses every `authorize()` from this SDK with
  the uniform `call_sig_verify` 401. Every runtime up to R5's coordinated cutover accepts only v3, including
  0.143.0. R5 refuses v3 signers the same way. `contract/wire-framing.json` `supported` is now **4**, so
  `release-on-runtime.yml` refuses to tag this SDK on any dispatch that still carries framing 3.
  - This SDK publishes off R5's own release dispatch, which carries framing 4.
  - That supersedes the cross-repo plan's "publish the v4 SDK first" (waves leader decision, 2026-11-28).
  - See `COMPATIBILITY.md` §1.

## 0.143.0 — 2026-11-28

## 0.142.0 — 2026-11-28

### Added — `seam-verify` 0.11.0 recomputes `authorize_record_erased` (Authorize R2, seam-runtime#2076)

- The (b′) erasure domain `seam.audit.erasure.v1` gains `authorize_record_erased` (`Internal`), the chained
  delete-by-id of an Authorize record. A rewritten subject or reason, or a relabelled envelope, is
  `ENTRY REWRITE`. Mirrors runtime `crates/seam-verify/src/entry.rs`; pinned by a re-captured runtime vector
  (`verify/tests/goldens/entry_domains.r2.jsonl`, from `entry_recompute.rs` `stream()` @ `1e1683a52`).
- **Floor for streams that carry an Authorize record erasure:** 0.10.x reads the entry as uncovered and,
  under `--issuer`, refuses the stream.
- `verify/docs/seam-event.v1.md` is re-vendored after seam-runtime#2151 (retention E7 P1). That spec reserves
  the epoch-archive actions `archive_reverified` and `epoch_downloaded` (frozen labels, ids and digest, no
  producer yet), so the verifier leaves both uncovered, as the runtime's does. Nothing in `seam.api.v1`,
  `seam.event.v1` or any client changed.

## 0.135.0 — 2026-11-27

## 0.134.0 — 2026-11-27

### Breaking (security) — the evidence-grade TCT check binds the `jti` to the chained record (seam-sdk#461, seam-runtime#2122 P4)

- **What it closes.** The S-4 evidence-grade check bound only the TCT's `iat` to the chained seal second. A
  genuine seal for one record, served for another, or with its seal time shifted inside its second, still
  verified. Every evidence-grade verifier now also requires `jti == tct_jti(decision_id, sealed_at_ms)`:
  `derived_uuid("seam-tct-jti-v1", be32(len decision_id) || decision_id || be64(sealed_at_ms))`, where
  `decision_id` is the **chained** record id (never `Commitment.id`). It is an exact string match against the
  lowercase hyphenated form the runtime mints, so it fails closed on any other spelling.
- **`seam-verify` 0.10.0**: `bundle` step 4 refuses `the TCT seals a different record`. In the library,
  `commitment::verify_tct_sealed_at` and `verify_commitment_tct_sealed_at` take the `decision_id`, and
  `commitment::tct_jti` is new.
- **Python**: `verify_tct(..., sealed_at_ms=, decision_id=)`. The two travel together, and either one alone
  verifies `False`. `tct_jti` and `TCT_JTI_TAG` are exported. `verify_decision(..., sealed_at_ms=)` passes its
  own `decision_id`, so its signature is unchanged.
- **TypeScript**: `verifyTct(..., { sealedAtMs, decisionId })`, with the same pairing rule. `tctJti` is
  exported, and `verifyDecision` passes its own `decisionId`.
- **Go**: `VerifyTCTSealedAt(issuer, jws, c, nowS, decisionID, sealedAtMs)` (a signature change).
  `TCTJTI` and `TCTJTITag` are new.
- **Java / Kotlin**: `verifyTctSealedAt(..., decisionId, sealedAtMs)`, including the Java selection
  overload (a signature change). `tctJti` and `TCT_JTI_TAG` are new.
- **Conformance**: `conformance/tct_sealed_at_vector.json` carries a per-case `decision_id`, the token's
  `jti`, and the runtime's `jti` known answer. New cases are `replayed_onto_another_record`,
  `commitment_id_is_not_the_record_id` and `empty_decision_id`. `last_ms_of_the_second` is now refused.
- Plain `verify_tct` / `VerifyTCT` / `verifyTct` without a seal time is unchanged: it proves who sealed, not
  which record (RFC-AITP-0005 §2.2).
- `verify/docs/evidence-bundle.v1.md` is re-vendored @ `1603764cb` (seam-runtime#2122, on runtime main).

## 0.133.0 — 2026-11-27

## 0.132.0 — 2026-11-27

### Breaking — `POLICY_DENIED` retired; `REFUSAL_UNRECORDED` in every client (Authorize D3, seam-runtime#2118)

Ships in the runtime's D3 coordinated cutover (Codex A01): runtime, SDK, adapters and connectors move together,
and each target's history is reset. There is no compatibility path for the old advisory row.

- **`REFUSAL_UNRECORDED`, new in all five languages.** The runtime reached a commit-time refusal (a policy or
  scope denial) but could not write its chained audit entry, so it answers `FAILED_PRECONDITION` + `RetryInfo`
  (1s) with `ErrorInfo` reason `REFUSAL_UNRECORDED` (HTTP 409 + `Retry-After`) instead of the refusal. It is
  **never an allow**: no fail policy may run the action on it. Select on the reason, never the message.
  - Python: `REFUSAL_UNRECORDED_REASON`, `is_refusal_unrecorded`. TS: `REFUSAL_UNRECORDED_REASON`,
    `isRefusalUnrecorded`. Go: `routing.RefusalUnrecordedReason`, `routing.IsRefusalUnrecorded`. Java/Kotlin:
    `TenantRouting.REFUSAL_UNRECORDED_REASON`, `TenantRouting.isRefusalUnrecorded`.
  - It is `is_retryable` / `isRetryable`, so `with_session_retry` / `withSessionRetry` retries it after its
    `RetryInfo` delay. It is not a session-lease refusal (`is_session_unavailable` stays false).
  - The request proof of a replay-guarded write was burned at admission, so the Python and TS clients drop
    that ticket exactly as for `TENANT_MOVING`, and the retry re-admits and signs fresh bytes instead of
    meeting `request_replayed` (DECISIONS 2026-11-27). The ticket drop now keys on `is_retryable`.
  - A pre-D3 SDK reads it as a plain `FailedPreconditionError`: fail closed, just not retried.
- **`POLICY_DENIED` (`seam.event.v1` tag 24) removed.** The runtime reserves the tag; a commit-time policy
  refusal is one chained `AUDIT_ENTRY` with action `commit.policy_deny` (verified since `seam-verify` 0.8.0).
  `KNOWN_KINDS` drops it in Python and TS (9 kinds). `contract/event-field-manifest.txt` drops `PolicyDenied/*`
  and `SeamEvent/policy_denied`.
- **`seam-verify` 0.9.0.** `POLICY_DENIED` leaves `ADVISORY_KINDS` and `MODELLED_KINDS`, and the tag-24
  payload is no longer decoded. A stream still carrying the old advisory row is pre-cutover history: it is refused
  (`UNCHAINED EVENT`, integrity mode and `--issuer` alike), as the runtime verifier refuses it, rather than skipped. `verify/docs/seam-event.v1.md`
  and `verify/proto/seam/event/v1/seam_event.proto` are re-vendored from seam-runtime#2118 @ `5a204622c`.

### Added — `SEAL_REASON_EXPIRE_MAX_AGE` (retention E2a, seam-runtime#2112)

- `seal_attestation_of` / `sealAttestationOf` name the new seal reason `"EXPIRE_MAX_AGE"`: the session reached
  its maximum total age (8 days of database time from open, or the tenant's lower `max_session_age`). Before
  this, it read `"UNRECOGNIZED"`. `contract/field-manifest.txt` gains the enum value.

## 0.129.0 — 2026-11-26

## 0.128.0 — 2026-11-26

### Added — `seam-verify` 0.8.0 recomputes `commit.policy_deny` (Authorize D2, seam-runtime#2105, 0.128.0)

- The (b′) denial domain `seam.audit.denial.v1` gains `commit.policy_deny` (`Confidential`), the chained
  commit-time policy refusal runtime D3 will emit in place of `POLICY_DENIED`. Its reason is
  `policy '{policy_version}' (mode '{mode}') refused: {reason}`, with the STAGED policy version; a rewritten
  version or mode is `ENTRY REWRITE`, a stripped checksum is `UNCHAINED EVENT`. Mirrors runtime
  `crates/seam-verify/src/entry.rs` @ `08503f90e`; pinned by a re-captured runtime vector
  (`verify/tests/goldens/entry_domains.d2.jsonl`, from `entry_recompute.rs` `stream()` @ `08503f90e`).
- **Release gate for runtime D3:** a verifier without this row reads the entry as uncovered and, under
  `--issuer`, refuses the stream. Use `seam-verify` 0.8.0 or later before runtime D3 deploys.
- 0.8.0 is a minor because it also publishes the breaking verifier changes on main since 0.7.1: the
  unchained-event refusal with `--strict` removed (#438), the unstamped-event refusal (#441), the S-4
  seal-key TCT rule (#445) and S-3 Merkle batch links (#448).
- `verify/docs/seam-event.v1.md` and `verify/docs/evidence-bundle.v1.md` are re-vendored @ `08503f90e`.
  Nothing in `seam.api.v1` or any client changed.

## 0.126.0 — 2026-11-26

## 0.125.0 — 2026-11-26

## 0.124.0 — 2026-11-25

### Changed (deep-cleanup S-3 — BREAKING, lockstep with seam-runtime #2039, the 0.124.0 train)

Lands with seam-runtime #2039 (0.124.0 train); stacked on #445.

- **`seam-verify` walks S-3 Merkle batch links.** The runtime now seals one audit entry per batch per chain:
  `leaf = SHA-256(0x00 ‖ "seam.audit.leaf.v1" ‖ digest)`, RFC 9162 nodes, entry digest
  `SHA-256("seam.audit.batch.v1" ‖ root ‖ u64be(leaf_count))`, `checksum = SHA-256(prev ‖ entry)`. Each member
  carries `SeamEvent` tags 31 `leaf_index`, 32 `leaf_count` and 33 `inclusion_path`. Members of one batch are
  consecutive and share `prev_checksum` and `checksum`, and the verifier folds every member's path. Refusals:
  `BAD INCLUSION PROOF`, `BATCH MEMBER MISMATCH`, `BATCH MEMBER MISSING` and `INCOMPLETE BATCH`.
- **History boundary, no wipe.** The wire shape selects the rule: `leaf_count` 0 is the pre-S-3 link over the
  event's own digest, anything else a batch member. The switch is one-way per chain, so a pre-S-3 link after
  the chain's first batch is `PRE_S3_ABOVE_BOUNDARY`. Each side is strict, and a walk from genesis needs no
  boundary input.
- **`CHAIN_MANIFEST` v3** (`manifest_version` 3, tag 12): signs `seam.audit.chain-manifest.v3` with each
  chain's `batch_boundary` (entry tag 7) and the tenant chain's `tenant_batch_boundary` (tag 13). A boundary
  the walk disagrees with is `MANIFEST_BOUNDARY_MISMATCH`, and a boundary not below its length is
  `boundary_not_below_len`. v2 stays verify-only: a v2 after a v3 is `MANIFEST_DOWNGRADE`, and boundary fields
  off v3 are `MANIFEST_VERSION`.
- **`seam-evidence-bundle.v2`** (the v1 format tag is refused). `inclusion` carries the link's own
  `record_digest`, `leaf_index`, `leaf_count` and `inclusion_path`, plus `chain_index` and `batch_boundary`.
  Every window link of the decision's chain must sit on its side of the boundary. The shipped fixtures'
  manifests moved to v2; their chains are pre-S-3.
- The runtime's re-blessed chain vectors (`conformance/chain/chain_link_vectors.json`,
  `chain_manifest_vectors.json`, `conformance/flow_ref_unsealed_vectors.json`) and the five verifier goldens
  are copied byte for byte from #2039 @ `64ec782c4` (unchanged at `eba2f32f8`). Both vendored specs are re-pinned to `eba2f32f8`.
- `contract/event-field-manifest.txt` lists the six new event fields (176).
- Two batches on one chain verify only when each batch's members are contiguous (one open batch per chain);
  an interleaved window is `BATCH MEMBER MISMATCH`. Pinned by a walk test mirroring the runtime's; #2039's
  group commit now emits each batch contiguously (Fable 0.124.0 gate, item 1).
- The Python, TS, Go, Java and Kotlin clients verify no chain links, so they are unchanged.

## 0.123.0 — 2026-11-25

### Changed (deep-cleanup S-4 — BREAKING, lockstep with seam-runtime #2031, the 0.123.0 train)

- **Every TCT verifier now verifies the S-4 seal-key shape and only that shape:** Python `verify_tct`, TS
  `verifyTct`, Go `VerifyTCT`, Java/Kotlin `SeamCrypto`, and `seam-verify` (`verify_tct`,
  `verify_commitment_tct`, `seam-verify bundle`). The pinned issuer no longer signs the TCT. It signs a
  certificate over a short-lived seal key, carried in `ext["com.zer07labs.seam.seal-key-cert"]` as exactly
  `{cert, sig}`, both strict base64url. A verifier:
  1. parses `cert` as `framed("seam.seal-key-cert.v1") ‖ framed(seal_pk[32]) ‖ le64 not_before_ms ‖
     le64 not_after_ms ‖ framed(issuer_aid)`. It refuses trailing bytes, an issuer AID over 62 bytes or not
     UTF-8, an inverted window, a `not_after_ms` beyond `i64::MAX`, and a window wider than 3 630 000 ms;
  2. requires the certificate to name exactly the pinned issuer AID, and checks the issuer's Ed25519
     signature over `sha256(cert)` under `verify_strict` rules (small-order key and R refused);
  3. verifies the TCT as a self-attestation by the seal key: `iss == sub == aud` = `aid:pubkey:<seal key>`,
     `cnf.jkt` is the seal key's thumbprint, and the verified `ext` carries the same certificate member;
  4. requires `not_before_ms ≤ iat·1000 ≤ not_after_ms`, with no grace (`iat` must be an integer).

  The digest checks are unchanged. A TCT's `ext` is now exactly the statement plus the certificate member.
  **An issuer-signed TCT (every TCT before runtime 0.123.0) is refused. An SDK below this release rejects
  every 0.123.0 seal** (COMPATIBILITY.md §1).
- `seam-verify bundle` adds the evidence-grade check (evidence-bundle.v1 step 4): the TCT's `iat` must equal
  `floor(sealed_at / 1000)` of the chained `DECISION_SEALED`, so a token backdated with a leaked seal key is
  refused. New `seam_verify::commitment::{verify_tct_sealed_at, verify_seal_key_cert, parse_seal_key_cert,
  SealKeyCert}`.
- Conformance vectors are byte-identical with seam-runtime #2031 @ `a61adee4`:
  `commitment_digest_v5_signed_vector.json`, `commitment_digest_v6_signed_vector.json`,
  `commitment_digest_v6_voter_vector.json` and `vectors.json` are re-signed through the seal key. The new
  `seal_key_cert_vector.json` is read by every language. `tct_exp_extended.json` is re-minted in the seal-key
  shape by `scripts/emit_tct_exp_vectors.py`.
- `verify/fixtures/evidence-bundle/{full,minimal,allocated,other-issuer}`: each `commitment.json` TCT is
  re-minted under the runtime's seeded test seal key, and its manifest entry is re-hashed. No other byte moved.
  The provenance and the regeneration test are in `verify/tests/bundle_seal_key.rs`. A fresh runtime export
  carries a v6 statement, which `seam-verify bundle` does not read yet.
- **The evidence-grade `iat` binding is in all six verifiers** (0.123.0 gate item 4): `sealed_at_ms <= i64::MAX`
  and `iat == floor(sealed_at_ms / 1000)`, the runtime's `verify_commitment_sealed_at`. `sealed_at_ms` must be
  the `sealed_at` of the record's **chained** `DECISION_SEALED` link (record-digest bound), never a value from
  the token and never the served `DecisionRecordView.sealed_at`; without it a verifier proves a certified seal
  key signed the statement, not when. New, additive:
  - Python: `verify_tct(..., sealed_at_ms=)` and `SeamClient`/`AsyncSeamClient.verify_decision(..., sealed_at_ms=)`;
  - TS: `verifyTct(..., { sealedAtMs })` and `SeamClient.verifyDecision(id, issuer, { sealedAtMs })` (`bigint`,
    or a safe-integer `number`);
  - Go: `crypto.VerifyTCTSealedAt(issuerAID, tctJWS, c, nowS, sealedAtMs uint64)`;
  - Java: `SeamCrypto.verifyTctSealedAt(issuerAid, tctJws, c, nowS, sealedAtMs)` (+ the `SelectionBlock`
    overload); Kotlin: `SeamCrypto.verifyTctSealedAt(issuerAid, tctJws, commitment, nowS, sealedAtMs)`. A
    negative `long` (a `uint64` beyond i64) is refused;
  - Rust: `verify_commitment_tct_sealed_at` (v5 or v6). `verify_tct_sealed_at` now refuses a `sealed_at_ms`
    beyond `i64::MAX` before dividing, as the runtime does (it accepted the values up to the next whole second).

  Pinned by the new `conformance/tct_sealed_at_vector.json` (exact second boundary, floor at +999 ms, `iat`
  ±1 s at and inside the boundary, the epoch, beyond i64), emitted by `scripts/emit_tct_sealed_at_vector.py`
  over the runtime's byte-identical `commitment_digest_v6_signed_vector.json` (the runtime ships no
  dedicated sealed_at vector).
- The live erasure tests (Python `test_admin.py`, TS `admin.test.ts`) expect the certificate's `subject` to be
  the tenant-keyed commitment `hmac-sha256:<8-hex kid>:<64-hex>`, never the raw subject (runtime 0.122.0, SEC2-1).

### Changed (deep-cleanup S10-O1 — breaking, lockstep with seam-runtime's internal `seam-verify`)

- `seam-verify` (the public verifier) refuses a chain that holds an event without a valid `stream_id`, or whose
  `event_id` is not prefixed `{stream_id}/`. Every seam-event.v1 event the runtime writes is stamped (since
  0.57.0 on the wire; the `SEAM_STREAM_ID_CUTOFF_SEQ` window is retired), so a bare or mixed window is no longer
  verified as a pre-stream one. Test fixtures now carry stream `dev`.

### Removed (deep-cleanup DC-3 train A, runtime OR-7 — breaking, version-locked to the runtime)

- `ENROLMENT_KIND_CHANGESET_WORKER` (TS and Python) and its member of `ENROLMENT_KINDS` / the TS `EnrolmentKind`
  union. Changeset was parked (2026-11-12) and never produced; the runtime drops the `changeset_worker` enrolment
  kind in the same train. `enrollTenant` / `enroll_tenant` now refuse `kind: "changeset_worker"` before any RPC,
  like any other value outside the closed set (`agent`, `outcome_reporter`, `voter`).

## 0.121.0 — 2026-11-24

### Removed (deep-cleanup 3.3 step 4, train 0.121.0 lockstep — breaking on the event wire, version-locked to the runtime)

- The regenerated `seam.event.v1` stubs drop `AuthorizeEvaluated.subject_digest` (field 10): runtime 0.121.0
  reserves it (seam-runtime#1959). `subject_digests` (field 11) is the one subject carrier; it always held the
  same commitment as element 0. A consumer reading tag 10 must read `subject_digests` instead.
- `seam-verify` mirrors the runtime: tag 10 is gone from its hand-written payload structs, and a stray tag 10
  (or a JSON `subject_digest` key) on an older row parses and reaches neither the canonical bytes nor the dedup
  identity. `verify/proto` and `verify/docs/seam-event.v1.md` are re-vendored from the train.
- Built against BSR label `pr-1959` (`contract/bsr-label`) until the runtime merges; the label flips back to
  `main` with the 0.121.0 release.

## 0.120.0 — 2026-11-24

## 0.119.0 — 2026-11-24

### Removed (deep-cleanup 3.3, train 0.120.0 lockstep — breaking on the wire, version-locked to the runtime)

- The regenerated stubs drop `AuthorizeRequest.subject` (field 8, S3-O4), `OpenSessionRequest.budget`
  (field 3) and `AdminResumeRequest.budget` (field 5, S3-O3/S3-U4): runtime 0.120.0 reserves all three.
  The hand-written clients already never sent them (subjects ride in `subjects`; budgets in
  `limits` / `raise`), so no client signature changes. A caller that built a raw `AuthorizeRequest`
  or `OpenSessionRequest` with those fields must drop them.
- `call_sig` v3 is unchanged: the reserved subject slot stays in the preimage, signed as `""`.
  `conformance/call_sig_v3_payload_vector.json` is re-copied from the runtime: the four cases that
  carried a non-empty `subject` are re-cut with it empty; the other three are byte-identical.
- Built against BSR label `pr-1956` (`contract/bsr-label`, seam-runtime#1956) until the runtime merges;
  the label flips back to `main` with the 0.120.0 release.

## 0.118.0 — 2026-11-24

### Fixed — `seam-verify` 0.7.1 verifies pre-D-163 `CHAIN_MANIFEST`s (Flows W6, seam-runtime#1921)

- `seam-verify` 0.7.0 recomputed every manifest under the domain v2 preimage. A manifest sealed by runtime
  0.115-0.116 (`seam.audit.chain-manifest.v1`, no `tenant_len`/`tenant_head`) therefore failed the walk as
  `ENTRY REWRITE`, and its signature failed `manifest::verify_signature`. Live prd and partner streams hold
  such manifests.
- 0.7.1 applies the runtime's dispatch rule (`crates/seam-verify/src/chains.rs` @ `253f4995`). A manifest
  with `tenant_len` 0 and an empty `tenant_head` is v1 (`manifest::is_v1`). It is recomputed and verified
  under the v1 preimage and gets no tenant-head check. A v1 manifest after a v2 one on the same
  `(stream_id, tenant)` chain is refused as `MANIFEST_DOWNGRADE`. As in the runtime, a manifest that signs another tenant than its envelope's is `ENTRY REWRITE` (for v1, its only tenant binding).
- Pinned by the runtime's real v1 event (`conformance/chain/chain_manifest_v1_event.json`, byte for byte
  from seam-runtime @ `253f4995`) and a mixed v1→v2 stream (`verify/tests/chain_manifest_v1.rs`).
- The vendored `seam-event.v1.md` is re-pinned to `253f4995`: `LEARNING_*` events carry `flow_ref` when the
  decision's session had one. The stale copy is what refused the 0.118.0 release dispatch (#427).
- `seam.api.v1` at 0.118.0 changed comments only. The regenerated stubs change no client.

### Removed (deep-cleanup 3.3, train 1 consumers — breaking, version-locked to the runtime)

- `open_session` / `openSession` and `SeamAdminClient.resume_session` / `resumeSession` no longer take
  the legacy `budget` message count (S3-O3). Use `limits=BudgetLimits(messages=n)` /
  `raise_=BudgetLimits(messages=n)` (TS `limits: { messages: n }` / `raise`). Absent, the server
  default (32) applies, as before.
- `authorize` no longer takes the singular `subject` (S3-O4). Pass `subjects=[s]`. The SDK never sends
  `AuthorizeRequest.subject` (field 8) and signs its `call_sig` v3 preimage slot as the constant empty
  string, so the v3 framing is unchanged and the runtime can reserve the field.
- The dead `call_sig` v2 helpers (`call_sig`, `call_sig_payload`, `CALL_SIG_CONTEXT`; TS `callSig`,
  `callSigPayload`, `CALL_SIG_CONTEXT`) and `conformance/call_sig_payload_vector.json` are deleted
  (S3-O2). Every sender already signed v3.

## 0.117.1 — 2026-11-24

## 0.117.0 — 2026-11-24

### Added — `seam-verify` 0.7.0 verifies `CHAIN_MANIFEST` domain v2 (Flows W5, D-163, seam-runtime#1910)

- **Pairs with runtime 0.117.0.** Its manifests sign `tenant_len`/`tenant_head` (`ChainManifest` fields 10/11)
  under `seam.audit.chain-manifest.v2`. A domain v1 manifest does not verify, and the spec records that none
  survive the W4R reset.
- The integrity walk now models tag 30 on both transports and in the dedup identity. It checks each
  manifest's structure, recomputes its entry digest, and checks its signed tenant head
  (`MANIFEST_TENANT_HEAD_MISMATCH`) and the heads it lists (V7, `MANIFEST_HEAD_MISMATCH` / `CHAIN_MISSING`;
  skipped under `--chain`). `CHAIN_MANIFEST` is no longer disclosed as unverified content.
- New: `seam_verify::manifest` (`signed_preimage`, `signed_digest`, `entry_digest`, `check_structure`,
  `verify_signature`) and `verify::chain_selected`. `ChainReport` gains `manifests`.
- Pinned by `conformance/chain/chain_manifest_vectors.json`, byte for byte from the runtime. The vendored
  `seam_event.proto` and `seam-event.v1.md` are re-pinned to `a196a6c1`.
- The generated `seam.event.v1` stubs carry the two new fields. The hand-written clients do not read them.

## 0.116.0 — 2026-11-23

## 0.115.1 — 2026-11-23

### Fixed — a governed v6 record served by `GetCommitmentProof` now verifies (#420, all six ports)

- `verify_decision` / `verifyTct` returned `False` for every governed v6 commitment fetched from the
  runtime (found in CK1 on partner, runtime 0.115.0). `seam.api.v1.Commitment` carries no raw trailers.
  It carries `gate = 13` (the exact `0x05` body), `governing_doc_sha256 = 11` and `env = 14`, and the
  verifier read the missing trailers as `""`, so the served doc then disagreed with them.
- The served projection is lossless under v6 (the `0x06` body v2 is exactly `0x02 ‖ doc ‖ env slot`). So
  with no raw trailers, the verifier now rebuilds the trailer run from it and decodes that run under every
  v6 rule. Field 10 is still the verifier's own Gate digest over the body, a bare `gate_digest` beside it
  is never a source, and a served value that disagrees fails the TCT.
- New: Python `served_commitment_trailers`, TS `servedCommitmentTrailers`, Go `ServedCommitmentTrailers`,
  Java/Kotlin `SeamCrypto.servedCommitmentTrailers`, Rust `commitment::served_commitment_trailers`.
  `commitment_view` / `commitmentView` now carry `gate_body` and `env`. The Go/Java/Kotlin `Commitment`
  gains `GateBody`/`gateBody` and `Env`/`env`. The Java record keeps its 13-argument constructor as an
  overload, and Kotlin's new parameters default to `null`.
- v5 is unchanged, and refuses a served Gate block or env.

### Added — `seam-verify` 0.6.0: chain_bundle v2 released, and one chain alone (#421, Flows W5)

- 0.6.0 is the first published build that reads chain_bundle v2 (chain-key version, genesis v2). 0.5.0
  refuses a flow-env stream at seq 0 with `NON-GENESIS FIRST LINK`.
- `chain --chain <SELECTOR>` (`cell` | `tenant:<T>` | `flow:<T>:<FLOW>:live` |
  `flow:<T>:<FLOW>:sandbox:<N>`) verifies one keyed chain of a stream alone. Only under `--chain`, the
  JSON gains `selected_chain` and `skipped_other_chains`.
- Attestation v3 is still carried, not verified, so `--issuer` still refuses a window with a keyed chain.
- The vendored `seam-event.v1.md` is re-pinned to runtime main `ddbfa6ff`. The body is unchanged.

## 0.115.0 — 2026-11-23

## 0.114.0 — 2026-11-23

### Changed — `seam-verify` reads chain_bundle v2 (Flows W4 train 1, seam#264)

- **Breaking for a v1 keyed chain, and deliberately so.** The chain key gains a u32 `version` part framed
  last, and the genesis domain is `seam.audit.chain-genesis.v2`, so every `genesis(K)` moves. New key
  refusals `live_key_has_version` and `sandbox_version_missing`; a version on a cell or tenant key is
  `cell_key_not_empty` / `tenant_key_has_flow`. No producer emitted tag 29 before this train.
- Tag 29 `chain` gains `version` (field 5) and tag 28 `flow_ref` gains `version` (field 4), both REQUIRED
  in JSON. A sandbox `flow_ref` with version 0 is refused (`flow_ref_sandbox_version_missing`).
  `FLOW_REF_CONFLICT` compares the version on sandbox only. `--json` `"chains"` entries carry `version`.
- `conformance/chain/` re-pinned to the hub's chain_bundle v2 vectors, and
  `conformance/flow_ref_unsealed_vectors.json` added (case f). The vendored `seam-event.v1.md` tracks
  seam-runtime#1864. `CHAIN_MANIFEST` is a recorded content-coverage gap until W5.

## 0.113.1 — 2026-11-22

### Added — v6 voter-record vector (Flows W3, train step 2)

- **`conformance/commitment_digest_v6_voter_vector.json`**, copied byte for byte from seam-runtime
  0.113.0 (`crates/seam-trust-aitp/tests/fixtures/`), is now verified in all six ports (Python, TS, Go,
  Java, Kotlin, `verify/`). Unlike the plain v6 signed vector, its vote, ballot and objection entries carry
  real `seam-voter-pop-v1` records, so each port checks a v6 TCT **with** its entries and runs the
  commitment-level voter check against the vector's `decision`: both cases verify with 3 records, and each
  of the 8 negatives is refused by the TCT check or the voter check (rule names stay advisory). No reader
  changed; this pins behaviour the ports already had. The runtime's `sdk-digest-parity` adds the file pair
  in step 3.

## 0.113.0 — 2026-11-22

## 0.112.0 — 2026-11-22

### Added — Flows W2 readers (commitment digest v6, Gate block v1, flow attribution)

- **Commitment digest v6 and Gate block v1 readers in all six digest ports** (Python, TS, Go, Java,
  Kotlin, `verify/`), held to `conformance/commitment_digest_v6_vector.json`,
  `commitment_digest_v6_signed_vector.json` and `gate_block_vector.json` (every reader-side row; the
  writer-side `outage_classification` / `writer_refusals` sections are skipped by name). Each port gains a
  strict `0x05` Gate-body decoder and its gate digest, the `0x06` v1/v2 trailer decode (scheme-free, v5 and
  v6 rules), and statement selection from the raw `ext` JSON (exact member set; duplicate members refused
  at every depth after unescaping). The commitment TCT verifier now selects v5 or v6 from the statement
  and recomputes under that version only — never both, never a fallback. **v5 is byte-unchanged**, and the
  runtime still writes v5: v6 is verify-only until the runtime's writer wave.
- A commitment may carry its raw `trailers` (the `0x05`/`0x06` bytes). Under v6, fields 10-12 come from
  them only: absent trailers are a record with neither trailer, and a gate digest, doc digest or env given
  beside them must agree or the commitment is refused. `seam.api.v1` has no `Commitment.gate`/`env` yet,
  so the trailers are supplied as bytes until it does.
- **`flow_ref_of(event)`** (Python) / **`flowRefOf(event)`** (TS): the `seam.event.v1` tag 28 `FlowRef`,
  or none. Attributed and **unsealed** — no digest or signature covers it. Go, Java and Kotlin have no
  generated event stubs to take, so they wait for the generated-stubs item (CL A17).
- **`verify/`:** decodes tag 28 `flow_ref` (outside the event identity; copies differing only in it are a
  `FLOW_REF_CONFLICT` warning, exit 0, counted once) and tag 29 `chain` (a tagged chained event is walked
  on its chain key from `genesis(K)`; untagged events keep the per-tenant rule). `--json` gains `warnings`
  and `chains` arrays, present only when non-empty. `--issuer` and `bundle` refuse a window holding a keyed
  chain. Chain vectors are vendored byte-for-byte in `conformance/chain/`.
- **Runtime 0.112.0's ten `seam.api.v1` fields are carried** (`contract/field-manifest.txt`):
  `Commitment.gate` / `env`, `GateRecord.body`, `FlowAssertion`, `expected_flow` on `OpenSessionRequest` /
  `RunDecisionRequest`, and `flow_ref` on `DecisionRecordView`, `SessionStep` and `WhoAmIResponse`.
  `flow_ref_of` / `flowRefOf` now also take those three messages. The runtime writes none of them yet.

## 0.111.0 — 2026-11-21

## 0.110.0 — 2026-11-21

## 0.109.0 — 2026-11-21

## 0.108.0 — 2026-11-21

**Breaking, under whatever number the runtime computes.** This SDK cannot express its own semver (see above).

### Removed (BREAKING) — the data-plane `resume_session` tombstone (Flows W0, ahead of runtime X1)

- Python `SeamClient.resume_session` and `seam_sdk.aio.SeamClient.resume_session`, and TypeScript
  `SeamClient.resumeSession`, are removed. Each was a deprecated tombstone for the data-plane
  `SeamCoordination.ResumeSession`, which the runtime has answered with `PERMISSION_DENIED` ("call
  SeamAdmin.ResumeSession") since rt-D, so no call through them could succeed. The runtime removes that RPC
  and `ResumeRequest` next (X1); the SDK drops its wrappers first so X1 strands no hand-written client.
- **Migrate to the management plane:** `SeamAdminClient.resume_session(session_id, approver, …)` (Python) /
  `SeamAdminClient.resumeSession(sessionId, approver, …)` (TS), the R9 approver action, with an operator token
  carrying `session:resume`. It is unchanged. Go, Java and Kotlin had no hand-written data-plane wrapper.
- The generated stubs still carry `SeamCoordination.ResumeSession` and `ResumeRequest` until runtime X1 lands
  on the BSR; the contract manifests follow that, not this entry.

## 0.107.0 — 2026-11-21

### Added — `SessionStep.selection`, the live option-selection view (runtime 0.105.0, seam-runtime#1834, #399)

- `seam.api.v1` `SessionStep` gains `optional SelectionView selection = 8` (field 7 is `decided_value`), and the new
  `SelectionView { has_winner = 1, winner_proposal_id = 2 }`. The runtime sets it on every step of a selection session,
  from the open response on, and on no other session. Presence means "this is a selection session", never "the
  threshold is met"; `winner_proposal_id` is empty while `has_winner` is false.
- All five SDKs return the generated step unchanged, so read it with presence: Python `step.HasField("selection")`,
  TS `step.selection !== undefined`. Go, Java and Kotlin carry it in their generated stubs.
- The view is **not sealed** and is never verifier input. A verifier trusts only the winner it recomputes from the
  sealed `SelectionRecord`, which every port has done since 0.104.0.
- **No framing or vector change.** Runtime 0.105.0 begins writing the selection block, but its bytes are the ones
  0.90.0 specified. The selection digest, the `0x04` trailer, the winner rule and
  `conformance/selection_rule_v1_vectors.json` are byte-identical to the runtime fixtures, so SDK 0.104.0 already
  verifies a 0.105.0 selection decision.
- **There is no SDK 0.105.0 or 0.106.0.** Both runtime dispatches were refused before writing anything, because the
  contract gate found these three fields undeclared (#400, #401). Runtime 0.106.0 and 0.107.0 changed no `seam.api.v1` or
  `seam.event.v1` field, and 0.107.0 was released before this catch-up landed, so it ships here as 0.107.0.

## 0.104.0 — 2026-11-20

### Added — option-selection winner recompute in TS, Go, Java and Kotlin (#368)

- All four ports now run selection-rule.v1 §3 `decide` and §5 steps 6-9 `verifySelection` at parity with Python and
  `seam-verify`. A seal whose action is not the recomputed winner no longer verifies in any port. Each failure is
  reported by its spec name (`selection_malformed`, `selection_no_winner_sealed`, `selection_winner_mismatch`,
  `selection_action_mismatch`, `selection_vote_unverified`, `selection_content_link_mismatch`,
  `selection_principal_not_one_to_one`), with the same `reason` and `at` as Python.
- **Wired in:**
  - TS: `verifyTct`, which also covers `verifyDecision`.
  - Go: `VerifyTCT`.
  - Kotlin: `verifyTct`, when the new optional `Commitment.selection` is set.
  - Java: a new `verifyTct(…, SelectionBlock)` overload. `Commitment` is unchanged.
- **Fail closed:** in every port, a block with no explanation entries fails.
- **Unchanged:** a commitment with no block is "not a selection decision" and verifies as before.
- **Go:** also adds a strict `DecodeSelectionBody`.
- **Tests:** every port now passes all 30 `rule_cases` and all 13 `sealed_cases` of
  `conformance/selection_rule_v1_vectors.json`. COMPATIBILITY.md §5 no longer lists the gap.

## 0.103.0 — 2026-11-20

### Added — clearance on the decision reads (#384; ReplayDecision needs runtime 0.101.0+)

- An opt-in `x-seam-clearance` on `GetDecision`, `ReplayDecision` and `GetCommitmentProof`. The value is exactly one of
  `Public`, `Internal`, `Confidential`, `Financial`, `Pii`, `Phi` (case-sensitive). Anything else is refused before any
  RPC, because the runtime would silently read an unknown label as `Public`. Omitted, nothing is sent and the wire is
  byte-identical to before.
- Python `clearance=` on `get_decision` / `replay_decision` / `get_commitment_proof` / `verify_decision` (sync and
  `aio`), with `CLEARANCES` and `CLEARANCE_*`. TS `{ clearance }` on the same four verbs, with `CLEARANCES` and
  `CLEARANCE_*`. Go `clearance.NewContext(ctx, clearance.Financial)`. Java/Kotlin
  `stub.withInterceptors(Clearance.FINANCIAL.interceptor())`.
- The runtime honours the header only on a plane in `allow` subject-header posture. A `deny` or peer-cert plane strips
  it, so the read there is at `Public`. It is not part of the #508 call signature. See COMPATIBILITY.md.
- Closes the #273 Q2 deferral ("record reads send no `x-seam-clearance`").

## 0.102.0 — 2026-11-20

### Added — `SeamAdminClient.cancel_session` / `cancelSession`, the gRPC tenant stop (runtime 0.102.0, RT3/#1771)

- `SeamAdmin.CancelSession(AdminCancelRequest) → AdminCancelResponse`, the gRPC twin of the HTTP admin cancel. An
  operator with the `session:cancel` scope cancels a live session. The runtime seals a `Cancelled` record after one
  chained `session_cancelled` audit entry.
- Python `cancel_session(session_id, reason, *, tenant="", namespace="")`, TS
  `cancelSession(sessionId, reason, { tenant, namespace })`. Both make one call and never retry, because the verb is
  destructive and burns its `jti`. `already_terminal` / `alreadyTerminal` is true when nothing was cancelled.
- This is not the data-plane `SeamClient.cancel_session`, which is a participant cancelling its own session.

### Changed — `verify/docs/seam-event.v1.md` re-pinned to runtime 94d2335 (v0.100.0, #1779)

- The `subject_commitment_tombstoned` anchor is now a keyed tag under the tenant's erasure key, and an unavailable erasure key refuses the seal. Spec text only: the verifier digests the entry whatever its anchor holds.

## 0.99.1 — 2026-11-20

## 0.99.0 — 2026-11-20

### Added — `SessionStep.decided_value`, the sealing step's decided value (runtime 0.98.0, seam-runtime#1785)

- `seam.api.v1` `SessionStep` gains `optional string decided_value = 7`. It is set only on the commit step that
  freshly sealed this call's own commitment: the commitment's action as sealed, after ingress redaction. Every other
  step withholds it. A caller that sealed no longer needs a `ReplayDecision` read-back to learn the value.
- All five SDKs return the generated step unchanged, so read it with presence: Python
  `step.HasField("decided_value")`, TS `step.decidedValue !== undefined`. An empty string is a sealed value, not absence.

## 0.97.0 — 2026-11-19

### Added — the `SUBJECT_ERASED` refusal, in all five languages (runtime 0.96.0, #383)

- The runtime refuses a session open or a one-shot decision when a subject it binds (the opener/trust subject or an `on_behalf_of` subject) carries a GDPR erasure tombstone in the tenant (seam-runtime#1774): gRPC `PERMISSION_DENIED`, reason `SUBJECT_ERASED`, a fixed message naming no subject.
- `SUBJECT_ERASED_REASON` in every SDK (Go `crypto.SubjectErasedReason`, Java/Kotlin `RequestCredentials.SUBJECT_ERASED_REASON`). Python `is_subject_erased` and TS `isSubjectErased` recognise it on `PermissionDeniedError` by reason only.
- It is **never retryable**: `is_retryable` / `isRetryable` stay false for it, so `with_session_retry` never loops on it. It already mapped to `PermissionDeniedError` with `reason == "SUBJECT_ERASED"` before this change; what is new is the name, the predicate and the documented class.

### Added — `open_session` takes an optional `requester` (RT4, runtime 0.95.0, #381)

- `seam.api.v1` gains `OpenSessionRequest.requester = 10 { RequesterKind kind; string id }` (seam-runtime#1776). Python (`open_session(…, requester=…)`, sync and aio) and TS (`openSession(…, { requester })`) send `{REQUESTER_KIND_HUMAN, id}` when it is given, and nothing when it is not.
- The id is checked locally against the runtime's rule (`p_` + `[A-Za-z0-9._:-]`, 3–128 bytes) before any RPC, including the admit handshake. A refusal raises `ValueError` / `RangeError` and never echoes the id. `valid_requester_id` / `validRequesterId` and the byte bounds are exported.
- `RequesterKind` is request-only: no response message carries it, so the fail-closed verdict readers (`_collective.py`, `errors.py`) never meet it and are unchanged. The five new names are recorded in `contract/field-manifest.txt`.
- Go, Java and Kotlin carry the field through the regenerated stubs (they have no hand-written session builders).
- `verify/docs/evidence-bundle.v1.md` is re-pinned to seam-runtime `59cae17` (0.97.0, #1782): an erased record now withholds `context` too, and `commitment`/`binding` share one "the record is erased" reason. It is withheld-table prose only, so no verifier code changes (`context.json` was already optional, and `withheld` is printed verbatim).
- seam-verify 0.5.0 was published to Cloudsmith internal on 2026-11-18 (owner decision, manual `publish-verify` dispatch). It is the first published verifier with entry recompute, the uncovered refusal, and `session_cancelled` (#378).

## 0.94.0 — 2026-11-17

### Added — `seam-verify` covers the runtime's `session_cancelled` audit entry (#378)

- RT3's operator admin-cancel (`POST /v1/sessions/:id/admin-cancel`, scope `session:cancel`) writes a chained `session_cancelled` management entry. `MANAGEMENT_ACTIONS` gains it at its spec-row position, after `session_resumed` (16 → 17), digested under `seam.audit.management.v1`, classification `Internal`.
- Before this, `chain --issuer` refused any tenant chain holding a cancel as an UNCOVERED ENTRY (exit 2). The control plane grants `session:cancel` only after this ships.
- `verify/docs/seam-event.v1.md` is re-pinned to seam-runtime `c551425` tracking `feat/rt3-tenant-cancel` (seam-runtime#1773); the only movement is that (b′) row.
- `verify/tests/session_cancelled.rs` vendors the runtime's own vector, written by the real cancel path and sha256-pinned: it authenticates under `--issuer --strict` with nothing uncovered, and one changed byte of the reason fails as ENTRY REWRITE.

## 0.93.0 — 2026-11-17

## 0.92.0 — 2026-11-17

### Changed — no gate can fail after a tag exists (#375)
- `release-on-runtime.yml` no longer pushes the release commit to main and tags it in one step. It pushes
  the commit to `release/v<ver>`, and waits for that exact commit's full `ci-ok` (`ci.yml` now runs on
  `release/**`). Only then does it fast-forward main and create `v<ver>` + `go/v<ver>`. A red or
  unsettled CI, or a main that moved meanwhile, leaves main untouched, no tag, and a `release-pending`
  issue for `release-refire.yml`. 0.88.0, 0.90.0 and 0.91.0 were each burned by a gate that ran after
  the tag; `scripts/test_release_refire_gate.py` executes all three refusals against a throwaway origin.

## 0.91.1 — 2026-11-17

These entries, and the cert-ref entries under 0.91.0 below, first ship in **0.91.1**: v0.91.0 was tagged
and never published (see COMPATIBILITY.md).

### Fixed
- `scripts/test_release_refire_gate.py`'s executed dry run released the hard-coded version `0.91.0`. On
  the 0.91.0 release commit the tree already said 0.91.0, so the dry run took the "tagging only" path,
  pushed no commit, and its green twin failed on the very commit `publish.yml` gates on. It now
  releases `999.0.0`, and a guard asserts that is never the in-tree version.

## 0.91.0 — 2026-11-17

Tagged, never published (see COMPATIBILITY.md). Its entries first ship in 0.91.1.

### Added — cert-ref, the reader side (runtime 0.91.0, seam-runtime#1749)
- **`DecisionSealed.certificate`** (`seam.event.v1` tag 19, `CertificateRef {id, provenance}`) is in the
  event field manifest. Python `certificate_ref_of` / TS `certificateRefOf` read it. It names the
  decision certificate a RESOLVED seal's evaluations cite (`rationale_ref =
  "decision-cert:sha256:<hex>"`). It is **outside every digest and is not evidence**: bind against the
  sealed `rationale_ref` instead. It is absent on every row sealed before 0.91.0, and a malformed `id`
  reads exactly as absent.
- **`provenance` is a closed `int32`**, not a proto enum. The constants are
  `CERTIFICATE_PROVENANCE_UNSPECIFIED` (0) and `CERTIFICATE_PROVENANCE_AGENT_ASSERTED` (1). Any other
  value reads as UNSPECIFIED, the least trusted reading.
- **`WIRE_FEATURE_CERT_REF`** (`feature_flag.cert_ref`, Python and TS): the replica consumes the
  `cert_ref` feature flag.
- `verify/docs/seam-event.v1.md` is re-pinned to the cert-ref branch. There is no digest, framing or
  vector change, so `seam-verify` is unchanged.

## 0.90.1 — 2026-11-17

These entries first ship in **0.90.1**: v0.90.0 was tagged and never published (see COMPATIBILITY.md).

### Added — option selection, the reader side (runtime 0.90.0, seam-runtime#1748)
- **`Commitment.selection`** (tag 12, `SelectionRecord` / `SelectionWeight` / `SelectionContext`) and
  **`ExplanationKind.PROPOSAL`** (word `proposal`) are in the field manifest. Python `commitment_view` and TS
  `commitmentView` carry `selection` with explicit presence. Absent means "not a selection decision"
  (v5 field 9 = `0x00`), never "passed". Present, field 9 is framed from the block itself:
  `SHA-256(F("seam-selection-digest:v1") ‖ body)` over the canonical body (`selection-rule.v1.md` §4.2).
- **Winner recompute** in Python (`seam_sdk.selection`: `decide`, `verify_selection`,
  `decode_selection_body`) and in `seam-verify`. A sealed selection commitment is re-checked offline:
  - the winner recomputes from the sealed entries, and the committed action is its option byte for byte;
  - every vote's signed `seam-vote-content-v1` digest links to that option;
  - participant ↔ principal is one-to-one.

  Each failure is reported by its spec name (`selection_winner_mismatch`, `selection_action_mismatch`,
  `selection_content_link_mismatch`, …). Python `verify_tct` / `verify_decision` return `False` on any of
  them, and on a block that is present with no entries.
- **`seam-verify bundle`** reads `commitment.json`'s `selection`: `null` is "not a selection decision"
  (reported as such in text and JSON). Present, it must be non-empty lowercase hex of a body that strictly
  decodes, or the bundle fails at step 4. Never read as absent.
- **TS, Go, Java and Kotlin** frame the `proposal` word and field 9 (`selectionBody` / `selectionDigest`),
  so a selection decision's TCT verifies there. **They do not recompute the winner**: that is Python and
  `seam-verify` only (see COMPATIBILITY.md §5).
- **Vectors:** `conformance/selection_rule_v1_vectors.json`, copied from the runtime's fixture. Python and
  `verify/` pass every `codec`, `rule_cases`, `sealed_cases` and `commitment_digest_v5` case, and the other
  ports pass the codec and digest cases. The activation, policy-ingress, proposal-ingress and flag-off
  groups pin server-side gates a client never runs.
- `verify/docs/evidence-bundle.v1.md` re-pinned to `780b1b7`.

### Changed
- The `rationale_ref` docstrings (Python `evaluate`, TS `evaluate`) say it may also be the typed
  `decision-cert:sha256:<64 hex>` form, accepted only when the tenant's `cert_ref` flag is on. Every port
  still frames it as opaque UTF-8.

## 0.90.0 — 2026-11-17

Tagged, never published (see COMPATIBILITY.md). It carried no entries; 0.90.1 supersedes it.

## 0.89.0 — 2026-11-16

## 0.88.1 — 2026-11-16

These entries first ship in **0.88.1**: v0.88.0 was tagged and never published (see COMPATIBILITY.md).

### Changed (BREAKING) — commitment digest v5 (#1711, for the runtime 0.88.0 train)
- **`seam-commitment-digest:v5`** in all five languages and in `verify/`. It is v4 plus field 11,
  `governing_doc_sha256`: the SHA-256 of the tenant governing document the decision was opened under. It
  uses the slot encoding of fields 9 and 10: `0x00` when absent (an ungoverned decision), else
  `0x01 ‖ be64(32) ‖ 32 bytes`, and any other length is refused, never hashed. v4 is deleted, not
  dual-verified: a runtime 0.87.0 TCT does not verify, and a runtime 0.88.0 TCT does not verify under
  SDK 0.87.x.
- **`Commitment.governing_doc_sha256`** (proto tag 11, `optional bytes`) is in the field manifest and
  carried by Python `commitment_view` and TS `commitmentView` with explicit presence: absent stays
  absent, and a present value is passed through as served, so a wrong length fails verification closed
  rather than reading as ungoverned. Go, Java and Kotlin gain the field on their `Commitment` digest
  input (`GoverningDocSha256` / `governingDocSha256`); the Java record keeps its earlier constructors.
- **`seam-verify bundle`** reads `commitment.json`'s `governing_doc_sha256`: 64 lowercase hex, or
  `null`/absent for an ungoverned decision. Any other spelling is refused, never read as ungoverned.
- **Vectors:** `conformance/vectors.json` re-vendored from runtime #1727 (`tct` commitment digest
  `0c73edc6…aea2`); `commitment_digest_v5_signed_vector.json` (a governed and an ungoverned real TCT)
  and `commitment_digest_v5_vector.json` (the independent generator's slot cases) replace
  `commitment_digest_v4_vector.json`; `tct_exp_extended.json` re-signed under v5. The `0x06` trailer
  refusals in the v5 vector pin the runtime's decoder and are not exercised: the SDK never decodes
  sealed trailers. `verify/fixtures/evidence-bundle/` re-exported by the runtime's own exporter at #1727,
  and `verify/docs/evidence-bundle.v1.md` re-pinned there.

## 0.88.0 — 2026-11-16

Tagged, never published (see COMPATIBILITY.md). It carried no entries; 0.88.1 supersedes it.

## 0.87.1 — 2026-11-16

### Added — voter proofs in Go, Java and Kotlin (#359)
- Runtime 0.87.0 refuses a vote, ballot or objection without a `seam-voter-pop-v1` proof
  (`voter_proof_required`). Go, Java and Kotlin can now sign one, at parity with Python and TypeScript and
  byte-exact against `conformance/voter_pop_v1_payload_vector.json`. They also re-check sealed voter
  records offline:
  - **Go** (`crypto`): `VoteContentDigest`, `VoteEntryBytes`, `VoterPopPayload`, `SignVoterPop` /
    `SignVoterPopAt` / `SignVoterPopEntryBytes`, `VerifyVoterPop`, `VerifyVoterRecord` and
    `VerifyCommitmentVoters`, with `VoterPopTarget`, `VoteContent`, `VoteEntry`, `VoteContext`,
    `VotePolicyRef`, `VoterDecision`, and `VoterPopProof` with `.ToREST()`.
  - **Java and Kotlin** (`SeamCrypto`): `voteContentDigest`, `voteEntryBytes`, `voterPopPayload`,
    `signVoterPop`, `verifyVoterPop`, `voterPopToRest`, `verifyVoterRecord` and `verifyCommitmentVoters`,
    with `VoterPopTarget`, `VoteEntry`, `VoteContext`, `VotePolicyRef`, `VoterDecisionRef` and
    `VoterPopProof`.
- These ports have no in-package transport. Set the `VoterPopProof` fields on the generated
  `VoterProof.pop`, as `VoteRequest.proof`, `BallotRequest.proof`, `ObjectionRequest.proof` or a one-shot
  `Vote.proof`.
- A signing window is refused before it is signed if issued > expires or it is longer than 15 minutes.
  The default window is now to now + 5 minutes.
- No proto, manifest, framing, Python or TypeScript change.

## 0.87.0 — 2026-11-16

### Fixed
- **Partner promotion of a pre-release.** `scripts/promote-to-partner.sh` now queries a python package under
  its PEP 440 spelling (`0.87.0-rc.1` → `0.87.0rc1`), because that is how Cloudsmith stores the wheel and
  sdist; npm keeps the semver spelling. v0.87.0-rc.1 copied its npm package to `partner` and then refused,
  with the python package still un-copied. The re-run completes it, and the copy-once check means the npm
  package is not copied again. Release tooling only; no package changes.
- **The registry drift check now handles a declared pre-release** (#355). While main declares `0.87.0-rc.1`, the
  check used to refuse the version as unqueryable and exit 2 on every scheduled run. It now checks the rc like any
  other version, asking for each format under the spelling Cloudsmith stores it as: npm `0.87.0-rc.1`, python
  `0.87.0rc1`. A missing format is drift (exit 1), and a partner lag is a partner lag. Only
  `X.Y.Z-rc|alpha|beta.N` is accepted; any other suffix is still exit 2. While main declares a pre-release, the
  newest-version question still asks about the newest *plain* release, without the "newest ≥ declared" floor.
  A test keeps the PEP 440 mapping in step with `promote-to-partner.sh`. Release tooling only.

## 0.87.0-rc.1 — 2026-11-15

**Pre-release, BREAKING, for the #1687 caller wave only.** Generated from BSR label `pr-1713`
(seam-runtime PR #1713, head `8f4e30ee`, `contract/bsr-label`), because #1713 cannot merge until its
callers are ready. npm publishes it under dist-tag `next`; pip resolves it only when pinned
(`seam-sdk==0.87.0rc1`). 0.87.0 final flips the label back to `main` (#352). It talks only to a runtime
built from #1713: digests, enrolment proofs and votes are all incompatible with runtime 0.86.0 and
earlier, in both directions.

### Changed (BREAKING)
- **Commitment digest v4 and explanation digest v2 in all five languages and `seam-verify`.** Each
  explanation entry frames its sealed voter verification record (`VV`: a presence byte, then all fourteen
  record fields), and the commitment digest appends always-framed slots 9 (selection) and 10 (Gate
  certificate), each `0x00` absent or `0x01‖be64(32)‖digest`. Python `_seam_commitment_digest` takes
  optional `selection_digest` / `certificate_digest`, as do TS `seamCommitmentDigest`, Go `Commitment`, and
  Java/Kotlin `Commitment`. A record with an UNSPECIFIED or unknown method, or a content digest that is
  not 32 bytes, fails closed. v3 and v1 are deleted, not dual-verified. Vectors:
  `conformance/commitment_digest_v4_vector.json` and a refreshed `conformance/vectors.json`.
- **Enrolment proofs are `seam-enroll-pop-v2`**: `participant_id` is signed after the namespace (`""` for
  every kind but `voter`). Python `Agent.enrolment_proof(..., participant_id=)`, TS
  `enrolmentProof(..., { participantId })`, Go `EnrollPopForParticipant` / `VoterEnrolmentProof`, Java/Kotlin
  `enrolmentProof(..., participantId)`. v1 is removed because the runtime refuses it. Vector:
  `conformance/enroll_pop_v2_payload_vector.json`.
- **`verify_decision` / `verify_tct` (Python) and `verifyDecision` / `verifyTct` (TS) re-check every sealed voter record.** Every vote, ballot and
  objection must carry a `seam-voter-pop-v1` record addressed to the pinned issuer, all from one session
  (the decision's own, for `verify_decision`), and each must re-verify offline; otherwise the result is
  `False`. Go and the JVM check the digest over the records; their record re-check lands in 0.87.0
  final (#352).

- **`run_decision` vote values must be exactly `APPROVE`, `REJECT` or `ABSTAIN`** (runtime #1713, plan
  A4.5). The voter signs the value as sealed, so the runtime no longer classifies a richer word such as
  `BLOCK` on the caller's behalf. It refuses one with `INVALID_ARGUMENT`. Session-path proposal options
  are unaffected.
- **Live suites sign with the public demo voter keys.** `python/tests/demo_voters.py` provides
  `DemoVotingClient` and `ts/tests/demo_voters.ts` provides `demoVoting`, and CI's integration job builds `seam-grpc` from #1713's head (`SEAM_RUNTIME_BUILD_REF`,
  reset at final, #352). This is test-only; nothing in `seam_sdk` knows a demo key.

- **`seam-verify`: commitment digest v4 and explanation digest v2.** `bundle` re-checks every sealed vote,
  ballot and objection voter record offline: `seam-voter-pop-v1`, bound to the bundle's own session and the
  pinned issuer. `bundle --json` reports `voters_verified`. It refuses a `commitment.json` that carries a
  slot 9 or 10 block, which the bundle spec does not define, and a P-256 or `cp_signed` record, which it
  does not verify. The vendored specs are re-pinned @ `8f4e30e` (tracking `feat/1687-verified-voters`) and
  the bundle fixtures are re-exported (verify/DECISIONS.md D-045).

### Added
- **Python voter proofs (`seam-voter-pop-v1`, `seam-vote-content-v1`):** `VoterPopTarget`, `VoterPop`,
  `vote_content_digest`, `vote_entry_bytes`, `voter_pop_payload`, `sign_voter_pop` (Ed25519 voter seed; the
  default window is now + 5 min, and a window the runtime must refuse is never signed),
  `verify_voter_pop`, `verify_voter_record` and `verify_commitment_voters`. Vector:
  `conformance/voter_pop_v1_payload_vector.json`.
  `vote_content_digest(..., features=, policy=)` / TS `voteContentDigest(..., { features, policy })` frame
  what the vote binds on each path. A one-shot `run_decision` vote signs the request `features`
  (canonical: sorted by key bytes, a repeated key refused) with policy slot `0x00`, because the runtime
  resolves the policy. A session vote signs the `SessionStep.vote_policy` its open returned
  (`VotePolicyRef{policy_version, rules_digest}`, new in the stubs).
- **Python vote APIs take proofs:** `submit_vote`, `submit_objection` and `submit_ballot` (sync and async)
  take `proof=` (a `VoterPop` or a generated `VoterProof`), and `run_decision` votes accept
  `(agent, value, reason, proof)` or a generated `Vote`. Runtime 0.87.0 refuses a vote without one
  (`voter_proof_required` / `voter_proof_invalid`, `PermissionDeniedError`). Go and the JVM get the
  helpers and the proof-taking APIs in 0.87.0 final (#352).
- **TypeScript voter proofs:** `signVoterPop`, `verifyVoterPop`, `voteContentDigest`, `voteEntryBytes`,
  `voterPopPayload`, `voterPopToRest`, `verifyVoterRecord` and `verifyCommitmentVoters`, plus the
  `VoterPopTarget`, `VoterPopProof` and `VoterProofInput` types. `submitVote`, `submitObjection` and
  `submitBallot` take `opts.proof`, and `runDecision` votes accept `[agent, value, reason, proof]`.
  `VoterPopProof` is not named `VoterPop`, because that name belongs to the generated `pb.VoterPop`.
- **The `voter` enrolment kind:** Python `ENROLMENT_KIND_VOTER` with `enroll_tenant(..., participant_id=)`,
  and TS `ENROLMENT_KIND_VOTER` with `enrollTenant(..., { participantId })`.
- The generated stubs carry `Vote.proof`, the `VoteRequest`/`BallotRequest`/`ObjectionRequest.proof`,
  `SessionStep.opened_at_millis`, `EnrollTenantRequest.participant_id`, `TenantView.participant_id`,
  `ExplanationEntry.voter_verification`, `SessionStep.vote_policy`, `VotePolicyRef`, `VoterProof`, `VoterPop`, `VoterVerificationRecord` and the
  `VoterVerification` enum (`contract/field-manifest.txt`).
## 0.86.0 — 2026-11-15

## 0.85.0 — 2026-11-15

### Changed
- **`seam-verify`: the (b′) entry preimages are now read from the spec (verify/DECISIONS.md D-044).** The
  vendored `seam-event.v1.md` is re-pinned to seam-runtime `b4d1366` (#1699, closing #1561), which carries
  the AUDIT_ENTRY framing, the action→domain→classification table and the attestation/certificate framings.
  They match the D-043 transcription row for row, so no digest, refusal or exit code changes. The D-043
  carve-out is retired, and a unit test now pins `src/entry.rs` to the spec's table. Reaches users with the
  next `seam-verify` publish, and changes nothing a caller can observe.

## 0.83.0 — 2026-11-11

### Security
- Upgrade grpc-go from 1.83.1 to 1.83.2 to address high-severity advisory GHSA-2v4p-qf9q-27wj,
  including its required transitive dependency updates.

## 0.82.1 — 2026-11-11

### Added
- Python and TypeScript export `NOT_GOVERNED_REASON = "namespace_not_governed"` and
  `is_not_governed` / `isNotGoverned`. They recognise INVALID_ARGUMENT by the typed reason,
  then COORDINATION's `cause` metadata; they never match message text. Requires seamd 0.82.0+.
- The opt-in session retry helpers accept a `classifier` returning `RetryDecision` or no retry.
  `load_shed_retry_classifier` / `loadShedRetryClassifier` honours quota RetryInfo and requires an
  explicit fresh-admission callback for CHALLENGE_REFUSED, with one recovery and one retry only.
  Existing default retries, jitter, attempt limits and wait budgets are unchanged.

### Changed
- **Go toolchain minimum: 1.25.0** (previously 1.21), required by the security dependency update.
  grpc-go is 1.83.1 and x/net is 0.55.0; Go CI reads the toolchain floor from `go/go.mod` (#322).
- Prepare SDK 0.82.1 paired with runtime 0.82.0; 0.82.0 is already published and is not retagged.


## 0.82.0 — 2026-11-11

## 0.81.0 — 2026-11-10

## 0.80.0 — 2026-11-10

## 0.77.0 — 2026-11-09

### Added
- **`allocation_of(view)` / `allocationOf(view)` — which experiment arm a fetched record was allocated to
  (Branchpoint BP-8, runtime 0.76.0).** It decodes `DecisionRecordView.allocation` (tag 13) into
  `AllocationView(availability, allocation)` and the 14-field `Allocation`, both exported from the package root
  (Python `seam_sdk` — a pure function, used with the sync and `seam_sdk.aio` clients alike; TS
  `@zer07labs/seam-sdk`). It follows the seal attestation's reading
  rules: `None`/`undefined` only when the field is absent (a runtime older than 0.76.0); an unknown
  availability, `UNSPECIFIED` included, reads `"UNRECOGNIZED"` and is treated as withheld; the payload is read
  only under `RECORDED`; nothing raises. `budget_epoch` keeps full uint64 precision (`int` / `bigint`), and `mode`
  stays a raw string. Every live record reads `NOT_RECORDED` until a runtime writes the allocation. Go, Java and
  Kotlin carry the generated fields only, as for the seal attestation.
- `verify/` ships an `allocated/` evidence bundle exported by runtime 0.76.0 from a record sealed with the
  Allocation trailer, and proves `seam-verify bundle` verifies it unchanged (it checks the chained
  `ciphertext_digest` and never sees the trailer).

### Changed
- `contract/field-manifest.txt` records the `AllocationView`, `Allocation` and `AllocationAvailability` surface,
  which the contract gate has refused since the 0.76.0 regeneration; this release turns it green again.

## 0.76.0 — 2026-11-08

## 0.75.0 — 2026-11-08

## 0.74.0 — 2026-11-03

## 0.73.0 — 2026-11-02

### Added
- **`report_outcome(..., reward=, metrics=, observed_at=)` / `reportOutcome(…, { reward, metrics, observedAt })`
  (Branchpoint BP-2 / plan 47 OI-R1, runtime BP-2c), and `server_wire_features()` / `serverWireFeatures()`
  (OI-R6).** All three outcome fields are optional and keyword-only (Python) or in the options object (TS):
  `reward` a finite float, `metrics` at most 16 keys matching `^[a-z][a-z0-9_]{0,62}$` to finite floats (an
  empty mapping is the same as none), `observed_at` the source-event time as an aware `datetime` / `Date` or
  integer ms since the Unix epoch. They are validated the way the runtime validates them and refused
  **before any RPC** (`ValueError` / `TypeError` in Python, `InvalidArgumentError` in TS); the runtime's one
  record-dependent check (`observed_at` within `[sealed_at, now + 300 s]`) stays server-side. A call that
  passes none of them sends the same bytes as before (pinned by a hand-derived golden shared by both SDKs).
  `server_wire_features()` returns `ServerInfoResponse.wire_features`; the names are exported as
  `WIRE_FEATURE_OUTCOME_REWARD_METRICS`, `WIRE_FEATURE_OUTCOME_OBSERVED_AT` and `WIRE_FEATURE_ENROLL_KIND`, with
  `OUTCOME_METRICS_MAX`. Go/Java/Kotlin have carried the generated fields since 0.71.0 and need nothing.
- **Skew hazard — send the fields only while they are advertised.** A runtime 0.71.0 or 0.72.x (before BP-2c,
  0.73.0) refuses a report carrying any of them with `INVALID_ARGUMENT` (nothing is recorded). A runtime
  **older than 0.71.0 silently drops them** and records the outcome without them. Check
  `server_wire_features()` per connection (each replica answers for itself during a rolling deploy) and never
  probe with a real report: an outcome is permanent. The fields are part of the outcome the idempotency key
  identifies, so a replay of a key with a different `reward` / `metrics` / `observed_at` is refused.

## 0.72.0 — 2026-11-02

### Changed
- **`register_context` / `resolve_context` (`registerContext` / `resolveContext`) are credentialed (runtime
  0.72.0, B1 Phase 2).** From runtime 0.72.0 `seam.api.v1.SeamContext` serves only a proven subject: the #508
  request credential or a cert-bound mTLS identity. Both calls now take `credential=` (`opts.credential`),
  default to the bound agent, sign the **bodied** gRPC framing (empty resource id, digest of the whole request
  message) and refresh a rejected ticket once, like the credentialed reads. `/seam.api.v1.SeamContext/RegisterContext`
  joins the replay-guarded set (a resend re-signs under a fresh ticket); `ResolveContext` is a read and does not.
  **Behaviour change for unbound callers:** an unbound client calling either verb without `credential=` (and
  without cert-bound mTLS) is refused `UNAUTHENTICATED` by runtime 0.72.0+. Against runtime 0.71.0 and older the
  headers pass through unchecked and the call succeeds as before. Go/Java/Kotlin carry no client for these verbs;
  their docs note the `ResolveContext` replay exemption.

## 0.71.0 — 2026-11-01

### Added
- **Runtime 0.71.0, outcome-ingestion wave 0 (seam-runtime#1572): `who_am_i()` / `whoAmI()`, the enrolment
  kind, and the new `seam.api.v1` / `seam.event.v1` fields.** `SeamTrust/WhoAmI` is wired in both clients as a
  credentialed read returning `tenant`, `namespace`, `kind` and `subject_enforcement`. The closed enrolment-kind
  set is exported as `ENROLMENT_KIND_AGENT` / `ENROLMENT_KIND_OUTCOME_REPORTER` / `ENROLMENT_KIND_CHANGESET_WORKER`
  (`ENROLMENT_KINDS`), and `enroll_tenant(..., kind=)` / `enrollTenant(..., { kind })` sends one (omitted, the
  runtime enrols `agent` as before). The generated stubs also carry `TenantView.kind`, the `wire_features` lists
  on `ServerInfoResponse` / `ReportOutcomeResponse`, the gated `ReportOutcomeRequest` `reward` / `metrics` /
  `observed_at_millis` (not exposed by the hand-written clients until BP-2c), and the BP-2a `LearningDecision`
  tags 10-14 / `LearningOutcome` tags 4-7. Additive: framing stays 3, vectors and `seam-verify` are unchanged.
  The build pins BSR `train-0.71.0` until the runtime train lands.

## 0.70.0 — 2026-11-01

### Added
- **`seam.event.v1`: `DecisionSealed.governing_config` (payload tag 18), `GoverningConfig { tenant_snapshot_id }`
  (runtime 0.70.0, D6 / seam-runtime#1340).** The generated Python and TS event stubs carry the tenant governing
  document id a session was opened under. Additive and outside every digest: vectors, `wire-framing.json` and
  `seam-verify` are unchanged. The build pins BSR `train-0.70.0` until the runtime train lands.

## 0.69.0 — 2026-10-31

### Changed
- **`seam-verify`: payload binds to kind (seam-sdk#316; runtime 0.67.0, code-health A4).** The verifier now
  refuses an event carrying another kind's payload, a known kind without its own payload, and an advisory kind
  or the chain anchor carrying `digest`/`checksum` (`KIND/PAYLOAD MISMATCH`, `ADVISORY EVENT WITH CHAIN
  FIELDS`) under `chain` and `bundle`, as the runtime's verifier does. Genuine streams and the shipped evidence bundles are
  unaffected. Reaches users with the next `seam-verify` publish.
- **`seam-verify` 0.5.0: entry recompute under `--issuer` (seam-sdk#316; runtime 0.67.0, code-health A4,
  spec clause (b′)).** Every chained `AUDIT_ENTRY` now recomputes under the domain its action selects, and
  every `CHAIN_HEAD_ATTESTATION` and `ERASURE_CERTIFICATE` under its own framing; the envelope
  classification is bound to the action or kind. A mismatch is refused as `ENTRY REWRITE` (exit 2). The
  human report gains `entries recomputed` and `uncovered` lines; the `--json` shape is unchanged. The
  preimages are transcribed from the runtime until its spec carries them (`verify/DECISIONS.md` D-043,
  seam-runtime#1561).
- **`seam-verify` 0.5.0: an uncovered entry is refused under `--issuer`.** An entry this build cannot
  recompute (an unknown action, `fact_appended`, a chained link of an unknown kind) is refused, in the
  library, the CLI and `bundle`. A stream from a newer runtime may therefore need a newer `seam-verify`.
- **`seam-verify` 0.5.0: `--allow-uncovered` (chain only, with `--issuer`, not with `--json`)** prints the
  full report with each uncovered entry under `AUTHENTICITY NOT ESTABLISHED: …` and **exits 2**. Unlike the
  runtime's verifier, it never reports green over content it did not check (D-042).
- **BREAKING (verifier library): `IssuerReport` gains public `entries_recomputed` and `uncovered` fields**,
  and it, `Uncovered` and `AuthOptions` are `#[non_exhaustive]`, so code that builds them by literal no
  longer compiles (later fields will not break it again); `verify_authenticity*` returns `Err` over an
  uncovered entry. The opt-in is `AuthOptions::allow_uncovered` on the new `_with` entry points; an `Ok`
  reached that way with a non-empty `uncovered` is a diagnostic report, not an authentication.
  `wire::{SeamEventPb, SeamEventJson, Event}` also gain public `classification` and `session_id` (the
  AUDIT_ENTRY preimage needs them), so a literal of those breaks too. Hence the
  crate's 0.4.0 → 0.5.0. Publishing is a manual `publish-verify` dispatch.
- **`verify/proto/seam/event/v1/seam_event.proto` re-vendored** byte-verbatim from seam-runtime
  `37576658`. The old copy lacked tags 24–27, which the verifier already decoded.

## 0.68.0 — 2026-10-31

## 0.67.1 — 2026-10-31

These entries first ship in **0.67.1**: v0.67.0 was tagged and never published (see COMPATIBILITY.md).

**Breaking, under a patch number.** This SDK cannot express its own semver (see above).

### Removed
- **`now_millis` on erasure and retention (seam-sdk#315; runtime 0.67.0, code-health A1).** The runtime
  removed `ErasureRequest.now_millis` and `RetentionRequest.now_millis` (now `reserved`), so the run time is
  always the server's clock. Python `erase_subject`, `erase_subject_confirmed` and `enforce_retention` no
  longer accept `now_millis=`; passing it raises `TypeError`. TS `eraseSubject`, `eraseSubjectConfirmed`
  and `enforceRetention` drop the `nowMillis` parameter, and `opts` moves up into its positional slot. Go,
  Java and Kotlin drop the field with the regenerated stubs.

### Changed
- **`verify/docs/seam-event.v1.md` re-pinned to seam-runtime `4f70c2c`, the 0.67.0 train.** It adds "payload
  binds to kind" and clause (b′), whole-body recompute under `--issuer`. This repo's verifier does not
  implement either yet (seam-sdk#316); its README already discloses that audit entries, erasure
  certificates and chain-head attestations are not recomputed.

## 0.67.0 — 2026-10-30

Tagged, never published (see COMPATIBILITY.md). It carried no entries; 0.67.1 supersedes it.

## 0.66.1 — 2026-10-30

These entries first ship in **0.66.1**: v0.66.0 was tagged and never published (see COMPATIBILITY.md).

### Changed
- **`verify/docs/seam-event.v1.md` re-pinned to seam-runtime `1a1f338`, the 0.66.0 train (seam-sdk#311).**
  It adds the `context_recalled` audit action and an ACDP lifecycle note. No client or verifier behaviour
  changes.

## 0.66.0 — 2026-10-30

Tagged, never published (see COMPATIBILITY.md). It carried no entries; 0.66.1 supersedes it.

## 0.65.0 — 2026-10-29

## 0.64.0 — 2026-10-29

## 0.63.1 — 2026-10-29

These entries first ship in **0.63.1**: v0.63.0 was tagged and never published (see COMPATIBILITY.md).

### Added
- **Read the runtime version over the data plane (seam-sdk#307; runtime 0.63.0+, seam-runtime#1360).**
  Python `server_info()` (sync and async), TS `serverInfo()`: the `seamd` version string, verbatim, with no
  credential. An earlier runtime raises `UnimplementedError`. Go, Java and Kotlin generate the verb from the
  BSR module; they carry no client.

## 0.63.0 — 2026-10-29

Tagged, never published (see COMPATIBILITY.md). It carried no entries; 0.63.1 supersedes it.

## 0.62.0 — 2026-10-29

## 0.61.1 — 2026-10-28

These entries, and those under 0.61.0 below, first ship in **0.61.1**: v0.61.0 was tagged and never
published (see COMPATIBILITY.md).

### Added
- **Explain a sealed record (seam-sdk#273; runtime 0.61.0+, seam-runtime#1361 train A).** `GetDecision`'s
  `DecisionRecordView` now carries policy enforcement and a seal attestation, read through decoders:
  - Python `seal_attestation_of(view)` → `SealAttestation(availability, seal_reason, collective_outcome)`;
    TS `sealAttestationOf(view)`.
  - `availability` is a closed string set and only `RECORDED` carries a payload. `UNRECOGNIZED`
    (UNSPECIFIED included) reads as withheld and never raises; an unknown verdict inside a recorded
    collective raises `UnknownCollectiveVerdictError`.
  - On runtime 0.61.x every record reads `NOT_RECORDED`; attestations are written from 0.62.0 with no
    SDK change. The attestation is chain-bound but not client-verifiable, and reads go at clearance
    PUBLIC.
  - Go, Java and Kotlin carry the generated fields only.

### Changed
- **`policy_enforcement_of` / `policyEnforcementOf` accept a `DecisionRecordView` (seam-sdk#273).** On
  runtime 0.61.0+ a fetched record carries the field, derived from its own columns and always present,
  so the decoder no longer returns `None`/`undefined` for it. The docs that said `GetDecision` never
  carries it are corrected; `ReplayDecision` still does not.

## 0.61.0 — 2026-10-28

Tagged, never published (see COMPATIBILITY.md); these entries first ship in 0.61.1.

### Added
- **DPoP-bound operator tokens on the management plane, in all five SDKs (seam-sdk#290; runtime 0.54.0+,
  seam-runtime#1428).**
  - **What changed.** A token the management console mints with DPoP on (its claims carry `cnf.jkt`) is
    refused as Bearer. Every management call now needs `authorization: DPoP <token>` plus a fresh RFC 9449
    proof over that call's exact request bytes, signed with the private JWK the console reveals once.
  - **Per language:**
    - Python: `SeamAdminClient.connect(..., dpop_key=OperatorDpopKey.from_jwk(jwk))`;
    - TS: `SeamAdminClient.connect(url, { token, dpopKey })`;
    - Go: `mgmtdpop.DialOptions` / `UnaryInterceptor` / `StreamInterceptor`;
    - Java and Kotlin: `MgmtDpop.interceptor`.
  - **HTTP helpers:** `mgmt_dpop_http_headers` / `mgmtDpopHttpHeaders` / `mgmtdpop.HTTPHeaders` /
    `MgmtDpop.httpHeaders` sign an HTTP management request.
  - **Refused at connect time:** any pairing the runtime is guaranteed to refuse (a key without its bound
    token, a bound token without its key, a mismatched `cnf.jkt`, a list `aud`) is refused before any call.
  - **Byte agreement:** all five SDKs pass `conformance/mgmt_dpop_vector.json` byte for byte, and the
    grammar is vendored as `docs/specs/mgmt-dpop.md`.
  - **Who must act:** aws-stg's management plane requires DPoP (runtime 0.55.0, seam-runtime#1463).
    Nothing changes for unbound tokens. See the README's "Bound (DPoP) operator tokens".

## 0.60.0 — 2026-10-27

### Added
- **`TENANT_MOVING` is retryable (seam-runtime k8s P16, runtime 0.59.0; seam-sdk#297).** A tenant
  moving between cells gets `FAILED_PRECONDITION` reason `TENANT_MOVING`, with a 5s `RetryInfo` and
  `move_id` / `target_cell` metadata, on new opens, authorizes and one-shot decisions. Python
  `TENANT_MOVING_REASON` / `is_tenant_moving` and TS `TENANT_MOVING_REASON` / `isTenantMoving` add it to
  `is_retryable` / `isRetryable`, so `with_session_retry` / `withSessionRetry` waits the hint and
  re-issues. A move drains its live sessions first, so give the helper a budget sized for that, not the
  40s default. Go `routing.IsTenantMoving` and Java/Kotlin `TenantRouting.isTenantMoving` classify it.
  `WRONG_CELL` stays never-retryable; once the tenant flips, the source cell answers `WRONG_CELL`.

### Fixed
- **A `TENANT_MOVING` on a replay-guarded write drops its ticket.** The runtime refuses after admission
  has burned the call's proof (seamd `session.rs` `refuse_moving`), so the retry would re-sign the same
  bytes and be refused `request_replayed`. That is the `SESSION_UNAVAILABLE` rule, now applied to both.
- **`make generate` retries a transient BSR failure.** The BSR's `Failure: internal` failed main and
  tag CI on the v0.58.0 release commit and refused a clean release (#296). `scripts/buf_generate.sh`
  retries `internal` / `unavailable` / `deadline_exceeded` up to 3 times, and fails any other error,
  such as `unauthenticated` or a bad module, on the first attempt.

## 0.59.0 — 2026-10-26

## 0.58.1 — 2026-10-26

## 0.58.0 — 2026-10-25

### Added
- **`x-seam-tenant` on every data-plane call, and `WRONG_CELL` (seam-runtime k8s P15, D123;
  seam-sdk#294).** `seam-cell-router` routes each `seam.api.v1` call to the caller's cell, and before
  authentication IssueChallenge and Admit carry no tenant. Python `SeamClient.connect(tenant=)` (sync +
  aio) and TS `SeamClient.connect(url, { tenant })` send it on every call, through one interceptor
  (`TenantInterceptor` / `AioTenantInterceptor`, TS `tenantHeaderInterceptor`, for a channel you build
  yourself). Go `routing.WithTenant` and Java/Kotlin `TenantRouting.interceptor` do the same on the
  caller's own gRPC channel. Omitted, no header is sent: direct-to-cell clients are byte-unchanged. An
  empty tenant is refused before anything is sent, and a call that already names the header keeps its
  value.
- **ErrorInfo metadata on errors.** `error_metadata` (TS `errorMetadata`) returns the Seam-domain
  `ErrorInfo.metadata`. `WRONG_CELL_REASON` and `is_wrong_cell` / `isWrongCell` read runtime 0.58.0's
  `FAILED_PRECONDITION` `WRONG_CELL` and its `cell` / `root_snapshot_id` / `root_generated_at`. It is
  never `is_retryable`. Go `routing.SeamErrorInfo` / `IsWrongCell`, Java/Kotlin `TenantRouting.errorInfo`
  / `isWrongCell`.
- **New dependencies:** the Go module requires grpc-go 1.66.3, and Java/Kotlin add grpc-java 1.66.0
  (`grpc-api`, `grpc-protobuf`). Both are floors.

## 0.57.1 — 2026-10-25

## 0.57.0 — 2026-10-25

**Breaking for event relays:** `stream_events` / `report_events_consumed` (TS `streamEvents` /
`reportEventsConsumed`) now require a `stream_id` (`streamId`). Pass the relay's configured
`SEAM_STREAM_ID`. Runtime 0.57.0 refuses an empty or foreign stream, and so refuses every earlier SDK
on both verbs.

### Added
- **`stream_id`: the per-cell delivery stream (k8s P7; seam-runtime OQ-1).** `SeamEvent.stream_id`
  (tag 27), `StreamEventsRequest.stream_id` (tag 4) and `ReportConsumedRequest.stream_id` (tag 2).
  `seq` is gap-free within a stream, and `event_id` starts with `{stream_id}/`. The admin helpers
  take it as a required keyword (Python) / option (TS), and refuse an empty one client-side without
  a round trip: a runtime older than the field ignores it, and there an empty binding would consume.
  It is never discovered from the server, because the binding exists to check that server. The
  verifier decodes tag 27 into an event's identity, as it does `tenant_seq`; it is unsealed and
  never verified. Go, Java and Kotlin carry the generated fields. `verify/docs/seam-event.v1.md`
  and the verifier goldens are re-vendored (`dev/` ids, `stream_id`).

## 0.56.0 — 2026-10-24

## 0.55.0 — 2026-10-24

## 0.54.3 — 2026-10-24

### Added
- **`SESSION_UNAVAILABLE`: classification and an opt-in retry loop (D79; runtime 0.53.0,
  seam-runtime#1407).** A multi-replica runtime refuses a session-scoped verb `UNAVAILABLE` with
  reason `SESSION_UNAVAILABLE` and `RetryInfo` while another replica holds the session's lease.
  Python and TypeScript add `SESSION_UNAVAILABLE_REASON`, `is_session_unavailable` / `is_retryable`
  (`isSessionUnavailable` / `isRetryable`) and `with_session_retry` (+ `with_session_retry_async`;
  TS `withSessionRetry`): `RetryInfo` plus full jitter over a capped exponential, 40s budget,
  re-invoking the call so every attempt re-signs. Go, Java and Kotlin add the reason constant. Only
  this reason is retryable; every other `UNAVAILABLE` is unchanged.

### Changed
- **On `SESSION_UNAVAILABLE` for a credentialed write other than `report_outcome`, the Python and
  TypeScript clients drop the cached admission ticket** before the error propagates. The runtime has
  already burned that call's proof, so the next attempt has to re-admit to sign fresh bytes rather
  than be refused `request_replayed`. The SDK still never retries on its own, and nothing changes for
  a caller who never receives the reason. See COMPATIBILITY.md §4.

## 0.54.2 — 2026-10-24

## 0.54.1 — 2026-10-23

## 0.54.0 — 2026-10-23

## 0.51.0 — 2026-10-22

## 0.50.1 — 2026-10-21

### Added
- **`SessionLifecycle.pins` on the event stream (runtime 0.50.0, seam-runtime#1380).** A
  `SESSION_LIFECYCLE` "opened" event carries one `AgentPin { agent_id, version }` per admitted
  participant. The clients hand `StreamEvents` payloads through as the generated messages, so it
  reaches callers unchanged; `contract/event-field-manifest.txt` records it and
  `verify/docs/seam-event.v1.md` is re-pinned at runtime `320a998`. The verifier does not act on it.
- **`seam-verify` 0.4.0** is the first published verifier carrying the `aitp/0.3` TCT cutover
  (D-040, entry under 0.50.0). 0.3.0 and 0.1.0 refuse bundles sealed by runtime ≥ 0.48.0.

## 0.50.0 — 2026-10-21

### Changed
- **BREAKING (verifier): the commitment TCT's `ver` is `aitp/0.3` only (AITP 0.17.0, D-040).**
  `seam-verify` refuses an `aitp/0.2` TCT: AITP 0.17.0 cut over with no dual-accept, and the runtime
  mints `aitp/0.3` from that release. Commitment digests are unchanged. Records sealed before the
  runtime's AITP 0.17.0 deploy no longer verify under `seam-verify` (a history boundary by design).
  The Go/Python/TS/Java/Kotlin TCT verifiers do not check `ver` and are unaffected; the vendored
  vectors (`conformance/vectors.json`, `conformance/commitment_digest_v3_vector.json`) and the
  evidence-bundle fixtures are re-taken from the runtime.

## 0.49.0 — 2026-10-20

### Added
- **Read a bootstrap file's public facts without a signing key (#274, D-FACTS-API), in all five SDKs.**
  `load_identity_facts` (TS `loadIdentityFacts`, Go `identity.LoadIdentityFacts`, Java/Kotlin
  `IdentityFile.loadFacts`) returns `IdentityFacts`: `agent_id`, `tenant`, `endpoint` and `aid`, and
  nothing else. It never constructs an `Agent` and returns no seed, key or signing capability. On a file
  that records `aid` it returns that value as the file's claim, shape-checked but not verified, and
  never decodes the seed. On a legacy file it derives the AID transiently from the public key
  (D-LEGACY-AID). It runs the same validator as the full loader, so both refuse the same bad file with
  the same message (D-FACTS-CHECKS). The full loader stays the verifier: a hand-edited `aid` that does
  not match its seed is returned by the facts loader and refused by the full loader.

### Changed
- **Credentialed reads and `report_outcome` refresh a rejected ticket once (#275), Python (sync and
  aio) and TypeScript.** `get_escalation`, `session_status`, `get_decision`, `replay_decision`,
  `get_commitment_proof` (and so `verify_decision`) and `report_outcome`, when they carry a credential
  (`credential=` or a bound agent), now treat an `UNAUTHENTICATED` the way `authorize` always has:
  refresh the signer's ticket once (coalesced per AID, so a revocation costs one re-admit however many
  calls it rejects), re-sign the same request under the new ticket, and resend once. A second
  rejection raises `UnauthenticatedError`. A call with no credential is never retried. The seven
  `submit_*` steps follow in the next entry. Observable as at most one extra admission handshake and
  one extra RPC on a rejected ticket, inside the same per-RPC deadline. Go, Java and Kotlin have no
  client and are unaffected.
- **The seven `submit_*` steps refresh a rejected ticket once too (#275, D-SUBMIT-RETRY), Python (sync
  and aio) and TypeScript.** `submit_proposal`, `submit_vote`, `submit_evaluation`, `submit_objection`,
  `submit_commit`, `submit_approval_request` and `submit_ballot` (TS `submit*`) now refresh the signer's
  ticket once on `UNAUTHENTICATED`, re-sign the SAME request under the new ticket and resend once; a
  second rejection raises `UnauthenticatedError`. Before, they made one call and kept the dead ticket
  cached until its 80% refresh point, so every write failed for up to ~240 s while reads self-healed.
  The resend is safe because a refused credential has no effect and the runtime dedupes a byte-identical
  step. Two observable consequences, documented on every `submit_*`: a resend after a step that sealed
  the session returns the sealed `decision_id` with `collective_outcome` unset (read `get_decision`),
  and `usage` is not part of a step's identity, so a resend differing only in `usage` is deduped and
  not debited. `open_session`, `cancel_session` and `expire_session` are unchanged: exactly one call
  (D-WRITES-EXCLUDED).
- **New bootstrap files record their `aid`, and a recorded `aid` is verified on load (#274,
  D-AID-RECORD), in all five SDKs.** `create_identity_file` (TS `createIdentityFile`, Go
  `identity.CreateIdentityFile`, Java/Kotlin `IdentityFile.create`) now writes the derived AID as a
  sixth, last key, `"aid"`; the schema version stays 1. When a file carries `aid`, the full loader
  refuses it unless it has the AID shape (`"aid is malformed"`) and equals the AID derived from
  `seed_hex` (`"recorded aid does not match seed_hex"`). A file without `aid` loads exactly as before
  and is never rewritten. Every loader since #201 ignores unknown keys, so a new file also loads in
  older releases. The cross-language fixture is `ts/tests/fixtures/identity_v1_aid_python.json`.
- **Python's loader names a whitespace-padded seed for what it is (#274, D-FACTS-CHECKS).** A
  64-character `seed_hex` containing whitespace, for example `"00"*31 + "  "`, used to be refused by
  `load_identity_file` with `"seed_hex must be exactly 64 hex chars (a 32-byte Ed25519 seed)"`, because
  `bytes.fromhex` skips whitespace and decoded it to 31 bytes. It is now refused with `"seed_hex is not
  valid hex"`, which TS, Go, Java and Kotlin already said. The file is refused either way; only the
  message changed. A seed is now shape-checked against `^[0-9a-fA-F]{64}$` before anything decodes it.

## 0.48.0 — 2026-10-19

> **Breaking — requires seam-runtime 0.48.0 (seam-runtime#1365, which carries `protocol-pass-2026-10`);
> no compatibility with any earlier runtime.** Pinned and vendored from `protocol-pass-2026-10` @
> `1ac5de5f8a50180bf0c4d6f4c0e9184f74fddc4c` (the contract freeze), byte-identical at runtime `main` `32f8196`, which this SDK now builds against (BSR main, un-pinned). An earlier runtime refuses this SDK's PoP `message_id`, and this
> SDK refuses an earlier runtime's v3 records as cannot-verify. Upgrade the runtime and the SDK together. **Go:** take `go/v0.48.1`. `go/v0.48.0` was tagged before this pass merged and is retracted.

### Changed — protocol pass 2026-10 (seam-sdk#265) — BREAKING
- **PoP `message_id` is derived (P9), in all five SDKs.** `derived_uuid(tag, input)` =
  `SHA-256(tag ‖ 0x00 ‖ input)[0..16]` with the RFC 9562 v4 version and variant bits forced;
  `message_id = derived_uuid("seam-pop-mid-v1", pop_nonce)`. The un-tagged form is gone; there is no
  dual `message_id`. KAT `kat-derived-uuid-001` (`27b131ae-bcc6-4466-ab32-1d0f896453b1`) and the
  `message_id` vectors are in `conformance/vectors.json`.
- **Record digest v4 only (P7).** `record_digest_v4` / `recordDigestV4` replace v2 and v3, which are
  deleted. v4 adds `DecisionSealed` tags 14-17 (`classification`, `participants_digest`,
  `trust_basis_commitment`, `auth_method`), all mandatory: an absent or empty one raises
  `RecordDigestStripError` naming the field and wire tag. Any `schema_version` other than 4 raises
  `UnsupportedRecordDigestVersion` (cannot-verify), never a false tamper verdict. `seam-verify` applies
  the same rule. `conformance/record_digest_v3_extended.json` is replaced by
  `conformance/vectors_extended.json`, vendored byte-identical from the runtime.
- **Commitment digest v3 and the self-attestation TCT (B3/B5), in all five SDKs and `seam-verify`.**
  `seam-commitment-digest:v3` length-prefixes every field and frames `supersedes` with a presence byte.
  A sealed commitment's TCT is an AITP self-attestation: `grants == ["aitp.attestation"]`, the digest in
  `ext["com.zer07labs.seam"]`, `iss == sub == aud`; a duplicate JSON key is refused. v2 is deleted.
- **Errors carry Seam's error class (P11).** `SeamRpcError.reason`, `.macp_code` (only on a `PROTOCOL`
  refusal, an open string so a future MACP code needs no SDK release) and `.retry_after` (seconds,
  from `RetryInfo` on a load-shed), read from `grpc-status-details-bin` with no new dependency. TS:
  `reason`, `macpCode`, `retryAfter`. **A policy refusal is now `PERMISSION_DENIED`**
  (`PermissionDeniedError`), not `FAILED_PRECONDITION`; tell it apart from `SCOPE_DENIED` and
  `FACT_ATTESTOR_REJECTED` by `reason`.
- **`IssueChallenge` sends `IssueChallengeRequest` (P3)**, not `google.protobuf.Empty`.
- **A challenge refused at capacity is retryable (AITP 0.15.0).** `IssueChallenge` refused because the
  runtime's nonce store is full arrives as `UnavailableError` with `reason` `CHALLENGE_REFUSED` and
  `retry_after` (TS `retryAfter`) read from `RetryInfo`, which is now documented as read on any status.
  Honour the delay and ask for a fresh challenge; it is not an identity failure. The SDK never retries.
- **`context_digest` is `seam.audit.context-provenance.v4` (B11).** `ContextBinding` gains
  `receipt_key_status` (tag 14; closed PascalCase `Current` | `Historical`, present exactly when
  `receipt_hash` is), carried unchanged by `resolve_context` / `resolveContext`. New helpers
  `context_digest_v4` / `contextDigestV4` (and `seam-verify`'s bundle check) frame it as the fifth
  receipt slot and raise `ContextProvenanceError` on an unpaired or out-of-vocabulary value. v1-v3 are
  not dispatched. The `record_digest_v4` vectors moved with the new `context_digest` input.
- **Session and decision ids (P4/P5).** New helpers `validate_session_id`, `is_valid_session_id`,
  `decision_id_for_session`, `parse_decision_id`, `DecisionId` (TS: `validateSessionId`,
  `isValidSessionId`, `decisionIdForSession`, `parseDecisionId`). A session id is a lowercase v4/v7 UUID
  or a 22-128 byte token from `[A-Za-z0-9_-]`; a decision id is `dec:{tenant}:{session}`. The runtime
  refuses any other session id; the helpers are opt-in, so the clients do not pre-validate.
- **Policy documents:** the vendor rule key is `rules["x-com.zer07labs.seam"]` (was `rules.seam`), and
  the runtime accepts policy `schema_version` 3 only. Docstrings updated.
- `seam.event.v1`: the event field manifest gains the four `DecisionSealed` fields above (106 fields).
- `verify/docs/seam-event.v1.md` and `evidence-bundle.v1.md` re-vendored, pinned @ runtime `main` `32f8196`
  (byte-identical to the freeze `1ac5de5`); `verify/fixtures/evidence-bundle/` re-captured from the pinned runtime.

## 0.47.0 — 2026-10-13

> **Breaking — offline verification of pre-#835-step-3 tenant history now fails.** Chain-head
> attestation dispatch is strict (seam-runtime #835 step 4): a tenant's attestation verifies under v2
> only, so every v1 tenant attestation the runtime minted before step 3 is refused by `seam-verify
> --issuer`, Python `verify_chain_head_attestation` and TS `verifyChainHeadAttestation`. Verify from a
> v2 anchor onward. There is no grace flag and no toggle. **The `tenant` argument is now required** in
> both SDKs (Python keyword-only `tenant=`, TS `tenant` on the attestation object), so a call that
> leaves it off raises `TypeError` instead of silently checking v1: pass the attestation's own tenant
> (`""` only for the system partition), or use the message form. Details under *Changed* below.

### Changed — strict chain-head attestation dispatch (seam-runtime #835 step 4, #255) — BREAKING
- **The attestation's own tenant selects exactly one framing.** Empty → v1 only (a v2 signature over
  `""` is refused); non-empty → v2 only (the step-1 v1 fallback, shipped in 0.46.1, is gone). Python,
  TS and `seam-verify` all apply it, mirroring seam-runtime #1303. A v1 attestation relabelled to a
  tenant, which 0.46.1 still verified, now returns `False` / `false` / a refusal.
- **`seam-verify chain --issuer`: the payload tenant must equal the envelope tenant.** An empty payload
  tenant under a named envelope (the old "tenant-unbound" legacy shape) is `ATTESTATION TENANT
  MISMATCH`, with or without `--strict`. The check now runs before the pin and signature, as in the
  runtime's verifier. **`tenant_unbound` is removed** — from `IssuerReport`, the `--json` output (top
  level and per tenant), the text output, the `--strict` refusal and `seam-verify bundle`.
- **`--from-anchor` and `--expect-anchor` attribute an anchor to its own signed tenant.** An untenanted
  anchor is v1 and stands for the `""` partition only; the sole-tenant fallback is gone. An anchor
  whose tenant has no chained event in the window is refused as `NO VALID ATTESTATION` (exit 2, was a
  usage error, exit 1). A window spanning several tenants is no longer a usage error under
  `--from-anchor`: the named tenant starts at its anchor, the rest from genesis. A full-event anchor
  whose payload tenant differs from its envelope's is refused (`ANCHOR SELF-CONTRADICTS`, exit 2).
- **`tenant` is required — Python `verify_chain_head_attestation(..., *, tenant)` and TS
  `verifyChainHeadAttestation(aid, { ..., tenant })`.** It defaulted to `""`, which let a caller who
  dropped it verify the v1 framing alone and never look at the tenant on the wire, so a v1 attestation
  relabelled to a tenant came back true. Leaving it off now raises `TypeError` in Python, is a type
  error in TS, and throws `TypeError` at runtime for JavaScript callers. `tenant: ""` stays valid and
  means the system partition (v1).
- **Python `verify_chain_head_attestation_message(issuer_aid, attestation)` (new)** verifies a
  `ChainHeadAttestation` message taking every field — the tenant included — from the artifact, and
  refuses one naming another issuer. In TS, pass the generated `ChainHeadAttestation` message to
  `verifyChainHeadAttestation` for the same effect.
- `verify_party_attestation` / `verifyPartyAttestation` docs: the attestation's `tenant` is signed (v2)
  since step 4, so a v1 attestation relabelled to a tenant comes back false from a step-4 runtime.
- **Library API:** `seam_verify::chain_anchored` takes the anchor's tenant
  (`chain_anchored(events, &anchor.tenant, len, head)`), and `IssuerReport` loses `tenant_unbound`.
- **Re-vendored from seam-runtime `feat/835-step4-refuse-v1-tenant` @ 460d163:** the
  `verify/tests/goldens/{attested_chain,payload_rewrite,two_tenant_chain}.jsonl` goldens (v2 tenant
  attestations; byte-identical at the branch's later 33a4e71), and `verify/docs/seam-event.v1.md`
  (pinned ahead at 33a4e71, as the step-1 pin was). The
  `verify/fixtures/evidence-bundle/` bundles were re-exported by the runtime's own exporter at that
  commit, since the 0.44.0 export carried v1 tenant anchors.
- **Conformance:** Python, TS and `verify/` each assert that the shared v1 vector, relabelled to a
  non-empty tenant, is refused and that a v2 signature over the empty tenant is refused, matching the
  runtime's new `conformance_drift` test. `conformance/vectors.json` is unchanged.

## 0.46.1 — 2026-10-12

### Added — chain-head attestation v2: the tenant inside the signature (seam-runtime #835 step 1, #144 part 2)
- **`seam-verify`, Python `verify_chain_head_attestation` and TS `verifyChainHeadAttestation` verify the
  v2 framing** — the v1 frames under `seam.audit.chain-head-attestation.v2`, then `frame(tenant)` — so
  relabelling a v2 attestation to another tenant breaks its signature. The rule mirrors the runtime's
  verifier exactly: an empty tenant verifies under v1 only; a non-empty tenant under v2, else v1. The v1
  fallback stays until the runtime's step 4, because every attestation minted today is v1 with the tenant
  outside the signature.
- **Python and TS take the tenant as a new optional argument** (`tenant=` keyword / `tenant` field),
  defaulting to empty, so existing calls are unchanged and still verify every v1 attestation. Pass the
  attestation's tenant once the runtime signs v2 (step 3): without it a v2 attestation returns `False`.
- `seam-verify`'s refusal of an attestation or anchor that verifies under neither framing now says it may
  be signed under a framing newer than this build, rather than asserting forgery alone.
- Pinned by `conformance/chain_head_attestation_v2_vector.json`, vendored verbatim from the runtime's
  extended vectors. `conformance/vectors.json` is unchanged. Go, Java and Kotlin have no attestation
  verifier, so nothing changes there.

## 0.46.0 — 2026-10-12

### Added
- **Per-vote reason on the one-shot path** (seam-aegis#119, seam-runtime #804/#851): Python `run_decision` (sync
  and aio) and TS `runDecision` accept `(agent, value, reason)` triples in `votes`, mixed freely with the existing
  `(agent, value)` pairs, and send `Vote.reason`. A pair or an empty reason sends none, byte-identical to before.
  The runtime requires a reason on every vote when the policy sets `rules.seam.capture_dissent`, and refuses the
  whole decision otherwise. TS exports the `RunDecisionVote` type.
  A malformed entry now raises `TypeError` before any RPC. Previously, Python failed while unpacking a 3-tuple and
  TS silently dropped a third element. In Python each vote must be a sequence (tuple, list or similar), not a
  generator or set.

## 0.45.1 — 2026-10-11

## 0.45.0 — 2026-10-11

### Added — enrolment proof helpers and REST form in Go, Java and Kotlin (#214)
- **Go, Java and Kotlin callers can now produce the `pop` that tenant-scoped enrolment requires**
  (seam-runtime #1164 enforces proof-of-possession). Until now these SDKs exposed only the raw signer
  (`EnrollPopSign` / `enrollPop`). They now match Python's `Agent.enrolment_proof` / `EnrollProof.to_rest()`
  and TypeScript's `Agent.enrolmentProof` / `enrollProofToRest`:
  - Go: `EnrolmentProof(seed, tenant, namespace)` (defaults to now and a fresh nonce) and
    `EnrollPop(seed, tenant, namespace, issuedAtMs, nonce)` return an `EnrollProof`. `ToREST()` returns an
    `EnrollProofREST` that marshals to `{"issued_at_ms","nonce","signature"}`. `NewEnrollPopNonce()` is also new.
  - Java: `SeamCrypto.enrolmentProof(seed, tenant, namespace[, issuedAtMs, nonce])` returns a
    `SeamCrypto.EnrollProof` record. Kotlin: `SeamCrypto.enrolmentProof(seed, tenant, namespace, issuedAtMs = now,
    nonce = fresh)` returns an `EnrollProof`. On both, `toRest()` gives an ordered map
    (`issued_at_ms`, `nonce`, `signature`), and `newEnrollPopNonce()` is also new.
  - In every language the subject AID is derived from the seed, the signature stays raw 64 bytes for gRPC,
    and the REST form encodes it as unpadded base64url. New tests check each helper against
    `conformance/enroll_pop_v1_payload_vector.json`, which is still byte-identical to the runtime's fixture. They
    compare the raw signature, the base64url signature and the serialized REST JSON.

### Added — optional tenant on place/release legal hold (runtime #1037; #198)
- **`place_legal_hold` / `release_legal_hold` (Python) and `placeLegalHold` / `releaseLegalHold` (TS)
  take an optional `tenant`**, sent as the `x-seam-tenant` gRPC metadata / header. Name it on a
  preemptive hold (a decision id not yet sealed) so the hold's audit entry is tenant-bound. No proto
  change. The runtime refuses an unenrolled or mismatched tenant (`PERMISSION_DENIED`) and a
  present-but-empty one (`INVALID_ARGUMENT`); the SDK sends `""` as given rather than dropping it.
- **Omitting `tenant` sends exactly the request it sent before** — no metadata kwarg (Python), no
  `headers` call option (TS). Additive; no existing call changes. Go, Java and Kotlin expose no
  legal-hold wrapper, so there is nothing to change there. The Python asyncio client has no admin
  surface either.

### Added
- **Create an agent identity in Go, Java and Kotlin (#201).** Each shim gains an `Agent` (32-byte seed → AID;
  `toString`/`String`/every Go `fmt` verb print the AID, never the seed) with CSPRNG generation — Go
  `crypto.GenerateAgent()` / `crypto.NewAgent(seed)`, Java/Kotlin `Agent.generate()` / `Agent(seed)` — and the
  schema-v1 bootstrap file Python owns: Go `identity.CreateIdentityFile(path, agentID, tenant, endpoint) (path,
  aid, error)` / `identity.LoadIdentityFile(path)` (`""` reads `$SEAM_BOOTSTRAP_FILE`); Java/Kotlin
  `IdentityFile.create(path, agentId, tenant, endpoint)` → `Created(path, aid)` / `IdentityFile.load(path?)`.
  Same write as Python: an `O_CREAT|O_EXCL|O_NOFOLLOW` 0600 temp sibling (JVM: `CREATE_NEW` + `NOFOLLOW_LINKS`
  + POSIX attribute, re-applied by path since NIO has no `fchmod`), fsync, hard-link publish that refuses any
  existing path including a symlink, unlink, directory fsync. The seed is never returned. Errors are a typed
  `IdentityFileError` (Go `*identity.IdentityFileError`; JVM an unchecked `RuntimeException`).
- **The `seam-request-call-v1` credential and its bound-agent default in Go, Java and Kotlin (#202).** New
  `RequestSigPayload`/`RequestSig`/`BodyDigest` (Go) and `requestSigPayload`/`requestSig`/`bodyDigest`
  (Java/Kotlin `SeamCrypto`), pinned by `conformance/request_sig_payload_vector.json`. These shims have no
  client, so the #202 rule lives on a transport-agnostic `RequestCredentials` (bound agent + a caller-supplied
  ticket source): `Metadata`/`metadata(credential, rpcFullName, resourceId, body)` signs with the explicit
  credential if given, else the bound agent, else returns no headers.

### Added
- **`seam-verify bundle <DIR> --issuer <AID>` (#225; runtime #806).** The published verifier checks a
  `seam-evidence-bundle.v1` directory end to end, in the spec's order, refusing at the first failure: the
  manifest (format, the pinned issuer, every listed file's SHA-256 and size, required and paired members,
  `disclosed` against `files`), the window exactly as `chain --issuer --from-anchor --strict`, the
  decision's chained `DECISION_SEALED` and checksum, the Commitment's TCT and `seam-commitment-digest:v2`,
  the issuer's `seam.evidence-binding.v1` signature, and the disclosed `context.json` / `policy.json`
  against the chained digests. Withheld items are printed. Exit 0 / 1 / 2 as for `chain` and
  `erasure-cert`; `--json` is supported. Library: `seam_verify::verify_bundle`.
- `verify/` now implements `seam-commitment-digest:v2`, `seam-explanation-digest:v1` and Seam TCT
  verification (`seam_verify::commitment`), held to `conformance/commitment_digest_v2_vector.json` and the
  `vectors.json` `tct` block. Still no Seam crate in its dependency tree.
- `verify/docs/evidence-bundle.v1.md` is a pinned verbatim copy of the runtime spec (@ 8a65349), checked by
  `scripts/check_vendored_spec.py` (the `spec-pin` CI job) like `seam-event.v1.md`.
- `verify/fixtures/evidence-bundle/`: four bundles written by the runtime's own exporter (full, no
  disclosures, crypto-shredded, another issuer), which also verify under the runtime's internal oracle.
  CI verifies `full/` with the shipped binary.

### Added — create an agent identity in TypeScript (#201)
- **TypeScript closes the last #201 gap.** `Agent.generate()` makes an agent from 32 CSPRNG bytes
  (`crypto.getRandomValues`). `createIdentityFile(path, { agentId, tenant, endpoint })` returns
  `{ path, aid }` and never the seed. `loadIdentityFile(path?)` reads `$SEAM_BOOTSTRAP_FILE` when no path is
  given and returns a `LoadedIdentity { agent, agentId, tenant, endpoint, aid }`. Its `toString`,
  `util.inspect` and `JSON.stringify` never print the seed. Every failure throws `IdentityFileError`, with
  Python's messages. All four are exported from the package root, matching Python's root exports.
- The write matches Python's: an `O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW` 0600 temp sibling, `fchmod` 0600,
  `fsync`, a hard-link publish that refuses any existing path including a live or dangling symlink, unlink,
  and a directory `fsync`. The calls are synchronous, like Python's. The file bytes are Python's
  `json.dumps(indent=2) + "\n"`, including its `\uXXXX` escape of non-ASCII, so files written by either SDK
  are interchangeable. `ts/tests/fixtures/identity_v1_python.json` was written by Python's
  `create_identity_file`. A TS test checks that it loads with the AID Python derived, and that the TS
  writer produces the same bytes for the same seed.
- One deliberate difference from Python: on load, a required field must be a non-empty **string**, as in
  Go. Python would `str()` a non-string such as a number. Every writer emits strings.

### Added — event re-drive by reference (runtime #1176, train 0.45.0)
- **`SeamAdminClient.redrive_events(tenant, from_seq, *, to_seq=None, event_id=None)`** (Python) and
  **`redriveEvents(tenant, fromSeq, { toSeq?, eventId? })`** (TS) wrap the new `SeamEvents.RedriveEvents`: re-emit
  existing outbox events named by their coordinates (a DLQ letter's `tenant`/`seq` headers, a range of at most
  1000 seqs, or one seq cross-checked by `event_id`). Returns one `RedriveOutcome` per seq (`redriven` |
  `not_found` | `pruned` | `not_redrivable` | `event_id_mismatch`). Needs the new `events:redrive` operator scope.
- **`EVENT_REDRIVEN`** (seam.event.v1 tag 26, advisory, unchained) arrives on `stream_events` / `streamEvents`;
  `event_redriven.event` is the original outbox row's bytes verbatim (decode with `ev.SeamEvent.FromString`).
  TS exports `EventRedriven`/`RedriveOutcome` and their schemas.
- **`seam-verify`** lists `EVENT_REDRIVEN` as an advisory, modelled kind: `--strict` accepts a stream carrying it,
  and the wrapped copy is never walked as a link (the original is verified where it sits).

## 0.44.0 — 2026-10-10

### Changed — BREAKING: `seam-commitment-digest:v2` (runtime #1255, #802/#804; #227)
- **The commitment digest is v2 in all five SDKs; v1 is deleted, not dual-verified.** v2 binds two more
  fields after `trust_basis`: `committer` (the verified AID that committed) and the 32-byte
  `seam-explanation-digest:v1` of the sealed explanation. A TCT minted by a pre-0.44 runtime no longer verifies;
  under the pre-GA no-backward-compatibility policy deployments are recreated, so none survives.
- **The sealed explanation is verified, not just carried.** `Commitment` gains `committer`,
  `explanation_digest` and `explanation` (`ExplanationEntry`: kind, participant, proposal_id, value, reason,
  optional `confidence`, optional `rationale_ref`). Verification recomputes the explanation digest from the
  entries and requires it to equal the published one before binding it; an unknown kind or a non-canonical
  confidence (NaN, ±inf, outside [0, 1], `-0.0`) fails closed. An absent confidence and a stated `0.0` are
  different bytes.
- New: `explanation_digest(entries)` (Python), `explanationDigest` (TS, Go `ExplanationDigest`, Java/Kotlin).
  Python `commitment_view(c)` / TS `commitmentView(c)` turn a served proto `Commitment` into the verifier's
  input; `verify_decision` uses it. Go, Java and Kotlin `Commitment` types gain the same fields (Java's record
  no longer has a 6-argument constructor).
- Vectors: `conformance/vectors.json` (`tct` block) and the new `conformance/commitment_digest_v2_vector.json`
  are copied verbatim from the runtime; `conformance/tct_exp_extended.json` is re-emitted under v2.

### Fixed
- **`verify_decision` / `verifyDecision` take `credential=`.** The proof fetch inside it is the subject-scoped
  `GetCommitmentProof`, so a credential-only partner calling it directly on an unbound client could not verify.
  The credential is passed through (Python sync + aio, TS); omitted, the bound agent is used, as since 0.43.3.

## 0.43.3 — 2026-10-10

### Added
- **Create an agent identity (Python, #201).** `Agent.generate()` makes a new agent from 32 CSPRNG bytes.
  `create_identity_file(path, *, agent_id, tenant, endpoint) -> (path, aid)` generates one and writes it as a
  schema-v1 bootstrap file (`{version, seed_hex, agent_id, tenant, endpoint}`, the shape seam-agent-core's
  `from_bootstrap` has always read): mode 0600 whatever the umask, `O_CREAT|O_EXCL|O_NOFOLLOW` temp file,
  `fsync`, then a hard-link publish that refuses any existing path, symlinks included. The seed is never
  returned. `load_identity_file(path=None)` reads it back (or `$SEAM_BOOTSTRAP_FILE`) into a
  `LoadedIdentity` holding an `Agent`. The SDK now owns this schema; adapters delegate to it.
- **A client bound to an `Agent` sends the request credential by default (Python + TS, #202).**
  `SeamClient(channel, agent=...)` / `SeamClient.connect(target, agent=...)` (sync and aio), and
  `new SeamClient(transport, session, { agent })` / `SeamClient.connect(baseUrl, { agent })` in TS, attach that
  agent's `seam-request-call-v1` credential on all 16 subject-scoped verbs when the call passes no
  `credential=`; an explicit `credential=` still overrides it. Unbound clients are unchanged (opt-in per call).

## 0.43.2 — 2026-10-10

## 0.43.1 — 2026-10-10

### Fixed
- **A release commit no longer drifts the citation gate.** Retitling the CHANGELOG inserts lines near the top,
  which moved every `CHANGELOG.md:N` citation in COMPATIBILITY.md / DECISIONS.md / PROGRESS.md; once the drift
  outran the gate's slack the release commit went red, and publish.yml refuses a red tag, so 0.43.0 never
  published. `scripts/retitle_changelog.sh` now shifts those citations in the same commit
  (`scripts/shift_changelog_citations.py`, also usable by hand after adding an entry). A verifier test temp-file
  collision that failed `expect_anchor_catches_a_genuine_truncation` on the same commit is fixed too.

## 0.43.0 — 2026-10-09

### Added
- **Vote reason** (#207, seam-runtime #804/#1201): Python `submit_vote(..., reason=...)` (sync and aio) and TS
  `submitVote(..., usage, { reason })`. The reason is sealed into the vote envelope; empty means none. The runtime
  bounds it and requires it when the policy sets `rules.seam.capture_dissent`. `Vote.reason` reaches readers
  through the generated stubs.
- **Legal-hold release grace on `ListLegalHolds`** (seam-runtime #1186/#1222): the listing now also returns holds
  released inside the deployment's release grace, each with `released_at` / `purge_eligible_at`, and the response
  carries `release_grace_millis`. The fields reach callers through the generated stubs, and the wrappers are
  unchanged. **A caller that treats every row as a live hold must now skip rows with `released_at` set.**

## 0.42.0 — 2026-10-09

## 0.41.0 — 2026-10-08

## 0.40.1 — 2026-10-08

### Breaking
- **`ReportOutcome` requires a stable `idempotency_key`** (#209, seam-runtime #1154). Once the runtime enforces
  it (#1166), every call without a key is refused. Python: `report_outcome(..., idempotency_key=...)` is
  keyword-only and required, on sync and aio. TS: `reportOutcome(id, correct, { idempotencyKey, verifiedBy? })`.
  The old third positional `verifiedBy` moved into the options object, so a string there cannot silently
  become the key. The key must be 1–128 printable ASCII characters and is checked before any RPC.
  **Keep it stable per logical outcome:** a retry reuses it (a no-op that returns the original response),
  while a correction or a second reporter needs a new one. Never use a random value per attempt. It is stored
  durably, so keep personal data out of it.
- **TS `enrollTenant(subjectAid, tenant, namespace, pop?, opts?)`** takes the new `pop` before `opts` and is
  now `async`.

### Added
- **`ReportOutcome` accepts the request credential** (`credential=`; the digest covers the whole message), so it
  works on header-denied planes such as partner.
- **Enrolment proof-of-possession** (#205, seam-runtime #1157). `Agent.enrolment_proof(tenant, namespace)` /
  `Agent.enrolmentProof(...)` signs `seam-enroll-pop-v1` with the AID's own key. Pass it as `pop=` to
  `enroll_tenant` / `enrollTenant`. It is **required for tenant-scoped operator tokens** once the runtime enforces
  it (#1164); fleet tokens may omit it. Payload and sign helpers exist in all five languages, pinned by
  `conformance/enroll_pop_v1_payload_vector.json`.

### Changed
- **`authorize()` signs `call_sig` v3** (#197, runtime #1125). The signature now also covers `subject`,
  `subjects` (in the order sent), `client_request_id`, `session_id` and `features`, so a captured
  signature can't be replayed with a different attribution. The runtime tries v3 first and still
  accepts v2 for two published SDK minors after this one, then refuses it.
  **Upgrade before then:** an older SDK will stop authorizing.
- New public helpers: Python `call_sig_v3` / `call_sig_v3_payload`; TS `callSigV3` / `callSigV3Payload`;
  Go `crypto.CallSigV3` / `CallSigV3Payload`; Java and Kotlin `SeamCrypto.callSigV3` / `callSigV3Payload`.
  All are pinned by `conformance/call_sig_v3_payload_vector.json`. The v2 helpers stay exported for now.

### Added
- **`ListLegalHolds` admin verb** (#206, runtime #1060): Python `SeamAdminClient.list_legal_holds(tenant=, cursor=,
  limit=)` and TS `SeamAdminClient.listLegalHolds({tenant, cursor, limit})` each return one page plus `next_cursor`.
  An empty `tenant` filters the reserved legacy tenant `""`; omit it for no filter.

### Fixed
- **Releases publish again.** v0.39.2 and v0.39.3 were tagged but never published (#204, #208): CI on
  `main` was red because the runtime added two `seam.event.v1` fields (`SeamEvent.tenant_seq`, tag 25;
  `AuthorizeEvaluated.subject_digests`, tag 11) and the field gate refused them, as designed. Those two
  versions stay unpublished, and so does v0.40.0, which was tagged off the same red `main` while this was
  in review. The next runtime version carries the fix.
- **`seam-verify` keeps `tenant_seq` and `subject_digests` in an event's identity.** Both are decoded on the
  protobuf and JSON transports and kept in the canonical re-encode that dedup keys on. Before this, two advisory
  events that differed only in those fields re-encoded to the same bytes, and dedup dropped one of them.
  Neither field is sealed, so neither is verified. The Python and TS SDKs expose both through the
  generated stubs only.

## 0.40.0 — 2026-10-08

## 0.39.3 — 2026-10-08

## 0.39.2 — 2026-10-08

## 0.39.1 — 2026-10-08

## 0.38.0 — 2026-10-07

## 0.37.0 — 2026-10-07

## 0.36.0 — 2026-10-07

## 0.35.0 — 2026-10-06

## 0.34.0 — 2026-10-06

## 0.33.7 — 2026-10-06

## 0.33.6 — 2026-10-06

## 0.33.5 — 2026-10-06

### Added — `ErasurePreview.subject_enrolled` (seam-runtime #951)

- **`preview_erasure`/`previewErasure`** now also carries `subject_enrolled` on its returned
  `ErasurePreview` — directory state only: whether `subject` currently has an active
  (non-revoked) enrollment in the request's `tenant`. Independent of the three record lists:
  `false` for a revoked AID that still has records, and always `false` for `on_behalf_of`
  subjects (never enrolled); absent on servers predating it. No client code change was needed —
  both `preview_erasure` and `previewErasure` already return the full generated `ErasurePreview`
  message rather than reconstructing one, so the field was already reachable the moment the
  stubs regenerated; this entry and the manifest line are the decision record, not new wiring.

### Added — `verify_party_anchor`/`verifyPartyAnchor` tenant (seam-sdk #172, seam-runtime #922)

- **`verify_party_anchor`/`verifyPartyAnchor`** gain an optional `tenant` (Python: keyword-only
  `tenant: str = ""`; TypeScript: inline `opts.tenant?: string`), forwarded to
  `VerifyAnchorRequest.tenant` — already additive on the wire (`seam-runtime` #903 Phase 3).
  Omitted, it sends `""` — byte-identical to every existing caller's wire bytes. The write side
  this pairs with needs no new SDK parameter: `register_party`/`registerParty` already bind a
  tenant from the calling operator's own token claim (`seam-runtime` #903 Phase 1), never a
  request field — pass that same tenant here to verify an anchor for a party registered under
  it; a fleet-wide (no-tenant-claim) operator is refused at registration time. `Anchor` itself
  carries no tenant of its own, unlike `ChainHeadAttestation` (used by the sibling
  `verify_party_attestation`, whose tenant lives inside the attestation message instead) — so
  this tenant is a sibling argument/option on the request, not a field of the anchor. Go, Java
  and Kotlin need no change: callers there already set `VerifyAnchorRequest.tenant` directly on
  the generated stub.

## 0.33.4 — 2026-10-06

## 0.33.3 — 2026-10-06

## 0.33.2 — 2026-10-05

### Changed — pinned-key admission proof timestamp: big-endian i64 → ASCII-decimal (#105)

**This is a breaking change to the wire format of the AITP pinned-key presentation, and it is
held behind the release gate until the runtime side is ready — see the deploy-ordering note
below.**

`aitp-handshake` 0.4.1 → 0.11.0 fixed the RFC-AITP-0002 §3.1 erratum (spec issue #17): the
`build_presentation` preimage's timestamp slot was an 8-byte big-endian `i64`
(`timestamp.0.to_be_bytes()`), which the AITP reference verifier (`aitp-verifier-py`) has never
accepted — it has always required the UTF-8 bytes of the timestamp's base-10 decimal string
(`timestamp.0.to_string()`), matching how `message_id` was already encoded. The big-endian form
was a bug in this SDK, not a prior convention, and it is now corrected in all five shims (Python,
TypeScript, Go, Java, Kotlin). The domain separator (`aitp-pinned-key-v1\0`) is unchanged, so the
two encodings are distinguishable only by trying both — not by a version tag.

Nothing else in the admission presentation moves: `sender_aid`, `message_id`, `timestamp`, and
every TCT/record-digest/chain-head-attestation value are byte-identical before and after. The
commitment-digest length prefixes (a separate, unrelated 8-byte big-endian encoding inside
`seamCommitmentDigest`) are untouched — they are a length frame, not a timestamp, and the two are
easy to conflate in Java and Kotlin where the lines are textually near-identical.

`conformance/vectors.json`'s `admission.presentation.descriptor.proof` is the one value this
changes; it was spliced in place rather than regenerated (this repo is not the vector's author —
seam-runtime's emitter is, and its atomic follow-up PR will byte-diff a freshly emitted vector
against this one).

**Deploy ordering**: `contract/wire-framing.json`'s `supported` moves 2 → 3 in this same change,
which makes `release-on-runtime.yml` refuse to tag any SDK release until the runtime dispatches
`wire_framing_version: 3` — i.e. until the runtime's own dual-accepting verifier has landed on
`main` and republished. Merging this change does not by itself publish an SDK that mints
ASCII-decimal proofs against a runtime that only verifies big-endian ones.

### Added — `supersedes` on the commit path (#141)

- **`submit_commit`/`submitCommit` accept an opt-in `supersedes`**, naming the commitment id the
  decision being submitted replaces. Python: `supersedes: Optional[str] = None` keyword (sync and
  async, kept argument-for-argument identical). TypeScript: `SubmitCommitOptions.supersedes`,
  alongside `credential` — not folded into the shared `CredentialedCallOptions`, for the same
  reason `credential` isn't.

  `CommitRequest.supersedes` is EXPLICIT PRESENCE on the wire, like `confidence`/`rationale_ref` on
  `submit_evaluation`: omitting it is absence, never `""`. It is forwarded on the request path
  only — the server's own internal R13 supersession always takes precedence over a client-supplied
  value if both are set, so this is a hint, not a guarantee. Mirrors the read-side
  `Commitment.supersedes` (already exposed via `get_commitment_proof`/`getCommitmentProof`), now
  with a write-side counterpart. Go, Java and Kotlin have no commit-path client to wire this into
  (crypto shims only — an ergonomic client over the generated transport is a follow-up, same scope
  line the per-request credential drew).

  Closes the limitation `seam-docs`' partner doc set tracked at §15: the documented workaround
  (registering the superseded id as `Value` context) is no longer necessary.

### Changed — extend the `freshly_sealed` doc discipline to `DecisionResponse` (#160)

- **`collective_outcome_of`/`collectiveOutcomeOf`'s docs now state the freshness rule for
  `DecisionResponse`, not only `SessionStep`.** `seam-runtime#817` fixed a bug where
  `RunDecision`'s `collective_outcome`/`participant_verdicts` described the new call's votes
  rather than the stored record on an idempotent resubmit or a lost concurrent-seal race; both
  fields are now present only when THIS call's own write produced the returned `decision_id`.
  `seam-sdk` already documented this exact discipline for `SessionStep` (added for
  `seam-runtime#561`) but had no equivalent text for `DecisionResponse`, even though the decoder
  accepts both message types. Doc-only — no decoding logic changed.
- **`policy_enforcement`'s docs now distinguish the verb-scoped rule from the freshness
  condition.** Its "accompanies the immediate `RunDecision` response only" statement is true but,
  read carelessly, could imply all three fields on an immediate response are symmetric. After
  `#817` they aren't: `collective_outcome`/`participant_verdicts` carry a second, narrower
  freshness condition that `policy_enforcement` does not.

### Added — `verify/`: a truncation check, conditional on an independently-held anchor (#140)

- **`chain --issuer <AID> --expect-anchor <FILE>`.** A stream cut at the tail is internally
  consistent and verifies green **on its own** — that is a property of hashing, not a gap
  `chain`/`chain_anchored` can close by themselves, which is why this ships as a separate flag
  rather than something either of them does automatically. `--expect-anchor` takes a LATER anchor
  the caller fetched independently (e.g. one element of `GET /v1/anchors`, live since
  `seam-runtime#422`; this crate still makes no network call of its own) — it never needs to appear
  in the stream under test. Same validation `--from-anchor` already gets (parsed, pinned,
  signature-verified, refused if vacuous) before it is trusted.

  A window that does not reach as far as the anchor attests is refused as **TRUNCATED STREAM**. One
  that reaches far enough but disagrees with the anchor's head at that position is refused as an
  **ANCHOR DIVERGENCE** — reaching far enough is not the whole claim, since a cut-and-spliced tail
  can be made exactly as long as the real one; the check pins the head at the overlapping position
  too, the same way `verify_authenticity_anchored` already does for an attestation found IN the
  stream. A caller who supplies no anchor is in the position this crate was always in — unchanged.

  `COMPATIBILITY.md` §5 and `python/tests/test_retracted_claims.py` are updated in the same change:
  the capability is real but conditional, and the doc states both halves — what it now does, and
  what is still unchanged without an anchor — rather than letting either overclaim.

### Added — `revoke_tenant` / `revokeTenant` (seam-sdk #173, seam-runtime #951)

- **`revoke_tenant`/`revokeTenant`** — soft-delete a subject AID's enrollment, the inverse of
  `enroll_tenant`/`enrollTenant`: `SeamAdmin.RevokeTenant` on the wire, taking just
  `subject_aid` and returning nothing. The durable row is tombstoned (never deleted), the
  in-memory binding is evicted with no restart, and a `tenant_revoked` entry is chained.
  Idempotent: revoking an already-revoked AID succeeds. An AID with no enrollment row AND no
  live `enroll:` chain entry gets `NotFoundError`; a tenant-scoped operator gets the same
  success as a re-revoke instead, so the error can't be used to probe another tenant's AIDs. A
  chain-only enrollment (a chain entry with no row) is revoked the same as any other. Requires
  the `tenant:revoke` operator scope. Go, Java and Kotlin have no admin-surface client to wire
  this into (crypto shims only, by design).

## 0.22.0 — 2026-10-02

## 0.21.0 — 2026-10-02

## 0.20.0 — 2026-10-01

## 0.19.4 — 2026-10-01

## 0.19.3 — 2026-10-01

## 0.19.2 — 2026-10-01

### Changed

- **`AUTHORIZE_EVALUATED` outbox rows now carry keyed commitments, not bare hashes** (seam-runtime
  #484). On the durable event row, `tool_input_digest` and `subject_digest` become
  `hmac-sha256:<kid>:<hex>` over `put(domain) ‖ put(tenant) ‖ put(value)`. A bare `sha256(subject)`
  was a set-membership oracle — an end-user identifier has a small, enumerable preimage space, so
  anyone holding a row could confirm a guess at the identifier by brute force. Keying removes that,
  wherever the deployment's issuer seed is secret (i.e. not under `SEAM_DEV_INSECURE`, where the
  derived key is public and these fields conceal nothing).

  **No SDK client surface changes shape, and the request side is untouched.**
  `AuthorizeRequest.tool_input_digest` is still `sha256:<hex>` over the RFC 8785 (JCS) canonical
  input and is still exactly what `call_sig` covers. The two constructions are deliberately
  different and must not be compared to each other.

  **What a stream consumer must change.** Legacy rows are never backfilled, so a pre-cutover
  `subject_digest` will never equal a commitment written after it: a query spanning the deploy
  returns nothing rather than erroring. Partition at the cutover and join on `authorize_id`. The
  same applies to an SDK handle-log join — the handle log records the *request-side* digest, which
  this change does not touch, so it no longer equals the value on the corresponding outbox row.
  Pre-cutover rows also stay brute-forceable permanently; an outbox row is append-only.

  `verify/` is unaffected in behaviour: it reads both fields as opaque strings for the dedup
  identity and never parses their prefix. `verify/docs/seam-event.v1.md` and
  `verify/proto/seam/event/v1/seam_event.proto` are refreshed to say so.

- **`seam-sdk` is co-installable with CrewAI again — no change on our side was needed.** `crewai`
  1.15.21 (2026-09-09) widened `opentelemetry-exporter-otlp-proto-http` from `~=1.42.0` to
  `<2,>=1.42`, so it now takes OpenTelemetry's `protobuf<7` lift and shares a virtualenv with this
  SDK's `protobuf>=7.36.1` floor. `COMPATIBILITY.md` §4a's row reads `compatible`, and
  `seam-adapters` consumers no longer need the two-virtualenv split for CrewAI.

  **This needs `crewai>=1.15.21`.** 1.15.20 and below still pin the exporter tightly and are
  unchanged. Note also that [crewAIInc/crewAI#7103](https://github.com/crewAIInc/crewAI/pull/7103) —
  the upstream PR this repo had been tracking as the fix — **is still open**; the pin widened
  through some other change, which is why the scheduled resolution probe measures the state rather
  than watching that PR. Tracked as seam-sdk#48.

### Added

- **`get_escalation` / `getEscalation`** (seam-runtime #517) — read back one ESCALATE verdict by
  the `authorize_id` its `authorize()` result returned: `SeamAuthorization.GetEscalation` on the
  wire, taking an `EscalationRef` and returning an `EscalationView` (tenant, namespace, the
  verified `agent_aid`, the asserted `agent_id`, `tool_name`, `tool_input_digest`, `reason`,
  `policy_version`, `client_request_id`, `occurred_at`). `NOT_FOUND` for an ALLOW/DENY/TRANSFORM
  id, for an id outside this caller's `(tenant, namespace)` scope, or for a retention-pruned
  escalation (`SEAM_ESCALATION_RETENTION_MILLIS`, 30 days by default) — all three read the same
  uniform refusal. There is no list verb: holding scope must not imply the ability to enumerate a
  namespace's escalations. Same authorization as any other subject-scoped read; carrying the
  caller's identity to it is `plans/request-credential.md`'s per-request credential, wired in
  below.

- **The per-request credential (`seam-request-call-v1`, #508)** — an opt-in, per-call `credential`
  argument on every subject-scoped verb, carrying the caller's identity in band alongside an
  already-admitted ticket. This is the sound posture on a deployment that strips `x-seam-subject`
  at its edge (`SEAM_SUBJECT_HEADERS=deny`, seam-runtime #710): a client-asserted header is no
  longer trusted there, so a subject-scoped call needs its own proof of possession instead.

  Wired into all 15 subject-scoped verbs, in Python (sync and async) and TypeScript:
  `open_session`/`openSession`, `submit_proposal`/`submitProposal`, `submit_vote`/`submitVote`,
  `submit_evaluation`/`submitEvaluation`, `submit_objection`/`submitObjection`,
  `submit_commit`/`submitCommit`, `submit_approval_request`/`submitApprovalRequest`,
  `submit_ballot`/`submitBallot`, `cancel_session`/`cancelSession`,
  `expire_session`/`expireSession`, `session_status`/`sessionStatus`,
  `get_decision`/`getDecision`, `replay_decision`/`replayDecision`,
  `get_escalation`/`getEscalation`, `get_commitment_proof`/`getCommitmentProof`. Deliberately
  **not** wired into `report_outcome`/`reportOutcome` (it does not defend against replay and would
  duplicate a durable outbox record) or the tombstoned `resume_session` (moved to the management
  plane). `run_decision`/`authorize`/`RunDecision`'s own AITP presentation already proves identity
  in-body.

  `credential: Optional[Agent] = None` (Python) / `credential?: Agent` (TypeScript) is additive and
  keyword-only/optional everywhere it is accepted: a caller that never passes it is unaffected — no
  metadata is sent, and behavior is byte-for-byte what it was before this entry. When supplied, the
  SDK reuses the same cached/admitted ticket `authorize()` would for that agent (never minting a
  second one) and signs Ed25519 over `frame(domain) ‖ frame(ticket) ‖ frame(rpc_full_name) ‖
  frame(resource_id) ‖ frame(body_digest)` — a fresh domain tag (`seam-request-call-v1`), distinct
  from `authorize()`'s own `seam-authorize-call-v2`, so a captured credential of one kind is never
  spendable as the other. `resource_id` carries the verb's id for the 5 bodyless reads
  (`GetDecision` and friends); a bodied verb leaves it empty and binds the whole serialized request
  message instead — binding `rpc_full_name` is what stops a captured signature for one verb being
  re-pointed at a more privileged one over the same ticket and resource id (e.g. `GetDecision` →
  the decrypted `GetCommitmentProof`).

  On the wire: `x-seam-ticket-bin` + `x-seam-call-sig-bin` (gRPC, raw bytes as metadata — Python's
  `grpc` library base64-encodes `-bin` keys itself) or `x-seam-ticket` + `x-seam-call-sig` (HTTP,
  base64 explicitly, since TypeScript's Connect-RPC transport does not do that encoding for the
  caller). `python/seam_sdk/crypto.py`'s `request_sig_payload`/`request_sig` and
  `ts/src/crypto.ts`'s `requestSigPayload`/`requestSig` are pinned byte-exact against the runtime's
  own implementation by `conformance/request_sig_payload_vector.json` (9 cases, no bless mode — a
  mismatch there is a wire contract break, not a vector to regenerate).

- **`verify/` now discloses unverified CONTENT — a link whose `kind` it cannot model** (seam-sdk
  #130). `seam-event.v1` §Versioning, refreshed in the same commit as #484, makes this a MUST for
  any verifier claiming recompute coverage: an unmodelled `kind` carrying `digest`/`checksum` is
  still a link and MUST be verified and folded into the running head — but its digest cannot be
  recomputed from a payload the consumer cannot parse, so such events MUST be disclosed as
  unverified content and MUST NOT be folded into a green claim.

  The linkage half already held by construction (chained-ness keys on field presence, never on
  `kind`). The content half was not expressible: the report printed `links checked` and `records
  recomputed` and nothing between them. **The natural reading of that gap is wrong** — `links`
  minus `records recomputed` is already non-zero on a perfectly healthy stream, because
  `AUDIT_ENTRY` / `ERASURE_CERTIFICATE` / `CHAIN_HEAD_ATTESTATION` are chained kinds that
  legitimately never recompute and v1 `DECISION_SEALED` records are link-only by schema. A reader
  doing the subtraction could not tell a kind the verifier models and chooses not to recompute from
  a kind it could not parse at all, which is the precise distinction the clause asks to be
  disclosed.

  `chain` now reports it directly, in both modes and **including the zero** — a coverage line that
  vanishes when empty cannot be told apart from a build that never measured it:

  ```
    unverified content: 2 link(s) of unmodelled kind: GRAPH_COMMIT, RETENTION_HOLD (first seq 2)
  ```

  Under `--json`, two additive keys: `unverified_content` (a count) and `unmodelled_kinds` (the
  distinct names, sorted and deduped). No existing key changed.

  **`--strict` is deliberately NOT overloaded.** The spec permits refusing such a stream (a MAY)
  and requires disclosing it (a MUST). Overloading `--strict` — whose documented meaning is the
  narrower "non-advisory events carrying no chain fields at all" — would turn an additive,
  spec-blessed upstream change into a hard refusal inside someone's audit pipeline the day the
  runtime adds a kind. The number is disclosed on stdout and in the JSON, so a caller who wants
  that refusal can have it; reversing this is a one-line change if a consumer asks for it.

  `wire::MODELLED_KINDS` is pinned to the vendored spec's full `enum EventKind` by a new tripwire,
  the twin of the existing ADVISORY one. This matters because the counter is fail-safe against
  *omission* — a kind nobody added is correctly disclosed — so nothing would otherwise go red when
  the spec grows one, and the first person to notice would be an auditor reading a coverage number
  rather than a maintainer reading a red build. The trigger is the vendored-copy refresh, and the
  remedy is a DECISION (model the payload, or record why not), never a one-line append.

- **`SeamRpcError.trailing_metadata()` — status details reach the typed error (Python).** Server
  trailing metadata is now lifted onto every typed `SeamRpcError` as a tuple of `(key, value)` pairs.
  This is where `grpc-status-details-bin` travels, and with it any `google.rpc.Status` detail —
  `ErrorInfo`, `RetryInfo`, `BadRequest`.

  Previously the typed error was rebuilt from the status code and details string alone, so a consumer
  could only reach those by walking `__cause__` until it found the raw `grpc.RpcError`. That worked,
  and `seam-adapters` did exactly that — but it rested on an implementation detail nothing documented
  and nothing tested, which a refactor could have broken with no signature change and no version
  signal. Asked for in seam-sdk#119.

  **`None` and `()` are different answers.** `None` means no trailing metadata was ever observed —
  the error was constructed directly, or the raw error had no such accessor. `()` means the wire was
  read and carried nothing. Conflating them loses the difference between "the server told us nothing"
  and "we never asked".

  **Values are carried raw and undecoded.** `-bin` keys stay `bytes`, everything else stays `str`,
  and keys are not lowercased. Decoding to `google.rpc.Status` would need an import this module's
  contract forbids, so a caller that wants the decoded form imports the decoder itself.

  Purely additive: the third constructor parameter has a default, so two-argument construction and
  older pickles still work, and `except grpc.RpcError` handlers are unaffected. TypeScript is
  unchanged — the ask was Python-only.

- **`map_rpc_error` documents its `__cause__` guarantee, and a guard enforces it.** Every call site
  raises with `from e`, so the raw error stays reachable for anything not lifted onto the typed
  object. The test suite now walks the package's AST and fails on a `raise map_rpc_error(...)` with
  no `from` clause — including one added to a module no behavioural test exercises yet.

- **`CollectiveOutcome.effective_threshold` — quorum's denominator, on both decoded outcomes.**
  `seam_sdk.CollectiveOutcome.effective_threshold` (Python) and `CollectiveOutcome.effectiveThreshold`
  (TypeScript) now carry `seam.api.v1`'s `optional uint32 effective_threshold`: how many APPROVE
  ballots a QUORUM round actually needed, after any bound policy override REPLACED the wire's
  `required_approvals`.

  It matters because without it the decoded outcome cannot be judged. `declared_participant_count`
  is MACP-**unanimous**'s denominator, not quorum's, and the proto records that reading it as
  quorum's is what let a round that MISSED its bar seal with an APPROVED verdict. The proto also
  states that `stated_value_contradicted_tally` must be judged against `effective_threshold`
  whenever it is present. Both are unanswerable from the previous DTO.

  **`None` / `undefined` means NOT APPLICABLE, never zero.** Decision mode has no threshold concept,
  so the wire says nothing rather than saying `0` — and `0` is the reading that would hurt, because
  "zero approvals needed" is a bar every round clears. Absence also covers the producer's narrower
  fail-silent path (an unreadable round state). Do not coalesce it to a number.

- **`POLICY_DENIED` (`seam-event.v1` envelope tag 24) is a known, advisory event kind.** `KNOWN_KINDS`
  carries it in both SDKs, and the `PolicyDenied` payload (`policy_version`, `mode`, `reason`) is on
  the generated stubs. It is the durable trace of a commitment a bound policy REFUSED — that path
  seals nothing, so the event is the only record the refusal happened.

  **`reason` is ONE string and consumers MUST NOT split it.** The runtime joins the evaluator's
  reasons with `"; "` before the producer sees them, and the redaction emits that same delimiter
  *inside* a single reason — so splitting is lossy: two reasons yield three parts, one dangling
  mid-parenthetical.

### Changed — `verify/` walks the audit hash chain per tenant (seam-sdk #144)

- **`seam-verify` now walks one hash chain per tenant, matching seam-runtime U-RT-1/U-RT-3.** The
  runtime's audit outbox has been partitioned per tenant for some time — each tenant chains
  against its own prior entry, from its own genesis, never against another tenant's
  (`seam-runtime` commit `8bc00336`). This crate's `chain`/`chain_anchored` still walked ONE global
  chain over the interleaved stream, which is a live correctness gap: a real multi-tenant export
  (`GET /v1/anchors` already returns interleaved multi-tenant attestations) would be checked
  against the wrong prior head the moment two tenants' events interleave.

  `chain`/`chain_anchored` now delegate to a new `chain_by_tenant`, and `ChainReport` gains a
  `tenants: BTreeMap<String, TenantChain>` field carrying each tenant's own head/links/window. A
  window containing exactly one tenant — every stream this crate verified before today, and any
  genuinely single-tenant stream — mirrors that one tenant's state onto `ChainReport`'s existing
  top-level fields **byte-for-byte**; this is not a behaviour change for that case. A window
  spanning more than one tenant now reports each tenant separately instead of silently chaining
  them together (which would previously either false-positive a break, on one tenant's event
  legitimately following another's in `prev_checksum` terms, or worse, verify green over a stream
  that was never one honest chain to begin with).

  **The cutover itself is diagnosed, not misreported as tampering.** `seam-runtime`'s own
  backfill left each event's envelope `tenant` from before the partitioning cutover unset, so a
  real export spanning that date can show a tenant's first chained event not starting at genesis —
  indistinguishable from forgery by inspection alone. An unanchored tenant's first observed link
  failing to start at genesis is now reported as `NON-GENESIS FIRST LINK` (a distinct diagnosis
  naming the ambiguity and pointing at `--from-anchor`), not lumped into the ordinary
  `BROKEN CHAIN` message — every other break, and an anchored tenant's first link (already
  signature-verified), still gets `BROKEN CHAIN` exactly as before.

  **Authenticity is fanned out per tenant too.** A new `verify_authenticity_by_tenant` checks each
  tenant's `CHAIN_HEAD_ATTESTATION`s against its own window; `main.rs`'s `chain --issuer` now uses
  it automatically for a multi-tenant stream (single-tenant output is unchanged). `--from-anchor`
  stays single-file: it still attributes the anchor to the window's sole chained tenant (spec
  clause (f0)'s untenanted-anchor fallback) and now refuses as a usage error (exit 1, not 2 — a
  caller mistake, not a verification failure) if the window spans more than one tenant.

  **`ChainHeadAttestation` carries a new UNSIGNED `tenant` field (wire tag 7, seam-runtime U-RT-3
  Phase 2)**, echoing the attesting tenant — NOT part of the signed preimage (a future Phase 4 may
  bind it in; not yet landed). A payload `tenant` that disagrees with its own envelope `tenant` is
  refused outright as `ATTESTATION TENANT MISMATCH` — the two are set by different parts of the
  system and a genuine attestation always agrees with itself. A payload `tenant` left empty while
  the envelope's is not (a pre-Phase-2 attestation) is accepted on the envelope alone — there is
  nothing else to check it against — but counted as `tenant_unbound`, and `--strict` now refuses a
  stream carrying any, the same posture it already has toward `unverifiable` history.

  `verify/docs/seam-event.v1.md` is re-vendored at `seam-runtime@2ea9f93` (current at the time of
  this change) to carry both the tenant-chain wording and the new field. `chain_head_attestation_payload`
  (the SIGNED preimage computation, Part 2 of seam-sdk#144) is untouched — binding `tenant` into the
  signature is gated on seam-runtime's own Phase 4, not yet started.

### Fixed

- **`seam-verify` no longer refuses a healthy stream carrying a `POLICY_DENIED` event.** The kind is
  ADVISORY in the spec — nothing is sealed, so the row carries no `digest`/`checksum` by design —
  and `ADVISORY_KINDS` had not been told. Under `--strict` such an event was filed UNVERIFIABLE and
  the whole stream exited 2. This is the same shape as the `AUTHORIZE_EVALUATED` false refusal, with
  a wider blast radius: one row is emitted per refused commitment, so a stream under a strict bound
  policy carries many rather than one. The tag-24 payload is also decoded into the canonical dedup
  identity, so two refusals differing only in `reason` cannot collapse into one.

- **The verifier's spec-sync check now runs where it is read.** `ADVISORY_KINDS` was checked against
  a sibling `seam-runtime` *working tree* — whatever branch happened to be checked out — which could
  green a stale list against an equally stale sibling, and skipped entirely in CI, where no sibling
  exists. It now reads the vendored `verify/docs/seam-event.v1.md`, which ships inside the crate and
  is separately proven byte-identical to the runtime's own file by the `spec-pin` job. No skip path.

- **`canonicalize_tool_input()` and `authorize(canonical=…)` — derive the tool-input digest once,
  not twice** (seam-sdk#60). A caller that needs the digest *before* the call — to record it on a
  handle row — canonicalized the input itself and then handed the object to the SDK, which
  canonicalized it again. Two derivations of one caller-supplied object, separated by a round trip.
  When they disagreed the SDK raised a **builtin**, which a consumer classifying `SeamError` as
  policy and everything else as transport reads as an availability failure — and under `FAIL_OPEN`
  an availability failure runs the gated tool with **zero RPCs sent**.

  Pass `canonical=` (Python, both clients; `opts.canonical` in TypeScript) and the value is derived
  once, by you. The bytes are deliberately **not** re-canonicalized to validate them — re-deriving
  to check would reinstate the second derivation — so canonicality is the caller's assertion.
  `tool_input` and `canonical` together is an error, not a precedence rule.

- **`CanonicalizationError`**, a `SeamError` that is *also* a `ValueError` and a `TypeError`. Purely
  additive: canonicalization already failed with one builtin or the other, a caller cannot predict
  which a given input triggers, so any existing `except ValueError`/`except TypeError` keeps working
  while new code can classify it. One behaviour change to know about: a consumer that specifically
  caught `RuntimeError` around an authorize call — the mutating-dict case — no longer catches it
  there. That is the intended effect, not a side effect.

  Note the residual: `jcs_canonicalize` called directly still raises builtins, under both
  `seam_sdk.jcs_canonicalize` and `seam_sdk.crypto.jcs_canonicalize`. `crypto.py` may import
  `cryptography` and nothing else, so it cannot reach the error taxonomy — see `DECISIONS.md`.

- **The vendored spec's "verbatim" claim is now enforced** — `verify/docs/seam-event.v1.md` opens by
  declaring itself a byte-identical copy of seam-runtime's `docs/specs/seam-event.v1.md` at a named
  commit. Nothing checked that, and it had gone stale three times: once omitting the
  `AUTHORIZE_EVALUATED` advisory kind (which shipped a real verifier bug), once missing
  `§Record digest (v3)`, once missing `§"Presence on the wire"` — each caught by a person or a
  review gate, never by a test, because **no test in this repository could**: the proof lives in
  another repository and has to be fetched.

  `scripts/check_vendored_spec.py` fetches it. It runs in CI as the `spec-pin` job and asserts three
  things: the body is byte-identical at the pinned commit (INTEGRITY — a failure means the header is
  lying), that commit is reachable from the ref the header names (REACHABILITY), and the body matches
  that ref's tip (CURRENCY). Consumer-visible because this file is what a third party builds a
  verifier from when they have no runtime checkout — a stale copy ships them a spec that does not
  describe the verifier they are running.

  Drift **blocks the merge** rather than warning. `spec-pin` is advisory in `ci-ok` only in the sense
  that it may *skip* — it needs `RUNTIME_REPO_TOKEN`, which a fork PR has no access to — but an
  advisory job that runs and fails still reddens the gate. A warning was considered and rejected:
  three stalenesses survived precisely because nothing forced the issue.

  A copy may deliberately sit ahead of the runtime's default branch — `verify/` implements the v3
  record digest, whose spec text was still on an unmerged runtime branch. That has to be **declared**
  in the header (`@ <sha> tracking <branch>`); an undeclared off-main pin is refused. The exception
  expires by itself three ways — the branch stops existing, the pinned commit reaches the default
  branch, or the file goes byte-identical on both refs (which is what catches a squash or rebase
  merge, where the pinned commit never lands on the default branch at all). It expired within the
  hour: the branch landed as seam-runtime#440 and was deleted, the gate went red and said to
  re-pin, and the copy is now pinned to `main` at `25272a6`. The spec content is byte-identical
  either way — only the pin moved.

  The job reads the private runtime through a **short-lived seam-deps-bot App token scoped to
  `seam-runtime` alone**, not a PAT — the App already exists org-wide and is already installed
  there, so this needs no new long-lived credential. One limit, stated because the headline above
  does not carry it: a fork PR has no secrets, so `spec-pin` **skips** there and drift introduced
  that way is caught on the next push to `main` rather than at merge time. Its checker is
  separately exercised credential-free in `workflow-guards`, so a fork PR still proves the logic
  even when it cannot run the comparison.

- **`record_digest_v3` on the streamed authenticity helpers** — `verify_streamed_record_digest`
  (Python) and `verifyStreamedRecordDigest` (TypeScript) now recompute `schema_version = 3`
  `DECISION_SEALED` records from the wire, not just v2. Both dispatch on `schema_version`; the v2 path
  is unchanged. The "newer than this SDK" refusal moves from `>= 3` to `>= 4` — a v4 record still
  refuses loudly rather than being computed under a domain tag that does not apply to it, because
  answering `false` for a genuine record is a tamper verdict fabricated by version skew.

  **On a v3 record carrying its `ciphertext_digest`, a stripped `context_digest` (tag 11) or
  `participation_digest` (tag 12) raises `RecordDigestStripError` rather than returning `false`.** The spec makes both mandatory on a v3 payload and requires a
  consumer to refuse — never to substitute an empty digest, never to fall back to the v2 formula — and
  requires the refusal be reported *distinctly* from a digest mismatch, because "someone removed a
  field" and "someone rewrote one" have different responses. A mismatch remains the `false` it has
  always been. `RecordDigestStripError` subclasses `ValueError` (and `Error` in TS) and carries
  `field` plus `wire_tag` (`wireTag` in TS), so a caller routing a refusal to an alert or a metric
  never has to parse English.

  The qualifier on that rule is deliberate and worth knowing: the tag-10 strip check runs *before* the
  v3 arm, so a record stripped of tags 10 **and** 11/12 returns `false` rather than raising — an
  adversary who strips both gets the quieter diagnostic. The record fails either way; tag 10's rule is
  the older and broader one, covering every v2+ record, so it is answered first.

  **Absence on tags 10-13 is length, not field presence.** All four digest fields are singular proto3
  `bytes`, so no presence bit exists and `HasField` raises rather than answering. Per `seam-event.v1`
  §"Presence on the wire", `len == 0` is a **total** absence mapping over any bytes a decoder can be
  handed — including an explicitly-encoded zero-length field, which proto3 obliges a decoder to accept
  even though a conforming producer never emits one. Consumers writing their own verifier should test
  length, not presence. `mode`/`policy_version`/`supersedes` (tags 4/5/7) are the opposite case: they
  *are* optional, empty-string is a real value there, and absent stays distinct from `""`.

  The case most likely to bite a hand-rolled implementation: an absent `policy_rules_digest` (tag 13)
  is **legitimate** — it means no policy was bound — and frames as `opt(None)`, one byte. Passing the
  decoded empty value straight through frames `opt(Some(""))`, five bytes, and reports a mismatch on a
  perfectly genuine record. In TypeScript the `?? null` idiom does not help, because the generated
  field is an empty `Uint8Array` rather than `undefined`.

- **Contract regenerated from the BSR against the landed coordination surface** — one batched
  regeneration covering four `seam.api.v1` changes rather than four separate ones, because each
  regeneration is a release and each release is an exposure event. Adds `PolicyEnforcement`
  (`DecisionResponse.policy_enforcement`, `SessionStep.policy_enforcement`), `ParticipantVerdict`
  (`DecisionResponse.participant_verdicts`), `CollectiveOutcome` + the `CollectiveVerdict` enum
  (`DecisionResponse.collective_outcome`), and the quorum-mode verbs
  `SeamCoordination.SubmitApprovalRequest` / `SubmitBallot`.

  **This is additive — a minor, not a break — and that was proven rather than assumed:**
  `buf breaking` against the module commit the previous stubs were generated from
  (`8bef4b57…`, 2026-08-16) is clean under `FILE`, buf's strictest ruleset, which covers source
  compatibility and not only the wire. A descriptor-level symbol diff confirms zero removals and no
  reused field tags — the three new `DecisionResponse` fields take previously unused tags 7, 8 and 9.

  Note for consumers of `collective_outcome`: `CollectiveVerdict`'s growth policy is normative and
  fail-closed — any value a client does not recognize, **including
  `COLLECTIVE_VERDICT_UNSPECIFIED`**, must route to the caller's fail policy and never to allow. The
  field is `optional`, so absent and `UNSPECIFIED` are distinct wire states and must not be
  flattened into each other.

- **Quorum-mode verbs on the hand-written clients** — `submit_approval_request` / `submit_ballot`
  (Python sync **and** the `aio` mirror) and `submitApprovalRequest` / `submitBallot` (TypeScript),
  with `BallotChoice` re-exported from both package roots so a caller never reaches into the private
  generated tree to name a ballot. `required_approvals` is range-checked as a `uint32` at the client
  boundary, so an out-of-range value names the SDK argument instead of surfacing from a generated
  setter — or, in TypeScript, marshalling silently as a different quorum than the caller asked for.
  Go, Java and Kotlin are unchanged: they are crypto shims with no transport, so a new verb costs
  them nothing.
- `python/tests/test_client_parity.py` — asserts the sync and async clients expose the **same verbs
  with the same parameters**. A verb landing on one client and not the other is this package's
  standing drift hazard, and a per-verb spot check only ever proves the one you remembered.
- **`collective_outcome_of` / `collectiveOutcomeOf`** — fail-closed decoding of
  `DecisionResponse.collective_outcome`, the `CollectiveVerdict` twin of the existing
  `AuthorizeVerdict` handling and following the same discipline. An **absent** field returns
  `None`/`undefined` ("this response does not answer the question"); `COLLECTIVE_VERDICT_UNSPECIFIED`
  or any value this SDK version does not know **raises** `UnknownCollectiveVerdictError`, never an
  implicit allow.

  Both are required by the proto's normative growth policy, and both are easy to get wrong from the
  generated surface alone: the field is `optional`, so absent and UNSPECIFIED are distinct wire
  states a naive read flattens together; and proto3 makes `0` the silent default, so the natural
  negative test (`verdict != DECLINED`) allows on every unrecognized value — the exact inversion the
  policy forbids. The decoder never re-derives the verdict from `approve_count`/`reject_count`: the
  proto states those are observability and that a client-side tally is self-grading and
  unverifiable, which is the whole reason `verdict` is a field.
- **`policy_enforcement_of` / `policyEnforcementOf`** — presence-aware decoding of
  `policy_enforcement` on a `DecisionResponse` **or** a `SessionStep`, in Python and TypeScript
  together (seam-sdk#87). An **absent** field returns `None`/`undefined`; a field that is present and
  carries `enforced=false` returns an **instance**. Those are different answers, and every natural
  reading of the generated surface collapses them:

  ```python
  if resp.policy_enforcement.enforced:            # WRONG — absent and present-false are
      ...                                         # value-identical; only HasField separates them
  ```
  ```ts
  if (!resp.policyEnforcement?.enforced) { … }    // WRONG — `undefined` and `false` are different
                                                  // values with the same falsiness
  ```

  Both read "the runtime did not tell me whether a policy was enforced" as "the runtime told me none
  was", which is the fail-open direction. `None`/`undefined` is the only shape with no truthiness
  that can go the wrong way: the caller decides what "not answered" means for its own fail policy
  instead of being handed a value that answers it wrongly. `policy_id`/`policyId` keeps the same
  distinction one level down — absent is `None`/`undefined`, an explicitly-encoded empty string is
  `""` — because collapsing those would reintroduce the same bug inside the fix for it.

  Exported as `PolicyEnforcement` from both package roots. Nothing raises on a message that carries
  the field: there is no enum here and no growth policy, so unlike `collective_outcome_of` there is
  no unrecognized value to fail closed on — presence is the entire contract. On a `SessionStep`
  absence is the **common** case, not a missing feature; the decoders' docstrings enumerate the three
  steps that carry it and decline to generalise, because every short general rule written for this
  field so far — including two in the proto's own comment — has been wrong.
- **`contract/rpc-manifest.txt` + an RPC-completeness gate in `check-contract`.** The gate previously
  probed 15 named symbols, **none of them a `SeamCoordination` verb** — so a verb could land on the
  contract, regenerate into the stubs, and never be wired into the clients with CI green throughout.
  That is exactly what `SubmitApprovalRequest`/`SubmitBallot` did. The whole verb surface is now
  declared in one committed file and compared **as a set, per language, in both directions**: an RPC
  missing from the stubs is a stale generation; an RPC missing from the manifest is a new verb, and
  refusing there is the point — it forces someone to decide whether the clients take it. Set
  equality rather than a count comparison, because two verbs renamed in one release keeps the count
  identical while the surface changes underneath.
- `now_millis` / `nowMillis` exposed on `erase_subject`/`eraseSubject` and
  `erase_subject_confirmed`/`eraseSubjectConfirmed` (Python + TS) — the field already existed on
  the wire; only the hand-written wrappers omitted it, unlike `enforce_retention`, which already
  exposed the identical field (#39).

### Changed — four narrowings in the crypto layer, all caller-visible, all breaking

**These are breaking changes to a public API**, called out here rather than left to be discovered,
per the note at the top of this file: the SDK does not choose its own version number, so these will
ship under whatever the runtime's history computes. Every one is a *narrowing* — an input that
previously produced a digest or a verdict is now refused. That direction is deliberate and is the
only safe one for a verifier: widening what is accepted can never be undone without breaking
callers who came to rely on it, whereas narrowing surfaces immediately and loudly.

- **`jcsCanonicalize` (TS) now refuses non-plain objects.** `Map`, `Set`, `Date` and class
  instances previously canonicalized to `{}` — silently, because JSON's own view of them is empty.
  A caller passing a `Map` of tool arguments got a digest over nothing, which verified against
  itself and against nobody else. Refused by a **rule** (the prototype must be `Object.prototype`
  or null) rather than a denylist, so the next exotic type is refused too.

- **`verifyChainHeadAttestation` (Python) now raises on a caller bug instead of returning `false`.**
  A wrong-typed `attested_head` — a hex *string* where bytes were required — previously returned a
  clean `False`, which reads as "the attestation did not verify" rather than "you passed the wrong
  thing". A caller acting on that refused a valid chain head. Range validation on `attested_len` /
  `attested_at` is explicit, and `struct.error` is caught specifically, so genuine type errors keep
  propagating rather than being swallowed by the blanket handler below them.

- **The `exp` claim on a capability token is now decoded by one rule in all five SDKs.** Go's rule
  — JSON numbers only, truncated toward zero — is normative; Python and TypeScript were looser and
  are now narrowed to match. **Tokens that previously verified in Python or TypeScript and nowhere
  else are now refused**: numeric strings (`"1e10"`), booleans, fractions, and in TS objects and
  arrays. Python's check excludes `bool` explicitly, since `bool` subclasses `int` and `exp: true`
  would otherwise be read as `1`. See `conformance/tct_exp_extended.json`.

- **Two digest inputs that could alias now cannot.** A `u64` length that wrapped, and an unguarded
  surrogate key, both admitted two distinct inputs to one digest. Refused.


### Changed

- **`jcs_canonicalize` accepts more integers, and the rule is no longer a magnitude test.** It
  previously refused any `int` with `|v| > 2^53`. It now accepts an integer iff JCS renders it *as
  itself*, which admits `10**16`, `10**20` and their negatives, and still refuses `2**53 + 1`.

  It also **refuses some integers that "exactly representable as an IEEE double" would admit**, and
  that is the point rather than a limitation: `2**60` is exactly representable, but ES6 prints the
  shortest round-tripping digits, so JCS renders it `1152921504606847000` — a different number.
  Accepting it would sign a digest over a value nobody supplied.

  No canonical output changed for any input that was already accepted, and every byte string the
  integer path can now emit was already emittable for the equivalent float — so no new wire shape
  reaches the runtime. TypeScript's `bigint` path follows the same rule and the same rendering,
  pinned byte-for-byte against Python by `conformance/authorize_jcs_int_extended.json`.

- **Declared `protobuf` floor raised `>=7.36.0` to `>=7.36.1`.** Nothing in this SDK moved: the
  contract did not change and no regeneration was run here. buf's remote plugin began emitting
  7.36.1 gencode, so CI — which always regenerates fresh — carried gencode one patch ahead of the
  declared floor. That gap is a consumer-side hazard, not ours: a resolver free to install runtime
  7.36.0 under 7.36.1 gencode raises `VersionError` at `import seam_sdk`, in the consumer's process.
  The floor is derived from the emitted stubs by `python/tests/test_protobuf_floor.py`, which is what
  caught it. If you pin `protobuf` yourself, this raises your minimum by one patch.

### Fixed

- **`authorize` canonicalized its input twice on the `UNAUTHENTICATED` retry path** (seam-sdk#60).
  Both Python clients built the request through a closure that is called once before the ticket
  refresh and once after, re-deriving the canonical bytes each time. A `tool_input` mutated during
  the admit round trip was therefore signed and sent with a **different digest on the retry than on
  the first attempt** — and the retried request is internally consistent, so the runtime accepts it.
  The SDK authorized different input than it first asked about. No caller discipline could prevent
  this; it was entirely inside the SDK. TypeScript never had it.

- **An `IntEnum` could put invalid JSON inside a signed digest on Python 3.10**, this package's
  declared floor. The integer path rendered with `str(v)`, and on 3.10 `str(SomeIntEnum.MEMBER)` is
  `"Color.RED"`. It now renders through `int.__repr__`.

- **`digest_schema` is documented as a ceiling, not a description** — `verify/proto/seam/event/v1/
  seam_event.proto` described it as "the record-digest formula the attested chain uses", a reading
  seam-runtime retracted in #439. Since a chain is mixed (v2 and v3 records interleave), no scalar
  can name "the" formula in use; the field asserts every record in the attested prefix has
  `schema_version <= digest_schema`, which is why existing attestations stay true and are never
  re-signed. **No behaviour changed** — `verify/src/verify.rs` already dispatches per record on the
  record's own `schema_version` (`:584`) and only ever frames `digest_schema` into the attestation
  preimage (`:249`), which is exactly what the spec now mandates. The comment was the only thing
  asserting otherwise.

### Fixed — three things that documented themselves incorrectly, and the bug the third was hiding

- **A release-guard comment named a file that does not exist.**
  `release-on-runtime.yml` told the reader that `scripts/test_release_gate_order.sh` asserts the
  framing gate's step ordering. The guard is real but is named `scripts/test_release_gate.py`. A
  comment pointing at a nonexistent guard is worse than no comment: it tells the next person the
  ordering is protected and hands them a filename that returns nothing when they check it.

- **The `COMPATIBILITY.md` citation checker validated its own copy of a line number instead of the
  document's.** Its anchored table duplicated each cited line number and asserted the target file
  still held the right content near *that* line — so the table and `COMPATIBILITY.md` could drift
  apart silently, and did: the document cited `release-on-runtime.yml:120` (`git push origin
  HEAD:main`) for a claim about the `go/vX.Y.Z` tag, six lines off, while the test happily passed
  against its own pin of 126. The table had also needed repointing four times in one working
  session, each repoint a chance to "fix" the test by aiming it at the wrong line.

  The line numbers are gone. Each entry is now `(path, needle)`; the check finds the needle's line in
  the target file and asserts `COMPATIBILITY.md` cites *that* line — the document checked against the
  code, rather than against a copy kept in the test. The needle must be **unique** in its file, which
  is not a formality: four of the six were substrings occurring two to four times (`npm.cloudsmith.io`
  appears on four lines of `publish.yml`), so a search accepting any match would have let a citation
  drift hundreds of lines and still call itself resolved.

- **This repo's reference copy of `seam.event.v1` declared tags 11/12/13 `optional`, which the
  contract says is a semantic break.** `verify/proto/seam/event/v1/seam_event.proto` was written
  during the Rust v3 work, before seam-runtime#435 settled the cardinality question, and its comment
  argued at length that `optional` was load-bearing — the exact position that issue considered and
  rejected. The runtime's rule is the stronger one: a digest slot's domain is {absent} ∪ {32 bytes},
  and a singular field makes the empty value unrepresentable by a conforming encoder rather than
  merely discouraged. Corrected to singular, with the reasoning replaced rather than deleted, so the
  next reader sees why the obvious-looking choice is the wrong one.

  Nothing is generated from that file — `verify/` hand-decodes the wire in `src/wire.rs` and only
  cites the proto in a doc comment, and there is no `build.rs` — so the proto edit itself changes no
  behaviour. **The decoder beside it was a different story, and is fixed below.**

- **`seam-verify` refused a valid record: an explicitly-encoded zero-length `policy_rules_digest`
  (tag 13) was reported MALFORMED instead of read as absent.** `verify/src/wire.rs` declared tags
  11/12/13 with prost `optional`, so a zero-length occurrence decoded as `Some(b"")` rather than as
  absence. Tag 13 absent is legitimate — it means no policy was bound — so the verifier failed a
  record the contract calls valid, and disagreed with the Python and TypeScript implementations on
  identical bytes. A conforming producer never emits those bytes; proto3 obliges a decoder to accept
  them, which is exactly why the spec states the consumer rule as a total mapping over anything a
  decoder can be handed. Tags 11/12/13 are now singular and absence is carried by length, matching
  the wire contract and the other two implementations.

  Three behaviours change for consumers of `seam-verify`:

  - **A record with an empty tag 13 now VERIFIES instead of failing.** This is the fix.
  - **An empty tag 11 or 12 is still refused, but now reads as a STRIP rather than MALFORMED.** The
    verdict is unchanged — the record fails either way, and still fails in the vocabulary of a strip
    rather than a rewrite, which is the distinction that matters operationally. Only the diagnostic
    moves. Telling "omitted" from "explicitly-encoded-empty" requires reading raw wire bytes rather
    than a decoded message; the spec says both inputs verify identically and only the diagnostic
    differs.
  - **A `schema_version = 1` record carrying an explicitly-encoded zero-length tag 11/12/13 now
    passes the v1 skip instead of being refused as a DOWNGRADE.** The v1-smuggling check asks whether
    a v1-declared record carries a v2/v3-only column; under the old `Option` it read a zero-length
    field as "carried", now it reads it as absent — which is what the contract says it is, so the
    record really is v1-shaped and nothing with actual content slips through. Listed anyway, because
    it is a FAILED-to-VERIFIED flip on bytes an adversary can craft, and a verdict flip that a
    changelog does not mention is one an operator discovers from a graph.

  The JSON projection follows the same rule: a missing key and `""` are one state, absent — pinned by
  the spec because webhook and `GET /v1/events` consumers read the projection rather than the wire,
  and two projections disagreeing about absence would recompute two different digests from one record.

### Fixed — release-exposure gaps (W5, G1–G3)

Three independently sufficient causes of a 0.7.17-shaped incident, closed.

- **G3 — publish is now gated on CI.** `publish.yml` needed only `version-check`, so a tag pushed
  at a red commit published anyway. A new `ci-green` job resolves `ci-ok`'s conclusion for the
  tagged commit and refuses on anything but `success` — **including absent**. This could not be a
  plain `needs:`: CI runs on the branch push and publish on the tag push, and `needs:` only orders
  jobs within a single run. Absent is refused deliberately; "not failed" is not "passed", and
  treating it as such is how 0.7.17 shipped eleven minutes after the change that broke it.
- **G1 — the npm package is now packed, installed and imported before publish.** The job was
  `npm ci && npm run build && npm publish` with nothing in between, while the Python job has
  installed and imported its wheel since 0.7.16. The tarball is now installed **outside the repo**
  (the working tree would satisfy an import no matter what was packed — the same reasoning behind
  the Python gate's fresh venv) and must reproduce the committed conformance AID **and** the
  byte-exact pinned-key presentation. Verified by driving it red against a deliberately broken
  `files` list, per this repo's own standard that a guard which cannot fail for the reason it
  claims is worse than no guard.
- **G2 — a post-publish smoke installs from the registry.** Nothing in this repo had ever installed
  the published artifact; the only thing that ever had was `seam-adapters`' `live-wire` job, in
  another repo, by accident of being a consumer. Both packages are now installed from
  **`dl.cloudsmith.io`** — a different host from the upload host — and run the vectors, with bounded
  retry for index propagation and a hard ceiling that **fails**. This job **detects, it does not
  prevent**: it runs after upload, and a published version is immutable. Its own comment says so,
  so a later reader does not mistake it for a safety net it is not.

### Fixed — commitment-digest framing coverage and the release handshake (W5, G4 + W5.5)

- **All five crypto shims now prove the commitment digest binds every field it claims to**, not just
  one. G4's premise needed correcting: Go/Java/Kotlin do not implement `record_digest_v2` or
  `chain_head_attestation`, so never running those vectors was not a coverage gap. They *do*
  implement `seam-commitment-digest:v1`, and it was already covered indirectly — `verify_tct`
  recomputes it and compares against the grant inside the runtime-signed JWS.

  The real gap was the **field tuple**: the only tamper test changed `action`, so exactly one of
  seven framing inputs was proven bound. **An implementation that silently dropped `supersedes` from
  the preimage passed every test in all five languages** — the vector's commitment has no
  `supersedes`, so the KAT bytes are identical — and would have let a supersession be stripped from
  a sealed record undetected. Verified by applying that mutation in Go, Python and Kotlin and
  watching the old tests pass and the new ones fail.

  Each language now pins every field (including the previously unreachable `supersedes`
  present-branch) and asserts the framing is injective across field boundaries — the test that
  notices if someone "simplifies" the length prefixes away, letting one artifact verify under
  another's signature. Consumption-side only: `conformance/vectors.json` is byte-identical, because
  `seam-runtime`'s `sdk-digest-parity` job diffs the whole file against its own emitter.
- **`contract/wire-framing.json` + a framing handshake on the release path (W5.5).** This SDK has no
  independent version by design, so a runtime wire change automatically triggers an SDK release
  **whether or not the SDK has adapted** — the structural cause of 0.7.17, which published eleven
  minutes after the change that broke it. Every other gate here detects that after publication; this
  one refuses to tag.

  `release-on-runtime.yml` compares the dispatch's `wire_framing_version` against the supported value
  and refuses on mismatch, before any commit, tag or publish. It could not be armed unilaterally —
  until the runtime emitted the field every dispatch would have looked like a mismatch and halted all
  releases — so a committed `runtime_emits_version` latch tolerated absent, with a loud warning naming
  [`seam-runtime#418`](https://github.com/zer07labs/seam-runtime/issues/418). **That landed on
  2026-08-26 and the latch was flipped on 2026-09-03**, so an absent field is now a refusal too and a
  field that later stops being emitted is caught as a regression rather than silently reopening the
  hole. The week between those dates is why the gate now also refuses a dispatch that *carries* the
  field while the latch still reads false: the payload is the only witness to the latch's staleness
  that cannot go stale alongside it.

### Added — compatibility, and the caveats this repo is not entitled to drop (W6 + W7)

- **`COMPATIBILITY.md`.** There was no compatibility matrix, no support window, no version-skew
  policy and no MSRV anywhere in the repo. It quotes the lockstep corollary verbatim and unsoftened
  (a version range cannot protect a consumer from a break here), carries only rows citing a
  verified `file:line`, records the known-bad bands permanently — nothing was yanked, so the
  document is the only barrier — states that Python and TypeScript are published while **Java and
  Kotlin are unversioned and build-from-source**, and declares an N-2-minors support window with
  the caveat that "minor" is the runtime's.

  It also states plainly what **"independently verifiable" does not cover**: the published verifier
  **cannot detect truncation** (a stream cut at the tail verifies green — there is no anchor feed,
  [`seam-runtime#422`](https://github.com/zer07labs/seam-runtime/issues/422)), does **not** implement
  the commitment digest, and cannot help an external auditor *acquire* a proof.
- **`python/tests/test_retracted_claims.py`.** The truncation caveat is a capability limit, not a
  wording preference, so it is test-enforced rather than trusted to survive editing. The guard also
  fails if any document *claims* truncation detection, or if a known-bad band is dropped.
- **Java and Kotlin gained the length-prefix rationale they never had** (Go, Python and TypeScript
  already carried it), and `python/tests/test_framing_rationale_is_documented.py` keeps all five
  honest. The comment is the only thing standing between a future maintainer and a "simplification"
  that would let one artifact verify under another's signature — so it is now load-bearing
  documentation with a test behind it.

### Fixed

- **Retracted a stale claim in `plans/build-agent-ingress.md:5`** that a live consumer pinned
  `seam-sdk >=0.7,<0.8` and therefore sat inside the wire-broken band. `seam-adapters` raised its
  floor to `>=0.7.20,<0.8` and this note did not follow, so it generated false alarms against a
  consumer that was fine.

  The retraction is **deliberately narrow**: only the *pin* half was wrong. The *lock* half — that
  `uv.lock` resolves 0.7.9 — is still literally true, because the adapters root overrides with an
  unconditional editable path source, so the lock records a sibling checkout rather than a resolved
  release. Retracting the whole line would have been a second false claim.

### Changed

- **`protobuf` floor raised `>=7.35.1` → `>=7.36.0`** (still `<8`). Not a chosen number: buf's remote
  plugins track latest, the batched regeneration above emitted **gencode 7.36.0**, and protobuf's
  runtime-version check rejects a runtime older than the gencode that produced a file.
  `tests/test_protobuf_floor.py` derives the floor from the emitted stubs and caught this before
  publication — which is the whole reason it derives rather than trusts.

  **This is the one part of the regeneration that is not additive for consumers.** The contract
  change is additive on the wire (`buf breaking` clean under `FILE`); the package's dependency floor
  is not. A consumer pinned at `protobuf==7.35.1` will fail to resolve, and one who force-installs
  gets a `VersionError` at `import seam_sdk` rather than a wire error.


### Fixed

- **TS `verifyDecision` decoded a non-UTF-8 `signedArtifact` lossily and returned `false`**, where
  Python's equivalent `.decode()` raises `UnicodeDecodeError` — the two SDKs disagreed on identical
  corrupted input, and the TS path silently downgraded a corrupted-artifact signal to the same
  `false` an ordinary invalid decision returns. TS now decodes with `{ fatal: true }` and throws,
  matching Python's fail-loud behavior.

### Added — `record_digest_v3` across three implementations (issue #56, B3)

- **`record_digest_v3` in Python, TypeScript and the published Rust verifier, plus conformance
  vectors** (issue [#56](https://github.com/zer07labs/seam-sdk/issues/56)). The v3 formula covers
  three more columns than v2 — `context_digest` (wire tag 11), `participation_digest` (tag 12), both
  mandatory, and `policy_rules_digest` (tag 13), optional. All three arrive as opaque 32-byte inputs;
  this SDK commits to them, it does not compute them. `record_digest_v2` is **byte-identical** and
  stays that way forever — the v2 vectors in `conformance/vectors.json` are untouched by this change,
  which is checked mechanically rather than by reading the diff.

  Three transcriptions were written independently from the published spec
  (`seam-runtime/docs/specs/seam-event.v1.md`, vendored at `verify/docs/`), never from the runtime's
  Rust. That is the point of the exercise: agreement between implementations that copied each other
  is not evidence. They agree with seam-runtime's fourth, independent implementation on every
  committed vector.

- **A distinct STRIP refusal**, in all three implementations. A v3 payload missing tag 11 or 12 is
  **refused** — never defaulted to an empty digest, never recomputed under the v2 formula — and the
  refusal is reported separately from a digest mismatch. Both fallbacks are worse than they look:
  falling back to v2 is what a downgrade attack wants, and defaulting to empty makes "nobody
  participated" indistinguishable from "somebody deleted the field". Python raises
  `RecordDigestStripError`; TypeScript throws the same-named class carrying `field` and `wireTag`;
  the verifier exits 2 with STRIP wording.

### Changed — `seam-verify` refusals that used to be misreported

- **`seam-verify` refuses an unimplemented `schema_version` instead of reporting a mismatch.**
  Previously a record whose `schema_version` this build did not implement was recomputed under the v2
  formula, which produced a *digest mismatch* — a confident wrong diagnosis, since the bytes may be
  perfectly intact and simply newer than the verifier. It now refuses, naming the version, and says
  the verifier is older than the record. **A record that used to report FAILED for the wrong reason
  now reports FAILED for the right one.**

  One previously-green shape does turn red, and it is stated rather than glossed: a `DECISION_SEALED`
  declaring a `schema_version` above 3 while carrying **no** event `digest` at all used to fall
  through as a non-link — unverifiable, but green without `--strict` — because the digest-presence
  check came first. The version refusal now runs before it (`verify/src/verify.rs:837-846`). This is the
  intended ordering: an unknown formula means the record cannot be checked *at all*, which is a
  refusal independent of whether there is a digest to compare, and "I cannot check this, so it
  passes" is the exact shape of a downgrade. No conforming producer emits it — the chain fields are
  mandatory for every covered record, and any v4 producer postdates that — so the real-world
  exposure is nil, but the claim "nothing turns red" would have been false as stated.

- **`seam-verify` refuses a `schema_version = 1` record that carries any digest-covered column.**
  v1 has no stream-recomputable digest, so v1 records are skipped by the recompute — which makes
  "relabel a v3 record as v1" the one downgrade the recompute cannot catch by construction, because
  a downgrade *into* the skip leaves nothing to compare. The spec supplies the tell: tag 10 is absent
  only on v1 payloads. A record declaring v1 while carrying tags 10, 11, 12 or 13 is now refused as a
  DOWNGRADE. Genuine v1 records still verify.

### Fixed — the release path's two gates, neither of which had ever run


- **`release-on-runtime.yml`'s wire-framing gate ran before `actions/checkout`, so it read
  `contract/wire-framing.json` out of an empty working directory and crashed on every release.**
  The gate is the one check that *prevents* a 0.7.17 instead of reporting one afterwards, and it was
  placed early on a sound instinct — a refusal should leave no commit, no tag, and nothing
  published. But `actions/checkout` has to follow the app-token mint, so "before the mint" also
  meant "before the repo exists".

  It failed **closed**, so nothing wrong was published — which is precisely why it went unnoticed
  for a day: a gate that always refuses is externally indistinguishable from a gate that is working.
  Four consecutive `seam-release` dispatches failed (2026-08-24 17:12Z through 2026-08-25 02:07Z)
  without the framing comparison executing once. Releases from `f68572f` onward were blocked, so the
  SDK stopped following the runtime version over that window.

  The gate now sits immediately after checkout and still ahead of the stamp and tag steps, which is
  where the invariant it was protecting actually lives. `scripts/test_release_gate.py` pins both
  ends — after checkout, before the stamp — so satisfying one by breaking the other fails CI. That
  guard was driven red against the shipped workflow before being trusted; it reports
  `assert 1 > 3`, the gate's step index against checkout's.

- **`publish.yml`'s "CI is green for this commit" gate read once, and so lost a race it could not
  win.** The release step pushes the commit and the tag seconds apart: the commit push starts
  `ci.yml`, the tag push starts `publish.yml`. The gate then asked for a `ci-ok` conclusion that had
  not registered yet and refused — correctly fail-closed, but for the wrong reason. `v0.7.47` hit
  exactly this: publish fired at 03:24:39Z, `ci-ok` appeared at 03:25:26Z. **It lost by 47 seconds**
  and the release needed a hand re-run to complete.

  Like the framing gate above, this landed in `f68572f` and had never executed — every release since
  died earlier — so its first real run was also the first sight of the race.

  It now waits up to 20 minutes, and only on the states that are genuinely transient: absent, pending,
  or a failed API call (an outage is not a verdict in either direction). A **settled** non-success
  still refuses immediately rather than burning the ceiling on an answer already given, and a timeout
  is still a refusal — running out of patience is not evidence of success. `scripts/test_publish_gate.py`
  executes the real script against a stubbed `gh` across all of it; 6 of its 13 assertions fail
  against the shipped gate, and the 7 that pass under both are the fail-closed ones, which is what
  shows the wait did not soften anything.

### Added — the evaluation verbs and `AuthorizeRequest.subjects` (the entry `c49d005` never wrote)

- **`SubmitEvaluation` / `SubmitObjection`** on `SeamCoordination`, wrapped in both Python clients
  (sync and async) and in TypeScript. `submit_evaluation(session_id, evaluator, proposal_id,
  recommendation, *, confidence=None, reason="", rationale_ref=None, usage=None)` and
  `submit_objection(session_id, objector, proposal_id, reason, severity, *, usage=None)`.

  **`confidence` expresses absence, and that is the whole point of it.** It is `optional` on the wire
  (`proto3_optional`), so omitting it means *declined to claim* — not `0.0`. The clients map an
  omitted value to field-absent and never default it, because MACP's evaluator gates commitment on
  that value: a fabricated zero is a manufactured input to a governed decision. `seam-adapters`
  stopped fabricating one deliberately, and an SDK that zero-filled would re-create the defect one
  layer down, invisibly.

  **The parameter is `recommendation`, not `evaluation`** — matching the proto field name. The
  divergence from the vocabulary `seam-adapters` uses at its own boundary is deliberate and must not
  be "corrected": renaming it here would make the SDK disagree with the contract it is generated from.

- **`AuthorizeRequest.subjects = 12`**, carried on the authorize path.

- These shipped in `c49d005` without a changelog entry. This records them rather than leaving the
  adoption legible only from git history.

### Added — `collective_outcome` readable from a `SessionStep`, not just a `DecisionResponse`

- **`collective_outcome_of()` / `collectiveOutcomeOf()` now accept a `SessionStep`.** `submit_commit`
  returns a `SessionStep`, so until now a caller who wanted the panel's verdict off a commit had no
  supported way to ask for it. In TypeScript there was no way at all: protobuf-es v2 brands messages
  by `$typeName`, so the call was a compile error (`TS2345`), and the only route was reading
  `step.collectiveOutcome.verdict` raw — which is exactly the fail-open the helper exists to prevent,
  since `optional` presence plus a zero-valued `UNSPECIFIED` makes absent and unspecified
  indistinguishable and makes `verdict !== DECLINED` allow on every value the SDK does not know.

  The signature is a **union of the two message types, not a second function.** The hazard is a
  property of the field, not of the message carrying it; a per-message twin would be a second place
  for the inversion to reappear.

  **No behaviour changed.** Absent still returns `None`/`undefined`, `UNSPECIFIED` still raises, and
  an unrecognized value still raises. Python already accepted a `SessionStep` by accident — `HasField`
  and `decision_id` both happen to exist on it — and that accident is now a declared contract with
  tests behind it.

  **Reading absent on a step:** the field is present *only* on the commit-terminal step, and absent on
  every open/propose/vote/ballot step as well as on the sealed-idempotent replay and the
  pending-commitment seal retry. `None`/`undefined` there means "not yet decided", never "unsupported".

### Added — ACDP P1a/P2 fields reach the generated types, declared and not interpreted

- **`ContextBinding` now carries eleven fields, not six.** The runtime sealed four ACDP D3 receipt
  slots into the v3 record digest (`content_hash` = 7, `receipt_hash` = 8, `key_status` = 9,
  `resolved_status` = 10; seam-runtime#520) and added P2 `retraction` = 11, served on
  `ResolveContext` and deliberately never sealed (seam-runtime#523). Regenerating against the BSR
  brings all five onto the generated type.

  **No wrapper change was needed, by design.** `resolve_context` / `resolveContext` return the
  generated `ContextBinding` directly — nothing projects or renames — so the five fields arrive at
  callers with no SDK work. A consumer that already reads a binding gets them by regenerating.

  **They are declared, not interpreted, and that is a decision.** All five are in
  `contract/field-manifest.txt`, so the contract gate knows about them and would refuse a *sixth*
  by name. This SDK does not read them: `verify/` does not compute `context_digest`, so there is
  nothing here to check a receipt slot against, and inventing a projection would create a second
  spelling of a wire commitment for no verification gain.

  **Two vocabularies that a consumer must not re-spell.** `key_status` is a **closed, PascalCase**
  set; `resolved_status` is an **open, lowercase** one. Both are byte-identical to what enters the
  `context_digest` preimage. This SDK passes both through verbatim, and a consumer that case-folds,
  normalises or maps either one silently breaks third-party digest recomputation — a failure with
  no local symptom, which is why it is stated here rather than left to be inferred.

### Changed — the vendored `seam-event.v1` spec, refreshed for ACDP P1a and P2

- **`verify/docs/seam-event.v1.md` re-pinned `5d8c177` → `3b3d4ae`** (+125/-28). The runtime landed
  ACDP D3 receipt provenance — four `ContextBinding` slots (`content_hash`, `receipt_hash`,
  `key_status`, `resolved_status`) sealed into the v3 record digest (seam-runtime#520) — and P2
  `retraction`, which is served on `ResolveContext` and deliberately never sealed (seam-runtime#523).
  The `spec-pin` job had been red on `main` and on every open pull request since those merged; this
  is the refresh it was asking for, taken whole-file and byte-verbatim as the header requires.

  **What this refresh does not claim.** The copy documents the *runtime's* event stream, not this
  repository's verifier coverage. `verify/src/verify.rs` does not compute `context_digest` and does
  not read the four receipt slots; the spec describing them and the verifier not implementing them
  are both correct, and the header now says so rather than leaving a reader to infer it. The two
  vocabularies the slots carry are wire commitments and must never be re-spelled by a consumer:
  `key_status` is closed and PascalCase, `resolved_status` is open and lowercase, and both are
  byte-identical to what enters the digest preimage.

## 0.7.26 — 2026-08-14

### Added

- `SeamAdminClient.report_events_consumed(consumed_cursor)` / `reportEventsConsumed(consumedCursor)`
  — wraps the additive `SeamEvents.ReportEventsConsumed` RPC (seam-runtime #317), so the
  `seam-event.v1` relay can report its durably-consumed outbox cursor and let the runtime bound
  (garbage-collect) its outbox. `check-contract.sh` gates the RPC's presence under `EVENTS=1` (#32).

_(0.7.22–0.7.25 carry no seam-sdk tag in this repo's history — no client-facing SDK change shipped
under those version numbers.)_

## ⚠️ Advisory: 0.7.13–0.7.19 do not work against a current runtime; 0.7.39–0.7.43 may not import

**If you have anything pinned below 0.7.20, upgrade — and if you are on 0.7.39–0.7.43, upgrade to
0.7.47.** 0.7.13–0.7.19 were **deleted from Cloudsmith on 2026-09-05** ([#43](https://github.com/zer07labs/seam-sdk/issues/43)),
so a pin inside that band now fails to resolve instead of installing something broken. 0.7.39–0.7.43
remain installable, and for that band this advisory, not a yank, is still the mitigation (see below).
All three fail in different ways, and a matching version number does **not** imply a matching wire
contract:

| Range | Symptom | Root cause | Fixed by |
|---|---|---|---|
| 0.7.39–0.7.43 | `import seam_sdk` raises `VersionError` — **only** where something else caps `protobuf` below 7.36.0; installation itself succeeds either way | The wheel declares `protobuf>=7.35.1,<8` over gencode **7.36.0**; protobuf rejects a runtime older than its gencode. `buf.gen.yaml` pins no plugin version, so a remote-plugin roll moved the gencode under a floor nobody re-derived. All five releases published while `ci` was **red** on the test that catches it. | **0.7.47** |
| 0.7.13–0.7.15 | `import seam_sdk` fails: `ModuleNotFoundError: No module named 'seam'` | `publish.yml` ran raw `buf generate` instead of `make generate` (which also runs `scripts/root_gen.py` to rewrite the top-level `seam.*` imports protoc emits into the rooted `seam_sdk._gen.*` form); the published wheel was never actually importable, and the publish guard couldn't tell because it checked file presence, not import. | 0.7.16 (#28) |
| 0.7.16–0.7.19 | Every `authorize()` call fails `UNAUTHENTICATED: admission ticket is not valid` — **the ticket is fine.** | seam-runtime #286 moved the per-call proof-of-possession signature from v1 (`ticket ‖ digest`) to v2 (five length-framed fields including `tool_name`/`agent_id`). Every SDK published before the fix still signed v1; 0.7.17 shipped 11 minutes *after* the runtime change landed and still carried it. The framing had no conformance vector, and both SDKs' tests verified a signature against a payload the test itself rebuilt — so a self-consistent signature looked conformant and stayed green. | 0.7.20 (#30) |

0.7.13–0.7.15 and 0.7.16–0.7.19 are each confirmed broken by their own defect (the two do not
overlap — 0.7.16 fixed the import bug the same release it stopped mattering for anyone hitting the
wire bug instead). Per git evidence (`import seam_sdk` failing on "every wheel this repo has ever
published" per #28) the import breakage may reach back further than 0.7.13 — this advisory covers
the versions this repo's own history can attribute with confidence. **0.7.20 is the first release
that is both importable and wire-correct.**

No yank — **reversed 2026-09-05; 0.7.13–0.7.19 is now deleted** (#43). The original call is
recorded here rather than overwritten, because a later decision cites it as precedent. It read:
`yank.yml` (dry-run default) was not run for this window, because the versions install and produce a
"reasonable anti-oracle" auth error rather than corrupting data or executing anything unsafe, and
revoking installability under a floor already in wide use (adapters, aegis) is a bigger blast radius
than a loud advisory — closing with "if that call needs revisiting, `yank.yml` is ready."

It was revisited. #43 asked whether an advisory alone is the right mitigation for releases that are
*unconditionally* broken, and the answer was no: 21 packages (2 python + 1 npm for each of 0.7.13
through 0.7.19) were deleted from `zer07labs/internal`, verified absent afterwards. The blast-radius
argument turned out to be the weaker half — nothing that worked stopped working, because no version
in this band worked. A pin inside it now fails to resolve, which is the louder failure and the one
this repo prefers on principle. **0.7.39–0.7.43 was NOT deleted** and its own entry below still
stands on its own reasoning, which is no longer a precedent argument. Downstream: this entry used
to ask `seam-adapters` and `seam-aegis` to pin `seam-sdk>=0.7.20` rather than `>=0.7,<0.8`, which
admitted the whole broken range. **Both have since done so** — verified 2026-09-05:
`seam-adapters/core/pyproject.toml:22` declares `seam-sdk>=0.7.20,<0.8`, and `seam-aegis` reaches
this SDK transitively through it. Nothing downstream is left pointing into the deleted band.

## 0.7.21 — 2026-08-09

### Internal

- CI's required-checks aggregator now treats a **skipped** job as a failure, closing a gap where a
  workflow condition quietly skipping a check let it read as passing (#29).
- Docs: import the shared cross-repo context from `zer07labs/seam` (#31).

## 0.7.20 — 2026-08-08

> **First wire-correct release since 0.7.16 — see the advisory above if you are on an older
> version.**

### Fixed

- **`authorize()` signed the v1 `call_sig` payload; the runtime has required v2 since seam-runtime
  #286.** Every ENFORCE call was rejected `UNAUTHENTICATED: admission ticket is not valid` — a
  first-line-misdiagnosis-shaped failure, since the ticket itself was fine. Fixed by signing the v2
  framing (`frame(context) ‖ frame(ticket) ‖ frame(digest) ‖ frame(tool_name) ‖ frame(agent_id)`,
  binding the tool and agent identity to the signature so a captured signature can't be re-pointed
  at a different tool or registry agent while the ticket is live) (#30).
- The fix ships with `conformance/call_sig_payload_vector.json`, generated by executing the
  runtime's own Rust `call_sig_payload` rather than transcribed from it, so both languages now
  assert against runtime-derived bytes instead of a self-consistent construction that could drift
  again silently.

## 0.7.19 — 2026-08-08

⚠️ **Broken — see the advisory above.** Version bump only; still signs the v1 `call_sig` payload.

## 0.7.18 — 2026-08-08

⚠️ **Broken — see the advisory above.** Version bump only; still signs the v1 `call_sig` payload.

## 0.7.17 — 2026-08-07

⚠️ **Broken — see the advisory above.** Version bump only, published 11 minutes after
seam-runtime #286 landed the v2 `call_sig` requirement; still signs v1.

## 0.7.16 — 2026-08-05

⚠️ **Wire-broken — see the advisory above** (still signs v1 `call_sig`), but this is the **first
importable wheel**.

### Fixed

- **Every published wheel back through 0.7.13 was unimportable**: `import seam_sdk` raised
  `ModuleNotFoundError: No module named 'seam'`. `publish.yml` ran raw `buf generate` in both its
  jobs instead of `make generate`, which also runs `scripts/root_gen.py` to rewrite the top-level
  `seam.*` imports protoc emits into the package-rooted form. CI tested the `make generate` output;
  the release published the raw one — never the same code. The publish guard listed the wheel's
  contents and confirmed the file was present, but never imported it, so it could not catch this.
  Found by `seam-adapters`' `live-wire` CI job, the first thing anywhere to install the published
  artifact rather than resolve a sibling checkout (#28).

## 0.7.15 — 2026-08-04

⚠️ **Broken — see the advisory above.** Version bump only; unimportable (`import seam_sdk` fails).

## 0.7.14 — 2026-08-03

⚠️ **Broken — see the advisory above.** Version bump only; unimportable (`import seam_sdk` fails).

## 0.7.13 — 2026-08-03

⚠️ **Also unimportable — see the advisory above.** `publish.yml`'s raw-`buf generate` defect
(fixed in 0.7.16, #28) predates this release too; the packaging fixes below landed in source but
never reached a consumer, because the wheel that shipped them couldn't be imported.

> **Shipped as a patch, but the packaging changes below are breaking.** The version number could not
> say so: seam-sdk follows the runtime's version, and the runtime's own history for this release
> contained nothing breaking, so release-plz computed a patch. Read this section before upgrading a
> pinned consumer. (Resolvers still do the safe thing — a consumer pinned below any floor resolves
> to 0.7.12 rather than installing something it cannot import — but the number is not the signal it
> would normally be.)

### Breaking — Python packaging metadata

Three declared dependency floors were wrong and are now correct. Each one previously **resolved
cleanly and then failed inside the consumer's process**, which is the worst shape a packaging defect
can have: the error names protobuf, or grpc, or nothing at all, and never names us.

| | Was | Now | What the old floor allowed |
|---|---|---|---|
| `requires-python` | `>=3.9` | `>=3.10` | A 3.9 install that resolved, then failed at `import seam_sdk` — protobuf 7.x needs 3.10. |
| `protobuf` | `>=5` | `>=7.35.1,<8` | Runtime 6.x against gencode 7.35.1 → `VersionError` at `import seam_sdk`. |
| `grpcio` | `>=1.60` | `>=1.64` | 1.60–1.62 → `TypeError: unexpected keyword argument '_registered_method'` at `SeamClient.connect()`. |

**If you pin below any of these, you can no longer resolve `seam-sdk`.** That is the intended
outcome — the alternative is resolving successfully and failing at import — but it is a breaking
change, and it is why this belongs in a minor release rather than a patch.

The protobuf one was not theoretical: it took a consumer's entire test suite from 88 passing to
**zero collected**, and from inside that repo it looked like their bug.

Both the protobuf and grpcio floors are now **derived from the generated stubs and asserted in CI**
(`python/tests/test_protobuf_floor.py`, `python/tests/test_grpcio_floor.py`) rather than pinned.
`_gen` is regenerated by `make generate` against buf's *remote* plugins, which track latest, so the
required versions move without anyone editing the dependency list. A regenerate that outruns a
declared floor now fails here instead of in a consumer's import.

`grpcio` needs the later of two versions, which is worth knowing if you maintain a fork: the stubs
use the registered-method convention on **both** sides — `_registered_method=True` on the client
(grpcio 1.63) and `server.add_registered_method_handlers`, emitted unguarded, on the server
(grpcio 1.64). A floor of 1.63 installs, connects, and then raises `AttributeError` from every
`add_*Servicer_to_server`.

### Fixed

- **Admission-ticket refresh stampede.** N concurrent callers receiving `UNAUTHENTICATED` produced
  N re-admits: each threw away the ticket the previous one had just minted. It triggers on mass
  revocation — precisely when the admission endpoint is least able to absorb a fan-out. Refresh now
  re-checks under a lock and coalesces to one re-admit. Cold start always coalesced correctly, which
  is why the existing suite stayed green over it.
- **Ticket locking is per-AID**, so a slow `Admit` for one identity no longer blocks another
  identity from reading its own cached ticket.

### Added

- `close()`, `__enter__`/`__exit__` on the two **sync** clients (`SeamClient`, `SeamAdminClient`).
  Only the aio client had them; a process that built a client per request leaked a channel, its
  connection, and its keepalive timers every time, silently.
- A `timeout` on **every** `SeamAdminClient` method, defaulting to `DEFAULT_ADMIN_TIMEOUT_S` (30 s).
  Previously none of them took one — including `erase_subject`, which crypto-shreds a subject's
  records and could hang an operator's process indefinitely with no way to learn whether the erasure
  landed. `stream_events` deliberately remains unbounded: a gRPC deadline bounds the whole stream,
  not the gap between events, so any finite default would kill a healthy `follow=True` tail.

### Changed

- `timeout` is documented as **per-RPC, not an overall call budget**. Unchanged behaviour, now
  stated: `authorize` may make up to six wire calls (admit handshake, the Authorize, a refresh, a
  retried Authorize), so a caller needing a hard overall bound must impose its own outer clock.

### Internal

- The version stamp moved from inline YAML to `scripts/set_version.sh`, tested on every PR by
  `scripts/test_set_version.sh`. It previously matched pyproject's `version` key by line number,
  with two lines of headroom in a file whose every other field carries a multi-line comment.
