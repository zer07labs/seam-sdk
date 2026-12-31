package crypto

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zer07labs/seam-sdk/go/ids"
)

// CommitmentProofRefused is a commitment proof that does not verify. Rule names the first check it fails: a
// TCT or digest rule (tct_*, seal_key_cert_unverified, statement_*, commitment_digest_mismatch, a v7
// projection rule such as v7_gate_v2_missing), record_v7_decision_binding, a voter failure (BadSignature,
// Malformed, Missing, WrongIssuer, MixedSession, WrongDecision, UnexpectedRecord), a CheckSealKind rule, a
// person-decision.v1 reader rule, a VerifySelection result, or proof_malformed when nothing more specific
// names the input.
type CommitmentProofRefused struct{ Rule string }

func (e *CommitmentProofRefused) Error() string { return "commitment proof refused: " + e.Rule }

func proofRefused(rule string) error { return &CommitmentProofRefused{Rule: rule} }

// CommitmentProofOptions are the optional inputs of VerifyCommitmentProof. The zero value gives none.
type CommitmentProofOptions struct {
	// DecisionID is the decision the caller expects this record to be, e.g. the id it committed under.
	DecisionID *string
	// Namespace additionally binds the namespace of a person decision's record.
	Namespace *string
	// NowS is the clock, in Unix seconds, for the TCT's `iat` and `exp`, each with 30 s of skew. nil = now.
	NowS *int64
}

// CommitmentProofReport is a verified proof. DecisionID is the decision the record is bound to ("" when the
// caller gave none). Answer is whether the record can be read as an answer: it verified and its ContentState is
// ContentComplete. A record verifies without that when it has content the proof does not show. RequesterNotShown is
// whether it names a requester the proof does not show. Route is PersonRouteDecided for a valid seal kind 6,
// PersonRouteDecidedInOutage for a valid seal kind 7 and "" otherwise; with a route, Participant and PersonAction
// are the person's. SealKind is the Gate seal kind of a v7 or v8 record ("" when it has none).
//
// GateAnswer is "read" when the sealed answer was read, "not_read" when this SDK cannot read it (an older or
// unknown answer: the seal kind was not checked against it), and "" for a record without an answer.
//
// DecidedAmount is the amount the caller stated, from the items shown. Outage is what the server states of an
// outage of the model (seal kind 7): its own statement, which nothing here proves. Contexts are the names of the
// documents sent with the decision (CompareStamp), nil for a decision without a selection, whose contexts only
// the seal event covers.
//
// StatedBy has one member per explanation entry, in order: "caller" for an evaluation or a proposal without a voter
// record, which the caller stated, and "" for every other entry.
type CommitmentProofReport struct {
	Verified          bool
	Answer            bool
	ContentState      ContentState
	RequesterNotShown bool
	DecisionID        string
	Route             string
	DigestVersion     string
	SealKind          string
	GateAnswer        string
	VotersVerified    int
	Participant       string
	PersonAction      string
	DecidedAmount     *DecidedAmount
	Outage            *GateBodyV4
	Contexts          []string
	StatedBy          []string
}

// VerifyCommitmentProof verifies seamd's REST commitment proof (`{"commitment": {...}, "issuer_aid": ...}`, or
// the bare commitment object) against the PINNED issuerAID, offline. It is the counterpart of `seam-verify
// commitment <proof> --issuer <AID> [--decision <ID>]`.
//
// Pass the response's own JSON text. It is read strictly (strictJSON). The proof carries bytes as JSON integer
// arrays or padded standard base64, a Gate body (`gate`, `gate_v2`) as lowercase hex, an integer array or
// {"body": ...}, and `env` as the chain's env. The bytes inside `items` and `requester` are integer arrays only.
// In order, it checks:
//
//  1. the explanation_digest is published (explanation_digest_missing) and is the entries' own. Absent entries
//     are the EMPTY explanation, so a proof whose person_decision entry was stripped does not pass on its
//     published digest;
//  2. the TCT envelope and its seal-key certificate under the pinned issuer;
//  3. the statement selects v5, v6, v7 or v8, and the digest is recomputed under that version only. v8's
//     items and requester are first checked against their own bodies (unknown_item for a critical item this
//     SDK does not know);
//  4. opts.DecisionID, when given, is the decision the TCT's `jti` names at one millisecond of its `iat`
//     second (a bare proof carries no seal time), else record_v7_decision_binding. A v7 or v8
//     record's env must then be the one that id's placement names (env_not_the_placements);
//  5. the voter records, scoped to that decision's session, the seal kind against the Gate body, and
//     person-decision.v1's reader rule (CheckPersonDecisionRecord). Without a decision id a person_decided
//     seal is refused (seal_person_decided_unchecked);
//  6. the option selection, recomputed from the entries (VerifySelection).
//
// Every refusal is a *CommitmentProofRefused naming the first rule broken, with a zero report. Malformed
// input is refused, never a panic.
func VerifyCommitmentProof(issuerAID string, proof []byte, opts CommitmentProofOptions) (CommitmentProofReport, error) {
	var none CommitmentProofReport
	p, err := parseCommitmentProof(issuerAID, proof)
	if err != nil {
		return none, err
	}
	nowS := time.Now().Unix()
	if opts.NowS != nil {
		nowS = *opts.NowS
	}
	env, err := readTCTEnvelope(issuerAID, p.tct, nowS)
	if err != nil {
		return none, proofRule(err, "tct_unverified")
	}
	version, signed, err := env.version()
	if err != nil {
		return none, proofRule(err, "commitment_unreadable")
	}
	if err := matchProofDigest(version, signed, p.commitment); err != nil {
		return none, err
	}
	bound := ""
	if opts.DecisionID != nil {
		if _, ok := sealTimeOf(*opts.DecisionID, env); !ok {
			return none, proofRefused("record_v7_decision_binding")
		}
		bound = *opts.DecisionID
	}
	return reportProof(version, p.commitment, issuerAID, bound, opts.Namespace)
}

// matchProofDigest recomputes the digest under the version the statement selected and compares it with the
// signed one.
func matchProofDigest(version CommitmentVersion, signed string, c Commitment) error {
	digest, err := expectedCommitmentDigestFor(version, c, true)
	if err != nil {
		return proofRule(err, "commitment_unreadable")
	}
	if signed != digest {
		return proofRefused("commitment_digest_mismatch")
	}
	return nil
}

// reportProof is what remains once the token is known to seal c: the env, the voter records, the person's
// decision and the selection. bound is the decision the token names, or "".
func reportProof(version CommitmentVersion, c Commitment, issuerAID, bound string, namespace *string) (CommitmentProofReport, error) {
	var none CommitmentProofReport
	route, err := checkRecordContent(version, c, issuerAID, bound, namespace)
	if err != nil {
		return none, proofRule(err, "commitment_unreadable")
	}
	// GateV2 is nil for a v5/v6 record: their projection refused one. A v8 record need not have one.
	state := contentState(c.Items)
	report := CommitmentProofReport{
		Verified: true, Answer: state.Complete(), ContentState: state,
		RequesterNotShown: c.Requester != nil && c.Requester.Raw == nil,
		DecisionID:        bound, Route: route, DigestVersion: version.String(),
	}
	if c.GateV2 != nil {
		gate, err := DecodeGateSealBody(c.GateV2)
		if err != nil {
			return none, proofRule(err, "commitment_unreadable")
		}
		report.SealKind, report.GateAnswer, report.Outage = gate.SealKind(), gate.AnswerWord(), gate.V4
	}
	if c.Items != nil && c.Items.Raw != nil {
		items, err := DecodeItems(c.Items.Raw)
		if err != nil {
			return none, proofRule(err, "commitment_unreadable")
		}
		report.DecidedAmount = items.DecidedAmount()
	}
	if c.Selection != nil {
		report.Contexts = []string{}
		for _, x := range c.Selection.Context {
			report.Contexts = append(report.Contexts, x.CtxRef)
		}
	}
	report.StatedBy = make([]string, len(c.Explanation))
	for i, e := range c.Explanation {
		if e.VoterVerification != nil {
			report.VotersVerified++
		} else if e.Kind == "evaluation" || e.Kind == "proposal" {
			report.StatedBy[i] = "caller"
		}
		if route != "" && e.Kind == PersonDecisionKind {
			report.Participant, report.PersonAction = e.Participant, e.Value
		}
	}
	return report, nil
}

// proofRule names a failed check by its own rule, or by fallback when the check has none.
func proofRule(err error, fallback string) error {
	var r *Refusal
	if errors.As(err, &r) {
		return proofRefused(r.Rule)
	}
	var v *VoterCheckFailure
	if errors.As(err, &v) {
		return proofRefused(v.Failure)
	}
	return proofRefused(fallback)
}

// sealTimeOf is the bare-proof binding: the ms in the `iat` second for which the `jti` is TCTJTI(decisionID, ms),
// or false when there is none.
func sealTimeOf(decisionID string, env tctEnvelope) (int64, bool) {
	var jti string
	if decisionID == "" || json.Unmarshal(env.jti, &jti) != nil || jti == "" {
		return 0, false
	}
	if env.iat < 0 || env.iat > math.MaxInt64/1000 {
		return 0, false
	}
	base := env.iat * 1000
	for k := int64(0); k < 1000 && k <= math.MaxInt64-base; k++ {
		if want, ok := TCTJTI(decisionID, base+k); ok && want == jti {
			return base + k, true
		}
	}
	return 0, false
}

// envIsThePlacements reports whether decisionID is a v2 id whose placement names env.
func envIsThePlacements(env, decisionID string) bool {
	id, err := ids.ParseDecisionID(decisionID)
	return err == nil && id.Form == 2 && id.Env == env
}

// parsedProof is a proof whose members all have the right JSON type.
type parsedProof struct {
	commitment Commitment
	tct        string
}

// parseCommitmentProof reads the proof JSON, and checks the published explanation digest against the entries.
// Member names are matched exactly: a struct decode would also accept another letter case, and would drop a
// member it does not know.
func parseCommitmentProof(issuerAID string, proof []byte) (parsedProof, error) {
	var out parsedProof
	if !strictJSON(proof) {
		return out, proofRefused("proof_malformed")
	}
	root, ok := jsonObject(proof)
	if !ok {
		return out, proofRefused("proof_malformed")
	}
	if _, ok := root["record_export"]; ok { // a single-record export, which this reader does not read
		return out, proofRefused("record_export")
	}
	if inner, ok := jsonObject(root["commitment"]); ok {
		if named, ok := present(root, "issuer_aid"); ok {
			var s string
			if json.Unmarshal(named, &s) != nil || s != issuerAID {
				return out, proofRefused("issuer_mismatch")
			}
		}
		root = inner
	}
	r := &proofReader{}
	entries := r.array(root, "explanation")
	env := r.optionalText(root, "env")
	published := r.bytes(root, "explanation_digest")
	if r.bad {
		return out, proofRefused("proof_malformed")
	}
	if len(published) == 0 {
		return out, proofRefused("explanation_digest_missing")
	}
	out.commitment = Commitment{
		ID:                 r.requiredText(root, "id"),
		Action:             r.requiredText(root, "action"),
		Authority:          r.requiredText(root, "authority"),
		AuthMethod:         r.requiredText(root, "auth_method"),
		TrustBasis:         r.requiredText(root, "trust_basis"),
		Supersedes:         r.optionalText(root, "supersedes"),
		Committer:          r.text(root, "committer"),
		ExplanationDigest:  published,
		Explanation:        []ExplanationEntry{},
		GoverningDocSha256: r.bytes(root, "governing_doc_sha256"),
		Selection:          r.selection(root),
		GateBody:           r.gateBytes(root, "gate"),
		GateV2:             r.gateBytes(root, "gate_v2"),
		Env:                env,
	}
	for _, raw := range entries {
		out.commitment.Explanation = append(out.commitment.Explanation, r.entry(raw))
	}
	token := r.bytes(root, "signed_artifact")
	var err error
	out.commitment.Items, out.commitment.Requester, err = readCommitmentParts(root, restBytes)
	switch {
	case r.bad:
		return out, proofRefused("proof_malformed")
	case err != nil:
		return out, proofRule(err, "proof_malformed")
	case !utf8.Valid(token):
		return out, proofRefused("tct_not_compact_jws")
	case len(token) == 0:
		return out, proofRefused("signed_artifact_missing")
	}
	out.tct = string(token)
	if _, err := commitmentExplanationDigest(out.commitment); err != nil {
		return out, proofRefused("explanation_digest_mismatch")
	}
	return out, nil
}

// jsonObject reads raw as a JSON object; anything else, null included, is not one.
func jsonObject(raw []byte) (map[string]json.RawMessage, bool) {
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil || obj == nil {
		return nil, false
	}
	return obj, true
}

// present is a member that is there and not null.
func present(obj map[string]json.RawMessage, key string) (json.RawMessage, bool) {
	raw, ok := obj[key]
	if !ok || len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil, false
	}
	return raw, true
}

// proofReader reads members by their exact JSON type. The first wrong type sets bad, and the caller refuses
// the whole proof.
type proofReader struct{ bad bool }

// str is a JSON string.
func (r *proofReader) str(raw json.RawMessage) string {
	var s string
	if raw[0] != '"' || json.Unmarshal(raw, &s) != nil {
		r.bad = true
	}
	return s
}

// object is a JSON object. Its members read as absent when it is not one.
func (r *proofReader) object(raw json.RawMessage) map[string]json.RawMessage {
	obj, ok := jsonObject(raw)
	r.bad = r.bad || !ok
	return obj
}

func (r *proofReader) optionalText(obj map[string]json.RawMessage, key string) *string {
	raw, ok := present(obj, key)
	if !ok {
		return nil
	}
	s := r.str(raw)
	return &s
}

// text is a string member; absent or null is "".
func (r *proofReader) text(obj map[string]json.RawMessage, key string) string {
	if s := r.optionalText(obj, key); s != nil {
		return *s
	}
	return ""
}

func (r *proofReader) requiredText(obj map[string]json.RawMessage, key string) string {
	s := r.optionalText(obj, key)
	if s == nil {
		r.bad = true
		return ""
	}
	return *s
}

// uint is an unsigned integer literal of at most bits bits, never a float spelling or a string.
func (r *proofReader) uint(raw []byte, bits int) uint64 {
	n, err := strconv.ParseUint(string(raw), 10, bits)
	if err != nil {
		r.bad = true
	}
	return n
}

// uintMember is an unsigned integer member: a JSON integer, or its canonical decimal text, which is how
// protobuf JSON writes a 64-bit integer. Absent or null is 0.
func (r *proofReader) uintMember(obj map[string]json.RawMessage, key string, bits int) uint64 {
	raw, ok := present(obj, key)
	if !ok {
		return 0
	}
	if raw[0] != '"' {
		return r.uint(raw, bits)
	}
	s := r.str(raw)
	if len(s) > 1 && s[0] == '0' {
		r.bad = true
	}
	return r.uint([]byte(s), bits)
}

func (r *proofReader) u64(obj map[string]json.RawMessage, key string) uint64 {
	return r.uintMember(obj, key, 64)
}

func (r *proofReader) u32(obj map[string]json.RawMessage, key string) uint32 {
	return uint32(r.uintMember(obj, key, 32))
}

// array is an array member; absent or null is empty.
func (r *proofReader) array(obj map[string]json.RawMessage, key string) []json.RawMessage {
	raw, ok := present(obj, key)
	if !ok {
		return nil
	}
	var items []json.RawMessage
	if json.Unmarshal(raw, &items) != nil {
		r.bad = true
	}
	return items
}

// intArray is bytes as seamd serves them: an array of integers 0 to 255.
func (r *proofReader) intArray(raw json.RawMessage) []byte {
	var items []json.RawMessage
	if json.Unmarshal(raw, &items) != nil {
		r.bad = true
		return nil
	}
	out := make([]byte, 0, len(items))
	for _, item := range items {
		out = append(out, byte(r.uint(item, 8)))
	}
	return out
}

// bytes is a byte member: an array of integers, or standard base64 with its padding. Never hex, which is only
// for a Gate body (gateBytes). Absent or null is nil, and an empty one is not nil.
func (r *proofReader) bytes(obj map[string]json.RawMessage, key string) []byte {
	raw, ok := present(obj, key)
	if !ok {
		return nil
	}
	if raw[0] != '"' {
		return r.intArray(raw)
	}
	s := r.str(raw)
	b, err := base64.StdEncoding.DecodeString(s)
	// The decoder skips line breaks and ignores loose trailing bits. The re-encoding shows both.
	if err != nil || base64.StdEncoding.EncodeToString(b) != s {
		r.bad = true
	}
	return b
}

// gateBytes is a Gate body: lowercase hex, an integer array, or {"body": <byte member>}.
func (r *proofReader) gateBytes(obj map[string]json.RawMessage, key string) []byte {
	raw, ok := present(obj, key)
	if !ok {
		return nil
	}
	switch raw[0] {
	case '"':
		s := r.str(raw)
		b, err := hex.DecodeString(s)
		if err != nil || hex.EncodeToString(b) != s {
			r.bad = true
		}
		return b
	case '{':
		inner, _ := jsonObject(raw)
		if b := r.bytes(inner, "body"); b != nil {
			return b
		}
		return []byte{}
	}
	return r.intArray(raw)
}

// word is a digest word, given as itself or as the proto enum name (EXPLANATION_KIND_VOTE,
// VOTER_VERIFICATION_POP).
func (r *proofReader) word(obj map[string]json.RawMessage, key, prefix string) string {
	s := r.requiredText(obj, key)
	if rest, ok := strings.CutPrefix(s, prefix); ok {
		return strings.ToLower(rest)
	}
	return s
}

func (r *proofReader) entry(raw json.RawMessage) ExplanationEntry {
	obj := r.object(raw)
	e := ExplanationEntry{
		Kind:         r.word(obj, "kind", "EXPLANATION_KIND_"),
		Participant:  r.text(obj, "participant"),
		ProposalID:   r.text(obj, "proposal_id"),
		Value:        r.text(obj, "value"),
		Reason:       r.text(obj, "reason"),
		RationaleRef: r.optionalText(obj, "rationale_ref"),
	}
	if raw, ok := present(obj, "confidence"); ok {
		var f float64
		if json.Unmarshal(raw, &f) != nil {
			r.bad = true
		}
		e.Confidence = &f
	}
	if raw, ok := present(obj, "voter_verification"); ok {
		e.VoterVerification = r.voter(raw)
	}
	return e
}

func (r *proofReader) voter(raw json.RawMessage) *VoterVerification {
	obj := r.object(raw)
	return &VoterVerification{
		Method:            r.word(obj, "method", "VOTER_VERIFICATION_"),
		Principal:         r.text(obj, "principal"),
		ContentDigest:     r.bytes(obj, "content_digest"),
		IssuedAtMs:        r.u64(obj, "issued_at_ms"),
		ExpiresAtMs:       r.u64(obj, "expires_at_ms"),
		Signature:         r.bytes(obj, "signature"),
		SignerCertificate: r.bytes(obj, "signer_certificate"),
		Tenant:            r.text(obj, "tenant"),
		Namespace:         r.text(obj, "namespace"),
		SessionID:         r.text(obj, "session_id"),
		OpenedAtMillis:    r.u64(obj, "opened_at_millis"),
		Issuer:            r.text(obj, "issuer"),
		Audience:          r.text(obj, "audience"),
		AcceptedAtMs:      r.u64(obj, "accepted_at_ms"),
	}
}

// selection is the served selection block, an object only; absent or null is nil. A member the block leaves out
// is empty, except rules_digest, which must be 32 bytes. Whether the block can be sealed is SelectionBody's to
// say when the digest is computed.
func (r *proofReader) selection(root map[string]json.RawMessage) *SelectionBlock {
	raw, ok := present(root, "selection")
	if !ok {
		return nil
	}
	obj := r.object(raw)
	texts := func(key string) []string {
		var out []string
		for _, raw := range r.array(obj, key) {
			out = append(out, r.str(raw))
		}
		return out
	}
	b := &SelectionBlock{
		Rule:             r.text(obj, "rule"),
		RuleVersion:      r.u32(obj, "rule_version"),
		DefaultWeight:    r.u32(obj, "default_weight"),
		Tie:              r.text(obj, "tie"),
		Abstention:       r.text(obj, "abstention"),
		MinBallots:       r.u32(obj, "min_ballots"),
		PolicyVersion:    r.text(obj, "policy_version"),
		RulesDigest:      r.bytes(obj, "rules_digest"),
		Participants:     texts("participants"),
		OnBehalfOf:       texts("on_behalf_of"),
		WinnerProposalID: r.text(obj, "winner_proposal_id"),
		StatementDigest:  r.bytes(obj, "statement_digest"),
	}
	r.bad = r.bad || len(b.RulesDigest) != sha256.Size
	for _, raw := range r.array(obj, "weights") {
		w := r.object(raw)
		b.Weights = append(b.Weights, SelectionWeight{Participant: r.text(w, "participant"), Weight: r.u32(w, "weight")})
	}
	for _, raw := range r.array(obj, "context") {
		x := r.object(raw)
		b.Context = append(b.Context, SelectionContext{CtxRef: r.text(x, "ctx_ref"), ContentHash: r.text(x, "content_hash")})
	}
	return b
}
