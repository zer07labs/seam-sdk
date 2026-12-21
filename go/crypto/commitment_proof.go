package crypto

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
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
	// NowS is the clock, in Unix seconds, for the TCT's `exp`. nil = now.
	NowS *int64
}

// CommitmentProofReport is a verified proof. DecisionID is the decision the record is bound to ("" when the
// caller gave none). Route is PersonRouteDecided for a valid seal kind 6 and "" otherwise; Participant and
// PersonAction are then the person's. SealKind is the Gate seal kind of a v7 record ("" when it has none).
type CommitmentProofReport struct {
	Verified       bool
	DecisionID     string
	Route          string
	DigestVersion  string
	SealKind       string
	VotersVerified int
	Participant    string
	PersonAction   string
}

// VerifyCommitmentProof verifies seamd's REST commitment proof (`{"commitment": {...}, "issuer_aid": ...}`, or
// the bare commitment object) against the PINNED issuerAID, offline. It is the counterpart of `seam-verify
// commitment <proof> --issuer <AID> [--decision <ID>]`. The proof carries bytes as JSON integer arrays (or
// hex), `gate_v2` as the exact Gate body v2/v3, and `env` as the chain's env. In order, it checks:
//
//  1. the published explanation_digest is the entries' own. Absent entries are the EMPTY explanation, so a
//     proof whose person_decision entry was stripped does not pass on its published digest;
//  2. the TCT envelope and its seal-key certificate under the pinned issuer;
//  3. the statement selects v5, v6 or v7, and the digest is recomputed under that version only;
//  4. opts.DecisionID, when given, is the decision the TCT's `jti` names at one millisecond of its `iat`
//     second (a bare proof carries no seal time), else record_v7_decision_binding;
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
	if _, err := commitmentExplanationDigest(p.commitment); err != nil || p.entriesUnreadable {
		return none, proofRefused("explanation_digest_mismatch")
	}
	nowS := time.Now().Unix()
	if opts.NowS != nil {
		nowS = *opts.NowS
	}
	env, err := readTCTEnvelope(issuerAID, p.tct, nowS)
	if err != nil {
		return none, proofRule(err, "tct_unverified")
	}
	version, signed, err := selectFromExt(env.ext)
	if err != nil {
		return none, proofRule(err, "commitment_unreadable")
	}
	digest, err := expectedCommitmentDigestFor(version, p.commitment, true)
	if err != nil {
		return none, proofRule(err, "commitment_unreadable")
	}
	if p.unreadable {
		return none, proofRefused("commitment_unreadable")
	}
	if signed != digest {
		return none, proofRefused("commitment_digest_mismatch")
	}
	bound := ""
	if opts.DecisionID != nil {
		if !namesDecision(*opts.DecisionID, env) {
			return none, proofRefused("record_v7_decision_binding")
		}
		bound = *opts.DecisionID
	}
	c := p.commitment
	// GateV2 is nil for a v5/v6 record: their projection refused one.
	route, err := CheckPersonDecisionRecord(c.GateV2, c.Action, c.Explanation, issuerAID, bound, opts.Namespace)
	if err != nil {
		return none, proofRule(err, "commitment_unreadable")
	}
	if c.Selection != nil {
		if res := VerifySelection(*c.Selection, c.Explanation, c.Action); !res.OK() {
			return none, proofRefused(res.Result)
		}
	}
	report := CommitmentProofReport{Verified: true, DecisionID: bound, Route: route, DigestVersion: version.String()}
	if c.GateV2 != nil {
		gate, err := DecodeGateSealBody(c.GateV2)
		if err != nil {
			return none, proofRule(err, "commitment_unreadable")
		}
		report.SealKind = gate.SealKind()
	}
	for _, e := range c.Explanation {
		if e.VoterVerification != nil {
			report.VotersVerified++
		}
		if route == PersonRouteDecided && e.Kind == PersonDecisionKind {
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

// namesDecision is the bare-proof binding: the `jti` is TCTJTI(decisionID, ms) for one ms in the `iat` second.
func namesDecision(decisionID string, env tctEnvelope) bool {
	var jti string
	if decisionID == "" || json.Unmarshal(env.jti, &jti) != nil || jti == "" {
		return false
	}
	if env.iat < 0 || env.iat > math.MaxInt64/1000 {
		return false
	}
	base := env.iat * 1000
	for k := int64(0); k < 1000 && k <= math.MaxInt64-base; k++ {
		if want, ok := TCTJTI(decisionID, base+k); ok && want == jti {
			return true
		}
	}
	return false
}

// parsedProof is a proof whose members all have the right JSON type.
type parsedProof struct {
	commitment Commitment
	tct        string
	// unreadable is a member the runtime could not have sealed: text with a lone surrogate, or a selection
	// that is not a block (commitment then has no Selection). The proof is refused once no earlier rule has
	// refused it. entriesUnreadable is the same for the text of the explanation.
	unreadable, entriesUnreadable bool
}

// parseCommitmentProof reads the proof JSON. Member names are matched exactly: a struct decode would also
// accept another letter case, and would drop a member it does not know.
func parseCommitmentProof(issuerAID string, proof []byte) (parsedProof, error) {
	var out parsedProof
	// encoding/json reads bytes that are not UTF-8 as U+FFFD, which is other text than was served.
	if !utf8.Valid(proof) || hasDuplicateKey(proof) {
		return out, proofRefused("proof_malformed")
	}
	root, ok := jsonObject(proof)
	if !ok {
		return out, proofRefused("proof_malformed")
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
	c := Commitment{
		ID:                 r.requiredText(root, "id"),
		Action:             r.requiredText(root, "action"),
		Authority:          r.requiredText(root, "authority"),
		AuthMethod:         r.requiredText(root, "auth_method"),
		TrustBasis:         r.requiredText(root, "trust_basis"),
		Supersedes:         r.optionalText(root, "supersedes"),
		Committer:          r.text(root, "committer"),
		ExplanationDigest:  r.bytes(root, "explanation_digest"),
		Explanation:        []ExplanationEntry{},
		GoverningDocSha256: r.bytes(root, "governing_doc_sha256"),
		GateBody:           r.bytes(root, "gate"),
		GateV2:             r.bytes(root, "gate_v2"),
		Env:                r.optionalText(root, "env"),
	}
	if len(c.ExplanationDigest) == 0 {
		c.ExplanationDigest = nil // served as [] when unpublished
	}
	entries := &proofReader{}
	for _, raw := range r.array(root, "explanation") {
		c.Explanation = append(c.Explanation, entries.entry(raw))
	}
	r.bad = r.bad || entries.bad
	out.unreadable, out.entriesUnreadable = r.notText, entries.notText
	if raw, ok := present(root, "selection"); ok {
		if raw[0] == '{' {
			c.Selection = readSelection(raw)
			out.unreadable = out.unreadable || c.Selection == nil
		} else {
			r.bad = true
		}
	}
	if r.bad {
		return out, proofRefused("proof_malformed")
	}
	out.commitment = c
	if raw, ok := present(root, "signed_artifact"); ok {
		if raw[0] == '"' {
			out.tct = r.text(root, "signed_artifact")
		} else {
			b := r.intArray(raw)
			if !r.bad && !utf8.Valid(b) {
				return out, proofRefused("tct_not_compact_jws")
			}
			out.tct = string(b)
		}
	}
	if r.bad {
		return out, proofRefused("proof_malformed")
	}
	if out.tct == "" {
		return out, proofRefused("signed_artifact_missing")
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
// the whole proof. notText is a string with a lone surrogate, which has no UTF-8 form: encoding/json reads it
// as U+FFFD, and the runtime never sealed it.
type proofReader struct{ bad, notText bool }

// str is a JSON string.
func (r *proofReader) str(raw json.RawMessage) string {
	var s string
	if raw[0] != '"' || json.Unmarshal(raw, &s) != nil {
		r.bad = true
	}
	r.notText = r.notText || hasLoneSurrogate(raw)
	return s
}

// hasLoneSurrogate reports a \uD800-\uDFFF escape that is not half of a pair in raw, a well-formed JSON string.
func hasLoneSurrogate(raw []byte) bool {
	unit := func(i int) rune {
		if i+6 > len(raw) || raw[i] != '\\' || raw[i+1] != 'u' {
			return -1
		}
		n, err := strconv.ParseUint(string(raw[i+2:i+6]), 16, 16)
		if err != nil {
			return -1
		}
		return rune(n)
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		u := unit(i)
		switch {
		case !utf16.IsSurrogate(u):
			i++ // the escaped character
		case utf16.DecodeRune(u, unit(i+6)) == utf8.RuneError:
			return true
		default:
			i += 11
		}
	}
	return false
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
func (r *proofReader) uint(raw json.RawMessage, bits int) uint64 {
	n, err := strconv.ParseUint(string(raw), 10, bits)
	if err != nil {
		r.bad = true
	}
	return n
}

// u64 is an unsigned integer member; absent or null is 0.
func (r *proofReader) u64(obj map[string]json.RawMessage, key string) uint64 {
	raw, ok := present(obj, key)
	if !ok {
		return 0
	}
	return r.uint(raw, 64)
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

// bytes is an integer-array or hex member; absent or null is nil, and an empty one is not nil.
func (r *proofReader) bytes(obj map[string]json.RawMessage, key string) []byte {
	raw, ok := present(obj, key)
	if !ok {
		return nil
	}
	if raw[0] != '"' {
		return r.intArray(raw)
	}
	b, err := hex.DecodeString(r.text(obj, key))
	if err != nil {
		r.bad = true
	}
	return b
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
	obj, ok := jsonObject(raw)
	if !ok {
		r.bad = true
		return ExplanationEntry{}
	}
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
	obj, ok := jsonObject(raw)
	if !ok {
		r.bad = true
		return nil
	}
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

// readSelection reads a served selection block, or nil when it is not one the runtime could have sealed.
// Every member is required; only a context pair's content_hash may be null.
func readSelection(raw json.RawMessage) *SelectionBlock {
	obj, ok := jsonObject(raw)
	if !ok {
		return nil
	}
	r := &proofReader{}
	u32 := func(o map[string]json.RawMessage, key string) uint32 { return uint32(r.uint(o[key], 32)) }
	list := func(key string) []json.RawMessage {
		if _, ok := present(obj, key); !ok {
			r.bad = true
		}
		return r.array(obj, key)
	}
	texts := func(key string) []string {
		var out []string
		for _, raw := range list(key) {
			out = append(out, r.str(raw))
		}
		return out
	}
	b := SelectionBlock{
		Rule:             r.requiredText(obj, "rule"),
		RuleVersion:      u32(obj, "rule_version"),
		DefaultWeight:    u32(obj, "default_weight"),
		Tie:              r.requiredText(obj, "tie"),
		Abstention:       r.requiredText(obj, "abstention"),
		MinBallots:       u32(obj, "min_ballots"),
		PolicyVersion:    r.requiredText(obj, "policy_version"),
		RulesDigest:      r.bytes(obj, "rules_digest"),
		Participants:     texts("participants"),
		OnBehalfOf:       texts("on_behalf_of"),
		WinnerProposalID: r.requiredText(obj, "winner_proposal_id"),
	}
	for _, raw := range list("weights") {
		w, _ := jsonObject(raw)
		b.Weights = append(b.Weights, SelectionWeight{Participant: r.requiredText(w, "participant"), Weight: u32(w, "weight")})
	}
	for _, raw := range list("context") {
		x, _ := jsonObject(raw)
		b.Context = append(b.Context, SelectionContext{CtxRef: r.requiredText(x, "ctx_ref"), ContentHash: r.text(x, "content_hash")})
	}
	if r.bad || r.notText {
		return nil
	}
	body, err := SelectionBody(b)
	if err != nil {
		return nil
	}
	if _, err := DecodeSelectionBody(body); err != nil {
		return nil
	}
	return &b
}
