package crypto

// `seam-person-decision-v1`: a person's signed decision on a routed case, and the reader rule for a record
// sealed person_decided (Gate seal kind 6; person-decision-runtime T2/T3).
//
// Spec (seam-runtime, frozen): docs/specs/person-decision.v1.md. Vectors:
// conformance/person_decision_v1_vector.json (the byte constructions, both signature algorithms and the
// offline window) and conformance/v7/person_decision_records.json (runtime-minted records). An independent
// reading, sharing no code with the runtime:
//
//	F(x)    = u32_LE(len(x)) ‖ x
//	content = SHA-256( F("seam-person-decision-v1") ‖ F(tenant) ‖ F(namespace) ‖ F(decision_id)
//	                 ‖ case_digest[32] ‖ F(action) )
//	signed  = F("seam-person-decision-v1") ‖ F(issuer) ‖ F(audience) ‖ F(voter_aid) ‖ F(participant)
//	        ‖ content[32] ‖ be64(issued_at_ms) ‖ be64(expires_at_ms) ‖ F(reason)
//
// The signature is exactly 64 bytes, by the algorithm the voter AID pins: Ed25519 (strict) for
// `aid:pubkey:[ed25519:]<b64url 32 B>`, or P-256 ES256 (one SHA-256 of signed, raw R ‖ S, low-S only) for
// `aid:pubkey:p256:<b64url 33-byte compressed point>`. Twins: Python seam_sdk._person_decision, Rust
// verify/src/person.rs.
//
// This module has no transport, and the Go module does not import the generated stubs: a caller sets
// `PersonDecision{Participant, Proof: &VoterProof{Pop: &VoterPop{VoterAid, IssuedAtMs, ExpiresAtMs,
// Signature}}, Reason}` on `CommitRequest.person_decisions` field for field from PersonDecisionProof. The
// REST body takes PersonDecisionProof.ToREST().

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"math/big"
	"strings"
	"time"

	"github.com/zer07labs/seam-sdk/go/ids"
)

// PersonDecisionKind is the explanation kind word of a person's decision (person-decision.v1,
// ExplanationKind 6): its voter record is signed under seam-person-decision-v1, and only a reader that runs
// the reader rule (CheckPersonRoute) may accept it.
const PersonDecisionKind = "person_decision"

// PersonDecisionDomain is the domain tag, framed first in both content and signed (FROZEN: a change is a
// -v2 tag).
const PersonDecisionDomain = "seam-person-decision-v1"

// PersonDecisionMaxLifetimeMsDefault is the runtime's admission default for expires_at_ms - issued_at_ms
// (SEAM_PERSON_DECISION_MAX_LIFETIME_MS). Admission only: no reader applies it; SignPersonDecision refuses
// a window over it. PersonDecisionDefaultLifetimeMs is the sign helper's default lifetime.
const (
	PersonDecisionMaxLifetimeMsDefault uint64 = 15 * 60 * 1000
	PersonDecisionDefaultLifetimeMs    uint64 = 5 * 60 * 1000
	personDecisionSkewMs               uint64 = 60 * 1000
	personDecisionSigLen                      = 64
	p256AIDPrefix                             = "aid:pubkey:p256:"
)

// p256HalfN is n/2 for the P-256 group order n: an S above it is the high-S twin.
var p256HalfN = new(big.Int).Rsh(elliptic.P256().Params().N, 1)

func pdFrame(out, x []byte) ([]byte, error) {
	if uint64(len(x)) > math.MaxUint32 {
		return nil, fmt.Errorf("a framed field is over u32::MAX bytes")
	}
	out = binary.LittleEndian.AppendUint32(out, uint32(len(x)))
	return append(out, x...), nil
}

func pdFrames(out []byte, xs ...string) ([]byte, error) {
	var err error
	for _, x := range xs {
		if out, err = pdFrame(out, []byte(x)); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// ParseCaseDigest reads a case digest as an answer's inputs_hash text: `sha256:<64 lowercase hex>`.
func ParseCaseDigest(s string) ([32]byte, error) {
	var out [32]byte
	hx, ok := strings.CutPrefix(s, "sha256:")
	if !ok || len(hx) != 64 || strings.ToLower(hx) != hx {
		return out, fmt.Errorf("case_digest must be 'sha256:<64 lowercase hex>'")
	}
	if _, err := hex.Decode(out[:], []byte(hx)); err != nil {
		return out, fmt.Errorf("case_digest must be 'sha256:<64 lowercase hex>'")
	}
	return out, nil
}

// PersonDecisionContent is content (32 raw bytes): what the person decided. caseDigest is the answer's
// inputs_hash as 32 raw bytes (ParseCaseDigest reads its `sha256:<hex>` text); it is hashed raw, never
// framed.
func PersonDecisionContent(tenant, namespace, decisionID string, caseDigest [32]byte, action string) ([32]byte, error) {
	m, err := pdFrames(nil, PersonDecisionDomain, tenant, namespace, decisionID)
	if err != nil {
		return [32]byte{}, err
	}
	m = append(m, caseDigest[:]...)
	if m, err = pdFrame(m, []byte(action)); err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(m), nil
}

// PersonDecisionSigned is signed: the exact bytes the person's key signs. content is
// PersonDecisionContent (32 raw bytes, never framed); the times are be64. A content that is not 32 bytes
// is refused.
func PersonDecisionSigned(issuer, audience, voterAID, participant string, content []byte, issuedAtMs, expiresAtMs uint64, reason string) ([]byte, error) {
	if len(content) != sha256.Size {
		return nil, fmt.Errorf("content must be 32 bytes, got %d", len(content))
	}
	out, err := pdFrames(nil, PersonDecisionDomain, issuer, audience, voterAID, participant)
	if err != nil {
		return nil, err
	}
	out = append(out, content...)
	out = binary.BigEndian.AppendUint64(out, issuedAtMs)
	out = binary.BigEndian.AppendUint64(out, expiresAtMs)
	return pdFrame(out, []byte(reason))
}

// strictB64 decodes exactly n characters of unpadded base64url with canonical trailing bits.
func strictB64(s string, n int) ([]byte, bool) {
	if len(s) != n {
		return nil, false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return nil, false
		}
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return b, err == nil
}

// p256FromAID parses `aid:pubkey:p256:<44>` (a 33-byte SEC1 compressed point) to a public key.
func p256FromAID(aid string) (*ecdsa.PublicKey, bool) {
	raw, ok := strictB64(strings.TrimPrefix(aid, p256AIDPrefix), 44)
	if !ok || len(raw) != 33 || (raw[0] != 0x02 && raw[0] != 0x03) {
		return nil, false
	}
	x, y := elliptic.UnmarshalCompressed(elliptic.P256(), raw)
	if x == nil {
		return nil, false
	}
	return &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, true
}

// PersonDecisionSignatureOK reports whether signature is voterAID's over signed, by the algorithm the AID
// pins: exactly 64 bytes; Ed25519 strict (a non-canonical S or a small-order key or R refuses) for
// `aid:pubkey:ed25519:<43>` or the untagged `aid:pubkey:<43>`, or P-256 ES256 over one SHA-256 of signed,
// raw R ‖ S, with 0 < R < n and 0 < S <= n/2 (a high-S twin refuses) for `aid:pubkey:p256:<44>`. An AID of
// any other form, or one that does not decode strictly, is false.
func PersonDecisionSignatureOK(voterAID string, signed, signature []byte) bool {
	if len(signature) != personDecisionSigLen {
		return false
	}
	if strings.HasPrefix(voterAID, p256AIDPrefix) {
		pub, ok := p256FromAID(voterAID)
		if !ok {
			return false
		}
		r := new(big.Int).SetBytes(signature[:32])
		s := new(big.Int).SetBytes(signature[32:])
		n := elliptic.P256().Params().N
		if r.Sign() <= 0 || r.Cmp(n) >= 0 || s.Sign() <= 0 || s.Cmp(p256HalfN) > 0 {
			return false
		}
		d := sha256.Sum256(signed)
		return ecdsa.Verify(pub, d[:], r, s)
	}
	var id string
	if rest, ok := strings.CutPrefix(voterAID, "aid:pubkey:ed25519:"); ok {
		id = rest
	} else if rest, ok := strings.CutPrefix(voterAID, "aid:pubkey:"); ok && !strings.Contains(rest, ":") {
		id = rest
	} else {
		return false
	}
	pub, ok := strictB64(id, 43)
	if !ok {
		return false
	}
	return ed25519VerifyStrict(pub, signed, signature)
}

// PersonDecisionOfflineWindowHolds is the frozen offline rule every reader applies: issued <= expires,
// issued <= accepted + 60 s (saturating) and accepted <= expires. There is no maximum lifetime offline.
func PersonDecisionOfflineWindowHolds(issuedAtMs, expiresAtMs, acceptedAtMs uint64) bool {
	limit := uint64(math.MaxUint64)
	if acceptedAtMs <= math.MaxUint64-personDecisionSkewMs {
		limit = acceptedAtMs + personDecisionSkewMs
	}
	return issuedAtMs <= expiresAtMs && issuedAtMs <= limit && acceptedAtMs <= expiresAtMs
}

// ── the sign helper ──────────────────────────────────────────────────────────────────────────────────

// PersonDecisionInput is what a person signs. Tenant / Namespace are the session's; DecisionID the
// canonical v2 decision id the Commit seals under (`dec:{tenant}:{flow}:{l|s<v>}:{uuidv7}`); the case
// digest is the routed answer's inputs_hash, given as exactly one of CaseDigest (`sha256:<64 lowercase
// hex>`) or CaseDigestBytes (32 raw bytes); Action the action committed; Issuer the runtime's issuer AID
// (`GET /v1/trust/issuer-aid`); Participant the deciding participant whose active voter enrolment is the
// key; Audience "" means "seam-runtime".
//
// IssuedAtMs 0 means now; ExpiresAtMs 0 means IssuedAtMs + 5 minutes (PersonDecisionDefaultLifetimeMs).
type PersonDecisionInput struct {
	Tenant          string
	Namespace       string
	DecisionID      string
	CaseDigest      string
	CaseDigestBytes []byte
	Action          string
	Issuer          string
	Participant     string
	Reason          string
	Audience        string
	IssuedAtMs      uint64
	ExpiresAtMs     uint64
}

// PersonDecisionProof is a signed person decision: the parts of `PersonDecision{participant, proof:
// VoterProof{pop: VoterPop{...}}, reason}`. ContentDigest is the content signed (the runtime rebuilds it
// from its own state and refuses a mismatch).
type PersonDecisionProof struct {
	Participant   string
	Reason        string
	VoterAID      string
	IssuedAtMs    uint64
	ExpiresAtMs   uint64
	Signature     []byte
	ContentDigest [32]byte
}

// Pop is the `VoterProof.pop` part.
func (p PersonDecisionProof) Pop() VoterPopProof {
	return VoterPopProof{VoterAID: p.VoterAID, IssuedAtMs: p.IssuedAtMs, ExpiresAtMs: p.ExpiresAtMs, Signature: p.Signature}
}

// PersonDecisionREST is the HTTP `person_decisions` entry: `{participant, proof: {pop: {...}}, reason}`.
type PersonDecisionREST struct {
	Participant string         `json:"participant"`
	Proof       VoterProofREST `json:"proof"`
	Reason      string         `json:"reason"`
}

// ToREST is the HTTP `person_decisions` entry (signature unpadded base64url).
func (p PersonDecisionProof) ToREST() (PersonDecisionREST, error) {
	proof, err := p.Pop().ToREST()
	if err != nil {
		return PersonDecisionREST{}, err
	}
	return PersonDecisionREST{Participant: p.Participant, Proof: proof, Reason: p.Reason}, nil
}

// prepare resolves the window and the content, refusing what the runtime's default admission would.
func (in PersonDecisionInput) prepare(voterAID string) (signed []byte, content [32]byte, issued, expires uint64, err error) {
	d, perr := ids.ParseDecisionID(in.DecisionID)
	if perr != nil || d.Form != 2 || d.String() != in.DecisionID {
		err = fmt.Errorf("a person decision names a canonical v2 decision id (dec:{tenant}:{flow}:{l|s<v>}:{uuidv7})")
		return
	}
	var cd [32]byte
	switch {
	case in.CaseDigest != "" && in.CaseDigestBytes != nil:
		err = fmt.Errorf("case digest: set CaseDigest or CaseDigestBytes, not both")
		return
	case in.CaseDigestBytes != nil:
		if len(in.CaseDigestBytes) != 32 {
			err = fmt.Errorf("case_digest must be 32 bytes, got %d", len(in.CaseDigestBytes))
			return
		}
		copy(cd[:], in.CaseDigestBytes)
	default:
		if cd, err = ParseCaseDigest(in.CaseDigest); err != nil {
			return
		}
	}
	issued = in.IssuedAtMs
	if issued == 0 {
		now := time.Now().UnixMilli()
		if now < 0 {
			err = fmt.Errorf("the clock is before the epoch")
			return
		}
		issued = uint64(now)
	}
	expires = in.ExpiresAtMs
	if expires == 0 {
		if issued > math.MaxUint64-PersonDecisionDefaultLifetimeMs {
			err = fmt.Errorf("issued_at_ms leaves no room for the default lifetime")
			return
		}
		expires = issued + PersonDecisionDefaultLifetimeMs
	}
	if issued > expires || expires-issued > PersonDecisionMaxLifetimeMsDefault {
		err = fmt.Errorf("person decision window must satisfy issued_at_ms <= expires_at_ms <= issued_at_ms + 15 min")
		return
	}
	if content, err = PersonDecisionContent(in.Tenant, in.Namespace, in.DecisionID, cd, in.Action); err != nil {
		return
	}
	audience := in.Audience
	if audience == "" {
		audience = "seam-runtime"
	}
	signed, err = PersonDecisionSigned(in.Issuer, audience, voterAID, in.Participant, content[:], issued, expires, in.Reason)
	return
}

// SignPersonDecision signs a seam-person-decision-v1 decision with the person's OWN enrolled voter key, a
// 32-byte Ed25519 seed; the voter AID (`aid:pubkey:ed25519:`) is derived from it. A window the runtime's
// default admission would refuse is refused here: issued > expires, or a lifetime over 15 minutes
// (PersonDecisionMaxLifetimeMsDefault). Twin of Python `sign_person_decision`.
func SignPersonDecision(seed []byte, in PersonDecisionInput) (PersonDecisionProof, error) {
	if len(seed) != ed25519.SeedSize {
		return PersonDecisionProof{}, fmt.Errorf("voter seed must be %d bytes, got %d", ed25519.SeedSize, len(seed))
	}
	key := ed25519.NewKeyFromSeed(seed)
	aid := AIDFromPubkey(key.Public().(ed25519.PublicKey))
	signed, content, issued, expires, err := in.prepare(aid)
	if err != nil {
		return PersonDecisionProof{}, err
	}
	return PersonDecisionProof{
		Participant: in.Participant, Reason: in.Reason, VoterAID: aid, IssuedAtMs: issued,
		ExpiresAtMs: expires, Signature: ed25519.Sign(key, signed), ContentDigest: content,
	}, nil
}

// P256VoterAID is the `aid:pubkey:p256:<b64url 33-byte compressed point>` of a P-256 public key.
func P256VoterAID(pub *ecdsa.PublicKey) (string, error) {
	if pub == nil || pub.Curve != elliptic.P256() {
		return "", fmt.Errorf("a person decision's EC key must be P-256")
	}
	return p256AIDPrefix + b64urlNoPad(elliptic.MarshalCompressed(elliptic.P256(), pub.X, pub.Y)), nil
}

// SignPersonDecisionP256 is SignPersonDecision with a P-256 voter key: ES256 over one SHA-256 of signed,
// raw R ‖ S, normalised to low S (the runtime refuses the high-S twin).
func SignPersonDecisionP256(key *ecdsa.PrivateKey, in PersonDecisionInput) (PersonDecisionProof, error) {
	if key == nil {
		return PersonDecisionProof{}, fmt.Errorf("a person decision's EC key must be P-256")
	}
	aid, err := P256VoterAID(&key.PublicKey)
	if err != nil {
		return PersonDecisionProof{}, err
	}
	signed, content, issued, expires, err := in.prepare(aid)
	if err != nil {
		return PersonDecisionProof{}, err
	}
	d := sha256.Sum256(signed)
	r, s, err := ecdsa.Sign(rand.Reader, key, d[:])
	if err != nil {
		return PersonDecisionProof{}, err
	}
	if s.Cmp(p256HalfN) > 0 {
		s.Sub(elliptic.P256().Params().N, s)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return PersonDecisionProof{
		Participant: in.Participant, Reason: in.Reason, VoterAID: aid, IssuedAtMs: issued,
		ExpiresAtMs: expires, Signature: sig, ContentDigest: content,
	}, nil
}

// ── the reader rule ──────────────────────────────────────────────────────────────────────────────────

// PersonRouteDecided is CheckPersonRoute's route word for a valid kind-6 record.
const PersonRouteDecided = "person_decided"

// PersonRouteDecidedInOutage is its route word for a valid kind-7 record. The person's choice is proven; that
// the model was out is the server's statement.
const PersonRouteDecidedInOutage = "person_decided_in_outage"

// CheckPersonRoute is person-decision.v1's reader rule over a record (seam-runtime
// person_reader::check_person_route, same rules, same order). It returns PersonRouteDecided for a valid
// kind 6, PersonRouteDecidedInOutage for a valid kind 7 (the same rule, over the body's own case digest) and
// "" for any other record, else a *Refusal naming the first rule broken:
// seal_person_decided_unchecked, a CheckSealKind rule, route_without_person, person_decisions_too_many,
// person_decision_without_route, person_decision_malformed or person_decision_content_mismatch.
//
// gate is the record's decoded Gate seal body (DecodeGateSealBody; nil for an ungated record). action and
// entries are the sealed commitment's. decisionID is the decision id the record is BOUND to (a verified
// TCT's jti names it), never Commitment.ID; "" when there is none, and then every kind 6 is
// seal_person_decided_unchecked.
//
// SDK addition: with a non-nil namespace (the caller's expected namespace), the entry's record must name
// it, else person_decision_content_mismatch: a record header carries no namespace, so only the caller can
// bind it.
//
// This is the rule only: the entry's signature and offline window are the voter check's
// (CommitmentVotersFailure with PersonReader); run both, as CheckPersonDecisionRecord does.
func CheckPersonRoute(gate *GateSealBody, action string, entries []ExplanationEntry, decisionID string, namespace *string) (string, error) {
	var person []ExplanationEntry
	for _, e := range entries {
		if e.Kind == PersonDecisionKind {
			person = append(person, e)
		}
	}
	kind := ""
	if gate != nil {
		kind = gate.SealKind()
	}
	if gate == nil || !gate.personSealed() {
		if len(person) > 0 {
			return "", refuse("person_decision_without_route")
		}
		// An answered `answer` seal over a route. A block this reader cannot read is left to the readers
		// that already bind it (the TCT binds its bytes).
		if kind == SealKindAnswer {
			if f, ok := gate.AnswerFacts(); ok && f.Instruction == "escalate" {
				return "", refuse("seal_answer_on_escalate")
			}
		}
		return "", nil
	}
	bound, err := ids.ParseDecisionID(decisionID)
	if err != nil || bound.Form != 2 {
		return "", refuse("seal_person_decided_unchecked")
	}
	var caseDigest [32]byte
	if gate.V4 != nil {
		caseDigest = gate.V4.CaseDigest
		if action == "" {
			return "", refuse("seal_empty_action")
		}
	} else {
		facts, ok := gate.AnswerFacts()
		if !ok {
			return "", refuse("seal_person_decided_unchecked")
		}
		caseDigest = facts.InputsHash
		if err := CheckSealKind(kind, bound, gate.UnitRef(), action, facts); err != nil {
			return "", err
		}
	}
	switch {
	case len(person) == 0:
		return "", refuse("route_without_person")
	case len(person) > 1:
		return "", refuse("person_decisions_too_many")
	}
	e := person[0]
	r := e.VoterVerification
	if r == nil || e.Value != action || e.ProposalID != "" || e.Confidence != nil || e.RationaleRef != nil {
		return "", refuse("person_decision_malformed")
	}
	content, err := PersonDecisionContent(r.Tenant, r.Namespace, bound.String(), caseDigest, action)
	// The session fields are outside the person's signature: the record's session must be the bound
	// decision's, whatever voter check the caller runs.
	if err != nil || r.Tenant != bound.Tenant || r.SessionID != bound.SessionID ||
		len(r.ContentDigest) != 32 || [32]byte(r.ContentDigest) != content ||
		(namespace != nil && r.Namespace != *namespace) {
		return "", refuse("person_decision_content_mismatch")
	}
	return kind, nil
}

// CheckPersonDecisionRecord reads one sealed record as a v7 reader does, past its TCT: the Gate seal body
// (v2/v3 bytes; nil for an ungated record) strictly decoded, the voter records re-checked (a person's
// decision under its own framing; issuer is the pinned issuer AID, and with a bound decision the other
// records are scoped to its session), the seal-kind cross-check of a non-kind-6 seal when the answer block
// reads (without a bound decision, less the two rules that need its id), then CheckPersonRoute. It returns the route (PersonRouteDecided or "")
// or the first failure: a *Refusal naming a gate or reader rule, or a *VoterCheckFailure naming the
// runtime's voter failure (e.g. BadSignature).
//
// It does not verify the TCT: decisionID must be the decision the record's verified TCT is bound to ("" for
// none, and then a kind 6 is seal_person_decided_unchecked). An id that is not a v2 decision id is
// record_v7_decision_binding. The env and the selection are not among its inputs and are not checked:
// VerifyCommitmentProof and VerifyTCTSealedAt check them.
func CheckPersonDecisionRecord(gateBody []byte, action string, entries []ExplanationEntry, issuer, decisionID string, namespace *string) (string, error) {
	var gate *GateSealBody
	if gateBody != nil {
		g, err := DecodeGateSealBody(gateBody)
		if err != nil {
			return "", err
		}
		gate = &g
	}
	var bound *ids.DecisionID
	var decision *VoterDecision
	if decisionID != "" {
		d, err := ids.ParseDecisionID(decisionID)
		if err != nil || d.Form != 2 {
			// An id that names no v2 decision binds nothing, so nothing could be checked against it.
			if gate != nil && gate.personSealed() {
				return "", refuse("seal_person_decided_unchecked")
			}
			return "", refuse("record_v7_decision_binding")
		}
		bound = &d
		decision = &VoterDecision{Tenant: d.Tenant, SessionID: d.SessionID}
	}
	// A person_decision record's session is the reader rule's to check (content_mismatch), below.
	if f := CommitmentVotersFailure(entries, issuer, decision, VoterCheckOptions{PersonReader: true, LeavePersonDecisionToRoute: true}); f != "" {
		return "", &VoterCheckFailure{Failure: f}
	}
	if gate != nil {
		if kind := gate.SealKind(); kind != "" && !gate.personSealed() {
			if f, ok := gate.AnswerFacts(); ok {
				if err := checkSealKind(kind, bound, gate.UnitRef(), action, f); err != nil {
					return "", err
				}
			}
		}
	}
	return CheckPersonRoute(gate, action, entries, decisionID, namespace)
}
