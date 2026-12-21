package crypto

// The Gate body v2 and its tag-0x02 block (decision lifecycle L1-R: readers only).
//
// Specs (seam-runtime): docs/specs/seam-gate-block.v2.md (the body, seam-gate-digest:v2, the tag registry and
// the L0.5c Q1 prefix bytes) and docs/specs/decision-lifecycle-rules.v1.md §2 "Answer binding". Vectors:
// conformance/v7/gate_block_tag02_vectors.json (hub group gate_block_tag02_vectors) and
// conformance/v7/gate_block_v2_vector.json (the 0xFF framing vector). An independent reading, sharing no
// code with the runtime:
//
//	gate_body (v2) = u8(0x02) ‖ u8(status) ‖ be64(timeout_ms) ‖ u8(on_outage) ‖ be64(requested_at_ms)
//	  answered:    ‖ u8(tag) ‖ payload                 (to the end of the body, 1..=65536 B)
//	  unavailable: ‖ u8(reason) ‖ be64(given_up_at_ms) (the body ends here)
//	gate_digest_v2 = SHA-256(be64(19) ‖ "seam-gate-digest:v2" ‖ gate_body)
//
// Compact only: tag 0x02 carries decision-api's compact answer verbatim (it starts 0xD2 0x02); 0x03..=0xFE
// are unassigned and 0xFF is test-only, and the sealable-block rule refuses all of them.
//
// Reader scope. CompactAnswerFacts walks the compact answer only as far as policy_digest, which is all the
// answer-binding rule and the seal-kind cross-check (CheckSealKind, gate_v3.go) read. It does not verify decision-api's signature or anchor, and does not check the
// answer for canonical form: that is the answer verifier, not this reader.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"unicode/utf8"
)

const (
	// GateBodyV2Version is the version byte leading a Gate body v2 (inside the hashed body).
	GateBodyV2Version = 0x02
	// GateDigestDomainV2 is the Gate body v2 digest's domain tag (19 ASCII bytes).
	GateDigestDomainV2 = "seam-gate-digest:v2"
	// GateBlockMaxLen is the largest answered block payload (the bytes after the tag).
	GateBlockMaxLen = 65536
	// GateBlockTagDecisionAPIV2 is tag 0x02: decision-api gate-response v2, the payload is its compact answer.
	GateBlockTagDecisionAPIV2 = 0x02
	// GateBlockTagTest is tag 0xFF: test and fixture blocks only; never sealable.
	GateBlockTagTest = 0xFF
)

// GateCompactPrefix is decision-api's compact answer prefix (gate-response v2 §5.2).
var GateCompactPrefix = []byte{0xD2, 0x02}

var (
	gateV2Status = map[byte]string{1: "answered", 2: "unavailable"}
	// v2 adds 3 (escalate) to v1's two values (L0.5c Q1). Gate body v1 still refuses it.
	gateV2OnOutage = map[byte]string{1: "refuse_seal", 2: "seal_gate_unavailable", 3: "escalate"}
	// v1's reasons plus, v2 only (L0.5c Q1), 7/8/10. 4 is reserved; 9 and 11+ are unassigned.
	gateV2Reason = map[byte]string{
		1: "timeout", 2: "connect", 3: "http_5xx", 5: "circuit_open", 6: "token_mint",
		7: "clock_fault", 8: "window_violation", 10: "stale_answer",
	}
)

const gateV2ReasonReserved = 4

// GateBodyV2 is one strictly decoded Gate body v2. Status is "answered" (Tag and Payload set) or
// "unavailable" (Reason and GivenUpAtMs set). OnOutage is "refuse_seal", "seal_gate_unavailable" or
// "escalate". The payload is opaque here; SealableAnswer applies the tag rule.
type GateBodyV2 struct {
	Status        string // "answered" | "unavailable"
	TimeoutMs     uint64
	OnOutage      string // "refuse_seal" | "seal_gate_unavailable" | "escalate"
	RequestedAtMs uint64
	Tag           byte   // answered only
	Payload       []byte // answered only (nil when unavailable)
	Reason        string // unavailable only
	GivenUpAtMs   uint64 // unavailable only
}

// DecodeGateBodyV2 strictly decodes a Gate body v2 (the 0x05 trailer's body, version byte included).
//
// Checks run in the runtime's order (seam_types::gate::GateBodyV2::decode): any overrun is
// gate_v2_truncated; version, status and on_outage are checked as read; an answered block runs to the end of
// the body; an outage under refuse_seal is refused before its reason is read. Returns a *Refusal.
func DecodeGateBodyV2(body []byte) (GateBodyV2, error) {
	var g GateBodyV2
	r := &byteReader{b: body, truncated: "gate_v2_truncated"}
	v, err := r.u8()
	if err != nil {
		return g, err
	}
	if v != GateBodyV2Version {
		return g, refuse("gate_v2_unknown_version")
	}
	st, err := r.u8()
	if err != nil {
		return g, err
	}
	status, ok := gateV2Status[st]
	if !ok {
		return g, refuse("gate_v2_status_invalid")
	}
	if g.TimeoutMs, err = r.be64(); err != nil {
		return g, err
	}
	oo, err := r.u8()
	if err != nil {
		return g, err
	}
	onOutage, ok := gateV2OnOutage[oo]
	if !ok {
		return g, refuse("gate_v2_on_outage_invalid")
	}
	if g.RequestedAtMs, err = r.be64(); err != nil {
		return g, err
	}
	g.Status, g.OnOutage = status, onOutage
	if st == 1 {
		tag, err := r.u8()
		if err != nil {
			return GateBodyV2{}, err
		}
		payload := body[r.p:]
		if tag < 0x02 {
			return GateBodyV2{}, refuse("gate_block_tag_reserved")
		}
		if len(payload) == 0 {
			return GateBodyV2{}, refuse("gate_block_payload_empty")
		}
		if len(payload) > GateBlockMaxLen {
			return GateBodyV2{}, refuse("gate_block_payload_too_long")
		}
		g.Tag, g.Payload = tag, append([]byte(nil), payload...)
		return g, nil
	}
	if oo == 1 {
		return GateBodyV2{}, refuse("gate_v2_unavailable_under_refuse_seal")
	}
	rs, err := r.u8()
	if err != nil {
		return GateBodyV2{}, err
	}
	if rs == gateV2ReasonReserved {
		return GateBodyV2{}, refuse("gate_v2_reason_reserved")
	}
	reason, ok := gateV2Reason[rs]
	if !ok {
		return GateBodyV2{}, refuse("gate_v2_reason_invalid")
	}
	if g.GivenUpAtMs, err = r.be64(); err != nil {
		return GateBodyV2{}, err
	}
	if err := r.done("gate_v2_trailing_bytes"); err != nil {
		return GateBodyV2{}, err
	}
	g.Reason = reason
	return g, nil
}

// GateDigestV2 is seam-gate-digest:v2 over the WHOLE body, prefix and block:
//
//	SHA-256( be64(19) ‖ "seam-gate-digest:v2" ‖ gate_body )
//
// The body is strictly decoded first, so a body the runtime could not have sealed is refused, never hashed.
func GateDigestV2(body []byte) ([32]byte, error) {
	if _, err := DecodeGateBodyV2(body); err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(append(be64Frame(nil, []byte(GateDigestDomainV2)), body...)), nil
}

// SealableAnswer is the runtime boundary's tag rule (L0.5c Q2): it returns the compact answer of an answered
// tag-0x02 block whose payload starts 0xD2 0x02. It refuses gate_block_not_answered (an unavailable body),
// gate_block_tag02_prefix (tag 2, no prefix), gate_block_tag_test (0xFF) and gate_block_tag_unassigned
// (0x03..=0xFE).
func SealableAnswer(g GateBodyV2) ([]byte, error) {
	if g.Status != "answered" || g.Payload == nil {
		return nil, refuse("gate_block_not_answered")
	}
	switch g.Tag {
	case GateBlockTagDecisionAPIV2:
		if !bytes.HasPrefix(g.Payload, GateCompactPrefix) {
			return nil, refuse("gate_block_tag02_prefix")
		}
		return g.Payload, nil
	case GateBlockTagTest:
		return nil, refuse("gate_block_tag_test")
	default:
		return nil, refuse("gate_block_tag_unassigned")
	}
}

// InstructionKinds is decision-api's closed `instruction.kind` table (gate-response v2 §5.2): the compact
// byte indexes it.
var InstructionKinds = []string{"delegate", "option", "escalate", "refuse"}

// ExploreArms is the closed `explore.arm` table (gate-response v2 §2.4): the compact byte indexes it.
var ExploreArms = []string{"explore", "control"}

// authorityExploration is AUTHORITIES[1] in decision-api's compact symbol table: the `exploration` authority.
const authorityExploration = 1

// GateAnswerFacts are the answer fields the binding rule and the seal-kind cross-check read, from a compact
// answer. UnitKeyID is set only for a business_event_id unit. A compact answer carries no domain (it is
// decode context, v2 §5.2).
//
// Instruction is the signed `instruction.kind` word (InstructionKinds). ExploreArm is "explore" / "control",
// or "" when the answer carries no explore. RevealedDraw is decision-lifecycle-rules.v1 §2 step 2's draw:
// action automate, authority exploration and arm explore (an advise with explore_skipped also has arm
// explore, and is not one).
type GateAnswerFacts struct {
	InputsHash   [32]byte
	UnitSource   string // "decision_id" | "business_event_id"
	UnitDigest   [32]byte
	UnitKeyID    *string
	PolicyDigest [32]byte
	PrepareID    *string // lowercase hyphenated UUID text
	Explore      bool
	Instruction  string // "delegate" | "option" | "escalate" | "refuse"
	ExploreArm   string // "explore" | "control" | "" (no explore)
	RevealedDraw bool
	// ByExploration is set when the answer's authority is exploration, with or without an explore block.
	ByExploration bool
}

// GateSealFacts is what a seal binds the answer to (the request and the runtime's own state). Exploration is
// an exploration seal (explore_refused / explore_prepared).
type GateSealFacts struct {
	CaseDigest   [32]byte
	UnitSource   string
	UnitDigest   [32]byte
	UnitKeyID    *string
	PolicyDigest [32]byte
	Domain       string
	PrepareID    *string
	Exploration  bool
}

// compactWalk is the compact-answer cursor: every failure is answer_unreadable.
type compactWalk struct{ byteReader }

// varint is unsigned LEB128, at most 8 bytes (v2 §5.2). Canonical form is the answer verifier's check.
func (w *compactWalk) varint() (uint64, error) {
	var v uint64
	for k := 0; k < 8; k++ {
		c, err := w.u8()
		if err != nil {
			return 0, err
		}
		v |= uint64(c&0x7F) << (7 * k)
		if c&0x80 == 0 {
			return v, nil
		}
	}
	return 0, refuse(w.truncated)
}

func (w *compactWalk) text() ([]byte, error) {
	n, err := w.varint()
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, refuse(w.truncated)
	}
	return w.take(n)
}

// sym reads a `sym`: its table index, or -1 for an out-of-table string (0xFF ‖ str).
func (w *compactWalk) sym() (int, error) {
	c, err := w.u8()
	if err != nil {
		return 0, err
	}
	if c == 0xFF {
		_, err = w.text()
		return -1, err
	}
	return int(c), nil
}

func uuidText(b []byte) string {
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// CompactAnswerFacts walks decision-api's compact answer (gate-response v2 §5.2) in layout order up to
// policy_digest. Any overrun, a wrong prefix, an unknown unit source, an over-long varint, an empty string or
// a non-UTF-8 key id, an instruction.kind byte outside 0..=3 or an explore.arm byte outside 0..=1 is
// answer_unreadable (a *Refusal; both tables are closed, seam-runtime gate_answer::compact_facts).
func CompactAnswerFacts(payload []byte) (GateAnswerFacts, error) {
	var f GateAnswerFacts
	w := &compactWalk{byteReader{b: payload, truncated: "answer_unreadable"}}
	// Each step either fails (the walk stops on the first error) or advances the cursor.
	var err error
	take := func(n uint64) []byte {
		if err != nil {
			return nil
		}
		var out []byte
		out, err = w.take(n)
		return out
	}
	u8 := func() byte {
		if b := take(1); b != nil {
			return b[0]
		}
		return 0
	}
	text := func() []byte {
		if err != nil {
			return nil
		}
		var out []byte
		out, err = w.text()
		return out
	}
	sym := func() int {
		if err != nil {
			return -1
		}
		var i int
		i, err = w.sym()
		return i
	}
	if p := take(2); err == nil && !bytes.Equal(p, GateCompactPrefix) {
		return f, refuse("answer_unreadable")
	}
	pb := take(2)
	if err != nil {
		return f, err
	}
	presence := uint16(pb[0])<<8 | uint16(pb[1])
	bit := func(n uint) bool { return presence&(1<<n) != 0 }

	take(16) // ask_id
	if bit(0) {
		if id := take(16); err == nil {
			s := uuidText(id)
			f.PrepareID = &s
		}
	}
	copy(f.InputsHash[:], take(32))
	source := u8()
	if err != nil {
		return GateAnswerFacts{}, err
	}
	switch source {
	case 0:
		f.UnitSource = "decision_id"
		copy(f.UnitDigest[:], take(32))
	case 1:
		f.UnitSource = "business_event_id"
		copy(f.UnitDigest[:], take(32))
		key := text()
		if err != nil {
			return GateAnswerFacts{}, err
		}
		if !utf8.Valid(key) {
			return GateAnswerFacts{}, refuse("answer_unreadable")
		}
		s := string(key)
		f.UnitKeyID = &s
	default:
		return GateAnswerFacts{}, refuse("answer_unreadable")
	}
	automate := u8() == 0 && err == nil // action: 0 automate
	if bit(1) {
		text() // outcome
	}
	if bit(2) {
		sym() // route_reason
	}
	if bit(3) && u8() == 2 && err == nil {
		sym() // path: interim rule
	}
	kind := u8() // instruction.kind
	if err != nil {
		return GateAnswerFacts{}, err
	}
	if int(kind) >= len(InstructionKinds) {
		return GateAnswerFacts{}, refuse("answer_unreadable")
	}
	if bit(11) {
		text() // instruction.option
	}
	byExploration := sym() == authorityExploration // authority
	sym()                                          // status
	if bit(4) {
		arm := u8() // explore.arm
		if err != nil {
			return GateAnswerFacts{}, err
		}
		if int(arm) >= len(ExploreArms) {
			return GateAnswerFacts{}, refuse("answer_unreadable")
		}
		f.ExploreArm = ExploreArms[arm]
		take(2) // propensity_bp
		text()  // experiment_id
	}
	if bit(5) {
		text()  // score.option
		take(8) // probability
		if bit(6) {
			take(8)
		}
		if bit(7) {
			text()
		}
		take(64) // model_release, manifest_hash
		if bit(12) {
			text()
		}
		sym() // identity_binding
	} else if bit(13) {
		take(32)
		sym()
	}
	if bit(8) {
		take(32) // certificate_id
	}
	if err == nil {
		_, err = w.varint() // config.rev
	}
	take(32) // config.doc_sha256
	copy(f.PolicyDigest[:], take(32))
	if err != nil {
		return GateAnswerFacts{}, err
	}
	f.Explore = bit(4)
	f.Instruction = InstructionKinds[kind]
	f.ByExploration = byExploration
	f.RevealedDraw = automate && byExploration && f.ExploreArm == "explore"
	return f, nil
}

func optStringEqual(a, b *string) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// CheckAnswerBinding is the answer-binding rule (decision-lifecycle-rules.v1 §2) over a compact answer:
// case_digest = inputs_hash; the unit (source, digest, key id) equal; policy_digest equal; prepare_id equal
// (both absent or the same id); an exploration seal only over an answer carrying explore. It returns the
// facts on success, else a *Refusal with an answer_* rule.
func CheckAnswerBinding(payload []byte, seal GateSealFacts) (GateAnswerFacts, error) {
	f, err := CompactAnswerFacts(payload)
	if err != nil {
		return f, err
	}
	if f.InputsHash != seal.CaseDigest {
		return f, refuse("answer_case_digest_mismatch")
	}
	if f.UnitSource != seal.UnitSource || f.UnitDigest != seal.UnitDigest || !optStringEqual(f.UnitKeyID, seal.UnitKeyID) {
		return f, refuse("answer_unit_mismatch")
	}
	if f.PolicyDigest != seal.PolicyDigest {
		return f, refuse("answer_policy_digest_mismatch")
	}
	if !optStringEqual(f.PrepareID, seal.PrepareID) {
		return f, refuse("answer_prepare_id_mismatch")
	}
	if seal.Exploration && !f.Explore {
		return f, refuse("answer_explore_missing")
	}
	return f, nil
}
