package crypto

// The Gate body v3 (seal_kind and unit_ref), the v2/v3 seal-body dispatch, and the seal-kind cross-check
// (decision lifecycle L1-rt-P2 P5a/P5b; person-decision-runtime T2/T3: readers only).
//
// Specs (seam-runtime): docs/specs/seam-gate-block.v3.md (layout, refusals, cross-checks) and
// docs/specs/person-decision.v1.md (seal kind 6, person_decided). Vector:
// conformance/v7/gate_block_v3_vector.json. An independent reading, sharing no code with the runtime:
//
//	gate_body (v3) = u8(0x03) ‖ u8(1) ‖ be64(timeout_ms) ‖ u8(on_outage) ‖ be64(requested_at_ms)
//	               ‖ u8(seal_kind) ‖ u8(len) ‖ unit_ref[len] ‖ u8(tag) ‖ payload   (to the end of the body)
//	gate_digest_v2 = SHA-256(be64(19) ‖ "seam-gate-digest:v2" ‖ gate_body)        (unchanged domain)
//
// seal_kind is numbered like seam.api.v1 SealStatus: 1 answer, 3 explore_refused, 4 explore_prepared,
// 5 gate_disagrees, 6 person_decided. 2 (GATE_UNAVAILABLE) is not a kind (an unavailable seal is always a
// v2 body); 0 and 7-255 are refused. Twins: Python seam_sdk._gate_v3, Rust verify/src/gate_v3.rs.

import (
	"crypto/sha256"
	"maps"
	"unicode/utf8"

	"github.com/zer07labs/seam-sdk/go/ids"
)

// GateBodyV3Version is the version byte leading a Gate body v3 (inside the hashed body).
const GateBodyV3Version = 0x03

// The seal kind words (seam.api.v1 SealStatus, lowercase).
const (
	SealKindAnswer          = "answer"
	SealKindExploreRefused  = "explore_refused"
	SealKindExplorePrepared = "explore_prepared"
	SealKindGateDisagrees   = "gate_disagrees"
	SealKindPersonDecided   = "person_decided"
)

// SealKinds are the seal kinds a v3 body may carry, by wire byte (= seam.api.v1 SealStatus number). It is a copy: the
// reader uses its own.
var SealKinds = maps.Clone(sealKinds)

var sealKinds = map[byte]string{
	1: SealKindAnswer,
	3: SealKindExploreRefused,
	4: SealKindExplorePrepared,
	5: SealKindGateDisagrees,
	6: SealKindPersonDecided,
}

// gateV3UnitRefMax: a decision id is at most this many bytes (decision-api's attempt_id cap).
const gateV3UnitRefMax = 128

// GateBodyV3 is one strictly decoded Gate body v3: always answered. SealKind is a SealKinds word; UnitRef
// the canonical v2 decision id the seal names (nil for none). Tag / Payload are decision-api's opaque
// block, exactly as in v2.
type GateBodyV3 struct {
	TimeoutMs     uint64
	OnOutage      string // "refuse_seal" | "seal_gate_unavailable" | "escalate"
	RequestedAtMs uint64
	SealKind      string
	UnitRef       *string
	Tag           byte
	Payload       []byte
}

func canonicalUnitRef(raw []byte) (string, error) {
	if len(raw) > gateV3UnitRefMax || !utf8.Valid(raw) {
		return "", refuse("gate_v3_unit_ref_invalid")
	}
	s := string(raw)
	d, err := ids.ParseDecisionID(s)
	if err != nil || d.Form != 2 || d.String() != s {
		return "", refuse("gate_v3_unit_ref_invalid")
	}
	return s, nil
}

// DecodeGateBodyV3 strictly decodes a Gate body v3 (version byte included), in layout order, refusing at
// the first field that fails (seam_types::gate_v3::GateBodyV3::decode): gate_v3_unknown_version,
// gate_v3_status_invalid (any status but 1), gate_v3_on_outage_invalid, gate_v3_seal_kind_invalid,
// gate_v3_unit_ref_invalid (not a canonical v2 decision id, or over 128 bytes), the three shape rules
// (gate_v3_not_canonical, gate_v3_prepared_unit_ref, gate_v3_person_decided_unit_ref), then the block
// (gate_block_tag_reserved, gate_block_payload_empty, gate_block_payload_too_long). Any overrun, an absent
// block included, is gate_v3_truncated. Returns a *Refusal.
func DecodeGateBodyV3(body []byte) (GateBodyV3, error) {
	var g GateBodyV3
	r := &byteReader{b: body, truncated: "gate_v3_truncated"}
	v, err := r.u8()
	if err != nil {
		return g, err
	}
	if v != GateBodyV3Version {
		return g, refuse("gate_v3_unknown_version")
	}
	st, err := r.u8()
	if err != nil {
		return g, err
	}
	if st != 1 {
		return g, refuse("gate_v3_status_invalid")
	}
	if g.TimeoutMs, err = r.be64(); err != nil {
		return GateBodyV3{}, err
	}
	oo, err := r.u8()
	if err != nil {
		return GateBodyV3{}, err
	}
	onOutage, ok := gateV2OnOutage[oo]
	if !ok {
		return GateBodyV3{}, refuse("gate_v3_on_outage_invalid")
	}
	if g.RequestedAtMs, err = r.be64(); err != nil {
		return GateBodyV3{}, err
	}
	kb, err := r.u8()
	if err != nil {
		return GateBodyV3{}, err
	}
	kind, ok := sealKinds[kb]
	if !ok {
		return GateBodyV3{}, refuse("gate_v3_seal_kind_invalid")
	}
	n, err := r.u8()
	if err != nil {
		return GateBodyV3{}, err
	}
	if n != 0 {
		raw, err := r.take(uint64(n))
		if err != nil {
			return GateBodyV3{}, err
		}
		s, err := canonicalUnitRef(raw)
		if err != nil {
			return GateBodyV3{}, err
		}
		g.UnitRef = &s
	}
	// The codec's three meaningless shapes (seam-gate-block.v3 §Cross-checks).
	switch {
	case kind == SealKindAnswer && g.UnitRef == nil:
		return GateBodyV3{}, refuse("gate_v3_not_canonical")
	case kind == SealKindExplorePrepared && g.UnitRef != nil:
		return GateBodyV3{}, refuse("gate_v3_prepared_unit_ref")
	case kind == SealKindPersonDecided && g.UnitRef != nil:
		return GateBodyV3{}, refuse("gate_v3_person_decided_unit_ref")
	}
	tag, err := r.u8()
	if err != nil {
		return GateBodyV3{}, err
	}
	payload := body[r.p:]
	if tag < 0x02 {
		return GateBodyV3{}, refuse("gate_block_tag_reserved")
	}
	if len(payload) == 0 {
		return GateBodyV3{}, refuse("gate_block_payload_empty")
	}
	if len(payload) > GateBlockMaxLen {
		return GateBodyV3{}, refuse("gate_block_payload_too_long")
	}
	g.OnOutage, g.SealKind = onOutage, kind
	g.Tag, g.Payload = tag, append([]byte(nil), payload...)
	return g, nil
}

// GateSealBody is the Gate body a v7 or v8 record seals: Version 2 (V2 set), 3 (V3 set) or, under v8 only, 4
// (V4 set). Raw is the exact body bytes (the seam-gate-digest:v2 input).
type GateSealBody struct {
	Version int
	V2      *GateBodyV2
	V3      *GateBodyV3
	V4      *GateBodyV4
	Raw     []byte
}

// SealKind is "answer" for an answered v2 body, "" for an unavailable one, the v3 kind, or
// "person_decided_in_outage" for a v4 body.
func (g GateSealBody) SealKind() string {
	if g.V4 != nil {
		return SealKindPersonDecidedInOutage
	}
	if g.V3 != nil {
		return g.V3.SealKind
	}
	if g.V2 != nil && g.V2.Status == "answered" {
		return SealKindAnswer
	}
	return ""
}

// personSealed reports whether a person decided, with the model's answer (kind 6) or in an outage (kind 7).
func (g GateSealBody) personSealed() bool {
	kind := g.SealKind()
	return kind == SealKindPersonDecided || kind == SealKindPersonDecidedInOutage
}

// UnitRef is the v3 body's unit_ref (nil for a v2 or v4 body, or none).
func (g GateSealBody) UnitRef() *string {
	if g.V3 != nil {
		return g.V3.UnitRef
	}
	return nil
}

// Answered reports whether the body carries an answer block (every v3 body does).
func (g GateSealBody) Answered() bool {
	return g.V3 != nil || (g.V2 != nil && g.V2.Status == "answered")
}

// Digest is seam-gate-digest:v2 over Raw.
func (g GateSealBody) Digest() [32]byte {
	return sha256.Sum256(append(be64Frame(nil, []byte(GateDigestDomainV2)), g.Raw...))
}

// SealableAnswer applies the runtime boundary's tag rule (see SealableAnswer) to either body version.
func (g GateSealBody) SealableAnswer() ([]byte, error) {
	if g.V3 != nil {
		return SealableAnswer(GateBodyV2{Status: "answered", Tag: g.V3.Tag, Payload: g.V3.Payload})
	}
	if g.V2 != nil {
		return SealableAnswer(*g.V2)
	}
	return nil, refuse("gate_block_not_answered")
}

// AnswerFacts are the compact answer's facts, when the block holds an answer v4 whose form is right. ok is false
// for an unavailable seal, any other tag, or an unreadable answer.
func (g GateSealBody) AnswerFacts() (f GateAnswerFacts, ok bool) {
	answer, err := g.SealableAnswer()
	if err != nil {
		return GateAnswerFacts{}, false
	}
	f, err = CompactAnswerFacts(answer)
	return f, err == nil
}

// AnswerWord is "read" or "not_read" for a body with an answer, else "".
func (g GateSealBody) AnswerWord() string {
	if !g.Answered() {
		return ""
	}
	if _, ok := g.AnswerFacts(); !ok {
		return "not_read"
	}
	return "read"
}

// DecodeGateSealBody decodes a record's Gate seal body by its first byte: 0x02 a v2 body, 0x03 a v3 body,
// 0x04 a v4 body. An empty body, any other first byte, or an older body with a 0x04 in front is
// gate_seal_body_unknown_version
// (seam_types::gate_v3::GateSealBody::decode). Returns a *Refusal.
func DecodeGateSealBody(body []byte) (GateSealBody, error) {
	raw := append([]byte(nil), body...)
	if len(raw) > 0 {
		switch raw[0] {
		case GateBodyV2Version:
			g, err := DecodeGateBodyV2(raw)
			if err != nil {
				return GateSealBody{}, err
			}
			return GateSealBody{Version: 2, V2: &g, Raw: raw}, nil
		case GateBodyV3Version:
			g, err := DecodeGateBodyV3(raw)
			if err != nil {
				return GateSealBody{}, err
			}
			return GateSealBody{Version: 3, V3: &g, Raw: raw}, nil
		case GateBodyV4Version:
			if len(raw) > 1 && (raw[1] == 1 || raw[1] == 2) {
				break
			}
			g, err := DecodeGateBodyV4(raw)
			if err != nil {
				return GateSealBody{}, err
			}
			return GateSealBody{Version: 4, V4: &g, Raw: raw}, nil
		}
	}
	return GateSealBody{}, refuse("gate_seal_body_unknown_version")
}

// GateSealDigest is seam-gate-digest:v2 over a whole v2, v3 or v4 body, strictly decoded first: the domain
// string is the same for each, and the version byte is inside the hashed body.
func GateSealDigest(body []byte) ([32]byte, error) {
	g, err := DecodeGateSealBody(body)
	if err != nil {
		return [32]byte{}, err
	}
	return g.Digest(), nil
}

// CheckSealKind is the reader's cross-check of a Gate seal against its record and answer (seam-runtime
// gate_answer::check_seal_kind), in the runtime's order and with its rule names:
//
//   - person_decided: an action (seal_empty_action), an escalate answer (seal_person_decided_not_escalate),
//     no explore (seal_person_decided_with_explore), no unit_ref (gate_v3_person_decided_unit_ref);
//   - answer over an escalate answer: seal_answer_on_escalate;
//   - explore_prepared: an empty action (seal_prepared_with_action), over a revealed draw
//     (seal_prepared_not_drawn), no unit_ref (seal_prepared_with_unit_ref);
//   - every other kind needs an action (seal_empty_action); explore_refused needs explore
//     (seal_refused_without_explore) and gate_disagrees its absence (seal_disagrees_with_explore);
//   - a unit_ref names another record (seal_unit_ref_self) of the same tenant (seal_unit_ref_tenant) and,
//     on a decision_id unit, SHA-256 of its text is the answer's unit digest (seal_unit_ref_mismatch).
//
// recordID is the decision id the record is bound to. A unitRef that is not a canonical v2 decision id is
// gate_v3_unit_ref_invalid (DecodeGateBodyV3 never yields one). Returns a *Refusal.
func CheckSealKind(kind string, recordID ids.DecisionID, unitRef *string, sealedAction string, answer GateAnswerFacts) error {
	return checkSealKind(kind, &recordID, unitRef, sealedAction, answer)
}

// checkSealKind is CheckSealKind for a record whose decision id may be unknown (nil): then only the two rules that
// compare unitRef with it are left out.
func checkSealKind(kind string, recordID *ids.DecisionID, unitRef *string, sealedAction string, answer GateAnswerFacts) error {
	empty := sealedAction == ""
	switch {
	case kind == SealKindPersonDecidedInOutage: // sealed in an outage: there is no answer to check against
		return refuse("seal_person_decided_not_escalate")
	case kind == SealKindPersonDecided:
		if empty {
			return refuse("seal_empty_action")
		}
		if answer.Instruction != "escalate" {
			return refuse("seal_person_decided_not_escalate")
		}
		if answer.ExploreArm != "" || answer.ByExploration {
			return refuse("seal_person_decided_with_explore")
		}
		if unitRef != nil {
			return refuse("gate_v3_person_decided_unit_ref")
		}
	case kind == SealKindAnswer && !empty && answer.Instruction == "escalate":
		return refuse("seal_answer_on_escalate")
	case kind == SealKindExplorePrepared:
		if !empty {
			return refuse("seal_prepared_with_action")
		}
		if !answer.RevealedDraw {
			return refuse("seal_prepared_not_drawn")
		}
		if unitRef != nil {
			return refuse("seal_prepared_with_unit_ref")
		}
	case empty:
		return refuse("seal_empty_action")
	case kind == SealKindExploreRefused && answer.ExploreArm == "":
		return refuse("seal_refused_without_explore")
	case kind == SealKindGateDisagrees && answer.ExploreArm != "":
		return refuse("seal_disagrees_with_explore")
	}
	if unitRef != nil {
		ref, err := canonicalUnitRef([]byte(*unitRef))
		if err != nil {
			return err
		}
		if recordID != nil {
			if ref == recordID.String() {
				return refuse("seal_unit_ref_self")
			}
			parsed, _ := ids.ParseDecisionID(ref)
			if parsed.Tenant != recordID.Tenant {
				return refuse("seal_unit_ref_tenant")
			}
		}
		if answer.UnitSource == "decision_id" && sha256.Sum256([]byte(ref)) != answer.UnitDigest {
			return refuse("seal_unit_ref_mismatch")
		}
	}
	return nil
}
