package crypto

// The Gate body v2 (readers only).
//
// Spec (seam-runtime): docs/specs/seam-gate-block.v2.md (the body, seam-gate-digest:v2). Vectors:
// conformance/v7/gate_block_v2_vector.json (the 0xFF framing vector) and conformance/v8/vectors.json. An
// independent reading, sharing no code with the runtime:
//
//	gate_body (v2) = u8(0x02) ‖ u8(status) ‖ be64(timeout_ms) ‖ u8(on_outage) ‖ be64(requested_at_ms)
//	  answered:    ‖ u8(tag) ‖ payload                 (to the end of the body, 1..=65536 B)
//	  unavailable: ‖ u8(reason) ‖ be64(given_up_at_ms) (the body ends here)
//	gate_digest_v2 = SHA-256(be64(19) ‖ "seam-gate-digest:v2" ‖ gate_body)
//
// The block is opaque here: SealableAnswer and CompactAnswerFacts (gate_answer_v4.go) read it.

import "crypto/sha256"

const (
	// GateBodyV2Version is the version byte leading a Gate body v2 (inside the hashed body).
	GateBodyV2Version = 0x02
	// GateDigestDomainV2 is the Gate body v2 digest's domain tag (19 ASCII bytes).
	GateDigestDomainV2 = "seam-gate-digest:v2"
	// GateBlockMaxLen is the largest answered block payload (the bytes after the tag).
	GateBlockMaxLen = 65536
)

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
