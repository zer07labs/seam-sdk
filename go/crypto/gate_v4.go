package crypto

// The Gate body v4 (0x04): a person decided while the model was out (seal kind 7). Sealed under
// `seam-commitment-digest:v8` only. Vectors: conformance/gate-v4/vectors.json. Big-endian:
//
//	gate_body (v4) = u8(0x04) ‖ u8(7) ‖ u8(reason) ‖ be64(outage_since_ms) ‖ be64(given_up_at_ms)
//	               ‖ be64(settings_confirmed_at_ms) ‖ be64(terms_rev) ‖ settings_digest[32]
//	               ‖ case_digest[32] ‖ expired_answer_digest[32] ‖ u8(len) ‖ domain[len]
//
// It has no answer of the model. That the model was out is what the sealing server states under its own
// signature, and no reader can prove it: show it as such, and never as person_decided.

import (
	"bytes"
	"maps"
	"regexp"
)

// GateBodyV4Version is the version byte leading a Gate body v4 (inside the hashed body).
const GateBodyV4Version = 0x04

// SealKindPersonDecidedInOutage is the seal kind of a v4 body (wire byte 7), never of a v3 one.
const SealKindPersonDecidedInOutage = "person_decided_in_outage"

// OutageReasons say why there is no answer of the model, by wire byte. It is a copy: the reader uses its own.
var OutageReasons = maps.Clone(outageReasons)

var outageReasons = map[byte]string{
	1:  "no answer in time",
	2:  "no connection",
	3:  "a server error",
	5:  "calls paused after failures in a row",
	11: "closed after a restore",
	12: "the model is not available",
}

var gateV4Domain = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// GateBodyV4 is one strictly decoded Gate body v4: what the sealing server states of the outage, and the
// case. Reason is a key of OutageReasons; CaseDigest is what the person signed for; ExpiredAnswerDigest is
// the last signed answer about this case that ran out (nil when there was none).
type GateBodyV4 struct {
	Reason                byte
	OutageSinceMs         uint64
	GivenUpAtMs           uint64
	SettingsConfirmedAtMs uint64
	TermsRev              uint64
	SettingsDigest        [32]byte
	CaseDigest            [32]byte
	ExpiredAnswerDigest   []byte
	Domain                string
}

// DecodeGateBodyV4 strictly decodes a Gate body v4 (version byte included), in layout order. It refuses with
// gate_body_version, seal_kind, reason, time_order, digest_missing, domain, bytes_left_over or cut_off.
func DecodeGateBodyV4(body []byte) (GateBodyV4, error) {
	var none, g GateBodyV4
	r := &byteReader{b: body, truncated: "cut_off"}
	version, err := r.u8()
	if err != nil {
		return none, err
	}
	if version != GateBodyV4Version {
		return none, refuse("gate_body_version")
	}
	kind, err := r.u8()
	switch {
	case err != nil:
		return none, err
	case kind == 1 || kind == 2: // the status byte of an older body that got the new number
		return none, refuse("gate_body_version")
	case kind != 7:
		return none, refuse("seal_kind")
	}
	if g.Reason, err = r.u8(); err != nil {
		return none, err
	}
	if _, ok := outageReasons[g.Reason]; !ok {
		return none, refuse("reason")
	}
	for _, at := range []*uint64{&g.OutageSinceMs, &g.GivenUpAtMs, &g.SettingsConfirmedAtMs} {
		if *at, err = r.be64(); err != nil {
			return none, err
		}
	}
	if g.GivenUpAtMs < g.OutageSinceMs || g.SettingsConfirmedAtMs <= g.OutageSinceMs {
		return none, refuse("time_order")
	}
	if g.TermsRev, err = r.be64(); err != nil {
		return none, err
	}
	var digests [3][32]byte
	for i := range digests {
		b, err := r.take(32)
		if err != nil {
			return none, err
		}
		digests[i] = [32]byte(b)
	}
	g.SettingsDigest, g.CaseDigest = digests[0], digests[1]
	if g.SettingsDigest == ([32]byte{}) || g.CaseDigest == ([32]byte{}) {
		return none, refuse("digest_missing")
	}
	if digests[2] != ([32]byte{}) {
		g.ExpiredAnswerDigest = bytes.Clone(digests[2][:])
	}
	n, err := r.u8()
	if err != nil {
		return none, err
	}
	if n < 1 || n > 128 {
		return none, refuse("domain")
	}
	domain, err := r.take(uint64(n))
	if err != nil {
		return none, err
	}
	if !gateV4Domain.Match(domain) {
		return none, refuse("domain")
	}
	g.Domain = string(domain)
	return g, r.done("bytes_left_over")
}
