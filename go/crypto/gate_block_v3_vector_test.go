package crypto

// Gate body v3 (record format v7): every row of conformance/v7/gate_block_v3_vector.json, the v2/v3
// dispatcher, the answer facts CheckSealKind reads, and CheckSealKind rule by rule.
//
// The vector is seam-runtime's (seam_types::gate_v3): `cases` decode and digest under seam-gate-digest:v2;
// `refusals` each name the first rule a strict decoder hits; `v2_reader_refuses` is a v3 body a v2-only
// reader must refuse by its version byte. NO bless mode: a mismatch is a contract break.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"testing"

	"github.com/zer07labs/seam-sdk/go/ids"
)

type gateV3Vector struct {
	GateDigestDomain string            `json:"gate_digest_domain"`
	Version          int               `json:"version"`
	SealKinds        map[string]string `json:"seal_kinds"`
	Cases            []struct {
		Name     string `json:"name"`
		GateBody string `json:"gate_body"`
		Decoded  struct {
			TimeoutMs       uint64  `json:"timeout_ms"`
			OnOutage        string  `json:"on_outage"`
			RequestedAtMs   uint64  `json:"requested_at_ms"`
			SealKind        string  `json:"seal_kind"`
			UnitRef         *string `json:"unit_ref"`
			BlockTag        int     `json:"block_tag"`
			BlockPayloadLen int     `json:"block_payload_len"`
		} `json:"decoded"`
		GateDigestV2 string `json:"gate_digest_v2"`
	} `json:"cases"`
	Refusals []struct {
		Name           string  `json:"name"`
		GateBody       *string `json:"gate_body"`
		GateBodyPrefix *string `json:"gate_body_prefix"`
		ZeroFill       int     `json:"zero_fill"`
		Rule           string  `json:"rule"`
	} `json:"refusals"`
	V2ReaderRefuses struct {
		GateBody string `json:"gate_body"`
		Rule     string `json:"rule"`
	} `json:"v2_reader_refuses"`
}

const (
	v3Rec     = "dec:acme:flow_1:l:019b0c4e-8f00-7abc-8def-0123456789ab"
	v3Other   = "dec:acme:flow_1:l:019b0c4e-8f00-7abc-8def-0123456789ac"
	v3Foreign = "dec:other:flow_1:l:019b0c4e-8f00-7abc-8def-0123456789ac"
)

func loadGateV3(t *testing.T) gateV3Vector {
	t.Helper()
	var v gateV3Vector
	readConformance(t, "v7/gate_block_v3_vector.json", &v)
	return v
}

func TestGateV3TheVectorIsTheOneThisReaderKnows(t *testing.T) {
	v := loadGateV3(t)
	if v.GateDigestDomain != GateDigestDomainV2 || v.Version != GateBodyV3Version {
		t.Fatalf("domain %q version %d", v.GateDigestDomain, v.Version)
	}
	if len(v.SealKinds) != len(SealKinds) {
		t.Fatalf("seal kinds %v", v.SealKinds)
	}
	for k, word := range SealKinds {
		if v.SealKinds[string('0'+rune(k))] != word {
			t.Fatalf("seal kind %d: vector %q, reader %q", k, v.SealKinds[string('0'+rune(k))], word)
		}
	}
	if len(v.Cases) < 9 || len(v.Refusals) < 20 {
		t.Fatalf("%d cases, %d refusals", len(v.Cases), len(v.Refusals))
	}
}

func TestGateV3EveryCaseDecodesAndDigests(t *testing.T) {
	for _, c := range loadGateV3(t).Cases {
		t.Run(c.Name, func(t *testing.T) {
			raw := unhex(t, c.GateBody)
			g, err := DecodeGateBodyV3(raw)
			if err != nil {
				t.Fatal(err)
			}
			w := c.Decoded
			if g.TimeoutMs != w.TimeoutMs || g.OnOutage != w.OnOutage || g.RequestedAtMs != w.RequestedAtMs ||
				g.SealKind != w.SealKind || !optStringEqual(g.UnitRef, w.UnitRef) || int(g.Tag) != w.BlockTag ||
				len(g.Payload) != w.BlockPayloadLen {
				t.Fatalf("decoded %+v (unit_ref %s), want %+v", g, optStr(g.UnitRef), w)
			}
			d, err := GateSealDigest(raw)
			if err != nil || hex.EncodeToString(d[:]) != c.GateDigestV2 {
				t.Fatalf("digest %x err %v, want %s", d, err, c.GateDigestV2)
			}
			sealed, err := DecodeGateSealBody(raw)
			if err != nil || sealed.Version != 3 || sealed.V3 == nil || sealed.V2 != nil {
				t.Fatalf("dispatch %+v err %v", sealed, err)
			}
			if sealed.SealKind() != w.SealKind || !optStringEqual(sealed.UnitRef(), w.UnitRef) || !sealed.Answered() {
				t.Fatalf("seal body kind %q unit_ref %s", sealed.SealKind(), optStr(sealed.UnitRef()))
			}
			if !bytes.Equal(sealed.Raw, raw) || sealed.Digest() != d {
				t.Fatal("raw / digest differ")
			}
		})
	}
}

func TestGateV3EveryRefusalNamesItsRule(t *testing.T) {
	for _, r := range loadGateV3(t).Refusals {
		t.Run(r.Name, func(t *testing.T) {
			var raw []byte
			if r.GateBody != nil {
				raw = unhex(t, *r.GateBody)
			} else {
				raw = append(unhex(t, *r.GateBodyPrefix), make([]byte, r.ZeroFill)...)
			}
			_, err := DecodeGateBodyV3(raw)
			assertRule(t, err, r.Rule, "v3 decoder")
			// The dispatcher refuses the same body: by its version byte, or as v3 would.
			_, err = DecodeGateSealBody(raw)
			if err == nil {
				t.Fatal("dispatcher accepted a refused body")
			}
			if len(raw) > 0 && raw[0] == GateBodyV3Version {
				assertRule(t, err, r.Rule, "dispatcher")
			}
			if _, err := GateSealDigest(raw); err == nil {
				t.Fatal("digested a refused body")
			}
		})
	}
}

func TestGateV3AV2OnlyReaderRefusesAV3Body(t *testing.T) {
	row := loadGateV3(t).V2ReaderRefuses
	_, err := DecodeGateBodyV2(unhex(t, row.GateBody))
	assertRule(t, err, row.Rule, "v2 reader")
}

func TestGateSealBodyRefusesAnyOtherVersion(t *testing.T) {
	for _, first := range [][]byte{{}, {0x00}, {0x01}, {0x04}, {0xFF}} {
		body := append(append([]byte(nil), first...), bytes.Repeat([]byte{0x01}, 40)...)
		if len(first) == 0 {
			body = nil
		}
		_, err := DecodeGateSealBody(body)
		assertRule(t, err, "gate_seal_body_unknown_version", hex.EncodeToString(first))
	}
}

func TestGateSealBodyReadsEveryV2Body(t *testing.T) {
	_, blocks := loadTag02(t)
	for name, b := range blocks {
		raw := unhex(t, b.GateBody)
		sealed, err := DecodeGateSealBody(raw)
		if err != nil || sealed.Version != 2 || sealed.V2 == nil || sealed.UnitRef() != nil {
			t.Fatalf("%s: %+v err %v", name, sealed, err)
		}
		want := ""
		if sealed.Answered() {
			want = SealKindAnswer
		}
		if sealed.SealKind() != want {
			t.Fatalf("%s: kind %q", name, sealed.SealKind())
		}
		if d := sealed.Digest(); hex.EncodeToString(d[:]) != b.GateDigestV2 {
			t.Fatalf("%s: digest %x", name, d)
		}
	}
}

// ── the facts CheckSealKind reads, over the tag-0x02 blocks ──────────────────────────────────────────

func tag02Facts(t *testing.T, name string) GateAnswerFacts {
	t.Helper()
	_, blocks := loadTag02(t)
	b, ok := blocks[name]
	if !ok {
		t.Fatalf("no tag-0x02 block %q", name)
	}
	g, err := DecodeGateBodyV2(unhex(t, b.GateBody))
	if err != nil {
		t.Fatal(err)
	}
	answer, err := SealableAnswer(g)
	if err != nil {
		t.Fatal(err)
	}
	f, err := CompactAnswerFacts(answer)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestGateAnswerInstructionAndDrawFacts(t *testing.T) {
	for name, want := range map[string]string{
		"advise_own_rule":    "delegate",
		"certified_automate": "option",
		"held_route":         "escalate",
		"route_rule":         "escalate",
		"refused_paused":     "refuse",
	} {
		if got := tag02Facts(t, name).Instruction; got != want {
			t.Fatalf("%s: instruction %q, want %q", name, got, want)
		}
	}
	draw := tag02Facts(t, "exploration_automate")
	if draw.ExploreArm != "explore" || !draw.RevealedDraw {
		t.Fatalf("exploration_automate: %+v", draw)
	}
	control := tag02Facts(t, "control_arm")
	if control.ExploreArm != "control" || control.RevealedDraw {
		t.Fatalf("control_arm: %+v", control)
	}
	if tag02Facts(t, "certified_automate").ExploreArm != "" {
		t.Fatal("certified_automate carries no explore")
	}
	_, blocks := loadTag02(t)
	var revealed []string
	for name := range blocks {
		if tag02Facts(t, name).RevealedDraw {
			revealed = append(revealed, name)
		}
	}
	sort.Strings(revealed)
	if len(revealed) != 1 || revealed[0] != "exploration_automate" {
		t.Fatalf("revealed draws %v", revealed)
	}
}

func TestCompactAnswerFactsRefusesAnInstructionOrArmOutsideItsTable(t *testing.T) {
	// Rust's minimal compact answer (verify/src/person.rs tests): no optional members.
	compact := func(instruction byte) []byte {
		b := []byte{0xD2, 0x02, 0, 0}
		b = append(b, bytes.Repeat([]byte{0x11}, 16)...)
		b = append(b, bytes.Repeat([]byte{0xA1}, 32)...)
		b = append(b, 0)
		b = append(b, bytes.Repeat([]byte{0x22}, 32)...)
		b = append(b, 1, instruction, 0, 0, 1)
		b = append(b, bytes.Repeat([]byte{0x33}, 32)...)
		return append(b, bytes.Repeat([]byte{0x44}, 32)...)
	}
	for k := byte(0); k < 4; k++ {
		f, err := CompactAnswerFacts(compact(k))
		if err != nil || f.Instruction != InstructionKinds[k] || f.ExploreArm != "" || f.RevealedDraw {
			t.Fatalf("instruction %d: %+v err %v", k, f, err)
		}
	}
	_, err := CompactAnswerFacts(compact(4))
	assertRule(t, err, "answer_unreadable", "instruction 4")
	// explore present (presence bit 4) with arm 2.
	b := compact(2)
	b[3] |= 1 << 4
	at := 4 + 16 + 32 + 1 + 32 + 4 // past action, instruction, authority, status
	withArm := func(arm byte) []byte {
		out := append([]byte(nil), b[:at]...)
		out = append(out, arm, 0x13, 0x88, 1, 'x') // arm, propensity_bp, experiment_id
		return append(out, b[at:]...)
	}
	if f, err := CompactAnswerFacts(withArm(1)); err != nil || f.ExploreArm != "control" {
		t.Fatalf("arm 1: %+v err %v", f, err)
	}
	_, err = CompactAnswerFacts(withArm(2))
	assertRule(t, err, "answer_unreadable", "arm 2")
}

// ── CheckSealKind, rule by rule ──────────────────────────────────────────────────────────────────────

func mustV2ID(t *testing.T, s string) ids.DecisionID {
	t.Helper()
	d, err := ids.ParseDecisionID(s)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func strp(s string) *string { return &s }

func TestCheckSealKindRefuses(t *testing.T) {
	const escalate, delegate = "held_route", "certified_automate"
	rows := []struct {
		kind    string
		unitRef *string
		action  string
		facts   string
		rule    string
	}{
		{SealKindPersonDecided, nil, "", escalate, "seal_empty_action"},
		{SealKindPersonDecided, nil, "refund", delegate, "seal_person_decided_not_escalate"},
		{SealKindPersonDecided, strp(v3Other), "refund", escalate, "gate_v3_person_decided_unit_ref"},
		{SealKindAnswer, nil, "refund", escalate, "seal_answer_on_escalate"},
		{SealKindAnswer, nil, "", delegate, "seal_empty_action"},
		{SealKindExplorePrepared, nil, "refund", "exploration_automate", "seal_prepared_with_action"},
		{SealKindExplorePrepared, nil, "", delegate, "seal_prepared_not_drawn"},
		{SealKindExplorePrepared, strp(v3Other), "", "exploration_automate", "seal_prepared_with_unit_ref"},
		{SealKindExploreRefused, nil, "refund", delegate, "seal_refused_without_explore"},
		{SealKindExploreRefused, nil, "", "control_arm", "seal_empty_action"},
		{SealKindGateDisagrees, nil, "refund", "control_arm", "seal_disagrees_with_explore"},
		{SealKindAnswer, strp(v3Rec), "refund", delegate, "seal_unit_ref_self"},
		{SealKindAnswer, strp(v3Foreign), "refund", delegate, "seal_unit_ref_tenant"},
	}
	rec := mustV2ID(t, v3Rec)
	for _, r := range rows {
		err := CheckSealKind(r.kind, rec, r.unitRef, r.action, tag02Facts(t, r.facts))
		assertRule(t, err, r.rule, r.kind+"/"+r.facts)
	}
	f := tag02Facts(t, escalate)
	f.ExploreArm = "control"
	assertRule(t, CheckSealKind(SealKindPersonDecided, rec, nil, "refund", f), "seal_person_decided_with_explore", "explore")
}

func TestCheckSealKindADecisionIDUnitMustDigestToItsUnitRef(t *testing.T) {
	rec := mustV2ID(t, v3Rec)
	good := tag02Facts(t, "certified_automate")
	good.UnitSource, good.UnitDigest = "decision_id", sha256.Sum256([]byte(v3Other))
	if err := CheckSealKind(SealKindAnswer, rec, strp(v3Other), "refund", good); err != nil {
		t.Fatal(err)
	}
	bad := good
	bad.UnitDigest = [32]byte{}
	assertRule(t, CheckSealKind(SealKindAnswer, rec, strp(v3Other), "refund", bad), "seal_unit_ref_mismatch", "mismatch")
}

func TestCheckSealKindAccepts(t *testing.T) {
	rec := mustV2ID(t, v3Rec)
	rows := []struct {
		kind    string
		unitRef *string
		action  string
		facts   string
	}{
		{SealKindPersonDecided, nil, "refund", "held_route"},
		{SealKindAnswer, strp(v3Other), "refund", "seal_path_business_event_ok"},
		{SealKindExplorePrepared, nil, "", "exploration_automate"},
		{SealKindExploreRefused, nil, "refund", "control_arm"},
		{SealKindGateDisagrees, nil, "refund", "certified_automate"},
	}
	for _, r := range rows {
		if err := CheckSealKind(r.kind, rec, r.unitRef, r.action, tag02Facts(t, r.facts)); err != nil {
			t.Fatalf("%s/%s: %v", r.kind, r.facts, err)
		}
	}
}
