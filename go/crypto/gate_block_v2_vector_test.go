package crypto

// The Gate body v2 and the block in it: every row of conformance/v7/gate_block_v2_vector.json (cases and
// refusals), and which answer may be read out of a block, over conformance/answer-v4/vectors.json.

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
)

type gateV2Framing struct {
	GateDigestDomain   string `json:"gate_digest_domain"`
	MaxBlockPayloadLen int    `json:"max_block_payload_len"`
	Cases              []struct {
		Name     string `json:"name"`
		GateBody string `json:"gate_body"`
		Decoded  struct {
			Status          string `json:"status"`
			TimeoutMs       uint64 `json:"timeout_ms"`
			OnOutage        string `json:"on_outage"`
			RequestedAtMs   uint64 `json:"requested_at_ms"`
			BlockTag        int    `json:"block_tag"`
			BlockPayloadLen int    `json:"block_payload_len"`
			Reason          string `json:"reason"`
			GivenUpAtMs     uint64 `json:"given_up_at_ms"`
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
}

func loadGateV2Framing(t *testing.T) gateV2Framing {
	t.Helper()
	var v gateV2Framing
	readConformance(t, "v7/gate_block_v2_vector.json", &v)
	return v
}

func assertRule(t *testing.T, err error, rule, what string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: expected refusal %s, got acceptance", what, rule)
	}
	var r *Refusal
	if !errors.As(err, &r) {
		t.Fatalf("%s: expected a *Refusal, got %T: %v", what, err, err)
	}
	if r.Rule != rule {
		t.Fatalf("%s: rule %q, want %q", what, r.Rule, rule)
	}
}

// answerV4Rows are the rows of one list of the answer v4 examples, by name.
func answerV4Rows(t *testing.T, list string) map[string]answerRow {
	t.Helper()
	var v map[string]json.RawMessage
	readConformance(t, "answer-v4/vectors.json", &v)
	var rows []answerRow
	if err := json.Unmarshal(v[list], &rows); err != nil {
		t.Fatal(err)
	}
	out := map[string]answerRow{}
	for _, r := range rows {
		out[r.Name] = r
	}
	return out
}

// answerFacts are the facts of one answer v4 example.
func answerFacts(t *testing.T, name string) GateAnswerFacts {
	t.Helper()
	f, err := CompactAnswerFacts(unhex(t, *answerV4Rows(t, "answers")[name].Compact))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return f
}

func TestOnlyAnAnswerV4UnderItsOwnTagIsRead(t *testing.T) {
	ok := unhex(t, *answerV4Rows(t, "answers")["agent_chooses"].Compact)
	read := func(tag byte, payload []byte) error {
		_, err := SealableAnswer(GateBodyV2{Status: "answered", Tag: tag, Payload: payload})
		return err
	}
	if err := read(0x04, ok); err != nil {
		t.Fatal(err)
	}
	for tag, rule := range map[byte]string{
		0x02: "gate_block_tag_retired", 0x03: "gate_block_tag_retired", 0x05: "gate_block_tag_unassigned",
		0x7F: "gate_block_tag_unassigned", 0xFF: "gate_block_tag_test",
	} {
		assertRule(t, read(tag, ok), rule, hex.EncodeToString([]byte{tag}))
	}
	for _, bad := range []string{"d202", "d2", "04d2", "00"} {
		assertRule(t, read(0x04, unhex(t, bad)), "gate_block_tag04_prefix", bad)
	}
}

func TestACompactFormIsReadWhenItsFormAloneIsRight(t *testing.T) {
	for name, row := range answerV4Rows(t, "compact_only") {
		_, err := CompactAnswerFacts(unhex(t, *row.Compact))
		if row.Rule == "compact_tag" || row.Rule == "compact_form" {
			assertRule(t, err, "answer_unreadable", name)
		} else if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestTheFactsOfAnAnswer(t *testing.T) {
	for name, want := range map[string]string{
		"agent_chooses": "delegate", "model_inside_limits": "option",
		"certificate_asks_a_person": "escalate", "no_score_refused_paused": "refuse",
	} {
		if f := answerFacts(t, name); f.Instruction != want || f.ExploreArm != "" || f.Explore {
			t.Fatalf("%s: %+v", name, f)
		}
	}
	for name, want := range map[string]struct {
		arm  string
		draw bool
	}{"model_inside_limits_explores": {"explore", true}, "explore_skipped": {"explore", false}, "control_arm": {"control", false}} {
		if f := answerFacts(t, name); f.ExploreArm != want.arm || f.RevealedDraw != want.draw {
			t.Fatalf("%s: %+v", name, f)
		}
	}
	// Refused as an answer, but its form is right: a record's own rules see what it says.
	if !answerFacts(t, "automate_by_exploration").ByExploration {
		t.Fatal("automate_by_exploration")
	}
	f := answerFacts(t, "business_event")
	if f.UnitSource != "business_event_id" || f.UnitKeyID == nil || *f.UnitKeyID != "56828f3a" {
		t.Fatalf("business_event: %+v", f)
	}
}

func TestGateV2FramingCasesDecodeAndDigest(t *testing.T) {
	f := loadGateV2Framing(t)
	for _, row := range f.Cases {
		t.Run(row.Name, func(t *testing.T) {
			body := unhex(t, row.GateBody)
			g, err := DecodeGateBodyV2(body)
			if err != nil {
				t.Fatal(err)
			}
			d := row.Decoded
			if g.Status != d.Status || g.TimeoutMs != d.TimeoutMs || g.OnOutage != d.OnOutage || g.RequestedAtMs != d.RequestedAtMs {
				t.Fatalf("decoded %+v", g)
			}
			if g.Status == "answered" {
				if int(g.Tag) != d.BlockTag || len(g.Payload) != d.BlockPayloadLen {
					t.Fatalf("block tag %d len %d", g.Tag, len(g.Payload))
				}
				// The framing vector's 0xFF fixture block is never sealable.
				_, err := SealableAnswer(g)
				assertRule(t, err, "gate_block_tag_test", "sealable")
			} else if _, err := SealableAnswer(g); err == nil {
				t.Fatal("an unavailable body has no answer")
			} else if g.Reason != d.Reason || g.GivenUpAtMs != d.GivenUpAtMs {
				t.Fatalf("reason %s given_up %d", g.Reason, g.GivenUpAtMs)
			}
			dg, err := GateDigestV2(body)
			if err != nil || hex.EncodeToString(dg[:]) != row.GateDigestV2 {
				t.Fatalf("digest %x err %v", dg, err)
			}
		})
	}
}

func TestGateV2FramingRefusals(t *testing.T) {
	f := loadGateV2Framing(t)
	for _, row := range f.Refusals {
		t.Run(row.Name, func(t *testing.T) {
			var body []byte
			switch {
			case row.GateBody != nil:
				body = unhex(t, *row.GateBody)
			case row.GateBodyPrefix != nil:
				body = append(unhex(t, *row.GateBodyPrefix), make([]byte, row.ZeroFill)...)
			default:
				t.Fatal("refusal row with neither gate_body nor gate_body_prefix")
			}
			_, err := DecodeGateBodyV2(body)
			assertRule(t, err, row.Rule, "decode")
		})
	}
}
