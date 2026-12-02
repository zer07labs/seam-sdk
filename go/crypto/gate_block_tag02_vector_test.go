package crypto

// The Gate body v2 and its tag-0x02 block: every row of both v2 vectors (decision lifecycle L1-R).
//
//   - conformance/v7/gate_block_tag02_vectors.json (hub group gate_block_tag02_vectors, produced by
//     seam-runtime's independent stdlib generator scripts/gate_block_tag02_vectors.py): blocks (decode,
//     digest, tag rule, answer binding), mutations (the binding rule's negatives), q1 (the v2-only prefix
//     bytes: escalate and reasons 7/8/10, sealed and refused) and tag_rule (only 0x02 seals).
//   - conformance/v7/gate_block_v2_vector.json (cases and refusals: the 0xFF framing vector).
//
// Unlike the v1 gate vector, these rows pin the rule name: every refusal asserts it.

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
)

type tag02Unit struct {
	Source string  `json:"source"`
	Digest string  `json:"digest"`
	KeyID  *string `json:"key_id"`
}

type tag02Seal struct {
	CaseDigest   string    `json:"case_digest"`
	Unit         tag02Unit `json:"unit"`
	PolicyDigest string    `json:"policy_digest"`
	Domain       string    `json:"domain"`
	PrepareID    *string   `json:"prepare_id"`
	Exploration  bool      `json:"exploration"`
}

type tag02Block struct {
	Case            string    `json:"case"`
	OnOutage        string    `json:"on_outage"`
	GateBody        string    `json:"gate_body"`
	GateDigestV2    string    `json:"gate_digest_v2"`
	BlockPayloadLen int       `json:"block_payload_len"`
	Seal            tag02Seal `json:"seal"`
	Expect          string    `json:"expect"`
}

type tag02Mutation struct {
	Name    string    `json:"name"`
	Case    string    `json:"case"`
	Payload *string   `json:"payload"`
	Seal    tag02Seal `json:"seal"`
	Rule    string    `json:"rule"`
}

type tag02Vector struct {
	GateDigestDomain string          `json:"gate_digest_domain"`
	BlockTag         int             `json:"block_tag"`
	TimeoutMs        uint64          `json:"timeout_ms"`
	RequestedAtMs    uint64          `json:"requested_at_ms"`
	Blocks           []tag02Block    `json:"blocks"`
	Mutations        []tag02Mutation `json:"mutations"`
	Q1               struct {
		GivenUpAtMs uint64 `json:"given_up_at_ms"`
		Sealed      []struct {
			OnOutage     string `json:"on_outage"`
			Reason       string `json:"reason"`
			GateBody     string `json:"gate_body"`
			GateDigestV2 string `json:"gate_digest_v2"`
		} `json:"sealed"`
		Refused []struct {
			Name     string `json:"name"`
			GateBody string `json:"gate_body"`
			Rule     string `json:"rule"`
		} `json:"refused"`
	} `json:"q1"`
	TagRule []struct {
		Tag      int    `json:"tag"`
		GateBody string `json:"gate_body"`
		Expect   string `json:"expect"`
	} `json:"tag_rule"`
}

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

func loadTag02(t *testing.T) (tag02Vector, map[string]tag02Block) {
	t.Helper()
	var v tag02Vector
	readConformance(t, "v7/gate_block_tag02_vectors.json", &v)
	blocks := map[string]tag02Block{}
	for _, b := range v.Blocks {
		blocks[b.Case] = b
	}
	return v, blocks
}

func loadGateV2Framing(t *testing.T) gateV2Framing {
	t.Helper()
	var v gateV2Framing
	readConformance(t, "v7/gate_block_v2_vector.json", &v)
	return v
}

func unhex32(t *testing.T, s string) [32]byte {
	t.Helper()
	var out [32]byte
	b := unhex(t, s)
	if len(b) != 32 {
		t.Fatalf("expected 32 bytes, got %d", len(b))
	}
	copy(out[:], b)
	return out
}

func (s tag02Seal) facts(t *testing.T) GateSealFacts {
	t.Helper()
	return GateSealFacts{
		CaseDigest:   unhex32(t, s.CaseDigest),
		UnitSource:   s.Unit.Source,
		UnitDigest:   unhex32(t, s.Unit.Digest),
		UnitKeyID:    s.Unit.KeyID,
		PolicyDigest: unhex32(t, s.PolicyDigest),
		Domain:       s.Domain,
		PrepareID:    s.PrepareID,
		Exploration:  s.Exploration,
	}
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

func optStr(p *string) string {
	if p == nil {
		return "<nil>"
	}
	return *p
}

func TestGateV2EverySectionIsAccountedFor(t *testing.T) {
	v, _ := loadTag02(t)
	f := loadGateV2Framing(t)
	// The top-level list sections are exactly blocks, mutations and tag_rule; q1 exactly its three keys.
	var raw map[string]any
	readConformance(t, "v7/gate_block_tag02_vectors.json", &raw)
	var lists []string
	for k, val := range raw {
		if _, ok := val.([]any); ok {
			lists = append(lists, k)
		}
	}
	if got := strings.Join(sortedStrings(lists), ","); got != "blocks,mutations,tag_rule" {
		t.Fatalf("list sections = %s", got)
	}
	q1, _ := raw["q1"].(map[string]any)
	var q1keys []string
	for k := range q1 {
		q1keys = append(q1keys, k)
	}
	if got := strings.Join(sortedStrings(q1keys), ","); got != "given_up_at_ms,refused,sealed" {
		t.Fatalf("q1 keys = %s", got)
	}
	if v.GateDigestDomain != GateDigestDomainV2 || f.GateDigestDomain != GateDigestDomainV2 {
		t.Fatalf("domain %q / %q", v.GateDigestDomain, f.GateDigestDomain)
	}
	if v.BlockTag != GateBlockTagDecisionAPIV2 {
		t.Fatalf("block_tag %d", v.BlockTag)
	}
	if len(v.Blocks) != 24 || len(v.Mutations) != 10 {
		t.Fatalf("blocks %d mutations %d", len(v.Blocks), len(v.Mutations))
	}
	if f.MaxBlockPayloadLen != GateBlockMaxLen {
		t.Fatalf("max_block_payload_len %d", f.MaxBlockPayloadLen)
	}
	if len(v.Q1.Sealed) == 0 || len(v.Q1.Refused) == 0 || len(v.TagRule) == 0 || len(f.Cases) == 0 || len(f.Refusals) == 0 {
		t.Fatal("an empty section")
	}
}

func sortedStrings(s []string) []string {
	sort.Strings(s)
	return s
}

func answerFactsEqual(a, b GateAnswerFacts) bool {
	return a.InputsHash == b.InputsHash && a.UnitSource == b.UnitSource && a.UnitDigest == b.UnitDigest &&
		optStringEqual(a.UnitKeyID, b.UnitKeyID) && a.PolicyDigest == b.PolicyDigest &&
		optStringEqual(a.PrepareID, b.PrepareID) && a.Explore == b.Explore
}

func TestGateV2EveryBlockDecodesDigestsAndBinds(t *testing.T) {
	v, _ := loadTag02(t)
	for _, row := range v.Blocks {
		t.Run(row.Case, func(t *testing.T) {
			body := unhex(t, row.GateBody)
			g, err := DecodeGateBodyV2(body)
			if err != nil {
				t.Fatal(err)
			}
			if g.Status != "answered" || g.TimeoutMs != v.TimeoutMs || g.RequestedAtMs != v.RequestedAtMs ||
				g.OnOutage != row.OnOutage || int(g.Tag) != v.BlockTag || len(g.Payload) != row.BlockPayloadLen {
				t.Fatalf("decoded %+v", g)
			}
			d, err := GateDigestV2(body)
			if err != nil || hex.EncodeToString(d[:]) != row.GateDigestV2 {
				t.Fatalf("digest %x err %v, want %s", d, err, row.GateDigestV2)
			}
			answer, err := SealableAnswer(g)
			if err != nil || !bytes.Equal(answer, g.Payload) {
				t.Fatalf("sealable: %v", err)
			}
			if row.Expect != "bound" {
				t.Fatalf("expect %q", row.Expect)
			}
			facts, err := CheckAnswerBinding(answer, row.Seal.facts(t))
			if err != nil {
				t.Fatalf("binding: %v", err)
			}
			again, err := CompactAnswerFacts(answer)
			if err != nil || !answerFactsEqual(again, facts) {
				t.Fatalf("CompactAnswerFacts disagrees with CheckAnswerBinding: %v", err)
			}
			// The walker's reading equals the generator's independent JSON reading, field by field.
			s := row.Seal
			if hex.EncodeToString(facts.InputsHash[:]) != s.CaseDigest ||
				facts.UnitSource != s.Unit.Source ||
				hex.EncodeToString(facts.UnitDigest[:]) != s.Unit.Digest ||
				!optStringEqual(facts.UnitKeyID, s.Unit.KeyID) ||
				hex.EncodeToString(facts.PolicyDigest[:]) != s.PolicyDigest ||
				!optStringEqual(facts.PrepareID, s.PrepareID) ||
				facts.Explore != s.Exploration {
				t.Fatalf("facts %+v (key %s, prepare %s) vs seal %+v", facts, optStr(facts.UnitKeyID), optStr(facts.PrepareID), s)
			}
		})
	}
}

func TestGateV2EveryBindingMutationIsRefusedWithItsRule(t *testing.T) {
	v, blocks := loadTag02(t)
	for _, m := range v.Mutations {
		t.Run(m.Name, func(t *testing.T) {
			var payload []byte
			if m.Payload != nil {
				payload = unhex(t, *m.Payload)
			} else {
				src, ok := blocks[m.Case]
				if !ok {
					t.Fatalf("no block %q", m.Case)
				}
				g, err := DecodeGateBodyV2(unhex(t, src.GateBody))
				if err != nil {
					t.Fatal(err)
				}
				if payload, err = SealableAnswer(g); err != nil {
					t.Fatal(err)
				}
			}
			_, err := CheckAnswerBinding(payload, m.Seal.facts(t))
			assertRule(t, err, m.Rule, m.Name)
		})
	}
}

func TestGateV2Q1SealedBodiesDecodeAndDigest(t *testing.T) {
	v, _ := loadTag02(t)
	for _, row := range v.Q1.Sealed {
		t.Run(row.OnOutage+"-"+row.Reason, func(t *testing.T) {
			body := unhex(t, row.GateBody)
			g, err := DecodeGateBodyV2(body)
			if err != nil {
				t.Fatal(err)
			}
			if g.Status != "unavailable" || g.OnOutage != row.OnOutage || g.Reason != row.Reason ||
				g.GivenUpAtMs != v.Q1.GivenUpAtMs || g.TimeoutMs != v.TimeoutMs || g.RequestedAtMs != v.RequestedAtMs {
				t.Fatalf("decoded %+v", g)
			}
			d, err := GateDigestV2(body)
			if err != nil || hex.EncodeToString(d[:]) != row.GateDigestV2 {
				t.Fatalf("digest %x err %v", d, err)
			}
			_, err = SealableAnswer(g)
			assertRule(t, err, "gate_block_not_answered", "sealable")
		})
	}
}

func TestGateV2Q1Refusals(t *testing.T) {
	v, _ := loadTag02(t)
	for _, row := range v.Q1.Refused {
		t.Run(row.Name, func(t *testing.T) {
			body := unhex(t, row.GateBody)
			_, err := DecodeGateBodyV2(body)
			assertRule(t, err, row.Rule, "decode")
			_, err = GateDigestV2(body)
			assertRule(t, err, row.Rule, "digest")
		})
	}
}

func TestGateV2TagRule(t *testing.T) {
	v, _ := loadTag02(t)
	for _, row := range v.TagRule {
		t.Run(fmt.Sprintf("tag-%#04x", row.Tag), func(t *testing.T) {
			g, err := DecodeGateBodyV2(unhex(t, row.GateBody))
			if err != nil {
				t.Fatal(err)
			}
			if int(g.Tag) != row.Tag {
				t.Fatalf("tag %d", g.Tag)
			}
			answer, err := SealableAnswer(g)
			if row.Expect == "sealable" {
				if err != nil || !bytes.Equal(answer, g.Payload) {
					t.Fatalf("sealable: %v", err)
				}
				return
			}
			assertRule(t, err, row.Expect, "tag rule")
		})
	}
}

func TestGateV2Tag02PayloadWithoutTheCompactPrefixIsRefused(t *testing.T) {
	v, _ := loadTag02(t)
	for _, bad := range []string{"d203", "d2", "02d2", "00"} {
		body := unhex(t, v.TagRule[0].GateBody[:40]+bad)
		g, err := DecodeGateBodyV2(body)
		if err != nil {
			t.Fatalf("%s: %v", bad, err)
		}
		_, err = SealableAnswer(g)
		assertRule(t, err, "gate_block_tag02_prefix", bad)
	}
}

func TestGateV2CompactWalkerRefusals(t *testing.T) {
	_, blocks := loadTag02(t)
	p := unhex(t, blocks["certified_automate"].GateBody[40:])
	policy := unhex(t, blocks["certified_automate"].Seal.PolicyDigest)
	// Offset 52 = prefix(2) + presence(2) + ask_id(16) + inputs_hash(32): the unit source byte (no prepare_id).
	if p[52] != 0 {
		t.Fatalf("p[52] = %d", p[52])
	}
	at := bytes.Index(p, policy)
	if at < 0 {
		t.Fatal("policy digest not found in the payload")
	}
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	for _, c := range []struct {
		why string
		p   []byte
	}{
		{"truncated inside ask_id", p[:6]},
		{"truncated inside policy_digest", cat(p[:at+31])},
		{"unknown unit source", cat(p[:52], []byte{5}, p[53:])},
	} {
		_, err := CompactAnswerFacts(c.p)
		assertRule(t, err, "answer_unreadable", c.why)
	}
}

func TestGateV2CompactWalkerRefusesAnOverLongVarintAndAnEmptyString(t *testing.T) {
	_, blocks := loadTag02(t)
	p := unhex(t, blocks["business_event_unit"].GateBody[40:])
	if p[52] != 1 { // business_event_id: digest(32) then the key id string
		t.Fatalf("p[52] = %d", p[52])
	}
	at := 53 + 32
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	_, err := CompactAnswerFacts(cat(p[:at], bytes.Repeat([]byte{0x80}, 8), p[at+1:]))
	assertRule(t, err, "answer_unreadable", "over-long varint")
	_, err = CompactAnswerFacts(cat(p[:at], []byte{0}, p[at+1:]))
	assertRule(t, err, "answer_unreadable", "empty string")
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
