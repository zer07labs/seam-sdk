package crypto

// The shared examples of decision-api's answer v4 (conformance/answer-v4/vectors.json). Mirrors
// python/tests/test_gate_answer_v4.py.
//
// Read here: `answers` (both forms) and `compact_only`. `questions`, `against_question` and `admission` are what
// decision-api and the runtime check before a seal; the SDK never holds that question.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"testing"
)

type answerRow struct {
	Name    string          `json:"name"`
	Accept  bool            `json:"accept"`
	Rule    string          `json:"rule"`
	Full    json.RawMessage `json:"full"`
	Compact *string         `json:"compact"`
	Context struct {
		Tenant    string `json:"tenant"`
		Env       string `json:"env"`
		FlowID    string `json:"flow_id"`
		Domain    string `json:"domain"`
		AttemptID string `json:"attempt_id"`
	} `json:"context"`
	Result struct {
		Reference string  `json:"reference"`
		Binds     *string `json:"binds"`
		Option    *string `json:"option"`
	} `json:"result"`
}

func (r answerRow) check(t *testing.T, got GateAnswerV4, err error) {
	t.Helper()
	if !r.Accept {
		var refused *Refusal
		if !errors.As(err, &refused) || refused.Rule != r.Rule {
			t.Fatalf("got %v, want the refusal %s", err, r.Rule)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	text := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	if got.Reference != r.Result.Reference || got.Binds != text(r.Result.Binds) || got.Option != text(r.Result.Option) {
		t.Fatalf("got %q %q %q, want %+v", got.Reference, got.Binds, got.Option, r.Result)
	}
	var want GateAnswerFull
	if err := json.Unmarshal(r.Full, &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Full, want) {
		t.Fatalf("full form: got %+v, want %+v", got.Full, want)
	}
	var again bytes.Buffer
	if err := jcsWrite(&again, got.Answer); err != nil || again.String() != want.AnswerJCS {
		t.Fatalf("the answer is not the signed text: %v", err)
	}
}

func TestGateAnswerV4(t *testing.T) {
	raw, err := os.ReadFile("../../conformance/answer-v4/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vec struct {
		Keys []struct {
			KeyID       string `json:"key_id"`
			PublicKey   string `json:"public_key"`
			NotBeforeMs int64  `json:"not_before_ms"`
			NotAfterMs  *int64 `json:"not_after_ms"`
		} `json:"keys"`
		Answers     []answerRow `json:"answers"`
		CompactOnly []answerRow `json:"compact_only"`
	}
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatal(err)
	}
	if len(vec.Answers) == 0 || len(vec.CompactOnly) == 0 {
		t.Fatal("a section is empty")
	}
	var keys []GateAnswerKey
	for _, k := range vec.Keys {
		pk, err := hex.DecodeString(k.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, GateAnswerKey{k.KeyID, pk, k.NotBeforeMs, k.NotAfterMs})
	}
	compact := func(t *testing.T, r answerRow) {
		b, err := hex.DecodeString(*r.Compact)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ReadCompactGateAnswerV4(b, GateAnswerContext(r.Context), keys)
		r.check(t, got, err)
	}
	for _, r := range vec.Answers {
		t.Run("answers/"+r.Name, func(t *testing.T) {
			got, err := ReadGateAnswerV4(r.Full, keys)
			r.check(t, got, err)
			if r.Compact != nil {
				compact(t, r)
			}
		})
	}
	doubled := append([]byte(`{"answer_jcs":"",`), vec.Answers[0].Full[1:]...)
	_, err = ReadGateAnswerV4(doubled, keys)
	answerRow{Rule: "envelope"}.check(t, GateAnswerV4{}, err)
	for _, r := range vec.CompactOnly {
		t.Run("compact_only/"+r.Name, func(t *testing.T) { compact(t, r) })
	}
}
