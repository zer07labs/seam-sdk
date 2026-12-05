package lifecycle

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/zer07labs/seam-sdk/go/ids"
)

// conformance/gate_request_vectors.json, replayed here as by Python (the reference), TS, Java and Kotlin.
type vectors struct {
	Domain struct {
		Valid   []string `json:"valid"`
		Invalid []string `json:"invalid"`
	} `json:"domain"`
	Case struct {
		Domain string `json:"domain"`
		Cases  []struct {
			UTF8   *string         `json:"case_utf8"`
			Hex    *string         `json:"case_hex"`
			Object json.RawMessage `json:"case_object"`
			OK     bool            `json:"ok"`
			Why    string          `json:"why"`
		} `json:"cases"`
	} `json:"case"`
	Unit struct {
		BusinessEvent []idVec `json:"business_event"`
		FirstDecision []idVec `json:"first_decision"`
	} `json:"unit"`
	Answer []struct {
		Form string `json:"form"`
		Hex  string `json:"hex"`
		OK   bool   `json:"ok"`
		Why  string `json:"why"`
	} `json:"answer"`
	Fields []struct {
		PrepareID  string `json:"prepare_id"`
		DecisionID string `json:"decision_id"`
		Answer     bool   `json:"answer"`
		OK         bool   `json:"ok"`
		Why        string `json:"why"`
	} `json:"fields"`
	Prepare []struct {
		DecisionID *string `json:"decision_id"`
		AskID      *string `json:"ask_id"`
		OK         bool    `json:"ok"`
		Why        string  `json:"why"`
	} `json:"prepare"`
}

type idVec struct {
	ID  string `json:"id"`
	OK  bool   `json:"ok"`
	Why string `json:"why"`
}

func load(t *testing.T) vectors {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "conformance", "gate_request_vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// outcome is true on success, false on the typed refusal, and fails the test on any other error.
func outcome(t *testing.T, why string, err error) bool {
	t.Helper()
	if err == nil {
		return true
	}
	var ig *InvalidGateRequestError
	if !errors.As(err, &ig) {
		t.Fatalf("%s: an untyped error %T: %v", why, err, err)
	}
	return false
}

func TestDomainVectors(t *testing.T) {
	v := load(t)
	for _, d := range v.Domain.Valid {
		gc, err := GateCaseFromJSON(d, []byte("{}"))
		if err != nil || gc.Domain() != d {
			t.Errorf("%q: refused %v", d, err)
		}
	}
	for _, d := range v.Domain.Invalid {
		if _, err := GateCaseFromJSON(d, []byte("{}")); outcome(t, d, err) {
			t.Errorf("%q: accepted", d)
		}
	}
}

func TestCaseVectors(t *testing.T) {
	v := load(t)
	for _, c := range v.Case.Cases {
		var err error
		var input []byte
		switch {
		case c.UTF8 != nil:
			input = []byte(*c.UTF8)
		case c.Hex != nil:
			input, err = hex.DecodeString(*c.Hex)
			if err != nil {
				t.Fatal(err)
			}
		default:
			// The map form, read the way a Go caller reads JSON: numbers as json.Number.
			dec := json.NewDecoder(bytes.NewReader(c.Object))
			dec.UseNumber()
			var m map[string]any
			if err := dec.Decode(&m); err != nil {
				t.Fatal(err)
			}
			_, err = NewGateCase(v.Case.Domain, m)
			if got := outcome(t, c.Why, err); got != c.OK {
				t.Errorf("map %s: got ok=%v, want %v (%v)", c.Why, got, c.OK, err)
			}
			continue
		}
		gc, err := GateCaseFromJSON(v.Case.Domain, input)
		if got := outcome(t, c.Why, err); got != c.OK {
			t.Errorf("%s: got ok=%v, want %v (%v)", c.Why, got, c.OK, err)
		}
		if c.OK && !bytes.Equal(gc.CaseJSON(), input) {
			t.Errorf("%s: the bytes form must be sent exactly as given", c.Why)
		}
	}
}

func TestUnitVectors(t *testing.T) {
	v := load(t)
	for _, u := range v.Unit.BusinessEvent {
		_, err := BusinessEvent(u.ID)
		if got := outcome(t, u.Why, err); got != u.OK {
			t.Errorf("business event %s: got ok=%v, want %v", u.Why, got, u.OK)
		}
	}
	for _, u := range v.Unit.FirstDecision {
		_, err := FirstDecision(u.ID)
		if got := outcome(t, u.Why, err); got != u.OK {
			t.Errorf("first decision %s: got ok=%v, want %v", u.Why, got, u.OK)
		}
	}
}

func TestAnswerVectors(t *testing.T) {
	v := load(t)
	for _, a := range v.Answer {
		raw, err := hex.DecodeString(a.Hex)
		if err != nil {
			t.Fatal(err)
		}
		if a.Form == "full_json" {
			_, err = NewFullAnswer(raw)
		} else {
			_, err = NewCompactAnswer(raw)
		}
		if got := outcome(t, a.Why, err); got != a.OK {
			t.Errorf("%s: got ok=%v, want %v", a.Why, got, a.OK)
		}
	}
}

func TestFieldVectors(t *testing.T) {
	v := load(t)
	answer, err := NewCompactAnswer([]byte{0xD2, 0x02})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range v.Fields {
		in := GateFields{PrepareID: f.PrepareID, DecisionID: f.DecisionID}
		if f.Answer {
			in.PreparedAnswer = &answer
		}
		if got := outcome(t, f.Why, CheckGateFields(in)); got != f.OK {
			t.Errorf("%s: got ok=%v, want %v", f.Why, got, f.OK)
		}
	}
}

func TestPrepareVectors(t *testing.T) {
	v := load(t)
	for _, p := range v.Prepare {
		var decisionID, askID string
		if p.DecisionID != nil {
			decisionID = *p.DecisionID
		}
		if p.AskID != nil {
			askID = *p.AskID
		}
		want := p.OK
		if p.AskID != nil && *p.AskID == "" {
			// Go reads an empty string as absent (proto3 has no other absence for a string), so the vector's
			// "an empty ask_id is refused" is, here, "no ask_id: one is minted".
			want = true
		}
		got, err := CheckPrepare(decisionID, askID)
		if ok := outcome(t, p.Why, err); ok != want {
			t.Errorf("%s: got ok=%v, want %v", p.Why, ok, want)
			continue
		}
		if want {
			if err := ids.ValidateSessionID(got); err != nil {
				t.Errorf("%s: ask_id %q is not a UUIDv7", p.Why, got)
			}
			if askID != "" && got != askID {
				t.Errorf("%s: a given ask_id must be kept", p.Why)
			}
		}
	}
}

func TestCopiesAreKept(t *testing.T) {
	in := []byte(`{"a":1}`)
	gc, err := GateCaseFromJSON("payments", in)
	if err != nil {
		t.Fatal(err)
	}
	in[1] = 'X'
	out := gc.CaseJSON()
	out[2] = 'Y'
	if string(gc.CaseJSON()) != `{"a":1}` {
		t.Fatalf("the case changed under the caller: %s", gc.CaseJSON())
	}
	raw := []byte{0xD2, 0x02, 0x01}
	a, err := NewCompactAnswer(raw)
	if err != nil {
		t.Fatal(err)
	}
	raw[2] = 0xFF
	if c, ok := a.Compact(); !ok || c[2] != 0x01 {
		t.Fatal("the answer changed under the caller")
	}
	if _, ok := a.FullJSON(); ok {
		t.Fatal("a compact answer has no full form")
	}
}

func TestMapFormGoTypes(t *testing.T) {
	gc, err := NewGateCase("payments", map[string]any{
		"i": 7, "i8": int8(-1), "u64": uint64(CaseNumberMax), "f32": float32(0.5), "s": "<é>", "b": false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(gc.CaseJSON()); got != `{"b":false,"f32":0.5,"i":7,"i8":-1,"s":"<é>","u64":9007199254740991}` {
		t.Fatalf("compact JSON, sorted keys, no HTML escaping: got %s", got)
	}
	for name, bad := range map[string]map[string]any{
		"uint64 past the bound": {"a": uint64(CaseNumberMax + 1)},
		"int64 past the bound":  {"a": int64(-CaseNumberMax - 1)},
		"invalid UTF-8":         {"a": "\xff"},
		"a struct":              {"a": struct{}{}},
		"a malformed number":    {"a": json.Number("01")},
		"nil map":               nil,
	} {
		if _, err := NewGateCase("payments", bad); outcome(t, name, err) {
			t.Errorf("%s: accepted", name)
		}
	}
	a, _ := NewGateCase("p", map[string]any{"a": 1})
	b, _ := GateCaseFromJSON("p", []byte(`{"a":1}`))
	if !a.Equal(b) {
		t.Fatal("the same domain and bytes are equal")
	}
}

func TestZeroValuesRefused(t *testing.T) {
	for name, f := range map[string]GateFields{
		"zero case":   {GateCase: &GateCase{}},
		"zero unit":   {Unit: &GateUnit{}},
		"zero answer": {PrepareID: "01890a5d-ac96-774b-bcce-b302099a8057", DecisionID: "dec:acme:payments:l:01890a5d-ac96-774b-bcce-b302099a8057", PreparedAnswer: &GateAnswer{}},
	} {
		if outcome(t, name, CheckGateFields(f)) {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := BusinessEvent("\xff"); outcome(t, "invalid UTF-8 event", err) {
		t.Error("invalid UTF-8 business event accepted")
	}
}
