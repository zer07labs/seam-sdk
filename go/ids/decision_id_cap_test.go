package ids

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

type capVectors struct {
	DecisionIDCap struct {
		PartsMax int `json:"parts_max"`
		IDMax    int `json:"id_max"`
		Cases    []struct {
			Name       string `json:"name"`
			Tenant     string `json:"tenant"`
			FlowID     string `json:"flow_id"`
			Placement  string `json:"placement"`
			PartsLen   int    `json:"parts_len"`
			IDLen      int    `json:"id_len"`
			DecisionID string `json:"decision_id"`
			Expect     string `json:"expect"`
		} `json:"cases"`
	} `json:"decision_id_cap"`
}

// TestDecisionIDCapVectors reads the hub's decision_id_cap vectors (conformance/v7/decision_ref_vectors.json).
func TestDecisionIDCapVectors(t *testing.T) {
	raw, err := os.ReadFile("../../conformance/v7/decision_ref_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v capVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	c := v.DecisionIDCap
	if DecisionIDV2PartsMax != 85 || DecisionIDV2Max != 128 {
		t.Fatal("the constants moved")
	}
	if c.PartsMax != DecisionIDV2PartsMax || c.IDMax != DecisionIDV2Max {
		t.Fatalf("parts_max %d id_max %d against %d/%d", c.PartsMax, c.IDMax, DecisionIDV2PartsMax, DecisionIDV2Max)
	}
	if len(c.Cases) != 4 {
		t.Fatalf("want the four cases, got %d", len(c.Cases))
	}
	for _, k := range c.Cases {
		if len(k.DecisionID) != k.IDLen || len(k.Tenant)+len(k.FlowID)+len(k.Placement) != k.PartsLen {
			t.Fatalf("%s: vector lengths disagree with themselves", k.Name)
		}
		d, err := ParseDecisionID(k.DecisionID)
		switch k.Expect {
		case "accept":
			if err != nil || d.Form != 2 || d.Tenant != k.Tenant || d.FlowID != k.FlowID {
				t.Errorf("%s: want accept, got %v", k.Name, err)
			}
		case DecisionIDTooLong:
			var bad *InvalidDecisionIDError
			if !errors.As(err, &bad) || !strings.HasPrefix(bad.Reason, DecisionIDTooLong+":") {
				t.Errorf("%s: want %s, got %v", k.Name, DecisionIDTooLong, err)
			}
		default:
			t.Fatalf("%s: unknown expect %q", k.Name, k.Expect)
		}
	}
}

// The cap is checked last: an over-long id that is also wrong elsewhere gets the earlier refusal.
func TestDecisionIDCapIsCheckedLastAndV1IsUncapped(t *testing.T) {
	long := strings.Repeat("f", 80)
	_, err := ParseDecisionID("dec:" + strings.Repeat("a", 10) + ":" + long + ":l:not-a-uuid")
	var bad *InvalidDecisionIDError
	if !errors.As(err, &bad) || strings.HasPrefix(bad.Reason, DecisionIDTooLong) {
		t.Fatalf("a bad session part must be refused before the cap, got %v", err)
	}
	_, err = ParseDecisionID("dec:" + strings.Repeat("a", 10) + ":_x" + long + ":l:0193a5b2-7c4e-7d10-8f00-000000000001")
	if !errors.As(err, &bad) || !strings.Contains(bad.Reason, "reserved") {
		t.Fatalf("a reserved flow must be refused before the cap, got %v", err)
	}
	v1 := "dec:" + strings.Repeat("t", 128) + ":0193a5b2-7c4e-7d10-8f00-000000000001"
	if len(v1) <= DecisionIDV2Max {
		t.Fatal("the v1 probe must be over the v2 cap")
	}
	if d, err := ParseDecisionID(v1); err != nil || d.Form != 1 {
		t.Fatalf("a v1 id is not capped: %v", err)
	}
}
