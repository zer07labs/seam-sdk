package crypto

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestCommitmentProofCases replays conformance/v7/commitment_proof_cases.json: edited copies of the
// runtime-minted v7 records, each with the one result every language's reader gives it.
func TestCommitmentProofCases(t *testing.T) {
	type ask struct {
		IssuerAID  string  `json:"issuer_aid"`
		DecisionID *string `json:"decision_id"`
		Namespace  *string `json:"namespace"`
		NowS       int64   `json:"now_s"`
	}
	var file struct {
		Defaults json.RawMessage   `json:"defaults"`
		Cases    []json.RawMessage `json:"cases"`
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "conformance", "v7", "commitment_proof_cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Cases) == 0 {
		t.Fatal("no cases")
	}
	records := loadFullProofs(t)
	for _, rawCase := range file.Cases {
		// Decoded over the defaults: a member the case does not carry keeps its default, a null one clears it.
		var c struct {
			ask
			Name   string         `json:"name"`
			Record string         `json:"record"`
			Set    map[string]any `json:"set"`
			Remove []string       `json:"remove"`
			Expect string         `json:"expect"`
			Route  *string        `json:"route"`
		}
		if err := json.Unmarshal(file.Defaults, &c.ask); err != nil {
			t.Fatal(err)
		}
		dec := json.NewDecoder(bytes.NewReader(rawCase))
		dec.UseNumber()
		if err := dec.Decode(&c); err != nil {
			t.Fatal(err)
		}
		t.Run(c.Name, func(t *testing.T) {
			proof := records.proof(t, c.Record)
			for k, v := range c.Set {
				proof[k] = v
			}
			for _, k := range c.Remove {
				delete(proof, k)
			}
			got, err := VerifyCommitmentProof(c.IssuerAID, proofJSON(t, proof), CommitmentProofOptions{
				DecisionID: c.DecisionID, Namespace: c.Namespace, NowS: &c.NowS,
			})
			if c.Expect == "verified" {
				want := ""
				if c.Route != nil {
					want = *c.Route
				}
				if err != nil || got.Route != want {
					t.Fatalf("want verified with route %q, got %+v, %v", want, got, err)
				}
				return
			}
			var refused *CommitmentProofRefused
			if !errors.As(err, &refused) || refused.Rule != c.Expect {
				t.Fatalf("want %s, got %v", c.Expect, err)
			}
		})
	}
}
