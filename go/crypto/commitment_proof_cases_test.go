package crypto

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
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
	if len(file.Cases) != 179 {
		t.Fatal("no cases")
	}
	var statedBy map[string][]*string
	raw, err = os.ReadFile(filepath.Join("..", "..", "conformance", "v7", "stated_by.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &statedBy); err != nil {
		t.Fatal(err)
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
			Token  *string        `json:"token"`
			Raw    *string        `json:"raw"`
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
			if c.Token != nil {
				octets := make([]int, len(*c.Token))
				for i := range octets {
					octets[i] = int((*c.Token)[i])
				}
				proof["signed_artifact"] = octets
			}
			text := proofJSON(t, proof)
			if c.Raw != nil {
				// Text, not values: a map cannot hold a repeated name or a bad escape.
				text = []byte("{" + *c.Raw + "," + string(text[1:]))
			}
			got, err := VerifyCommitmentProof(c.IssuerAID, text, CommitmentProofOptions{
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
				if labels, ok := statedBy[c.Name]; ok {
					want := make([]string, len(labels))
					for i, l := range labels {
						if l != nil {
							want[i] = *l
						}
					}
					if !slices.Equal(got.StatedBy, want) {
						t.Fatalf("StatedBy: want %q, got %q", want, got.StatedBy)
					}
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

// sharedCase is one shared case read for the token functions: its token, its commitment and its decision id.
func sharedCase(t *testing.T, v fullProofs, name string) (string, Commitment, string) {
	t.Helper()
	var file struct {
		Defaults struct {
			DecisionID string `json:"decision_id"`
		} `json:"defaults"`
		Cases []struct {
			Name       string         `json:"name"`
			Record     string         `json:"record"`
			Set        map[string]any `json:"set"`
			Token      string         `json:"token"`
			DecisionID string         `json:"decision_id"`
		} `json:"cases"`
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "conformance", "v7", "commitment_proof_cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&file); err != nil {
		t.Fatal(err)
	}
	for _, c := range file.Cases {
		if c.Name != name {
			continue
		}
		proof := v.proof(t, c.Record)
		for k, x := range c.Set {
			proof[k] = x
		}
		p, err := parseCommitmentProof(v.IssuerAID, proofJSON(t, proof))
		if err != nil {
			t.Fatal(err)
		}
		if c.DecisionID == "" {
			c.DecisionID = file.Defaults.DecisionID
		}
		return c.Token, p.commitment, c.DecisionID
	}
	t.Fatalf("no case %s", name)
	return "", Commitment{}, ""
}

func TestTheEnvIsThePlacementsInEveryEntryPoint(t *testing.T) {
	v := loadFullProofs(t)
	for name, want := range map[string]bool{"env_sandbox_sandbox_id": true, "env_live_sandbox_id": false} {
		jws, c, id := sharedCase(t, v, name)
		if got := VerifyTCTSealedAt(v.IssuerAID, jws, c, int64(v.SealMs/1000), id, v.SealMs); got != want {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
	}
}

// The runtime computes field 9 from the block, so a v7 record that gives only the digest hides the block.
func TestASelectionDigestWithoutItsBlockIsRefused(t *testing.T) {
	v := loadFullProofs(t)
	jws, c, id := sharedCase(t, v, "selection_object")
	now := int64(v.SealMs / 1000)
	body, err := SelectionBody(*c.Selection)
	if err != nil {
		t.Fatal(err)
	}
	digest := SelectionDigest(body)
	if !VerifyTCTSealedAt(v.IssuerAID, jws, c, now, id, v.SealMs) || !VerifyTCT(v.IssuerAID, jws, c, now) {
		t.Fatal("the block must verify")
	}
	c.Selection, c.SelectionDigest = nil, digest[:]
	if VerifyTCTSealedAt(v.IssuerAID, jws, c, now, id, v.SealMs) || VerifyTCT(v.IssuerAID, jws, c, now) {
		t.Fatal("a digest without its block verified")
	}
}
