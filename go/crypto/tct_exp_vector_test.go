package crypto

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// conformance/tct_exp_extended.json holds the token rules every language gives one verdict on. `exp` and `iat`
// are JSON integers in i64, never a fraction or an exponent and never rounded. Both have 30 s of clock skew:
// expired when exp < now-30, from the future when iat > now+30.
type tctExpVector struct {
	IssuerAID  string `json:"issuer_aid"`
	Commitment struct {
		ID         string  `json:"id"`
		Action     string  `json:"action"`
		Authority  string  `json:"authority"`
		Supersedes *string `json:"supersedes"`
		AuthMethod string  `json:"auth_method"`
		TrustBasis string  `json:"trust_basis"`
	} `json:"commitment"`
	Cases []struct {
		Name   string `json:"name"`
		Why    string `json:"why"`
		NowS   int64  `json:"now_s"`
		JWS    string `json:"jws"`
		Expect bool   `json:"expect"`
	} `json:"cases"`
}

func TestTCTExpVector(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "conformance", "tct_exp_extended.json"))
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var v tctExpVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse vector: %v", err)
	}
	if len(v.Cases) == 0 {
		t.Fatal("vector is empty; every assertion below would pass vacuously")
	}

	// A vector of nothing-but-refusals is free to satisfy: a VerifyTCT that returned false
	// unconditionally would pass it. At least one case must be a token that genuinely verifies.
	accepted := 0
	for _, c := range v.Cases {
		if c.Expect {
			accepted++
		}
	}
	if accepted == 0 {
		t.Fatal("no case expects acceptance; a VerifyTCT stuck at false would pass this whole test")
	}

	c := Commitment{
		ID:         v.Commitment.ID,
		Action:     v.Commitment.Action,
		Authority:  v.Commitment.Authority,
		Supersedes: v.Commitment.Supersedes, // JSON null -> nil: ABSENT under v3's presence byte
		AuthMethod: v.Commitment.AuthMethod,
		TrustBasis: v.Commitment.TrustBasis,
	}

	for _, tc := range v.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			if got := VerifyTCT(v.IssuerAID, tc.JWS, c, tc.NowS); got != tc.Expect {
				t.Errorf("VerifyTCT(now=%d) = %v, want %v\n  %s", tc.NowS, got, tc.Expect, tc.Why)
			}
		})
	}
}
