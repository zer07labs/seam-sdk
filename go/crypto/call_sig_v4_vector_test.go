package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// callSigV4Vector mirrors conformance/call_sig_v4_payload_vector.json — the cross-language contract for
// `Authorize` call_sig v4 (#2076), byte-identical to seam-runtime's
// crates/seam-api/tests/fixtures/call_sig_v4_payload_vector.json. NO bless mode: a mismatch is a contract
// break, not a stale fixture. v4 replaced v3 outright; this SDK has no v3 path.
type callSigV4Vector struct {
	Domain string `json:"domain"`
	Cases  []struct {
		Name            string      `json:"name"`
		Why             string      `json:"why"`
		TicketHex       string      `json:"ticket_hex"`
		ToolInputDigest string      `json:"tool_input_digest"`
		ToolName        string      `json:"tool_name"`
		AgentID         string      `json:"agent_id"`
		Subjects        []string    `json:"subjects"`
		ClientRequestID string      `json:"client_request_id"`
		SessionID       string      `json:"session_id"`
		Features        [][2]string `json:"features"`
		Decision        *struct {
			Outcome string `json:"outcome"`
			DataHex string `json:"data_hex"`
		} `json:"decision"`
		PayloadHex string `json:"payload_hex"`
	} `json:"cases"`
}

func loadCallSigV4(t *testing.T) callSigV4Vector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "conformance", "call_sig_v4_payload_vector.json"))
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var v callSigV4Vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse vector: %v", err)
	}
	if len(v.Cases) < 15 {
		t.Fatalf("vector has %d cases; it lost cases, and every assertion below could pass vacuously", len(v.Cases))
	}
	return v
}

func callSigV4FieldsOf(t *testing.T, v callSigV4Vector, i int) CallSigV4Fields {
	t.Helper()
	tc := v.Cases[i]
	ticket, err := hex.DecodeString(tc.TicketHex)
	if err != nil {
		t.Fatal(err)
	}
	f := CallSigV4Fields{
		Ticket:          ticket,
		ToolInputDigest: tc.ToolInputDigest,
		ToolName:        tc.ToolName,
		AgentID:         tc.AgentID,
		Subjects:        tc.Subjects,
		ClientRequestID: tc.ClientRequestID,
		SessionID:       tc.SessionID,
		Features:        tc.Features,
	}
	if tc.Decision != nil {
		data, err := hex.DecodeString(tc.Decision.DataHex)
		if err != nil {
			t.Fatal(err)
		}
		f.Decision = &CallSigDecision{Outcome: tc.Decision.Outcome, Data: data}
	}
	return f
}

func TestCallSigV4PayloadVector(t *testing.T) {
	v := loadCallSigV4(t)
	if v.Domain != CallSigV4Context {
		t.Fatalf("domain = %q, want %q", v.Domain, CallSigV4Context)
	}
	for i, tc := range v.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			want, err := hex.DecodeString(tc.PayloadHex)
			if err != nil {
				t.Fatal(err)
			}
			got := CallSigV4Payload(callSigV4FieldsOf(t, v, i))
			if !bytes.Equal(got, want) {
				t.Errorf("payload mismatch (%s)\n got=%x\nwant=%x", tc.Why, got, want)
			}
		})
	}
}

func TestCallSigV4SignsTheVectorPayload(t *testing.T) {
	v := loadCallSigV4(t)
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	for i, tc := range v.Cases {
		if tc.Name != "full-decision" {
			continue
		}
		f := callSigV4FieldsOf(t, v, i)
		sig, err := CallSigV4(seed, f)
		if err != nil {
			t.Fatal(err)
		}
		pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
		if !ed25519.Verify(pub, CallSigV4Payload(f), sig) {
			t.Fatal("CallSigV4 does not verify over CallSigV4Payload")
		}
		return
	}
	t.Fatal("vector has no full-decision case")
}

// Presence is the pointer, never Outcome == "": an empty-outcome decision frames a 32-byte digest.
func TestCallSigV4PresenceNotOutcome(t *testing.T) {
	v := loadCallSigV4(t)
	f := callSigV4FieldsOf(t, v, 0)
	f.Decision = nil
	absent := CallSigV4Payload(f)
	f.Decision = &CallSigDecision{}
	present := CallSigV4Payload(f)
	if !bytes.HasSuffix(absent, make([]byte, 8)) {
		t.Fatalf("absent decision must end in two empty frames: %x", absent)
	}
	empty := sha256.Sum256(nil)
	want := append(append(append([]byte(nil), absent[:len(absent)-4]...), 32, 0, 0, 0), empty[:]...)
	if !bytes.Equal(present, want) {
		t.Fatalf("present empty decision\n got=%x\nwant=%x", present, want)
	}
}

// U+FFFF is EF BF BF in UTF-8 and U+10000 is F0 90 80 80, so bytewise U+FFFF sorts first; UTF-16 order
// would put U+10000 first. Go's string `<` is bytewise, but pin it anyway, as the other four ports do.
func TestCallSigV4FeaturesSortByUTF8Bytes(t *testing.T) {
	v := loadCallSigV4(t)
	f := callSigV4FieldsOf(t, v, 0)
	f.Decision = nil
	f.Features = [][2]string{{"\U00010000", "b"}, {"￿", "a"}}
	want := "04000000" + "02000000" + "03000000efbfbf" + "0100000061" + "04000000f0908080" + "0100000062" +
		"00000000" + "00000000"
	if got := hex.EncodeToString(CallSigV4Payload(f)); !strings.HasSuffix(got, want) {
		t.Fatalf("feature order\n got=…%s\nwant=…%s", got[len(got)-len(want):], want)
	}
}
