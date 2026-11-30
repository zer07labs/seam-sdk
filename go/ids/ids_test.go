package ids

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

type why struct {
	ID  string `json:"id"`
	Why string `json:"why"`
}

type vectors struct {
	UUID7 struct {
		Cases []struct {
			UnixMs  int64  `json:"unix_ms"`
			RandHex string `json:"rand_hex"`
			UUID    string `json:"uuid"`
		} `json:"cases"`
		Refused []int64 `json:"refused_unix_ms"`
	} `json:"uuid7_construction"`
	SessionIDs struct {
		Valid   []string `json:"valid"`
		Invalid []why    `json:"invalid"`
	} `json:"session_ids"`
	FlowIDs struct {
		Valid   []string `json:"caller_valid"`
		Invalid []why    `json:"caller_invalid"`
	} `json:"flow_ids"`
	DecisionIDs struct {
		Valid []struct {
			ID        string `json:"id"`
			Form      int    `json:"form"`
			Tenant    string `json:"tenant"`
			FlowID    string `json:"flow_id"`
			Env       string `json:"env"`
			Version   uint32 `json:"version"`
			SessionID string `json:"session_id"`
		} `json:"valid"`
		Invalid []why `json:"invalid"`
	} `json:"decision_ids"`
}

func load(t *testing.T) vectors {
	t.Helper()
	raw, err := os.ReadFile("../../conformance/sdk_id_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestUUID7ConstructionIsByteExact(t *testing.T) {
	v := load(t)
	if len(v.UUID7.Cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range v.UUID7.Cases {
		var rnd [10]byte
		b, _ := hex.DecodeString(c.RandHex)
		copy(rnd[:], b)
		got, err := UUID7From(c.UnixMs, rnd)
		if err != nil || got != c.UUID {
			t.Errorf("UUID7From(%d) = %q, %v; want %q", c.UnixMs, got, err, c.UUID)
		}
	}
	for _, ms := range v.UUID7.Refused {
		if _, err := UUID7From(ms, [10]byte{}); !errors.Is(err, ErrClockOutOfRange) {
			t.Errorf("UUID7From(%d) err = %v", ms, err)
		}
	}
}

func TestAMintedIDIsAV7OfNow(t *testing.T) {
	before := time.Now().UnixMilli()
	id, err := NewSessionID()
	after := time.Now().UnixMilli()
	if err != nil || ValidateSessionID(id) != nil {
		t.Fatalf("minted %q: %v", id, err)
	}
	ms, _ := SessionIDUnixMs(id)
	if ms < before || ms > after {
		t.Errorf("embedded %d outside [%d, %d]", ms, before, after)
	}
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		id, _ := NewSessionID()
		seen[id] = true
	}
	if len(seen) != 1000 {
		t.Errorf("minted ids collide: %d unique", len(seen))
	}
}

func TestSessionIDs(t *testing.T) {
	v := load(t)
	for _, id := range v.SessionIDs.Valid {
		if err := ValidateSessionID(id); err != nil || !IsValidSessionID(id) {
			t.Errorf("%q refused: %v", id, err)
		}
	}
	for _, c := range v.SessionIDs.Invalid {
		err := ValidateSessionID(c.ID)
		var se *InvalidSessionIDError
		if !errors.As(err, &se) || IsValidSessionID(c.ID) {
			t.Errorf("%s: %q accepted", c.Why, c.ID)
		} else if len(c.ID) >= 8 && strings.Contains(err.Error(), c.ID) {
			t.Errorf("%s: the refusal echoes the id", c.Why)
		}
	}
}

func TestFlowIDs(t *testing.T) {
	v := load(t)
	for _, id := range v.FlowIDs.Valid {
		if err := ValidateFlowID(id); err != nil || IsReservedFlowID(id) {
			t.Errorf("%q refused: %v", id, err)
		}
	}
	for _, c := range v.FlowIDs.Invalid {
		var fe *InvalidFlowIDError
		if !errors.As(ValidateFlowID(c.ID), &fe) {
			t.Errorf("%s: %q accepted", c.Why, c.ID)
		}
		if IsReservedFlowID(c.ID) != (c.Why == "reserved") {
			t.Errorf("%s: IsReservedFlowID(%q) wrong", c.Why, c.ID)
		}
	}
}

func TestDecisionIDs(t *testing.T) {
	v := load(t)
	for _, c := range v.DecisionIDs.Valid {
		got, err := ParseDecisionID(c.ID)
		if err != nil {
			t.Errorf("%q refused: %v", c.ID, err)
			continue
		}
		want := DecisionID{Form: c.Form, Tenant: c.Tenant, SessionID: c.SessionID}
		if c.Form == 2 {
			want.FlowID, want.Env, want.Version = c.FlowID, c.Env, c.Version
		}
		if got != want {
			t.Errorf("%q = %+v, want %+v", c.ID, got, want)
		}
		if got.String() != c.ID {
			t.Errorf("%q round-trips as %q", c.ID, got.String())
		}
	}
	for _, c := range v.DecisionIDs.Invalid {
		var de *InvalidDecisionIDError
		if _, err := ParseDecisionID(c.ID); !errors.As(err, &de) {
			t.Errorf("%s: %q accepted", c.Why, c.ID)
		}
	}
}

func TestTheV1BuilderKeepsTheLegacySessionRule(t *testing.T) {
	v4 := "8f14e45f-ceea-467a-9575-6c2b2a1f8d3e"
	if got, err := DecisionIDForSession("acme", v4); err != nil || got != "dec:acme:"+v4 {
		t.Errorf("v4: %q, %v", got, err)
	}
	if _, err := DecisionIDForSession("acme", strings.Repeat("A", 22)); err != nil {
		t.Errorf("token: %v", err)
	}
	for _, bad := range [][2]string{{"acme", "short"}, {"ac.me", v4}} {
		if _, err := DecisionIDForSession(bad[0], bad[1]); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}
