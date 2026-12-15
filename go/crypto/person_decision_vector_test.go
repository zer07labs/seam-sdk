package crypto

// person-decision.v1: every row of conformance/person_decision_v1_vector.json (seam-runtime's frozen
// vector), and the sign helper.
//
// Each case rebuilds content and signed byte for byte, then reads the offline verdict in the spec's order:
// the signature first (bad_signature), then the offline window (lifetime). The admission default (a
// 15-minute maximum lifetime) is the runtime's alone; the sign helper refuses what it would. NO bless mode.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"math"
	"math/big"
	"strings"
	"testing"
)

type personDecisionFields struct {
	Tenant       string `json:"tenant"`
	Namespace    string `json:"namespace"`
	DecisionID   string `json:"decision_id"`
	CaseDigest   string `json:"case_digest"`
	Action       string `json:"action"`
	Issuer       string `json:"issuer"`
	Audience     string `json:"audience"`
	VoterAID     string `json:"voter_aid"`
	Participant  string `json:"participant"`
	IssuedAtMs   uint64 `json:"issued_at_ms"`
	ExpiresAtMs  uint64 `json:"expires_at_ms"`
	Reason       string `json:"reason"`
	AcceptedAtMs uint64 `json:"accepted_at_ms"`
}

type personDecisionCase struct {
	Name         string               `json:"name"`
	Fields       personDecisionFields `json:"fields"`
	ContentHex   string               `json:"content_hex"`
	SignedHex    string               `json:"signed_hex"`
	SignatureHex string               `json:"signature_hex"`
	Expect       struct {
		Offline          string `json:"offline"`
		AdmissionDefault string `json:"admission_default"`
	} `json:"expect"`
}

type personDecisionVector struct {
	Domain                        string               `json:"domain"`
	SkewMs                        uint64               `json:"skew_ms"`
	AdmissionMaxLifetimeMsDefault uint64               `json:"admission_max_lifetime_ms_default"`
	Cases                         []personDecisionCase `json:"cases"`
}

// rfc8032Seed is RFC 8032 §7.1 test 1: the vector's ed25519 voter key.
const rfc8032Seed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"

func loadPersonDecision(t *testing.T) (personDecisionVector, map[string]personDecisionCase) {
	t.Helper()
	var v personDecisionVector
	readConformance(t, "person_decision_v1_vector.json", &v)
	m := map[string]personDecisionCase{}
	for _, c := range v.Cases {
		m[c.Name] = c
	}
	return v, m
}

func (f personDecisionFields) built(t *testing.T) ([32]byte, []byte) {
	t.Helper()
	cd, err := ParseCaseDigest(f.CaseDigest)
	if err != nil {
		t.Fatal(err)
	}
	content, err := PersonDecisionContent(f.Tenant, f.Namespace, f.DecisionID, cd, f.Action)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := PersonDecisionSigned(f.Issuer, f.Audience, f.VoterAID, f.Participant, content[:], f.IssuedAtMs, f.ExpiresAtMs, f.Reason)
	if err != nil {
		t.Fatal(err)
	}
	return content, signed
}

func (f personDecisionFields) input() PersonDecisionInput {
	return PersonDecisionInput{
		Tenant: f.Tenant, Namespace: f.Namespace, DecisionID: f.DecisionID, CaseDigest: f.CaseDigest,
		Action: f.Action, Issuer: f.Issuer, Participant: f.Participant, Reason: f.Reason, Audience: f.Audience,
	}
}

func TestPersonDecisionTheVectorIsTheOneThisReaderKnows(t *testing.T) {
	v, m := loadPersonDecision(t)
	if v.Domain != PersonDecisionDomain || v.SkewMs != 60000 || v.AdmissionMaxLifetimeMsDefault != PersonDecisionMaxLifetimeMsDefault {
		t.Fatalf("%+v", v)
	}
	if len(v.Cases) != 32 || len(m) != 32 {
		t.Fatalf("%d cases", len(v.Cases))
	}
}

func TestPersonDecisionEveryCaseBuildsItsBytesAndReadsItsVerdict(t *testing.T) {
	v, _ := loadPersonDecision(t)
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			content, signed := c.Fields.built(t)
			if hex.EncodeToString(content[:]) != c.ContentHex {
				t.Fatalf("content %x, want %s", content, c.ContentHex)
			}
			if hex.EncodeToString(signed) != c.SignedHex {
				t.Fatalf("signed %x, want %s", signed, c.SignedHex)
			}
			got := "ok"
			f := c.Fields
			if !PersonDecisionSignatureOK(f.VoterAID, signed, unhex(t, c.SignatureHex)) {
				got = "bad_signature"
			} else if !PersonDecisionOfflineWindowHolds(f.IssuedAtMs, f.ExpiresAtMs, f.AcceptedAtMs) {
				got = "lifetime"
			}
			if got != c.Expect.Offline {
				t.Fatalf("offline %q, want %q", got, c.Expect.Offline)
			}
			// The same verdict through the voter check's kind branch, from a sealed entry.
			e := ExplanationEntry{
				Kind: PersonDecisionKind, Participant: f.Participant, Value: f.Action, Reason: f.Reason,
				VoterVerification: &VoterVerification{
					Method: VoterMethodPop, Principal: f.VoterAID, ContentDigest: content[:],
					IssuedAtMs: f.IssuedAtMs, ExpiresAtMs: f.ExpiresAtMs, Signature: unhex(t, c.SignatureHex),
					Tenant: f.Tenant, Namespace: f.Namespace, Issuer: f.Issuer, Audience: f.Audience,
					AcceptedAtMs: f.AcceptedAtMs,
				},
			}
			want := map[string]string{"ok": "", "bad_signature": VoterFailureBadSignature, "lifetime": VoterFailureMalformed}[c.Expect.Offline]
			// The record check reads the window before the signature (the runtime's VoterRecordFailure
			// order); a row failing both is the vector's bad_signature, the record's Malformed.
			if c.Expect.Offline == "bad_signature" && !PersonDecisionOfflineWindowHolds(f.IssuedAtMs, f.ExpiresAtMs, f.AcceptedAtMs) {
				want = VoterFailureMalformed
			}
			if got := VoterRecordFailure(e); got != want {
				t.Fatalf("record failure %q, want %q", got, want)
			}
		})
	}
}

func TestPersonDecisionCaseDigestReadsAsTextOrRawBytes(t *testing.T) {
	_, m := loadPersonDecision(t)
	c := m["ed25519"]
	f := c.Fields
	var raw [32]byte
	copy(raw[:], unhex(t, strings.TrimPrefix(f.CaseDigest, "sha256:")))
	content, err := PersonDecisionContent(f.Tenant, f.Namespace, f.DecisionID, raw, f.Action)
	if err != nil || hex.EncodeToString(content[:]) != c.ContentHex {
		t.Fatalf("content %x err %v", content, err)
	}
	for _, bad := range []string{"sha256:" + strings.Repeat("A", 64), "sha256:" + strings.Repeat("a", 63), strings.Repeat("a", 64), "sha256:" + strings.Repeat("g", 64)} {
		if _, err := ParseCaseDigest(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	in := f.input()
	in.CaseDigest, in.CaseDigestBytes = "", raw[:31]
	if _, err := SignPersonDecision(unhex(t, rfc8032Seed), in); err == nil {
		t.Fatal("accepted a 31-byte case digest")
	}
	in.CaseDigest, in.CaseDigestBytes = f.CaseDigest, raw[:]
	if _, err := SignPersonDecision(unhex(t, rfc8032Seed), in); err == nil {
		t.Fatal("accepted both case digest forms")
	}
}

func TestPersonDecisionOfflineWindowHasNoMaximum(t *testing.T) {
	const max = math.MaxUint64
	for _, r := range []struct {
		i, e, a uint64
		ok      bool
	}{
		{0, max, 5, true},
		{10, 9, 9, false},
		{60000, 70000, 0, true},
		{60001, 70000, 0, false},
		{0, 10, 11, false},
		{max, max, max, true},
		{max, max, max - 60000, true},
		{max, max, max - 60001, false},
	} {
		if got := PersonDecisionOfflineWindowHolds(r.i, r.e, r.a); got != r.ok {
			t.Fatalf("%d/%d/%d: %v", r.i, r.e, r.a, got)
		}
	}
}

func TestPersonDecisionAnAIDOfAnotherFormNeverVerifies(t *testing.T) {
	_, m := loadPersonDecision(t)
	c := m["ed25519"]
	_, signed := c.Fields.built(t)
	sig := unhex(t, c.SignatureHex)
	aid := c.Fields.VoterAID
	if !PersonDecisionSignatureOK(aid, signed, sig) {
		t.Fatal("the row does not verify")
	}
	bare := "aid:pubkey:" + strings.TrimPrefix(aid, "aid:pubkey:ed25519:")
	if !PersonDecisionSignatureOK(bare, signed, sig) {
		t.Fatal("the untagged form does not verify")
	}
	for _, other := range []string{"aid:pubkey:p256:" + aid[19:], "aid:key:x", aid + "=", "", aid[:len(aid)-1] + "p"} {
		if PersonDecisionSignatureOK(other, signed, sig) {
			t.Fatalf("verified under %q", other)
		}
	}
}

// ── the sign helper ──────────────────────────────────────────────────────────────────────────────────

func TestSignPersonDecisionReproducesTheEd25519Row(t *testing.T) {
	_, m := loadPersonDecision(t)
	c := m["ed25519"]
	f := c.Fields
	in := f.input()
	in.IssuedAtMs, in.ExpiresAtMs = f.IssuedAtMs, f.ExpiresAtMs
	p, err := SignPersonDecision(unhex(t, rfc8032Seed), in)
	if err != nil {
		t.Fatal(err)
	}
	if p.VoterAID != f.VoterAID || hex.EncodeToString(p.ContentDigest[:]) != c.ContentHex {
		t.Fatalf("aid %s content %x", p.VoterAID, p.ContentDigest)
	}
	if hex.EncodeToString(p.Signature) != c.SignatureHex { // Ed25519 is deterministic
		t.Fatalf("signature %x, want %s", p.Signature, c.SignatureHex)
	}
	if p.IssuedAtMs != f.IssuedAtMs || p.ExpiresAtMs != f.ExpiresAtMs || p.Participant != f.Participant || p.Reason != f.Reason {
		t.Fatalf("%+v", p)
	}
	// Raw case-digest bytes sign the same decision.
	in.CaseDigest, in.CaseDigestBytes = "", unhex(t, strings.TrimPrefix(f.CaseDigest, "sha256:"))
	again, err := SignPersonDecision(unhex(t, rfc8032Seed), in)
	if err != nil || hex.EncodeToString(again.Signature) != c.SignatureHex {
		t.Fatalf("raw case digest: %x err %v", again.Signature, err)
	}
}

func TestSignPersonDecisionP256RoundTripsLowS(t *testing.T) {
	_, m := loadPersonDecision(t)
	f := m["p256"].Fields
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	halfN := new(big.Int).Rsh(elliptic.P256().Params().N, 1)
	in := f.input()
	in.IssuedAtMs, in.ExpiresAtMs = 1000, 2000
	for i := 0; i < 16; i++ { // ECDSA is randomised: low-S must hold on every draw
		p, err := SignPersonDecisionP256(key, in)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(p.VoterAID, "aid:pubkey:p256:") || len(p.Signature) != 64 {
			t.Fatalf("%+v", p)
		}
		if new(big.Int).SetBytes(p.Signature[32:]).Cmp(halfN) > 0 {
			t.Fatal("high S")
		}
		signed, err := PersonDecisionSigned(f.Issuer, f.Audience, p.VoterAID, f.Participant, p.ContentDigest[:], 1000, 2000, f.Reason)
		if err != nil || !PersonDecisionSignatureOK(p.VoterAID, signed, p.Signature) {
			t.Fatalf("does not verify: %v", err)
		}
		// Its high-S twin is refused.
		s := new(big.Int).SetBytes(p.Signature[32:])
		twin := append([]byte(nil), p.Signature...)
		new(big.Int).Sub(elliptic.P256().Params().N, s).FillBytes(twin[32:])
		if PersonDecisionSignatureOK(p.VoterAID, signed, twin) {
			t.Fatal("verified the high-S twin")
		}
	}
	other, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SignPersonDecisionP256(other, in); err == nil {
		t.Fatal("signed with a P-384 key")
	}
	if _, err := SignPersonDecisionP256(nil, in); err == nil {
		t.Fatal("signed with no key")
	}
}

func TestSignPersonDecisionDefaultWindowIsFiveMinutesFromNow(t *testing.T) {
	_, m := loadPersonDecision(t)
	seed := unhex(t, rfc8032Seed)
	p, err := SignPersonDecision(seed, m["ed25519"].Fields.input())
	if err != nil || p.ExpiresAtMs-p.IssuedAtMs != PersonDecisionDefaultLifetimeMs || p.IssuedAtMs == 0 {
		t.Fatalf("%+v err %v", p, err)
	}
	in := m["ed25519"].Fields.input()
	in.IssuedAtMs = 5
	p, err = SignPersonDecision(seed, in)
	if err != nil || p.IssuedAtMs != 5 || p.ExpiresAtMs != 5+300000 {
		t.Fatalf("%+v err %v", p, err)
	}
	in.IssuedAtMs, in.ExpiresAtMs = 5, 5+PersonDecisionMaxLifetimeMsDefault
	if _, err := SignPersonDecision(seed, in); err != nil {
		t.Fatalf("a 15-minute window: %v", err)
	}
}

func TestSignPersonDecisionRefusesAWindowAdmissionWould(t *testing.T) {
	_, m := loadPersonDecision(t)
	seed := unhex(t, rfc8032Seed)
	for name, w := range map[string][2]uint64{
		"issued_after_expiry": {10, 9},
		"over_15_minutes":     {1, 1 + PersonDecisionMaxLifetimeMsDefault + 1},
		"default_overflows":   {math.MaxUint64, 0},
	} {
		in := m["ed25519"].Fields.input()
		in.IssuedAtMs, in.ExpiresAtMs = w[0], w[1]
		if _, err := SignPersonDecision(seed, in); err == nil {
			t.Fatalf("%s: signed", name)
		}
	}
}

func TestSignPersonDecisionRefusesANonCanonicalDecisionIDAndABadSeed(t *testing.T) {
	_, m := loadPersonDecision(t)
	seed := unhex(t, rfc8032Seed)
	f := m["ed25519"].Fields
	for _, bad := range []string{"dec:acme:s1", strings.ToUpper(f.DecisionID), "x", ""} {
		in := f.input()
		in.DecisionID = bad
		if _, err := SignPersonDecision(seed, in); err == nil {
			t.Fatalf("signed for %q", bad)
		}
	}
	if _, err := SignPersonDecision(seed[:31], f.input()); err == nil {
		t.Fatal("signed with a 31-byte seed")
	}
}

func TestPersonDecisionProofToREST(t *testing.T) {
	_, m := loadPersonDecision(t)
	f := m["ed25519"].Fields
	in := f.input()
	in.IssuedAtMs, in.ExpiresAtMs = 1, 2
	p, err := SignPersonDecision(unhex(t, rfc8032Seed), in)
	if err != nil {
		t.Fatal(err)
	}
	pop := p.Pop()
	if pop.VoterAID != p.VoterAID || pop.IssuedAtMs != 1 || pop.ExpiresAtMs != 2 || string(pop.Signature) != string(p.Signature) {
		t.Fatalf("%+v", pop)
	}
	rest, err := p.ToREST()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(rest)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	proof := got["proof"].(map[string]any)["pop"].(map[string]any)
	if got["participant"] != f.Participant || got["reason"] != f.Reason || proof["voter_aid"] != p.VoterAID ||
		proof["signature"] != b64urlNoPad(p.Signature) || proof["issued_at_ms"] != float64(1) || len(got) != 3 {
		t.Fatalf("%s", raw)
	}
}
