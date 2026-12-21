package crypto

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// vectors mirrors the fields of conformance/vectors.json this shim is pinned to.
type vectors struct {
	Admission struct {
		Inputs struct {
			AgentSeedHex string `json:"agent_seed_hex"`
			ReceiverAID  string `json:"receiver_aid"`
			PopNonce     string `json:"pop_nonce"`
			NowMs        int64  `json:"now_ms"`
		} `json:"inputs"`
		Derived struct {
			SenderAID string `json:"sender_aid"`
		} `json:"derived"`
		Presentation Presentation `json:"presentation"`
	} `json:"admission"`
	TCT struct {
		Inputs struct {
			IssuerSeedHex string     `json:"issuer_seed_hex"`
			Commitment    Commitment `json:"commitment"`
		} `json:"inputs"`
		ExplanationDigestHex string `json:"explanation_digest_hex"`
		CommitmentDigestHex  string `json:"commitment_digest_hex"`
		IssuerAID            string `json:"issuer_aid"`
		SignedArtifactJWS    string `json:"signed_artifact_jws"`
	} `json:"tct"`
	DerivedUUID map[string]json.RawMessage `json:"derived_uuid"`
}

type derivedUUIDCase struct {
	Tag      string `json:"tag"`
	InputHex string `json:"input_hex"`
	UUID     string `json:"uuid"`
}

func derivedCase(t *testing.T, v vectors, name string) derivedUUIDCase {
	t.Helper()
	raw, ok := v.DerivedUUID[name]
	if !ok {
		t.Fatalf("vectors.json derived_uuid block has no %q", name)
	}
	var c derivedUUIDCase
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// The AITP known answer, the PoP message_id, and the TCT jti all come from ONE primitive.
func TestDerivedUUIDVectors(t *testing.T) {
	v := load(t)
	want := map[string]string{
		"kat_derived_uuid_001": "27b131ae-bcc6-4466-ab32-1d0f896453b1",
		"pop_message_id":       "786ec92e-a43a-40b5-98d8-848ff365ea78",
		"tct_jti":              "c7321ce4-62f1-4e38-ac23-212dc9e0055b",
	}
	for name, literal := range want {
		t.Run(name, func(t *testing.T) {
			c := derivedCase(t, v, name)
			if c.UUID != literal {
				t.Fatalf("vector drifted from the pinned literal: %s", c.UUID)
			}
			in, err := hex.DecodeString(c.InputHex)
			if err != nil {
				t.Fatal(err)
			}
			if got := DerivedUUID(c.Tag, in); got != c.UUID {
				t.Fatalf("DerivedUUID(%q): got %s want %s", c.Tag, got, c.UUID)
			}
		})
	}
}

func TestPopMessageIDMatchesRuntimeVectors(t *testing.T) {
	v := load(t)
	c := derivedCase(t, v, "pop_message_id")
	if c.Tag != PopMessageIDTag {
		t.Fatalf("tag drifted: %q", c.Tag)
	}
	in, _ := hex.DecodeString(c.InputHex)
	if string(in) != v.Admission.Inputs.PopNonce {
		t.Fatal("the pop_message_id input must be the admission nonce's ASCII text")
	}
	if got := PopMessageID(v.Admission.Inputs.PopNonce); got != c.UUID || got != v.Admission.Presentation.MessageID {
		t.Fatalf("PopMessageID: got %s want %s / %s", got, c.UUID, v.Admission.Presentation.MessageID)
	}
}

// The presentation carries exactly five fields (the runtime decodes it with deny_unknown_fields).
func TestPresentationHasExactlyFiveFields(t *testing.T) {
	v := load(t)
	seed, _ := hex.DecodeString(v.Admission.Inputs.AgentSeedHex)
	p, err := BuildPresentation(seed, v.Admission.Inputs.ReceiverAID, v.Admission.Inputs.PopNonce, v.Admission.Inputs.NowMs)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(p)
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	keys := []string{}
	for k := range m {
		keys = append(keys, k)
	}
	if len(m) != 5 {
		t.Fatalf("presentation has %d fields: %v", len(m), keys)
	}
	for _, k := range []string{"sender_aid", "descriptor", "message_id", "timestamp", "pop_nonce"} {
		if _, ok := m[k]; !ok {
			t.Fatalf("presentation lacks %q: %v", k, keys)
		}
	}
}

func load(t *testing.T) vectors {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "conformance", "vectors.json"))
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	return v
}

func TestPinnedKeyPresentationIsByteExact(t *testing.T) {
	v := load(t)
	seed, err := hex.DecodeString(v.Admission.Inputs.AgentSeedHex)
	if err != nil {
		t.Fatal(err)
	}
	got, err := BuildPresentation(seed, v.Admission.Inputs.ReceiverAID, v.Admission.Inputs.PopNonce, v.Admission.Inputs.NowMs)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, v.Admission.Presentation) {
		t.Fatalf("presentation mismatch:\n got=%+v\nwant=%+v", got, v.Admission.Presentation)
	}
}

func TestAIDDerivationMatches(t *testing.T) {
	v := load(t)
	seed, _ := hex.DecodeString(v.Admission.Inputs.AgentSeedHex)
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	if got := AIDFromPubkey(pub); got != v.Admission.Derived.SenderAID {
		t.Fatalf("aid mismatch: got %q want %q", got, v.Admission.Derived.SenderAID)
	}
}

func TestTCTVerifyValidAndTampered(t *testing.T) {
	v := load(t)
	c := v.TCT.Inputs.Commitment
	if !VerifyTCT(v.TCT.IssuerAID, v.TCT.SignedArtifactJWS, c, 1_700_000_001) {
		t.Fatal("valid TCT must verify")
	}
	tampered := c
	tampered.Action = "ALLOW"
	if VerifyTCT(v.TCT.IssuerAID, v.TCT.SignedArtifactJWS, tampered, 1_700_000_001) {
		t.Fatal("a tampered commitment must not verify")
	}
}

// The sealed voter records are checked under v5 too: a genuine token over a vote whose record names another
// issuer, or that carries no record, is refused. The control is the same token without the entries.
func TestVerifyTCTChecksTheVoterRecordsUnderV5(t *testing.T) {
	v, i := tctVote(t)
	c := v.TCT.Inputs.Commitment
	unsigned := c
	unsigned.Explanation = cloneEntries(c.Explanation)
	unsigned.Explanation[i].VoterVerification = nil
	for name, c := range map[string]Commitment{"WrongIssuer": c, "Missing": unsigned} {
		iss, jws := signTCT(t, v.TCT.Inputs.IssuerSeedHex, c, 4853600000)
		if got := CommitmentVotersFailure(c.Explanation, iss, nil, VoterCheckOptions{}); got != name {
			t.Errorf("%s: got %q", name, got)
		}
		if !VerifyTCT(iss, jws, publishedOnly(t, c), testIat+1) {
			t.Errorf("%s: control: the token without the entries must verify", name)
		}
		if VerifyTCT(iss, jws, c, testIat+1) {
			t.Errorf("%s: must be refused", name)
		}
	}
}

// The vector pins both digests explicitly, not only through the signed grant.
func TestTCTVectorDigests(t *testing.T) {
	v := load(t)
	c := v.TCT.Inputs.Commitment
	ed, err := ExplanationDigest(c.Explanation)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(ed[:]); got != v.TCT.ExplanationDigestHex {
		t.Fatalf("explanation digest: got %s want %s", got, v.TCT.ExplanationDigestHex)
	}
	got, err := seamCommitmentDigest(c)
	if err != nil {
		t.Fatal(err)
	}
	if got != v.TCT.CommitmentDigestHex {
		t.Fatalf("commitment digest: got %s want %s", got, v.TCT.CommitmentDigestHex)
	}
	// Holding only the published digest (no entries) verifies the same grant.
	pub := c
	pub.Explanation = nil
	pub.ExplanationDigest = ed[:]
	if !VerifyTCT(v.TCT.IssuerAID, v.TCT.SignedArtifactJWS, pub, 1_700_000_001) {
		t.Fatal("the published explanation_digest alone must verify")
	}
}

func cloneEntries(in []ExplanationEntry) []ExplanationEntry {
	return append([]ExplanationEntry(nil), in...)
}

func TestTCTVerifyFailsClosed(t *testing.T) {
	v := load(t)
	c := v.TCT.Inputs.Commitment
	jws := v.TCT.SignedArtifactJWS
	iss := v.TCT.IssuerAID

	cases := []struct {
		name   string
		issuer string
		token  string
		now    int64
	}{
		{"expired", iss, jws, 9_999_999_999},
		{"not-3-parts", iss, "not.a", 1_700_000_001},
		{"wrong-issuer-key", "aid:pubkey:ed25519:" + repeat("A", 43), jws, 1_700_000_001},
		{"unsupported-aid", "did:web:example.com", jws, 1_700_000_001},
		{"tampered-signature", iss, jws[:len(jws)-4] + "AAAA", 1_700_000_001},
	}
	for _, tc := range cases {
		if VerifyTCT(tc.issuer, tc.token, c, tc.now) {
			t.Fatalf("%s must fail closed", tc.name)
		}
	}
}

// signTCT builds a minimally-valid TCT JWS over the given commitment with the given exp claim, in the
// S-4 shape: signed by the seal key of the issuer seed (sealSeedFor), carrying its issuer-signed
// certificate — a local fixture generator for boundary cases the published vector cannot pin.
func signTCT(t *testing.T, seedHex string, c Commitment, exp int64) (issuerAID, jws string) {
	t.Helper()
	issuerAID = issuerFromSeed(t, seedHex)
	payload := attestationPayload(t, seedHex, c)
	payload["exp"] = exp
	raw, _ := json.Marshal(payload)
	return issuerAID, signRawTCT(t, seedHex, raw)
}

func issuerFromSeed(t *testing.T, seedHex string) string {
	t.Helper()
	return AIDFromPubkey(ed25519.NewKeyFromSeed(seedBytes(t, seedHex)).Public().(ed25519.PublicKey))
}

// publishedOnly is c with its published explanation digest and without the entries. The digest it signs is the
// same one. The vectors' voter records name another issuer (or are absent), and VerifyTCT checks them whenever
// the entries are given, so a test about the token itself uses this form.
func publishedOnly(t *testing.T, c Commitment) Commitment {
	t.Helper()
	d, err := ExplanationDigest(c.Explanation)
	if err != nil {
		t.Fatal(err)
	}
	c.Explanation, c.ExplanationDigest = nil, d[:]
	return c
}

func seedBytes(t *testing.T, seedHex string) []byte {
	t.Helper()
	seed, err := hex.DecodeString(seedHex)
	if err != nil {
		t.Fatal(err)
	}
	return seed
}

// vectorNowS is after every vector's `iat`: a token from the future is refused.
const vectorNowS = int64(1_800_000_000)

// Test seal-key defaults: the UTC hour containing testIat, the way the runtime's SeededSealKeys certifies.
const (
	testIat         = int64(1_700_000_000)
	testNotBeforeMs = uint64(1_699_999_200_000)
	testNotAfterMs  = uint64(1_700_002_800_000)
)

// sealKeyFor is the deterministic test seal key of an issuer seed: the runtime's SeededSealKeys
// derivation, seed = sha256("seam.seal-key.fixed.v1" ‖ issuer_seed).
func sealKeyFor(t *testing.T, seedHex string) ed25519.PrivateKey {
	t.Helper()
	sum := sha256.Sum256(append([]byte("seam.seal-key.fixed.v1"), seedBytes(t, seedHex)...))
	return ed25519.NewKeyFromSeed(sum[:])
}

// certMember is the ext member certifying sealPub for [nb, na] under issuerAID, signed by issuerSeedHex.
func certMember(t *testing.T, issuerSeedHex string, sealPub []byte, nb, na uint64, issuerAID string) map[string]any {
	t.Helper()
	var pk [32]byte
	copy(pk[:], sealPub)
	cert := SealKeyCertPreimage(pk, nb, na, issuerAID)
	d := sha256.Sum256(cert)
	sig := ed25519.Sign(ed25519.NewKeyFromSeed(seedBytes(t, issuerSeedHex)), d[:])
	return map[string]any{"cert": b64urlNoPad(cert), "sig": b64urlNoPad(sig)}
}

// attestationPayload is the self-attestation TCT payload the runtime seals a commitment as (S-4: by the
// seal key of seedHex, certified by seedHex's issuer for the hour around testIat).
func attestationPayload(t *testing.T, seedHex string, c Commitment) map[string]any {
	t.Helper()
	digest, err := seamCommitmentDigest(c)
	if err != nil {
		t.Fatal(err)
	}
	sealPub := sealKeyFor(t, seedHex).Public().(ed25519.PublicKey)
	sealAID := "aid:pubkey:" + b64urlNoPad(sealPub)
	return map[string]any{
		"ver": "aitp/0.3",
		"iss": sealAID, "sub": sealAID, "aud": sealAID,
		"cnf":    map[string]any{"jkt": jwkThumbprint(sealPub)},
		"iat":    testIat,
		"exp":    4853600000,
		"grants": []string{AttestationGrant},
		"ext": map[string]any{
			CommitmentExtNamespace: map[string]any{
				"type": CommitmentStatement, "commitment_digest": digest,
			},
			SealKeyCertExtKey: certMember(t, seedHex, sealPub, testNotBeforeMs, testNotAfterMs, issuerFromSeed(t, seedHex)),
		},
	}
}

// signRawTCT signs exactly the given payload bytes with the seal key of seedHex, so a test can
// hand-write JSON (e.g. a repeated key).
func signRawTCT(t *testing.T, seedHex string, payload []byte) string {
	t.Helper()
	return signRawWith(sealKeyFor(t, seedHex), payload)
}

func signRawWith(priv ed25519.PrivateKey, payload []byte) string {
	header, _ := json.Marshal(map[string]any{"alg": "EdDSA", "typ": "aitp-tct+jwt"})
	signing := b64urlNoPad(header) + "." + b64urlNoPad(payload)
	return signing + "." + b64urlNoPad(ed25519.Sign(priv, []byte(signing)))
}

// TestTCTExpBoundary: exp is an integer literal, and the token is good until 30 s after it. A fraction or an
// exponent refuses however far away it is.
func TestTCTExpBoundary(t *testing.T) {
	v := load(t)
	c := publishedOnly(t, v.TCT.Inputs.Commitment)
	const n = testIat + 100
	iss, jws := signTCT(t, v.TCT.Inputs.IssuerSeedHex, c, n)
	if !VerifyTCT(iss, jws, c, n+30) {
		t.Fatal("30 s after exp is inside the clock skew")
	}
	if VerifyTCT(iss, jws, c, n+31) {
		t.Fatal("31 s after exp is expired")
	}
	for literal, want := range map[string]bool{"4853600000": true, "4853600000.0": false, "4853600000.5": false, "4.8536e9": false} {
		payload := attestationPayload(t, v.TCT.Inputs.IssuerSeedHex, c)
		payload["exp"] = json.RawMessage(literal)
		raw, _ := json.Marshal(payload)
		if got := VerifyTCT(iss, signRawTCT(t, v.TCT.Inputs.IssuerSeedHex, raw), c, n); got != want {
			t.Errorf("exp %s: got %v, want %v", literal, got, want)
		}
	}
}

func repeat(s string, n int) string {
	out := make([]byte, 0, len(s)*n)
	for i := 0; i < n; i++ {
		out = append(out, s...)
	}
	return string(out)
}

// ── Commitment-digest framing coverage (W5.4 / G4) ────────────────────────────────────────────────
//
// `seamCommitmentDigest` is implemented byte-for-byte in ALL FIVE SDK languages and is the framing
// with the widest fan-out in this repo — but it has no vector section of its own in
// `conformance/vectors.json`, and it cannot get one here: `seam-runtime`'s `sdk-digest-parity` job
// byte-diffs that whole file against its own emitter, so a block added on this side turns the
// runtime's CI red. A vector for it has to originate there.
//
// What IS available is stronger than it looks. `VerifyTCT` recomputes the digest and compares it to
// the `seam-commitment-digest:` grant inside the runtime-signed JWS, so the vector already carries a
// runtime-produced expected value for one commitment. The gap was never coverage of the digest — it
// was coverage of the FIELD TUPLE: the only pre-existing test tampered `Action`, so exactly one of
// the framing inputs was proven bound. The other five commitment fields and the length-prefix
// property were unproven in every language.
//
// These two tests close that using only the committed vector.

// Every field the commitment digest binds must actually be bound. A field dropped from the preimage
// — or reordered — lets an artifact verify under another's signature, which is the whole reason the
// digest exists (it attests WHO committed and HOW they authed, not just the decision).
func TestCommitmentDigestBindsEveryField(t *testing.T) {
	v := load(t)
	base := v.TCT.Inputs.Commitment
	const now = 1_700_000_001

	if !VerifyTCT(v.TCT.IssuerAID, v.TCT.SignedArtifactJWS, base, now) {
		t.Fatal("the unmodified vector commitment must verify — nothing below means anything otherwise")
	}

	for _, tc := range []struct {
		field  string
		mutate func(*Commitment)
	}{
		{"id", func(c *Commitment) { c.ID += "-x" }},
		{"action", func(c *Commitment) { c.Action = "ALLOW" }},
		{"authority", func(c *Commitment) { c.Authority += "-x" }},
		// The vector's commitment omits `supersedes`, so absent is the branch already exercised.
		// This pins the PRESENT branch, which nothing covered: absent and present must differ, or
		// a supersession could be stripped from a sealed record undetected.
		{"supersedes (absent -> present)", func(c *Commitment) { s := "k-previous"; c.Supersedes = &s }},
		{"supersedes (absent -> present empty)", func(c *Commitment) { s := ""; c.Supersedes = &s }},
		{"auth_method", func(c *Commitment) { c.AuthMethod += "-x" }},
		{"trust_basis", func(c *Commitment) { c.TrustBasis += "-x" }},
		{"committer", func(c *Commitment) { c.Committer += "-x" }},
		{"explanation reason", func(c *Commitment) {
			c.Explanation = cloneEntries(c.Explanation)
			c.Explanation[0].Reason += "-x"
		}},
		{"explanation order", func(c *Commitment) {
			c.Explanation = cloneEntries(c.Explanation)
			c.Explanation[0], c.Explanation[1] = c.Explanation[1], c.Explanation[0]
		}},
		{"explanation dropped (entries -> empty)", func(c *Commitment) { c.Explanation = []ExplanationEntry{} }},
	} {
		t.Run(tc.field, func(t *testing.T) {
			mutated := base
			tc.mutate(&mutated)
			if VerifyTCT(v.TCT.IssuerAID, v.TCT.SignedArtifactJWS, mutated, now) {
				t.Fatalf("changing %s did not change the commitment digest — that field is not bound", tc.field)
			}
		})
	}
}

// The length prefixes are load-bearing, and this is the test that notices if someone "simplifies"
// them away. Both `seam-store` and `seam-trust-aitp` record the reason in their own source: without
// an 8-byte big-endian length before each field, ("a\0b","c") and ("a","b\0c") produce identical
// preimages — letting one Commitment verify under another's TCT. The fields are arbitrary text that
// may itself contain NUL (UTF-8 permits U+0000, and it survives the JSON/prost decision path), so
// this is reachable, not theoretical.
//
// A separator-joined implementation passes every other test in this file and fails this one.
func TestCommitmentDigestIsInjectiveAcrossFieldBoundaries(t *testing.T) {
	v := load(t)
	base := v.TCT.Inputs.Commitment
	const now = 1_700_000_001

	// Shift the boundary between `id` and `action` by folding a NUL into `id`. Under a NUL-joined
	// framing this collides with the real commitment; under length-prefixing it cannot.
	shifted := base
	shifted.ID = base.ID + "\x00" + base.Action
	shifted.Action = ""

	if VerifyTCT(v.TCT.IssuerAID, v.TCT.SignedArtifactJWS, shifted, now) {
		t.Fatal("a boundary-shifted commitment verified — the framing is separator-joined, not " +
			"length-prefixed, and one artifact can now verify under another's signature")
	}
}
