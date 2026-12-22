package crypto

// Audit 188's findings, pinned against this reader: a Gate digest given without its body (F1), a v8 field given
// on an older token (F2), the last 808 ms of i64 as a seal time (F4), the exact protected header of a v8 token
// (F5), and the bounds of a part proof (F8 points 1 and 2).

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"math"
	"strings"
	"testing"
)

// v8CommitmentOf is the commitment a v8 public case's proof carries.
func v8CommitmentOf(t *testing.T, name string) Commitment {
	t.Helper()
	p, err := parseCommitmentProof("", v8CaseNamed(t, name).proof(t))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return p.commitment
}

// signV8With is signV8Over with the seal options open too.
func signV8With(t *testing.T, digest string, opts func(o *sealOpts), edit func(p map[string]any)) (issuerAID, jws string) {
	t.Helper()
	return sealToken(t, Commitment{ID: "c"}, func(o *sealOpts) {
		if opts != nil {
			opts(o)
		}
		o.payload = func(p map[string]any) {
			p["ext"].(map[string]any)[CommitmentExtNamespace] = map[string]any{
				"type": CommitmentStatement, "commitment_digest": digest, "commitment_digest_domain": CommitmentDigestDomainV8,
			}
			if edit != nil {
				edit(p)
			}
		}
	})
}

// withHeader is jws signed again by the test seal key under exactly the given protected header bytes.
func withHeader(t *testing.T, jws, header string) string {
	t.Helper()
	parts := strings.Split(jws, ".")
	signing := b64urlNoPad([]byte(header)) + "." + parts[1]
	return signing + "." + b64urlNoPad(ed25519.Sign(sealKeyFor(t, sealTestSeed), []byte(signing)))
}

// F1. A v8 commitment that gives the Gate digest (CertificateDigest, gate_digest_v2) without the Gate body is
// refused: the body is the only source of slot 10, so a digest alone would skip every Gate rule.
func TestAudit188GateDigestWithoutItsBodyIsRefused(t *testing.T) {
	now := testIat + 1
	for _, name := range []string{"raw_for_a_record_reader", "gate_and_document"} {
		gated := v8CommitmentOf(t, name)
		if gated.GateV2 == nil {
			t.Fatalf("%s no longer carries a Gate body", name)
		}
		digest, err := expectedCommitmentDigestFor(CommitmentV8, gated, true)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		issuerAID, jws := signV8Over(t, digest, nil)
		body, err := DecodeGateSealBody(gated.GateV2)
		if err != nil {
			t.Fatal(err)
		}
		gateDigest := body.Digest()
		stripped := gated
		stripped.GateV2, stripped.CertificateDigest = nil, gateDigest[:]
		_, err = expectedCommitmentDigestFor(CommitmentV8, stripped, true)
		assertRule(t, err, "gate_digest_without_body", name)
		if VerifyTCT(issuerAID, jws, stripped, now) {
			t.Errorf("%s: a Gate digest without its body verified", name)
		}
	}
	// An empty digest beside no body is a field given and not read: refused too, never ignored.
	plain := v8CommitmentOf(t, "hashes_only")
	if plain.GateV2 != nil {
		t.Fatal("hashes_only now carries a Gate body")
	}
	for what, d := range map[string][]byte{"empty": {}, "32 bytes": make([]byte, 32)} {
		c := plain
		c.CertificateDigest = d
		_, err := expectedCommitmentDigest(CommitmentV8, c)
		assertRule(t, err, "gate_digest_without_body", what)
	}
	// The SDK's own proof reader never sets it.
	for _, name := range []string{"raw_for_a_record_reader", "gate_and_document", "hashes_only"} {
		if v8CommitmentOf(t, name).CertificateDigest != nil {
			t.Errorf("%s: the proof reader set CertificateDigest", name)
		}
	}
}

// F2. A v8 field (items_hash, critical_types, requester_hash) given on a v5, v6 or v7 token is refused, whatever
// its value: those versions sign none of them, so it would be read as checked and never be.
func TestAudit188V8FieldsOnAnOlderTokenAreRefused(t *testing.T) {
	hash := bytes.Repeat([]byte{0x11}, 32)
	edits := map[string]func(c *Commitment){
		"items_hash":            func(c *Commitment) { c.Items = &CommitmentItems{Digest: hash} },
		"critical_types 0xFFFF": func(c *Commitment) { c.Items = &CommitmentItems{Digest: hash, CriticalTypes: []uint32{0xFFFF}} },
		"critical_types 0x8001": func(c *Commitment) { c.Items = &CommitmentItems{Digest: hash, CriticalTypes: []uint32{ItemTypeHeld}} },
		"requester_hash":        func(c *Commitment) { c.Requester = &CommitmentRequester{Digest: hash} },
		"empty items":           func(c *Commitment) { c.Items = &CommitmentItems{} },
		"empty requester":       func(c *Commitment) { c.Requester = &CommitmentRequester{} },
		"items and the requester": func(c *Commitment) {
			c.Items, c.Requester = &CommitmentItems{Digest: hash}, &CommitmentRequester{Digest: hash}
		},
	}
	v5 := publishedOnly(t, load(t).TCT.Inputs.Commitment)
	v7 := gatedV7Case(t).served(t)
	for _, version := range []CommitmentVersion{CommitmentV5, CommitmentV6, CommitmentV7} {
		base := v5
		if version == CommitmentV7 {
			base = v7
		}
		if _, err := expectedCommitmentDigest(version, base); err != nil {
			t.Fatalf("%s control: %v", version, err)
		}
		for what, edit := range edits {
			c := base
			edit(&c)
			_, err := expectedCommitmentDigest(version, c)
			assertRule(t, err, "public_field_needs_v8", version.String()+" "+what)
		}
	}
	// Through VerifyTCT: a v7 token that verifies with its commitment, then the same with each v8 field.
	v := loadFullProofs(t)
	jws, c, id := sharedCase(t, v, "selection_object")
	now := int64(v.SealMs / 1000)
	if version, _, err := selectFromExt(mustEnvelope(t, v.IssuerAID, jws, now).ext); err != nil || version != CommitmentV7 {
		t.Fatalf("selection_object is not a v7 token: %v %v", version, err)
	}
	if !VerifyTCT(v.IssuerAID, jws, c, now) || !VerifyTCTSealedAt(v.IssuerAID, jws, c, now, id, v.SealMs) {
		t.Fatal("the v7 control must verify")
	}
	for what, edit := range edits {
		cc := c
		edit(&cc)
		if VerifyTCT(v.IssuerAID, jws, cc, now) || VerifyTCTSealedAt(v.IssuerAID, jws, cc, now, id, v.SealMs) {
			t.Errorf("v7 token with %s verified", what)
		}
	}
}

func mustEnvelope(t *testing.T, issuerAID, jws string, now int64) tctEnvelope {
	t.Helper()
	env, err := readTCTEnvelope(issuerAID, jws, now)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// F4. The last 808 ms of i64 are a seal time: iat = MaxInt64/1000 and the jti of MaxInt64 bind to MaxInt64.
func TestAudit188TheLastSecondOfI64IsASealTime(t *testing.T) {
	const decision = "dec:acme:flow_1:l:019b0c4e-8f00-7abc-8def-0123456789ab"
	const sealMs = int64(math.MaxInt64)
	const iat = int64(9_223_372_036_854_775)
	if iat != math.MaxInt64/1000 {
		t.Fatal("iat is not MaxInt64/1000")
	}
	jti, ok := TCTJTI(decision, sealMs)
	if !ok {
		t.Fatal("no jti for MaxInt64")
	}
	raw, _ := json.Marshal(jti)
	if got, ok := sealTimeOf(decision, tctEnvelope{iat: iat, jti: raw}); !ok || got != sealMs {
		t.Fatalf("sealTimeOf: %d %v, want %d", got, ok, sealMs)
	}

	whole := v8CommitmentOf(t, "raw_for_a_record_reader")
	digest, err := expectedCommitmentDigest(CommitmentV8, whole)
	if err != nil {
		t.Fatal(err)
	}
	issuerAID, token := signV8With(t, digest, func(o *sealOpts) {
		o.iat = iat
		o.nb = uint64(iat) * 1000
		o.na = math.MaxInt64
	}, func(p map[string]any) {
		p["jti"] = jti
		p["exp"] = iat + 600
	})
	if !VerifyTCTSealedAt(issuerAID, token, whole, iat, decision, uint64(sealMs)) {
		t.Error("VerifyTCTSealedAt refused a seal at MaxInt64")
	}
	raw = servedWith(t, v8CaseNamed(t, "raw_for_a_record_reader").proof(t), token)
	d := decision
	if _, err := VerifyCommitmentProof(issuerAID, raw, CommitmentProofOptions{NowS: at(iat), DecisionID: &d}); err != nil {
		t.Errorf("VerifyCommitmentProof refused a seal at MaxInt64: %v", err)
	}
}

// F5. A v8 statement is read only under the exact protected header {"alg":"EdDSA","typ":"aitp-tct+jwt"}:
// reordered members, or a member more, refuse as tct_header. An older token reads its header as before.
func TestAudit188V8TokenHeaderIsExact(t *testing.T) {
	const exact = `{"alg":"EdDSA","typ":"aitp-tct+jwt"}`
	others := map[string]string{
		"reordered": `{"typ":"aitp-tct+jwt","alg":"EdDSA"}`,
		"crit":      `{"alg":"EdDSA","typ":"aitp-tct+jwt","crit":["x"]}`,
		"spaced":    `{"alg": "EdDSA","typ":"aitp-tct+jwt"}`,
	}
	now := testIat + 1
	whole := v8CommitmentOf(t, "raw_for_a_record_reader")
	digest, err := expectedCommitmentDigest(CommitmentV8, whole)
	if err != nil {
		t.Fatal(err)
	}
	issuerAID, jws := signV8Over(t, digest, nil)
	served := v8CaseNamed(t, "raw_for_a_record_reader").proof(t)
	if !VerifyTCT(issuerAID, withHeader(t, jws, exact), whole, now) {
		t.Fatal("the exact header must verify")
	}
	if _, err := VerifyCommitmentProof(issuerAID, servedWith(t, served, withHeader(t, jws, exact)), CommitmentProofOptions{NowS: at(now)}); err != nil {
		t.Fatalf("the exact header must verify: %v", err)
	}
	for what, header := range others {
		token := withHeader(t, jws, header)
		if VerifyTCT(issuerAID, token, whole, now) {
			t.Errorf("v8 %s header: VerifyTCT true", what)
		}
		_, err := VerifyCommitmentProof(issuerAID, servedWith(t, served, token), CommitmentProofOptions{NowS: at(now)})
		assertProofRule(t, err, "tct_header", "v8 "+what)
	}

	// The same headers on a v5 token: read as JSON, as before.
	c := publishedOnly(t, load(t).TCT.Inputs.Commitment)
	pinned, old := sealToken(t, c, nil)
	for what, header := range others {
		if !VerifyTCT(pinned, withHeader(t, old, header), c, now) {
			t.Errorf("v5 %s header: no longer verifies", what)
		}
	}
	// And on a v7 token.
	v7 := gatedV7Case(t).served(t)
	d7, err := expectedCommitmentDigest(CommitmentV7, v7)
	if err != nil {
		t.Fatal(err)
	}
	pinned, old = sealToken(t, Commitment{ID: "c"}, func(o *sealOpts) {
		o.payload = func(p map[string]any) {
			p["ext"].(map[string]any)[CommitmentExtNamespace] = map[string]any{
				"type": CommitmentStatement, "commitment_digest": d7, "commitment_digest_domain": CommitmentDigestDomainV7,
			}
		}
	})
	want := VerifyTCT(pinned, withHeader(t, old, exact), v7, now)
	if !want {
		t.Fatal("the v7 control must verify")
	}
	for what, header := range others {
		if got := VerifyTCT(pinned, withHeader(t, old, header), v7, now); got != want {
			t.Errorf("v7 %s header: %v, the exact header gives %v", what, got, want)
		}
	}
}

// F8 points 1 and 2. A part proof is made only over 1 to 16,777,216 plain bytes, and the check of one answers
// false, never panics, on every input; a salt is 32 bytes by its type.
func TestAudit188PartProofBounds(t *testing.T) {
	var salt [32]byte
	for what, n := range map[string]int{"empty": 0, "one over": partPlainMax + 1} {
		if _, err := PartProof(salt, 1, 1, make([]byte, n)); err == nil {
			t.Errorf("%s: a part proof was made", what)
		} else {
			assertRule(t, err, "part_plain_limit", what)
		}
	}
	for what, n := range map[string]int{"one": 1, "the limit": partPlainMax} {
		if _, err := PartProof(salt, 1, 1, make([]byte, n)); err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
	// A held part that says it is over the limit is never proved, even by plain of its own length.
	over := make([]byte, partPlainMax+1)
	if CheckPartProof(HeldPart{PlainLength: uint32(len(over))}, salt, over) {
		t.Error("a part over the limit was proved")
	}
	if CheckPartProof(HeldPart{}, salt, nil) {
		t.Error("an empty part was proved")
	}
}
