package crypto

// `seam-commitment-digest:v7` against the vectors the runtime publishes:
// conformance/v7/commitment_digest_v7_vector.json (every field encoding, digest and statement selection) and
// conformance/v7/commitment_digest_v7_signed_vector.json (records with their signed tokens).

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"testing"
)

type v7Case struct {
	Name              string     `json:"name"`
	Commitment        Commitment `json:"commitment"`
	ExplanationDigest *string    `json:"explanation_digest"`
	SelectionDigest   *string    `json:"selection_digest"`
	GateBody          *string    `json:"gate_body"`
	GateDigestV2      *string    `json:"gate_digest_v2"`
	GoverningDoc      *string    `json:"governing_doc_sha256"`
	Env               *string    `json:"env"`
	Field4            string     `json:"field_4"`
	Field6            string     `json:"field_6"`
	CommitmentDigest  string     `json:"commitment_digest"`
	Rule              string     `json:"rule"`
}

type v7Vector struct {
	Domain             string   `json:"commitment_digest_domain"`
	Cases              []v7Case `json:"cases"`
	Negatives          []v7Case `json:"negatives"`
	StatementSelection []struct {
		Name      string  `json:"name"`
		Statement *string `json:"statement"`
		Ext       *string `json:"ext"`
		Expect    string  `json:"expect"`
		Rule      string  `json:"rule"`
	} `json:"statement_selection"`
}

type v7SignedVector struct {
	IssuerAID     string `json:"issuer_aid"`
	V6Reexpressed []struct {
		Name           string `json:"name"`
		SignedArtifact string `json:"signed_artifact"`
	} `json:"v6_reexpressed"`
	V7Signed []struct {
		Name           string `json:"name"`
		DecisionID     string `json:"decision_id"`
		SealMs         uint64 `json:"seal_ms"`
		SignedArtifact string `json:"signed_artifact"`
		RecordV7       string `json:"record_v7"`
		Expect         string `json:"expect"`
	} `json:"v7_signed"`
}

func loadV7Vector(t *testing.T) v7Vector {
	t.Helper()
	var v v7Vector
	readConformance(t, "v7/commitment_digest_v7_vector.json", &v)
	return v
}

func hexp(t *testing.T, s *string) []byte {
	t.Helper()
	if s == nil {
		return nil
	}
	b, err := hex.DecodeString(*s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// digestInputs is the case for the digest-only path: every slot given as its digest.
func (c v7Case) digestInputs(t *testing.T) (Commitment, CommitmentDigestFields) {
	t.Helper()
	cc := c.Commitment
	cc.ExplanationDigest = hexp(t, c.ExplanationDigest)
	return cc, CommitmentDigestFields{
		SelectionDigest:    hexp(t, c.SelectionDigest),
		GateDigest:         hexp(t, c.GateDigestV2),
		GoverningDocSha256: hexp(t, c.GoverningDoc),
		Env:                c.Env,
	}
}

// served is the case as a served record: the Gate body itself and the env.
func (c v7Case) served(t *testing.T) Commitment {
	t.Helper()
	cc, f := c.digestInputs(t)
	cc.SelectionDigest, cc.GoverningDocSha256, cc.Env = f.SelectionDigest, f.GoverningDocSha256, f.Env
	cc.GateV2 = hexp(t, c.GateBody)
	return cc
}

// gatedV7Case is the first case with a Gate body and an env, the one a served v7 record can have.
func gatedV7Case(t *testing.T) v7Case {
	t.Helper()
	for _, c := range loadV7Vector(t).Cases {
		if c.GateBody != nil && c.Env != nil {
			return c
		}
	}
	t.Fatal("no gated case")
	return v7Case{}
}

func TestV7VectorIsTheOneThisReaderKnows(t *testing.T) {
	v := loadV7Vector(t)
	if v.Domain != CommitmentDigestDomainV7 || len(v.Cases) != 9 || len(v.Negatives) != 4 || len(v.StatementSelection) != 5 {
		t.Fatalf("%s: %d cases, %d negatives, %d selections", v.Domain, len(v.Cases), len(v.Negatives), len(v.StatementSelection))
	}
}

func TestV7EveryCaseRecomputes(t *testing.T) {
	for _, c := range loadV7Vector(t).Cases {
		t.Run(c.Name, func(t *testing.T) {
			cc, f := c.digestInputs(t)
			for _, field := range []struct {
				name string
				enc  fieldEncoder
				want string
			}{{"field_4", encSupersedesV7, c.Field4}, {"field_6", encTrustBasisV7, c.Field6}} {
				got, err := field.enc(digestInputs{c: cc})
				if err != nil || hex.EncodeToString(got) != field.want {
					t.Errorf("%s: got %x, %v, want %s", field.name, got, err, field.want)
				}
			}
			if c.GateBody != nil {
				d, err := GateSealDigest(hexp(t, c.GateBody))
				if err != nil || !bytes.Equal(d[:], f.GateDigest) {
					t.Errorf("gate digest %x, %v", d, err)
				}
			}
			got, err := CommitmentDigestV7(cc, f)
			if err != nil || got != c.CommitmentDigest {
				t.Fatalf("got %s, %v, want %s", got, err, c.CommitmentDigest)
			}
		})
	}
}

func TestV7EveryNegativeNamesItsRule(t *testing.T) {
	for _, c := range loadV7Vector(t).Negatives {
		cc, f := c.digestInputs(t)
		_, err := CommitmentDigestV7(cc, f)
		assertRule(t, err, c.Rule, c.Name)
	}
}

// A slot digest of another length is refused, never hashed.
func TestV7RefusesASlotThatIsNot32Bytes(t *testing.T) {
	for _, f := range []CommitmentDigestFields{
		{SelectionDigest: make([]byte, 31)}, {GateDigest: make([]byte, 33)}, {GoverningDocSha256: []byte{}},
	} {
		_, err := CommitmentDigestV7(Commitment{}, f)
		assertRule(t, err, "slot_length_not_32", "slot")
	}
}

func TestV7StatementSelection(t *testing.T) {
	for _, r := range loadV7Vector(t).StatementSelection {
		var got CommitmentVersion
		var err error
		if r.Statement != nil {
			got, err = SelectCommitmentVersionFromStatement([]byte(*r.Statement))
		} else {
			got, err = SelectCommitmentVersion([]byte(*r.Ext))
		}
		if r.Name == "domain_v8" { // the vector's unknown domain is the next version, which this SDK now reads
			if err != nil || got != CommitmentV8 {
				t.Errorf("%s: got %s, %v, want v8", r.Name, got, err)
			}
		} else if r.Expect == "refused" {
			assertRule(t, err, r.Rule, r.Name)
		} else if err != nil || got.String() != r.Expect {
			t.Errorf("%s: got %s, %v, want %s", r.Name, got, err, r.Expect)
		}
	}
}

// v5 is named by a statement without a domain, so a statement that spells its domain out is refused.
func TestAStatementNamingTheV5DomainIsRefused(t *testing.T) {
	_, err := SelectCommitmentVersionFromStatement([]byte(`{"type":"seam:commitment","commitment_digest":"` +
		gatedV7Case(t).CommitmentDigest + `","commitment_digest_domain":"` + CommitmentDigestDomain + `"}`))
	assertRule(t, err, "statement_domain_not_v6", "v5 domain")
}

// The vector publishes only the explanation digest, so the projected fields are hashed with that digest.
func TestV7ReadsAServedGatedRecord(t *testing.T) {
	v := gatedV7Case(t)
	c, f, err := projectV7(v.served(t), false)
	if err != nil {
		t.Fatal(err)
	}
	c.Explanation = nil
	got, err := CommitmentDigestV7(c, f)
	if err != nil || got != v.CommitmentDigest {
		t.Fatalf("got %s, %v, want %s", got, err, v.CommitmentDigest)
	}
}

// A reader that holds no entries reads the empty explanation. Trusting the published digest instead would
// let someone strip a person_decision entry and still pass.
func TestV7RefusesAPublishedExplanationDigestWithoutItsEntries(t *testing.T) {
	c := gatedV7Case(t).served(t)
	c.Explanation, c.ExplanationDigest = nil, bytes.Repeat([]byte{7}, 32)
	if got, err := expectedCommitmentDigest(CommitmentV7, c); err == nil {
		t.Fatalf("read as %s", got)
	}
	c.ExplanationDigest = nil
	if _, err := expectedCommitmentDigest(CommitmentV7, c); err != nil {
		t.Fatalf("no entries and no published digest: %v", err)
	}
}

// Each edit of a served record refuses by its own rule. Where two rules apply, the row shows which is first.
func TestV7RefusesAServedRecord(t *testing.T) {
	for _, r := range []struct {
		name string
		edit func(c *Commitment)
		rule string
	}{
		{"no gate_v2", func(c *Commitment) { c.GateV2 = nil }, "v7_gate_v2_missing"},
		{"v1 body beside v2", func(c *Commitment) { c.GateBody = []byte{1} }, "gate_v1_and_v2"},
		{"v1 body only", func(c *Commitment) { c.GateV2, c.GateBody = nil, []byte{1} }, "v7_refuses_gate_body_v1"},
		{"no env", func(c *Commitment) { c.Env = nil }, "v7_env_missing"},
		{"another env", func(c *Commitment) { c.Env = strp("prod") }, "env_not_sandbox_or_live"},
		{"gate body v4", func(c *Commitment) { c.GateV2 = append([]byte{4}, make([]byte, 30)...) }, "gate_seal_body_unknown_version"},
		{"v1 body given as v2", func(c *Commitment) { c.GateV2 = append([]byte{1}, c.GateV2[1:]...) }, "gate_seal_body_unknown_version"},
		{"empty gate_v2", func(c *Commitment) { c.GateV2 = []byte{} }, "gate_seal_body_unknown_version"},
		{"trailers", func(c *Commitment) { c.Trailers = []byte{} }, "v7_trailers_not_read"},
		{"trailers before both bodies", func(c *Commitment) { c.Trailers, c.GateBody = []byte{}, []byte{1} }, "v7_trailers_not_read"},
		{"no gate_v2 before no env", func(c *Commitment) { c.GateV2, c.Env = nil, nil }, "v7_gate_v2_missing"},
		{"gate body before no env", func(c *Commitment) { c.GateV2, c.Env = []byte{4}, nil }, "gate_seal_body_unknown_version"},
		{"another gate digest beside", func(c *Commitment) { c.CertificateDigest = make([]byte, 32) }, "gate_digest_disagrees_with_trailer"},
	} {
		c := gatedV7Case(t).served(t)
		r.edit(&c)
		_, err := expectedCommitmentDigest(CommitmentV7, c)
		assertRule(t, err, r.rule, r.name)
	}
}

// A v5 or v6 record has no Gate body v2, so one beside it is refused before any other rule of that version.
func TestAGateBodyV2OutsideV7IsRefused(t *testing.T) {
	for _, v := range []CommitmentVersion{CommitmentV5, CommitmentV6} {
		c := gatedV7Case(t).served(t)
		c.GateBody = []byte{1}
		_, err := expectedCommitmentDigest(v, c)
		assertRule(t, err, "gate_body_v2_outside_v7", v.String())
	}
}

// The digest alone cannot vouch for a person's decision: only a caller that runs the reader rule reads one.
func TestV7RefusesAPersonDecidedSealWithoutTheReaderRule(t *testing.T) {
	_, records := loadPersonRecords(t)
	c := gatedV7Case(t).served(t)
	c.GateV2 = records["valid"].Proof.gate(t)
	c.Env = nil
	_, err := expectedCommitmentDigest(CommitmentV7, c)
	assertRule(t, err, "seal_person_decided_unchecked", "person_decided")
}

func TestV7EverySignedTokenVerifiesAndNamesItsDecision(t *testing.T) {
	var v v7SignedVector
	readConformance(t, "v7/commitment_digest_v7_signed_vector.json", &v)
	if len(v.V7Signed) != 5 {
		t.Fatalf("%d signed records", len(v.V7Signed))
	}
	for _, c := range v.V7Signed {
		t.Run(c.Name, func(t *testing.T) {
			env, err := readTCTEnvelope(v.IssuerAID, c.SignedArtifact, vectorNowS)
			if err != nil {
				t.Fatal(err)
			}
			version, digest, err := selectFromExt(env.ext)
			if err != nil || version != CommitmentV7 || version.String() != c.Expect {
				t.Fatalf("selected %s, %v", version, err)
			}
			if env.iat != int64(c.SealMs/1000) {
				t.Errorf("iat %d", env.iat)
			}
			var jti string
			want, ok := TCTJTI(c.DecisionID, int64(c.SealMs))
			if json.Unmarshal(env.jti, &jti) != nil || !ok || jti != want {
				t.Errorf("jti %s, want %s", env.jti, want)
			}
			// The record carries its signed token, hence the statement's digest, verbatim.
			if !bytes.Contains(hexp(t, &c.RecordV7), []byte(digest)) {
				t.Error("the record does not carry the signed digest")
			}
		})
	}
}

func TestV7AV6TokenReexpressedStillSelectsV6(t *testing.T) {
	var v v7SignedVector
	readConformance(t, "v7/commitment_digest_v7_signed_vector.json", &v)
	if len(v.V6Reexpressed) != 3 {
		t.Fatalf("%d records", len(v.V6Reexpressed))
	}
	for _, c := range v.V6Reexpressed {
		env, err := readTCTEnvelope(v.IssuerAID, c.SignedArtifact, vectorNowS)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if version, err := SelectCommitmentVersion(env.ext); err != nil || version != CommitmentV6 {
			t.Errorf("%s: selected %s, %v", c.Name, version, err)
		}
	}
}

func TestAnotherIssuerRefusesTheEnvelope(t *testing.T) {
	var v v7SignedVector
	readConformance(t, "v7/commitment_digest_v7_signed_vector.json", &v)
	_, err := readTCTEnvelope("aid:pubkey:wFDFY3pE-oYp__PMzOIwDLNipj2Z2V_FQUUmb0MyRFo", v.V7Signed[0].SignedArtifact, vectorNowS)
	assertRule(t, err, "seal_key_cert_unverified", "other issuer")
}
