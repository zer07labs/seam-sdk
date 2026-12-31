package crypto

// VerifyCommitmentProof and the v7 half of VerifyTCT over the runtime-minted records in
// conformance/v7/person_decision_records.json: the whole proof this time, token and digest included.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type fullProofs struct {
	DecisionID      string `json:"decision_id"`
	OtherDecisionID string `json:"other_decision_id"`
	IssuerAID       string `json:"issuer_aid"`
	SealMs          uint64 `json:"seal_ms"`
	Cases           []struct {
		Name   string `json:"name"`
		Expect struct {
			Verified   bool     `json:"verified"`
			Route      *string  `json:"route"`
			GateAnswer *string  `json:"gate_answer"`
			Rule       string   `json:"rule"`
			RuleAnyOf  []string `json:"rule_any_of"`
		} `json:"expect"`
		Proof map[string]any `json:"proof"`
	} `json:"cases"`
}

func loadFullProofs(t *testing.T) fullProofs {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "conformance", "v7", "person_decision_records.json"))
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v fullProofs
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// proof is a fresh copy of the named case's proof, safe to edit.
func (v fullProofs) proof(t *testing.T, name string) map[string]any {
	t.Helper()
	for _, c := range loadFullProofs(t).Cases {
		if c.Name == name {
			return c.Proof
		}
	}
	t.Fatalf("no case %s", name)
	return nil
}

func proofJSON(t *testing.T, proof any) []byte {
	t.Helper()
	raw, err := json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// tctInputs are the token and the Commitment a caller builds from a proof for VerifyTCT.
func tctInputs(t *testing.T, proof map[string]any) (string, Commitment) {
	t.Helper()
	var p struct {
		Explanation    []ExplanationEntry `json:"explanation"`
		GoverningDoc   []int              `json:"governing_doc_sha256"`
		ExplanationDig []int              `json:"explanation_digest"`
		GateV2         []int              `json:"gate_v2"`
		SignedArtifact []int              `json:"signed_artifact"`
		Env            *string            `json:"env"`
	}
	raw := proofJSON(t, proof)
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	toBytes := func(v []int) []byte {
		if v == nil {
			return nil
		}
		out := make([]byte, len(v))
		for i, b := range v {
			out[i] = byte(b)
		}
		return out
	}
	str := func(k string) string { s, _ := proof[k].(string); return s }
	c := Commitment{
		ID: str("id"), Action: str("action"), Authority: str("authority"), AuthMethod: str("auth_method"),
		TrustBasis: str("trust_basis"), Committer: str("committer"), Explanation: p.Explanation, Env: p.Env,
		GoverningDocSha256: toBytes(p.GoverningDoc), ExplanationDigest: toBytes(p.ExplanationDig), GateV2: toBytes(p.GateV2),
	}
	if s, ok := proof["supersedes"].(string); ok {
		c.Supersedes = &s
	}
	return string(toBytes(p.SignedArtifact)), c
}

func at(s int64) *int64 { return &s }

// proofOpts reads a proof at its own seal second, bound to decision ("" for no decision).
func (v fullProofs) opts(decision string) CommitmentProofOptions {
	o := CommitmentProofOptions{NowS: at(int64(v.SealMs / 1000))}
	if decision != "" {
		o.DecisionID = &decision
	}
	return o
}

func assertProofRule(t *testing.T, err error, rule, what string) {
	t.Helper()
	var r *CommitmentProofRefused
	if !errors.As(err, &r) {
		t.Errorf("%s: got %v, want refusal %s", what, err, rule)
	} else if r.Rule != rule {
		t.Errorf("%s: got rule %s, want %s", what, r.Rule, rule)
	}
}

func TestCommitmentProofEveryRecordReadsAsTheRuntimeReadsIt(t *testing.T) {
	v := loadFullProofs(t)
	if len(v.Cases) != 17 {
		t.Fatalf("%d cases", len(v.Cases))
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			rep, err := VerifyCommitmentProof(v.IssuerAID, proofJSON(t, c.Proof), v.opts(v.DecisionID))
			if !c.Expect.Verified {
				var r *CommitmentProofRefused
				if !errors.As(err, &r) {
					t.Fatalf("got %+v, %v, want a refusal", rep, err)
				}
				if !reflect.DeepEqual(rep, CommitmentProofReport{}) {
					t.Errorf("a refused proof has a report: %+v", rep)
				}
				rules := c.Expect.RuleAnyOf
				if c.Expect.Rule != "" {
					rules = []string{c.Expect.Rule}
				}
				for _, want := range rules {
					if r.Rule == want {
						return
					}
				}
				t.Fatalf("got rule %s, want one of %v", r.Rule, rules)
			}
			if err != nil {
				t.Fatal(err)
			}
			want := ""
			if c.Expect.Route != nil {
				want = *c.Expect.Route
			}
			if !rep.Verified || rep.Route != want || rep.DigestVersion != "v7" || rep.DecisionID != v.DecisionID {
				t.Fatalf("got %+v, want route %q", rep, want)
			}
			if read := c.Expect.GateAnswer; read == nil || rep.GateAnswer != *read {
				t.Fatalf("got gate answer %q", rep.GateAnswer)
			}
		})
	}
}

func TestCommitmentProofReportsThePerson(t *testing.T) {
	v := loadFullProofs(t)
	proof := v.proof(t, "valid")
	rep, err := VerifyCommitmentProof(v.IssuerAID, proofJSON(t, proof), v.opts(v.DecisionID))
	if err != nil {
		t.Fatal(err)
	}
	var entry map[string]any
	for _, e := range proof["explanation"].([]any) {
		if m := e.(map[string]any); m["kind"] == PersonDecisionKind || m["kind"] == "EXPLANATION_KIND_PERSON_DECISION" {
			entry = m
		}
	}
	want := CommitmentProofReport{
		Verified: true, Answer: true, ContentState: ContentComplete,
		DecisionID: v.DecisionID, Route: PersonRouteDecided, DigestVersion: "v7",
		SealKind: SealKindPersonDecided, GateAnswer: "read", VotersVerified: 1,
		Participant: entry["participant"].(string), PersonAction: entry["value"].(string),
		StatedBy: []string{""},
	}
	if !reflect.DeepEqual(rep, want) || rep.PersonAction != proof["action"] {
		t.Fatalf("got %+v, want %+v", rep, want)
	}
}

func TestCommitmentProofBindsTheDecision(t *testing.T) {
	v := loadFullProofs(t)
	valid := proofJSON(t, v.proof(t, "valid"))
	_, err := VerifyCommitmentProof(v.IssuerAID, valid, v.opts(""))
	assertProofRule(t, err, "seal_person_decided_unchecked", "no decision")
	_, err = VerifyCommitmentProof(v.IssuerAID, valid, v.opts(v.OtherDecisionID))
	assertProofRule(t, err, "record_v7_decision_binding", "another decision")

	// An empty id is a caller's mistake, not a request to skip the binding.
	o, empty := v.opts(""), ""
	o.DecisionID = &empty
	for _, name := range []string{"valid", "gate_disagrees_route_null"} {
		_, err = VerifyCommitmentProof(v.IssuerAID, proofJSON(t, v.proof(t, name)), o)
		assertProofRule(t, err, "record_v7_decision_binding", "empty decision on "+name)
	}

	// A record no person decided needs no decision: it verifies, unbound.
	rep, err := VerifyCommitmentProof(v.IssuerAID, proofJSON(t, v.proof(t, "gate_disagrees_route_null")), v.opts(""))
	if err != nil || !rep.Verified || rep.Route != "" || rep.DecisionID != "" {
		t.Fatalf("got %+v, %v", rep, err)
	}
}

func TestCommitmentProofBindsTheNamespace(t *testing.T) {
	v := loadFullProofs(t)
	valid := proofJSON(t, v.proof(t, "valid"))
	o := v.opts(v.DecisionID)
	o.Namespace = strp("default")
	if _, err := VerifyCommitmentProof(v.IssuerAID, valid, o); err != nil {
		t.Fatal(err)
	}
	o.Namespace = strp("other")
	_, err := VerifyCommitmentProof(v.IssuerAID, valid, o)
	assertProofRule(t, err, "person_decision_content_mismatch", "other namespace")
}

func TestCommitmentProofReadsTheServedShape(t *testing.T) {
	v := loadFullProofs(t)
	served := map[string]any{"commitment": v.proof(t, "valid"), "issuer_aid": v.IssuerAID}
	if _, err := VerifyCommitmentProof(v.IssuerAID, proofJSON(t, served), v.opts(v.DecisionID)); err != nil {
		t.Fatal(err)
	}
	delete(served, "issuer_aid")
	if _, err := VerifyCommitmentProof(v.IssuerAID, proofJSON(t, served), v.opts(v.DecisionID)); err != nil {
		t.Fatal(err)
	}
	for _, named := range []any{"aid:pubkey:other", 7} {
		served["issuer_aid"] = named
		_, err := VerifyCommitmentProof(v.IssuerAID, proofJSON(t, served), v.opts(v.DecisionID))
		assertProofRule(t, err, "issuer_mismatch", "named issuer")
	}
}

func TestCommitmentProofRefusesAnEditedOrExpiredProof(t *testing.T) {
	v := loadFullProofs(t)
	p := v.proof(t, "valid")
	p["authority"] = p["authority"].(string) + "x"
	_, err := VerifyCommitmentProof(v.IssuerAID, proofJSON(t, p), v.opts(v.DecisionID))
	assertProofRule(t, err, "commitment_digest_mismatch", "edited authority")

	o := v.opts(v.DecisionID)
	o.NowS = at(1 << 62)
	_, err = VerifyCommitmentProof(v.IssuerAID, proofJSON(t, v.proof(t, "valid")), o)
	assertProofRule(t, err, "tct_expired", "expired")

	for name, edit := range map[string]struct {
		set  func(p map[string]any)
		rule string
	}{
		"no gate_v2":      {func(p map[string]any) { delete(p, "gate_v2") }, "v7_gate_v2_missing"},
		"no env":          {func(p map[string]any) { p["env"] = nil }, "v7_env_missing"},
		"empty token":     {func(p map[string]any) { p["signed_artifact"] = "" }, "signed_artifact_missing"},
		"no token":        {func(p map[string]any) { delete(p, "signed_artifact") }, "signed_artifact_missing"},
		"two-part token":  {func(p map[string]any) { p["signed_artifact"] = []byte("a.b") }, "tct_not_compact_jws"},
		"token not UTF-8": {func(p map[string]any) { p["signed_artifact"] = []int{255} }, "tct_not_compact_jws"},
		"gate_v2 no bytes": {func(p map[string]any) {
			p["gate_v2"] = map[string]any{"body": []any{}}
		}, "gate_seal_body_unknown_version"},
		"decimal text integer": {func(p map[string]any) {
			p["explanation"].([]any)[0].(map[string]any)["voter_verification"].(map[string]any)["issued_at_ms"] = "1"
		}, "explanation_digest_mismatch"},
		"text selection":  {func(p map[string]any) { p["selection"] = "00" }, "proof_malformed"},
		"empty selection": {func(p map[string]any) { p["selection"] = map[string]any{} }, "proof_malformed"},
	} {
		p := v.proof(t, "valid")
		edit.set(p)
		_, err := VerifyCommitmentProof(v.IssuerAID, proofJSON(t, p), v.opts(v.DecisionID))
		assertProofRule(t, err, edit.rule, name)
	}
}

// Entries left out of a v7 record are read as no entries. The published digest is never trusted alone, or
// removing the entries would hide a person_decision entry.
func TestV7StrippedEntriesAreRefused(t *testing.T) {
	v := loadFullProofs(t)
	for _, name := range []string{"entry_on_gate_disagrees", "entry_on_a_delegate_answer", "valid"} {
		for _, strip := range []func(p map[string]any){
			func(p map[string]any) { delete(p, "explanation") },
			func(p map[string]any) { p["explanation"] = nil },
			func(p map[string]any) { p["explanation"] = []any{} },
		} {
			p := v.proof(t, name)
			strip(p)
			_, err := VerifyCommitmentProof(v.IssuerAID, proofJSON(t, p), v.opts(v.DecisionID))
			assertProofRule(t, err, "explanation_digest_mismatch", name)
			jws, c := tctInputs(t, p)
			if len(c.ExplanationDigest) == 0 {
				t.Fatal("the published digest is gone, so this checks nothing")
			}
			now := int64(v.SealMs / 1000)
			// The same record with its entries verifies wherever the runtime sealed a good one.
			whole, wc := tctInputs(t, v.proof(t, name))
			if got := VerifyTCTSealedAt(v.IssuerAID, whole, wc, now, v.DecisionID, v.SealMs); got != (name == "valid") {
				t.Fatalf("%s: with its entries got %v", name, got)
			}
			if VerifyTCT(v.IssuerAID, jws, c, now) || VerifyTCTSealedAt(v.IssuerAID, jws, c, now, v.DecisionID, v.SealMs) {
				t.Errorf("%s: a record without its entries verified", name)
			}
		}
	}
}

func TestCommitmentProofRefusesMembersOfTheWrongType(t *testing.T) {
	v := loadFullProofs(t)
	entry := func(k string, val any) func(p map[string]any) {
		return func(p map[string]any) { p["explanation"].([]any)[0].(map[string]any)[k] = val }
	}
	voter := func(k string, val any) func(p map[string]any) {
		return func(p map[string]any) {
			p["explanation"].([]any)[0].(map[string]any)["voter_verification"].(map[string]any)[k] = val
		}
	}
	top := func(k string, val any) func(p map[string]any) { return func(p map[string]any) { p[k] = val } }
	for name, edit := range map[string]func(p map[string]any){
		"action null": top("action", nil), "action number": top("action", 7), "id array": top("id", []string{"x"}),
		"supersedes number": top("supersedes", 0), "committer number": top("committer", 1),
		"env number": top("env", json.Number("4611686018427387904")), "env bool": top("env", true),
		"selection number": top("selection", 0), "explanation string": top("explanation", "x"),
		"explanation object": top("explanation", map[string]any{}), "entry string": top("explanation", []any{"x"}),
		"entry null":  top("explanation", []any{nil}),
		"kind number": entry("kind", 1), "kind null": entry("kind", nil), "participant number": entry("participant", 5),
		"confidence string": entry("confidence", "0.5"), "confidence bool": entry("confidence", true),
		"confidence too large": entry("confidence", json.Number("1e999")),
		"rationale_ref number": entry("rationale_ref", 1), "voter_verification string": entry("voter_verification", "x"),
		"method null": voter("method", nil), "issued_at_ms array": voter("issued_at_ms", []int{0}),
		"issued_at_ms empty": voter("issued_at_ms", ""), "issued_at_ms leading zero": voter("issued_at_ms", "01"),
		"issued_at_ms signed": voter("issued_at_ms", "+1"), "issued_at_ms float": voter("issued_at_ms", json.Number("1.0")),
		"issued_at_ms bool": voter("issued_at_ms", true), "issued_at_ms exponent": voter("issued_at_ms", json.Number("1e3")),
		"accepted_at_ms over u64": voter("accepted_at_ms", json.Number("18446744073709551616")),
		"accepted_at_ms negative": voter("accepted_at_ms", -1), "issuer number": voter("issuer", 0),
		"content_digest object": voter("content_digest", map[string]any{}), "content_digest hex": voter("content_digest", "zz"),
		"gate_v2 base64": top("gate_v2", "AA=="), "gate_v2 upper-case hex": top("gate_v2", "AB"),
		"gate_v2 body hex": top("gate_v2", map[string]any{"body": "ab"}), "gate_v2 number": top("gate_v2", 3),
		"gate_v2 byte over 255": top("gate_v2", []int{256}), "gate_v2 byte null": top("gate_v2", []any{nil}),
		"signed_artifact number": top("signed_artifact", 0), "signed_artifact object": top("signed_artifact", map[string]any{}),
	} {
		p := v.proof(t, "valid")
		edit(p)
		_, err := VerifyCommitmentProof(v.IssuerAID, proofJSON(t, p), v.opts(v.DecisionID))
		assertProofRule(t, err, "proof_malformed", name)
	}
	// The reader takes the bare proof, so a "commitment" wrapper is a proof with no explanation digest.
	digest := strings.Repeat("1,", 31) + "1"
	for raw, rule := range map[string]string{
		``: "proof_malformed", `null`: "proof_malformed", `[]`: "proof_malformed", `"x"`: "proof_malformed",
		`0`: "proof_malformed", `{`: "proof_malformed", `{} {}`: "proof_malformed",
		`{"id":1,"explanation_digest":[` + digest + `]}`: "proof_malformed",
		`{"commitment":{"id":1}}`:                        "explanation_digest_missing",
		`{"commitment":null}`:                            "explanation_digest_missing",
		`{"commitment":[]}`:                              "explanation_digest_missing",
	} {
		_, err := VerifyCommitmentProof(v.IssuerAID, []byte(raw), v.opts(v.DecisionID))
		assertProofRule(t, err, rule, raw)
	}
}

// Of two equal names one parser keeps the first and another the last, so a repeated member is refused.
func TestCommitmentProofRefusesARepeatedMember(t *testing.T) {
	v := loadFullProofs(t)
	valid := proofJSON(t, v.proof(t, "valid"))
	twice := append([]byte(`{"action":"other",`), valid[1:]...)
	_, err := VerifyCommitmentProof(v.IssuerAID, twice, v.opts(v.DecisionID))
	assertProofRule(t, err, "proof_malformed", "action twice")
}

// Deep nesting must refuse, not exhaust the stack.
func TestDeeplyNestedInputIsRefused(t *testing.T) {
	v := loadFullProofs(t)
	deep := bytes.Repeat([]byte("["), 1<<22)
	_, err := VerifyCommitmentProof(v.IssuerAID, deep, v.opts(v.DecisionID))
	assertProofRule(t, err, "proof_malformed", "deep proof")
	_, err = readTCTEnvelope(v.IssuerAID, "e30."+b64urlNoPad(deep)+".AA", 0)
	assertRule(t, err, "tct_payload_shape", "deep token")

	// The limit itself, on a signed token whose payload carries the nesting in a claim nobody reads.
	c := publishedOnly(t, load(t).TCT.Inputs.Commitment)
	seed := load(t).TCT.Inputs.IssuerSeedHex
	for levels, want := range map[int]bool{127: true, 128: false} {
		payload := attestationPayload(t, seed, c)
		var nested any = []any{}
		for range levels - 2 { // the payload object is level 1 and the innermost array the last
			nested = []any{nested}
		}
		payload["x"] = nested
		jws := signRawTCT(t, seed, proofJSON(t, payload))
		if got := VerifyTCT(issuerFromSeed(t, seed), jws, c, testIat+1); got != want {
			t.Errorf("%d levels: got %v", levels, got)
		}
	}
}

// A lone surrogate is not text, so the proof is not JSON every reader reads the same way.
func TestCommitmentProofALoneSurrogateIsRefused(t *testing.T) {
	v := loadFullProofs(t)
	for _, k := range []string{"namespace", "tenant"} {
		p := v.proof(t, "valid")
		p["explanation"].([]any)[0].(map[string]any)["voter_verification"].(map[string]any)[k] = "SURROGATE"
		raw := bytes.Replace(proofJSON(t, p), []byte("SURROGATE"), []byte(`\ud800`), 1)
		_, err := VerifyCommitmentProof(v.IssuerAID, raw, v.opts(v.DecisionID))
		assertProofRule(t, err, "proof_malformed", k)
	}
}

func TestVerifyTCTSealedAtReadsEveryV7Record(t *testing.T) {
	v := loadFullProofs(t)
	for _, c := range v.Cases {
		jws, cc := tctInputs(t, c.Proof)
		now := int64(v.SealMs / 1000)
		if got := VerifyTCTSealedAt(v.IssuerAID, jws, cc, now, v.DecisionID, v.SealMs); got != c.Expect.Verified {
			t.Errorf("%s: got %v, want %v", c.Name, got, c.Expect.Verified)
		}
		// No record verifies as another decision, whose session is not the one it was sealed in.
		if VerifyTCTSealedAt(v.IssuerAID, jws, cc, now, v.OtherDecisionID, v.SealMs) {
			t.Errorf("%s: verified as another decision", c.Name)
		}
	}
}

// Without a decision VerifyTCT gives the verdict of VerifyCommitmentProof without one, and never accepts a
// record that carries a person's decision.
func TestVerifyTCTWithoutADecisionAgreesWithTheProofVerifier(t *testing.T) {
	v := loadFullProofs(t)
	accepted := 0
	for _, c := range v.Cases {
		jws, cc := tctInputs(t, c.Proof)
		got := VerifyTCT(v.IssuerAID, jws, cc, int64(v.SealMs/1000))
		_, err := VerifyCommitmentProof(v.IssuerAID, proofJSON(t, c.Proof), v.opts(""))
		if got != (err == nil) {
			t.Errorf("%s: VerifyTCT %v, VerifyCommitmentProof %v", c.Name, got, err)
		}
		if got {
			accepted++
		}
		for _, e := range cc.Explanation {
			if e.Kind == PersonDecisionKind && got {
				t.Errorf("%s: accepted a person's decision unbound", c.Name)
			}
		}
	}
	if accepted == 0 {
		t.Error("no record was accepted, so the refusals above check nothing")
	}
}

func TestVerifyTCTRefusesAnEditedV7Record(t *testing.T) {
	v := loadFullProofs(t)
	now := int64(v.SealMs / 1000)
	jws, valid := tctInputs(t, v.proof(t, "valid"))
	read := func(c Commitment) bool {
		return VerifyTCTSealedAt(v.IssuerAID, jws, c, now, v.DecisionID, v.SealMs)
	}
	if !read(valid) {
		t.Fatal("the unedited record does not verify")
	}
	if VerifyTCTSealedAt(v.IssuerAID, jws, valid, now, v.DecisionID, v.SealMs+1) {
		t.Error("verified at another seal time")
	}
	if VerifyTCTSealedAt(v.IssuerAID, jws, valid, now, "", v.SealMs) {
		t.Error("verified with an empty decision")
	}
	if VerifyTCTSealedAt(v.IssuerAID, jws, valid, math.MaxInt64, v.DecisionID, v.SealMs) {
		t.Error("verified after expiry")
	}
	for name, edit := range map[string]func(c *Commitment){
		"action":            func(c *Commitment) { c.Action += "x" },
		"authority":         func(c *Commitment) { c.Authority += "x" },
		"gate_v2 missing":   func(c *Commitment) { c.GateV2 = nil },
		"gate_v2 empty":     func(c *Commitment) { c.GateV2 = []byte{} },
		"env missing":       func(c *Commitment) { c.Env = nil },
		"env unknown":       func(c *Commitment) { c.Env = strp("sandbox2") },
		"entries missing":   func(c *Commitment) { c.Explanation = nil },
		"entries empty":     func(c *Commitment) { c.Explanation = []ExplanationEntry{} },
		"gate body v1":      func(c *Commitment) { c.GateBody = []byte{1} },
		"trailers":          func(c *Commitment) { c.Trailers = []byte{} },
		"governing doc cut": func(c *Commitment) { c.GoverningDocSha256 = []byte{1} },
		"selection added":   func(c *Commitment) { c.Selection = &SelectionBlock{} },
	} {
		c := valid
		if !read(c) {
			t.Fatalf("%s: the record without the edit does not verify", name)
		}
		edit(&c)
		if read(c) {
			t.Errorf("%s: verified", name)
		}
	}
}

// VerifyTCT and VerifyCommitmentProof read one envelope. Every row of this vector changes the envelope
// alone, so the envelope's verdict is the token's.
func TestTheEnvelopeAgreesWithVerifyTCT(t *testing.T) {
	var v struct {
		IssuerAID  string     `json:"issuer_aid"`
		Commitment Commitment `json:"commitment"`
		Cases      []struct {
			Name   string `json:"name"`
			JWS    string `json:"jws"`
			NowS   int64  `json:"now_s"`
			Expect bool   `json:"expect"`
		} `json:"cases"`
	}
	readConformance(t, "tct_exp_extended.json", &v)
	if len(v.Cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range v.Cases {
		_, err := readTCTEnvelope(v.IssuerAID, c.JWS, c.NowS)
		whole := VerifyTCT(v.IssuerAID, c.JWS, v.Commitment, c.NowS)
		if whole != c.Expect || (err == nil) != c.Expect {
			t.Errorf("%s: VerifyTCT %v, envelope %v, want %v", c.Name, whole, err, c.Expect)
		}
	}
}

// A record whose text really holds U+FFFD must not be served back with bytes Go would read as U+FFFD: that
// is other text than the one sealed, and every other language refuses it.
func TestCommitmentProofTextIsNotRepaired(t *testing.T) {
	seal := func(action, reason string) (string, map[string]any) {
		c := Commitment{
			ID: "c1", Action: action, Authority: "a", AuthMethod: "open", TrustBasis: "t",
			Explanation: []ExplanationEntry{{Kind: "evaluation", Participant: "p", Value: "APPROVE", Reason: reason}},
		}
		d, err := ExplanationDigest(c.Explanation)
		if err != nil {
			t.Fatal(err)
		}
		c.ExplanationDigest = d[:]
		issuer, jws := sealToken(t, c, nil)
		return issuer, map[string]any{
			"id": c.ID, "action": action, "authority": c.Authority, "auth_method": c.AuthMethod,
			"trust_basis": c.TrustBasis, "explanation_digest": d[:], "signed_artifact": []byte(jws),
			"explanation": []any{map[string]any{"kind": "evaluation", "participant": "p", "value": "APPROVE", "reason": reason}},
		}
	}
	verify := func(issuer string, raw []byte) error {
		_, err := VerifyCommitmentProof(issuer, raw, CommitmentProofOptions{NowS: at(testIat + 1)})
		return err
	}
	for _, field := range []struct{ name, action, reason string }{
		{"action", "x\ufffd", "r"},
		{"reason", "x", "r\ufffd"},
	} {
		issuer, p := seal(field.action, field.reason)
		raw := proofJSON(t, p)
		if err := verify(issuer, raw); err != nil {
			t.Errorf("%s: the sealed U+FFFD itself: %v", field.name, err)
		}
		for _, escape := range []string{`\ud800`, `\uDFFF`, `\udc00\ud800`, `\ud800\u0041`} {
			served := bytes.Replace(raw, []byte("\ufffd"), []byte(escape), 1)
			assertProofRule(t, verify(issuer, served), "proof_malformed", field.name+" "+escape)
		}
		served := bytes.Replace(raw, []byte("\ufffd"), []byte{0xff}, 1)
		assertProofRule(t, verify(issuer, served), "proof_malformed", field.name+" not UTF-8")
	}
	// A surrogate pair is text, and an escaped backslash before "ud800" is no escape.
	issuer, p := seal("x\U0001F600", `r\ud800`)
	raw := bytes.Replace(proofJSON(t, p), []byte("\U0001F600"), []byte(`\ud83d\uDE00`), 1)
	if err := verify(issuer, raw); err != nil {
		t.Errorf("a surrogate pair: %v", err)
	}
}

// A selection's text is not repaired either.
func TestReadSelectionTextIsNotRepaired(t *testing.T) {
	read := func(text string) error {
		block := `{"selection":{"rule":"plurality","rule_version":1,"default_weight":1,"tie":"t","abstention":"a",` +
			`"min_ballots":1,"policy_version":"` + text + `","rules_digest":"` +
			base64.StdEncoding.EncodeToString(make([]byte, 32)) + `","participants":["` + text + `"],` +
			`"on_behalf_of":[],"weights":[],"context":[],"winner_proposal_id":"w"},"explanation_digest":"AA==",` +
			`"id":"i","action":"a","authority":"a","auth_method":"m","trust_basis":"t"}`
		_, err := VerifyCommitmentProof("aid", []byte(block), CommitmentProofOptions{})
		return err
	}
	// The control reads, and is refused only for the token it does not have.
	assertProofRule(t, read("p"), "signed_artifact_missing", "the control block")
	assertProofRule(t, read(`\ud800`), "proof_malformed", "a lone surrogate")
}
