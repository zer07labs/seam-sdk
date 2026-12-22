package crypto

// The seven readers' traps of audit 185, each pinned against the public entry points of this reader: the length
// and certificate of a sealed entry (a form this reader refuses whole), complete before a yes, the unknown item
// told apart from a bad signature, not_shown only after the record's own checks, null and missing members of the
// JSON form, and a doubled member at any depth.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// v8TrapDecision is a placement decision id in env "live", the env of the vectors' commitments.
const v8TrapDecision = "dec:acme:flow_1:l:019b0c4e-8f00-7abc-8def-0123456789ab"

func v8CaseNamed(t *testing.T, name string) v8PublicCase {
	t.Helper()
	cases := loadV8Vectors(t).PublicForm
	i := slices.IndexFunc(cases, func(c v8PublicCase) bool { return c.Name == name })
	if i < 0 {
		t.Fatalf("%s is not in the vectors", name)
	}
	return cases[i]
}

// signV8Over is a certified token over a v8 statement naming digest; edit may change the payload further.
func signV8Over(t *testing.T, digest string, edit func(p map[string]any)) (issuerAID, jws string) {
	t.Helper()
	return sealToken(t, Commitment{ID: "c"}, func(o *sealOpts) {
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

// servedWith is the case's REST proof carrying jws as its token.
func servedWith(t *testing.T, raw []byte, jws string) []byte {
	t.Helper()
	var served map[string]map[string]any
	if err := json.Unmarshal(raw, &served); err != nil {
		t.Fatal(err)
	}
	token := make([]int, len(jws))
	for i := range token {
		token[i] = int(jws[i])
	}
	served["commitment"]["signed_artifact"] = token
	out, err := json.Marshal(served)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Traps 1 and 7. This reader reads no sealed entry: no record body, so no 16 MiB length rule and no certificate
// of the entry to splice. A proof that carries one is refused whole, before any of its content is read.
func TestV8TrapSealedEntryIsRefusedWhole(t *testing.T) {
	huge := `{"body":"` + strings.Repeat("00", 64) + `","cert":"","sig":""}`
	for name, proof := range map[string]string{
		"export alone":            `{"record_export":` + huge + `}`,
		"export beside a commit":  `{"commitment":{"id":"i"},"record_export":` + huge + `}`,
		"export that is not JSON": `{"record_export":null}`,
	} {
		_, err := VerifyCommitmentProof("", []byte(proof), CommitmentProofOptions{})
		if got := ruleOfNil(err); got != "record_export" {
			t.Errorf("%s: got %s, want record_export", name, got)
		}
	}
}

// Trap 2. Every boolean that answers for a v8 record is false unless its content is complete: not_shown (raw
// left out, or held content) and an unknown item are a no, from VerifyTCT and VerifyTCTSealedAt alike.
func TestV8TrapBooleansAnswerOnlyComplete(t *testing.T) {
	sealedAtMs := uint64(testIat)*1000 + 250
	now := testIat + 1
	bind := func(p map[string]any) {
		jti, _ := TCTJTI(v8TrapDecision, int64(sealedAtMs))
		p["jti"] = jti
	}
	commitmentOf := func(name string) Commitment {
		p, err := parseCommitmentProof("", v8CaseNamed(t, name).proof(t))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return p.commitment
	}
	check := func(name string, c Commitment, issuerAID, jws string, want bool) {
		t.Helper()
		if got := VerifyTCT(issuerAID, jws, c, now); got != want {
			t.Errorf("%s: VerifyTCT %v, want %v", name, got, want)
		}
		if got := VerifyTCTSealedAt(issuerAID, jws, c, now, v8TrapDecision, sealedAtMs); got != want {
			t.Errorf("%s: VerifyTCTSealedAt %v, want %v", name, got, want)
		}
	}

	whole := commitmentOf("raw_for_a_record_reader")
	digest, err := expectedCommitmentDigest(CommitmentV8, whole)
	if err != nil {
		t.Fatal(err)
	}
	issuerAID, jws := signV8Over(t, digest, bind)
	check("complete", whole, issuerAID, jws, true)
	hidden := whole
	hidden.Items = &CommitmentItems{Digest: whole.Items.Digest, CriticalTypes: whole.Items.CriticalTypes}
	check("raw left out", hidden, issuerAID, jws, false)

	held := commitmentOf("raw_items_with_held_content")
	if !slices.Contains(held.Items.CriticalTypes, ItemTypeHeld) || held.Items.Raw == nil {
		t.Fatal("raw_items_with_held_content no longer holds content beside its raw items")
	}
	digest, err = expectedCommitmentDigest(CommitmentV8, held)
	if err != nil {
		t.Fatal(err)
	}
	issuerAID, jws = signV8Over(t, digest, bind)
	check("held content, raw shown", held, issuerAID, jws, false)

	for _, name := range []string{"hidden_unknown_item", "raw_unknown_item"} {
		c := v8CaseNamed(t, name)
		p, err := parseCommitmentProof("", c.proof(t))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_, signed, err := v8Token(unhexV8(t, &c.SigningKey), p.tct)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		issuerAID, jws = signV8Over(t, signed, bind)
		check(name, p.commitment, issuerAID, jws, false)
	}
}

// Trap 3. An unknown critical item type under a good signature is its own refusal, unknown_item, and a bad
// signature over the same commitment is tct_unverified: a caller can tell the two apart.
func TestV8TrapUnknownItemIsNotABadSignature(t *testing.T) {
	now := testIat + 1
	opts := CommitmentProofOptions{NowS: &now}
	for _, name := range []string{"hidden_unknown_item", "raw_unknown_item"} {
		c := v8CaseNamed(t, name)
		raw := c.proof(t)
		p, err := parseCommitmentProof("", raw)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_, signed, err := v8Token(unhexV8(t, &c.SigningKey), p.tct)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		issuerAID, jws := signV8Over(t, signed, nil)
		_, err = VerifyCommitmentProof(issuerAID, servedWith(t, raw, jws), opts)
		if got := ruleOfNil(err); got != "unknown_item" {
			t.Errorf("%s, good signature: got %s, want unknown_item", name, got)
		}

		parts := strings.Split(jws, ".")
		sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
		sig[7] ^= 1
		forged := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(sig)
		_, err = VerifyCommitmentProof(issuerAID, servedWith(t, raw, forged), opts)
		if got := ruleOfNil(err); got != "tct_unverified" {
			t.Errorf("%s, bad signature: got %s, want tct_unverified", name, got)
		}
	}
}

// Trap 4. not_shown is reported only of a record whose voters, person's signature, route and selection all hold:
// hiding the items never turns a refusal of the record into a not_shown.
func TestV8TrapNotShownComesAfterTheRecord(t *testing.T) {
	hiddenWays := map[string]*CommitmentItems{
		"raw left out": {Digest: make([]byte, 32)},
		"held content": {Digest: make([]byte, 32), CriticalTypes: []uint32{ItemTypeHeld}},
	}
	refusedInTheRecord := 0
	for _, c := range loadV8Vectors(t).PublicForm {
		if c.Fields == nil { // a wire-only case
			continue
		}
		p, err := parseCommitmentProof("", c.proof(t))
		if err != nil {
			continue
		}
		version, signed, err := v8Token(unhexV8(t, &c.SigningKey), p.tct)
		if err != nil || matchProofDigest(version, signed, p.commitment) != nil {
			continue
		}
		bound := ""
		if c.DecisionID != nil {
			bound = *c.DecisionID
		}
		issuer := v8IssuerAID(p.commitment)
		_, want := reportProof(version, p.commitment, issuer, bound, nil)
		if want == nil {
			continue
		}
		refusedInTheRecord++
		for way, items := range hiddenWays {
			hidden := p.commitment
			hidden.Items = items
			rep, err := reportProof(version, hidden, issuer, bound, nil)
			if ruleOfNil(err) != ruleOf(want) {
				t.Errorf("%s, %s: got %+v %v, want %s", c.Name, way, rep, err, ruleOf(want))
			}
		}
	}
	// The person's signature, route and entries, the voter records, the selection and the gate are all among them.
	if refusedInTheRecord < 25 {
		t.Fatalf("only %d cases are refused in the record's own checks", refusedInTheRecord)
	}

	// The same through the public entry point: a selection whose votes carry no voter record, items not shown.
	now := testIat + 1
	c := v8CaseNamed(t, "selection_with_everything")
	raw := c.proof(t)
	p, err := parseCommitmentProof("", raw)
	if err != nil {
		t.Fatal(err)
	}
	if contentState(p.commitment.Items) != ContentNotShown {
		t.Fatal("selection_with_everything no longer hides its items")
	}
	digest, err := expectedCommitmentDigest(CommitmentV8, p.commitment)
	if err != nil {
		t.Fatal(err)
	}
	issuerAID, jws := signV8Over(t, digest, nil)
	rep, err := VerifyCommitmentProof(issuerAID, servedWith(t, raw, jws), CommitmentProofOptions{NowS: &now})
	if ruleOfNil(err) != "Missing" {
		t.Errorf("selection_with_everything: got %+v %v, want Missing", rep, err)
	}
}

// Trap 5. In the JSON form a null where a value belongs is json_field, as is a missing critical_types: this
// reader reads no protobuf-JSON spelling of the commitment, so no member is ever guessed at.
func TestV8TrapNullAndMissingAreJSONField(t *testing.T) {
	raw := v8CaseNamed(t, "raw_for_a_record_reader").proof(t)
	for name, edit := range map[string]func(c map[string]any){
		"items null":             func(c map[string]any) { c["items"] = nil },
		"requester null":         func(c map[string]any) { c["requester"] = nil },
		"items digest null":      func(c map[string]any) { c["items"].(map[string]any)["digest"] = nil },
		"critical_types null":    func(c map[string]any) { c["items"].(map[string]any)["critical_types"] = nil },
		"items raw null":         func(c map[string]any) { c["items"].(map[string]any)["raw"] = nil },
		"requester digest null":  func(c map[string]any) { c["requester"].(map[string]any)["digest"] = nil },
		"requester raw null":     func(c map[string]any) { c["requester"].(map[string]any)["raw"] = nil },
		"critical_types missing": func(c map[string]any) { delete(c["items"].(map[string]any), "critical_types") },
		"items digest missing":   func(c map[string]any) { delete(c["items"].(map[string]any), "digest") },
	} {
		var proof map[string]map[string]any
		if err := json.Unmarshal(raw, &proof); err != nil {
			t.Fatal(err)
		}
		edit(proof["commitment"])
		b, err := json.Marshal(proof)
		if err != nil {
			t.Fatal(err)
		}
		_, err = VerifyCommitmentProof("", b, CommitmentProofOptions{})
		if got := ruleOfNil(err); got != "json_field" {
			t.Errorf("%s: got %s, want json_field", name, got)
		}
	}
}

// Trap 6. A member named twice refuses the proof at every depth, in a commitment with no items or requester too.
func TestV8TrapDoubledMemberAtEveryDepth(t *testing.T) {
	insert := func(t *testing.T, raw []byte, after, text string) []byte {
		t.Helper()
		i := bytes.Index(raw, []byte(after))
		if i < 0 {
			t.Fatalf("%s is not in the proof", after)
		}
		i += len(after)
		return slices.Concat(raw[:i:i], []byte(text), raw[i:])
	}
	plain := v8CaseNamed(t, "explanation").proof(t)
	if bytes.Contains(plain, []byte(`"items"`)) || bytes.Contains(plain, []byte(`"requester"`)) {
		t.Fatal("explanation has items or a requester")
	}
	shown := v8CaseNamed(t, "raw_for_a_record_reader").proof(t)
	for name, proof := range map[string][]byte{
		"root":                     insert(t, plain, `{`, `"later":1,"later":2,`),
		"commitment":               insert(t, plain, `{"commitment":{`, `"id":"x",`),
		"explanation entry":        insert(t, plain, `"explanation":[{`, `"kind":"x",`),
		"deep, unknown member":     insert(t, plain, `{"commitment":{`, `"later":{"a":[[{"b":{"c":1,"c":1}}]]},`),
		"inside the items":         insert(t, shown, `"items":{`, `"digest":[0],`),
		"inside the requester":     insert(t, shown, `"requester":{`, `"later":{"x":1,"x":1},`),
		"deep inside the items":    insert(t, shown, `"items":{`, `"later":[{"x":1,"x":1}],`),
		"commitment, items shown":  insert(t, shown, `{"commitment":{`, `"action":"x",`),
		"no items, unknown member": insert(t, plain, `{"commitment":{`, `"items_later":{"x":{"y":1,"y":1}},`),
	} {
		_, err := VerifyCommitmentProof("", proof, CommitmentProofOptions{})
		if got := ruleOfNil(err); got != "proof_malformed" {
			t.Errorf("%s: got %s, want proof_malformed", name, got)
		}
	}
	// The same unknown members once each are read past: the refusal above is the doubling's.
	for name, proof := range map[string][]byte{
		"deep, once":       insert(t, plain, `{"commitment":{`, `"later":{"a":[[{"b":{"c":1}}]]},`),
		"items deep, once": insert(t, shown, `"items":{`, `"later":[{"x":1}],`),
	} {
		_, err := VerifyCommitmentProof("", proof, CommitmentProofOptions{})
		if got := ruleOfNil(err); got == "proof_malformed" {
			t.Errorf("%s: refused as malformed", name)
		}
	}
}
