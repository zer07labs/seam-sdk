package crypto

// `seam-commitment-digest:v8` against conformance/v8/vectors.json: the bodies of the items, of their secrets and
// of the requester, the 16 slots, the statement and the public form. Each section replays in full.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
)

type v8Outcome struct {
	Name   string          `json:"name"`
	Accept bool            `json:"accept"`
	Result json.RawMessage `json:"result"`
	Rule   string          `json:"rule"`
}

type v8Vectors struct {
	Constants struct {
		ItemsHashNone      string   `json:"items_hash_none"`
		RequesterHashNone  string   `json:"requester_hash_none"`
		DigestDomain       string   `json:"digest_domain"`
		CriticalTypesNone  string   `json:"critical_types_none"`
		Ed25519SmallOrderY []string `json:"ed25519_small_order_y"`
	} `json:"constants"`
	Items []struct {
		v8Outcome
		Body string `json:"body"`
	} `json:"items"`
	Secrets []struct {
		v8Outcome
		ItemsBody string `json:"items_body"`
		Body      string `json:"body"`
	} `json:"secrets"`
	Requester []struct {
		v8Outcome
		Body string `json:"body"`
	} `json:"requester"`
	PartProof []struct {
		Name  string `json:"name"`
		Salt  string `json:"salt"`
		Role  uint8  `json:"role"`
		Media uint16 `json:"media"`
		Plain string `json:"plain"`
		Proof string `json:"proof"`
	} `json:"part_proof"`
	DigestV8 []struct {
		v8Outcome
		Commitment struct {
			ID                string          `json:"id"`
			Action            string          `json:"action"`
			Authority         string          `json:"authority"`
			AuthMethod        string          `json:"auth_method"`
			TrustBasis        string          `json:"trust_basis"`
			Supersedes        *string         `json:"supersedes"`
			Committer         string          `json:"committer"`
			Explanation       json.RawMessage `json:"explanation"`
			ExplanationDigest *string         `json:"explanation_digest"`
			SelectionDigest   *string         `json:"selection_digest"`
			GateBody          *string         `json:"gate_body"`
			DocSha256         *string         `json:"doc_sha256"`
			Env               *string         `json:"env"`
			ItemsHash         *string         `json:"items_hash"`
			RequesterHash     *string         `json:"requester_hash"`
			CriticalTypes     []uint32        `json:"critical_types"`
		} `json:"commitment"`
	} `json:"digest_v8"`
	StatementSelection []struct {
		v8Outcome
		Ext string `json:"ext"`
	} `json:"statement_selection"`
	TokenBinding []struct {
		v8Outcome
		DecisionID string          `json:"decision_id"`
		Iat        json.RawMessage `json:"iat"`
		Jti        json.RawMessage `json:"jti"`
	} `json:"token_binding"`
	PublicForm []v8PublicCase `json:"public_form"`
	PublicJSON []struct {
		v8Outcome
		Form   string          `json:"form"`
		Fields json.RawMessage `json:"fields"`
	} `json:"public_json"`
	UnknownState struct {
		State           string `json:"state"`
		ClientReadsItAs string `json:"client_reads_it_as"`
	} `json:"unknown_state"`
}

type v8PublicCase struct {
	v8Outcome
	SigningKey    string                     `json:"signing_key"`
	DecisionID    *string                    `json:"decision_id"`
	Fields        json.RawMessage            `json:"fields"`
	NewFieldsRest map[string]json.RawMessage `json:"new_fields_rest"`
}

func loadV8Vectors(t *testing.T) v8Vectors {
	t.Helper()
	var v v8Vectors
	readConformance(t, "v8/vectors.json", &v)
	return v
}

// unhexV8 is nil for an absent value.
func unhexV8(t *testing.T, s *string) []byte {
	t.Helper()
	if s == nil {
		return nil
	}
	b, err := hex.DecodeString(*s)
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte{}, b...)
}

// ruleOf is the refusal name an error carries.
func ruleOf(err error) string {
	var p *CommitmentProofRefused
	if errors.As(err, &p) {
		return p.Rule
	}
	var r *Refusal
	if errors.As(err, &r) {
		return r.Rule
	}
	return err.Error()
}

// checkV8 compares one case: accepted or refused, the whole result, and the refusal name. names maps a name of
// the page to the one this reader already used for the same rule.
func checkV8(t *testing.T, o v8Outcome, got any, err error, names map[string]string) {
	t.Helper()
	if !o.Accept {
		want := o.Rule
		if own, ok := names[want]; ok {
			want = own
		}
		if err == nil {
			t.Errorf("%s: accepted, want %s", o.Name, want)
		} else if ruleOf(err) != want {
			t.Errorf("%s: refused as %s, want %s", o.Name, ruleOf(err), want)
		}
		return
	}
	if err != nil {
		t.Errorf("%s: refused: %v", o.Name, err)
		return
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(plainJSON(t, raw), plainJSON(t, o.Result)) {
		t.Errorf("%s: got %s, want %s", o.Name, raw, o.Result)
	}
}

func plainJSON(t *testing.T, raw []byte) any {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func assertCount(t *testing.T, section string, got, want int) {
	t.Helper()
	if got != want {
		t.Fatalf("%s: %d cases, want %d", section, got, want)
	}
}

func hexOrNil(b []byte) any {
	if b == nil {
		return nil
	}
	return hex.EncodeToString(b)
}

func TestV8Constants(t *testing.T) {
	c := loadV8Vectors(t).Constants
	if c.DigestDomain != CommitmentDigestDomainV8 {
		t.Errorf("domain %s", c.DigestDomain)
	}
	items, requester := ItemsHash(nil), RequesterHash(nil)
	if hex.EncodeToString(items[:]) != c.ItemsHashNone || hex.EncodeToString(requester[:]) != c.RequesterHashNone {
		t.Errorf("the hashes of nothing: %x, %x", items, requester)
	}
	if none, _ := encCriticalTypes(digestInputs{}); hex.EncodeToString(none) != c.CriticalTypesNone {
		t.Errorf("no critical types: %x", none)
	}
	assertCount(t, "ed25519_small_order_y", len(c.Ed25519SmallOrderY), 5)
	for _, y := range c.Ed25519SmallOrderY {
		key := unhexV8(t, &y)
		for _, sign := range []byte{0, 0x80} {
			key[31] |= sign
			if !smallOrderEncodings[string(key)] {
				t.Errorf("small-order point %x is not refused", key)
			}
		}
	}
}

func itemV8(it Item) map[string]any {
	out := map[string]any{"type": it.Type, "kind": string(it.Kind)}
	switch it.Kind {
	case ItemHeld:
		h := it.Held
		out["role"], out["media"], out["message_number"] = h.Role, h.Media, h.MessageNumber
		out["plain_length"], out["stored_length"] = h.PlainLength, h.StoredLength
		out["proof"], out["stored_hash"] = hex.EncodeToString(h.Proof[:]), hex.EncodeToString(h.StoredHash[:])
	case ItemReference:
		out["system"], out["id"], out["hash"] = it.System, it.ID, hexOrNil(it.Hash)
	case ItemDecision:
		out["relation"], out["id"], out["hash"] = it.Relation, it.ID, hexOrNil(it.Hash)
	default:
		out["value"] = hex.EncodeToString(it.Value)
	}
	return out
}

func TestV8Items(t *testing.T) {
	cases := loadV8Vectors(t).Items
	assertCount(t, "items", len(cases), 77)
	for _, c := range cases {
		body, err := DecodeItems(unhexV8(t, &c.Body))
		items := []any{}
		for _, it := range body.Items {
			items = append(items, itemV8(it))
		}
		checkV8(t, c.v8Outcome, map[string]any{
			"items": items, "unknown_item": ruleOfNil(body.RefuseUnknown()) == "unknown_item",
			"items_hash": hex.EncodeToString(body.Hash[:]), "critical_types": append([]uint32{}, body.CriticalTypes...),
		}, err, nil)
	}
}

func ruleOfNil(err error) string {
	if err == nil {
		return ""
	}
	return ruleOf(err)
}

func TestV8Secrets(t *testing.T) {
	cases := loadV8Vectors(t).Secrets
	assertCount(t, "secrets", len(cases), 17)
	for _, c := range cases {
		items, err := DecodeItems(unhexV8(t, &c.ItemsBody))
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		secrets, err := DecodeSecrets(unhexV8(t, &c.Body), items)
		got := []any{}
		for _, s := range secrets {
			got = append(got, map[string]any{
				"position": s.Position, "key": hex.EncodeToString(s.Key[:]), "salt": hex.EncodeToString(s.Salt[:]),
			})
		}
		checkV8(t, c.v8Outcome, got, err, nil)
	}
}

func TestV8Requester(t *testing.T) {
	cases := loadV8Vectors(t).Requester
	assertCount(t, "requester", len(cases), 13)
	for _, c := range cases {
		r, err := DecodeRequester(unhexV8(t, &c.Body))
		checkV8(t, c.v8Outcome, map[string]any{
			"kind": r.Kind, "id": r.ID, "requester_hash": hex.EncodeToString(r.Hash[:]),
		}, err, nil)
	}
}

func TestV8PartProof(t *testing.T) {
	cases := loadV8Vectors(t).PartProof
	assertCount(t, "part_proof", len(cases), 6)
	for _, c := range cases {
		salt, plain := [32]byte(unhexV8(t, &c.Salt)), unhexV8(t, &c.Plain)
		got, err := PartProof(salt, c.Role, c.Media, plain)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if hex.EncodeToString(got[:]) != c.Proof {
			t.Errorf("%s: got %x, want %s", c.Name, got, c.Proof)
		}
		held := HeldPart{Role: c.Role, Media: c.Media, PlainLength: uint32(len(plain)), Proof: got}
		if !CheckPartProof(held, salt, plain) {
			t.Errorf("%s: its own proof does not check", c.Name)
		}
		other := held
		other.Role++
		if CheckPartProof(other, salt, plain) || CheckPartProof(held, salt, append(plain, 0)) {
			t.Errorf("%s: the proof of another part checks", c.Name)
		}
		// A proof made over more bytes than the item states is not this item's, whatever the HMAC says.
		longer := append(append([]byte{}, plain...), 0)
		if held.Proof, err = PartProof(salt, c.Role, c.Media, longer); err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if CheckPartProof(held, salt, longer) {
			t.Errorf("%s: a part longer than plain_length checks", c.Name)
		}
	}
}

// v8DigestNames: slots 0-12 are v7's, so their refusals keep v7's names.
var v8DigestNames = map[string]string{
	"gate_body_version":     "gate_seal_body_unknown_version",
	"supersedes_not_binary": "v7_supersedes_not_binary",
}

func TestV8Digest(t *testing.T) {
	cases := loadV8Vectors(t).DigestV8
	assertCount(t, "digest_v8", len(cases), 30)
	row, ok := commitmentRow(CommitmentV8)
	if !ok {
		t.Fatal("no v8 row")
	}
	for _, v := range cases {
		in := v.Commitment
		c := Commitment{
			ID: in.ID, Action: in.Action, Authority: in.Authority, AuthMethod: in.AuthMethod, TrustBasis: in.TrustBasis,
			Supersedes: in.Supersedes, Committer: in.Committer, ExplanationDigest: unhexV8(t, in.ExplanationDigest),
			Explanation: v8Entries(t, in.Explanation),
		}
		f := CommitmentDigestFields{
			SelectionDigest: unhexV8(t, in.SelectionDigest), GoverningDocSha256: unhexV8(t, in.DocSha256), Env: in.Env,
			ItemsHash: unhexV8(t, in.ItemsHash), RequesterHash: unhexV8(t, in.RequesterHash), CriticalTypes: in.CriticalTypes,
		}
		var digest string
		var err error
		if in.GateBody != nil {
			var d [32]byte
			d, err = GateSealDigest(unhexV8(t, in.GateBody))
			f.GateDigest = d[:]
		}
		if err == nil {
			digest, err = CommitmentDigestV8(c, f)
		}
		slots := []string{}
		if err == nil {
			explanation, _ := commitmentExplanationDigest(c)
			for _, encode := range row.fields {
				b, err := encode(digestInputs{domain: row.domain, c: c, explanation: explanation, f: f})
				if err != nil {
					t.Fatal(err)
				}
				slots = append(slots, hex.EncodeToString(b))
			}
		}
		checkV8(t, v.v8Outcome, map[string]any{"slots": slots, "commitment_digest": digest}, err, v8DigestNames)
	}
}

// v8StatementNames are the statement rules this reader already had, under its own names.
var v8StatementNames = map[string]string{
	"statement_domain_unknown": "statement_domain_not_v6",
	"statement_doubled_member": "statement_duplicate_member",
	"statement_digest_form":    "statement_digest_not_lowercase_hex",
	"statement_json":           "statement_not_json",
}

// v8StatementCases differ by case: the page has one name where this reader has one per member.
var v8StatementCases = map[string]string{
	"domain_not_a_string":     "statement_domain_not_v6",
	"statement_absent":        "statement_missing",
	"statement_not_an_object": "statement_not_object",
}

func TestV8StatementSelection(t *testing.T) {
	cases := loadV8Vectors(t).StatementSelection
	assertCount(t, "statement_selection", len(cases), 23)
	for _, c := range cases {
		if own, ok := v8StatementCases[c.Name]; ok {
			c.Rule = own
		}
		version, digest, err := selectFromExt([]byte(c.Ext))
		checkV8(t, c.v8Outcome, map[string]any{"version": int(version), "commitment_digest": digest}, err, v8StatementNames)
	}
}

func TestV8TokenBinding(t *testing.T) {
	cases := loadV8Vectors(t).TokenBinding
	assertCount(t, "token_binding", len(cases), 19)
	for _, c := range cases {
		var ms int64
		iat, ok := jsonInt64(c.Iat)
		if ok {
			ms, ok = sealTimeOf(c.DecisionID, tctEnvelope{iat: iat, jti: c.Jti})
		}
		if ok != c.Accept {
			t.Errorf("%s: bound = %v, want %v", c.Name, ok, c.Accept)
		}
		if ok {
			checkV8(t, c.v8Outcome, map[string]any{"sealed_at_ms": ms}, nil, nil)
		}
	}
}

// v8PartsResult is what readCommitmentParts gave, written as the vectors write it.
func v8PartsResult(items *CommitmentItems, requester *CommitmentRequester) map[string]any {
	out := map[string]any{}
	if items != nil {
		o := map[string]any{"digest": hex.EncodeToString(items.Digest), "critical_types": append([]uint32{}, items.CriticalTypes...)}
		if items.Raw != nil {
			o["raw"] = hex.EncodeToString(items.Raw)
		}
		out["items"] = o
	}
	if requester != nil {
		o := map[string]any{"digest": hex.EncodeToString(requester.Digest)}
		if requester.Raw != nil {
			o["raw"] = hex.EncodeToString(requester.Raw)
		}
		out["requester"] = o
	}
	return out
}

func TestV8PublicJSON(t *testing.T) {
	cases := loadV8Vectors(t).PublicJSON
	assertCount(t, "public_json", len(cases), 39)
	forms := map[string]func(json.RawMessage) ([]byte, bool){"rest": restBytes, "bundle": bundleBytes}
	for _, c := range cases {
		var items *CommitmentItems
		var requester *CommitmentRequester
		err := refuse("json_field")
		if root, ok := jsonObject(c.Fields); ok {
			items, requester, err = readCommitmentParts(root, forms[c.Form])
		}
		checkV8(t, c.v8Outcome, v8PartsResult(items, requester), err, nil)
	}
}

// v8Rest rewrites the byte members of a vector object, which are hex there, to REST's integer lists.
func v8Rest(t *testing.T, name string, v any) any {
	t.Helper()
	switch x := v.(type) {
	case map[string]any:
		for k, inner := range x {
			x[k] = v8Rest(t, k, inner)
		}
	case []any:
		for i, inner := range x {
			x[i] = v8Rest(t, "", inner)
		}
	case string:
		switch name {
		case "explanation_digest", "governing_doc_sha256", "content_digest", "signature", "signer_certificate", "rules_digest":
			return v8Ints(unhexV8(t, &x))
		case "gate", "gate_v2":
			return map[string]any{"body": v8Ints(unhexV8(t, &x))}
		case "signed_artifact":
			return v8Ints([]byte(x))
		}
	}
	return v
}

func v8Ints(b []byte) []int {
	out := make([]int, len(b))
	for i, x := range b {
		out[i] = int(x)
	}
	return out
}

func v8Entries(t *testing.T, raw json.RawMessage) []ExplanationEntry {
	t.Helper()
	list, _ := v8Rest(t, "", plainJSON(t, raw)).([]any)
	out := []ExplanationEntry{}
	r := &proofReader{}
	for _, e := range list {
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, r.entry(b))
	}
	if r.bad {
		t.Fatalf("explanation of the vector does not read: %s", raw)
	}
	return out
}

func (c v8PublicCase) proof(t *testing.T) []byte {
	t.Helper()
	fields := plainJSON(t, c.Fields).(map[string]any)
	delete(fields, "items")
	delete(fields, "requester")
	fields = v8Rest(t, "", fields).(map[string]any)
	for name, raw := range c.NewFieldsRest {
		fields[name] = raw
	}
	b, err := json.Marshal(map[string]any{"commitment": fields})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// v8Token reads a token of the vectors under its bare signing key. They carry no seal-key certificate, so the
// checks of section 7.1 cannot pass on them; those are readTCTEnvelope's.
func v8Token(signingKey []byte, token string) (CommitmentVersion, string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return 0, "", refuse("token_signature")
	}
	if header, ok := b64urlStrict(parts[0]); !ok || string(header) != `{"alg":"EdDSA","typ":"aitp-tct+jwt"}` {
		return 0, "", refuse("token_header")
	}
	payload, ok1 := b64urlStrict(parts[1])
	sig, ok2 := b64urlStrict(parts[2])
	if !ok1 || !ok2 || !ed25519VerifyStrict(ed25519.PublicKey(signingKey), []byte(parts[0]+"."+parts[1]), sig) {
		return 0, "", refuse("token_signature")
	}
	claims, ok := jsonObject(payload)
	if !ok {
		return 0, "", refuse("statement_json")
	}
	return selectFromExt(claims["ext"])
}

// v8IssuerAID is the issuer the case's own voter records name: the page pins none for them.
func v8IssuerAID(c Commitment) string {
	for _, e := range c.Explanation {
		if e.VoterVerification != nil {
			return e.VoterVerification.Issuer
		}
	}
	return "aid:pubkey:none"
}

// replay is VerifyCommitmentProof with v8Token in place of readTCTEnvelope and the jti binding.
func (c v8PublicCase) replay(t *testing.T) (map[string]any, error) {
	t.Helper()
	p, err := parseCommitmentProof("", c.proof(t))
	if err != nil {
		return nil, err
	}
	version, signed, err := v8Token(unhexV8(t, &c.SigningKey), p.tct)
	if err != nil {
		return nil, err
	}
	if err := matchProofDigest(version, signed, p.commitment); err != nil {
		return nil, err
	}
	decisionID := ""
	if c.DecisionID != nil {
		decisionID = *c.DecisionID
	}
	report, err := reportProof(version, p.commitment, v8IssuerAID(p.commitment), decisionID, nil)
	if err != nil {
		return nil, err
	}
	if !report.Verified || report.DigestVersion != "v8" {
		t.Errorf("%s: report %+v", c.Name, report)
	}
	answer := "no"
	if report.Answer {
		answer = "yes"
	}
	return map[string]any{
		"commitment_digest": signed, "content_state": string(report.ContentState),
		"answer": answer, "requester_not_shown": report.RequesterNotShown,
	}, nil
}

// checkDigestAndState checks what replay cannot reach in a case of v8Stricter: the digest and the state.
func (c v8PublicCase) checkDigestAndState(t *testing.T) {
	t.Helper()
	p, err := parseCommitmentProof("", c.proof(t))
	if err != nil {
		t.Errorf("%s: %v", c.Name, err)
		return
	}
	var want struct {
		Digest string `json:"commitment_digest"`
		State  string `json:"content_state"`
	}
	if err := json.Unmarshal(c.Result, &want); err != nil {
		t.Fatal(err)
	}
	if err := matchProofDigest(CommitmentV8, want.Digest, p.commitment); err != nil {
		t.Errorf("%s: %v", c.Name, err)
	}
	if got := contentState(p.commitment.Items); string(got) != want.State {
		t.Errorf("%s: state %s, want %s", c.Name, got, want.State)
	}
}

// v8WireOnly are the cases that exist only as protobuf bytes, which this module does not read (it has no
// generated types). The Rust reader replays them.
var v8WireOnly = []string{
	"token_not_ascii", "token_not_ascii_but_utf8", "wire_confidence_above_1", "wire_cut_off", "wire_explanation_kind_0",
	"wire_explanation_kind_7", "wire_field_number_0", "wire_group_closed_with_another_number", "wire_group_not_closed",
	"wire_text_not_utf8",
}

func TestV8PublicForm(t *testing.T) {
	cases := loadV8Vectors(t).PublicForm
	assertCount(t, "public_form", len(cases), 128)
	var wireOnly []string
	stricter := 0
	differs := maps.Clone(v8PublicRules)
	for _, c := range cases {
		if c.Fields == nil {
			wireOnly = append(wireOnly, c.Name)
			continue
		}
		got, err := c.replay(t)
		if own, ok := v8PublicRules[c.Name]; ok {
			delete(differs, c.Name)
			if own == c.Rule {
				t.Errorf("%s: listed as a difference, but the names agree", c.Name)
			}
			c.Rule = own
		}
		if own, ok := v8Stricter[c.Name]; ok {
			stricter++
			if !c.Accept || ruleOf(err) != own {
				t.Errorf("%s: %v, want this reader alone to refuse as %s", c.Name, err, own)
			}
			c.checkDigestAndState(t)
		} else {
			checkV8(t, c.v8Outcome, got, err, nil)
		}

		// Every one of these tokens lacks the seal-key certificate, so the public function accepts none.
		_, err = VerifyCommitmentProof("aid:pubkey:none", c.proof(t), CommitmentProofOptions{DecisionID: c.DecisionID})
		if err == nil {
			t.Errorf("%s: VerifyCommitmentProof accepted a token without a certificate", c.Name)
		} else if c.Accept && ruleOf(err) != "tct_unverified" {
			t.Errorf("%s: VerifyCommitmentProof refused as %s, want tct_unverified", c.Name, ruleOf(err))
		}
	}
	slices.Sort(wireOnly)
	if !slices.Equal(wireOnly, v8WireOnly) {
		t.Errorf("cases without fields: %v", wireOnly)
	}
	if stricter != len(v8Stricter) {
		t.Errorf("%d cases refused more strictly, want %d", stricter, len(v8Stricter))
	}
	if len(differs) != 0 {
		t.Errorf("listed differences that are no case: %v", differs)
	}
}

// v8PublicRules are the cases whose refusal this reader names otherwise, because the check is older than v8 and
// keeps its name in every version.
var v8PublicRules = map[string]string{
	"hidden_unknown_item_type_left_out":       "commitment_digest_mismatch",
	"hidden_held_content_left_out":            "commitment_digest_mismatch",
	"items_cut_out":                           "commitment_digest_mismatch",
	"requester_cut_out":                       "commitment_digest_mismatch",
	"items_hash_changed":                      "commitment_digest_mismatch",
	"requester_hash_changed":                  "commitment_digest_mismatch",
	"explanation_and_digest_changed":          "commitment_digest_mismatch",
	"gate_cut_out":                            "commitment_digest_mismatch",
	"selection_cut_out":                       "commitment_digest_mismatch",
	"selection_added":                         "commitment_digest_mismatch",
	"selection_other_winner":                  "commitment_digest_mismatch",
	"selection_other_weight":                  "commitment_digest_mismatch",
	"selection_other_minimum":                 "commitment_digest_mismatch",
	"selection_participants_in_another_order": "commitment_digest_mismatch",
	"selection_context_hash_left_out":         "commitment_digest_mismatch",
	"wire_last_value_counts_and_is_wrong":     "commitment_digest_mismatch",
	"wire_last_value_counts_in_a_piece":       "commitment_digest_mismatch",
	"wire_selection_second_piece_adds":        "commitment_digest_mismatch",
	"document_hash_31_bytes":                  "slot_length_not_32",
	"document_hash_empty":                     "slot_length_not_32",
	"gate_body_v1_in_the_new_field":           "gate_seal_body_unknown_version",
	"gate_body_present_but_empty":             "gate_seal_body_unknown_version",
	"selection_rules_digest_31_bytes":         "proof_malformed",
	"selection_rules_digest_empty":            "proof_malformed",
	"selection_empty_message":                 "proof_malformed",
	"gate_body_one_byte":                      "gate_v2_truncated",
	"gate_body_cut_off":                       "gate_v2_truncated",
	"gate_body_one_byte_v3":                   "gate_v3_truncated",
	"gate_body_one_byte_more":                 "gate_v2_trailing_bytes",
	"gate_body_answer_v3_without_a_unit":      "gate_v3_not_canonical",
	// The voter records of all entries are checked first, by the runtime's failure names.
	"person_entry_without_a_voter_record": "Missing",
	"person_not_signed_by_the_person":     "UnsupportedMethod",
	"person_accepted_after_the_end":       "Malformed",
	"person_reason_changed":               "BadSignature",
	"person_signed_with_another_key":      "BadSignature",
	"person_entry_on_a_delegate_answer":   "seal_unit_ref_mismatch",
	// Two rules are broken, and this reader checks the other one first.
	"order_gate_body_before_explanation": "explanation_digest_mismatch",
	"person_order_route_before_items":    "unknown_item",
}

// v8Stricter are the accepted cases this reader refuses. The page checks the bytes of a selection, of a vote and
// of a unit reference, and leaves their meaning to other pages; this reader checks both, as it does for v7.
var v8Stricter = map[string]string{
	// A vote, an objection or a ballot without a voter record.
	"explanation": "Missing", "selection_with_everything": "Missing", "person_decided_with_everything": "Missing",
	// The winner cannot be recomputed: the case has no proposals and no votes.
	"selection": "selection_malformed", "selection_defaults_left_out": "selection_malformed",
	"selection_two_weights": "selection_malformed", "selection_context_without_hash": "selection_malformed",
	"wire_selection_in_two_pieces": "selection_malformed",
	// The unit reference does not hash to the unit of the answer.
	"person_not_asked": "seal_unit_ref_mismatch",
}

// A state this reader does not know is not `complete`, so it is not an answer.
func TestV8UnknownStateIsNotComplete(t *testing.T) {
	u := loadV8Vectors(t).UnknownState
	if u.ClientReadsItAs != "not complete" || ContentState(u.State).Complete() {
		t.Errorf("%+v read as complete", u)
	}
	for _, s := range []ContentState{ContentErased, ContentUnknownItem, ContentNotShown, ContentMissing, ContentNotAvailableNow, ""} {
		if s.Complete() {
			t.Errorf("%q read as complete", s)
		}
	}
	if !ContentComplete.Complete() {
		t.Error("complete is not complete")
	}
}

// One doubled member anywhere refuses the proof, inside the two new objects too. An unknown one is ignored.
func TestV8ProofObjectsRefuseADoubledMember(t *testing.T) {
	hash := sha256.Sum256(nil)
	digest, _ := json.Marshal(v8Ints(hash[:]))
	proof := func(requester string) []byte {
		return []byte(`{"id":"i","action":"a","authority":"m","auth_method":"p","trust_basis":"t","explanation_digest":` + string(digest) +
			`,"signed_artifact":[97],"requester":` + requester + `}`)
	}
	_, err := parseCommitmentProof("", proof(`{"digest":`+string(digest)+`,"later":1}`))
	if got := ruleOfNil(err); got != "explanation_digest_mismatch" {
		t.Errorf("unknown member: %s", got)
	}
	_, err = parseCommitmentProof("", proof(`{"digest":`+string(digest)+`,"digest":`+string(digest)+`}`))
	if got := ruleOfNil(err); got != "proof_malformed" {
		t.Errorf("doubled member: %s", got)
	}
	_, err = parseCommitmentProof("", proof(`null`))
	if got := ruleOfNil(err); got != "json_field" {
		t.Errorf("null: %s", got)
	}
}

// signV8 is sealToken under a v8 statement over c.
func signV8(t *testing.T, c Commitment) (issuerAID, jws string) {
	t.Helper()
	digest, err := expectedCommitmentDigest(CommitmentV8, c)
	if err != nil {
		t.Fatal(err)
	}
	// sealToken's own statement is v5; it is replaced whole.
	return sealToken(t, Commitment{ID: c.ID}, func(o *sealOpts) {
		o.payload = func(p map[string]any) {
			p["ext"].(map[string]any)[CommitmentExtNamespace] = map[string]any{
				"type": CommitmentStatement, "commitment_digest": digest, "commitment_digest_domain": CommitmentDigestDomainV8,
			}
		}
	})
}

// The vectors' tokens carry no seal-key certificate, so the public functions are shown here on a certified one: a
// v8 decision verifies whole, and a caller that leaves its new parts out gets false, never a pass.
func TestVerifyV8UnderACertifiedSealKey(t *testing.T) {
	cases := loadV8Vectors(t).PublicForm
	i := slices.IndexFunc(cases, func(c v8PublicCase) bool { return c.Name == "raw_for_a_record_reader" })
	if i < 0 {
		t.Fatal("raw_for_a_record_reader is not in the vectors")
	}
	raw := cases[i].proof(t)
	p, err := parseCommitmentProof("", raw)
	if err != nil {
		t.Fatal(err)
	}
	whole, now := p.commitment, testIat+1
	issuerAID, jws := signV8(t, whole)
	if !VerifyTCT(issuerAID, jws, whole, now) {
		t.Fatal("a signed v8 commitment did not verify")
	}
	for name, edit := range map[string]func(*Commitment){
		"no items":     func(c *Commitment) { c.Items = nil },
		"no requester": func(c *Commitment) { c.Requester = nil },
		"neither":      func(c *Commitment) { c.Items, c.Requester = nil, nil },
		"other types":  func(c *Commitment) { c.Items = &CommitmentItems{Digest: c.Items.Digest, CriticalTypes: []uint32{99}} },
		// Signed, but its items are not shown: not_shown is never a yes (SPEC.md, "Content states").
		"items not shown": func(c *Commitment) {
			c.Items = &CommitmentItems{Digest: c.Items.Digest, CriticalTypes: c.Items.CriticalTypes}
		},
	} {
		c := whole
		edit(&c)
		if VerifyTCT(issuerAID, jws, c, now) {
			t.Errorf("%s: a v8 commitment verified", name)
		}
	}

	// A requester shown by its hash alone leaves the content complete: still a yes.
	hidden := whole
	hidden.Requester = &CommitmentRequester{Digest: whole.Requester.Digest}
	if !VerifyTCT(issuerAID, jws, hidden, now) {
		t.Error("a v8 commitment whose requester is shown by its hash did not verify")
	}

	opts := CommitmentProofOptions{NowS: &now}
	var served map[string]map[string]any
	if err := json.Unmarshal(raw, &served); err != nil {
		t.Fatal(err)
	}
	token := make([]int, len(jws)) // REST's list of byte values
	for i := range token {
		token[i] = int(jws[i])
	}
	served["commitment"]["signed_artifact"] = token
	signed, err := json.Marshal(served)
	if err != nil {
		t.Fatal(err)
	}
	report, err := VerifyCommitmentProof(issuerAID, signed, opts)
	if err != nil || !report.Verified || report.DigestVersion != "v8" {
		t.Fatalf("a signed v8 proof: %+v, %v", report, err)
	}
	if _, err := VerifyCommitmentProof(issuerAID, raw, opts); err == nil || ruleOf(err) != "tct_unverified" {
		t.Fatalf("a token without a certificate: %v", err)
	}
}

// Before v8 nothing signs the new parts, so a commitment that carries one is refused, not read without it.
func TestV8PartsAreRefusedInOlderVersions(t *testing.T) {
	none := make([]byte, 32)
	for _, version := range []CommitmentVersion{CommitmentV5, CommitmentV6, CommitmentV7} {
		for name, c := range map[string]Commitment{
			"items":     {ID: "c1", Items: &CommitmentItems{Digest: none}},
			"requester": {ID: "c1", Requester: &CommitmentRequester{Digest: none}},
		} {
			if _, err := expectedCommitmentDigest(version, c); err == nil || ruleOf(err) != "public_field_needs_v8" {
				t.Errorf("%s under %v: %v", name, version, err)
			}
		}
	}
}
