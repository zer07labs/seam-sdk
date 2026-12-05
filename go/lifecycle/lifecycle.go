// Package lifecycle holds the checked values of the decision lifecycle's request half (seam-runtime
// docs/specs/decision-lifecycle-api.v1.md, L0.5c): the typed case a gated decision is decided on (GateCase),
// the unit it belongs to (GateUnit) and decision-api's signed answer carried as its exact bytes (GateAnswer),
// plus the pairing rules of a RunDecision / Commit (CheckGateFields) and a PrepareDecision (CheckPrepare).
//
// The Go module has no session client and no generated stubs, so these are the same checks the Python and
// TS clients run before any RPC, for a caller that builds its own seam.api.v1 request from its own stubs:
//
//	gc, err := lifecycle.GateCaseFromJSON("payments", caseJSON)
//	if err != nil { ... }                       // *lifecycle.InvalidGateRequestError: never sent
//	req.GateCase = &seampb.GateCase{Domain: gc.Domain(), CaseJson: gc.CaseJSON()}
//
// Only the wire-pinned shapes are checked: the grammars, the oneofs, the UUIDv7 and v2 decision-id forms,
// and the prepare_id / decision_id pairing. The case schema, act-by and policy rules are the server's. A
// runtime that does not implement the lifecycle refuses each field with GATE_LIFECYCLE_NOT_BUILT
// (refusal.IsLifecycleNotBuilt). conformance/gate_request_vectors.json is the shared oracle.
package lifecycle

import (
	"bytes"
	"encoding/json"
	"math"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/zer07labs/seam-sdk/go/ids"
)

// CaseNumberMax is the largest number magnitude a case value may carry: 2^53 - 1.
const CaseNumberMax = (1 << 53) - 1

// BusinessEventIDMaxBytes bounds GateUnit.business_event_id: 1-256 UTF-8 bytes, used as given.
const BusinessEventIDMaxBytes = 256

var (
	domainGrammar  = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	caseKeyGrammar = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
	caseNumberMax  = big.NewInt(CaseNumberMax)
	compactMagic   = []byte{0xD2, 0x02}
)

// InvalidGateRequestError is a decision-lifecycle argument the SDK refuses before any RPC. Reason says which
// rule, in words, and never echoes a case value.
type InvalidGateRequestError struct{ Reason string }

func (e *InvalidGateRequestError) Error() string { return "invalid gate request: " + e.Reason }

func refuse(reason string) error { return &InvalidGateRequestError{Reason: reason} }

func clone(b []byte) []byte { return append([]byte(nil), b...) }

// GateCase is the typed case decision-api decides (seam.api.v1.GateCase). Build it with GateCaseFromJSON or
// NewGateCase; the zero value is not a case. It keeps a private copy of the bytes it sends.
type GateCase struct {
	domain   string
	caseJSON []byte
}

// GateCaseFromJSON checks the case's JSON object bytes and keeps them to send exactly as given (the digest is
// the server's JCS, never the client's). domain is the decision domain gate_policy names, 1-128 of
// [A-Za-z0-9._:-]. The case is one flat I-JSON object: keys 1-64 of [A-Za-z0-9_], no key twice; each value a
// non-empty string, a number of magnitude at most 2^53 - 1, or a boolean; no null, nothing nested.
func GateCaseFromJSON(domain string, caseJSON []byte) (GateCase, error) {
	if err := checkDomain(domain); err != nil {
		return GateCase{}, err
	}
	raw := clone(caseJSON)
	if err := scanFlatCase(raw); err != nil {
		return GateCase{}, err
	}
	return GateCase{domain: domain, caseJSON: raw}, nil
}

// NewGateCase checks a case map and serializes it as compact JSON (keys in sorted order). A value is a bool,
// a string, any Go integer or float type, or a json.Number; the same rules as GateCaseFromJSON apply.
func NewGateCase(domain string, c map[string]any) (GateCase, error) {
	if err := checkDomain(domain); err != nil {
		return GateCase{}, err
	}
	if c == nil {
		return GateCase{}, refuse("the case must be a JSON object")
	}
	out := make(map[string]any, len(c))
	for key, value := range c {
		if !caseKeyGrammar.MatchString(key) {
			return GateCase{}, refuse("a case key must be 1-64 characters of [A-Za-z0-9_]")
		}
		v, err := mapValue(key, value)
		if err != nil {
			return GateCase{}, err
		}
		out[key] = v
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		return GateCase{}, refuse("the case does not serialize as JSON")
	}
	return GateCase{domain: domain, caseJSON: bytes.TrimSuffix(buf.Bytes(), []byte("\n"))}, nil
}

// Domain is the decision domain (GateCase.domain).
func (c GateCase) Domain() string { return c.domain }

// CaseJSON is a fresh copy of the exact bytes sent as GateCase.case_json.
func (c GateCase) CaseJSON() []byte { return clone(c.caseJSON) }

// Equal reports whether two cases carry the same domain and send the same bytes.
func (c GateCase) Equal(o GateCase) bool {
	return c.domain == o.domain && bytes.Equal(c.caseJSON, o.caseJSON)
}

func checkDomain(domain string) error {
	if !domainGrammar.MatchString(domain) {
		return refuse("the domain must be 1-128 characters of [A-Za-z0-9._:-]")
	}
	return nil
}

func valueRefusal(key, what string) error {
	return refuse("case value " + strconv.Quote(key) + ": " + what)
}

func checkFloat(key string, f float64) error {
	if math.IsInf(f, 0) || math.IsNaN(f) || math.Abs(f) > CaseNumberMax {
		return valueRefusal(key, "a number must be finite with magnitude at most 2^53-1")
	}
	return nil
}

func checkInt(key string, n *big.Int) error {
	if new(big.Int).Abs(n).Cmp(caseNumberMax) > 0 {
		return valueRefusal(key, "a number's magnitude must be at most 2^53-1")
	}
	return nil
}

func checkString(key, s string) error {
	if s == "" {
		return valueRefusal(key, "a string must be non-empty")
	}
	if !utf8.ValidString(s) {
		return valueRefusal(key, "a string must be valid UTF-8")
	}
	return nil
}

// checkNumberLiteral applies the number rule to a JSON number literal already known to be well formed: an
// integer literal is compared exactly; any other is read as an IEEE double, which must be finite.
func checkNumberLiteral(key, lit string) error {
	if !strings.ContainsAny(lit, ".eE") {
		n, ok := new(big.Int).SetString(lit, 10)
		if !ok {
			return valueRefusal(key, "not a JSON number")
		}
		return checkInt(key, n)
	}
	// An overflow returns ±Inf (refused); an underflow returns 0, as every other port reads it.
	f, _ := strconv.ParseFloat(lit, 64)
	return checkFloat(key, f)
}

var jsonNumber = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$`)

func mapValue(key string, value any) (any, error) {
	switch v := value.(type) {
	case bool:
		return v, nil
	case string:
		return v, checkString(key, v)
	case int:
		return v, checkInt(key, big.NewInt(int64(v)))
	case int8:
		return v, checkInt(key, big.NewInt(int64(v)))
	case int16:
		return v, checkInt(key, big.NewInt(int64(v)))
	case int32:
		return v, checkInt(key, big.NewInt(int64(v)))
	case int64:
		return v, checkInt(key, big.NewInt(v))
	case uint:
		return v, checkInt(key, new(big.Int).SetUint64(uint64(v)))
	case uint8:
		return v, checkInt(key, new(big.Int).SetUint64(uint64(v)))
	case uint16:
		return v, checkInt(key, new(big.Int).SetUint64(uint64(v)))
	case uint32:
		return v, checkInt(key, new(big.Int).SetUint64(uint64(v)))
	case uint64:
		return v, checkInt(key, new(big.Int).SetUint64(v))
	case float32:
		return float64(v), checkFloat(key, float64(v))
	case float64:
		return v, checkFloat(key, v)
	case json.Number:
		if !jsonNumber.MatchString(string(v)) {
			return nil, valueRefusal(key, "a json.Number must be a JSON number literal")
		}
		return v, checkNumberLiteral(key, string(v))
	case nil:
		return nil, valueRefusal(key, "must be a non-empty string, a number or a boolean (the case has no null)")
	default:
		return nil, valueRefusal(key, "must be a non-empty string, a number or a boolean (the case is flat)")
	}
}

// scanFlatCase is a strict reader for the one shape a case may take. encoding/json cannot be used: it keeps
// the last of a repeated key and turns a lone surrogate escape into U+FFFD, and both must be refused.
func scanFlatCase(b []byte) error {
	if !utf8.Valid(b) {
		return refuse("the case bytes are not UTF-8")
	}
	s := &scanner{b: b}
	s.ws()
	if !s.eat('{') {
		return refuse("the case must be a JSON object")
	}
	seen := map[string]struct{}{}
	s.ws()
	if !s.eat('}') {
		for {
			key, err := s.str()
			if err != nil {
				return err
			}
			if _, dup := seen[key]; dup {
				return refuse("the case repeats a key (I-JSON forbids duplicates)")
			}
			seen[key] = struct{}{}
			if !caseKeyGrammar.MatchString(key) {
				return refuse("a case key must be 1-64 characters of [A-Za-z0-9_]")
			}
			s.ws()
			if !s.eat(':') {
				return refuse("the case bytes are not JSON (expected ':')")
			}
			s.ws()
			if err := s.value(key); err != nil {
				return err
			}
			s.ws()
			if s.eat('}') {
				break
			}
			if !s.eat(',') {
				return refuse("the case bytes are not JSON (expected ',' or '}')")
			}
			s.ws()
		}
	}
	s.ws()
	if s.i != len(s.b) {
		return refuse("the case bytes are not JSON (trailing content)")
	}
	return nil
}

type scanner struct {
	b []byte
	i int
}

func (s *scanner) ws() {
	for s.i < len(s.b) {
		switch s.b[s.i] {
		case ' ', '\t', '\n', '\r':
			s.i++
		default:
			return
		}
	}
}

func (s *scanner) eat(c byte) bool {
	if s.i < len(s.b) && s.b[s.i] == c {
		s.i++
		return true
	}
	return false
}

func (s *scanner) hex4() (rune, bool) {
	if s.i+4 > len(s.b) {
		return 0, false
	}
	v, err := strconv.ParseUint(string(s.b[s.i:s.i+4]), 16, 16)
	if err != nil {
		return 0, false
	}
	s.i += 4
	return rune(v), true
}

func (s *scanner) str() (string, error) {
	notJSON := refuse("the case bytes are not JSON (a malformed string)")
	if !s.eat('"') {
		return "", refuse("the case bytes are not JSON (expected a string key)")
	}
	var out strings.Builder
	for {
		if s.i >= len(s.b) {
			return "", notJSON
		}
		c := s.b[s.i]
		switch {
		case c == '"':
			s.i++
			return out.String(), nil
		case c < 0x20:
			return "", notJSON
		case c != '\\':
			out.WriteByte(c)
			s.i++
			continue
		}
		s.i++ // the backslash
		if s.i >= len(s.b) {
			return "", notJSON
		}
		e := s.b[s.i]
		s.i++
		switch e {
		case '"', '\\', '/':
			out.WriteByte(e)
		case 'b':
			out.WriteByte('\b')
		case 'f':
			out.WriteByte('\f')
		case 'n':
			out.WriteByte('\n')
		case 'r':
			out.WriteByte('\r')
		case 't':
			out.WriteByte('\t')
		case 'u':
			r, ok := s.hex4()
			if !ok {
				return "", notJSON
			}
			if utf16.IsSurrogate(r) {
				if r >= 0xDC00 || !s.eat('\\') || !s.eat('u') {
					return "", refuse("the case carries a lone surrogate, which is not valid I-JSON")
				}
				lo, ok := s.hex4()
				if !ok {
					return "", notJSON
				}
				if lo < 0xDC00 || lo > 0xDFFF {
					return "", refuse("the case carries a lone surrogate, which is not valid I-JSON")
				}
				r = utf16.DecodeRune(r, lo)
			}
			out.WriteRune(r)
		default:
			return "", notJSON
		}
	}
}

func (s *scanner) literal(word string) bool {
	if bytes.HasPrefix(s.b[s.i:], []byte(word)) {
		s.i += len(word)
		return true
	}
	return false
}

func (s *scanner) value(key string) error {
	if s.i >= len(s.b) {
		return refuse("the case bytes are not JSON (a member has no value)")
	}
	switch c := s.b[s.i]; {
	case c == '"':
		v, err := s.str()
		if err != nil {
			return err
		}
		if v == "" {
			return valueRefusal(key, "a string must be non-empty")
		}
		return nil
	case c == 't':
		if s.literal("true") {
			return nil
		}
	case c == 'f':
		if s.literal("false") {
			return nil
		}
	case c == 'n':
		if s.literal("null") {
			return valueRefusal(key, "must be a non-empty string, a number or a boolean (the case has no null)")
		}
	case c == '{' || c == '[':
		return valueRefusal(key, "must be a non-empty string, a number or a boolean (the case is flat)")
	case c == '-' || (c >= '0' && c <= '9'):
		start := s.i
		s.eat('-')
		if s.eat('0') {
			// a leading zero stands alone
		} else if !s.digits() {
			return refuse("the case bytes are not JSON (a malformed number)")
		}
		if s.eat('.') && !s.digits() {
			return refuse("the case bytes are not JSON (a malformed number)")
		}
		if s.eat('e') || s.eat('E') {
			if !s.eat('+') {
				s.eat('-')
			}
			if !s.digits() {
				return refuse("the case bytes are not JSON (a malformed number)")
			}
		}
		return checkNumberLiteral(key, string(s.b[start:s.i]))
	}
	return refuse("the case bytes are not JSON (an unknown value)")
}

func (s *scanner) digits() bool {
	start := s.i
	for s.i < len(s.b) && s.b[s.i] >= '0' && s.b[s.i] <= '9' {
		s.i++
	}
	return s.i > start
}

// GateUnit is the unit a decision belongs to (seam.api.v1.GateUnit): exactly one of business_event_id (the
// caller's business event) or unit_ref (the v2 decision id of the unit's first record, for a retry or a
// compliance of it). Build it with BusinessEvent or FirstDecision; the zero value is not a unit.
type GateUnit struct {
	businessEventID string
	unitRef         string
}

// BusinessEvent is the unit of the caller's business event id: 1-256 UTF-8 bytes, used as given.
func BusinessEvent(businessEventID string) (GateUnit, error) {
	if !utf8.ValidString(businessEventID) {
		return GateUnit{}, refuse("business_event_id is not valid UTF-8")
	}
	if n := len(businessEventID); n < 1 || n > BusinessEventIDMaxBytes {
		return GateUnit{}, refuse("business_event_id must be 1-256 UTF-8 bytes")
	}
	return GateUnit{businessEventID: businessEventID}, nil
}

// FirstDecision is the unit whose first record is the v2 decision id unitRef.
func FirstDecision(unitRef string) (GateUnit, error) {
	if err := checkV2DecisionID(unitRef, "unit_ref"); err != nil {
		return GateUnit{}, err
	}
	return GateUnit{unitRef: unitRef}, nil
}

// BusinessEventID is the unit's business_event_id, when that is its form.
func (u GateUnit) BusinessEventID() (string, bool) { return u.businessEventID, u.businessEventID != "" }

// UnitRef is the unit's unit_ref, when that is its form.
func (u GateUnit) UnitRef() (string, bool) { return u.unitRef, u.unitRef != "" }

func checkV2DecisionID(id, what string) error {
	d, err := ids.ParseDecisionID(id)
	if err != nil {
		return refuse(what + ": " + err.Error())
	}
	if d.Form != 2 {
		return refuse(what + " must be a v2 decision id dec:{tenant}:{flow_id}:{l|s<version>}:{uuidv7}")
	}
	return nil
}

func checkUUID7(id, what string) error {
	if err := ids.ValidateSessionID(id); err != nil {
		return refuse(what + ": " + err.Error())
	}
	return nil
}

// GateAnswer is decision-api's signed answer as its exact bytes (seam.api.v1.GateAnswer): exactly one of the
// full JSON form or the compact form (starting 0xD2 0x02). Presented on a commit when the runtime may no
// longer hold the prepared answer; the runtime verifies it and never trusts it. The zero value is not an
// answer.
type GateAnswer struct {
	fullJSON []byte
	compact  []byte
}

// NewFullAnswer keeps a copy of the full JSON form, which must be non-empty.
func NewFullAnswer(fullJSON []byte) (GateAnswer, error) {
	if len(fullJSON) == 0 {
		return GateAnswer{}, refuse("an answer form must be non-empty")
	}
	return GateAnswer{fullJSON: clone(fullJSON)}, nil
}

// NewCompactAnswer keeps a copy of the compact form, which must start 0xD2 0x02.
func NewCompactAnswer(compact []byte) (GateAnswer, error) {
	if len(compact) == 0 {
		return GateAnswer{}, refuse("an answer form must be non-empty")
	}
	if !bytes.HasPrefix(compact, compactMagic) {
		return GateAnswer{}, refuse("a compact answer must start 0xD2 0x02")
	}
	return GateAnswer{compact: clone(compact)}, nil
}

// FullJSON is a copy of the full JSON form, when that is the answer's form.
func (a GateAnswer) FullJSON() ([]byte, bool) { return clone(a.fullJSON), a.fullJSON != nil }

// Compact is a copy of the compact form, when that is the answer's form.
func (a GateAnswer) Compact() ([]byte, bool) { return clone(a.compact), a.compact != nil }

func (a GateAnswer) isZero() bool { return a.fullJSON == nil && a.compact == nil }

// GateFields are the Gate fields of one RunDecision or Commit. An empty string or a nil pointer is absent
// and leaves its proto field unset, so a request that sets none of them sends the bytes it sent before.
type GateFields struct {
	GateCase       *GateCase
	Unit           *GateUnit
	PrepareID      string
	PreparedAnswer *GateAnswer
	DecisionID     string
}

// CheckGateFields checks the Gate fields of a RunDecision or Commit before any RPC. DecisionID is required
// with PrepareID and absent without it (decision-lifecycle-rules.v1.md §2 check 3), PreparedAnswer only
// travels with the PrepareID it was prepared under, PrepareID is a UUIDv7 and DecisionID a v2 decision id.
// A non-nil case, unit or answer must have been built by this package.
func CheckGateFields(f GateFields) error {
	if (f.PrepareID == "") != (f.DecisionID == "") {
		return refuse("prepare_id and decision_id travel together: the commit names the decision id it was prepared under")
	}
	if f.PreparedAnswer != nil && f.PrepareID == "" {
		return refuse("prepared_answer needs the prepare_id it was prepared under")
	}
	if f.GateCase != nil && f.GateCase.domain == "" {
		return refuse("gate_case is the zero value: build it with GateCaseFromJSON or NewGateCase")
	}
	if f.Unit != nil && f.Unit.businessEventID == "" && f.Unit.unitRef == "" {
		return refuse("unit is the zero value: build it with BusinessEvent or FirstDecision")
	}
	if f.PrepareID != "" {
		if err := checkUUID7(f.PrepareID, "prepare_id"); err != nil {
			return err
		}
	}
	if f.PreparedAnswer != nil && f.PreparedAnswer.isZero() {
		return refuse("prepared_answer is the zero value: build it with NewFullAnswer or NewCompactAnswer")
	}
	if f.DecisionID != "" {
		return checkV2DecisionID(f.DecisionID, "decision_id")
	}
	return nil
}

// CheckPrepare checks the ids of a PrepareDecisionRequest and returns the ask_id to send. decisionID, when
// given, re-asks for a decision already prepared and is a v2 decision id. With no askID one is minted (a
// UUIDv7), so a resend of the same request repeats the same ask rather than making a second; send the
// returned value on every resend.
func CheckPrepare(decisionID, askID string) (string, error) {
	if decisionID != "" {
		if err := checkV2DecisionID(decisionID, "decision_id"); err != nil {
			return "", err
		}
	}
	if askID == "" {
		return ids.NewSessionID()
	}
	if err := checkUUID7(askID, "ask_id"); err != nil {
		return "", err
	}
	return askID, nil
}
