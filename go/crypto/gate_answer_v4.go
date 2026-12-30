package crypto

// The signed answer of decision-api, version 4 (`decision-api-gate-response.v4`): a full reader.
//
// It reads both forms, the full JSON one and the compact one that a record holds, checks the signature under
// keys that the caller trusts, and then every rule of the format. An answer is returned only when all of it
// holds; otherwise a *Refusal names the first rule that failed. compact_tag, compact_form, envelope, anchor,
// key_not_in_force and signature say that it is not decision-api's answer; every other name, that it is one
// nobody may use. Vectors: conformance/answer-v4/vectors.json:
//
//	leaf    = SHA-256(JCS(answer))
//	node    = SHA-256(0x01 ‖ left ‖ right)                       (the tree has the shape of RFC 6962)
//	message = "decision-api-gate-response.v4" ‖ 0x0A ‖ root[32] ‖ u8(count) ‖ be64(signed_at_ms)
//
// The compact bytes are decoded to the same answer and written as JCS again, so both forms go through the
// same checks. A model's option binds only inside the customer's signed limits.

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/zer07labs/seam-sdk/go/ids"
)

// GateAnswerV4Format is the answer's `format`, and the first bytes of the signed message.
const GateAnswerV4Format = "decision-api-gate-response.v4"

// GateCompactPrefixV4 is the first two bytes of the compact form. It is a copy: the readers use their own.
var GateCompactPrefixV4 = bytes.Clone(gateCompactPrefixV4)

var gateCompactPrefixV4 = []byte{0xD2, 0x04}

const (
	answerMaxInt      = 1<<53 - 1
	answerMaxWindowMs = 3_600_000
)

// GateAnswerKey is one key the caller trusts for answers of this tenant and env. PublicKey is 32 raw bytes.
// It is in force from NotBeforeMs until just before NotAfterMs (nil: no end).
type GateAnswerKey struct {
	KeyID       string
	PublicKey   []byte
	NotBeforeMs int64
	NotAfterMs  *int64
}

// GateAnswerContext is what the compact form leaves out, taken from the record that holds it. With a wrong
// value another answer comes out, and its signature fails.
type GateAnswerContext struct {
	Tenant    string
	Env       string
	FlowID    string
	Domain    string
	AttemptID string
}

// GateAnswerAnchor places the answer in the batch it was signed in.
type GateAnswerAnchor struct {
	LeafIndex  int64    `json:"leaf_index"`
	LeafSHA256 string   `json:"leaf_sha256"`
	Path       []string `json:"path"`
	RootSHA256 string   `json:"root_sha256"`
}

// GateAnswerSignature is decision-api's signature over the batch.
type GateAnswerSignature struct {
	RootSHA256 string `json:"root_sha256"`
	Count      int64  `json:"count"`
	SignedAtMs int64  `json:"signed_at_ms"`
	KeyID      string `json:"key_id"`
	Sig        string `json:"sig"`
}

// GateAnswerFull is the full form of an answer.
type GateAnswerFull struct {
	AnswerJCS string              `json:"answer_jcs"`
	Anchor    GateAnswerAnchor    `json:"anchor"`
	Signature GateAnswerSignature `json:"signature"`
}

// GateAnswerV4 is an answer that passed every check. Answer is the signed JSON object (its numbers are
// json.Number), Full its full form. Binds is "model", "rule" (a rule under a certificate) or "" when no
// option binds; Option is what the agent must do then.
type GateAnswerV4 struct {
	Answer    map[string]any
	Reference string
	Binds     string
	Option    string
	Full      GateAnswerFull
}

// need refuses by a panic that only recoverAnswer catches: some sixty rules, each on its own line.
func need(ok bool, rule string) {
	if !ok {
		panic(&Refusal{Rule: rule})
	}
}

func recoverAnswer(out *GateAnswerV4, err *error) {
	if p := recover(); p != nil {
		r, ok := p.(*Refusal)
		if !ok {
			panic(p)
		}
		*out, *err = GateAnswerV4{}, r
	}
}

var (
	answerKeys = strings.Fields(`format tenant env flow_id domain attempt_id ask_id prepare_id inputs_hash unit action
		outcome route_reason path instruction status explore score model_release manifest_hash model_observed
		identity_binding certificate_id config policy_digest prereg_digest lifecycle hold_reason answered_at_ms
		execute_by_ms control_gen waiting_case no_score_reason limits subject_tags`)
	answerNested = []struct {
		key   string
		names []string
	}{
		{"unit", []string{"source", "digest", "unit_key_id"}},
		{"instruction", []string{"kind", "option", "authority"}},
		{"explore", []string{"arm", "propensity_bp", "experiment_id"}},
		{"score", []string{"option", "probability", "threshold", "segment"}},
		{"config", []string{"rev", "doc_sha256"}},
		{"limits", []string{"result", "version", "key_id", "share_draw", "check_draw"}},
	}

	// The compact form's lists. Their order is part of the format, and they never grow.
	answerSources      = []string{"decision_id", "business_event_id"}
	answerActions      = []string{"automate", "advise", "route", "refused"}
	answerPaths        = []string{"certified", "explore", "interim_rule:", "model_limits"}
	answerNoScore      = []string{"scorer_failed", "rule", "draws_stopped", "refused", "not_asked"}
	answerRouteReasons = []string{
		"rule", "uncertified", "below_threshold", "cannot_tell", "option_not_automated", "drift_hold",
		"outcome_hold", "certificate_expired", "certificate_model_mismatch", "require_calibration", "cost",
		"cost_field_missing", "capacity_deferred", "model_failed", "outside_limits", "waiting_case",
	}
	answerRules       = []string{"own_rule", "follow_model", "escalate"}
	answerAuthorities = []string{"certificate", "exploration", "interim_rule", "rule", "control", "model_limits"}
	answerStatuses    = []string{"answered", "score_unavailable", "explore_skipped", "cap_exhausted", "paused", "withdrawn"}
	answerLifecycles  = []string{"setup", "settling", "certified", "held", "lapsed"}
	answerHolds       = []string{"outcome_hold", "drift_hold"}
	answerBindings    = []string{"pinned", "alias", "unobservable"}
	answerResults     = []string{
		"inside", "no_limits", "not_checked", "other_release", "answer_not_allowed", "below_bar", "over_amount",
		"amount_unreadable", "outside_share", "held_back",
	}

	// The actions a status word may stand with. A word that is not here is accepted, except on automate.
	answerStatusActions = map[string][]string{
		"answered": {"automate", "advise", "route"}, "score_unavailable": {"advise"}, "explore_skipped": {"advise"},
		"cap_exhausted": {"advise"}, "paused": {"refused"}, "withdrawn": {"refused"},
	}
)

type valueForm func(any) bool

func matching(pattern string) valueForm {
	rx := regexp.MustCompile(`^(?:` + pattern + `)$`)
	return func(x any) bool { s, ok := x.(string); return ok && rx.MatchString(s) }
}

func wordOf(words ...string) valueForm {
	return func(x any) bool { s, ok := x.(string); return ok && slices.Contains(words, s) }
}

func orNull(f valueForm) valueForm { return func(x any) bool { return x == nil || f(x) } }

// intOf reads an integer that is written without a fraction, from 0 to 2^53-1.
func intOf(x any) (int64, bool) {
	n, ok := x.(json.Number)
	if !ok {
		return 0, false
	}
	v, err := strconv.ParseInt(string(n), 10, 64)
	return v, err == nil && v >= 0 && v <= answerMaxInt
}

func intFrom(low, top int64) valueForm {
	return func(x any) bool { v, ok := intOf(x); return ok && low <= v && v <= top }
}

func shareOf(x any) (float64, bool) {
	n, ok := x.(json.Number)
	if !ok {
		return 0, false
	}
	v, err := strconv.ParseFloat(string(n), 64)
	return v, err == nil && v >= 0 && v <= 1
}

func isShare(x any) bool { _, ok := shareOf(x); return ok }

func isLabel(x any) bool {
	s, ok := x.(string)
	return ok && s != "" && utf8.ValidString(s) && utf8.RuneCountInString(s) <= 128 && !strings.ContainsFunc(s, unicode.IsControl)
}

func isInterim(path string) bool { return strings.HasPrefix(path, "interim_rule:") }

func isPath(x any) bool {
	s, ok := x.(string)
	return ok && (s == "certified" || s == "explore" || s == "model_limits" || isInterim(s) && isReason(s[len("interim_rule:"):]))
}

func isText(x any) bool { _, ok := x.(string); return ok }

func isDraw(x any) bool {
	d, _ := x.(map[string]any)
	return x == nil || intFrom(0, 9999)(d["value"]) && intFrom(0, 10000)(d["rate_bp"])
}

func isTexts(x any) bool {
	list, ok := x.([]any)
	return ok && !slices.ContainsFunc(list, func(t any) bool { return !isText(t) })
}

var (
	isID        = matching(`[A-Za-z0-9._:-]{1,128}`)
	isReason    = matching(`[a-z][a-z0-9_]{0,63}`)
	isHashText  = matching(`sha256:[0-9a-f]{64}`)
	isUUID7     = matching(`[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}`)
	isPersonTag = matching(`hmac-sha256:[0-9a-f]{8}:[0-9a-f]{64}`)
	isAnswerKey = matching(`ed25519:[0-9a-f]{16}`)
	isInt       = intFrom(0, answerMaxInt)

	answerForms = []struct {
		name string
		good valueForm
	}{
		{"tenant", isID},
		{"env", wordOf("live", "sandbox")},
		{"flow_id", isID},
		{"domain", isID},
		{"attempt_id", isID},
		{"ask_id", isUUID7},
		{"prepare_id", orNull(isUUID7)},
		{"inputs_hash", isHashText},
		{"unit.source", wordOf(answerSources...)},
		{"unit.digest", matching(`[0-9a-f]{64}`)},
		{"unit.unit_key_id", orNull(matching(`[0-9a-f]{8}`))},
		{"action", wordOf(answerActions...)},
		{"outcome", orNull(isLabel)},
		{"route_reason", orNull(isReason)},
		{"path", orNull(isPath)},
		{"instruction.kind", wordOf(instructionKinds...)},
		{"instruction.option", orNull(isLabel)},
		{"instruction.authority", isReason},
		{"status", isReason},
		{"explore.arm", wordOf(exploreArms...)},
		{"explore.propensity_bp", intFrom(1, 9999)},
		{"explore.experiment_id", isID},
		{"score.option", isLabel},
		{"score.probability", isShare},
		{"score.threshold", orNull(isShare)},
		{"score.segment", orNull(isLabel)},
		{"model_release", orNull(isHashText)},
		{"manifest_hash", orNull(isHashText)},
		{"model_observed", orNull(isLabel)},
		{"identity_binding", orNull(isReason)},
		{"certificate_id", orNull(isHashText)},
		{"config.rev", isInt},
		{"config.doc_sha256", isHashText},
		{"policy_digest", isHashText},
		{"prereg_digest", orNull(isHashText)},
		{"lifecycle", isReason},
		{"hold_reason", orNull(isReason)},
		{"answered_at_ms", isInt},
		{"execute_by_ms", isInt},
		{"control_gen", isInt},
		{"waiting_case", orNull(isText)},
		{"no_score_reason", orNull(wordOf(answerNoScore...))},
		{"limits.result", isReason},
		{"limits.version", orNull(isInt)},
		{"limits.key_id", orNull(matching(`hmac-sha256:[0-9a-f]{16}`))},
		{"limits.share_draw", isDraw},
		{"limits.check_draw", isDraw},
		{"subject_tags", isTexts},
	}
)

func hasExactly(m map[string]any, names []string) bool {
	for _, k := range names {
		if _, ok := m[k]; !ok {
			return false
		}
	}
	return len(m) == len(names)
}

func checkAnswerShape(a map[string]any) {
	need(a["format"] == GateAnswerV4Format, "format")
	need(hasExactly(a, answerKeys), "answer_keys")
	nested := func(x any, names []string) {
		m, ok := x.(map[string]any)
		need(ok, "answer_value")
		need(hasExactly(m, names), "answer_keys")
	}
	for _, n := range answerNested {
		if a[n.key] != nil || n.key != "explore" && n.key != "score" {
			nested(a[n.key], n.names)
		}
	}
	for _, k := range []string{"share_draw", "check_draw"} {
		if d := a["limits"].(map[string]any)[k]; d != nil {
			nested(d, []string{"value", "rate_bp"})
		}
	}
	for _, f := range answerForms {
		x := a[f.name]
		if top, sub, ok := strings.Cut(f.name, "."); ok {
			m, _ := a[top].(map[string]any)
			if m == nil {
				continue // explore or score, null
			}
			x = m[sub]
		}
		need(f.good(x), "answer_value")
	}
}

// answerView reads the fields of an answer whose shape is checked. A null text is "", which no form allows
// but waiting_case's.
type answerView struct{ m map[string]any }

func (v answerView) str(k string) string { s, _ := v.m[k].(string); return s }
func (v answerView) num(k string) int64  { n, _ := intOf(v.m[k]); return n }
func (v answerView) sub(k string) answerView {
	m, _ := v.m[k].(map[string]any)
	return answerView{m}
}
func (v answerView) there(keys ...string) bool {
	return !slices.ContainsFunc(keys, func(k string) bool { return v.m[k] == nil })
}
func (v answerView) gone(keys ...string) bool {
	return !slices.ContainsFunc(keys, func(k string) bool { return v.m[k] != nil })
}

func checkAnswerAction(a answerView) {
	ins, path, life := a.sub("instruction"), a.str("path"), a.str("lifecycle")
	kind, authority := ins.str("kind"), ins.str("authority")
	// Where nothing binds, a word that the format does not name is accepted.
	by := func(known ...string) bool {
		return slices.Contains(known, authority) || !slices.Contains(answerAuthorities, authority)
	}
	need(ins.there("option") == (kind == "option"), "action")
	var ok bool
	switch a.str("action") {
	case "automate":
		var states []string
		switch path {
		case "certified":
			states = []string{"certified"}
		case "explore":
			states = []string{"settling"}
		case "model_limits":
			states = []string{"setup", "settling", "certified", "lapsed"}
		}
		ok = kind == "option" && a.there("outcome") && a.gone("route_reason") &&
			ins.str("option") == a.str("outcome") && slices.Contains(states, life) &&
			(authority == "model_limits" || authority == "certificate" && path == "certified") &&
			(path == "certified") == a.there("certificate_id")
	case "advise":
		ok = isInterim(path) && a.gone("outcome", "route_reason", "certificate_id")
		if kind == "option" {
			ok = ok && authority == "model_limits" && path == "interim_rule:follow_model" && life != "held"
		} else {
			ok = ok && kind == "delegate" && by("interim_rule")
		}
	case "route":
		ok = kind == "escalate" && a.there("route_reason") && a.gone("outcome", "certificate_id") &&
			(isInterim(path) && by("interim_rule") || a.gone("path") && by("certificate", "rule"))
	case "refused":
		ok = kind == "refuse" && by("control") &&
			a.gone("outcome", "route_reason", "path", "certificate_id", "score", "explore")
	}
	need(ok, "action")
}

func checkAnswerLimits(a answerView) {
	const rule = "limits"
	lim, scored := a.sub("limits"), a.there("score")
	result, share := lim.str("result"), lim.sub("share_draw")
	need((result == "not_checked") == !scored, rule)
	switch result {
	case "no_limits":
		need(lim.gone("version"), rule)
	case "not_checked":
	default:
		need(lim.there("version"), rule)
	}
	need(lim.gone("version") || lim.num("version") <= a.sub("config").num("rev"), rule)
	switch result {
	case "inside", "held_back", "outside_share":
		need(lim.there("share_draw"), rule)
		need((share.num("value") < share.num("rate_bp")) == (result != "outside_share"), rule)
	case "no_limits", "not_checked":
		need(lim.gone("share_draw"), rule)
	}
	need(lim.there("check_draw") == (result == "inside"), rule)
	need(lim.there("key_id") == lim.there("share_draw"), rule)
	if result == "inside" || result == "below_bar" {
		score := a.sub("score")
		need(score.there("threshold"), rule)
		p, _ := shareOf(score.m["probability"])
		bar, _ := shareOf(score.m["threshold"])
		need((p >= bar) == (result == "inside"), rule)
	}
	if a.str("route_reason") == "outside_limits" {
		need(!slices.Contains([]string{"inside", "no_limits", "not_checked", "held_back"}, result), rule)
	}
}

// namedCase is the tenant, flow and placement of a decision id.
func namedCase(id string) []string {
	d, err := ids.ParseDecisionID(id)
	need(err == nil && d.Form == 2, "waiting_case")
	return strings.Split(id, ":")[1:4]
}

func checkAnswerWaitingCase(a answerView) {
	const rule = "waiting_case"
	if a.gone("waiting_case") {
		need(a.str("route_reason") != "waiting_case", rule)
		return
	}
	named, action := namedCase(a.str("waiting_case")), a.str("action")
	need(named[0] == a.str("tenant") && named[1] == a.str("flow_id"), rule)
	need(slices.Equal(named, namedCase(a.str("attempt_id"))), rule)
	need(action == "route" || action == "refused", rule)
	if action == "route" {
		need(a.str("route_reason") == "waiting_case" && a.sub("instruction").str("authority") == "rule" &&
			a.gone("path", "score", "explore", "model_release") && a.str("no_score_reason") == "not_asked", rule)
	}
}

// checkAnswer is every rule on the answer itself, in the format's order. It returns what binds.
func checkAnswer(m map[string]any, signedAtMs int64) string {
	checkAnswerShape(m)
	a := answerView{m}
	action, status, life := a.str("action"), a.str("status"), a.str("lifecycle")
	why, reason, scored := a.str("no_score_reason"), a.str("route_reason"), a.there("score")
	ins, answered, executeBy := a.sub("instruction"), a.num("answered_at_ms"), a.num("execute_by_ms")

	need(answered < executeBy && executeBy-answered <= answerMaxWindowMs, "time_order")
	need(answered <= signedAtMs && signedAtMs < executeBy, "time_order")
	need(a.sub("unit").gone("unit_key_id") == (a.sub("unit").str("source") == "decision_id"), "unit")
	checkAnswerAction(a)

	allowed, known := answerStatusActions[status]
	need(slices.Contains(allowed, action) || !known && action != "automate", "status")
	need(status != "score_unavailable" || ins.str("kind") == "delegate" && !scored, "status")
	need(a.there("prereg_digest") == (life == "settling"), "status")
	need(a.there("hold_reason") == (life == "held"), "status")

	arm := a.sub("explore").str("arm")
	need(arm == "" || life == "settling", "explore")
	drawn := a.str("path") == "explore" || action == "advise" && (status == "explore_skipped" || status == "cap_exhausted")
	need(drawn == (arm == "explore"), "explore")
	need(arm != "control" || action == "advise" || action == "route", "explore")

	failedOrNotAsked := why == "scorer_failed" || why == "not_asked"
	need(a.there("manifest_hash") == scored && (scored || a.gone("model_observed")), "score")
	if scored {
		need(a.there("model_release"), "score")
	} else {
		need(a.gone("model_release") || failedOrNotAsked, "score")
	}
	need(a.there("identity_binding") == a.there("model_release"), "score")

	const noScore = "no_score_reason"
	need((why == "") == scored, noScore)
	need((why == "refused") == (action == "refused"), noScore)
	need(status != "score_unavailable" || failedOrNotAsked, noScore)
	need(action != "automate" || scored || why == "rule", noScore)
	need(reason != "rule" || why == "rule", noScore)
	need(action != "route" || (why == "scorer_failed") == (reason == "model_failed"), noScore)

	checkAnswerLimits(a)

	// A model's option binds only inside the customer's limits: all three together, or none of them.
	option := ins.str("kind") == "option"
	byModel := option && scored
	need(byModel == (ins.str("authority") == "model_limits"), "model_option")
	need(byModel == (a.sub("limits").str("result") == "inside"), "model_option")
	need(!byModel || ins.str("option") == a.sub("score").str("option"), "model_option")

	checkAnswerWaitingCase(a)
	last := ""
	tags, _ := m["subject_tags"].([]any)
	need(len(tags) <= 16, "subject_tags")
	for _, t := range tags {
		tag, _ := t.(string)
		need(isPersonTag(tag) && last < tag, "subject_tags")
		last = tag
	}
	switch {
	case byModel:
		return "model"
	case option:
		return "rule"
	}
	return ""
}

// jcsNumber prints a double as ES6 does (RFC 8785, 3.2.2.3).
func jcsNumber(x float64) string {
	if x == 0 {
		return "0"
	}
	mantissa, exp, _ := strings.Cut(strconv.FormatFloat(math.Abs(x), 'e', -1, 64), "e")
	digits := strings.Replace(mantissa, ".", "", 1)
	e, _ := strconv.Atoi(exp)
	k, n, sign := len(digits), e+1, ""
	if x < 0 {
		sign = "-"
	}
	switch {
	case k <= n && n <= 21:
		return sign + digits + strings.Repeat("0", n-k)
	case 0 < n && n <= 21:
		return sign + digits[:n] + "." + digits[n:]
	case -6 < n && n <= 0:
		return sign + "0." + strings.Repeat("0", -n) + digits
	}
	if k > 1 {
		digits = digits[:1] + "." + digits[1:]
	}
	return fmt.Sprintf("%s%se%+d", sign, digits, e)
}

func jcsString(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"', '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '\b':
			b.WriteString(`\b`)
		case '\t':
			b.WriteString(`\t`)
		case '\n':
			b.WriteString(`\n`)
		case '\f':
			b.WriteString(`\f`)
		case '\r':
			b.WriteString(`\r`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// jcsWrite writes a decoded JSON value (numbers as json.Number) in the canonical form of RFC 8785.
func jcsWrite(b *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case string:
		jcsString(b, x)
	case json.Number:
		f, err := strconv.ParseFloat(string(x), 64)
		if err != nil {
			return err
		}
		b.WriteString(jcsNumber(f))
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := jcsWrite(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, func(p, q string) int {
			return slices.Compare(utf16.Encode([]rune(p)), utf16.Encode([]rune(q)))
		})
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			jcsString(b, k)
			b.WriteByte(':')
			if err := jcsWrite(b, x[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("%T is not JSON", v)
	}
	return nil
}

func answerNode(left, right []byte) []byte {
	h := sha256.New()
	h.Write([]byte{1})
	h.Write(left)
	h.Write(right)
	return h.Sum(nil)
}

// answerRoot is the root that an audit path leads to (RFC 9162, 2.1.3.2), or nil when its length is wrong.
func answerRoot(leaf []byte, index, count int64, path [][]byte) []byte {
	i, last, at := index, count-1, leaf
	for _, p := range path {
		if last == 0 {
			return nil
		}
		if i&1 == 1 || i == last {
			at = answerNode(p, at)
			for i&1 == 0 && i != 0 {
				i, last = i>>1, last>>1
			}
		} else {
			at = answerNode(at, p)
		}
		i, last = i>>1, last>>1
	}
	if last != 0 {
		return nil
	}
	return at
}

func hashText(b []byte) string { return "sha256:" + hex.EncodeToString(b) }

// verifyAnswer checks the key, the signature, then the answer. The anchor of full is already checked
// against root.
func verifyAnswer(full GateAnswerFull, root, sig []byte, keys []GateAnswerKey) GateAnswerV4 {
	s := full.Signature
	var v any
	dec := json.NewDecoder(strings.NewReader(full.AnswerJCS))
	dec.UseNumber()
	err := dec.Decode(&v)
	a, _ := v.(map[string]any)
	at, readable := intOf(a["answered_at_ms"])
	i := slices.IndexFunc(keys, func(k GateAnswerKey) bool { return k.KeyID == s.KeyID })
	need(i >= 0 && err == nil && readable, "key_not_in_force")
	key := keys[i]
	need(key.NotBeforeMs <= at && (key.NotAfterMs == nil || at < *key.NotAfterMs), "key_not_in_force")

	if s.Count < 1 || s.Count > math.MaxUint8 { // both forms are checked before; here for the conversion below
		panic(&Refusal{Rule: "envelope"})
	}
	message := append([]byte(GateAnswerV4Format+"\n"), root...)
	message = append(message, byte(s.Count))
	message = binary.BigEndian.AppendUint64(message, uint64(s.SignedAtMs))
	need(ed25519VerifyStrict(key.PublicKey, message, sig), "signature")

	// A doubled key, a space, a text after the value or a number in another form does not come back as the
	// same text.
	var canonical bytes.Buffer
	err = jcsWrite(&canonical, a)
	need(err == nil && canonical.String() == full.AnswerJCS, "answer_json")
	binds := checkAnswer(a, s.SignedAtMs)
	return GateAnswerV4{
		Answer:    a,
		Reference: "decision-api:" + full.Anchor.LeafSHA256,
		Binds:     binds,
		Option:    answerView{a}.sub("instruction").str("option"),
		Full:      full,
	}
}

// ReadGateAnswerV4 reads the full form, the JSON {"answer_jcs", "anchor", "signature"}. keys are the ones the
// caller trusts for this tenant and env. Every refusal is a *Refusal.
func ReadGateAnswerV4(full []byte, keys []GateAnswerKey) (out GateAnswerV4, err error) {
	defer recoverAnswer(&out, &err)
	const rule = "envelope"
	need(strictJSON(full), rule)
	var f map[string]any
	dec := json.NewDecoder(bytes.NewReader(full))
	dec.UseNumber()
	need(dec.Decode(&f) == nil && hasExactly(f, []string{"answer_jcs", "anchor", "signature"}), rule)
	text, isString := f["answer_jcs"].(string)
	an, _ := f["anchor"].(map[string]any)
	s, _ := f["signature"].(map[string]any)
	need(isString && hasExactly(an, []string{"leaf_index", "leaf_sha256", "path", "root_sha256"}), rule)
	need(hasExactly(s, []string{"root_sha256", "count", "signed_at_ms", "key_id", "sig"}), rule)
	need(isHashText(an["leaf_sha256"]) && isHashText(an["root_sha256"]) && isHashText(s["root_sha256"]), rule)
	path, isList := an["path"].([]any)
	need(isList && len(path) <= 8 && intFrom(1, 255)(s["count"]), rule)
	av, sv := answerView{an}, answerView{s}
	need(intFrom(0, sv.num("count")-1)(an["leaf_index"]) && isInt(s["signed_at_ms"]) && isAnswerKey(s["key_id"]), rule)
	sig, good := b64urlStrict(sv.str("sig"))
	need(good && len(sig) == 64, rule)
	read := GateAnswerFull{
		AnswerJCS: text,
		Anchor: GateAnswerAnchor{
			LeafIndex: av.num("leaf_index"), LeafSHA256: av.str("leaf_sha256"), Path: []string{},
			RootSHA256: av.str("root_sha256"),
		},
		Signature: GateAnswerSignature{
			RootSHA256: sv.str("root_sha256"), Count: sv.num("count"), SignedAtMs: sv.num("signed_at_ms"),
			KeyID: sv.str("key_id"), Sig: sv.str("sig"),
		},
	}
	steps := make([][]byte, 0, len(path))
	for _, p := range path {
		need(isHashText(p), rule)
		step := p.(string)
		raw, _ := hex.DecodeString(step[len("sha256:"):])
		read.Anchor.Path, steps = append(read.Anchor.Path, step), append(steps, raw)
	}

	leaf := sha256.Sum256([]byte(text))
	need(hashText(leaf[:]) == read.Anchor.LeafSHA256, "anchor")
	root := answerRoot(leaf[:], read.Anchor.LeafIndex, read.Signature.Count, steps)
	need(root != nil && hashText(root) == read.Anchor.RootSHA256 && read.Anchor.RootSHA256 == read.Signature.RootSHA256, "anchor")
	return verifyAnswer(read, root, sig, keys), nil
}

// answerCursor reads the compact form's values. Anything that has a second spelling is compact_form.
type answerCursor struct {
	b []byte
	i int
}

const compactForm = "compact_form"

func (c *answerCursor) take(n int64) []byte {
	need(n <= int64(len(c.b)-c.i), compactForm)
	out := c.b[c.i : c.i+int(n)]
	c.i += int(n)
	return out
}

func (c *answerCursor) u8() int64  { return int64(c.take(1)[0]) }
func (c *answerCursor) u16() int64 { return int64(binary.BigEndian.Uint16(c.take(2))) }

func (c *answerCursor) varint() int64 {
	var v int64
	for k := 0; k < 8; k++ {
		x := c.u8()
		v |= (x & 0x7F) << (7 * k)
		if x < 0x80 {
			need((k == 0 || x != 0) && v <= answerMaxInt, compactForm)
			return v
		}
	}
	panic(&Refusal{Rule: compactForm})
}

func (c *answerCursor) text() string {
	raw := c.take(c.varint())
	need(len(raw) > 0 && utf8.Valid(raw), compactForm)
	return string(raw)
}

func (c *answerCursor) pick(words []string) string {
	i := c.u8()
	need(i < int64(len(words)), compactForm)
	return words[i]
}

func (c *answerCursor) sym(words []string) string {
	i := c.u8()
	if i != 0xFF {
		need(i < int64(len(words)), compactForm)
		return words[i]
	}
	word := c.text()
	need(!slices.Contains(words, word), compactForm)
	return word
}

func (c *answerCursor) hex(n int64) string { return hex.EncodeToString(c.take(n)) }
func (c *answerCursor) hash() string       { return "sha256:" + c.hex(32) }
func (c *answerCursor) number() any        { return answerInt(c.varint()) }

func answerInt(v int64) json.Number { return json.Number(strconv.FormatInt(v, 10)) }

func (c *answerCursor) uuid() string {
	h := c.hex(16)
	text := h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
	need(isUUID7(text), compactForm)
	return text
}

func (c *answerCursor) share() json.Number {
	x := math.Float64frombits(binary.BigEndian.Uint64(c.take(8)))
	need(x >= 0 && x <= 1 && !math.Signbit(x), compactForm)
	return json.Number(jcsNumber(x))
}

func (c *answerCursor) draw() any {
	value := answerInt(c.u16())
	return map[string]any{"value": value, "rate_bp": answerInt(c.u16())}
}

// when reads a value that is there only when its bit says so.
func when(there bool, read func() any) any {
	if !there {
		return nil
	}
	return read()
}

func decodeCompactAnswer(compact []byte, ctx GateAnswerContext) (GateAnswerFull, []byte, []byte) {
	need(bytes.HasPrefix(compact, gateCompactPrefixV4), "compact_tag")
	c := &answerCursor{b: compact, i: len(gateCompactPrefixV4)}
	bits := c.u16()
	has := func(n int) bool { return bits>>n&1 == 1 }
	scored := has(5)
	need(!has(14) && (scored && !has(13) || !scored && !has(6) && !has(7) && !has(12)), compactForm)
	text := func() any { return c.text() }
	hash := func() any { return c.hash() }
	uuid := func() any { return c.uuid() }
	share := func() any { return c.share() }
	sym := func(words []string) func() any { return func() any { return c.sym(words) } }

	// The order of the reads below is the order of the bytes.
	a := map[string]any{
		"format": GateAnswerV4Format, "tenant": ctx.Tenant, "env": ctx.Env, "flow_id": ctx.FlowID,
		"domain": ctx.Domain, "attempt_id": ctx.AttemptID,
	}
	a["ask_id"] = c.uuid()
	a["prepare_id"] = when(has(0), uuid)
	a["inputs_hash"] = c.hash()
	unit := map[string]any{"source": c.pick(answerSources)}
	unit["digest"] = c.hex(32)
	unit["unit_key_id"] = when(unit["source"] == "business_event_id", func() any { return c.hex(4) })
	a["unit"] = unit
	a["action"] = c.pick(answerActions)
	a["outcome"] = when(has(1), text)
	a["route_reason"] = when(has(2), sym(answerRouteReasons))
	a["path"] = when(has(3), func() any {
		path := c.pick(answerPaths)
		if isInterim(path) {
			path += c.sym(answerRules)
			need(isPath(path), compactForm)
		}
		return path
	})
	ins := map[string]any{"kind": c.pick(instructionKinds)}
	ins["option"] = when(has(11), text)
	ins["authority"] = c.sym(answerAuthorities)
	a["instruction"] = ins
	a["status"] = c.sym(answerStatuses)
	a["explore"] = when(has(4), func() any {
		x := map[string]any{"arm": c.pick(exploreArms)}
		x["propensity_bp"] = answerInt(c.u16())
		x["experiment_id"] = c.text()
		return x
	})
	a["score"] = when(scored, func() any {
		x := map[string]any{"option": c.text()}
		x["probability"] = c.share()
		x["threshold"] = when(has(6), share)
		x["segment"] = when(has(7), text)
		return x
	})
	a["model_release"] = when(scored || has(13), hash)
	a["manifest_hash"] = when(scored, hash)
	a["model_observed"] = when(has(12), text)
	a["identity_binding"] = when(scored || has(13), sym(answerBindings))
	a["certificate_id"] = when(has(8), hash)
	config := map[string]any{"rev": c.number()}
	config["doc_sha256"] = c.hash()
	a["config"] = config
	a["policy_digest"] = c.hash()
	a["prereg_digest"] = when(has(9), hash)
	a["lifecycle"] = c.sym(answerLifecycles)
	a["hold_reason"] = when(has(10), sym(answerHolds))
	answered := c.varint()
	executeBy := answered + c.varint()
	a["answered_at_ms"], a["execute_by_ms"] = answerInt(answered), answerInt(executeBy)
	a["control_gen"] = c.number()
	a["waiting_case"] = when(has(15), text)
	a["no_score_reason"] = when(!scored, func() any { return c.pick(answerNoScore) })
	lim := map[string]any{"result": c.sym(answerResults)}
	parts := c.u8()
	need(parts < 16, compactForm)
	lim["version"] = when(parts&1 != 0, c.number)
	lim["key_id"] = when(parts&2 != 0, func() any { return "hmac-sha256:" + c.hex(8) })
	lim["share_draw"] = when(parts&4 != 0, c.draw)
	lim["check_draw"] = when(parts&8 != 0, c.draw)
	a["limits"] = lim
	tags := []any{}
	for range c.u8() {
		number := c.hex(4)
		tags = append(tags, "hmac-sha256:"+number+":"+c.hex(32))
	}
	a["subject_tags"] = tags

	index := c.u8()
	steps, path := [][]byte{}, []string{}
	for range c.u8() {
		step := c.take(32)
		steps, path = append(steps, step), append(path, hashText(step))
	}
	count := c.u8()
	signedAt := answered + c.varint()
	keyID := "ed25519:" + c.hex(8)
	sig := c.take(64)
	need(c.i == len(c.b) && index < count && max(signedAt, executeBy) <= answerMaxInt, compactForm)

	var jcs bytes.Buffer
	need(jcsWrite(&jcs, a) == nil && utf8.Valid(jcs.Bytes()), compactForm)
	leaf := sha256.Sum256(jcs.Bytes())
	root := answerRoot(leaf[:], index, count, steps)
	need(len(steps) <= 8 && root != nil, compactForm)
	return GateAnswerFull{
		AnswerJCS: jcs.String(),
		Anchor:    GateAnswerAnchor{LeafIndex: index, LeafSHA256: hashText(leaf[:]), Path: path, RootSHA256: hashText(root)},
		Signature: GateAnswerSignature{
			RootSHA256: hashText(root), Count: count, SignedAtMs: signedAt, KeyID: keyID, Sig: b64urlNoPad(sig),
		},
	}, root, sig
}

// ReadCompactGateAnswerV4 reads the compact form, the bytes under Gate block tag 0x04. ctx is what the record
// says; keys are the ones the caller trusts for this tenant and env. Every refusal is a *Refusal.
func ReadCompactGateAnswerV4(compact []byte, ctx GateAnswerContext, keys []GateAnswerKey) (out GateAnswerV4, err error) {
	defer recoverAnswer(&out, &err)
	full, root, sig := decodeCompactAnswer(compact, ctx)
	return verifyAnswer(full, root, sig, keys), nil
}

// ── the answer in a sealed record ───────────────────────────────────────────

const (
	// GateBlockTagDecisionAPIV4 is tag 0x04: the payload is the compact form of an answer v4.
	GateBlockTagDecisionAPIV4 = 0x04
	// GateBlockTagTest is tag 0xFF: test and fixture blocks only.
	GateBlockTagTest = 0xFF
)

// InstructionKinds are the `instruction.kind` words. It is a copy: the readers use their own, whose order is part of
// the compact form.
var InstructionKinds = append([]string(nil), instructionKinds...)

var instructionKinds = []string{"delegate", "option", "escalate", "refuse"}

// ExploreArms are the `explore.arm` words, a copy too.
var ExploreArms = append([]string(nil), exploreArms...)

var exploreArms = []string{"explore", "control"}

// GateAnswerFacts are what a record's own rules, or a reader of the record, need of its answer. UnitKeyID is
// set only for a business_event_id unit. ExploreArm is "" when the answer carries no explore. RevealedDraw is a
// draw that was acted on: action automate, path explore and arm explore.
type GateAnswerFacts struct {
	InputsHash   [32]byte
	UnitSource   string // "decision_id" | "business_event_id"
	UnitDigest   [32]byte
	UnitKeyID    *string
	PolicyDigest [32]byte
	PrepareID    *string // lowercase hyphenated UUID text
	Explore      bool
	Instruction  string // an InstructionKinds word
	ExploreArm   string // an ExploreArms word, or ""
	RevealedDraw bool
	// ByExploration: the answer's authority is `exploration`, with or without an explore part.
	ByExploration bool
}

// SealableAnswer is the compact answer of an answered Gate body, by its block tag: tag 0x04 with a payload that
// starts 0xD2 0x04. It refuses gate_block_not_answered, gate_block_tag04_prefix (tag 4, another start),
// gate_block_tag_retired (2 and 3: older answers, which nobody reads any more), gate_block_tag_test (0xFF) and
// gate_block_tag_unassigned.
func SealableAnswer(g GateBodyV2) ([]byte, error) {
	if g.Status != "answered" || g.Payload == nil {
		return nil, refuse("gate_block_not_answered")
	}
	switch g.Tag {
	case GateBlockTagDecisionAPIV4:
		if !bytes.HasPrefix(g.Payload, gateCompactPrefixV4) {
			return nil, refuse("gate_block_tag04_prefix")
		}
		return g.Payload, nil
	case 2, 3:
		return nil, refuse("gate_block_tag_retired")
	case GateBlockTagTest:
		return nil, refuse("gate_block_tag_test")
	default:
		return nil, refuse("gate_block_tag_unassigned")
	}
}

// CompactAnswerFacts are the facts of a compact answer whose form is right (compact_tag, compact_form); any
// other is answer_unreadable. It does not say that the answer is decision-api's or may be used: its signature
// and its other rules are ReadCompactGateAnswerV4's, and the verdict on a record does not hang on them.
func CompactAnswerFacts(payload []byte) (GateAnswerFacts, error) {
	m, err := compactAnswerObject(payload)
	if err != nil {
		return GateAnswerFacts{}, refuse("answer_unreadable")
	}
	a := answerView{m}
	unit, ins, arm := a.sub("unit"), a.sub("instruction"), a.sub("explore").str("arm")
	hash := func(text string) (out [32]byte) {
		_, _ = hex.Decode(out[:], []byte(strings.TrimPrefix(text, "sha256:")))
		return out
	}
	text := func(x any) *string {
		if s, ok := x.(string); ok {
			return &s
		}
		return nil
	}
	return GateAnswerFacts{
		InputsHash:    hash(a.str("inputs_hash")),
		UnitSource:    unit.str("source"),
		UnitDigest:    hash(unit.str("digest")),
		UnitKeyID:     text(unit.m["unit_key_id"]),
		PolicyDigest:  hash(a.str("policy_digest")),
		PrepareID:     text(m["prepare_id"]),
		Explore:       arm != "",
		Instruction:   ins.str("kind"),
		ExploreArm:    arm,
		RevealedDraw:  a.str("action") == "automate" && a.str("path") == "explore" && arm == "explore",
		ByExploration: ins.str("authority") == "exploration",
	}, nil
}

// compactAnswerObject is the answer of a compact form, read for its form alone.
func compactAnswerObject(compact []byte) (m map[string]any, err error) {
	defer recoverAnswer(&GateAnswerV4{}, &err)
	full, _, _ := decodeCompactAnswer(compact, GateAnswerContext{})
	err = json.Unmarshal([]byte(full.AnswerJCS), &m)
	return m, err
}
