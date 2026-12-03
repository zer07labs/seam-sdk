// Package ids mints and checks the Seam runtime's session, decision and flow identifiers (Stage B,
// runtime 0.162.0). Mirrors Python's `seam_sdk.ids` and the TypeScript `ids.ts`; all of them are
// checked against `conformance/sdk_id_vectors.json`.
//
// The server is authoritative for every rule here. The helpers exist so a caller can mint, build and
// parse ids without string-splitting by hand, and can catch a malformed session id before an
// admission challenge is spent on it.
//
//   - Session id (Stage B, D2): a client-minted UUIDv7 in canonical lowercase form, version 7, RFC 9562
//     variant 10. Mint one with NewSessionID. A v4, an uppercase v7 or a token is refused by
//     ValidateSessionID. Runtime 0.162.0 still accepts a v4 or a token (the v7-only rule is enforced
//     from SB-F3); the SDK refuses them now. The runtime's ±5-minute window on the embedded time is not
//     checked here: it is measured on the chain leader's clock.
//   - Decision id: v1 `dec:{tenant}:{session}` (what the runtime writes until SB-F3; its session half
//     keeps the pre-Stage-B P4 rule) and v2 `dec:{tenant}:{flow_id}:{l|s<version>}:{uuidv7}` (minted
//     by the runtime from SB-F3, never built by a client). Three parts is v1, five is v2, anything
//     else is refused.
//   - Flow id: `^[A-Za-z0-9_-]{1,128}$`; the leading-`_` space is the runtime's (`_default`,
//     `_control`), so a caller-supplied flow id starting with `_` is refused. Never check a flow id the
//     server returned with ValidateFlowID: server answers carry `_default` legitimately.
package ids

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// DecisionIDPrefix is the literal every decision id starts with.
	DecisionIDPrefix = "dec:"
	// DefaultFlowID is the runtime's reserved flow for sessions with no flow (always Live).
	DefaultFlowID = "_default"
	// ControlFlowID is the runtime's control-chain flow (env ""); never a decision's flow.
	ControlFlowID = "_control"

	// DecisionIDV2Max is the longest a whole v2 decision id may be (seam-types DECISION_ID_V2_MAX).
	DecisionIDV2Max = 128
	// DecisionIDV2PartsMax caps tenant + flow id + placement together: the rest of a v2 id is a fixed 43
	// bytes, so 85 keeps every id within DecisionIDV2Max. Refused, never truncated.
	DecisionIDV2PartsMax = DecisionIDV2Max - 43
	// DecisionIDTooLong is the refusal word of an over-long v2 id, the first word of its Reason.
	DecisionIDTooLong = "decision_id_too_long"

	sessionIDMaxBytes    = 128
	sessionIDTokenMinLen = 22
	maxUnixMs            = int64(1)<<48 - 1
)

var (
	idGrammar        = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	token            = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	uuidShape        = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)
	canonicalUUID    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	canonicalV4OrV7  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[47][0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	placementSandbox = regexp.MustCompile(`^s([1-9][0-9]*)$`)
)

// InvalidSessionIDError is a session id the SDK refuses. The id itself is never echoed.
type InvalidSessionIDError struct{ Reason string }

func (e *InvalidSessionIDError) Error() string { return "invalid session id: " + e.Reason }

// InvalidDecisionIDError is a decision id that is neither a valid v1 nor a valid v2 id.
type InvalidDecisionIDError struct{ Reason string }

func (e *InvalidDecisionIDError) Error() string { return "invalid decision id: " + e.Reason }

// InvalidFlowIDError is a flow id off the grammar or in the runtime's reserved leading-`_` space.
type InvalidFlowIDError struct{ Reason string }

func (e *InvalidFlowIDError) Error() string { return "invalid flow id: " + e.Reason }

// ErrClockOutOfRange is returned when the clock is outside the UUIDv7 48-bit millisecond range.
var ErrClockOutOfRange = errors.New("the clock is outside the UUIDv7 48-bit millisecond range")

// DecisionID is a parsed decision id. Form is 1 (`dec:{tenant}:{session}`) or 2
// (`dec:{tenant}:{flow_id}:{l|s<version>}:{uuidv7}`); FlowID, Env and Version are set on form 2 only.
// Env is "live" (placement `l`, version 0) or "sandbox" (placement `s<version>`, version ≥ 1).
type DecisionID struct {
	Form      int
	Tenant    string
	FlowID    string
	Env       string
	Version   uint32
	SessionID string
}

// String renders the id back to its wire form.
func (d DecisionID) String() string {
	if d.Form == 2 {
		placement := "l"
		if d.Env == "sandbox" {
			placement = "s" + strconv.FormatUint(uint64(d.Version), 10)
		}
		return DecisionIDPrefix + d.Tenant + ":" + d.FlowID + ":" + placement + ":" + d.SessionID
	}
	return DecisionIDPrefix + d.Tenant + ":" + d.SessionID
}

func v7Refusal(id string) string {
	if !canonicalUUID.MatchString(id) {
		return "must be a canonical lowercase UUID (36 characters, hyphens at 8, 13, 18, 23)"
	}
	if id[14] != '7' {
		return "must be a UUID version 7 (mint one with NewSessionID())"
	}
	if !strings.ContainsRune("89ab", rune(id[19])) {
		return "must carry the RFC 9562 variant"
	}
	return ""
}

// p4Refusal is the pre-Stage-B rule, kept only for the session half of a v1 decision id.
func p4Refusal(id string) string {
	if !utf8.ValidString(id) {
		return "is not valid UTF-8"
	}
	if len(id) > sessionIDMaxBytes {
		return fmt.Sprintf("is over the %d-byte cap", sessionIDMaxBytes)
	}
	if uuidShape.MatchString(id) {
		if canonicalV4OrV7.MatchString(id) {
			return ""
		}
		return "a UUID-form id must be a canonical lowercase UUID of version 4 or 7"
	}
	if !token.MatchString(id) {
		return "uses characters outside [A-Za-z0-9_-]"
	}
	if len(id) < sessionIDTokenMinLen {
		return fmt.Sprintf("a token id must be at least %d characters", sessionIDTokenMinLen)
	}
	return ""
}

// UUID7From is the RFC 9562 UUIDv7 for unixMs with rnd (10 bytes) as its random bits' source.
// Exported for the conformance vectors; callers want NewSessionID.
func UUID7From(unixMs int64, rnd [10]byte) (string, error) {
	if unixMs < 0 || unixMs > maxUnixMs {
		return "", ErrClockOutOfRange
	}
	var b [16]byte
	for i := 5; i >= 0; i-- {
		b[i] = byte(unixMs)
		unixMs >>= 8
	}
	copy(b[6:], rnd[:])
	b[6] = 0x70 | (b[6] & 0x0f) // version 7
	b[8] = 0x80 | (b[8] & 0x3f) // variant 10
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32], nil
}

// NewSessionID mints a session id: a UUIDv7 of the current Unix time in milliseconds and 74 random
// bits from the OS CSPRNG, in canonical lowercase form.
func NewSessionID() (string, error) {
	var rnd [10]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", err
	}
	return UUID7From(time.Now().UnixMilli(), rnd)
}

// ValidateSessionID returns nil if id is a canonical lowercase UUIDv7, else *InvalidSessionIDError.
func ValidateSessionID(id string) error {
	if r := v7Refusal(id); r != "" {
		return &InvalidSessionIDError{Reason: r}
	}
	return nil
}

// IsValidSessionID reports whether id is a canonical lowercase UUIDv7.
func IsValidSessionID(id string) bool { return v7Refusal(id) == "" }

// SessionIDUnixMs is the Unix-millisecond time embedded in a UUIDv7 session id.
func SessionIDUnixMs(id string) (int64, error) {
	if err := ValidateSessionID(id); err != nil {
		return 0, err
	}
	return strconv.ParseInt(id[0:8]+id[9:13], 16, 64)
}

// IsReservedFlowID reports whether flowID is in the runtime's reserved leading-`_` space.
func IsReservedFlowID(flowID string) bool { return strings.HasPrefix(flowID, "_") }

// ValidateFlowID returns nil if a caller may name flowID, else *InvalidFlowIDError. Caller-supplied
// values only — never a flow id the server returned.
func ValidateFlowID(flowID string) error {
	if !idGrammar.MatchString(flowID) {
		return &InvalidFlowIDError{Reason: "must match ^[A-Za-z0-9_-]{1,128}$"}
	}
	if IsReservedFlowID(flowID) {
		return &InvalidFlowIDError{Reason: "the leading-'_' flow id space is reserved for the runtime"}
	}
	return nil
}

func checkTenant(tenant string) error {
	if !idGrammar.MatchString(tenant) {
		return &InvalidDecisionIDError{Reason: "tenant must match ^[A-Za-z0-9_-]{1,128}$"}
	}
	return nil
}

// DecisionIDForSession builds the v1 decision id `dec:{tenant}:{sessionID}` the runtime writes until
// SB-F3. The session half is checked by the pre-Stage-B P4 rule. There is no v2 builder: the runtime
// mints v2 ids itself.
func DecisionIDForSession(tenant, sessionID string) (string, error) {
	if err := checkTenant(tenant); err != nil {
		return "", err
	}
	if r := p4Refusal(sessionID); r != "" {
		return "", &InvalidDecisionIDError{Reason: "session half: " + r}
	}
	return DecisionIDPrefix + tenant + ":" + sessionID, nil
}

// ParseDecisionID parses a decision id of either form, refusing anything else with
// *InvalidDecisionIDError.
func ParseDecisionID(id string) (DecisionID, error) {
	if !strings.HasPrefix(id, DecisionIDPrefix) {
		return DecisionID{}, &InvalidDecisionIDError{Reason: "must start with 'dec:'"}
	}
	parts := strings.Split(id, ":")
	switch len(parts) {
	case 5:
		return parseV2(parts)
	case 3:
		if err := checkTenant(parts[1]); err != nil {
			return DecisionID{}, err
		}
		if r := p4Refusal(parts[2]); r != "" {
			return DecisionID{}, &InvalidDecisionIDError{Reason: "session half: " + r}
		}
		return DecisionID{Form: 1, Tenant: parts[1], SessionID: parts[2]}, nil
	default:
		return DecisionID{}, &InvalidDecisionIDError{
			Reason: "must be dec:{tenant}:{session} or dec:{tenant}:{flow_id}:{l|s<version>}:{uuidv7}",
		}
	}
}

func parseV2(parts []string) (DecisionID, error) {
	tenant, flowID, placement, sessionID := parts[1], parts[2], parts[3], parts[4]
	if err := checkTenant(tenant); err != nil {
		return DecisionID{}, err
	}
	d := DecisionID{Form: 2, Tenant: tenant, FlowID: flowID, SessionID: sessionID}
	if placement == "l" {
		d.Env = "live"
	} else {
		m := placementSandbox.FindStringSubmatch(placement)
		var v uint64
		var err error
		if m != nil {
			v, err = strconv.ParseUint(m[1], 10, 32)
		}
		if m == nil || err != nil {
			return DecisionID{}, &InvalidDecisionIDError{
				Reason: "placement must be l or s<version> (1..=4294967295, no leading zero)",
			}
		}
		d.Env, d.Version = "sandbox", uint32(v)
	}
	if r := v7Refusal(sessionID); r != "" {
		return DecisionID{}, &InvalidDecisionIDError{Reason: "session part: " + r}
	}
	if !idGrammar.MatchString(flowID) {
		return DecisionID{}, &InvalidDecisionIDError{Reason: "flow id must match ^[A-Za-z0-9_-]{1,128}$"}
	}
	if IsReservedFlowID(flowID) && (flowID != DefaultFlowID || d.Env != "live") {
		return DecisionID{}, &InvalidDecisionIDError{
			Reason: "flow id is reserved for the runtime (only _default, only on l)",
		}
	}
	// Checked last, in the runtime's order (seam-types ids.rs).
	if len(tenant)+len(flowID)+len(placement) > DecisionIDV2PartsMax {
		return DecisionID{}, &InvalidDecisionIDError{
			Reason: DecisionIDTooLong + ": tenant, flow id and placement are over " +
				strconv.Itoa(DecisionIDV2PartsMax) + " bytes together (the id would pass " +
				strconv.Itoa(DecisionIDV2Max) + ")",
		}
	}
	return d, nil
}
