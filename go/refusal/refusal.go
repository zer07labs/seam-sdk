// Package refusal classifies the Stage B refusals of runtime 0.162.0: the Gate refusal codes, STEP_GAP,
// and the refused admission challenge.
//
// Every classifier keys on the Seam-domain ErrorInfo.reason (routing.SeamErrorInfo), never on the gRPC
// status alone: the same Gate reason under ABORTED and under FAILED_PRECONDITION classifies the same, and
// an ABORTED with no Gate reason is not a Gate refusal.
//
// The runtime maps GATE_UNAVAILABLE to UNAVAILABLE, GATE_ANSWER_LOST to ABORTED (its only ABORTED), and
// every other Gate code to FAILED_PRECONDITION. None of them carries RetryInfo.
package refusal

import (
	"regexp"
	"strconv"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/zer07labs/seam-sdk/go/routing"
)

// The Gate refusal codes at runtime 0.162.0 (seam_traits::GateRefusalCode::ALL), in its declaration order.
const (
	GateDisagreesReason       = "GATE_DISAGREES"
	GateEscalateReason        = "GATE_ESCALATE"
	GateUnavailableReason     = "GATE_UNAVAILABLE" // the one outage class: the only code FAIL_OPEN may run ungated
	GateInvalidResponseReason = "GATE_INVALID_RESPONSE"
	GateRejectedReason        = "GATE_REJECTED"
	GateAnswerExpiredReason   = "GATE_ANSWER_EXPIRED" // the answer's act-by passed: get a fresh answer and re-seal
	GateAnswerLostReason      = "GATE_ANSWER_LOST"    // ABORTED, nothing sealed: re-ask as a new attempt
)

// GateRefusalReasons returns the seven Gate codes in the runtime's declaration order (a fresh slice).
func GateRefusalReasons() []string {
	return []string{
		GateDisagreesReason, GateEscalateReason, GateUnavailableReason, GateInvalidResponseReason,
		GateRejectedReason, GateAnswerExpiredReason, GateAnswerLostReason,
	}
}

// StepGapReason is a FAILED_PRECONDITION refusal: a step arrived past a gap in the transcript the server
// holds. ErrorInfo.metadata["last_step_held"] is the highest step it holds. Not written until SB-F6.
const StepGapReason = "STEP_GAP"

// RefusedChallengeTexts returns the two runtime texts of a refused admission nonce. They are not
// test-pinned runtime-side, so they are a logging hint only (RefusedChallengeHint), never a decision key.
func RefusedChallengeTexts() []string {
	return []string{"unknown or already-used admission challenge", "admission challenge expired"}
}

// Retry is what a Gate refusal asks the client to do. Both re-issue the commit.
type Retry int

const (
	// NoRetry: the refusal is not a Gate act-by refusal.
	NoRetry Retry = iota
	// Reseal: GATE_ANSWER_EXPIRED. Get a fresh answer and seal again.
	Reseal
	// NewAttempt: GATE_ANSWER_LOST. Re-ask as a new attempt; never the outage path.
	NewAttempt
)

func (r Retry) String() string {
	switch r {
	case Reseal:
		return "RESEAL"
	case NewAttempt:
		return "NEW_ATTEMPT"
	default:
		return "NONE"
	}
}

var u32Decimal = regexp.MustCompile(`^(?:0|[1-9][0-9]{0,9})$`)

// GateRefusal returns the Gate code err carries, and false when it carries none. An unknown GATE_ reason is
// returned raw: it is still a Gate refusal, never the outage class.
func GateRefusal(err error) (string, bool) {
	info := routing.SeamErrorInfo(err)
	if info == nil || !strings.HasPrefix(info.GetReason(), "GATE_") {
		return "", false
	}
	return info.GetReason(), true
}

// IsGateOutage reports whether err is GATE_UNAVAILABLE, under any status. GATE_ANSWER_EXPIRED and
// GATE_ANSWER_LOST are never the outage class.
func IsGateOutage(err error) bool {
	code, ok := GateRefusal(err)
	return ok && code == GateUnavailableReason
}

// GateRetry returns Reseal for GATE_ANSWER_EXPIRED, NewAttempt for GATE_ANSWER_LOST, NoRetry otherwise.
func GateRetry(err error) Retry {
	code, _ := GateRefusal(err)
	switch code {
	case GateAnswerExpiredReason:
		return Reseal
	case GateAnswerLostReason:
		return NewAttempt
	default:
		return NoRetry
	}
}

// StepGap returns last_step_held of a STEP_GAP refusal, and false when err is not one, or when the
// metadata is missing or not a canonical decimal u32: a resend point is never guessed.
func StepGap(err error) (uint32, bool) {
	info := routing.SeamErrorInfo(err)
	if info == nil || info.GetReason() != StepGapReason {
		return 0, false
	}
	raw, ok := info.GetMetadata()["last_step_held"]
	if !ok || !u32Decimal.MatchString(raw) {
		return 0, false
	}
	v, perr := strconv.ParseUint(raw, 10, 32)
	if perr != nil {
		return 0, false
	}
	return uint32(v), true
}

// IsRefusedChallenge reports whether err refused a call's admission presentation: UNAUTHENTICATED. The
// remedy is a fresh challenge, then the call again. Meaningful only for a call that carried a presentation;
// the runtime gives every ticket and nonce failure one class, so this does not key on the text.
func IsRefusedChallenge(err error) bool {
	return err != nil && status.Code(err) == codes.Unauthenticated
}

// RefusedChallengeHint returns the RefusedChallengeTexts entry an UNAUTHENTICATED err carries, or "". A
// logging hint only.
func RefusedChallengeHint(err error) string {
	if !IsRefusedChallenge(err) {
		return ""
	}
	msg := status.Convert(err).Message()
	for _, t := range RefusedChallengeTexts() {
		if strings.Contains(msg, t) {
			return t
		}
	}
	return ""
}
