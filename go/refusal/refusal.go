// Package refusal classifies the Stage B refusals of runtime 0.162.0 (Gate codes as of L0.5c, 0.165.0): the Gate refusal codes, STEP_GAP,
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
	// GateStaleAnswerReason (L0.5c): the answer is older than the gate_policy floor, or its projection differs from the cached policy, after the runtime's one retry.
	// Retry class fallback: ask again; the runtime applies the domain's fallback. Never applied client-side.
	GateStaleAnswerReason = "GATE_STALE_ANSWER"
	// GatePausedReason (L0.5c, FAILED_PRECONDITION): the domain is paused or withdrawn. Unprefixed on the wire.
	GatePausedReason = "PAUSED"
	// GateInvalidCaseReason (L0.5c, INVALID_ARGUMENT): the case fails the domain's schema, or differs from the
	// case its unit or prepare_id is bound to. Unprefixed on the wire.
	GateInvalidCaseReason = "INVALID_CASE"
	// GateLifecycleNotBuiltReason (L0.5c, INVALID_ARGUMENT): the request used a decision-lifecycle field or
	// verb this runtime does not implement. Refused, never ignored; metadata "field" names the field.
	GateLifecycleNotBuiltReason = "GATE_LIFECYCLE_NOT_BUILT"
)

// GateRefusalReasons returns the eleven Gate codes in the runtime's declaration order
// (GateRefusalCode::ALL, L0.5c) as a fresh slice. Three codes were inserted after GATE_REJECTED, so
// positions moved: key on the value.
func GateRefusalReasons() []string {
	return []string{
		GateDisagreesReason, GateEscalateReason, GateUnavailableReason, GateInvalidResponseReason,
		GateRejectedReason, GateStaleAnswerReason, GatePausedReason, GateInvalidCaseReason,
		GateAnswerExpiredReason, GateAnswerLostReason, GateLifecycleNotBuiltReason,
	}
}

// RetryClass is how a client recovers from a Gate refusal: the runtime's GateRetryClass, carried as
// ErrorInfo.metadata["retry_class"]. The value is the wire word.
type RetryClass string

const (
	// RetryClassComply: commit the answer's instruction under the same unit (GATE_DISAGREES).
	RetryClassComply RetryClass = "comply"
	// RetryClassEscalate: follow the flow's escalation path (GATE_ESCALATE).
	RetryClassEscalate RetryClass = "escalate"
	// RetryClassRetryLater: retry later with backoff (GATE_UNAVAILABLE, GATE_INVALID_RESPONSE).
	RetryClassRetryLater RetryClass = "retry_later"
	// RetryClassFixInput: fix the request; never resend it unchanged (GATE_REJECTED, INVALID_CASE).
	RetryClassFixInput RetryClass = "fix_input"
	// RetryClassReask: ask again under the same decision id, then commit (the two act-by codes).
	RetryClassReask RetryClass = "reask"
	// RetryClassFallback: ask again; the runtime applies the domain's fallback if still stale. Never applied
	// client-side (GATE_STALE_ANSWER).
	RetryClassFallback RetryClass = "fallback"
	// RetryClassWait: wait for the domain's resume (PAUSED).
	RetryClassWait RetryClass = "wait"
	// RetryClassUpgrade: the runtime lacks the feature; upgrade it or stop sending the field (GATE_LIFECYCLE_NOT_BUILT).
	RetryClassUpgrade RetryClass = "upgrade"
)

// RetryClasses returns the eight classes (a fresh slice).
func RetryClasses() []RetryClass {
	return []RetryClass{
		RetryClassComply, RetryClassEscalate, RetryClassRetryLater, RetryClassFixInput,
		RetryClassReask, RetryClassFallback, RetryClassWait, RetryClassUpgrade,
	}
}

var gateRetryClass = map[string]RetryClass{
	GateDisagreesReason:         RetryClassComply,
	GateEscalateReason:          RetryClassEscalate,
	GateUnavailableReason:       RetryClassRetryLater,
	GateInvalidResponseReason:   RetryClassRetryLater,
	GateRejectedReason:          RetryClassFixInput,
	GateStaleAnswerReason:       RetryClassFallback,
	GatePausedReason:            RetryClassWait,
	GateInvalidCaseReason:       RetryClassFixInput,
	GateAnswerExpiredReason:     RetryClassReask,
	GateAnswerLostReason:        RetryClassReask,
	GateLifecycleNotBuiltReason: RetryClassUpgrade,
}

// StepGapReason is a FAILED_PRECONDITION refusal: a step arrived past a gap in the transcript the server
// holds. ErrorInfo.metadata["last_step_held"] is the highest step it holds. Not written until SB-F6.
const StepGapReason = "STEP_GAP"

// The reasons of the final refusals (section 13 of the page conformance/v8 pins). See FinalRefusal.
const (
	TooLargeReason       = "TOO_LARGE"        // INVALID_ARGUMENT
	NoContentStoreReason = "NO_CONTENT_STORE" // FAILED_PRECONDITION
)

// FinalRefusalCode is ErrorInfo.metadata["reason_code"] of a final refusal. The value is the wire word.
type FinalRefusalCode string

const (
	FinalEntryTooLarge   FinalRefusalCode = "entry_too_large"
	FinalTextBudget      FinalRefusalCode = "text_budget"
	FinalTooManyMessages FinalRefusalCode = "too_many_messages"
	FinalPartTooLarge    FinalRefusalCode = "part_too_large"
	// FinalTooManyItems also means that a session was resumed too often.
	FinalTooManyItems   FinalRefusalCode = "too_many_items"
	FinalNoContentStore FinalRefusalCode = "no_content_store"
)

// RefusedChallengeTexts returns the two runtime texts of a refused admission nonce. They are not
// test-pinned runtime-side, so they are a logging hint only (RefusedChallengeHint), never a decision key.
func RefusedChallengeTexts() []string {
	return []string{"unknown or already-used admission challenge", "admission challenge expired"}
}

// Retry is what a Gate act-by refusal asks the client to do. Both re-issue the commit. Superseded by
// RetryClass (GateRetryClass), which covers all eleven codes; kept unchanged for existing callers.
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

// GateRefusal returns the Gate code err carries, and false when it carries none. PAUSED and INVALID_CASE
// are recognised by exact match. An unknown GATE_ reason is returned raw: it is still a Gate refusal,
// never the outage class.
func GateRefusal(err error) (string, bool) {
	info := routing.SeamErrorInfo(err)
	if info == nil {
		return "", false
	}
	reason := info.GetReason()
	if strings.HasPrefix(reason, "GATE_") || reason == GatePausedReason || reason == GateInvalidCaseReason {
		return reason, true
	}
	return "", false
}

// GateRetryClass returns how to recover from the Gate refusal err carries, and false when it carries none.
// A known code answers from the frozen table; an unknown GATE_ code answers with the wire retry_class when
// that is a known class, else false (handle it generically).
func GateRetryClass(err error) (RetryClass, bool) {
	code, ok := GateRefusal(err)
	if !ok {
		return "", false
	}
	if c, known := gateRetryClass[code]; known {
		return c, true
	}
	raw := RetryClass(routing.SeamErrorInfo(err).GetMetadata()["retry_class"])
	for _, c := range RetryClasses() {
		if c == raw {
			return c, true
		}
	}
	return "", false
}

// GateRefusalField returns the offending request field a Gate refusal names (ErrorInfo.metadata["field"]),
// and false when it names none or err is not a Gate refusal. Never set for the PrepareDecision verb.
func GateRefusalField(err error) (string, bool) {
	if _, ok := GateRefusal(err); !ok {
		return "", false
	}
	f := routing.SeamErrorInfo(err).GetMetadata()["field"]
	return f, f != ""
}

// IsLifecycleNotBuilt reports whether err is GATE_LIFECYCLE_NOT_BUILT: the runtime does not implement the
// decision-lifecycle field or verb the call used. Upgrade the runtime, or stop sending it.
func IsLifecycleNotBuilt(err error) bool {
	code, ok := GateRefusal(err)
	return ok && code == GateLifecycleNotBuiltReason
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

// FinalRefusal returns why the runtime refused the content of a request for good, and false when err is no such
// refusal. Never send the same request again, and never treat it as Seam being unavailable. A byte budget that
// is used up is RESOURCE_EXHAUSTED with RetryInfo: not final, so false.
func FinalRefusal(err error) (FinalRefusalCode, bool) {
	info := routing.SeamErrorInfo(err)
	if info == nil {
		return "", false
	}
	reason, wantStatus := TooLargeReason, codes.InvalidArgument
	code := FinalRefusalCode(info.GetMetadata()["reason_code"])
	switch code {
	case FinalEntryTooLarge, FinalTextBudget, FinalTooManyMessages, FinalPartTooLarge, FinalTooManyItems:
	case FinalNoContentStore:
		reason, wantStatus = NoContentStoreReason, codes.FailedPrecondition
	default:
		return "", false
	}
	if info.GetReason() != reason || status.Code(err) != wantStatus {
		return "", false
	}
	return code, true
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
