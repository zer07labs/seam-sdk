package refusal

import (
	"encoding/json"
	"errors"
	"os"
	"testing"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func refused(t *testing.T, c codes.Code, msg, reason, domain string, md map[string]string) error {
	t.Helper()
	st, err := status.New(c, msg).WithDetails(&errdetails.ErrorInfo{Reason: reason, Domain: domain, Metadata: md})
	if err != nil {
		t.Fatal(err)
	}
	return st.Err()
}

const domain = "seam.zer07labs.com"

func TestGateReasonsAreTheRuntimesElevenInOrder(t *testing.T) {
	want := []string{"GATE_DISAGREES", "GATE_ESCALATE", "GATE_UNAVAILABLE", "GATE_INVALID_RESPONSE",
		"GATE_REJECTED", "GATE_STALE_ANSWER", "PAUSED", "INVALID_CASE", "GATE_ANSWER_EXPIRED",
		"GATE_ANSWER_LOST", "GATE_LIFECYCLE_NOT_BUILT"}
	got := GateRefusalReasons()
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v", got)
		}
	}
}

func TestEachGateCodeClassifiesByReasonUnderAnyStatus(t *testing.T) {
	table := []struct {
		reason string
		status codes.Code
		retry  Retry
	}{
		{"GATE_DISAGREES", codes.FailedPrecondition, NoRetry},
		{"GATE_ESCALATE", codes.FailedPrecondition, NoRetry},
		{"GATE_UNAVAILABLE", codes.Unavailable, NoRetry},
		{"GATE_INVALID_RESPONSE", codes.FailedPrecondition, NoRetry},
		{"GATE_REJECTED", codes.FailedPrecondition, NoRetry},
		{"GATE_ANSWER_EXPIRED", codes.FailedPrecondition, Reseal},
		{"GATE_ANSWER_LOST", codes.Aborted, NewAttempt},
		{"GATE_STALE_ANSWER", codes.FailedPrecondition, NoRetry},
		{"PAUSED", codes.FailedPrecondition, NoRetry},
		{"INVALID_CASE", codes.InvalidArgument, NoRetry},
		{"GATE_LIFECYCLE_NOT_BUILT", codes.InvalidArgument, NoRetry},
	}
	for _, row := range table {
		for _, s := range []codes.Code{row.status, codes.FailedPrecondition, codes.Aborted, codes.Unavailable, codes.Internal} {
			err := refused(t, s, "gate refused", row.reason, domain, nil)
			code, ok := GateRefusal(err)
			if !ok || code != row.reason {
				t.Errorf("%s under %s: GateRefusal = %q, %v", row.reason, s, code, ok)
			}
			if got := GateRetry(err); got != row.retry {
				t.Errorf("%s under %s: GateRetry = %s", row.reason, s, got)
			}
			if got := IsGateOutage(err); got != (row.reason == GateUnavailableReason) {
				t.Errorf("%s under %s: IsGateOutage = %v", row.reason, s, got)
			}
		}
	}
}

func TestActByCodesAreNeverTheOutageClass(t *testing.T) {
	if IsGateOutage(refused(t, codes.FailedPrecondition, "", GateAnswerExpiredReason, domain, nil)) {
		t.Error("EXPIRED is not an outage")
	}
	if IsGateOutage(refused(t, codes.Aborted, "", GateAnswerLostReason, domain, nil)) {
		t.Error("LOST is not an outage")
	}
	if !IsGateOutage(refused(t, codes.Unavailable, "", GateUnavailableReason, domain, nil)) {
		t.Error("UNAVAILABLE is the outage")
	}
}

func TestUnknownGateCodeAbortedWithoutReasonForeignDomainAndNonRPC(t *testing.T) {
	unknown := refused(t, codes.FailedPrecondition, "", "GATE_SOMETHING_NEW", domain, nil)
	if code, ok := GateRefusal(unknown); !ok || code != "GATE_SOMETHING_NEW" || GateRetry(unknown) != NoRetry || IsGateOutage(unknown) {
		t.Error("an unknown GATE_ code is a Gate refusal with no retry and no outage")
	}
	for name, err := range map[string]error{
		"bare ABORTED": status.Error(codes.Aborted, "aborted"),
		"foreign":      refused(t, codes.Aborted, "", GateAnswerLostReason, "example.com", nil),
		"plain":        errors.New("GATE_ANSWER_LOST"),
		"nil":          nil,
	} {
		if _, ok := GateRefusal(err); ok || GateRetry(err) != NoRetry || IsGateOutage(err) {
			t.Errorf("%s: classified as a Gate refusal", name)
		}
		if _, ok := StepGap(err); ok {
			t.Errorf("%s: classified as STEP_GAP", name)
		}
	}
	if IsRefusedChallenge(nil) || RefusedChallengeHint(nil) != "" {
		t.Error("nil is no refused challenge")
	}
}

func TestStepGapReadsOnlyACanonicalDecimalU32(t *testing.T) {
	table := []struct {
		md   map[string]string
		want uint32
		ok   bool
	}{
		{map[string]string{"last_step_held": "0"}, 0, true},
		{map[string]string{"last_step_held": "7"}, 7, true},
		{map[string]string{"last_step_held": "4294967295"}, 4294967295, true},
		{map[string]string{"last_step_held": "4294967296"}, 0, false},
		{map[string]string{"last_step_held": "99999999999"}, 0, false},
		{map[string]string{"last_step_held": "07"}, 0, false},
		{map[string]string{"last_step_held": "-1"}, 0, false},
		{map[string]string{"last_step_held": "+1"}, 0, false},
		{map[string]string{"last_step_held": " 7"}, 0, false},
		{map[string]string{"last_step_held": "1e3"}, 0, false},
		{map[string]string{"last_step_held": ""}, 0, false},
		{map[string]string{"last_step_held": "٣"}, 0, false},
		{map[string]string{}, 0, false},
		{map[string]string{"other": "7"}, 0, false},
	}
	for _, row := range table {
		got, ok := StepGap(refused(t, codes.FailedPrecondition, "step gap", StepGapReason, domain, row.md))
		if got != row.want || ok != row.ok {
			t.Errorf("%v: got %d, %v", row.md, got, ok)
		}
	}
	if _, ok := StepGap(refused(t, codes.FailedPrecondition, "", "NOT_STEP_GAP", domain, map[string]string{"last_step_held": "7"})); ok {
		t.Error("another reason is not STEP_GAP")
	}
}

func TestRefusedChallengeIsTheUnauthenticatedClassAndTextIsAHint(t *testing.T) {
	for _, text := range RefusedChallengeTexts() {
		err := status.Error(codes.Unauthenticated, text)
		if !IsRefusedChallenge(err) || RefusedChallengeHint(err) != text {
			t.Errorf("%q", text)
		}
	}
	statusOnly := status.Error(codes.Unauthenticated, "ticket refused")
	if !IsRefusedChallenge(statusOnly) || RefusedChallengeHint(statusOnly) != "" {
		t.Error("status only")
	}
	wrong := status.Error(codes.PermissionDenied, RefusedChallengeTexts()[0])
	if IsRefusedChallenge(wrong) || RefusedChallengeHint(wrong) != "" {
		t.Error("the text under another status is no refused challenge")
	}
}

// TestGateRefusalTable asserts every (reason, class, outage) row of the eleven-code table.
func TestGateRefusalTable(t *testing.T) {
	table := []struct {
		reason string
		class  RetryClass
		outage bool
	}{
		{"GATE_DISAGREES", RetryClassComply, false},
		{"GATE_ESCALATE", RetryClassEscalate, false},
		{"GATE_UNAVAILABLE", RetryClassRetryLater, true},
		{"GATE_INVALID_RESPONSE", RetryClassRetryLater, false},
		{"GATE_REJECTED", RetryClassFixInput, false},
		{"GATE_STALE_ANSWER", RetryClassFallback, false},
		{"PAUSED", RetryClassWait, false},
		{"INVALID_CASE", RetryClassFixInput, false},
		{"GATE_ANSWER_EXPIRED", RetryClassReask, false},
		{"GATE_ANSWER_LOST", RetryClassReask, false},
		{"GATE_LIFECYCLE_NOT_BUILT", RetryClassUpgrade, false},
	}
	if len(table) != len(GateRefusalReasons()) {
		t.Fatal("the table must cover every code")
	}
	for i, row := range table {
		if GateRefusalReasons()[i] != row.reason {
			t.Fatalf("row %d: %s against %s", i, row.reason, GateRefusalReasons()[i])
		}
		// A wire retry_class that disagrees never overrides the table for a known code, and a dropped row
		// would fall back to that wire word and fail here.
		wire := RetryClassComply
		if row.class == RetryClassComply {
			wire = RetryClassWait
		}
		err := refused(t, codes.FailedPrecondition, "", row.reason, domain, map[string]string{"retry_class": string(wire)})
		if c, ok := GateRetryClass(err); !ok || c != row.class {
			t.Errorf("%s: class %q, %v", row.reason, c, ok)
		}
		if IsGateOutage(err) != row.outage {
			t.Errorf("%s: outage", row.reason)
		}
		if IsLifecycleNotBuilt(err) != (row.reason == GateLifecycleNotBuiltReason) {
			t.Errorf("%s: IsLifecycleNotBuilt", row.reason)
		}
	}
	if len(RetryClasses()) != 8 {
		t.Fatal("eight classes")
	}
}

func TestUnprefixedCodesMatchExactlyAndUnknownCodesReadTheWireClass(t *testing.T) {
	for _, r := range []string{"PAUSED", "INVALID_CASE"} {
		if code, ok := GateRefusal(refused(t, codes.FailedPrecondition, "", r, domain, nil)); !ok || code != r {
			t.Errorf("%s not recognised", r)
		}
	}
	for _, r := range []string{"paused", "PAUSED_X", "INVALID_CASES", "XPAUSED", ""} {
		if _, ok := GateRefusal(refused(t, codes.FailedPrecondition, "", r, domain, nil)); ok {
			t.Errorf("%q recognised", r)
		}
	}
	if _, ok := GateRefusal(refused(t, codes.FailedPrecondition, "", "PAUSED", "example.com", nil)); ok {
		t.Error("a foreign domain's PAUSED is not a Gate refusal")
	}
	known := refused(t, codes.FailedPrecondition, "", "GATE_NEW", domain, map[string]string{"retry_class": "wait"})
	if c, ok := GateRetryClass(known); !ok || c != RetryClassWait {
		t.Errorf("unknown code with a known wire class: %q %v", c, ok)
	}
	for _, md := range []map[string]string{nil, {"retry_class": "sometime"}, {"retry_class": ""}} {
		if c, ok := GateRetryClass(refused(t, codes.FailedPrecondition, "", "GATE_NEW", domain, md)); ok {
			t.Errorf("unknown wire class %v answered %q", md, c)
		}
	}
	if _, ok := GateRetryClass(errors.New("GATE_UNAVAILABLE")); ok {
		t.Error("a non-RPC error has no class")
	}
}

func TestGateRefusalFieldNamesTheField(t *testing.T) {
	nb := refused(t, codes.InvalidArgument, "", "GATE_LIFECYCLE_NOT_BUILT", domain, map[string]string{"field": "gate_case"})
	if f, ok := GateRefusalField(nb); !ok || f != "gate_case" || !IsLifecycleNotBuilt(nb) {
		t.Errorf("field %q %v", f, ok)
	}
	verb := refused(t, codes.InvalidArgument, "", "GATE_LIFECYCLE_NOT_BUILT", domain, nil)
	if _, ok := GateRefusalField(verb); ok || !IsLifecycleNotBuilt(verb) {
		t.Error("the PrepareDecision verb's refusal names no field")
	}
	if _, ok := GateRefusalField(refused(t, codes.InvalidArgument, "", "GATE_LIFECYCLE_NOT_BUILT", domain, map[string]string{"field": ""})); ok {
		t.Error("an empty field is no field")
	}
	if _, ok := GateRefusalField(refused(t, codes.InvalidArgument, "", "STEP_GAP", domain, map[string]string{"field": "x"})); ok {
		t.Error("a non-Gate refusal names no Gate field")
	}
	if IsLifecycleNotBuilt(refused(t, codes.InvalidArgument, "", "GATE_LIFECYCLE_NOT_BUILT", "example.com", nil)) {
		t.Error("a foreign domain is not NOT_BUILT")
	}
}

func TestFinalRefusalOnEveryErrorOfTheV8Vectors(t *testing.T) {
	raw, err := os.ReadFile("../../conformance/v8/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Errors []struct {
			ReasonCode *string    `json:"reason_code"`
			Reason     string     `json:"reason"`
			GRPC       codes.Code `json:"grpc"`
			MayRetry   bool       `json:"client_may_retry"`
			SeamIsAway bool       `json:"means_seam_is_away"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Errors) != 7 {
		t.Fatalf("%d cases, want 7", len(v.Errors))
	}
	for _, c := range v.Errors {
		want, md := "", map[string]string{}
		if c.ReasonCode != nil {
			want = *c.ReasonCode
			md["reason_code"] = want
		}
		err := refused(t, c.GRPC, "m", c.Reason, domain, md)
		if code, final := FinalRefusal(err); final == c.MayRetry || string(code) != want {
			t.Errorf("%v %q: FinalRefusal = %q, %v", c.GRPC, want, code, final)
		}
		if IsGateOutage(err) != c.SeamIsAway || (status.Code(err) == codes.Unavailable) != c.SeamIsAway {
			t.Errorf("%v %q: read as Seam being away", c.GRPC, want)
		}
	}
}

func TestFinalRefusalNeedsItsOwnReasonAndStatus(t *testing.T) {
	md := map[string]string{"reason_code": "text_budget"}
	for name, err := range map[string]error{
		"busy":           refused(t, codes.ResourceExhausted, "m", TooLargeReason, domain, md),
		"another reason": refused(t, codes.InvalidArgument, "m", "OTHER", domain, md),
		"foreign domain": refused(t, codes.InvalidArgument, "m", TooLargeReason, "example.com", md),
		"unknown code":   refused(t, codes.InvalidArgument, "m", TooLargeReason, domain, map[string]string{"reason_code": "later"}),
		"no details":     status.Error(codes.InvalidArgument, "m"),
	} {
		if code, final := FinalRefusal(err); final || code != "" {
			t.Errorf("%s: %q, %v", name, code, final)
		}
	}
}
