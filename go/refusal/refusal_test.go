package refusal

import (
	"errors"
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

func TestGateReasonsAreTheRuntimesSevenInOrder(t *testing.T) {
	want := []string{"GATE_DISAGREES", "GATE_ESCALATE", "GATE_UNAVAILABLE", "GATE_INVALID_RESPONSE",
		"GATE_REJECTED", "GATE_ANSWER_EXPIRED", "GATE_ANSWER_LOST"}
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
