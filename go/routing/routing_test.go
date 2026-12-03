package routing

import (
	"context"
	"errors"
	"net"
	"reflect"
	"sync"
	"testing"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

type seen struct {
	mu    sync.Mutex
	calls [][]string
}

// serve answers every method with an empty message and records the x-seam-tenant values it received,
// so the test needs no generated stub: what matters is what reaches the wire.
func serve(t *testing.T) (string, *seen) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &seen{}
	srv := grpc.NewServer(grpc.UnknownServiceHandler(func(_ any, stream grpc.ServerStream) error {
		md, _ := metadata.FromIncomingContext(stream.Context())
		s.mu.Lock()
		s.calls = append(s.calls, md.Get(TenantHeader))
		s.mu.Unlock()
		if err := stream.RecvMsg(&emptypb.Empty{}); err != nil {
			return err
		}
		return stream.SendMsg(&emptypb.Empty{})
	}))
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return lis.Addr().String(), s
}

func dial(t *testing.T, addr string, opts ...grpc.DialOption) *grpc.ClientConn {
	t.Helper()
	conn, err := grpc.NewClient(addr, append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()))...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func callBoth(t *testing.T, ctx context.Context, conn *grpc.ClientConn) {
	t.Helper()
	if err := conn.Invoke(ctx, "/seam.api.v1.SeamAdmission/IssueChallenge", &emptypb.Empty{}, &emptypb.Empty{}); err != nil {
		t.Fatal(err)
	}
	st, err := conn.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true}, "/seam.api.v1.SeamEvents/StreamEvents")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SendMsg(&emptypb.Empty{}); err != nil {
		t.Fatal(err)
	}
	_ = st.CloseSend()
	if err := st.RecvMsg(&emptypb.Empty{}); err != nil {
		t.Fatal(err)
	}
}

func TestWithTenantSendsTheHeaderOnUnaryAndStreamingCalls(t *testing.T) {
	addr, s := serve(t)
	opts, err := WithTenant("acme")
	if err != nil {
		t.Fatal(err)
	}
	callBoth(t, context.Background(), dial(t, addr, opts...))
	if want := [][]string{{"acme"}, {"acme"}}; !reflect.DeepEqual(s.calls, want) {
		t.Fatalf("got %v, want %v", s.calls, want)
	}
}

func TestNoInterceptorSendsNoHeader(t *testing.T) {
	addr, s := serve(t)
	callBoth(t, context.Background(), dial(t, addr))
	if len(s.calls) != 2 || len(s.calls[0]) != 0 || len(s.calls[1]) != 0 {
		t.Fatalf("got %v, want no header on either call", s.calls)
	}
}

func TestAHeaderTheCallAlreadyNamesIsKept(t *testing.T) {
	addr, s := serve(t)
	opts, _ := WithTenant("acme")
	ctx := metadata.AppendToOutgoingContext(context.Background(), TenantHeader, "explicit")
	callBoth(t, ctx, dial(t, addr, opts...))
	if want := [][]string{{"explicit"}, {"explicit"}}; !reflect.DeepEqual(s.calls, want) {
		t.Fatalf("got %v, want %v", s.calls, want)
	}
}

func TestAnEmptyTenantIsRefused(t *testing.T) {
	if _, err := WithTenant(""); !errors.Is(err, ErrEmptyTenant) {
		t.Fatalf("got %v", err)
	}
	if _, err := UnaryInterceptor(""); !errors.Is(err, ErrEmptyTenant) {
		t.Fatalf("got %v", err)
	}
	if _, err := StreamInterceptor(""); !errors.Is(err, ErrEmptyTenant) {
		t.Fatalf("got %v", err)
	}
}

func refusal(t *testing.T, code codes.Code, reason, domain string, md map[string]string) error {
	t.Helper()
	st, err := status.New(code, "refused").WithDetails(&errdetails.ErrorInfo{Reason: reason, Domain: domain, Metadata: md})
	if err != nil {
		t.Fatal(err)
	}
	return st.Err()
}

func TestWrongCellIsRecognisedAndItsMetadataRead(t *testing.T) {
	md := map[string]string{"cell": "aws-stg-b", "root_snapshot_id": "snap-41", "root_generated_at": "2026-10-25T12:00:00Z"}
	err := refusal(t, codes.FailedPrecondition, WrongCellReason, SeamErrorDomain, md)
	if !IsWrongCell(err) {
		t.Fatal("WRONG_CELL not recognised")
	}
	if got := SeamErrorInfo(err).GetMetadata(); !reflect.DeepEqual(got, md) {
		t.Fatalf("metadata %v", got)
	}
}

func TestOnlyASeamDomainFailedPreconditionWrongCellCounts(t *testing.T) {
	for name, err := range map[string]error{
		"other reason": refusal(t, codes.FailedPrecondition, "stream_id_mismatch", SeamErrorDomain, nil),
		"other domain": refusal(t, codes.FailedPrecondition, WrongCellReason, "example.com", nil),
		"other code":   refusal(t, codes.Unavailable, WrongCellReason, SeamErrorDomain, nil),
		"no detail":    status.Error(codes.FailedPrecondition, "refused"),
		"not a status": errors.New("boom"),
	} {
		if IsWrongCell(err) {
			t.Errorf("%s: read as WRONG_CELL", name)
		}
	}
	if SeamErrorInfo(errors.New("boom")) != nil {
		t.Error("a non-status error has no ErrorInfo")
	}
}

func TestTenantMovingIsRecognisedAndIsNotWrongCell(t *testing.T) {
	md := map[string]string{"move_id": "mv-1", "target_cell": "aws-stg-b"}
	err := refusal(t, codes.FailedPrecondition, TenantMovingReason, SeamErrorDomain, md)
	if !IsTenantMoving(err) || IsWrongCell(err) {
		t.Fatal("TENANT_MOVING misclassified")
	}
	if got := SeamErrorInfo(err).GetMetadata(); !reflect.DeepEqual(got, md) {
		t.Fatalf("metadata %v", got)
	}
	if IsTenantMoving(refusal(t, codes.FailedPrecondition, WrongCellReason, SeamErrorDomain, nil)) {
		t.Fatal("WRONG_CELL read as TENANT_MOVING")
	}
	if IsTenantMoving(refusal(t, codes.Unavailable, TenantMovingReason, SeamErrorDomain, nil)) {
		t.Fatal("a non-FAILED_PRECONDITION read as TENANT_MOVING")
	}
}

func TestRefusalUnrecordedIsRecognisedOnTheReasonOnly(t *testing.T) {
	err := refusal(t, codes.FailedPrecondition, RefusalUnrecordedReason, SeamErrorDomain, nil)
	if !IsRefusalUnrecorded(err) || IsTenantMoving(err) || IsWrongCell(err) {
		t.Fatal("REFUSAL_UNRECORDED misclassified")
	}
	if IsRefusalUnrecorded(refusal(t, codes.FailedPrecondition, TenantMovingReason, SeamErrorDomain, nil)) {
		t.Fatal("TENANT_MOVING read as REFUSAL_UNRECORDED")
	}
	if IsRefusalUnrecorded(refusal(t, codes.Unavailable, RefusalUnrecordedReason, SeamErrorDomain, nil)) {
		t.Fatal("a non-FAILED_PRECONDITION read as REFUSAL_UNRECORDED")
	}
	if IsRefusalUnrecorded(refusal(t, codes.FailedPrecondition, RefusalUnrecordedReason, "example.com", nil)) {
		t.Fatal("a foreign-domain ErrorInfo read as REFUSAL_UNRECORDED")
	}
}

func TestAuthorizeRecordResultsAreClassifiedByStatusCodeOnly(t *testing.T) {
	// Every miss is one NOT_FOUND whatever its text; the message is never read.
	for _, msg := range []string{"no such authorize record", "", "anything else"} {
		err := status.Error(codes.NotFound, msg)
		if !IsAuthorizeRecordNotFound(err) || IsAuthorizeRecordUnavailable(err) {
			t.Fatalf("NOT_FOUND %q misclassified", msg)
		}
	}
	unavailable := refusal(t, codes.Unavailable, KeyAccessDeniedReason, SeamErrorDomain, nil)
	if !IsAuthorizeRecordUnavailable(unavailable) || IsAuthorizeRecordNotFound(unavailable) {
		t.Fatal("custody UNAVAILABLE misclassified")
	}
	if !IsAuthorizeRecordUnavailable(status.Error(codes.Unavailable, "transport")) {
		t.Fatal("a reason-less UNAVAILABLE is the same class on this read")
	}
	if IsRefusalUnrecorded(unavailable) || IsTenantMoving(unavailable) {
		t.Fatal("KEY_ACCESS_DENIED read as another refusal")
	}
	for _, err := range []error{nil, errors.New("boom"), status.Error(codes.PermissionDenied, "confined")} {
		if IsAuthorizeRecordNotFound(err) || IsAuthorizeRecordUnavailable(err) {
			t.Fatalf("%v misclassified", err)
		}
	}
}

func TestVersionDrainedIsRecognisedAndIsNeitherMoveNorWrongCell(t *testing.T) {
	md := map[string]string{"admitted_generation": "41", "floor_generation": "42"}
	err := refusal(t, codes.FailedPrecondition, VersionDrainedReason, SeamErrorDomain, md)
	if !IsVersionDrained(err) || IsTenantMoving(err) || IsWrongCell(err) {
		t.Fatal("VERSION_DRAINED misclassified")
	}
	if got := SeamErrorInfo(err).GetMetadata(); !reflect.DeepEqual(got, md) {
		t.Fatalf("metadata %v", got)
	}
	for _, other := range []error{
		refusal(t, codes.FailedPrecondition, TenantMovingReason, SeamErrorDomain, nil),
		refusal(t, codes.FailedPrecondition, WrongCellReason, SeamErrorDomain, nil),
		refusal(t, codes.Unavailable, VersionDrainedReason, SeamErrorDomain, nil),
	} {
		if IsVersionDrained(other) {
			t.Fatalf("%v read as VERSION_DRAINED", other)
		}
	}
}
