package main

import (
	"context"
	"net"
	"strconv"
	"strings"
	"testing"

	pb "github.com/webtor-io/abuse-store/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type recorder struct {
	pb.UnimplementedAbuseStoreServer
	got        *pb.PushRequest
	gotExempt  *pb.ExemptRequest
	exemptErr  error
	gotConfirm *pb.ConfirmRequest
	gotLift    *pb.LiftRequest
	liftReply  *pb.LiftReply
}

func (r *recorder) Confirm(_ context.Context, in *pb.ConfirmRequest) (*pb.ConfirmReply, error) {
	r.gotConfirm = in
	return &pb.ConfirmReply{Status: pb.ConfirmReply_CONFIRMED, Hashes: 2}, nil
}

func (r *recorder) Exempt(_ context.Context, in *pb.ExemptRequest) (*pb.ExemptReply, error) {
	r.gotExempt = in
	if r.exemptErr != nil {
		return nil, r.exemptErr
	}
	return &pb.ExemptReply{Rows: 1}, nil
}

func (r *recorder) Push(_ context.Context, in *pb.PushRequest) (*pb.PushReply, error) {
	r.got = in
	return &pb.PushReply{}, nil
}

// Every push flag reaches the request; --subject and --started-at used to be
// parsed and then dropped.
func TestPushFlagsReachTheRequest(t *testing.T) {
	r, port := serveRecorder(t)

	run := func(args ...string) *pb.PushRequest {
		t.Helper()
		r.got = nil
		if err := newApp().Run(append([]string{"cli", "--host", "127.0.0.1", "--port", port, "push"}, args...)); err != nil {
			t.Fatal(err)
		}
		return r.got
	}

	const a, b, c = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "cccccccccccccccccccccccccccccccccccccccc"
	got := run("--hash", a, "--extra-hash", b, "--extra-hash", c, "--purge-now", "--source", "mail",
		"--subject", "s", "--started-at", "2026-11-21T10:00:00Z", "--notice-id", "n",
		"--reporter-name", "R", "--good-faith", "--authorized")
	want := &pb.PushRequest{Infohash: a, ExtraInfohashes: []string{b, c}, PurgeNow: true, Source: pb.PushRequest_MAIL,
		Subject: "s", StartedAt: 1795255200, NoticeId: "n", Cause: pb.PushRequest_ILLEGAL_CONTENT,
		ReporterName: "R", GoodFaith: true, Authorized: true}
	if !proto.Equal(got, want) {
		t.Fatalf("got  %v\nwant %v", got, want)
	}

	// Defaults: a form report, purged after the delay.
	if got := run("--hash", a, "--started-at", "1795255200"); got.Source != pb.PushRequest_FORM || got.PurgeNow || got.StartedAt != 1795255200 {
		t.Fatalf("defaults: %v", got)
	}

	for flag, want := range map[string]pb.PushRequest_Cause{"illegal": pb.PushRequest_ILLEGAL_CONTENT, "malware": pb.PushRequest_MALWARE,
		"app_error": pb.PushRequest_APP_ERROR, "question": pb.PushRequest_QUESTION, "csam_report": pb.PushRequest_CSAM_REPORT,
		"intimate_image": pb.PushRequest_INTIMATE_IMAGE} {
		if got := run("--hash", a, "--cause", flag); got.Cause != want {
			t.Errorf("--cause %s sent %v, want %v", flag, got.Cause, want)
		}
	}

	for _, bad := range [][]string{{"--hash", a, "--source", "fax"}, {"--hash", a, "--started-at", "yesterday"}, {"--hash", a, "--cause", "spam"}} {
		if err := newApp().Run(append([]string{"cli", "--host", "127.0.0.1", "--port", port, "push"}, bad...)); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

func serveRecorder(t *testing.T) (*recorder, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &recorder{}
	gs := grpc.NewServer()
	pb.RegisterAbuseStoreServer(gs, r)
	go func() { _ = gs.Serve(ln) }()
	t.Cleanup(gs.Stop)
	return r, strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
}

// exempt sends --hash and --reason; a refusal comes back as an error naming
// the gRPC code, which main prints before exiting 1.
func TestExemptFlagsAndErrors(t *testing.T) {
	r, port := serveRecorder(t)
	const a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	run := func() error {
		return newApp().Run([]string{"cli", "-H", "127.0.0.1", "-P", port, "exempt", "--hash", a, "--reason", "reviewed"})
	}
	if err := run(); err != nil {
		t.Fatal(err)
	}
	if want := (&pb.ExemptRequest{Infohash: a, Reason: "reviewed"}); !proto.Equal(r.gotExempt, want) {
		t.Fatalf("got  %v\nwant %v", r.gotExempt, want)
	}
	for _, c := range []codes.Code{codes.FailedPrecondition, codes.NotFound} {
		r.exemptErr = status.Error(c, "no")
		if err := run(); err == nil || !strings.Contains(err.Error(), "code = "+c.String()) {
			t.Errorf("%v: got error %v", c, err)
		}
	}
}

// confirm sends --token.
func TestConfirmSendsTheToken(t *testing.T) {
	r, port := serveRecorder(t)
	if err := newApp().Run([]string{"cli", "-H", "127.0.0.1", "-P", port, "confirm", "--token", "tok"}); err != nil {
		t.Fatal(err)
	}
	if want := (&pb.ConfirmRequest{Token: "tok"}); !proto.Equal(r.gotConfirm, want) {
		t.Fatalf("got  %v\nwant %v", r.gotConfirm, want)
	}
}

func (r *recorder) Lift(_ context.Context, in *pb.LiftRequest) (*pb.LiftReply, error) {
	r.gotLift = in
	if r.liftReply != nil {
		return r.liftReply, nil
	}
	return &pb.LiftReply{}, nil
}

func TestPushKindFlags(t *testing.T) {
	r, port := serveRecorder(t)
	const a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	err := newApp().Run([]string{"cli", "-H", "127.0.0.1", "-P", port, "push", "--hash", a,
		"--kind", "risk_class", "--risk-class", "junior-idol", "--actor", "content-agent"})
	if err != nil {
		t.Fatal(err)
	}
	want := &pb.PushRequest{Infohash: a, Kind: pb.Kind_KIND_RISK_CLASS, RiskClass: "junior-idol", Actor: "content-agent",
		Source: pb.PushRequest_FORM, Cause: pb.PushRequest_ILLEGAL_CONTENT}
	if !proto.Equal(r.got, want) {
		t.Fatalf("got  %v\nwant %v", r.got, want)
	}
	if err := newApp().Run([]string{"cli", "-H", "127.0.0.1", "-P", port, "push", "--hash", a, "--cause", "csam_report", "--kind", "csam_report"}); err != nil {
		t.Fatal(err)
	}
	if r.got.GetKind() != pb.Kind_KIND_CSAM_REPORT || r.got.GetCause() != pb.PushRequest_CSAM_REPORT {
		t.Fatalf("--kind csam_report sent %v", r.got)
	}
}

func TestPushUnknownKind(t *testing.T) {
	r, port := serveRecorder(t)
	err := newApp().Run([]string{"cli", "-H", "127.0.0.1", "-P", port, "push", "--hash", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "--kind", "csm"})
	if err == nil || r.got != nil {
		t.Fatalf("err=%v got=%v", err, r.got)
	}
}

func TestLiftFlags(t *testing.T) {
	r, port := serveRecorder(t)
	const a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	r.liftReply = &pb.LiftReply{Rows: 2, StillBlockedRows: 3, StillBlockedKinds: []pb.Kind{pb.Kind_KIND_CSAM, pb.Kind_KIND_MALWARE}, Purged: true, PayloadKnown: true}
	if err := newApp().Run([]string{"cli", "-H", "127.0.0.1", "-P", port, "lift", "--hash", a, "--reason", "r", "--actor", "owner"}); err != nil {
		t.Fatal(err)
	}
	if want := (&pb.LiftRequest{Infohash: a, Reason: "r", Actor: "owner"}); !proto.Equal(r.gotLift, want) {
		t.Fatalf("got  %v\nwant %v", r.gotLift, want)
	}
	fp := strings.Repeat("ab", 32)
	if err := newApp().Run([]string{"cli", "-H", "127.0.0.1", "-P", port, "lift", "--fp", fp, "--reason", "r"}); err != nil {
		t.Fatal(err)
	}
	if len(r.gotLift.GetFingerprint()) != 32 || r.gotLift.GetInfohash() != "" {
		t.Fatalf("fp lift: %v", r.gotLift)
	}
	r.gotLift = nil
	for _, bad := range [][]string{{}, {"--hash", a, "--fp", fp}, {"--fp", "abcd"}} {
		if err := newApp().Run(append([]string{"cli", "-H", "127.0.0.1", "-P", port, "lift"}, bad...)); err == nil || r.gotLift != nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

func TestExemptActor(t *testing.T) {
	r, port := serveRecorder(t)
	const a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if err := newApp().Run([]string{"cli", "-H", "127.0.0.1", "-P", port, "exempt", "--hash", a, "--reason", "x", "--actor", "owner"}); err != nil {
		t.Fatal(err)
	}
	if want := (&pb.ExemptRequest{Infohash: a, Reason: "x", Actor: "owner"}); !proto.Equal(r.gotExempt, want) {
		t.Fatalf("got %v", r.gotExempt)
	}
}

func TestFormatLift(t *testing.T) {
	for _, c := range []struct {
		in   *pb.LiftReply
		want string
	}{
		{&pb.LiftReply{Rows: 1, StillBlockedRows: 2, StillBlockedKinds: []pb.Kind{pb.Kind_KIND_CSAM, pb.Kind_KIND_COPYRIGHT}, Purged: true, PayloadKnown: true},
			"rows=1 still_blocked_rows=2 still_blocked_kinds=CSAM,COPYRIGHT purged=true payload_known=true"},
		{&pb.LiftReply{}, "rows=0 still_blocked_rows=0 still_blocked_kinds= purged=false payload_known=false"},
		{&pb.LiftReply{Rows: 1, StillBlockedRows: 1, StillBlockedKinds: []pb.Kind{pb.Kind_KIND_CSAM_REPORT}, PayloadKnown: true},
			"rows=1 still_blocked_rows=1 still_blocked_kinds=CSAM_REPORT purged=false payload_known=true"},
	} {
		if got := formatLift(c.in); got != c.want {
			t.Errorf("got  %q\nwant %q", got, c.want)
		}
	}
}
