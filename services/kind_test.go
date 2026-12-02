package services

import (
	"testing"

	"github.com/urfave/cli"
	pb "github.com/webtor-io/abuse-store/proto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestPolicyResolve(t *testing.T) {
	p := defaultPolicy()
	req := func(k pb.Kind, rc, work string, c pb.PushRequest_Cause) *pb.PushRequest {
		return &pb.PushRequest{Kind: k, RiskClass: rc, Work: work, Cause: c}
	}
	tests := []struct {
		name  string
		in    *pb.PushRequest
		admin bool
		kind  pb.Kind
		class string
		code  codes.Code
	}{
		{"public default copyright", req(0, "", "", 0), false, pb.Kind_KIND_COPYRIGHT, "", codes.OK},
		{"public cause intimate", req(0, "", "", pb.PushRequest_INTIMATE_IMAGE), false, pb.Kind_KIND_INTIMATE_IMAGE, "", codes.OK},
		{"public explicit copyright", req(pb.Kind_KIND_COPYRIGHT, "", "", 0), false, pb.Kind_KIND_COPYRIGHT, "", codes.OK},
		{"public csam", req(pb.Kind_KIND_CSAM, "", "", 0), false, 0, "", codes.PermissionDenied},
		{"public risk", req(pb.Kind_KIND_RISK_CLASS, "ZOOPHILIA", "", 0), false, 0, "", codes.PermissionDenied},
		{"public malware", req(pb.Kind_KIND_MALWARE, "", "", 0), false, 0, "", codes.PermissionDenied},
		{"public other", req(pb.Kind_KIND_OTHER, "", "w", 0), false, 0, "", codes.PermissionDenied},
		{"admin unspecified", req(0, "", "", 0), true, pb.Kind_KIND_UNSPECIFIED, "", codes.OK},
		{"admin risk normalised", req(pb.Kind_KIND_RISK_CLASS, "junior-idol", "", 0), true, pb.Kind_KIND_RISK_CLASS, "JUNIOR_IDOL", codes.OK},
		{"admin risk unknown class", req(pb.Kind_KIND_RISK_CLASS, "NO_REVENUE", "", 0), true, 0, "", codes.InvalidArgument},
		{"admin risk empty class", req(pb.Kind_KIND_RISK_CLASS, "", "", 0), true, 0, "", codes.InvalidArgument},
		{"admin csam with class", req(pb.Kind_KIND_CSAM, "ZOOPHILIA", "", 0), true, 0, "", codes.InvalidArgument},
		{"admin csam", req(pb.Kind_KIND_CSAM, "", "", 0), true, pb.Kind_KIND_CSAM, "", codes.OK},
		{"admin other no work", req(pb.Kind_KIND_OTHER, "", "", 0), true, 0, "", codes.InvalidArgument},
		{"admin other", req(pb.Kind_KIND_OTHER, "", "why", 0), true, pb.Kind_KIND_OTHER, "", codes.OK},
		{"admin csam on csam report", req(pb.Kind_KIND_CSAM, "", "", pb.PushRequest_CSAM_REPORT), true, pb.Kind_KIND_CSAM, "", codes.OK},
		{"public csam report inferred", req(0, "", "", pb.PushRequest_CSAM_REPORT), false, pb.Kind_KIND_CSAM_REPORT, "", codes.OK},
		{"admin csam report inferred", req(0, "", "", pb.PushRequest_CSAM_REPORT), true, pb.Kind_KIND_CSAM_REPORT, "", codes.OK},
		{"public csam report explicit", req(pb.Kind_KIND_CSAM_REPORT, "", "", pb.PushRequest_CSAM_REPORT), false, pb.Kind_KIND_CSAM_REPORT, "", codes.OK},
		{"admin csam report explicit", req(pb.Kind_KIND_CSAM_REPORT, "", "", pb.PushRequest_CSAM_REPORT), true, pb.Kind_KIND_CSAM_REPORT, "", codes.OK},
		{"public csam on csam report", req(pb.Kind_KIND_CSAM, "", "", pb.PushRequest_CSAM_REPORT), false, 0, "", codes.PermissionDenied},
		{"public copyright on csam report", req(pb.Kind_KIND_COPYRIGHT, "", "", pb.PushRequest_CSAM_REPORT), false, 0, "", codes.InvalidArgument},
		{"admin malware on csam report", req(pb.Kind_KIND_MALWARE, "", "", pb.PushRequest_CSAM_REPORT), true, 0, "", codes.InvalidArgument},
		{"public csam report kind on takedown", req(pb.Kind_KIND_CSAM_REPORT, "", "", 0), false, 0, "", codes.InvalidArgument},
		{"csam report with class", req(pb.Kind_KIND_CSAM_REPORT, "ZOOPHILIA", "", pb.PushRequest_CSAM_REPORT), true, 0, "", codes.InvalidArgument},
		{"unknown kind", req(99, "", "", 0), true, 0, "", codes.InvalidArgument},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			k, class, err := p.Resolve(tc.in, tc.admin)
			if status.Code(err) != tc.code {
				t.Fatalf("code = %v (%v), want %v", status.Code(err), err, tc.code)
			}
			if err == nil && (k != tc.kind || class != tc.class) {
				t.Fatalf("got %v %q, want %v %q", k, class, tc.kind, tc.class)
			}
		})
	}
}

func TestPolicyRequireKind(t *testing.T) {
	p := defaultPolicy()
	p.RequireKind = true
	if _, _, err := p.Resolve(&pb.PushRequest{}, true); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("admin without kind: %v", err)
	}
	if k, _, err := p.Resolve(&pb.PushRequest{}, false); err != nil || k != pb.Kind_KIND_COPYRIGHT {
		t.Fatalf("public is derived, not required: %v %v", k, err)
	}
	if k, _, err := p.Resolve(&pb.PushRequest{Cause: pb.PushRequest_CSAM_REPORT}, true); err != nil || k != pb.Kind_KIND_CSAM_REPORT {
		t.Fatalf("admin CSAM report is derived, not required: %v %v", k, err)
	}
}

func TestPolicyActor(t *testing.T) {
	p := defaultPolicy()
	tests := []struct {
		in    string
		admin bool
		src   pb.PushRequest_Source
		want  string
		code  codes.Code
	}{
		{"", false, pb.PushRequest_FORM, "form", codes.OK},
		{"", false, pb.PushRequest_MAIL, "mail-intake", codes.OK},
		{"", true, pb.PushRequest_MAIL, "", codes.OK},
		{"owner", true, pb.PushRequest_MAIL, "owner", codes.OK},
		{"robot", true, pb.PushRequest_MAIL, "", codes.InvalidArgument},
	}
	for _, tc := range tests {
		got, err := p.Actor(tc.in, tc.admin, tc.src)
		if status.Code(err) != tc.code || got != tc.want {
			t.Errorf("Actor(%q, %v, %v) = %q, %v; want %q, %v", tc.in, tc.admin, tc.src, got, err, tc.want, tc.code)
		}
	}
	// The service's own name for a hand edit, even if ACTORS lists it.
	p = policyFromArgs(t, "--actors", "owner,"+actorOutside)
	if got, err := p.Actor(actorOutside, true, 0); status.Code(err) != codes.InvalidArgument {
		t.Errorf("Actor(%q) with it in ACTORS = %q, %v; want InvalidArgument", actorOutside, got, err)
	}
}

func TestEffectiveKind(t *testing.T) {
	if got := effectiveKind(pb.Kind_KIND_COPYRIGHT, pb.Kind_KIND_CSAM); got != pb.Kind_KIND_CSAM {
		t.Errorf("got %v", got)
	}
	if got := effectiveKind(pb.Kind_KIND_OTHER, pb.Kind_KIND_MALWARE); got != pb.Kind_KIND_MALWARE {
		t.Errorf("got %v", got)
	}
	if got := effectiveKind(); got != pb.Kind_KIND_UNSPECIFIED {
		t.Errorf("got %v", got)
	}
	if !forcesPurgeNow(pb.Kind_KIND_CSAM) || !forcesPurgeNow(pb.Kind_KIND_RISK_CLASS) || forcesPurgeNow(pb.Kind_KIND_COPYRIGHT) || forcesPurgeNow(pb.Kind_KIND_CSAM_REPORT) {
		t.Error("forcesPurgeNow")
	}
	if exemptable(pb.Kind_KIND_CSAM) || !exemptable(pb.Kind_KIND_MALWARE) || !exemptable(pb.Kind_KIND_CSAM_REPORT) {
		t.Error("exemptable")
	}
	if !publicKind(pb.Kind_KIND_COPYRIGHT) || !publicKind(pb.Kind_KIND_UNSPECIFIED) || !publicKind(pb.Kind_KIND_CSAM_REPORT) || publicKind(pb.Kind_KIND_MALWARE) {
		t.Error("publicKind")
	}
	// Heaviest first, every kind placed.
	order := []pb.Kind{pb.Kind_KIND_CSAM, pb.Kind_KIND_RISK_CLASS, pb.Kind_KIND_CSAM_REPORT, pb.Kind_KIND_MALWARE,
		pb.Kind_KIND_INTIMATE_IMAGE, pb.Kind_KIND_COPYRIGHT, pb.Kind_KIND_OTHER, pb.Kind_KIND_UNSPECIFIED}
	if len(order) != len(pb.Kind_name) {
		t.Fatalf("order lists %d kinds of %d", len(order), len(pb.Kind_name))
	}
	for i := 1; i < len(order); i++ {
		if severity(order[i-1]) <= severity(order[i]) {
			t.Errorf("%v is not heavier than %v", order[i-1], order[i])
		}
	}
}

func policyFromArgs(t *testing.T, args ...string) *Policy {
	t.Helper()
	var got *Policy
	app := cli.NewApp()
	app.Flags = RegisterPolicyFlags(nil)
	app.Action = func(c *cli.Context) error { got = NewPolicy(c); return nil }
	if err := app.Run(append([]string{"x"}, args...)); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestPolicyFlagsIgnoreEmptyItems(t *testing.T) {
	p := policyFromArgs(t, "--risk-classes", "", "--actors", " owner, ,form ")
	if len(p.RiskClasses) != 5 || !p.RiskClasses["ZOOPHILIA"] || p.RiskClasses[""] {
		t.Errorf("risk classes: %v", p.RiskClasses)
	}
	if len(p.Actors) != 2 || !p.Actors["owner"] || !p.Actors["form"] {
		t.Errorf("actors: %v", p.Actors)
	}
	p = policyFromArgs(t, "--risk-classes", "ZOOPHILIA,")
	if len(p.RiskClasses) != 1 || !p.RiskClasses["ZOOPHILIA"] {
		t.Errorf("risk classes: %v", p.RiskClasses)
	}
	if p.RequireKind {
		t.Error("require-kind defaults off")
	}
}
