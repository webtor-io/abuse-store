package services

import (
	"strings"

	"github.com/urfave/cli"
	pb "github.com/webtor-io/abuse-store/proto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	riskClassesFlag = "risk-classes"
	actorsFlag      = "actors"
	requireKindFlag = "require-kind"

	defaultRiskClasses = "ZOOPHILIA,JUNIOR_IDOL,TOILET_VOYEUR,BATH_VOYEUR,ANIMAL_CRUSH"
	defaultActors      = "form,mail-intake,content-agent,prod-agent,skiplist-agent,executor,owner,claude-code,review-job"
)

func RegisterPolicyFlags(f []cli.Flag) []cli.Flag {
	return append(f,
		cli.StringFlag{
			Name:   riskClassesFlag,
			Usage:  "comma-separated risk classes accepted with KIND_RISK_CLASS",
			Value:  defaultRiskClasses,
			EnvVar: "RISK_CLASSES",
		},
		cli.StringFlag{
			Name:   actorsFlag,
			Usage:  "comma-separated values accepted as the pushing actor",
			Value:  defaultActors,
			EnvVar: "ACTORS",
		},
		cli.BoolFlag{
			Name:   requireKindFlag,
			Usage:  "reject admin Push without a kind",
			EnvVar: "REQUIRE_KIND",
		},
	)
}

// Policy holds what the configuration says about ban kinds and actors.
type Policy struct {
	RiskClasses map[string]bool
	Actors      map[string]bool
	RequireKind bool
}

// splitSet splits on commas, trims, drops empty items; an empty result gives
// the default (a helm-rendered empty value must not wipe the list).
func splitSet(s, def string, norm func(string) string) map[string]bool {
	set := map[string]bool{}
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			set[norm(v)] = true
		}
	}
	if len(set) == 0 {
		return splitSet(def, def, norm)
	}
	return set
}

func normClass(s string) string { return strings.ReplaceAll(strings.ToUpper(s), "-", "_") }

func NewPolicy(c *cli.Context) *Policy {
	return &Policy{
		RiskClasses: splitSet(c.String(riskClassesFlag), defaultRiskClasses, normClass),
		Actors:      splitSet(c.String(actorsFlag), defaultActors, func(s string) string { return s }),
		RequireKind: c.Bool(requireKindFlag),
	}
}

// defaultPolicy is used where no policy was configured (tests building a
// GRPC literal).
func defaultPolicy() *Policy {
	return &Policy{
		RiskClasses: splitSet("", defaultRiskClasses, normClass),
		Actors:      splitSet("", defaultActors, func(s string) string { return s }),
	}
}

// Resolve gives the kind to store and the normalised risk class.
func (p *Policy) Resolve(in *pb.PushRequest, admin bool) (pb.Kind, string, error) {
	k := in.GetKind()
	if _, ok := pb.Kind_name[int32(k)]; !ok {
		return 0, "", status.Error(codes.InvalidArgument, "unknown kind")
	}
	csamReport := in.GetCause() == pb.PushRequest_CSAM_REPORT
	if k == pb.Kind_KIND_UNSPECIFIED {
		if in.GetRiskClass() != "" {
			return 0, "", status.Error(codes.InvalidArgument, "risk_class needs KIND_RISK_CLASS")
		}
		if csamReport {
			return pb.Kind_KIND_CSAM_REPORT, "", nil
		}
		if !admin {
			switch in.GetCause() {
			case pb.PushRequest_ILLEGAL_CONTENT:
				return pb.Kind_KIND_COPYRIGHT, "", nil
			case pb.PushRequest_INTIMATE_IMAGE:
				return pb.Kind_KIND_INTIMATE_IMAGE, "", nil
			}
		} else if p.RequireKind {
			return 0, "", status.Error(codes.InvalidArgument, "kind is required")
		}
		return pb.Kind_KIND_UNSPECIFIED, "", nil
	}
	if !admin && !publicKind(k) {
		return 0, "", status.Error(codes.PermissionDenied, "kind is not allowed on the public port")
	}
	// KIND_CSAM_REPORT is the cause's own kind, and the cause takes no other
	// but KIND_CSAM (the admin port's verdict on it): the letters go by cause.
	if (k == pb.Kind_KIND_CSAM_REPORT) != csamReport && !(csamReport && k == pb.Kind_KIND_CSAM) {
		return 0, "", status.Error(codes.InvalidArgument, "cause CSAM_REPORT bans as KIND_CSAM_REPORT or KIND_CSAM, and KIND_CSAM_REPORT needs that cause")
	}
	class := normClass(strings.TrimSpace(in.GetRiskClass()))
	switch {
	case k == pb.Kind_KIND_RISK_CLASS:
		if !p.RiskClasses[class] {
			return 0, "", status.Error(codes.InvalidArgument, "unknown risk_class")
		}
	case class != "":
		return 0, "", status.Error(codes.InvalidArgument, "risk_class needs KIND_RISK_CLASS")
	}
	if k == pb.Kind_KIND_OTHER && strings.TrimSpace(in.GetWork()) == "" {
		return 0, "", status.Error(codes.InvalidArgument, "KIND_OTHER needs the reason in work")
	}
	return k, class, nil
}

// Actor validates the stated actor; the public port defaults it from source.
// actorOutside is the service's own name for a hand edit, refused even if
// ACTORS lists it: a caller must not pass for one.
func (p *Policy) Actor(in string, admin bool, src pb.PushRequest_Source) (string, error) {
	in = strings.TrimSpace(in)
	if in == "" {
		switch {
		case admin:
			return "", nil
		case src == pb.PushRequest_FORM:
			return "form", nil
		default:
			return "mail-intake", nil
		}
	}
	if !p.Actors[in] || in == actorOutside {
		return "", status.Error(codes.InvalidArgument, "unknown actor")
	}
	return in, nil
}

// forcesPurgeNow: these kinds are always purged at once and never exempted.
// Not KIND_CSAM_REPORT: anyone can send one, so its purge waits for review.
func forcesPurgeNow(k pb.Kind) bool {
	return k == pb.Kind_KIND_CSAM || k == pb.Kind_KIND_RISK_CLASS
}

func exemptable(k pb.Kind) bool { return !forcesPurgeNow(k) }

// publicKind: kinds the public port accepts.
func publicKind(k pb.Kind) bool {
	return k == pb.Kind_KIND_COPYRIGHT || k == pb.Kind_KIND_INTIMATE_IMAGE || k == pb.Kind_KIND_CSAM_REPORT || k == pb.Kind_KIND_UNSPECIFIED
}

// severity orders kinds: CSAM > RISK_CLASS > CSAM_REPORT > MALWARE > INTIMATE_IMAGE > COPYRIGHT > OTHER > UNSPECIFIED.
// An unverified CSAM report is below a verified class.
func severity(k pb.Kind) int {
	switch k {
	case pb.Kind_KIND_CSAM:
		return 7
	case pb.Kind_KIND_RISK_CLASS:
		return 6
	case pb.Kind_KIND_CSAM_REPORT:
		return 5
	case pb.Kind_KIND_MALWARE:
		return 4
	case pb.Kind_KIND_INTIMATE_IMAGE:
		return 3
	case pb.Kind_KIND_COPYRIGHT:
		return 2
	case pb.Kind_KIND_OTHER:
		return 1
	}
	return 0
}

// effectiveKind is the heaviest of ks; none gives UNSPECIFIED.
func effectiveKind(ks ...pb.Kind) pb.Kind {
	best := pb.Kind_KIND_UNSPECIFIED
	for _, k := range ks {
		if severity(k) > severity(best) {
			best = k
		}
	}
	return best
}
