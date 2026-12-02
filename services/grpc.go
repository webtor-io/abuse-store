package services

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pkg/errors"
	uuid "github.com/satori/go.uuid"
	"github.com/urfave/cli"
	m "github.com/webtor-io/abuse-store/models"
	pb "github.com/webtor-io/abuse-store/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	log "github.com/sirupsen/logrus"
)

// infohashRe matches a full v1 infohash and nothing else. It is anchored:
// the previous pattern was not, so any string containing five hex characters
// anywhere passed — which is how 51 rows carrying magnet URIs and web links
// got stored verbatim as stoplist keys, blocking nothing.
var infohashRe = regexp.MustCompile(`^[0-9a-f]{40}$`)

// normalizeInfohash trims and lowercases before validation, so a hash pasted
// in upper case (as many trackers emit) is accepted rather than rejected or,
// worse, silently reduced to nothing upstream.
func normalizeInfohash(h string) string {
	return strings.ToLower(strings.TrimSpace(h))
}

const (
	grpcHostFlag    = "grpc-host"
	grpcPortFlag    = "grpc-port"
	adminPortFlag   = "admin-port"
	formConfirmFlag = "form-confirm"
	confirmURLFlag  = "confirm-url"
	csamCapFlag     = "csam-report-daily-cap"
)

// adminHost is where the admin listener binds, and the whole of its access
// control: only something inside the pod's network namespace reaches it,
// which from outside means kubectl port-forward to the pod. It has no
// Service port and needs no containerPort.
const adminHost = "127.0.0.1"

func RegisterGRPCFlags(f []cli.Flag) []cli.Flag {
	return append(f,
		cli.StringFlag{
			Name:   grpcHostFlag,
			Usage:  "grpc listening host",
			Value:  "",
			EnvVar: "GRPC_HOST",
		},
		cli.IntFlag{
			Name:   grpcPortFlag,
			Usage:  "grpc listening port",
			Value:  50051,
			EnvVar: "GRPC_PORT",
		},
		cli.IntFlag{
			Name:   adminPortFlag,
			Usage:  "admin grpc port on " + adminHost + " (Push with purge_now honoured, Check, Exempt); 0 disables it",
			Value:  50052,
			EnvVar: "ADMIN_GRPC_PORT",
		},
		cli.BoolFlag{
			Name:   formConfirmFlag,
			Usage:  "hold ILLEGAL_CONTENT and INTIMATE_IMAGE notices from the form on the public port until the reporter confirms them through a link mailed to them",
			EnvVar: "FORM_CONFIRM",
		},
		cli.StringFlag{
			Name:   confirmURLFlag,
			Usage:  "page the confirmation link opens; the token is appended as ?t=",
			Value:  "https://webtor.io/support/confirm",
			EnvVar: "CONFIRM_URL",
		},
		// Uint: a negative value fails the start.
		cli.UintFlag{
			Name:   csamCapFlag,
			Usage:  "most CSAM reports the public port bans in 24 hours; past it they are mailed to support only, 0 never bans them",
			Value:  50,
			EnvVar: "CSAM_REPORT_DAILY_CAP",
		},
	)
}

// gracefulStopTimeout bounds how long shutdown waits for in-flight RPCs.
// Check answers from a local KV and Push is dominated by one insert, so the
// real tail is far below this; the pod's terminationGracePeriodSeconds is 30,
// leaving room for Badger to close afterwards.
const gracefulStopTimeout = 15 * time.Second

// GRPC serves one listener. The public one (the Service, no authentication)
// serves Push and Check and ignores purge_now; the admin one also honours
// purge_now and serves Exempt, the two calls that override a decision: an
// immediate ban beats an exemption, an exemption lifts a ban.
//
// With formConfirm, the public one holds form notices that would ban until
// their reporter confirms them (Confirm, on both listeners). csamCap bounds
// the CSAM reports it bans in a day (0: none); the admin one has no cap.
type GRPC struct {
	pb.UnimplementedAbuseStoreServer
	host        string
	port        int
	admin       bool
	formConfirm bool
	confirmURL  string
	csamCap     uint
	ln          net.Listener
	store       *Store
	mailer      *Mailer
	policy      *Policy
	mu          sync.Mutex
	gs          *grpc.Server
}

func NewGRPC(c *cli.Context, s *Store, mr *Mailer) *GRPC {
	return &GRPC{
		host:        c.String(grpcHostFlag),
		port:        c.Int(grpcPortFlag),
		formConfirm: c.Bool(formConfirmFlag),
		confirmURL:  c.String(confirmURLFlag),
		csamCap:     c.Uint(csamCapFlag),
		policy:      NewPolicy(c),
		store:       s,
		mailer:      mr,
	}
}

// NewAdminGRPC is the admin listener on adminHost, or nil with --admin-port 0.
func NewAdminGRPC(c *cli.Context, s *Store, mr *Mailer) *GRPC {
	if c.Int(adminPortFlag) == 0 {
		return nil
	}
	return &GRPC{
		host:   adminHost,
		port:   c.Int(adminPortFlag),
		admin:  true,
		policy: NewPolicy(c),
		store:  s,
		mailer: mr,
	}
}

func (s *GRPC) Serve() error {
	addr := fmt.Sprintf("%s:%d", s.host, s.port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return errors.Wrap(err, "failed to listen to tcp connection")
	}
	s.ln = ln
	var opts []grpc.ServerOption
	gs := grpc.NewServer(opts...)
	pb.RegisterAbuseStoreServer(gs, s)

	s.mu.Lock()
	s.gs = gs
	s.mu.Unlock()

	log.WithField("admin", s.admin).Infof("serving GRPC at %v", addr)
	return gs.Serve(ln)
}
func (s *GRPC) Push(ctx context.Context, in *pb.PushRequest) (*pb.PushReply, error) {
	startedAt := time.Now()
	if in.GetStartedAt() != 0 {
		startedAt = time.Unix(in.GetStartedAt(), 0)
	}
	// Both end up in a mail header (the subject); smtp.go encodes it as well.
	noticeID := oneLine(in.GetNoticeId())
	if noticeID == "" {
		noticeID = fmt.Sprintf("%s", uuid.NewV4())
	}
	hashes, err := noticeInfohashes(in.GetInfohash(), in.GetExtraInfohashes())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	infohash := hashes[0]

	// A ban has to name what it bans. Without either arm the row is dead
	// weight: no infohash to key the stoplist on, no fingerprint to catch
	// re-uploads — and it used to be worse than useless, because a row with
	// no infohash could not be cached at all and took the whole sync down
	// with it. A CSAM report naming neither is still mailed to support.
	csamReport := in.GetCause() == pb.PushRequest_CSAM_REPORT
	if bans(in.GetCause()) && !csamReport && infohash == "" && len(in.GetFingerprint()) != fingerprintSize {
		return nil, status.Error(codes.InvalidArgument, "illegal content report needs an infohash or a content fingerprint")
	}
	fingerprint := in.GetFingerprint()
	if len(fingerprint) != 0 && len(fingerprint) != fingerprintSize {
		// As Store.Push drops it, but before a held notice is journaled with
		// it (ban_event refuses it): a malformed digest matches nothing.
		log.WithField("infohash", infohash).WithField("len", len(fingerprint)).Warn("dropping fingerprint of wrong length")
		fingerprint = nil
	}
	if csamReport && !s.admin && len(fingerprint) != 0 {
		// Anyone can send one: its fingerprint would block every torrent of
		// the payload, in a row Exempt cannot reach (it takes an infohash)
		// and no purge clears. It blocks by infohash only; the form sends none.
		log.WithField("notice_id", noticeID).WithField("infohash", infohash).Warn("dropping the fingerprint of a public CSAM report")
		fingerprint = nil
	}

	email := in.GetEmail()
	if email != "" {
		match, _ := regexp.MatchString("^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$", email)
		if !match {
			return nil, status.Error(codes.InvalidArgument, "wrong email")
		}
	}

	subject := oneLine(in.GetSubject())
	if subject == "" {
		subject = fmt.Sprintf("Abuse notice %v", noticeID)
	}
	a := &m.Abuse{
		NoticeID:     noticeID,
		StartedAt:    startedAt,
		Work:         in.GetWork(),
		Filename:     in.GetFilename(),
		Infohash:     infohash,
		Description:  in.GetDescription(),
		Email:        email,
		Subject:      subject,
		Fingerprint:  fingerprint,
		Cause:        int(in.GetCause()),
		Source:       int(in.GetSource()),
		ReporterName: in.GetReporterName(),
		GoodFaith:    in.GetGoodFaith(),
		Authorized:   in.GetAuthorized(),
	}
	if bans(in.GetCause()) {
		if err := s.prepareKind(a, in, hashes); err != nil {
			return nil, err
		}
	} else if in.GetKind() != pb.Kind_KIND_UNSPECIFIED || in.GetRiskClass() != "" {
		return nil, status.Error(codes.InvalidArgument, "a kind is a kind of ban, and this cause bans nothing")
	}
	var notBlocked string
	if csamReport {
		var release func()
		notBlocked, release = s.csamReportNotBlocked(ctx, a, hashes)
		// Past the ban below: the cap's count and the bans are one step.
		defer release()
	}
	if !bans(in.GetCause()) || notBlocked != "" {
		s.store.RecordReport(ctx, a.Cause, a.Source, s.portName(), len(named(hashes)))
		n := &Notice{Abuse: a, NotBlocked: notBlocked}
		for _, h := range hashes {
			n.Hashes = append(n.Hashes, NoticeHash{Infohash: h})
		}
		s.notify(n)
		return &pb.PushReply{}, nil
	}
	// Only the public listener has formConfirm (NewGRPC): the automated
	// intake (MAIL) and the admin port ban as before. A CSAM report is never
	// held: access closes at once, and its purge waits for review instead.
	if s.formConfirm && in.GetSource() == pb.PushRequest_FORM && !csamReport {
		return s.askConfirmation(ctx, a, hashes)
	}
	// The block is immediate; the purge waits out the delay unless the caller
	// on the admin port, the kind (CSAM, a risk class) or the server (delay 0)
	// says otherwise. Sync publishes once it is due.
	override := in.GetPurgeNow() && s.admin || forcesPurgeNow(pb.Kind(a.Kind))
	if in.GetPurgeNow() && !s.admin {
		log.WithField("notice_id", noticeID).WithField("infohash", strings.Join(hashes, ",")).
			Warn("purge_now ignored on the public port")
	}
	n, err := s.ban(ctx, a, hashes, override, nil)
	if err != nil {
		return nil, err
	}
	s.notify(n)
	return &pb.PushReply{}, nil
}

// Ports as the rows and the journal name them.
const (
	portPublic = "public"
	portAdmin  = "admin"
)

func (s *GRPC) portName() string {
	if s.admin {
		return portAdmin
	}
	return portPublic
}

// pol is the configured policy, or the default for a GRPC built without one.
func (s *GRPC) pol() *Policy {
	if s.policy == nil {
		return defaultPolicy()
	}
	return s.policy
}

// prepareKind resolves the ban's kind and risk class (Policy.Resolve) and its
// actor, and stamps them on a with the port. The public port derives the
// actor from the source and ignores the caller's: nobody there speaks for
// the owner or an agent.
//
// --require-kind spares one admin call without a kind: purge_now of hashes
// that all block already, with no fingerprint, which only brings their purge
// forward (purge_advanced) and stores no row.
func (s *GRPC) prepareKind(a *m.Abuse, in *pb.PushRequest, hashes []string) error {
	p := s.pol()
	advance := s.admin && in.GetKind() == pb.Kind_KIND_UNSPECIFIED && in.GetPurgeNow() && len(a.Fingerprint) == 0 &&
		!slices.ContainsFunc(hashes, func(h string) bool { return s.store.Check(h, nil) != nil })
	if advance && p.RequireKind {
		q := *p
		q.RequireKind = false
		p = &q
	}
	k, class, err := p.Resolve(in, s.admin)
	if err != nil {
		return err
	}
	actor := in.GetActor()
	if !s.admin {
		actor = ""
	}
	if actor, err = p.Actor(actor, s.admin, in.GetSource()); err != nil {
		return err
	}
	if k == pb.Kind_KIND_UNSPECIFIED && !advance {
		log.WithField("notice_id", a.NoticeID).WithField("actor", actor).Warn("admin ban without a kind")
	}
	a.Kind, a.RiskClass, a.Actor, a.Port = int(k), class, actor, s.portName()
	a.KindInferred = !s.admin && in.GetKind() == pb.Kind_KIND_UNSPECIFIED
	return nil
}

// inferKind gives a held form notice from before kinds existed (no Kind, no
// Port in its JSON) what the public port would give it now: the kind its
// cause implies, the port, and the actor its source implies.
func inferKind(a *m.Abuse) {
	if a.Kind != int(pb.Kind_KIND_UNSPECIFIED) || a.Port == portAdmin {
		return
	}
	switch pb.PushRequest_Cause(a.Cause) {
	case pb.PushRequest_ILLEGAL_CONTENT:
		a.Kind, a.KindInferred = int(pb.Kind_KIND_COPYRIGHT), true
	case pb.PushRequest_INTIMATE_IMAGE:
		a.Kind, a.KindInferred = int(pb.Kind_KIND_INTIMATE_IMAGE), true
	}
	if a.Port == "" {
		a.Port = portPublic
	}
	if a.Actor == "" {
		a.Actor, _ = defaultPolicy().Actor("", false, pb.PushRequest_Source(a.Source))
	}
}

// bans reports whether a notice of cause c blocks what it names. The others
// are mailed only. A CSAM report bans unverified (KIND_CSAM_REPORT), except
// as csamReportNotBlocked says.
func bans(c pb.PushRequest_Cause) bool {
	return c == pb.PushRequest_ILLEGAL_CONTENT || c == pb.PushRequest_INTIMATE_IMAGE || c == pb.PushRequest_CSAM_REPORT
}

// csamReportMaxHashes is the most infohashes a CSAM report on the public port
// may block at once, the web form's own limit; one naming more is mailed only.
const csamReportMaxHashes = 20

// csamReportNotBlocked says why a CSAM report (a, as prepareKind left it, and
// its hashes) is mailed to support only, as before such reports banned, or ""
// when it bans: it names nothing to block; or, on the public port, more than
// csamReportMaxHashes infohashes, or more hashes than the daily cap has left
// (cap 0: always), or the count failed. The admin port has no cap.
//
// The whole notice is weighed: every hash can journal one ban, so the count of
// the last 24 hours plus len(hashes) must stay within the cap, and an all-or-
// nothing answer never bans part of a notice. When it bans, the caller holds
// the returned release until its bans are done: the count and the bans run
// under the cap's lock (Store.lockCSAMReports), so reports racing on any
// replica cannot all take the last slot. release is never nil.
func (s *GRPC) csamReportNotBlocked(ctx context.Context, a *m.Abuse, hashes []string) (string, func()) {
	none := func() {}
	if a.Infohash == "" && len(a.Fingerprint) == 0 {
		return "it names no primary infohash to block", none
	}
	if s.admin {
		return "", none
	}
	l := log.WithField("notice_id", a.NoticeID).WithField("cap", s.csamCap)
	if k := len(named(hashes)); k > csamReportMaxHashes {
		l.WithField("hashes", k).Warn("CSAM report mailed only: it names more infohashes than one report may block")
		return fmt.Sprintf("it names %d infohashes, more than the %d one CSAM report may block", k, csamReportMaxHashes), none
	}
	n, release, err := s.store.lockCSAMReports(ctx)
	if err != nil {
		l.WithError(err).Error("CSAM report mailed only: failed to count the day's bans")
		return "the day's automatic bans of CSAM reports could not be counted", none
	}
	if k := len(hashes); n+k > int(s.csamCap) {
		release()
		l.WithField("bans", n).WithField("hashes", k).Warn("CSAM report mailed only: over the daily cap of automatic bans")
		return fmt.Sprintf("over the daily cap of %d automatic bans of CSAM reports (%d in the last 24 hours, %d more named)", s.csamCap, n, k), none
	}
	return "", release
}

// ban stores a banning notice, hash by hash, and returns it for the letters;
// AlreadyExists when it changed nothing. pre is journaled with the first
// hash, in its transaction.
func (s *GRPC) ban(ctx context.Context, a *m.Abuse, hashes []string, override bool, pre []*m.BanEvent) (*Notice, error) {
	n := &Notice{Abuse: a}
	n.PurgeNow = override || s.store.pd <= 0
	a.PurgeAfter = time.Now()
	if !n.PurgeNow {
		a.PurgeAfter = a.PurgeAfter.Add(s.store.pd)
	}
	for i, h := range hashes {
		nh, err := s.store.push(ctx, hashRow(a, i, h), override, pre)
		if err != nil {
			return nil, err
		}
		pre = nil
		if nh.Exempt {
			log.WithField("infohash", h).Info("report for exempt infohash not added to stoplist")
		} else if n.PurgeNow {
			// Duplicates included: a dropped publish is retried by Sync, and
			// consumers must be idempotent. A delayed ban publishes nothing
			// here, so a repeat report cannot purge it early.
			s.store.PublishBanned(h)
		}
		n.Hashes = append(n.Hashes, nh)
	}
	// Silent only when nothing changed: every hash a Repeat (an exempt,
	// overridden or escalated one was not) and no purge brought forward.
	if !slices.ContainsFunc(n.Hashes, func(h NoticeHash) bool { return !h.Repeat || h.Advanced }) {
		return nil, status.Errorf(codes.AlreadyExists, "abuse notice with infoHash=%v already exists", strings.Join(hashes, ","))
	}
	return n, nil
}

// hashRow is a's row for hashes[i] = h. The fingerprint is the primary
// torrent's payload, not the extras'.
func hashRow(a *m.Abuse, i int, h string) *m.Abuse {
	row := *a
	row.Infohash = h
	if i > 0 {
		row.Fingerprint = nil
	}
	return &row
}

// pendingNotice is what an unconfirmed notice keeps for Confirm to replay
// through ban: the notice as Push normalized it, and its infohashes.
type pendingNotice struct {
	Abuse  *m.Abuse
	Hashes []string
}

// tokenSize is the random part of a confirmation link, in bytes.
const tokenSize = 32

// askConfirmation holds a form notice that would ban until its reporter
// confirms it, and mails them the link. Nothing is blocked or mailed to
// support until then. The address must be theirs: a takedown notice also
// needs their name and both statements.
func (s *GRPC) askConfirmation(ctx context.Context, a *m.Abuse, hashes []string) (*pb.PushReply, error) {
	if a.Email == "" {
		return nil, status.Error(codes.InvalidArgument, "a notice from the form needs the reporter's email, to confirm it")
	}
	if a.Cause == int(pb.PushRequest_ILLEGAL_CONTENT) && (strings.TrimSpace(a.ReporterName) == "" || !a.GoodFaith || !a.Authorized) {
		return nil, status.Error(codes.InvalidArgument, "a takedown notice needs the reporter's name and both statements")
	}
	// Nothing to confirm when Push would store nothing for any hash, by its
	// own repeat rule: AlreadyExists and no letter, as without the flag.
	// Another kind or a new fingerprint on a blocked hash is held as usual.
	repeat := true
	for i, h := range hashes {
		r, err := s.store.Repeats(ctx, hashRow(a, i, h))
		if err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		if repeat = r; !repeat {
			break
		}
	}
	if repeat {
		return nil, status.Errorf(codes.AlreadyExists, "abuse notice with infoHash=%v already exists", strings.Join(hashes, ","))
	}
	// The notice id goes into the confirmation letter's subject, which must
	// carry nothing the caller typed: a uuid, rewritten canonically, or a new one.
	id, err := uuid.FromString(a.NoticeID)
	if err != nil {
		id = uuid.NewV4()
	}
	a.NoticeID = id.String()
	notice, err := json.Marshal(pendingNotice{Abuse: a, Hashes: hashes})
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	tok := make([]byte, tokenSize)
	_, _ = rand.Read(tok) // never fails (crypto/rand, Go 1.24+)
	th := sha256.Sum256(tok)
	expires, err := s.store.AddUnconfirmed(ctx, th[:], a.Email, notice, noticeEvent(evHeld, a, hashes))
	if errors.Is(err, ErrTooManyNotices) {
		return nil, status.Error(codes.ResourceExhausted, err.Error())
	} else if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	link := s.confirmURL + "?t=" + base64.RawURLEncoding.EncodeToString(tok)
	// Sent before replying, unlike the other letters: without it the notice
	// can never be confirmed, and the reporter is told to look for it.
	if err := s.mailer.SendConfirmEmail(a.Email, a.NoticeID, link, named(hashes), expires); err != nil {
		log.WithError(err).WithField("notice_id", a.NoticeID).Error("failed to send confirmation email")
		if err := s.store.DropUnconfirmed(th[:]); err != nil {
			log.WithError(err).WithField("notice_id", a.NoticeID).Error("failed to drop unconfirmed notice")
		}
		return nil, status.Error(codes.Unavailable, "failed to send the confirmation email")
	}
	log.WithField("notice_id", a.NoticeID).WithField("infohash", strings.Join(hashes, ",")).Info("notice waits for confirmation")
	return &pb.PushReply{ConfirmationSent: true}, nil
}

// Confirm stores and mails a notice held by askConfirmation, once, as Push
// would have without the flag; on both listeners, since the token is the
// credential. A notice whose every hash got blocked meanwhile is confirmed
// with no letters, as a repeat Push is AlreadyExists and silent.
func (s *GRPC) Confirm(ctx context.Context, in *pb.ConfirmRequest) (*pb.ConfirmReply, error) {
	// Only the spelling that was mailed: the decoder skips CR and LF and ignores
	// the last character's two spare bits, so other spellings decode to it too.
	tok, _ := base64.RawURLEncoding.DecodeString(in.GetToken())
	if base64.RawURLEncoding.EncodeToString(tok) != in.GetToken() {
		return &pb.ConfirmReply{Status: pb.ConfirmReply_UNKNOWN}, nil
	}
	th := sha256.Sum256(tok)
	var p pendingNotice
	var n *Notice
	err := s.store.Confirm(ctx, th[:], func(notice []byte) error {
		if err := json.Unmarshal(notice, &p); err != nil {
			return err
		}
		// The kind, actor and port are the public port's, stored when it was
		// held, whichever listener confirms it.
		inferKind(p.Abuse)
		var berr error
		if n, berr = s.ban(ctx, p.Abuse, p.Hashes, false, []*m.BanEvent{noticeEvent(evConfirmed, p.Abuse, p.Hashes)}); status.Code(berr) == codes.AlreadyExists {
			return nil
		}
		return berr
	})
	switch {
	case errors.Is(err, ErrNotFound):
		return &pb.ConfirmReply{Status: pb.ConfirmReply_UNKNOWN}, nil
	case errors.Is(err, ErrNoticeConfirmed):
		return &pb.ConfirmReply{Status: pb.ConfirmReply_ALREADY_CONFIRMED}, nil
	case errors.Is(err, ErrNoticeExpired):
		return &pb.ConfirmReply{Status: pb.ConfirmReply_EXPIRED}, nil
	case err != nil:
		log.WithError(err).Error("failed to confirm notice")
		return nil, status.Error(codes.Internal, err.Error())
	}
	if n != nil {
		n.Confirmed = true
		s.notify(n)
	}
	log.WithField("notice_id", p.Abuse.NoticeID).Info("notice confirmed")
	return &pb.ConfirmReply{Status: pb.ConfirmReply_CONFIRMED, Hashes: int32(len(named(p.Hashes)))}, nil
}

// noticeInfohashes normalizes and validates the primary infohash and the
// extras, and drops repeats. The primary stays first, and may be empty (a
// fingerprint-only ban); an extra may not.
func noticeInfohashes(primary string, extras []string) ([]string, error) {
	primary = normalizeInfohash(primary)
	if primary != "" && !infohashRe.MatchString(primary) {
		return nil, errors.New("wrong infohash")
	}
	hashes := []string{primary}
	for _, h := range extras {
		h = normalizeInfohash(h)
		if !infohashRe.MatchString(h) {
			return nil, errors.Errorf("wrong extra infohash %q", h)
		}
		if !slices.Contains(hashes, h) {
			hashes = append(hashes, h)
		}
	}
	return hashes, nil
}

// oneLine drops CR and LF, so a value that ends up in a mail header cannot
// start a header of its own.
func oneLine(v string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(v)
}

// notify mails the reporter (when they left an address; never for a CSAM
// report, nor for a kind the public port does not take: those are the
// owner's and the agents' bans, with no reporter outside to tell) and
// support, once per notice whatever the number of infohashes.
// Best effort: failures are logged and never fail the RPC.
func (s *GRPC) notify(n *Notice) {
	if n.Abuse.Email != "" && n.Abuse.Cause != int(pb.PushRequest_CSAM_REPORT) && publicKind(pb.Kind(n.Abuse.Kind)) {
		go func() {
			if err := s.mailer.SendUserEmail(n); err != nil {
				log.WithError(err).Error("failed to send user email")
			}
		}()
	}
	go func() {
		if err := s.mailer.SendSupportEmail(n); err != nil {
			log.WithError(err).Error("failed to send support email")
		}
	}()
}

func (s *GRPC) Check(_ context.Context, in *pb.CheckRequest) (*pb.CheckReply, error) {
	// Infohashes are normalized on the way in, so normalize on the way out
	// too: a caller sending an upper-case hash must get the same answer as one
	// sending it lower-case, not a silent miss.
	err := s.store.Check(normalizeInfohash(in.GetInfohash()), in.GetFingerprint())
	if errors.Is(err, ErrNotFound) {
		return &pb.CheckReply{Exists: false}, nil
	} else if err != nil {
		return nil, errors.Wrap(err, "failed to get data")
	} else {
		return &pb.CheckReply{Exists: true}, nil
	}
}

// Exempt lifts a ban still in its review window (Store.Exempt), on the admin
// port only: the public one answers Unimplemented. A CSAM or risk-class ban
// is FailedPrecondition, to be lifted instead; an immediate purge or a purge
// already due is FailedPrecondition, and is exempted by hand. Every
// exemption is mailed to support with its reason.
func (s *GRPC) Exempt(ctx context.Context, in *pb.ExemptRequest) (*pb.ExemptReply, error) {
	if !s.admin {
		return s.UnimplementedAbuseStoreServer.Exempt(ctx, in)
	}
	h := normalizeInfohash(in.GetInfohash())
	if !infohashRe.MatchString(h) {
		return nil, status.Error(codes.InvalidArgument, "wrong infohash")
	}
	actor, err := s.pol().Actor(in.GetActor(), true, 0)
	if err != nil {
		return nil, err
	}
	reason := oneLine(in.GetReason())
	l := log.WithField("infohash", h).WithField("reason", reason).WithField("actor", actor)
	n, err := s.store.Exempt(ctx, h, actor, reason)
	// Rows changed means the UPDATE committed: support hears of it even when
	// the cache reload after it failed and the call returns that error.
	if n > 0 {
		go func() {
			if err := s.mailer.SendExemptEmail(h, reason, n); err != nil {
				log.WithError(err).Error("failed to send exempt email")
			}
		}()
	}
	switch {
	case errors.Is(err, ErrNotFound):
		return nil, status.Errorf(codes.NotFound, "no abuse rows for infohash=%v", h)
	case errors.Is(err, ErrNotExemptable):
		l.Warn("exempt refused: a CSAM or risk-class ban")
		return nil, status.Errorf(codes.FailedPrecondition, "infohash=%v has a CSAM or risk-class ban, which is never exempted; lift it instead", h)
	case errors.Is(err, ErrPurgeDue):
		l.Warn("exempt refused: not in the review window")
		return nil, status.Errorf(codes.FailedPrecondition, "infohash=%v is not in its review window (immediate purge, row from before the delay, or purge due); exempt it in the database by hand", h)
	case err != nil:
		l.WithError(err).Error("failed to exempt")
		return nil, status.Error(codes.Internal, err.Error())
	}
	l.WithField("rows", n).Info("infohash exempted")
	return &pb.ExemptReply{Rows: int32(n)}, nil
}

// Lift removes a ban outright (Store.Lift), on the admin port only: the
// public one answers Unimplemented. It names exactly one target, an infohash
// or the fingerprint of a fingerprint-only ban, and a reason; an exempt
// infohash is FailedPrecondition. Every lift is mailed to support, with what
// still blocks the payload, or that it could not be looked up.
func (s *GRPC) Lift(ctx context.Context, in *pb.LiftRequest) (*pb.LiftReply, error) {
	if !s.admin {
		return s.UnimplementedAbuseStoreServer.Lift(ctx, in)
	}
	h, fp := normalizeInfohash(in.GetInfohash()), in.GetFingerprint()
	if (h == "") == (len(fp) == 0) {
		return nil, status.Error(codes.InvalidArgument, "name exactly one of infohash and fingerprint")
	}
	target := h
	switch {
	case h != "" && !infohashRe.MatchString(h):
		return nil, status.Error(codes.InvalidArgument, "wrong infohash")
	case h == "" && len(fp) != fingerprintSize:
		return nil, status.Error(codes.InvalidArgument, "wrong fingerprint")
	case h == "":
		target = "fp:" + hex.EncodeToString(fp)
	}
	reason := strings.TrimSpace(oneLine(in.GetReason()))
	if reason == "" {
		return nil, status.Error(codes.InvalidArgument, "a lift needs a reason")
	}
	actor, err := s.pol().Actor(in.GetActor(), true, 0)
	if err != nil {
		return nil, err
	}
	l := log.WithField("target", target).WithField("reason", reason).WithField("actor", actor)
	r, err := s.store.Lift(ctx, LiftTarget{Infohash: h, Fingerprint: fp}, actor, reason)
	// Rows means the delete committed, as with Exempt.
	if r.Rows > 0 {
		go func() {
			if err := s.mailer.SendLiftEmail(target, actor, reason, r); err != nil {
				log.WithError(err).Error("failed to send lift email")
			}
		}()
	}
	switch {
	case errors.Is(err, ErrNotFound):
		return nil, status.Errorf(codes.NotFound, "no abuse rows for %v", target)
	case errors.Is(err, ErrLiftExempt):
		l.Warn("lift refused: the infohash is exempt")
		return nil, status.Errorf(codes.FailedPrecondition, "%v is exempt (an owner decision) and blocks nothing; nothing was lifted", target)
	case errors.Is(err, ErrLiftRaced):
		l.Warn("lift refused: a ban landed meanwhile")
		return nil, status.Errorf(codes.Aborted, "a ban of %v landed while lifting it; nothing was lifted, look again and retry", target)
	case err != nil:
		l.WithError(err).Error("failed to lift")
		return nil, status.Error(codes.Internal, err.Error())
	}
	l.WithField("rows", r.Rows).WithField("still_blocked_rows", r.StillBlockedRows).WithField("payload_known", r.PayloadKnown).
		WithField("purged", r.Purged).Info("ban lifted")
	reply := &pb.LiftReply{Rows: int32(r.Rows), StillBlockedRows: int32(r.StillBlockedRows), Purged: r.Purged, PayloadKnown: r.PayloadKnown}
	for _, k := range r.StillBlockedKinds {
		reply.StillBlockedKinds = append(reply.StillBlockedKinds, pb.Kind(k))
	}
	return reply, nil
}

// Close drains in-flight RPCs before returning.
//
// Closing only the listener — which is what this used to do — stops new
// connections but leaves established ones serving, and shutdown then continued
// down the defer chain and closed Badger underneath handlers still reading it.
// That is the exact shape that crashed torrent-store three times during
// rollouts in August 2026 (nil dereference inside Badger's memtable handling).
// Badger closes after this returns, so it must be able to assume no handler is
// still using it.
func (s *GRPC) Close() {
	log.Info("closing GRPC")
	defer func() {
		log.Info("GRPC closed")
	}()

	s.mu.Lock()
	gs := s.gs
	s.mu.Unlock()

	if gs == nil {
		// Never got as far as serving.
		if s.ln != nil {
			_ = s.ln.Close()
		}
		return
	}

	done := make(chan struct{})
	go func() {
		gs.GracefulStop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(gracefulStopTimeout):
		// A stuck stream must not hold shutdown past the pod's grace period —
		// losing it beats being SIGKILLed mid-close.
		log.Warn("grpc graceful stop timed out, forcing")
		gs.Stop()
		<-done
	}
}
