package services

import (
	"bytes"
	_ "embed"
	"fmt"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"slices"
	"strings"
	"text/template"
	"time"

	"github.com/urfave/cli"
	m "github.com/webtor-io/abuse-store/models"

	pb "github.com/webtor-io/abuse-store/proto"
)

func emailQuote(in string) string {
	clines := []string{}
	for _, line := range strings.Split(in, "\n") {
		clines = append(clines, fmt.Sprintf("> %s", line))
	}
	return strings.Join(clines, "\n")
}

// isIllegal: the notice's cause bans, INTIMATE_IMAGE as ILLEGAL_CONTENT.
func isIllegal(a *m.Abuse) bool {
	return bans(pb.PushRequest_Cause(a.Cause))
}

func causeName(c int) string {
	return pb.PushRequest_Cause_name[int32(c)]
}

// shortKind is a kind as the letters name it: COPYRIGHT, CSAM, ...
func shortKind(k int) string {
	return strings.TrimPrefix(pb.Kind(k).String(), "KIND_")
}

var (
	//go:embed templates/user.go.tpl
	userTemplateSrc string
	//go:embed templates/support.go.tpl
	supportTemplateSrc string

	userTemplate = template.Must(template.New("user").Funcs(template.FuncMap{
		"IsIllegal":  isIllegal,
		"EmailQuote": emailQuote,
	}).Parse(userTemplateSrc))
	supportTemplate = template.Must(template.New("support").Funcs(template.FuncMap{
		"CauseName":    causeName,
		"KindName":     shortKind,
		"IsIllegal":    isIllegal,
		"IsCSAMReport": func(a *m.Abuse) bool { return a.Kind == int(pb.Kind_KIND_CSAM_REPORT) },
	}).Parse(supportTemplateSrc))
)

const (
	mailSender  = "mail-sender"
	mailSupport = "mail-support"
)

func RegisterMailerFlags(f []cli.Flag) []cli.Flag {
	return append(f,
		cli.StringFlag{
			Name:   mailSender,
			Usage:  "mail sender",
			Value:  "noreply@webtor.io",
			EnvVar: "MAIL_SENDER",
		},
		cli.StringFlag{
			Name:   mailSupport,
			Usage:  "mail support",
			Value:  "support@webtor.io",
			EnvVar: "MAIL_SUPPORT",
		},
	)
}

type Mailer struct {
	sender  string
	support string
	smtp    *SMTP
}

// Notice is one Push as the letters tell it: the report, and what became of
// each infohash it named.
type Notice struct {
	// Abuse carries the report's fields; its Infohash is the primary one.
	Abuse  *m.Abuse
	Hashes []NoticeHash
	// PurgeNow: the data purge went out with the notice. Otherwise it is
	// scheduled for Abuse.PurgeAfter.
	PurgeNow bool
	// Confirmed: the reporter confirmed it through the link mailed to them.
	Confirmed bool
	// NotBlocked: why a CSAM report was mailed only (csamReportNotBlocked).
	NotBlocked string
}

type NoticeHash struct {
	Infohash   string
	Exempt     bool // reviewed and exempt: not stored, never purged
	Existed    bool // already in the stoplist before this notice
	Repeat     bool // already in the stoplist with this kind and fingerprint: no row stored
	Escalated  bool // already in the stoplist, stored again for a new kind or fingerprint
	Advanced   bool // purge_now replaced a purge an earlier notice scheduled
	Overridden bool // purge_now cleared its exemption: blocked and purged
}

func (n *Notice) AnyExempt() bool {
	return slices.ContainsFunc(n.Hashes, func(h NoticeHash) bool { return h.Exempt })
}

func (n *Notice) AnyOverridden() bool {
	return slices.ContainsFunc(n.Hashes, func(h NoticeHash) bool { return h.Overridden })
}

func (n *Notice) AllExempt() bool {
	return !slices.ContainsFunc(n.Hashes, func(h NoticeHash) bool { return !h.Exempt })
}

// Added reports whether the notice banned a hash not blocked before, i.e.
// scheduled its purge. An escalated hash got a row too, but its earlier ban
// keeps the schedule, and an exempt UPDATE of it would shadow that ban as well
// (a CSAM one included).
func (n *Notice) Added() bool {
	return slices.ContainsFunc(n.Hashes, func(h NoticeHash) bool { return !h.Exempt && !h.Existed })
}

type View struct {
	*Notice
	Support string
}

func NewMailer(c *cli.Context, smtp *SMTP) *Mailer {
	return &Mailer{
		sender:  c.String(mailSender),
		support: c.String(mailSupport),
		smtp:    smtp,
	}
}

func (s *Mailer) render(n *Notice, t *template.Template) (string, error) {
	var b bytes.Buffer
	v := &View{
		Notice:  n,
		Support: s.support,
	}
	err := t.Execute(&b, v)
	if err != nil {
		return "", errors.Wrapf(err, "failed to render template=%v with view=%v", t.Name(), v)
	}
	return b.String(), nil
}

func (s *Mailer) SendUserEmail(n *Notice) error {
	a := n.Abuse
	body, err := s.render(n, userTemplate)
	if err != nil {
		return err
	}

	err = s.smtp.Send(s.sender, a.Email, "", fmt.Sprintf("Re: %s", a.Subject), body)

	if err != nil {
		return errors.Wrap(err, "failed to send notification")
	} else {
		log.Infof("notification sent to=%v", a.Email)
	}
	return nil
}

// SendConfirmEmail asks the reporter of a held form notice to confirm it.
// Nothing the caller typed goes into it: the subject and body are fixed, and
// carry only the notice id (a canonical uuid), the link, the validated
// infohashes and the expiry. to is the syntax-checked address.
func (s *Mailer) SendConfirmEmail(to, noticeID, link string, hashes []string, expires time.Time) error {
	body := fmt.Sprintf("Hi!\n\n"+
		"We received a report naming this address as the reporter's. Nothing has been done with it yet.\n\n"+
		"If you sent it, confirm it within %d hours, by %s, here:\n\n%s\n\n"+
		"It names %d torrent(s):\n%s\n"+
		"If you did not send it, ignore this message: the report expires and nothing happens.\n\n"+
		"This message was generated automatically.\n\nSincerely yours, Webtor Support Team.",
		int(confirmTTL.Hours()), expires.UTC().Format("2006-01-02 15:04 UTC"), link, len(hashes), strings.Join(hashes, "\n")+"\n")
	if err := s.smtp.Send(s.sender, to, "", "Confirm your report "+noticeID, body); err != nil {
		return errors.Wrap(err, "failed to send confirmation request")
	}
	log.Infof("confirmation request sent to=%v", to)
	return nil
}

// SendExemptEmail tells support that h was exempted through the admin port,
// so every exemption set without a hand UPDATE leaves a letter.
func (s *Mailer) SendExemptEmail(h, reason string, rows int) error {
	body := fmt.Sprintf("Exempted through the admin port: %s\nRows set exempt: %d\nReason: %s\n\n"+
		"The block is lifted and the scheduled purge will not go out. To ban it again, push it with purge_now on the admin port.\n",
		h, rows, reason)
	if err := s.smtp.Send(s.sender, s.support, "", fmt.Sprintf("[exempt] %s — %s", h, reason), body); err != nil {
		return errors.Wrap(err, "failed to send exempt notification")
	}
	log.Infof("exempt notification sent to=%v", s.support)
	return nil
}

// SendLiftEmail tells support that target (an infohash, or fp:<hex>) was
// lifted through the admin port: how many rows went, whether its payload
// still blocks through other bans and of what kinds (or that the rows had no
// fingerprint to look that up by), and whether its data was already purged.
func (s *Mailer) SendLiftEmail(target, actor, reason string, r LiftResult) error {
	if actor == "" {
		actor = "not stated"
	}
	still := "no: no other ban has its fingerprint"
	switch {
	case !r.PayloadKnown:
		still = "unknown: the removed rows carry no fingerprint, so other bans of the same content cannot be looked up here"
	case r.StillBlockedRows > 0:
		var kinds []string
		for _, k := range r.StillBlockedKinds {
			kinds = append(kinds, shortKind(k))
		}
		still = fmt.Sprintf("yes, %d row(s) of other bans (%s). They are other reports of the same content and were left alone; lift each to unblock it",
			r.StillBlockedRows, strings.Join(kinds, ", "))
	}
	purge := "not sent by this service"
	if r.Purged {
		purge = "already sent (resource.banned); lifting does not bring the data back"
	}
	body := fmt.Sprintf("Lifted through the admin port: %s\nRows removed: %d\nActor: %s\nReason: %s\n\n"+
		"Still blocked by its fingerprint: %s.\nData purge: %s.\n",
		target, r.Rows, actor, reason, still, purge)
	if err := s.smtp.Send(s.sender, s.support, "", fmt.Sprintf("[lift] %s — %s", target, reason), body); err != nil {
		return errors.Wrap(err, "failed to send lift notification")
	}
	log.Infof("lift notification sent to=%v", s.support)
	return nil
}

func (s *Mailer) SendSupportEmail(n *Notice) error {
	a := n.Abuse
	body, err := s.render(n, supportTemplate)
	if err != nil {
		return err
	}

	subject := fmt.Sprintf("[%s] %s", a.NoticeID, a.Subject)
	if n.AnyExempt() {
		subject = "[exempt] " + subject
	}
	if a.Cause == int(pb.PushRequest_CSAM_REPORT) {
		subject = "[CSAM report] " + subject
	}
	err = s.smtp.Send(s.sender, s.support, a.Email, subject, body)

	if err != nil {
		return errors.Wrap(err, "failed to send support notification")
	} else {
		log.Infof("support notification sent to=%v", s.support)
	}
	return nil
}
