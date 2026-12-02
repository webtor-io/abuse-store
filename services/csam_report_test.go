package services

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/urfave/cli"
	m "github.com/webtor-io/abuse-store/models"
	pb "github.com/webtor-io/abuse-store/proto"
	"google.golang.org/grpc/codes"
)

// CSAM reports (KIND_CSAM_REPORT). The TestPG ones run against Postgres and
// NATS like push_pg_test.go; same env, same skip.

func csamReport(h string, src pb.PushRequest_Source) *pb.PushRequest {
	return &pb.PushRequest{Infohash: h, Cause: pb.PushRequest_CSAM_REPORT, Source: src, Email: reporter, Subject: "seen"}
}

// From the form, with --form-confirm on: not held, blocked at once as an
// unverified CSAM report by the form, its purge after the delay; support is
// told so and how to review it, the reporter is not mailed. Once the delay
// is out, Sync purges it like any delayed ban.
func TestPGCSAMReportFromTheFormClosesAccessAtOnce(t *testing.T) {
	e := newPGEnv(t, "72h")
	in := csamReport(hashA, pb.PushRequest_FORM)
	in.PurgeNow = true // ignored on the public port
	r, err := e.form.Push(context.Background(), in)
	if err != nil || r.GetConfirmationSent() {
		t.Fatalf("push: %v, confirmation_sent %v; want banned, not held", err, r.GetConfirmationSent())
	}
	if n := e.count(t, `SELECT count(*) FROM unconfirmed_notice`); n != 0 {
		t.Fatalf("%d held", n)
	}
	rows := e.rows(t, hashA)
	if len(rows) != 1 || rows[0].Kind != int(pb.Kind_KIND_CSAM_REPORT) || rows[0].Port != portPublic || rows[0].Actor != "form" ||
		rows[0].Cause != int(pb.PushRequest_CSAM_REPORT) {
		t.Fatalf("rows %+v, want one CSAM_REPORT by the form on the public port", rows)
	}
	if !blocked(t, e.s, hashA, nil) {
		t.Fatal("not blocked at once")
	}
	if n := e.count(t, `SELECT count(*) FROM abuse WHERE purge_after BETWEEN now() + interval '71 hours' AND now() + interval '73 hours'`); n != 1 {
		t.Fatal("purge not ~72h ahead")
	}
	if got := e.banned(); len(got) != 0 {
		t.Fatalf("published at Push: %v", got)
	}
	evs := e.journal(t)
	if len(evs) != 1 || evs[0].Action != evBan || evs[0].Kind != int(pb.Kind_KIND_CSAM_REPORT) || evs[0].Port != portPublic || evs[0].Actor != "form" {
		t.Fatalf("events %+v, want one ban of CSAM_REPORT by the form", evs)
	}
	mail := e.sink.waitFor(t, 1)
	if len(mail) != 1 || mail.to(reporter) != "" {
		t.Fatalf("letters %+v, want support's only", mail)
	}
	if subj := mail.subject(t, "support@example.com"); !strings.HasPrefix(subj, "[CSAM report] [") {
		t.Fatalf("subject %q", subj)
	}
	l := mail.to("support@example.com")
	for _, want := range []string{"Access was closed at once", "waits until " + rows[0].PurgeAfter.UTC().Format("2006-01-02 15:04 UTC"),
		"ban it as CSAM on the admin port (ban-hash.sh BAN_KIND=CSAM)", "abuse-store-client exempt --hash"} {
		if !strings.Contains(l, want) {
			t.Errorf("support letter lacks %q:\n%s", want, l)
		}
	}
	if strings.Contains(l, "UPDATE abuse") || strings.Contains(l, "NOT BLOCKED") {
		t.Errorf("support letter offers a hand UPDATE or says not blocked:\n%s", l)
	}
	e.exec(t, `UPDATE abuse SET purge_after = now() - interval '1 second'`)
	e.sync(t)
	if got := e.banned(); !slices.Equal(got, []string{hashA}) {
		t.Fatalf("published once due: %v, want [%s]", got, hashA)
	}
}

// A false report is exempted inside its window: the block lifts at once, the
// purge never goes out, and a repeat of the report is absorbed.
func TestPGCSAMReportExemptInsideTheWindow(t *testing.T) {
	e := newPGEnv(t, "72h")
	if _, err := e.pub.Push(context.Background(), csamReport(hashA, pb.PushRequest_MAIL)); err != nil {
		t.Fatal(err)
	}
	if rows, c := e.exempt(t, hashA); c != codes.OK || rows != 1 {
		t.Fatalf("exempt: rows %d, %v; want 1, OK", rows, c)
	}
	if blocked(t, e.s, hashA, nil) {
		t.Fatal("still blocked after Exempt")
	}
	if _, err := e.form.Push(context.Background(), csamReport(hashA, pb.PushRequest_FORM)); err != nil {
		t.Fatalf("repeat after the exemption: %v", err)
	}
	if blocked(t, e.s, hashA, nil) || len(e.rows(t, hashA)) != 1 {
		t.Fatal("a repeat of an exempted report blocked again or stored a row")
	}
	e.exec(t, `UPDATE abuse SET purge_after = now() - interval '1 second'`)
	e.sync(t)
	if got := e.banned(); len(got) != 0 {
		t.Fatalf("an exempted report was purged: %v", got)
	}
}

// The review finds CSAM, and bans it as CSAM on the admin port, with either
// cause: a CSAM row of its own, the report's pending purge brought forward and
// published, and from then on no Exempt.
func TestPGCSAMReportEscalatedToCSAM(t *testing.T) {
	for _, cause := range []pb.PushRequest_Cause{pb.PushRequest_ILLEGAL_CONTENT, pb.PushRequest_CSAM_REPORT} {
		t.Run(cause.String(), func(t *testing.T) {
			e := newPGEnv(t, "72h")
			if _, err := e.form.Push(context.Background(), csamReport(hashA, pb.PushRequest_FORM)); err != nil {
				t.Fatal(err)
			}
			if _, err := e.g.Push(context.Background(), &pb.PushRequest{Infohash: hashA, Cause: cause, Kind: pb.Kind_KIND_CSAM, Actor: "content-agent"}); err != nil {
				t.Fatalf("CSAM over the report: %v", err)
			}
			rows := e.rows(t, hashA)
			if len(rows) != 2 || rows[0].Kind != int(pb.Kind_KIND_CSAM_REPORT) || rows[1].Kind != int(pb.Kind_KIND_CSAM) {
				t.Fatalf("rows %+v, want the report's and a CSAM one", rows)
			}
			if n := e.count(t, `SELECT count(*) FROM abuse WHERE purge_after > now() + interval '1 second'`); n != 0 {
				t.Fatalf("%d rows still pending", n)
			}
			if got := e.banned(); !slices.Equal(got, []string{hashA}) {
				t.Fatalf("published %v, want [%s]", got, hashA)
			}
			if got := actions(e.journal(t)); !slices.Equal(got, []string{evBan, evBan, evPurgePublished}) {
				t.Fatalf("events %v, want ban, ban, purge_published", got)
			}
			if _, c := e.exempt(t, hashA); c != codes.FailedPrecondition {
				t.Fatalf("exempt after CSAM: %v, want FailedPrecondition", c)
			}
			if !blocked(t, e.s, hashA, nil) {
				t.Fatal("unblocked")
			}
		})
	}
}

// Past the daily cap the public port mails a CSAM report to support only, as
// before such reports banned: no row, a report event, a warning with the cap.
// Counted: the public port's CSAM_REPORT bans of the last 24 hours, not older
// ones, nor the admin port's, nor other kinds. The admin port has no cap.
func TestPGCSAMReportDailyCap(t *testing.T) {
	e := newPGEnv(t, "72h")
	const hashD, hashE = "d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4", "e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5"
	capped := &GRPC{store: e.s, mailer: e.pub.mailer, csamCap: 2}
	e.journalAt(t, &m.BanEvent{At: time.Now().Add(-25 * time.Hour), Action: evBan, Infohash: hashE,
		Kind: int(pb.Kind_KIND_CSAM_REPORT), Port: portPublic})
	for _, p := range []struct {
		g  *GRPC
		in *pb.PushRequest
	}{
		{e.g, csamReport(hashD, pb.PushRequest_MAIL)},
		{capped, &pb.PushRequest{Infohash: hashE}},
		{capped, csamReport(hashA, pb.PushRequest_FORM)},
		{capped, csamReport(hashB, pb.PushRequest_FORM)},
	} {
		if _, err := p.g.Push(context.Background(), p.in); err != nil {
			t.Fatal(err)
		}
	}
	if !blocked(t, e.s, hashA, nil) || !blocked(t, e.s, hashB, nil) {
		t.Fatal("under the cap: not banned")
	}
	e.sink.waitFor(t, 4)
	e.sink.reset()

	hook := logtest.NewGlobal()
	t.Cleanup(func() { log.StandardLogger().ReplaceHooks(make(log.LevelHooks)) })
	r, err := capped.Push(context.Background(), csamReport(hashC, pb.PushRequest_FORM))
	if err != nil || r.GetConfirmationSent() {
		t.Fatalf("over the cap: %v, want success", err)
	}
	if blocked(t, e.s, hashC, nil) || len(e.rows(t, hashC)) != 0 {
		t.Fatal("over the cap: banned")
	}
	ev := e.lastEvent(t, evReport)
	if ev.Cause == nil || *ev.Cause != int(pb.PushRequest_CSAM_REPORT) || ev.Port != portPublic || ev.Hashes != 1 {
		t.Fatalf("report event %+v", ev)
	}
	mail := e.sink.waitFor(t, 1)
	if len(mail) != 1 || !strings.HasPrefix(mail.subject(t, "support@example.com"), "[CSAM report] [") ||
		!strings.Contains(mail.to("support@example.com"), "NOT BLOCKED: over the daily cap of 2 automatic bans") {
		t.Fatalf("letters over the cap: %+v", mail)
	}
	warned := slices.ContainsFunc(hook.AllEntries(), func(en *log.Entry) bool {
		return en.Level == log.WarnLevel && strings.Contains(en.Message, "over the daily cap") && en.Data["cap"] == uint(2) && en.Data["bans"] == 2
	})
	if !warned {
		t.Fatal("no warning with the cap")
	}
	e.sink.reset()

	if _, err := e.g.Push(context.Background(), csamReport(hashC, pb.PushRequest_MAIL)); err != nil {
		t.Fatal(err)
	}
	if rows := e.rows(t, hashC); len(rows) != 1 || rows[0].Kind != int(pb.Kind_KIND_CSAM_REPORT) || rows[0].Port != portAdmin || !blocked(t, e.s, hashC, nil) {
		t.Fatalf("admin port over the public cap: rows %+v, want one blocking CSAM_REPORT", rows)
	}
}

// Cap 0 never bans a CSAM report on the public port; nor does a report that
// names nothing to block, on either port. Both are mailed to support.
func TestPGCSAMReportMailedOnly(t *testing.T) {
	e := newPGEnv(t, "72h")
	off := &GRPC{store: e.s, mailer: e.pub.mailer}
	for _, tc := range []struct {
		g    *GRPC
		in   *pb.PushRequest
		why  string
		hash int
	}{
		{off, csamReport(hashA, pb.PushRequest_FORM), "over the daily cap of 0 automatic bans", 1},
		{e.pub, csamReport("", pb.PushRequest_FORM), "it names no infohash or fingerprint", 0},
		{e.g, csamReport("", pb.PushRequest_MAIL), "it names no infohash or fingerprint", 0},
	} {
		if _, err := tc.g.Push(context.Background(), tc.in); err != nil {
			t.Fatalf("%s: %v", tc.why, err)
		}
		mail := e.sink.waitFor(t, 1)
		if len(mail) != 1 || !strings.Contains(mail.to("support@example.com"), "NOT BLOCKED: "+tc.why) {
			t.Fatalf("%s: letters %+v", tc.why, mail)
		}
		e.sink.reset()
		if ev := e.lastEvent(t, evReport); ev.Hashes != tc.hash || ev.Port != tc.g.portName() {
			t.Fatalf("%s: report event %+v", tc.why, ev)
		}
	}
	if n := e.count(t, `SELECT count(*) FROM abuse`); n != 0 || blocked(t, e.s, hashA, nil) {
		t.Fatalf("%d rows; want none", n)
	}
}

// The cap's flag: 50 unless set, from the flag or the env; a negative value
// fails the start.
func TestCSAMReportCapFlag(t *testing.T) {
	parse := func(args ...string) (uint, error) {
		t.Helper()
		var got uint
		app := cli.NewApp()
		app.Flags = RegisterGRPCFlags(nil)
		app.Action = func(c *cli.Context) error { got = NewGRPC(c, nil, nil).csamCap; return nil }
		return got, app.Run(append([]string{"test"}, args...))
	}
	if got, err := parse(); err != nil || got != 50 {
		t.Fatalf("default: %v, %v", got, err)
	}
	if got, err := parse("--csam-report-daily-cap", "0"); err != nil || got != 0 {
		t.Fatalf("0: %v, %v", got, err)
	}
	if _, err := parse("--csam-report-daily-cap", "-1"); err == nil {
		t.Fatal("-1 accepted")
	}
	t.Setenv("CSAM_REPORT_DAILY_CAP", "7")
	if got, err := parse(); err != nil || got != 7 {
		t.Fatalf("env: %v, %v", got, err)
	}
	t.Setenv("CSAM_REPORT_DAILY_CAP", "-1")
	if _, err := parse(); err == nil {
		t.Fatal("-1 from the env accepted")
	}
}
