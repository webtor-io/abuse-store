package services

import (
	"context"
	"fmt"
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

func hashN(i int) string { return fmt.Sprintf("%040x", i) }

// reportOf is a CSAM report from the form naming hashes[0] and the rest as extras.
func reportOf(hashes ...string) *pb.PushRequest {
	in := csamReport(hashes[0], pb.PushRequest_FORM)
	in.ExtraInfohashes = hashes[1:]
	return in
}

// The cap weighs the whole notice: with 3 of 5 taken, a report of 3 hashes is
// mailed only, none of them banned; one of 2 fills the cap exactly and bans.
func TestPGCSAMReportCapWeighsTheWholeNotice(t *testing.T) {
	e := newPGEnv(t, "72h")
	capped := &GRPC{store: e.s, mailer: e.pub.mailer, csamCap: 5}
	for i := 1; i <= 3; i++ {
		if _, err := capped.Push(context.Background(), reportOf(hashN(i))); err != nil {
			t.Fatal(err)
		}
	}
	e.sink.waitFor(t, 3)
	e.sink.reset()
	if _, err := capped.Push(context.Background(), reportOf(hashN(11), hashN(12), hashN(13))); err != nil {
		t.Fatalf("3 hashes over the cap: %v, want success", err)
	}
	if n := e.count(t, `SELECT count(*) FROM abuse`); n != 3 {
		t.Fatalf("%d rows, want the first 3 only: a notice past the cap bans none of its hashes", n)
	}
	if ev := e.lastEvent(t, evReport); ev.Hashes != 3 {
		t.Fatalf("report event %+v", ev)
	}
	if l := e.sink.waitFor(t, 1).to("support@example.com"); !strings.Contains(l, "NOT BLOCKED: over the daily cap of 5 automatic bans of CSAM reports (3 in the last 24 hours, 3 more named)") {
		t.Fatalf("letter:\n%s", l)
	}
	if _, err := capped.Push(context.Background(), reportOf(hashN(21), hashN(22))); err != nil {
		t.Fatal(err)
	}
	if !blocked(t, e.s, hashN(21), nil) || !blocked(t, e.s, hashN(22), nil) {
		t.Fatal("2 hashes filling the cap exactly: not banned")
	}
}

// A public CSAM report may block at most csamReportMaxHashes infohashes: one
// naming more is mailed only, with a warning, none banned. The admin port has
// no such limit.
func TestPGCSAMReportNamingTooManyHashes(t *testing.T) {
	e := newPGEnv(t, "72h")
	var many []string
	for i := 1; i <= csamReportMaxHashes+1; i++ {
		many = append(many, hashN(i))
	}
	hook := logtest.NewGlobal()
	t.Cleanup(func() { log.StandardLogger().ReplaceHooks(make(log.LevelHooks)) })
	if _, err := e.form.Push(context.Background(), reportOf(many...)); err != nil {
		t.Fatalf("21 hashes: %v, want success", err)
	}
	if n := e.count(t, `SELECT count(*) FROM abuse`); n != 0 {
		t.Fatalf("21 hashes: %d rows, want none", n)
	}
	if l := e.sink.waitFor(t, 1).to("support@example.com"); !strings.Contains(l, "NOT BLOCKED: it names 21 infohashes, more than the 20 one CSAM report may block") {
		t.Fatalf("letter:\n%s", l)
	}
	if !slices.ContainsFunc(hook.AllEntries(), func(en *log.Entry) bool { return en.Level == log.WarnLevel && en.Data["hashes"] == 21 }) {
		t.Fatal("no warning")
	}
	e.sink.reset()
	if _, err := e.form.Push(context.Background(), reportOf(many[:csamReportMaxHashes]...)); err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, `SELECT count(*) FROM abuse`); n != csamReportMaxHashes {
		t.Fatalf("20 hashes: %d rows, want 20", n)
	}
	e.sink.waitFor(t, 1)
	e.exec(t, `TRUNCATE abuse`)
	e.sync(t)
	if _, err := e.g.Push(context.Background(), reportOf(many...)); err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, `SELECT count(*) FROM abuse`); n != len(many) {
		t.Fatalf("admin, 21 hashes: %d rows, want 21", n)
	}
}

// gateSessions counts the cap's transactions on the database: parked after
// the count (idle in transaction), and waiting for the cap's advisory lock.
func (e *pgEnv) gateSessions(t *testing.T) (counted, waiting int) {
	t.Helper()
	var r struct{ Counted, Waiting int }
	if _, err := e.s.p.Get().QueryOne(&r, `SELECT
		count(*) FILTER (WHERE state = 'idle in transaction' AND query LIKE '%FROM ban_event%') AS counted,
		count(*) FILTER (WHERE wait_event_type = 'Lock' AND wait_event = 'advisory') AS waiting
		FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid()`); err != nil {
		t.Fatal(err)
	}
	return r.Counted, r.Waiting
}

// waitGate waits until n reports are inside the gate: counted, or waiting for
// the lock. It gives up after 2 s without failing: the outcome is for the
// test to judge (a gate that drops its lock before the bans is never seen
// here, and its reports have counted by then).
func (e *pgEnv) waitGate(t *testing.T, n int) {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if c, w := e.gateSessions(t); c+w >= n {
			return
		}
	}
	t.Logf("%d reports not seen in the cap's gate", n)
}

// Two replicas race for the cap's last slot. Each one's bans are held back
// (its Store.mu) until both reports are in: the one that counted first waits
// at its ban, still holding the lock, and the other waits for the lock. Then
// exactly one bans, and the other, counting after it, is mailed only.
func TestPGCSAMReportRaceForTheLastSlot(t *testing.T) {
	e := newPGEnv(t, "72h")
	other := newTestStore(t) // a second replica on the same database
	other.p, other.n, other.pd = e.s.p, e.s.n, e.s.pd
	g1 := &GRPC{store: e.s, mailer: e.pub.mailer, csamCap: 2}
	g2 := &GRPC{store: other, mailer: e.pub.mailer, csamCap: 2}
	if _, err := g1.Push(context.Background(), reportOf(hashA)); err != nil {
		t.Fatal(err)
	}
	e.s.mu.Lock()
	other.mu.Lock()
	held := true
	unhold := func() {
		if held {
			e.s.mu.Unlock()
			other.mu.Unlock()
			held = false
		}
	}
	defer unhold()
	errs := make(chan error, 2)
	for _, r := range []struct {
		g *GRPC
		h string
	}{{g1, hashB}, {g2, hashC}} {
		go func() {
			_, err := r.g.Push(context.Background(), reportOf(r.h))
			errs <- err
		}()
	}
	e.waitGate(t, 2)
	unhold()
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if n := e.count(t, `SELECT count(*) FROM abuse WHERE infohash IN (?, ?)`, hashB, hashC); n != 1 {
		t.Fatalf("%d of the two racing reports banned, want exactly 1", n)
	}
	if n := e.count(t, `SELECT count(*) FROM ban_event WHERE action = 'ban' AND kind = 7 AND port = 'public'`); n != 2 {
		t.Fatalf("%d public CSAM-report bans, want the cap of 2", n)
	}
	if n := e.count(t, `SELECT count(*) FROM ban_event WHERE action = 'report'`); n != 1 {
		t.Fatalf("%d report events, want 1", n)
	}
}

// On one replica the reports queue for the cap's lock without a connection
// each: with more of them than the pool has connections, only the holder's
// transaction is open, and every report still goes through once it is done.
func TestPGCSAMReportGateHoldsOneConnection(t *testing.T) {
	e := newPGEnv(t, "72h")
	const n = 6 // the pool has 5
	e.s.mu.Lock()
	held := true
	defer func() {
		if held {
			e.s.mu.Unlock()
		}
	}()
	errs := make(chan error, n)
	for i := range n {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, err := e.pub.Push(ctx, reportOf(hashN(i+1)))
			errs <- err
		}()
	}
	e.waitGate(t, 1)
	time.Sleep(300 * time.Millisecond) // the others queue meanwhile
	if c, w := e.gateSessions(t); c+w != 1 {
		t.Errorf("%d of the cap's transactions open (%d waiting for the lock), want only the holder's", c+w, w)
	}
	e.s.mu.Unlock()
	held = false
	for range n {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	if got := e.count(t, `SELECT count(*) FROM abuse`); got != n {
		t.Fatalf("%d rows, want %d", got, n)
	}
}

// A public CSAM report blocks by infohash only: its fingerprint is dropped,
// since it would block every torrent of the payload in a row Exempt cannot
// reach, and one naming only a fingerprint is mailed only. The admin port
// keeps the fingerprint.
func TestPGPublicCSAMReportBlocksByInfohashOnly(t *testing.T) {
	e := newPGEnv(t, "72h")
	hook := logtest.NewGlobal()
	t.Cleanup(func() { log.StandardLogger().ReplaceHooks(make(log.LevelHooks)) })
	in := csamReport(hashA, pb.PushRequest_FORM)
	in.Fingerprint = digest(0x71)
	if _, err := e.form.Push(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	if rows := e.rows(t, hashA); len(rows) != 1 || len(rows[0].Fingerprint) != 0 {
		t.Fatalf("rows %+v, want one without a fingerprint", rows)
	}
	if !blocked(t, e.s, hashA, nil) || blocked(t, e.s, "", digest(0x71)) {
		t.Fatal("want blocked by infohash, not by fingerprint")
	}
	if !slices.ContainsFunc(hook.AllEntries(), func(en *log.Entry) bool {
		return en.Level == log.WarnLevel && en.Message == "dropping the fingerprint of a public CSAM report"
	}) {
		t.Error("the dropped fingerprint is not logged")
	}
	e.sink.waitFor(t, 1)
	e.sink.reset()

	in = csamReport("", pb.PushRequest_FORM)
	in.Fingerprint = digest(0x72)
	if _, err := e.pub.Push(context.Background(), in); err != nil {
		t.Fatalf("fingerprint only: %v, want success", err)
	}
	if n := e.count(t, `SELECT count(*) FROM abuse`); n != 1 || blocked(t, e.s, "", digest(0x72)) {
		t.Fatalf("fingerprint only: %d rows, want the first report's only, and no block", n)
	}
	if ev := e.lastEvent(t, evReport); ev.Port != portPublic || ev.Hashes != 0 {
		t.Fatalf("report event %+v", ev)
	}
	if l := e.sink.waitFor(t, 1).to("support@example.com"); !strings.Contains(l, "NOT BLOCKED: it names no primary infohash to block") {
		t.Fatalf("letter:\n%s", l)
	}

	in = csamReport(hashB, pb.PushRequest_MAIL)
	in.Fingerprint = digest(0x73)
	if _, err := e.g.Push(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	if rows := e.rows(t, hashB); len(rows) != 1 || len(rows[0].Fingerprint) != fingerprintSize || !blocked(t, e.s, "", digest(0x73)) {
		t.Fatalf("admin: rows %+v, want the fingerprint kept and blocking", rows)
	}
}

// A CSAM report that adds no ban of its own still asks for the review: of a
// hash already blocked (stored again as CSAM_REPORT, keeping the earlier
// schedule) and of an exempt hash (absorbed), support's letter says to ban it
// as CSAM if it is, and offers no exemption.
func TestPGCSAMReportLetterOfABlockedOrExemptHash(t *testing.T) {
	e := newPGEnv(t, "72h")
	const step = "If it is CSAM, ban it as CSAM on the admin port (ban-hash.sh BAN_KIND=CSAM)."
	for _, h := range []string{hashA, hashB} {
		if _, err := e.pub.Push(context.Background(), &pb.PushRequest{Infohash: h, Source: pb.PushRequest_MAIL}); err != nil {
			t.Fatal(err)
		}
	}
	if rows, c := e.exempt(t, hashB); c != codes.OK || rows != 1 {
		t.Fatalf("exempt: %d, %v", rows, c)
	}
	e.sink.waitFor(t, 3)
	e.sink.reset()
	for _, tc := range []struct{ h, mark string }{
		{hashA, hashA + " (already in the stoplist; stored again as CSAM_REPORT)"},
		{hashB, hashB + " (exempt)"},
	} {
		if _, err := e.form.Push(context.Background(), csamReport(tc.h, pb.PushRequest_FORM)); err != nil {
			t.Fatal(err)
		}
		l := e.sink.waitFor(t, 1).to("support@example.com")
		if !strings.Contains(l, tc.mark) || !strings.Contains(l, step) {
			t.Errorf("letter lacks %q or the CSAM step:\n%s", tc.mark, l)
		}
		if strings.Contains(l, "exempt --hash") || strings.Contains(l, "UPDATE abuse") || strings.Contains(l, "Access was closed") {
			t.Errorf("letter offers an exemption or claims a new block:\n%s", l)
		}
		e.sink.reset()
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
		{e.pub, csamReport("", pb.PushRequest_FORM), "it names no primary infohash to block", 0},
		{e.g, csamReport("", pb.PushRequest_MAIL), "it names no primary infohash to block", 0},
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
