package services

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	m "github.com/webtor-io/abuse-store/models"
	pb "github.com/webtor-io/abuse-store/proto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Kinds, repeats and the journal, against Postgres and NATS like
// push_pg_test.go; same env, same skip.

// journal is every ban_event row, in the order written.
func (e *pgEnv) journal(t *testing.T) []m.BanEvent {
	t.Helper()
	var evs []m.BanEvent
	if err := e.s.p.Get().Model(&evs).Order("event_id").Select(); err != nil {
		t.Fatal(err)
	}
	return evs
}

func actions(evs []m.BanEvent) []string {
	var a []string
	for _, ev := range evs {
		a = append(a, ev.Action)
	}
	return a
}

func (e *pgEnv) rows(t *testing.T, h string) []m.Abuse {
	t.Helper()
	var rows []m.Abuse
	if err := e.s.p.Get().Model(&rows).Where("infohash = ?", h).Order("created_at").Select(); err != nil {
		t.Fatal(err)
	}
	return rows
}

// The public port infers the kind from the cause and the actor from the
// source; a caller's actor there is ignored.
func TestPGPublicPushInfersCopyright(t *testing.T) {
	e := newPGEnv(t, "72h")
	if _, err := e.pub.Push(context.Background(), &pb.PushRequest{Infohash: hashA, Source: pb.PushRequest_MAIL, Actor: "owner"}); err != nil {
		t.Fatal(err)
	}
	rows := e.rows(t, hashA)
	if len(rows) != 1 || rows[0].Kind != int(pb.Kind_KIND_COPYRIGHT) || rows[0].Actor != "mail-intake" || rows[0].Port != "public" {
		t.Fatalf("rows %+v, want one COPYRIGHT by mail-intake on public", rows)
	}
	if n := e.count(t, `SELECT count(*) FROM abuse WHERE purge_after > now() + interval '71 hours'`); n != 1 {
		t.Fatal("purge not ~72h ahead")
	}
	evs := e.journal(t)
	if len(evs) != 1 {
		t.Fatalf("events %v, want one ban", actions(evs))
	}
	ev := evs[0]
	if ev.Action != evBan || ev.Infohash != hashA || ev.Kind != int(pb.Kind_KIND_COPYRIGHT) || ev.Actor != "mail-intake" ||
		ev.Port != "public" || ev.Cause == nil || *ev.Cause != 0 || ev.Source == nil || *ev.Source != 0 || ev.NoticeID != rows[0].NoticeID {
		t.Fatalf("event %+v", ev)
	}
}

func TestPGPublicPushRefusesCSAM(t *testing.T) {
	e := newPGEnv(t, "72h")
	if _, err := e.pub.Push(context.Background(), &pb.PushRequest{Infohash: hashA, Kind: pb.Kind_KIND_CSAM}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("public CSAM: %v, want PermissionDenied", err)
	}
	if e.count(t, `SELECT count(*) FROM abuse`) != 0 || e.count(t, `SELECT count(*) FROM ban_event`) != 0 {
		t.Fatal("stored or journaled")
	}
}

func TestPGCSAMPurgesAtOnceWithoutPurgeNow(t *testing.T) {
	e := newPGEnv(t, "72h")
	if _, err := e.g.Push(context.Background(), &pb.PushRequest{Infohash: hashA, Kind: pb.Kind_KIND_CSAM}); err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, `SELECT count(*) FROM abuse WHERE purge_after <= created_at + interval '1 second'`); n != 1 {
		t.Fatalf("%d rows purged at once, want 1", n)
	}
	if got := e.banned(); !slices.Contains(got, hashA) {
		t.Fatalf("published %v, want %s", got, hashA)
	}
}

// What a ban script does on a retry: the same kind with purge_now again.
func TestPGRepeatSameKindIsAlreadyExists(t *testing.T) {
	e := newPGEnv(t, "72h")
	in := &pb.PushRequest{Infohash: hashA, Kind: pb.Kind_KIND_CSAM, PurgeNow: true, Actor: "content-agent"}
	if _, err := e.g.Push(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	if _, err := e.g.Push(context.Background(), in); status.Code(err) != codes.AlreadyExists {
		t.Fatalf("repeat: %v, want AlreadyExists", err)
	}
	if n := e.count(t, `SELECT count(*) FROM abuse`); n != 1 {
		t.Fatalf("%d rows, want 1", n)
	}
	if got := actions(e.journal(t)); !slices.Equal(got, []string{evBan, evPurgePublished, evRepeat, evPurgePublished}) {
		t.Fatalf("events %v, want ban, repeat, each purge published", got)
	}
}

// A copyright ban waiting out its delay, exempted, then found to be CSAM: a
// row of its own, the exemption overridden, the data purged at once.
func TestPGEscalationToCSAMPurgesAtOnce(t *testing.T) {
	e := newPGEnv(t, "72h")
	if _, err := e.pub.Push(context.Background(), &pb.PushRequest{Infohash: hashA}); err != nil {
		t.Fatal(err)
	}
	if rows, c := e.exempt(t, hashA); c != codes.OK || rows != 1 {
		t.Fatalf("exempt: rows %d, %v", rows, c)
	}
	if _, err := e.g.Push(context.Background(), &pb.PushRequest{Infohash: hashA, Kind: pb.Kind_KIND_CSAM}); err != nil {
		t.Fatalf("CSAM over the exemption: %v", err)
	}
	if n := e.count(t, `SELECT count(*) FROM abuse`); n != 2 {
		t.Fatalf("%d rows, want 2", n)
	}
	if n := e.count(t, `SELECT count(*) FROM abuse WHERE exempt OR purge_after > now() + interval '1 second'`); n != 0 {
		t.Fatalf("%d rows still exempt or pending", n)
	}
	if !blocked(t, e.s, hashA, nil) {
		t.Fatal("not blocked")
	}
	if got := e.banned(); !slices.Contains(got, hashA) {
		t.Fatalf("published %v", got)
	}
	evs := e.journal(t)
	if got := actions(evs); !slices.Equal(got, []string{evBan, evExempt, evOverride, evBan, evPurgePublished}) {
		t.Fatalf("events %v, want ban, exempt, override, ban, purge_published", got)
	}
	if evs[0].Kind != int(pb.Kind_KIND_COPYRIGHT) || evs[3].Kind != int(pb.Kind_KIND_CSAM) {
		t.Fatalf("kinds %d, %d; want copyright then CSAM", evs[0].Kind, evs[3].Kind)
	}
}

// CSAM over a copyright ban still waiting out its delay: a row of its own (a
// heavier kind), the pending purge brought forward and published, and the ban
// out of Exempt's reach.
func TestPGEscalationOverPendingCopyright(t *testing.T) {
	e := newPGEnv(t, "72h")
	if _, err := e.pub.Push(context.Background(), &pb.PushRequest{Infohash: hashA}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.g.Push(context.Background(), &pb.PushRequest{Infohash: hashA, Kind: pb.Kind_KIND_CSAM}); err != nil {
		t.Fatalf("CSAM over a pending copyright ban: %v", err)
	}
	if n := e.count(t, `SELECT count(*) FROM abuse`); n != 2 {
		t.Fatalf("%d rows, want 2", n)
	}
	if n := e.count(t, `SELECT count(*) FROM abuse WHERE purge_after > now() + interval '1 second'`); n != 0 {
		t.Fatalf("%d rows still pending", n)
	}
	if got := e.banned(); !slices.Equal(got, []string{hashA}) {
		t.Fatalf("published %v", got)
	}
	if got := actions(e.journal(t)); !slices.Equal(got, []string{evBan, evBan, evPurgePublished}) {
		t.Fatalf("events %v, want ban, ban, purge_published", got)
	}
	if _, c := e.exempt(t, hashA); c != codes.FailedPrecondition {
		t.Fatalf("exempt: %v, want FailedPrecondition", c)
	}
}

// A copyright report of a hash banned as CSAM is stored again under its own
// kind, and support's letter says only that: no purge schedule, and no exempt
// UPDATE, which would shadow the CSAM row too. A new ban's letter keeps both.
func TestPGEscalationLetterOffersNoExemption(t *testing.T) {
	e := newPGEnv(t, "72h")
	const exemptHint, schedule = "UPDATE abuse SET exempt", "waits until"
	if _, err := e.pub.Push(context.Background(), &pb.PushRequest{Infohash: hashB, Source: pb.PushRequest_MAIL}); err != nil {
		t.Fatal(err)
	}
	if l := e.sink.waitFor(t, 1).to("support@example.com"); !strings.Contains(l, exemptHint) || !strings.Contains(l, schedule) {
		t.Fatalf("new ban's letter lacks the schedule or the exempt UPDATE:\n%s", l)
	}
	e.sink.reset()
	if _, err := e.g.Push(context.Background(), &pb.PushRequest{Infohash: hashA, Kind: pb.Kind_KIND_CSAM}); err != nil {
		t.Fatal(err)
	}
	e.sink.waitFor(t, 1)
	e.sink.reset()
	if _, err := e.pub.Push(context.Background(), &pb.PushRequest{Infohash: hashA, Source: pb.PushRequest_MAIL}); err != nil {
		t.Fatalf("copyright over CSAM: %v, want a row of its own", err)
	}
	if n := len(e.rows(t, hashA)); n != 2 {
		t.Fatalf("%d rows, want 2", n)
	}
	l := e.sink.waitFor(t, 1).to("support@example.com")
	if strings.Contains(l, exemptHint) || strings.Contains(l, schedule) ||
		!strings.Contains(l, hashA+" (already in the stoplist; stored again as COPYRIGHT)") {
		t.Fatalf("escalation letter:\n%s", l)
	}
}

// A ban deleted by hand still blocks from the cache until the next Sync. A
// ban pushed again meanwhile, even without a kind, is no repeat of rows that
// are gone: it stores a row, and the block survives the Sync. The form's
// shortcut reads the rows too, so it holds such a notice.
func TestPGBanAfterHandDeleteIsNoRepeat(t *testing.T) {
	for _, purgeNow := range []bool{false, true} {
		t.Run(fmt.Sprintf("admin purge_now %v", purgeNow), func(t *testing.T) {
			e := newPGEnv(t, "72h")
			e.push(t, &pb.PushRequest{Infohash: hashA, PurgeNow: purgeNow})
			e.exec(t, `DELETE FROM abuse WHERE infohash = ?`, hashA)
			if c := e.push(t, &pb.PushRequest{Infohash: hashA, PurgeNow: purgeNow}); c != codes.OK {
				t.Fatalf("re-ban %v, want OK", c)
			}
			if n := len(e.rows(t, hashA)); n != 1 {
				t.Fatalf("%d rows, want 1", n)
			}
			e.sync(t)
			if !blocked(t, e.s, hashA, nil) {
				t.Fatal("the block lapsed at the Sync")
			}
		})
	}
	t.Run("form", func(t *testing.T) {
		e := newPGEnv(t, "72h")
		if _, err := e.pub.Push(context.Background(), takedown(hashA)); err != nil {
			t.Fatal(err)
		}
		e.sink.waitFor(t, 2)
		e.sink.reset()
		e.exec(t, `DELETE FROM abuse WHERE infohash = ?`, hashA)
		e.held(t, takedown(hashA))
	})
}

// The same kind with a fingerprint the hash's rows lack: a row for it, so
// re-uploads of that payload block too.
func TestPGRepeatWithNewFingerprintAddsRow(t *testing.T) {
	e := newPGEnv(t, "72h")
	fp := digest(0x61)
	for _, in := range []*pb.PushRequest{
		{Infohash: hashA, Kind: pb.Kind_KIND_RISK_CLASS, RiskClass: "zoophilia"},
		{Infohash: hashA, Kind: pb.Kind_KIND_RISK_CLASS, RiskClass: "ZOOPHILIA", Fingerprint: fp},
	} {
		if _, err := e.g.Push(context.Background(), in); err != nil {
			t.Fatal(err)
		}
	}
	if n := e.count(t, `SELECT count(*) FROM abuse WHERE risk_class = 'ZOOPHILIA'`); n != 2 {
		t.Fatalf("%d rows, want 2", n)
	}
	if !blocked(t, e.s, "", fp) {
		t.Fatal("the new fingerprint does not block")
	}
	// Now nothing is new: the class compares normalised.
	if _, err := e.g.Push(context.Background(), &pb.PushRequest{Infohash: hashA, Kind: pb.Kind_KIND_RISK_CLASS, RiskClass: "Zoophilia", Fingerprint: fp}); status.Code(err) != codes.AlreadyExists {
		t.Fatalf("repeat: %v, want AlreadyExists", err)
	}
}

// Fingerprint-only bans dedup on the fingerprint and the kind.
func TestPGFingerprintOnlyRepeatDeduplicates(t *testing.T) {
	e := newPGEnv(t, "72h")
	fp := digest(0x62)
	in := &pb.PushRequest{Fingerprint: fp, Kind: pb.Kind_KIND_CSAM}
	if _, err := e.g.Push(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	if _, err := e.g.Push(context.Background(), in); status.Code(err) != codes.AlreadyExists {
		t.Fatalf("repeat: %v, want AlreadyExists", err)
	}
	if n := e.count(t, `SELECT count(*) FROM abuse`); n != 1 {
		t.Fatalf("%d rows, want 1", n)
	}
	if _, err := e.g.Push(context.Background(), &pb.PushRequest{Fingerprint: fp, Kind: pb.Kind_KIND_RISK_CLASS, RiskClass: "ANIMAL_CRUSH"}); err != nil {
		t.Fatalf("another kind: %v", err)
	}
	if n := e.count(t, `SELECT count(*) FROM abuse`); n != 2 {
		t.Fatalf("%d rows, want 2", n)
	}
}

// An old client's repeat (no kind) of a typed ban changes nothing.
func TestPGUnspecifiedNeverDifferentKind(t *testing.T) {
	e := newPGEnv(t, "72h")
	if _, err := e.g.Push(context.Background(), &pb.PushRequest{Infohash: hashA, Kind: pb.Kind_KIND_CSAM}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.g.Push(context.Background(), &pb.PushRequest{Infohash: hashA}); status.Code(err) != codes.AlreadyExists {
		t.Fatalf("repeat without kind: %v, want AlreadyExists", err)
	}
	if n := e.count(t, `SELECT count(*) FROM abuse`); n != 1 {
		t.Fatalf("%d rows, want 1", n)
	}
}

// --require-kind refuses an admin ban without a kind, but not purge_now of
// hashes that already block: that only brings their purge forward.
func TestPGRequireKind(t *testing.T) {
	e := newPGEnv(t, "72h")
	p := defaultPolicy()
	p.RequireKind = true
	e.g.policy = p
	if _, err := e.g.Push(context.Background(), &pb.PushRequest{Infohash: hashA}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("new hash without kind: %v, want InvalidArgument", err)
	}
	if _, err := e.g.Push(context.Background(), &pb.PushRequest{Infohash: hashA, PurgeNow: true}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("purge_now of a new hash without kind: %v, want InvalidArgument", err)
	}
	if _, err := e.pub.Push(context.Background(), &pb.PushRequest{Infohash: hashB}); err != nil {
		t.Fatal(err)
	}
	// A fingerprint would add a row: not the exception.
	if _, err := e.g.Push(context.Background(), &pb.PushRequest{Infohash: hashB, PurgeNow: true, Fingerprint: digest(0x63)}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("purge_now with a fingerprint, without kind: %v, want InvalidArgument", err)
	}
	if _, err := e.g.Push(context.Background(), &pb.PushRequest{Infohash: hashB, PurgeNow: true, Actor: "owner", Work: "owner: purge"}); err != nil {
		t.Fatalf("purge_now of a pending ban without kind: %v", err)
	}
	if n := e.count(t, `SELECT count(*) FROM abuse`); n != 1 {
		t.Fatalf("%d rows, want 1", n)
	}
	if got := e.banned(); !slices.Equal(got, []string{hashB}) {
		t.Fatalf("published %v", got)
	}
	evs := e.journal(t)
	if got := actions(evs); !slices.Equal(got, []string{evBan, evPurgeAdvanced, evPurgePublished}) {
		t.Fatalf("events %v, want ban, purge_advanced, purge_published", got)
	}
	if ev := evs[1]; ev.Actor != "owner" || ev.Reason != "owner: purge" || ev.Port != "admin" || ev.Infohash != hashB {
		t.Fatalf("purge_advanced %+v", ev)
	}
}

// A form notice held before kinds existed has no Kind or Port in its JSON:
// once confirmed, on the admin listener even, it is a public ban of the kind
// its cause implies.
func TestPGConfirmOfNoticeHeldBeforeKinds(t *testing.T) {
	e := newPGEnv(t, "72h")
	tok := make([]byte, tokenSize)
	_, _ = rand.Read(tok)
	th := sha256.Sum256(tok)
	notice, err := json.Marshal(map[string]any{
		"Abuse": map[string]any{"NoticeID": "0b0c6f8e-4d7e-4b55-9f4e-0d6c2f1d9a10", "Infohash": hashA, "Email": reporter,
			"Subject": "s", "Cause": int(pb.PushRequest_INTIMATE_IMAGE), "Source": int(pb.PushRequest_FORM)},
		"Hashes": []string{hashA},
	})
	if err != nil {
		t.Fatal(err)
	}
	e.exec(t, `INSERT INTO unconfirmed_notice (token_hash, email, notice, expires_at) VALUES (?, ?, ?::jsonb, now() + interval '1 hour')`,
		th[:], reporter, string(notice))
	if c := confirm(t, e.g, base64.RawURLEncoding.EncodeToString(tok)); c.GetStatus() != pb.ConfirmReply_CONFIRMED {
		t.Fatalf("confirm: %v", c)
	}
	rows := e.rows(t, hashA)
	if len(rows) != 1 || rows[0].Kind != int(pb.Kind_KIND_INTIMATE_IMAGE) || rows[0].Port != "public" || rows[0].Actor != "form" {
		t.Fatalf("rows %+v, want one INTIMATE_IMAGE from the form on public", rows)
	}
	if got := actions(e.journal(t)); !slices.Equal(got, []string{evConfirmed, evBan}) {
		t.Fatalf("events %v, want confirmed, ban", got)
	}
}

func TestPGHeldAndConfirmedEvents(t *testing.T) {
	e := newPGEnv(t, "72h")
	tok := e.held(t, takedown(hashA))
	if c := confirm(t, e.form, tok); c.GetStatus() != pb.ConfirmReply_CONFIRMED {
		t.Fatalf("confirm: %v", c)
	}
	evs := e.journal(t)
	if got := actions(evs); !slices.Equal(got, []string{evHeld, evConfirmed, evBan}) {
		t.Fatalf("events %v, want held, confirmed, ban", got)
	}
	for _, ev := range evs {
		if ev.Kind != int(pb.Kind_KIND_COPYRIGHT) || ev.Port != "public" || ev.Actor != "form" || ev.Infohash != hashA {
			t.Fatalf("event %+v", ev)
		}
	}
	if evs[0].Hashes != 1 {
		t.Fatalf("held names %d hashes, want 1", evs[0].Hashes)
	}
}

// A report that bans nothing is counted, never stored: no hashes, no text.
func TestPGReportEventHasNoHashes(t *testing.T) {
	e := newPGEnv(t, "72h")
	if _, err := e.pub.Push(context.Background(), &pb.PushRequest{Infohash: hashA, ExtraInfohashes: []string{hashB},
		Cause: pb.PushRequest_CSAM_REPORT, Source: pb.PushRequest_FORM, NoticeId: "n-1", Fingerprint: digest(0x64)}); err != nil {
		t.Fatal(err)
	}
	evs := e.journal(t)
	if len(evs) != 1 {
		t.Fatalf("events %v, want one report", actions(evs))
	}
	ev := evs[0]
	if ev.Action != evReport || ev.Hashes != 2 || ev.Infohash != "" || ev.NoticeID != "" || ev.Fingerprint != nil ||
		ev.Cause == nil || *ev.Cause != int(pb.PushRequest_CSAM_REPORT) || ev.Source == nil || *ev.Source != int(pb.PushRequest_FORM) || ev.Port != "public" {
		t.Fatalf("event %+v", ev)
	}
	if n := e.count(t, `SELECT count(*) FROM abuse`); n != 0 {
		t.Fatalf("%d rows", n)
	}
}

func TestPGExemptHashAbsorbsReport(t *testing.T) {
	e := newPGEnv(t, "72h")
	e.exec(t, `INSERT INTO abuse (infohash, exempt) VALUES (?, true)`, hashA)
	if _, err := e.pub.Push(context.Background(), &pb.PushRequest{Infohash: hashA}); err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, `SELECT count(*) FROM abuse`); n != 1 {
		t.Fatalf("%d rows, want the exempt one only", n)
	}
	evs := e.journal(t)
	if got := actions(evs); !slices.Equal(got, []string{evAbsorbed}) || evs[0].Kind != int(pb.Kind_KIND_COPYRIGHT) {
		t.Fatalf("events %+v, want one absorbed copyright", evs)
	}
}

// Every row from before kinds has none, and the public port infers one for
// callers that send none: their repeat of such a row is still a repeat,
// silent as before. A kind a caller states is not inferred, and escalates.
func TestPGPublicRepeatOfLegacyRowIsSilent(t *testing.T) {
	e := newPGEnv(t, "72h")
	// As the previous image writes it: no kind, actor or port.
	e.exec(t, `INSERT INTO abuse (infohash, cause, source) VALUES (?, 0, 0)`, hashA)
	e.sync(t)
	e.banned()
	if _, err := e.pub.Push(context.Background(), &pb.PushRequest{Infohash: hashA, Source: pb.PushRequest_MAIL, Email: reporter}); status.Code(err) != codes.AlreadyExists {
		t.Fatalf("public repeat of a legacy row: %v, want AlreadyExists", err)
	}
	if n := e.count(t, `SELECT count(*) FROM abuse`); n != 1 {
		t.Fatalf("%d rows, want the legacy one only", n)
	}
	if got := actions(e.journal(t)); !slices.Equal(got, []string{evPurgePublished, evRepeat}) {
		t.Fatalf("events %v, want the legacy row's purge_published (Sync), repeat", got)
	}
	if mail := e.sink.waitFor(t, 0); len(mail) != 0 {
		t.Fatalf("%d letters for a repeat", len(mail))
	}
	for _, tc := range []struct {
		g    *GRPC
		kind pb.Kind
		rows int
	}{{e.pub, pb.Kind_KIND_COPYRIGHT, 2}, {e.g, pb.Kind_KIND_CSAM, 3}} {
		if _, err := tc.g.Push(context.Background(), &pb.PushRequest{Infohash: hashA, Kind: tc.kind}); err != nil {
			t.Fatalf("%v stated on a legacy row: %v", tc.kind, err)
		}
		if n := e.count(t, `SELECT count(*) FROM abuse`); n != tc.rows {
			t.Fatalf("%v stated: %d rows, want %d", tc.kind, n, tc.rows)
		}
	}
}

// The inferred kind reaches Confirm through the held notice: of a notice
// naming a legacy hash and a new one, only the new one gets a row.
func TestPGConfirmedRepeatOfLegacyRowIsSilent(t *testing.T) {
	e := newPGEnv(t, "72h")
	e.exec(t, `INSERT INTO abuse (infohash, cause, source) VALUES (?, 0, 0)`, hashA)
	e.sync(t)
	if c := confirm(t, e.form, e.held(t, takedown(hashA, hashB))); c.GetStatus() != pb.ConfirmReply_CONFIRMED {
		t.Fatalf("confirm: %v", c)
	}
	if n := e.count(t, `SELECT count(*) FROM abuse`); n != 2 || len(e.rows(t, hashA)) != 1 {
		t.Fatalf("%d rows, want the legacy one and %s's", n, hashB)
	}
	if got := actions(e.journal(t)); !slices.Equal(got, []string{evPurgePublished, evHeld, evConfirmed, evRepeat, evBan}) {
		t.Fatalf("events %v, want the legacy row's purge_published (Sync), held, confirmed, repeat, ban", got)
	}
}

// An inferred kind matches only a row from before kinds (no port, not
// backfilled) of the same cause: an intimate image reported on a legacy
// copyright ban, and any report on a kind-less admin ban or one relabelled
// as unspecified, is stored with its own kind.
func TestPGInferredKindMatchesOnlyRowsFromBeforeKinds(t *testing.T) {
	for _, tc := range []struct {
		name, insert string
		cause        pb.PushRequest_Cause
		kind         pb.Kind
	}{
		{"another cause", `INSERT INTO abuse (infohash, cause, source) VALUES (?, 0, 0)`,
			pb.PushRequest_INTIMATE_IMAGE, pb.Kind_KIND_INTIMATE_IMAGE},
		{"admin ban without kind", `INSERT INTO abuse (infohash, cause, source, port) VALUES (?, 0, 0, 'admin')`,
			pb.PushRequest_ILLEGAL_CONTENT, pb.Kind_KIND_COPYRIGHT},
		{"backfilled as unspecified", `INSERT INTO abuse (infohash, cause, source, kind_backfilled) VALUES (?, 0, 0, true)`,
			pb.PushRequest_ILLEGAL_CONTENT, pb.Kind_KIND_COPYRIGHT},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newPGEnv(t, "72h")
			e.exec(t, tc.insert, hashA)
			e.sync(t)
			if _, err := e.pub.Push(context.Background(), &pb.PushRequest{Infohash: hashA, Cause: tc.cause, Source: pb.PushRequest_MAIL}); err != nil {
				t.Fatalf("push: %v, want a row of its own", err)
			}
			rows := e.rows(t, hashA)
			if len(rows) != 2 || rows[1].Kind != int(tc.kind) {
				t.Fatalf("rows %+v, want the old one and a %v one", rows, tc.kind)
			}
		})
	}
}

// Only a ban the public port could take tells its reporter: the admin-only
// kinds are the owner's and the agents' bans, and their letter goes to
// support alone. Without a kind, as before kinds.
func TestPGReporterIsNotMailedForAdminOnlyKinds(t *testing.T) {
	for _, tc := range []struct {
		in      *pb.PushRequest
		letters int
	}{
		{&pb.PushRequest{Kind: pb.Kind_KIND_CSAM}, 1},
		{&pb.PushRequest{Kind: pb.Kind_KIND_RISK_CLASS, RiskClass: "ZOOPHILIA"}, 1},
		{&pb.PushRequest{Kind: pb.Kind_KIND_MALWARE}, 1},
		{&pb.PushRequest{Kind: pb.Kind_KIND_OTHER, Work: "spam"}, 1},
		{&pb.PushRequest{Kind: pb.Kind_KIND_COPYRIGHT}, 2},
		{&pb.PushRequest{Kind: pb.Kind_KIND_INTIMATE_IMAGE, Cause: pb.PushRequest_INTIMATE_IMAGE}, 2},
		{&pb.PushRequest{}, 2},
	} {
		t.Run(tc.in.GetKind().String(), func(t *testing.T) {
			e := newPGEnv(t, "72h")
			tc.in.Infohash, tc.in.Email = hashA, reporter
			if _, err := e.g.Push(context.Background(), tc.in); err != nil {
				t.Fatal(err)
			}
			mail := e.sink.waitFor(t, tc.letters)
			if len(mail) != tc.letters || mail.to("support@example.com") == "" || (mail.to(reporter) != "") != (tc.letters == 2) {
				t.Fatalf("%d letters, want %d (support's, and the reporter's: %v)", len(mail), tc.letters, tc.letters == 2)
			}
		})
	}
}
