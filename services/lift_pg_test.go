package services

import (
	"context"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
	"time"

	m "github.com/webtor-io/abuse-store/models"
	pb "github.com/webtor-io/abuse-store/proto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Exempt by kind and Lift, against Postgres and NATS like push_pg_test.go;
// same env, same skip.

func (e *pgEnv) lift(t *testing.T, in *pb.LiftRequest) (*pb.LiftReply, codes.Code) {
	t.Helper()
	r, err := e.g.Lift(context.Background(), in)
	return r, status.Code(err)
}

// lastEvent is the journal's latest entry of action.
func (e *pgEnv) lastEvent(t *testing.T, action string) m.BanEvent {
	t.Helper()
	evs := e.journal(t)
	for i := len(evs) - 1; i >= 0; i-- {
		if evs[i].Action == action {
			return evs[i]
		}
	}
	t.Fatalf("no %s event in %v", action, actions(evs))
	return m.BanEvent{}
}

// A CSAM or risk-class ban is never exempted, even one found inside a review
// window (put in by hand here: Push purges these at once): the refusal says
// to lift it, and nothing is set exempt or journaled.
func TestPGExemptRefusesCSAM(t *testing.T) {
	for _, kind := range []pb.Kind{pb.Kind_KIND_CSAM, pb.Kind_KIND_RISK_CLASS} {
		t.Run(kind.String(), func(t *testing.T) {
			e := newPGEnv(t, "72h")
			e.push(t, &pb.PushRequest{Infohash: hashA})
			e.exec(t, `INSERT INTO abuse (infohash, kind, purge_after) VALUES (?, ?, now() + interval '72 hours')`, hashA, int(kind))
			e.sync(t)
			_, err := e.g.Exempt(context.Background(), &pb.ExemptRequest{Infohash: hashA, Reason: "reviewed"})
			if status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "lift it instead") {
				t.Fatalf("exempt: %v, want FailedPrecondition saying to lift it", err)
			}
			if n := e.count(t, `SELECT count(*) FROM abuse WHERE exempt`); n != 0 {
				t.Fatalf("%d rows set exempt", n)
			}
			if n := e.count(t, `SELECT count(*) FROM ban_event WHERE action = ?`, evExempt); n != 0 {
				t.Fatalf("%d exempt events", n)
			}
			if !blocked(t, e.s, hashA, nil) {
				t.Fatal("unblocked by a refused Exempt")
			}
		})
	}
}

// An exemption is journaled with who asked and why, in its transaction; one
// that changed nothing is not, and an unknown actor exempts nothing.
func TestPGExemptJournalsActorAndReason(t *testing.T) {
	e := newPGEnv(t, "72h")
	if _, err := e.pub.Push(context.Background(), &pb.PushRequest{Infohash: hashA}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.g.Exempt(context.Background(), &pb.ExemptRequest{Infohash: hashA, Reason: "reviewed", Actor: "nobody"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("unknown actor: %v, want InvalidArgument", err)
	}
	if n := e.count(t, `SELECT count(*) FROM abuse WHERE exempt`); n != 0 {
		t.Fatalf("%d rows exempt after an unknown actor", n)
	}
	for range 2 {
		if _, err := e.g.Exempt(context.Background(), &pb.ExemptRequest{Infohash: hashA, Reason: "reviewed", Actor: "owner"}); err != nil {
			t.Fatal(err)
		}
	}
	if got := actions(e.journal(t)); !slices.Equal(got, []string{evBan, evExempt}) {
		t.Fatalf("events %v, want ban, exempt", got)
	}
	ev := e.lastEvent(t, evExempt)
	if ev.Infohash != hashA || ev.Actor != "owner" || ev.Reason != "reviewed" || ev.Port != portAdmin || ev.Kind != int(pb.Kind_KIND_COPYRIGHT) {
		t.Fatalf("exempt event %+v", ev)
	}
}

// Lift removes a ban outside any window, CSAM included: the hash and its
// fingerprint stop blocking at once, Sync does not bring them back, the
// reply and the letter say the data was already purged, and the journal has
// who and why. Its purge record goes with it, so a later ban purges again.
func TestPGLiftByInfohash(t *testing.T) {
	e := newPGEnv(t, "72h")
	fp := digest(0x41)
	if _, err := e.g.Push(context.Background(), &pb.PushRequest{Infohash: hashA, Fingerprint: fp, Kind: pb.Kind_KIND_CSAM}); err != nil {
		t.Fatal(err)
	}
	if got := e.banned(); !slices.Equal(got, []string{hashA}) {
		t.Fatalf("published %v", got)
	}
	e.sink.waitFor(t, 1)
	e.sink.reset()

	r, c := e.lift(t, &pb.LiftRequest{Infohash: strings.ToUpper(hashA), Reason: "wrong hash", Actor: "owner"})
	if c != codes.OK || r.GetRows() != 1 || !r.GetPurged() || r.GetStillBlockedRows() != 0 || len(r.GetStillBlockedKinds()) != 0 {
		t.Fatalf("lift: %v, %v", r, c)
	}
	if blocked(t, e.s, hashA, nil) || blocked(t, e.s, "", fp) {
		t.Fatal("still blocked right after Lift")
	}
	if n := e.count(t, `SELECT count(*) FROM abuse`) + e.count(t, `SELECT count(*) FROM banned_published`); n != 0 {
		t.Fatalf("%d rows left in abuse and banned_published", n)
	}
	ev := e.lastEvent(t, evLift)
	if ev.Infohash != hashA || ev.Actor != "owner" || ev.Reason != "wrong hash" || ev.Port != portAdmin || ev.Kind != int(pb.Kind_KIND_CSAM) {
		t.Fatalf("lift event %+v", ev)
	}
	mail := e.sink.waitFor(t, 1)
	if len(mail) != 1 || mail.subject(t, "support@example.com") != "[lift] "+hashA+" — wrong hash" ||
		!strings.Contains(mail[0].body, "Rows removed: 1") || !strings.Contains(mail[0].body, "already sent") {
		t.Fatalf("want one lift letter to support, got %d: %+v", len(mail), mail)
	}
	if _, c := e.lift(t, &pb.LiftRequest{Infohash: hashA, Reason: "again"}); c != codes.NotFound {
		t.Fatalf("lift of a lifted hash: %v, want NotFound", c)
	}

	// Banned again, with the delay: once due, Sync publishes it again.
	if _, err := e.pub.Push(context.Background(), &pb.PushRequest{Infohash: hashA}); err != nil {
		t.Fatal(err)
	}
	e.exec(t, `UPDATE abuse SET purge_after = now() - interval '1 second'`)
	e.sync(t)
	if got := e.banned(); !slices.Equal(got, []string{hashA}) {
		t.Fatalf("published %v after a ban that followed Lift, want [%s]", got, hashA)
	}
}

// Lifting hash A leaves the rows of other hashes with A's fingerprint alone,
// and says what they are: the payload still blocks, through B's CSAM row. A
// row of an exempt hash (C) and an exempt fingerprint-only row block nothing,
// and are not counted.
func TestPGLiftReportsPayloadStillBlocked(t *testing.T) {
	e := newPGEnv(t, "72h")
	fp := digest(0x42)
	for _, in := range []*pb.PushRequest{
		{Infohash: hashA, Fingerprint: fp, Kind: pb.Kind_KIND_COPYRIGHT},
		{Infohash: hashB, Fingerprint: fp, Kind: pb.Kind_KIND_CSAM},
		{Infohash: hashC, Fingerprint: fp, Kind: pb.Kind_KIND_COPYRIGHT},
	} {
		if _, err := e.g.Push(context.Background(), in); err != nil {
			t.Fatal(err)
		}
	}
	e.exec(t, `INSERT INTO abuse (infohash, exempt) VALUES (?, true)`, hashC)
	e.exec(t, `INSERT INTO abuse (fingerprint, exempt) VALUES (?, true)`, fp)
	e.sync(t)
	e.sink.waitFor(t, 3)
	e.sink.reset()

	r, c := e.lift(t, &pb.LiftRequest{Infohash: hashA, Reason: "licensed"})
	if c != codes.OK || r.GetRows() != 1 || r.GetStillBlockedRows() != 1 ||
		!slices.Equal(r.GetStillBlockedKinds(), []pb.Kind{pb.Kind_KIND_CSAM}) || r.GetPurged() {
		t.Fatalf("lift: %v, %v; want 1 row, 1 still blocking (CSAM), not purged", r, c)
	}
	for _, sync := range []bool{false, true} {
		if sync {
			e.sync(t)
		}
		if blocked(t, e.s, hashA, nil) || !blocked(t, e.s, "", fp) || !blocked(t, e.s, hashB, nil) {
			t.Fatalf("after Lift (Sync %v): want A unblocked, its payload and B blocked", sync)
		}
	}
	if n := len(e.rows(t, hashB)); n != 1 {
		t.Fatalf("%d rows of %s, want its own one untouched", n, hashB)
	}
	l := e.sink.waitFor(t, 1).to("support@example.com")
	if !strings.Contains(l, "Still blocked by its fingerprint: yes, 1 row(s) of other bans (CSAM)") || !strings.Contains(l, "not sent") {
		t.Fatalf("lift letter: %s", l)
	}
}

// Every fingerprint of the lifted hash's rows is looked up, and the kinds
// still blocking come heaviest first, fingerprint-only bans' included (NULL or
// empty infohash). What load does not cache is not counted: an exempt
// fingerprint-only row; and one with an empty infohash shadows nothing.
func TestPGLiftCountsEveryFingerprintOfTheHash(t *testing.T) {
	e := newPGEnv(t, "72h")
	fp1, fp2 := digest(0x48), digest(0x49)
	for _, in := range []*pb.PushRequest{
		{Infohash: hashA, Fingerprint: fp1, Kind: pb.Kind_KIND_COPYRIGHT},
		{Infohash: hashA, Fingerprint: fp2, Kind: pb.Kind_KIND_COPYRIGHT},
		{Infohash: hashB, Fingerprint: fp1, Kind: pb.Kind_KIND_COPYRIGHT},
		{Fingerprint: fp2, Kind: pb.Kind_KIND_RISK_CLASS, RiskClass: "ZOOPHILIA"},
	} {
		if _, err := e.g.Push(context.Background(), in); err != nil {
			t.Fatal(err)
		}
	}
	e.exec(t, `INSERT INTO abuse (infohash, fingerprint, kind) VALUES ('', ?, 5)`, fp1)
	e.exec(t, `INSERT INTO abuse (infohash, exempt) VALUES ('', true)`)
	e.exec(t, `INSERT INTO abuse (fingerprint, kind, exempt) VALUES (?, 1, true)`, fp1)
	e.sync(t)
	r, c := e.lift(t, &pb.LiftRequest{Infohash: hashA, Reason: "licensed"})
	if c != codes.OK || r.GetRows() != 2 || r.GetStillBlockedRows() != 3 ||
		!slices.Equal(r.GetStillBlockedKinds(), []pb.Kind{pb.Kind_KIND_RISK_CLASS, pb.Kind_KIND_MALWARE, pb.Kind_KIND_COPYRIGHT}) {
		t.Fatalf("lift: %v, %v; want 2 rows, 3 still blocking (RISK_CLASS, MALWARE, COPYRIGHT)", r, c)
	}
	if blocked(t, e.s, hashA, nil) || !blocked(t, e.s, "", fp1) || !blocked(t, e.s, "", fp2) {
		t.Fatal("want the hash unblocked and both fingerprints still blocking")
	}
}

// A fingerprint-only ban is lifted by its fingerprint: its rows go, written
// with a NULL infohash or an empty one, and nothing else does: neither another
// fingerprint's ban, nor a hash's row with the same fingerprint, which is
// reported as still blocking.
func TestPGLiftByFingerprintOnly(t *testing.T) {
	e := newPGEnv(t, "72h")
	fp, other, shared := digest(0x43), digest(0x44), digest(0x45)
	for _, in := range []*pb.PushRequest{
		{Fingerprint: fp, Kind: pb.Kind_KIND_CSAM},
		{Infohash: hashA, Fingerprint: other, Kind: pb.Kind_KIND_COPYRIGHT},
		{Fingerprint: shared, Kind: pb.Kind_KIND_CSAM},
		{Infohash: hashB, Fingerprint: shared, Kind: pb.Kind_KIND_RISK_CLASS, RiskClass: "ZOOPHILIA"},
	} {
		if _, err := e.g.Push(context.Background(), in); err != nil {
			t.Fatal(err)
		}
	}
	e.exec(t, `INSERT INTO abuse (infohash, fingerprint) VALUES ('', ?)`, fp)
	e.sync(t)
	e.sink.waitFor(t, 4)
	e.sink.reset()

	r, c := e.lift(t, &pb.LiftRequest{Fingerprint: fp, Reason: "false match", Actor: "owner"})
	if c != codes.OK || r.GetRows() != 2 || r.GetStillBlockedRows() != 0 || r.GetPurged() {
		t.Fatalf("lift: %v, %v; want 2 rows, nothing still blocking", r, c)
	}
	if blocked(t, e.s, "", fp) {
		t.Fatal("fingerprint still blocked after Lift")
	}
	if !blocked(t, e.s, hashA, nil) || !blocked(t, e.s, "", other) {
		t.Fatal("another ban was lifted")
	}
	ev := e.lastEvent(t, evLift)
	if ev.Infohash != "" || !slices.Equal(ev.Fingerprint, fp) || ev.Kind != int(pb.Kind_KIND_CSAM) || ev.Actor != "owner" {
		t.Fatalf("lift event %+v", ev)
	}
	if s := e.sink.waitFor(t, 1).subject(t, "support@example.com"); s != "[lift] fp:"+hex.EncodeToString(fp)+" — false match" {
		t.Fatalf("lift letter subject %q", s)
	}

	r, c = e.lift(t, &pb.LiftRequest{Fingerprint: shared, Reason: "false match"})
	if c != codes.OK || r.GetRows() != 1 || r.GetStillBlockedRows() != 1 ||
		!slices.Equal(r.GetStillBlockedKinds(), []pb.Kind{pb.Kind_KIND_RISK_CLASS}) {
		t.Fatalf("lift of a shared fingerprint: %v, %v; want 1 row, 1 still blocking (RISK_CLASS)", r, c)
	}
	if !blocked(t, e.s, "", shared) || len(e.rows(t, hashB)) != 1 {
		t.Fatalf("%s's row with the same fingerprint was touched", hashB)
	}
}

// Lift is the admin port's, names exactly one well-formed target, needs a
// reason and a known actor; a refused call removes nothing.
func TestPGLiftRefusals(t *testing.T) {
	e := newPGEnv(t, "72h")
	fp := digest(0x46)
	if _, err := e.g.Push(context.Background(), &pb.PushRequest{Infohash: hashA, Fingerprint: fp}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.pub.Lift(context.Background(), &pb.LiftRequest{Infohash: hashA, Reason: "r"}); status.Code(err) != codes.Unimplemented {
		t.Fatalf("public Lift: %v, want Unimplemented", err)
	}
	for _, tc := range []struct {
		name string
		in   *pb.LiftRequest
		want codes.Code
	}{
		{"both targets", &pb.LiftRequest{Infohash: hashA, Fingerprint: fp, Reason: "r"}, codes.InvalidArgument},
		{"no target", &pb.LiftRequest{Reason: "r"}, codes.InvalidArgument},
		{"empty reason", &pb.LiftRequest{Infohash: hashA}, codes.InvalidArgument},
		{"blank reason", &pb.LiftRequest{Infohash: hashA, Reason: " \r\n"}, codes.InvalidArgument},
		{"malformed infohash", &pb.LiftRequest{Infohash: hashA[:39], Reason: "r"}, codes.InvalidArgument},
		{"short fingerprint", &pb.LiftRequest{Fingerprint: fp[:31], Reason: "r"}, codes.InvalidArgument},
		{"unknown actor", &pb.LiftRequest{Infohash: hashA, Reason: "r", Actor: "nobody"}, codes.InvalidArgument},
		{"unknown hash", &pb.LiftRequest{Infohash: hashB, Reason: "r"}, codes.NotFound},
		{"unknown fingerprint", &pb.LiftRequest{Fingerprint: digest(0x47), Reason: "r"}, codes.NotFound},
	} {
		if _, c := e.lift(t, tc.in); c != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, c, tc.want)
		}
	}
	if n := e.count(t, `SELECT count(*) FROM abuse`); n != 1 || !blocked(t, e.s, hashA, nil) {
		t.Fatalf("%d rows after refused lifts, want the ban untouched", n)
	}
	if n := e.count(t, `SELECT count(*) FROM ban_event WHERE action = ?`, evLift); n != 0 {
		t.Fatalf("%d lift events for refused lifts", n)
	}
}

// A ban of the hash committed while Lift's delete waited on a row lock is not
// in the delete's snapshot: Lift refuses and rolls back rather than answer
// "lifted" with the hash still blocking.
func TestPGLiftRefusesABanThatLandedWhileItWaited(t *testing.T) {
	e := newPGEnv(t, "72h")
	e.push(t, &pb.PushRequest{Infohash: hashA})
	commit := e.holdRowLock(t, hashA)
	lifted := make(chan codes.Code, 1)
	go func() {
		_, err := e.g.Lift(context.Background(), &pb.LiftRequest{Infohash: hashA, Reason: "r"})
		lifted <- status.Code(err)
	}()
	time.Sleep(200 * time.Millisecond)
	e.exec(t, `INSERT INTO abuse (infohash, kind, purge_after) VALUES (?, 1, now())`, hashA)
	commit()
	if c := <-lifted; c != codes.Aborted {
		t.Fatalf("lift: %v, want Aborted", c)
	}
	if n := len(e.rows(t, hashA)); n != 2 {
		t.Fatalf("%d rows, want both: the lift rolled back", n)
	}
	if !blocked(t, e.s, hashA, nil) {
		t.Fatal("unblocked by a refused Lift")
	}
}

// The delete commits but the cache reload after it fails (Badger is closed
// here): the call fails, and support gets the letter all the same, since the
// ban is gone from Postgres.
func TestPGLiftMailsWhenTheReloadFails(t *testing.T) {
	e := newPGEnv(t, "72h")
	e.push(t, &pb.PushRequest{Infohash: hashA})
	e.sink.waitFor(t, 2)
	e.sink.reset()
	if err := e.s.b.Close(); err != nil {
		t.Fatal(err)
	}
	if _, c := e.lift(t, &pb.LiftRequest{Infohash: hashA, Reason: "licensed"}); c != codes.Internal {
		t.Fatalf("lift with the reload failing: %v, want Internal", c)
	}
	if n := e.count(t, `SELECT count(*) FROM abuse`); n != 0 {
		t.Fatalf("%d rows, want the ban gone", n)
	}
	if s := e.sink.waitFor(t, 1).subject(t, "support@example.com"); s != "[lift] "+hashA+" — licensed" {
		t.Fatalf("support letter subject %q, want the lift one", s)
	}
}

// A lift whose rows carry no fingerprint (every form ban: the form never
// sends one) cannot look up other bans of the same content, and says so
// rather than "nothing else blocks it". One with a fingerprint knows.
func TestPGLiftWithoutFingerprintSaysUnknown(t *testing.T) {
	e := newPGEnv(t, "72h")
	if _, err := e.pub.Push(context.Background(), &pb.PushRequest{Infohash: hashA}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.g.Push(context.Background(), &pb.PushRequest{Infohash: hashB, Fingerprint: digest(0x4a), Kind: pb.Kind_KIND_COPYRIGHT}); err != nil {
		t.Fatal(err)
	}
	e.sink.waitFor(t, 2)
	e.sink.reset()
	r, c := e.lift(t, &pb.LiftRequest{Infohash: hashA, Reason: "licensed"})
	if c != codes.OK || r.GetRows() != 1 || r.GetPayloadKnown() || r.GetStillBlockedRows() != 0 {
		t.Fatalf("lift: %v, %v; want 1 row, payload unknown", r, c)
	}
	if l := e.sink.waitFor(t, 1).to("support@example.com"); !strings.Contains(l, "Still blocked by its fingerprint: unknown: the removed rows carry no fingerprint") {
		t.Fatalf("lift letter: %s", l)
	}
	e.sink.reset()
	r, c = e.lift(t, &pb.LiftRequest{Infohash: hashB, Reason: "licensed"})
	if c != codes.OK || !r.GetPayloadKnown() || r.GetStillBlockedRows() != 0 {
		t.Fatalf("lift with a fingerprint: %v, %v; want payload known, nothing still blocking", r, c)
	}
	if l := e.sink.waitFor(t, 1).to("support@example.com"); !strings.Contains(l, "Still blocked by its fingerprint: no") {
		t.Fatalf("lift letter: %s", l)
	}
}

// An exempt hash blocks nothing: its exemption, set with Exempt or a row put
// in by hand, is the owner's decision to keep it. Lift refuses and removes
// nothing, so a later ordinary report is still absorbed rather than banned.
func TestPGLiftRefusesExemptHash(t *testing.T) {
	for _, tc := range []struct {
		name    string
		letters int // the ban's, and Exempt's
		exempt  func(t *testing.T, e *pgEnv)
	}{
		{"Exempt RPC", 2, func(t *testing.T, e *pgEnv) {
			if rows, c := e.exempt(t, hashA); c != codes.OK || rows != 1 {
				t.Fatalf("exempt: rows %d, %v", rows, c)
			}
		}},
		{"by hand", 1, func(t *testing.T, e *pgEnv) {
			e.exec(t, `INSERT INTO abuse (infohash, exempt) VALUES (?, true)`, hashA)
			e.sync(t)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newPGEnv(t, "72h")
			if _, err := e.pub.Push(context.Background(), &pb.PushRequest{Infohash: hashA}); err != nil {
				t.Fatal(err)
			}
			tc.exempt(t, e)
			before := e.count(t, `SELECT count(*) FROM abuse`)
			e.sink.waitFor(t, tc.letters)
			e.sink.reset()
			_, err := e.g.Lift(context.Background(), &pb.LiftRequest{Infohash: hashA, Reason: "licensed"})
			if status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "exempt") {
				t.Fatalf("lift of an exempt hash: %v, want FailedPrecondition saying it is exempt", err)
			}
			if n := e.count(t, `SELECT count(*) FROM abuse`); n != before {
				t.Fatalf("%d rows, want %d: nothing removed", n, before)
			}
			if n := e.count(t, `SELECT count(*) FROM ban_event WHERE action = ?`, evLift); n != 0 {
				t.Fatalf("%d lift events", n)
			}
			if mail := e.sink.waitFor(t, 0); len(mail) != 0 {
				t.Fatalf("%d letters for a refused lift", len(mail))
			}
		})
	}
}
