package services

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	m "github.com/webtor-io/abuse-store/models"
	pb "github.com/webtor-io/abuse-store/proto"
)

// What Sync journals: hand edits of the stoplist, expired form notices and
// resource.banned publishes. Against Postgres and NATS like push_pg_test.go;
// same env, same skip.

const hashD = "d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4"

// events is the journal's entries of action, in the order written.
func (e *pgEnv) events(t *testing.T, action string) []m.BanEvent {
	t.Helper()
	return slices.DeleteFunc(e.journal(t), func(ev m.BanEvent) bool { return ev.Action != action })
}

// A ban deleted by hand, by infohash and by fingerprint only, or exempted by
// hand on one of its rows (which shadows the others), is journaled once as
// vanished, by the outside, with the kind it had.
func TestPGSyncJournalsHandDelete(t *testing.T) {
	e := newPGEnv(t, "72h")
	fp := digest(0x61)
	e.push(t, &pb.PushRequest{Infohash: hashA, Kind: pb.Kind_KIND_COPYRIGHT})
	e.push(t, &pb.PushRequest{Infohash: hashA, Kind: pb.Kind_KIND_MALWARE})
	e.push(t, &pb.PushRequest{Fingerprint: fp, Kind: pb.Kind_KIND_CSAM})
	e.push(t, &pb.PushRequest{Infohash: hashB, Kind: pb.Kind_KIND_COPYRIGHT})
	e.push(t, &pb.PushRequest{Infohash: hashB, Kind: pb.Kind_KIND_INTIMATE_IMAGE})
	e.sync(t)
	e.exec(t, `DELETE FROM abuse WHERE infohash IS DISTINCT FROM ?`, hashB)
	e.exec(t, `UPDATE abuse SET exempt = true WHERE infohash = ? AND kind = ?`, hashB, int(pb.Kind_KIND_COPYRIGHT))
	e.sync(t)
	e.sync(t)
	evs := e.events(t, evVanished)
	if len(evs) != 3 {
		t.Fatalf("%d vanished events, want 3: %+v", len(evs), evs)
	}
	slices.SortFunc(evs, func(a, b m.BanEvent) int { return strings.Compare(b.Infohash, a.Infohash) })
	if ev := evs[0]; ev.Infohash != hashB || ev.Kind != int(pb.Kind_KIND_INTIMATE_IMAGE) || ev.Actor != actorOutside {
		t.Fatalf("vanished exempted %+v, want %s, INTIMATE_IMAGE, by %s", ev, hashB, actorOutside)
	}
	if ev := evs[1]; ev.Infohash != hashA || ev.Fingerprint != nil || ev.Kind != int(pb.Kind_KIND_MALWARE) || ev.Actor != actorOutside {
		t.Fatalf("vanished infohash %+v, want %s, MALWARE, by %s", ev, hashA, actorOutside)
	}
	if ev := evs[2]; ev.Infohash != "" || !slices.Equal(ev.Fingerprint, fp) || ev.Kind != int(pb.Kind_KIND_CSAM) || ev.Actor != actorOutside {
		t.Fatalf("vanished fingerprint %+v, want CSAM by %s", ev, actorOutside)
	}
}

// A ban inserted by hand is journaled once as inserted (an infohash typed to
// look like a fingerprint key stays an infohash); one that came through the
// service between the two passes (a Push, an override of a hand exemption, a
// Confirm) is not.
func TestPGSyncJournalsHandInsert(t *testing.T) {
	e := newPGEnv(t, "72h")
	fp := digest(0x62)
	e.exec(t, `INSERT INTO abuse (infohash, exempt) VALUES (?, true)`, hashC)
	tok := e.held(t, takedown(hashD))
	e.sync(t)
	e.exec(t, `INSERT INTO abuse (infohash, kind) VALUES (?, ?)`, hashA, int(pb.Kind_KIND_CSAM))
	e.exec(t, `INSERT INTO abuse (infohash, fingerprint) VALUES (NULL, ?)`, fp)
	e.exec(t, `INSERT INTO abuse (infohash) VALUES ('fp:0102')`)
	e.push(t, &pb.PushRequest{Infohash: hashB})
	e.push(t, &pb.PushRequest{Infohash: hashC, PurgeNow: true})
	if c := confirm(t, e.form, tok); c.GetStatus() != pb.ConfirmReply_CONFIRMED {
		t.Fatalf("confirm: %v", c.GetStatus())
	}
	e.sync(t)
	e.sync(t)
	evs := e.events(t, evInserted)
	if len(evs) != 3 {
		t.Fatalf("%d inserted events, want 3: %+v", len(evs), evs)
	}
	slices.SortFunc(evs, func(a, b m.BanEvent) int { return len(b.Infohash) - len(a.Infohash) })
	if ev := evs[0]; ev.Infohash != hashA || ev.Kind != int(pb.Kind_KIND_CSAM) || ev.Actor != actorOutside {
		t.Fatalf("inserted infohash %+v, want %s, CSAM, by %s", ev, hashA, actorOutside)
	}
	if ev := evs[1]; ev.Infohash != "fp:0102" || ev.Fingerprint != nil {
		t.Fatalf("inserted %+v, want the typed infohash fp:0102", ev)
	}
	if ev := evs[2]; ev.Infohash != "" || !slices.Equal(ev.Fingerprint, fp) || ev.Actor != actorOutside {
		t.Fatalf("inserted fingerprint %+v, want by %s", ev, actorOutside)
	}
}

// A ban removed through the service (Lift by infohash or fingerprint,
// Exempt) between two passes is not journaled as vanished.
func TestPGSyncDoesNotJournalLiftAsVanished(t *testing.T) {
	fp := digest(0x63)
	for _, tc := range []struct {
		name   string
		push   *pb.PushRequest
		remove func(t *testing.T, e *pgEnv)
	}{
		{"lift by infohash", &pb.PushRequest{Infohash: hashA, Kind: pb.Kind_KIND_CSAM}, func(t *testing.T, e *pgEnv) {
			e.lift(t, &pb.LiftRequest{Infohash: hashA, Reason: "false match"})
		}},
		{"lift by fingerprint", &pb.PushRequest{Fingerprint: fp, Kind: pb.Kind_KIND_CSAM}, func(t *testing.T, e *pgEnv) {
			e.lift(t, &pb.LiftRequest{Fingerprint: fp, Reason: "false match"})
		}},
		{"exempt", &pb.PushRequest{Infohash: hashA}, func(t *testing.T, e *pgEnv) {
			if rows, _ := e.exempt(t, hashA); rows != 1 {
				t.Fatalf("exempted %d rows, want 1", rows)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newPGEnv(t, "72h")
			e.push(t, tc.push)
			e.sync(t)
			tc.remove(t, e)
			if n := e.count(t, `SELECT count(*) FROM abuse WHERE NOT exempt`); n != 0 {
				t.Fatalf("%d rows still block", n)
			}
			e.sync(t)
			if evs := e.events(t, evVanished); len(evs) != 0 {
				t.Fatalf("vanished journaled for a removal through the service: %+v", evs)
			}
		})
	}
}

// A lift whose event was written before a Sync read the table, but which
// committed after it (as Lift does: no mu, the event just before the commit),
// is not journaled as vanished at the next pass.
func TestPGSyncDoesNotJournalALiftCommittedAfterItsRead(t *testing.T) {
	e := newPGEnv(t, "72h")
	e.push(t, &pb.PushRequest{Infohash: hashA})
	e.sync(t)
	tx, err := e.s.p.Get().Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Close() }()
	if _, err := tx.Exec(`DELETE FROM abuse WHERE infohash = ?`, hashA); err != nil {
		t.Fatal(err)
	}
	if err := insertEvents(tx, []*m.BanEvent{{Action: evLift, Infohash: hashA, Reason: "false match"}}); err != nil {
		t.Fatal(err)
	}
	e.sync(t)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	e.sync(t)
	if evs := e.events(t, evVanished); len(evs) != 0 {
		t.Fatalf("vanished journaled for a lift: %+v", evs)
	}
}

// The first pass after a start only takes the baseline: the rows already
// there are not inserted, and a pass with no change journals nothing.
func TestPGFirstSyncJournalsNothing(t *testing.T) {
	e := newPGEnv(t, "72h")
	fp := digest(0x64)
	e.exec(t, `INSERT INTO abuse (infohash) VALUES (?)`, hashA)
	e.exec(t, `INSERT INTO abuse (infohash, fingerprint) VALUES (NULL, ?), ('', ?)`, fp, fp)
	e.sync(t)
	e.sync(t)
	if n := e.count(t, `SELECT count(*) FROM ban_event WHERE action IN (?, ?)`, evVanished, evInserted); n != 0 {
		t.Fatalf("%d vanished or inserted events, want 0", n)
	}
}

// A held notice that expired unconfirmed is journaled once as expired, with
// its notice id, kind and port; one confirmed before it expired is not. One
// held before kinds gets the kind Confirm would give it, and a fingerprint
// the journal cannot take does not hold up the drop.
func TestPGSyncJournalsExpiredUnconfirmed(t *testing.T) {
	e := newPGEnv(t, "72h")
	e.held(t, takedown(hashA))
	tok := e.held(t, takedown(hashB))
	if c := confirm(t, e.form, tok); c.GetStatus() != pb.ConfirmReply_CONFIRMED {
		t.Fatalf("confirm: %v", c.GetStatus())
	}
	old, err := json.Marshal(map[string]any{
		"Abuse": map[string]any{"NoticeID": "old", "Infohash": hashC, "Fingerprint": []byte{1, 2, 3},
			"Cause": int(pb.PushRequest_INTIMATE_IMAGE), "Source": int(pb.PushRequest_FORM)},
		"Hashes": []string{hashC},
	})
	if err != nil {
		t.Fatal(err)
	}
	e.exec(t, `INSERT INTO unconfirmed_notice (token_hash, email, notice, expires_at) VALUES ('\x01', ?, ?::jsonb, now())`,
		reporter, string(old))
	e.exec(t, `UPDATE unconfirmed_notice SET expires_at = now() - interval '1 second'`)
	e.sync(t)
	e.sync(t)
	if n := e.count(t, `SELECT count(*) FROM unconfirmed_notice`); n != 0 {
		t.Fatalf("%d notices left, want the expired ones dropped", n)
	}
	evs := e.events(t, evExpired)
	if len(evs) != 2 {
		t.Fatalf("%d expired events, want 2: %+v", len(evs), evs)
	}
	slices.SortFunc(evs, func(a, b m.BanEvent) int { return strings.Compare(a.Infohash, b.Infohash) })
	held := e.events(t, evHeld)[0]
	if ev := evs[0]; ev.Infohash != hashA || ev.NoticeID != held.NoticeID || ev.Kind != int(pb.Kind_KIND_COPYRIGHT) ||
		ev.Port != portPublic || ev.Hashes != 1 {
		t.Fatalf("expired %+v, want the notice held for %s", ev, hashA)
	}
	if ev := evs[1]; ev.Infohash != hashC || ev.NoticeID != "old" || ev.Kind != int(pb.Kind_KIND_INTIMATE_IMAGE) ||
		ev.Port != portPublic || ev.Fingerprint != nil {
		t.Fatalf("expired %+v, want the old notice as INTIMATE_IMAGE on public, no fingerprint", ev)
	}
}

// Every resource.banned that goes out is journaled: at Push (an immediate
// purge) and by Sync's fan-out; nothing is published, nor journaled, twice.
func TestPGPurgePublishedEvent(t *testing.T) {
	e := newPGEnv(t, "0")
	if _, err := e.pub.Push(context.Background(), &pb.PushRequest{Infohash: hashA}); err != nil {
		t.Fatal(err)
	}
	e.sync(t)
	e.exec(t, `INSERT INTO abuse (infohash) VALUES (?)`, hashB)
	e.sync(t)
	e.sync(t)
	if got := e.banned(); !slices.Equal(got, []string{hashA, hashB}) {
		t.Fatalf("published %v, want %s then %s", got, hashA, hashB)
	}
	var got []string
	for _, ev := range e.events(t, evPurgePublished) {
		if ev.Kind != int(pb.Kind_KIND_UNSPECIFIED) {
			t.Fatalf("purge_published %+v carries a kind", ev)
		}
		got = append(got, ev.Infohash)
	}
	if !slices.Equal(got, []string{hashA, hashB}) {
		t.Fatalf("purge_published for %v, want %s then %s", got, hashA, hashB)
	}
}

// Every journal write of Sync failing (the journal refuses inserts here):
// Sync still succeeds, the stoplist is loaded and fanned out, and the next
// pass with the journal back journals what it missed.
func TestPGSyncSurvivesJournalFailure(t *testing.T) {
	e := newPGEnv(t, "72h")
	e.held(t, takedown(hashB))
	e.sync(t)
	e.exec(t, `UPDATE unconfirmed_notice SET expires_at = now() - interval '1 second'`)
	e.exec(t, `INSERT INTO abuse (infohash) VALUES (?)`, hashA)
	e.refuse(t, "BEFORE INSERT ON ban_event FOR EACH ROW")
	if err := e.s.Sync(); err != nil {
		t.Fatalf("Sync with the journal refusing: %v", err)
	}
	if !blocked(t, e.s, hashA, nil) {
		t.Fatal("stoplist not loaded")
	}
	if got := e.banned(); !slices.Equal(got, []string{hashA}) {
		t.Fatalf("published %v, want %s", got, hashA)
	}
	if n := e.count(t, `SELECT count(*) FROM unconfirmed_notice`); n != 1 {
		t.Fatalf("%d notices, want the expired one kept until its expiry is journaled", n)
	}
	e.exec(t, `DROP TRIGGER refuse ON ban_event`)
	e.sync(t)
	if n := len(e.events(t, evInserted)); n != 1 {
		t.Fatalf("%d inserted events after the journal came back, want 1", n)
	}
	if n := len(e.events(t, evExpired)); n != 1 {
		t.Fatalf("%d expired events after the journal came back, want 1", n)
	}
}

// A Sync that read the table before Lift committed fans the lifted hash out
// and records it again (simulated here: the stale fan-out runs under mu while
// Lift waits for it). Lift's reload deletes the record once more, and its
// reply says the purge went out.
func TestPGLiftForgetsAPublishOfAStaleSync(t *testing.T) {
	e := newPGEnv(t, "72h")
	e.push(t, &pb.PushRequest{Infohash: hashA})
	e.sync(t)
	e.s.mu.Lock()
	locked := true
	defer func() {
		if locked {
			e.s.mu.Unlock()
		}
	}()
	lifted := make(chan *pb.LiftReply, 1)
	go func() {
		r, _ := e.lift(t, &pb.LiftRequest{Infohash: hashA, Reason: "false match"})
		lifted <- r
	}()
	for e.count(t, `SELECT count(*) FROM ban_event WHERE action = ?`, evLift) == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	stale := map[string]struct{}{hashA: {}}
	if published, _, err := e.s.fanOut(stale, stale); err != nil || published != 1 {
		t.Fatalf("stale fan-out: %d published, %v", published, err)
	}
	e.s.mu.Unlock()
	locked = false
	if r := <-lifted; !r.GetPurged() {
		t.Fatalf("lift %v, want purged: the stale Sync published it", r)
	}
	if n := e.count(t, `SELECT count(*) FROM banned_published`); n != 0 {
		t.Fatalf("%d banned_published records, want the lifted hash's gone", n)
	}
}
