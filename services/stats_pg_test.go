package services

import (
	"fmt"
	"strings"
	"testing"
	"time"

	m "github.com/webtor-io/abuse-store/models"
	pb "github.com/webtor-io/abuse-store/proto"
)

// ban_stats_daily over hand-placed journal entries (migration 9); same env and
// skip as push_pg_test.go.

type statRow struct {
	Day        string
	Action     string
	Kind       int
	KindName   string
	RiskClass  string
	Actor      string
	Port       string
	Backfilled bool
	Targets    int64
	Notices    int64
}

func day(d int) time.Time { return time.Date(2026, 1, d, 12, 0, 0, 0, time.UTC) }

func (e *pgEnv) stats(t *testing.T, where string) []statRow {
	t.Helper()
	var rows []statRow
	_, err := e.s.p.Get().Query(&rows, `SELECT day::text AS day, action, kind, kind_name, risk_class, actor, port,
		backfilled, targets, notices FROM ban_stats_daily WHERE `+where+` ORDER BY day, action, kind`)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func (e *pgEnv) journalAt(t *testing.T, evs ...*m.BanEvent) {
	t.Helper()
	if err := insertEvents(e.s.p.Get(), evs); err != nil {
		t.Fatal(err)
	}
}

func banEv(at time.Time, action, hash string, kind pb.Kind) *m.BanEvent {
	return &m.BanEvent{At: at, Action: action, Infohash: hash, Kind: int(kind)}
}

// A hash banned on the 1st and 3rd and repeated on the 2nd counts once, on the 1st.
func TestPGStatsCountEachTargetOncePerKind(t *testing.T) {
	e := newPGEnv(t, "72h")
	e.journalAt(t,
		banEv(day(1), evBan, hashA, pb.Kind_KIND_CSAM),
		banEv(day(2), evRepeat, hashA, pb.Kind_KIND_CSAM),
		banEv(day(3), evBan, hashA, pb.Kind_KIND_CSAM))
	rows := e.stats(t, `action = 'ban' AND kind = 1`)
	if len(rows) != 1 || rows[0].Day != "2026-01-01" || rows[0].Targets != 1 || rows[0].KindName != "CSAM" {
		t.Fatalf("ban rows %+v, want one: 2026-01-01, 1 target, CSAM", rows)
	}
	if rows := e.stats(t, `action = 'repeat'`); len(rows) != 1 || rows[0].Day != "2026-01-02" || rows[0].Targets != 1 {
		t.Fatalf("repeat rows %+v", rows)
	}
}

// Escalation counts in both kinds, and once as a first ban of any kind.
func TestPGStatsEscalationCountsInBothKinds(t *testing.T) {
	e := newPGEnv(t, "72h")
	e.journalAt(t,
		banEv(day(1), evBan, hashA, pb.Kind_KIND_COPYRIGHT),
		banEv(day(5), evBan, hashA, pb.Kind_KIND_CSAM))
	rows := e.stats(t, `action = 'ban'`)
	if len(rows) != 2 ||
		rows[0].Day != "2026-01-01" || rows[0].KindName != "COPYRIGHT" || rows[0].Targets != 1 ||
		rows[1].Day != "2026-01-05" || rows[1].KindName != "CSAM" || rows[1].Targets != 1 {
		t.Fatalf("ban rows %+v", rows)
	}
	rows = e.stats(t, `action = 'first_ban'`)
	if len(rows) != 1 || rows[0].Day != "2026-01-01" || rows[0].KindName != "COPYRIGHT" || rows[0].Targets != 1 {
		t.Fatalf("first_ban rows %+v, want one: 2026-01-01, COPYRIGHT", rows)
	}
}

// A fingerprint-only ban is a target of its own.
func TestPGStatsFingerprintTargetsSeparate(t *testing.T) {
	e := newPGEnv(t, "72h")
	fpEv := banEv(day(1), evBan, "", pb.Kind_KIND_CSAM)
	fpEv.Fingerprint = digest(0x61)
	e.journalAt(t, fpEv, banEv(day(1), evBan, hashA, pb.Kind_KIND_CSAM))
	rows := e.stats(t, `action = 'first_ban'`)
	if len(rows) != 1 || rows[0].Targets != 2 {
		t.Fatalf("first_ban rows %+v, want 2 targets", rows)
	}
}

// Backfilled entries are a row of their own.
func TestPGStatsBackfilledApart(t *testing.T) {
	e := newPGEnv(t, "72h")
	old := banEv(day(1), evBan, hashA, pb.Kind_KIND_CSAM)
	old.Backfilled = true
	e.journalAt(t, old, banEv(day(1), evBan, hashB, pb.Kind_KIND_CSAM))
	rows := e.stats(t, `action = 'ban'`)
	if len(rows) != 2 || rows[0].Backfilled == rows[1].Backfilled || rows[0].Targets != 1 || rows[1].Targets != 1 {
		t.Fatalf("ban rows %+v, want one backfilled and one live", rows)
	}
	// A live re-ban after a backfilled first ban is not a new ban.
	e.journalAt(t, banEv(day(3), evBan, hashA, pb.Kind_KIND_CSAM))
	if rows := e.stats(t, `action = 'ban' AND day = '2026-01-03'`); len(rows) != 0 {
		t.Fatalf("re-ban of a backfilled hash counted: %+v", rows)
	}
}

// Reports carry no target: targets is the hashes reported, notices the reports.
func TestPGStatsReport(t *testing.T) {
	e := newPGEnv(t, "72h")
	r1, r2 := banEv(day(1), evReport, "", 0), banEv(day(1), evReport, "", 0)
	r1.Hashes, r2.Hashes = 2, 3
	e.journalAt(t, r1, r2)
	rows := e.stats(t, `action = 'report'`)
	if len(rows) != 1 || rows[0].Targets != 5 || rows[0].Notices != 2 || rows[0].KindName != "UNSPECIFIED" {
		t.Fatalf("report rows %+v, want 5 targets, 2 notices", rows)
	}
}

// Every kind has its name in the view (CSAM_REPORT since migration 10), not
// UNKNOWN.
func TestPGStatsNameEveryKind(t *testing.T) {
	e := newPGEnv(t, "72h")
	for k := range pb.Kind_name {
		e.journalAt(t, banEv(day(1), evBan, fmt.Sprintf("%040x", k), pb.Kind(k)))
	}
	rows := e.stats(t, `action = 'ban'`)
	if len(rows) != len(pb.Kind_name) {
		t.Fatalf("%d ban rows, want one per kind", len(rows))
	}
	for _, r := range rows {
		if want := strings.TrimPrefix(pb.Kind_name[int32(r.Kind)], "KIND_"); r.KindName != want {
			t.Errorf("kind %d named %q, want %q", r.Kind, r.KindName, want)
		}
	}
}
