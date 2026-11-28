package services

import (
	"testing"
	"time"

	uuid "github.com/satori/go.uuid"
	m "github.com/webtor-io/abuse-store/models"
)

// oldAbuse is models.Abuse as the previous image has it: none of the kind
// columns. The old binary keeps inserting and selecting through it while the
// new schema is in place during a rollout.
type oldAbuse struct {
	tableName    struct{}  `pg:"public.abuse,alias:a"`
	ID           uuid.UUID `pg:"abuse_id,type:uuid,pk,default:uuid_generate_v4()"`
	NoticeID     string    `pg:"notice_id"`
	Work         string    `pg:"work"`
	Filename     string    `pg:"filename"`
	Infohash     string    `pg:"infohash"`
	Description  string    `pg:"description"`
	Email        string    `pg:"email"`
	Subject      string    `pg:"subject"`
	Cause        int       `pg:"cause,use_zero"`
	Source       int       `pg:"source,use_zero"`
	StartedAt    time.Time `pg:"started_at"`
	Fingerprint  []byte    `pg:"fingerprint"`
	Exempt       bool      `pg:"exempt,use_zero"`
	PurgeAfter   time.Time `pg:"purge_after"`
	ReporterName string    `pg:"reporter_name"`
	GoodFaith    bool      `pg:"good_faith,use_zero"`
	Authorized   bool      `pg:"authorized,use_zero"`
	CreatedAt    time.Time `pg:",default:now()"`
}

func TestPGOldModelOnNewSchema(t *testing.T) {
	e := newPGEnv(t, "0s")
	db := e.s.p.Get()
	hash := "0123456789abcdef0123456789abcdef01234567"
	if _, err := db.Model(&oldAbuse{NoticeID: "n1", Infohash: hash, Cause: 0}).Insert(); err != nil {
		t.Fatal(err)
	}
	var old []oldAbuse
	if err := db.Model(&old).Select(); err != nil || len(old) != 1 {
		t.Fatalf("old select: %v, %d rows", err, len(old))
	}
	var rows []m.Abuse
	if err := db.Model(&rows).Select(); err != nil || len(rows) != 1 {
		t.Fatalf("new select: %v, %d rows", err, len(rows))
	}
	if r := rows[0]; r.Kind != 0 || r.Port != "" || r.KindBackfilled || r.RiskClass != "" || r.Actor != "" {
		t.Fatalf("defaults wrong: %+v", r)
	}
}

func TestPGBanEventInsert(t *testing.T) {
	e := newPGEnv(t, "0s")
	db := e.s.p.Get()
	fp := make([]byte, 32)
	hash := "0123456789abcdef0123456789abcdef01234567"
	if err := insertEvents(db, nil); err != nil {
		t.Fatal(err)
	}
	if err := insertEvents(db, []*m.BanEvent{
		{Action: evBan, Infohash: hash, Kind: 3, Port: "public"},
		{Action: evBan, Fingerprint: fp},
	}); err != nil {
		t.Fatal(err)
	}
	var got []m.BanEvent
	if err := db.Model(&got).Order("event_id").Select(); err != nil || len(got) != 2 {
		t.Fatalf("select: %v, %d rows", err, len(got))
	}
	for _, g := range got {
		if g.At.IsZero() {
			t.Fatal("at not filled")
		}
	}
	if got[0].Infohash != hash || got[1].Infohash != "" || len(got[1].Fingerprint) != 32 {
		t.Fatalf("unexpected rows: %+v", got)
	}
}
