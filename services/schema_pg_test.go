package services

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/go-pg/pg/v10"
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

// Migration 8 gives up within 5 s on a lock it cannot get, rather than queue
// with everything on abuse behind it, and its lock_timeout ends with it. Run
// as the migrator runs it, one Exec of the whole file, on a scratch abuse in
// a schema of its own while another session holds a lock on it; then again
// with the lock gone.
func TestPGMigration8GivesUpOnALockedTable(t *testing.T) {
	e := newPGEnv(t, "0s")
	db := e.s.p.Get()
	up, err := os.ReadFile("migrations/8_ban_kinds.up.sql") // newPGEnv chdirs to the repo
	if err != nil {
		t.Fatal(err)
	}
	cn := db.Conn()
	t.Cleanup(func() {
		_, _ = cn.Exec(`RESET search_path`)
		_ = cn.Close()
		_, _ = db.Exec(`DROP SCHEMA IF EXISTS mig8_test CASCADE`)
	})
	if _, err := cn.Exec(`DROP SCHEMA IF EXISTS mig8_test CASCADE; CREATE SCHEMA mig8_test;
		CREATE TABLE mig8_test.abuse (abuse_id serial PRIMARY KEY); SET search_path = mig8_test`); err != nil {
		t.Fatal(err)
	}
	lockTimeout := func() string {
		t.Helper()
		var v string
		if _, err := cn.QueryOne(pg.Scan(&v), `SHOW lock_timeout`); err != nil {
			t.Fatal(err)
		}
		return v
	}
	def := lockTimeout()

	holder, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := holder.Exec(`LOCK TABLE mig8_test.abuse IN ACCESS SHARE MODE`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	start := time.Now()
	_, err = cn.ExecContext(ctx, string(up))
	took := time.Since(start)
	_ = holder.Rollback()
	var pgErr pg.Error
	if !errors.As(err, &pgErr) || pgErr.Field('C') != "55P03" || took > 10*time.Second {
		t.Fatalf("behind a lock: %v after %v, want a lock timeout (55P03) within ~5s", err, took)
	}
	if got := lockTimeout(); got != def {
		t.Fatalf("lock_timeout after the failed migration %q, want %q", got, def)
	}
	if _, err := cn.Exec(string(up)); err != nil {
		t.Fatalf("with the lock gone: %v", err)
	}
	if got := lockTimeout(); got != def {
		t.Fatalf("lock_timeout after the migration %q, want %q", got, def)
	}
}
