package models

import (
	"time"

	uuid "github.com/satori/go.uuid"
)

type Abuse struct {
	tableName   struct{}  `pg:"public.abuse,alias:a"`
	ID          uuid.UUID `pg:"abuse_id,type:uuid,pk,default:uuid_generate_v4()"`
	NoticeID    string    `pg:"notice_id"`
	Work        string    `pg:"work"`
	Filename    string    `pg:"filename"`
	Infohash    string    `pg:"infohash"`
	Description string    `pg:"description"`
	Email       string    `pg:"email"`
	Subject     string    `pg:"subject"`
	// use_zero on both: go-pg omits zero-valued fields from an INSERT, and
	// the zero values here are the common ones — ILLEGAL_CONTENT is cause 0
	// and MAIL is source 0. Without the tag they land as NULL, which is how
	// 942 of 1092 rows ended up with no cause at all: every audit query
	// filtering `cause = 0` silently missed them.
	Cause     int       `pg:"cause,use_zero"`
	Source    int       `pg:"source,use_zero"`
	StartedAt time.Time `pg:"started_at"`
	// Fingerprint is the raw SHA-256 identifying the blocked payload, or nil
	// when the report is not about one (DMCA notices, questions) or predates
	// the column.
	Fingerprint []byte `pg:"fingerprint"`
	// Exempt marks a reviewed infohash that must not block: the row and
	// every other row for the same infohash stay out of the stoplist, and a
	// repeat report is mailed but not stored (migrations/4_abuse_exempt).
	// An immediate ban on the admin port (purge_now) clears it.
	Exempt bool `pg:"exempt,use_zero"`
	// PurgeAfter is when Sync may fan the ban out as resource.banned. Zero
	// (NULL) means due: rows from before the column (migrations/6).
	PurgeAfter time.Time `pg:"purge_after"`
	// The reporter's name and the two statements of a takedown notice, for
	// audit (migrations/7). Empty and false on rows from before them.
	ReporterName string `pg:"reporter_name"`
	GoodFaith    bool   `pg:"good_faith,use_zero"`
	Authorized   bool   `pg:"authorized,use_zero"`
	// What kind of ban this is (the proto Kind number), the risk class for
	// KIND_RISK_CLASS, who asked and through which port ("", "public",
	// "admin") (migrations/8). Empty on rows from before them; KindBackfilled
	// marks a kind set after the fact.
	Kind           int       `pg:"kind,use_zero"`
	RiskClass      string    `pg:"risk_class,use_zero"`
	Actor          string    `pg:"actor,use_zero"`
	Port           string    `pg:"port,use_zero"`
	KindBackfilled bool      `pg:"kind_backfilled,use_zero"`
	CreatedAt      time.Time `pg:",default:now()"`
	// KindInferred: the public port inferred Kind, the caller sent none. Not
	// a column; it travels in a held notice's JSON to Confirm. Such a report
	// is a repeat of a row from before kinds of the same cause, as the
	// caller's reports always were.
	KindInferred bool `pg:"-"`
}
