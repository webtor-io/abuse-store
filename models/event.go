package models

import "time"

// BanEvent is one row of the append-only decision journal (migrations/8).
type BanEvent struct {
	tableName   struct{}  `pg:"public.ban_event"`
	ID          int64     `pg:"event_id,pk"`
	At          time.Time `pg:"at,default:clock_timestamp()"`
	Action      string    `pg:"action"`
	Infohash    string    `pg:"infohash,use_zero"`
	Fingerprint []byte    `pg:"fingerprint"`
	NoticeID    string    `pg:"notice_id,use_zero"`
	Kind        int       `pg:"kind,use_zero"`
	RiskClass   string    `pg:"risk_class,use_zero"`
	Actor       string    `pg:"actor,use_zero"`
	Port        string    `pg:"port,use_zero"`
	Reason      string    `pg:"reason,use_zero"`
	Cause       *int      `pg:"cause"`
	Source      *int      `pg:"source"`
	Hashes      int       `pg:"hashes,use_zero"`
	Backfilled  bool      `pg:"backfilled,use_zero"`
}
