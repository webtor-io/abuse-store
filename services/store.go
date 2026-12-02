package services

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dgraph-io/badger/v3"
	"github.com/go-pg/pg/v10"
	"github.com/go-pg/pg/v10/orm"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"github.com/urfave/cli"
	m "github.com/webtor-io/abuse-store/models"
	pb "github.com/webtor-io/abuse-store/proto"
	cs "github.com/webtor-io/common-services"
)

const (
	storeSyncIntervalFlag = "sync-interval"
	purgeDelayFlag        = "purge-delay"
)

var (
	ErrNotFound = errors.New("store: abuse not found")
	// ErrPurgeDue is Exempt refusing an infohash outside its review window.
	ErrPurgeDue = errors.New("store: purge due, not in the review window")
	// ErrNotExemptable is Exempt refusing an infohash with a CSAM or
	// risk-class ban: those are lifted, never exempted.
	ErrNotExemptable = errors.New("store: a CSAM or risk-class ban cannot be exempted")
	// ErrLiftRaced is Lift finding a ban of its target that landed while it
	// ran: nothing is lifted, so the caller sees the new ban before deciding.
	ErrLiftRaced = errors.New("store: a ban of the target landed while lifting it")
	// ErrLiftExempt is Lift refusing an exempt infohash: it blocks nothing,
	// and removing its rows would erase the owner's decision to keep it.
	ErrLiftExempt = errors.New("store: the infohash is exempt and blocks nothing")
	// ErrTooManyNotices is AddUnconfirmed over one of its limits.
	ErrTooManyNotices = errors.New("store: too many unconfirmed notices")
	// ErrNoticeConfirmed and ErrNoticeExpired are Confirm on a token that
	// already confirmed its notice, or that was not used in time.
	ErrNoticeConfirmed = errors.New("store: notice already confirmed")
	ErrNoticeExpired   = errors.New("store: notice expired")
)

// Unconfirmed form notices: how long a confirmation link lives, and how many
// may be asked for in a day, per address and in all. They bound the mail the
// public form can make this service send to a stranger's address.
const (
	confirmTTL        = 72 * time.Hour
	confirmPerAddress = 3
	confirmPerDay     = 200
)

// fingerprintSize is the length of a SHA-256 digest. Values of any other
// length are refused rather than stored, so a malformed one cannot sit in the
// index matching nothing.
const fingerprintSize = 32

func RegisterStoreFlags(f []cli.Flag) []cli.Flag {
	return append(f,
		cli.IntFlag{
			Name:   storeSyncIntervalFlag + ", si",
			Usage:  "sync interval in minutes",
			Value:  10,
			EnvVar: "STORE_SYNC_INTERVAL",
		},
		cli.DurationFlag{
			Name:   purgeDelayFlag,
			Usage:  "how long a ban blocks before its data is purged (resource.banned), so a report can be set exempt or deleted first; 0 purges at Push",
			Value:  72 * time.Hour,
			EnvVar: "PURGE_DELAY",
		},
	)
}

type Store struct {
	// mu serializes Push with Sync. Sync prunes every cached key its walk did
	// not see, so a row inserted after the walk read the table but before the
	// prune would otherwise be dropped from the cache — a fresh ban lifted for
	// a whole sync interval.
	mu sync.Mutex
	b  *badger.DB
	p  *cs.PG
	n  *cs.NATS
	si time.Duration
	// pd is the purge delay; <= 0 publishes resource.banned at Push.
	pd time.Duration
	// prev is what blocked at the last journaled Sync (target -> effective
	// kind; nil before the first), read at prevAt by the database's clock.
	prev   map[string]int
	prevAt time.Time
	// csamMu queues this replica's public CSAM reports for the cap's
	// advisory lock (lockCSAMReports) without a connection each.
	csamMu sync.Mutex
}

// NewStore takes NATS for the resource.banned fan-out; nil disables it.
func NewStore(c *cli.Context, b *badger.DB, p *cs.PG, n *cs.NATS) *Store {
	return &Store{
		b:  b,
		p:  p,
		n:  n,
		si: time.Duration(c.Int(storeSyncIntervalFlag)) * time.Minute,
		pd: c.Duration(purgeDelayFlag),
	}
}

// Sync loads the whole abuse table into the local cache, then prunes cached
// keys whose rows are gone or exempt, so deleting a row or marking it exempt
// lifts the ban at the next sync rather than at the next pod restart. A read
// that errors returns before the prune: a partial read must never look like
// deleted rows. What it adds after that (the journal, the fan-out) is
// housekeeping: a failure is logged and retried next sync, never returned,
// since the startup Sync is fatal and the stoplist is already in place.
func (s *Store) Sync() error {
	db := s.p.Get()
	if db == nil {
		return errors.New("database not initialized")
	}
	s.dropExpired(db)
	s.mu.Lock()
	defer s.mu.Unlock()
	log.Info("DB syncing started")
	// By the journal's clock, before the read: journalSync looks for the
	// events written since.
	var at time.Time
	if _, err := db.QueryOne(pg.Scan(&at), `SELECT clock_timestamp()`); err != nil {
		log.WithError(err).Error("failed to read the database clock, not journaling this sync")
	}
	var rows []*m.Abuse
	if err := db.Model(&rows).Select(); err != nil {
		return err
	}
	keep, synced, failed, exempt := s.load(rows)
	pruned, err := s.prune(keep)
	if err != nil {
		return errors.Wrap(err, "failed to prune cache")
	}
	if !at.IsZero() {
		s.journalSync(blockingKinds(rows), at)
	}
	due := dueInfohashes(rows, time.Now())
	setGauges(rows, due)
	var held int
	if _, err := db.QueryOne(pg.Scan(&held), `SELECT count(*) FROM unconfirmed_notice WHERE confirmed_at IS NULL AND expires_at > now()`); err != nil {
		log.WithError(err).Error("failed to count held notices")
	} else {
		heldNotices.Set(float64(held))
	}
	published, cleared, err := s.fanOut(blockingInfohashes(keep), due)
	if err != nil {
		log.WithError(err).Error("failed to fan out bans")
	}
	l := log.WithField("synced", synced).WithField("exempt", exempt).WithField("pruned", pruned).
		WithField("published", published).WithField("unpublished", cleared)
	if failed > 0 {
		l.WithField("failed", failed).Warn("DB syncing finished with unusable rows")
		return nil
	}
	l.Info("DB syncing finished")
	return nil
}

// dropExpired deletes the notices past their expiry, confirmed or not, and
// journals expired for each one never confirmed, in one transaction: if the
// journal fails they stay for the next sync. A failure is logged.
func (s *Store) dropExpired(db *pg.DB) {
	var dropped []*m.BanEvent
	err := db.RunInTransaction(context.Background(), func(tx *pg.Tx) error {
		var gone []struct {
			Notice      string
			Unconfirmed bool
		}
		if _, err := tx.Query(&gone, `DELETE FROM unconfirmed_notice WHERE expires_at <= now()
			RETURNING notice::text AS notice, confirmed_at IS NULL AS unconfirmed`); err != nil {
			return err
		}
		var evs []*m.BanEvent
		for _, n := range gone {
			if !n.Unconfirmed {
				continue
			}
			// As held journaled it, a notice from before kinds as Confirm
			// would replay it; one that does not parse still counts.
			var p pendingNotice
			if json.Unmarshal([]byte(n.Notice), &p) != nil || p.Abuse == nil {
				evs = append(evs, &m.BanEvent{Action: evExpired})
				continue
			}
			inferKind(p.Abuse)
			ev := noticeEvent(evExpired, p.Abuse, p.Hashes)
			// The journal takes 32 bytes or none, and one old notice must not
			// hold up the drop of every other.
			if len(ev.Fingerprint) != fingerprintSize {
				ev.Fingerprint = nil
			}
			evs = append(evs, ev)
		}
		dropped = evs
		return insertEvents(tx, evs)
	})
	if err != nil {
		log.WithError(err).Error("failed to drop expired unconfirmed notices")
		return
	}
	observe(dropped)
}

// journalLag is how far before the last read journalSync looks for the events
// that explain a change. An RPC writes its event just before its commit, so a
// commit the last read did not see can carry an event from just before it;
// Exempt and Lift commit without mu, and other replicas without this one's.
const journalLag = time.Minute

// journalSync journals what started or stopped blocking since the last pass
// with no event of the service behind it: a hand DELETE or UPDATE (vanished,
// with the kind it had), a hand INSERT (inserted), both by actorOutside. Lift
// and Exempt journal lift and exempt, and every ban through Push (an override,
// a Confirm) journals ban. The first pass after a start only takes the
// baseline. A failure is logged and the baseline kept, so the next pass
// journals the change.
func (s *Store) journalSync(cur map[string]int, now time.Time) {
	if s.prev != nil {
		if err := s.journalChanges(cur); err != nil {
			log.WithError(err).Error("failed to journal hand edits of the stoplist")
			return
		}
	}
	s.prev, s.prevAt = cur, now
}

func (s *Store) journalChanges(cur map[string]int) error {
	var gone, came []string
	for k := range s.prev {
		if _, ok := cur[k]; !ok {
			gone = append(gone, k)
		}
	}
	for k := range cur {
		if _, ok := s.prev[k]; !ok {
			came = append(came, k)
		}
	}
	if len(gone)+len(came) == 0 {
		return nil
	}
	db := s.p.Get()
	if db == nil {
		return errors.New("database not initialized")
	}
	var evs []m.BanEvent
	if err := db.Model(&evs).Column("action", "infohash", "fingerprint").
		Where("action IN (?)", pg.In([]string{evBan, evLift, evExempt})).
		Where("at > ?", s.prevAt.Add(-journalLag)).Select(); err != nil {
		return errors.Wrap(err, "failed to read the journal")
	}
	banned, removed := map[string]bool{}, map[string]bool{}
	for _, ev := range evs {
		k := targetKey(&m.Abuse{Infohash: ev.Infohash, Fingerprint: ev.Fingerprint})
		if ev.Action == evBan {
			banned[k] = true
		} else {
			removed[k] = true
		}
	}
	var out []*m.BanEvent
	for _, k := range gone {
		if !removed[k] {
			out = append(out, outsideEvent(evVanished, k, s.prev[k]))
		}
	}
	for _, k := range came {
		if !banned[k] {
			out = append(out, outsideEvent(evInserted, k, cur[k]))
		}
	}
	if err := insertEvents(db, out); err != nil {
		return err
	}
	observe(out)
	return nil
}

// outsideEvent journals a hand edit of target (a targetKey). An infohash
// typed by hand that only looks like a fingerprint key stays an infohash: the
// journal refuses a fingerprint of another length, and with it the batch.
func outsideEvent(action, target string, kind int) *m.BanEvent {
	ev := &m.BanEvent{Action: action, Kind: kind, Actor: actorOutside, Infohash: target}
	if hx, ok := strings.CutPrefix(target, "fp:"); ok {
		if fp, err := hex.DecodeString(hx); err == nil && len(fp) == fingerprintSize {
			ev.Infohash, ev.Fingerprint = "", fp
		}
	}
	return ev
}

// targetKey names what a row bans: its infohash, or fp:<hex> of the
// fingerprint for a fingerprint-only row (infohash NULL or empty, both "" here).
func targetKey(a *m.Abuse) string {
	if a.Infohash != "" {
		return a.Infohash
	}
	return "fp:" + hex.EncodeToString(a.Fingerprint)
}

// blockingKinds maps every target that blocks to its effective kind, the
// heaviest of its rows that load caches (not exempt, not of an exempt
// infohash). A row with no infohash and no usable fingerprint blocks nothing.
func blockingKinds(rows []*m.Abuse) map[string]int {
	ex := exemptHashes(rows)
	kinds := map[string]int{}
	for _, a := range rows {
		if _, shadowed := ex[a.Infohash]; a.Exempt || shadowed || a.Infohash == "" && len(a.Fingerprint) != fingerprintSize {
			continue
		}
		k := targetKey(a)
		kinds[k] = int(effectiveKind(pb.Kind(kinds[k]), pb.Kind(a.Kind)))
	}
	return kinds
}

// exemptHashes are the infohashes an exempt row shadows.
func exemptHashes(rows []*m.Abuse) map[string]struct{} {
	ex := map[string]struct{}{}
	for _, a := range rows {
		if a.Exempt && a.Infohash != "" {
			ex[a.Infohash] = struct{}{}
		}
	}
	return ex
}

// load caches every row that blocks and returns the keys to keep. A row that
// cannot be cached is logged and skipped rather than aborting the sync: the
// startup Sync is fatal, so one unusable row would otherwise crash-loop the
// pod. The stoplist must degrade by one entry, not wholesale.
//
// An exempt row shadows every row for its infohash, both arms, whatever order
// the rows come in: the owner's review beats any report of the same torrent.
// The fingerprint arm of a row for a DIFFERENT infohash can still match the
// exempt torrent's payload — exemption is per infohash, not per payload.
func (s *Store) load(rows []*m.Abuse) (keep map[string]struct{}, synced, failed, exempt int) {
	ex := exemptHashes(rows)
	keep = map[string]struct{}{}
	for _, a := range rows {
		if a.Exempt {
			continue
		}
		if _, ok := ex[a.Infohash]; ok {
			continue
		}
		// Kept even when caching fails below, so an entry cached earlier for
		// this row survives the prune.
		keep[a.Infohash] = struct{}{}
		if len(a.Fingerprint) == fingerprintSize {
			keep[string(fingerprintKey(a.Fingerprint))] = struct{}{}
		}
		if s.syncRow(a) {
			synced++
		} else {
			failed++
		}
	}
	return keep, synced, failed, len(ex)
}

// dueInfohashes returns the infohashes whose data purge is due: at least one
// row has no purge_after (rows from before the delay) or one that has passed.
// Any row, not every row: the first notice whose window ran out without a
// review is the binding one, and a later row for the same hash — Push does
// not insert one, but a race between replicas or a hand insert can — must not
// postpone a purge that is already due. Exempt rows need no test here: fanOut
// publishes only what also blocks, and an exempt row unblocks its infohash.
func dueInfohashes(rows []*m.Abuse, now time.Time) map[string]struct{} {
	d := map[string]struct{}{}
	for _, a := range rows {
		if !a.PurgeAfter.After(now) {
			d[a.Infohash] = struct{}{}
		}
	}
	return d
}

// blockingInfohashes picks the infohash keys out of a load's keep set: what
// blocks by infohash right now, and so what web-ui and vault must have purged.
func blockingInfohashes(keep map[string]struct{}) map[string]struct{} {
	b := map[string]struct{}{}
	for k := range keep {
		if k != "" && !strings.HasPrefix(k, "fp:") {
			b[k] = struct{}{}
		}
	}
	return b
}

const resourceBannedSubject = "resource.banned"

// PublishBanned fans a ban out as resource.banned and records it, so Sync
// does not publish it again. Best effort: a failure is logged, and since
// nothing is recorded, Sync retries it on its next pass.
func (s *Store) PublishBanned(h string) {
	if !s.publish(h) {
		return
	}
	pg := s.p.Get()
	if pg == nil {
		return
	}
	if _, err := pg.Exec(`INSERT INTO banned_published (infohash) VALUES (?)
		ON CONFLICT (infohash) DO UPDATE SET published_at = now()`, h); err != nil {
		log.WithError(err).WithField("infohash", h).Error("failed to record resource.banned publish")
	}
}

// fanOut publishes resource.banned for every infohash that blocks and is due
// but was never published, and forgets every recorded one that no longer
// blocks, so a ban that comes back — an exemption lifted, a deleted row
// re-added, a row inserted by hand — reaches web-ui and vault like a fresh
// report. One still inside its purge delay is left for a later sync; if it is
// set exempt or deleted meanwhile it stops blocking and is never published.
// Without NATS nothing is published or recorded.
func (s *Store) fanOut(blocking, due map[string]struct{}) (published, cleared int, err error) {
	if s.n == nil {
		return 0, 0, nil
	}
	pg := s.p.Get()
	if pg == nil {
		return 0, 0, errors.New("database not initialized")
	}
	var done []string
	if _, err := pg.Query(&done, `SELECT infohash FROM banned_published`); err != nil {
		return 0, 0, errors.Wrap(err, "failed to list published bans")
	}
	recorded := make(map[string]struct{}, len(done))
	for _, h := range done {
		recorded[h] = struct{}{}
		if _, ok := blocking[h]; ok {
			continue
		}
		if _, err := pg.Exec(`DELETE FROM banned_published WHERE infohash = ?`, h); err != nil {
			return published, cleared, errors.Wrap(err, "failed to forget unblocked ban")
		}
		cleared++
	}
	for h := range blocking {
		if _, ok := recorded[h]; ok {
			continue
		}
		if _, ok := due[h]; !ok {
			continue
		}
		if !s.publish(h) {
			continue
		}
		if _, err := pg.Exec(`INSERT INTO banned_published (infohash) VALUES (?) ON CONFLICT DO NOTHING`, h); err != nil {
			return published, cleared, errors.Wrap(err, "failed to record published ban")
		}
		published++
	}
	return published, cleared, nil
}

// publish sends resource.banned, journals it (purge_published, best effort:
// a failure is logged) and reports whether it went out. PublishBanned and
// fanOut both publish here.
func (s *Store) publish(h string) bool {
	if s.n == nil || h == "" {
		return false
	}
	nc := s.n.Get()
	if nc == nil {
		log.WithField("infohash", h).Error("failed to get nats connection, skipping resource.banned publish")
		return false
	}
	body, err := json.Marshal(struct {
		Infohash string `json:"infohash"`
	}{Infohash: h})
	if err != nil {
		log.WithError(err).WithField("infohash", h).Error("failed to marshal resource.banned payload")
		return false
	}
	if err := nc.Publish(resourceBannedSubject, body); err != nil {
		log.WithError(err).WithField("infohash", h).Error("failed to publish resource.banned")
		return false
	}
	log.WithField("infohash", h).Info("published resource.banned")
	if db := s.p.Get(); db != nil {
		evs := []*m.BanEvent{{Action: evPurgePublished, Infohash: h}}
		if err := insertEvents(db, evs); err != nil {
			log.WithError(err).WithField("infohash", h).Error("failed to journal a resource.banned publish")
		} else {
			observe(evs)
		}
	}
	return true
}

// Exempt sets exempt on the rows of h it read and lifts its block at once, but
// only while the ban is in its review window: h has rows, and every non-exempt
// one has a purge_after still ahead. A CSAM or risk-class row is
// ErrNotExemptable, whatever its window: Lift removes those. An immediate
// purge (purge_now), a row from before the delay (NULL) or a purge already
// due is ErrPurgeDue, left to a hand UPDATE in Postgres, and so is a due row
// that landed after the read; no rows is ErrNotFound. An exemption that
// changed rows is journaled (exempt) with actor and reason before the commit.
// Returns the rows changed, 0 when h was already exempt. ctx bounds the
// transaction, so a caller that gave up is not exempted later, when a row
// lock it waited on is released.
//
// It takes mu like Push and Sync, but only after the commit, for the cache
// reload: a Sync that read the table before the commit holds mu until its
// prune is done, so the reload runs after it on a fresh read and the stale
// rows cannot put h back. Waiting on a row lock while holding mu would stall
// every Push and Sync on the replica until that lock is released.
func (s *Store) Exempt(ctx context.Context, h, actor, reason string) (int, error) {
	db := s.p.Get()
	if db == nil {
		return 0, errors.New("database not initialized")
	}
	tx, err := db.BeginContext(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Close() }()
	// FOR UPDATE: an immediate ban of h (Push, maybe on another replica)
	// either commits first, and the rows it made due are refused below, or
	// waits for this commit and then clears the exemption.
	var rows []*m.Abuse
	if err := tx.Model(&rows).Where("infohash = ?", h).For("UPDATE").Select(); err != nil {
		return 0, err
	}
	if len(rows) == 0 {
		return 0, ErrNotFound
	}
	if slices.ContainsFunc(rows, func(a *m.Abuse) bool { return !a.Exempt && !exemptable(pb.Kind(a.Kind)) }) {
		return 0, ErrNotExemptable
	}
	// The rule of dueInfohashes, by the later of two clocks: ours, and the
	// database's for a row it timestamped (a hand INSERT with now()). With
	// only ours, a database clock a few ms ahead made a just-written immediate
	// row look pending, and it was exempted.
	now := time.Now()
	var dbNow time.Time
	if _, err := tx.QueryOne(pg.Scan(&dbNow), `SELECT clock_timestamp()`); err != nil {
		return 0, err
	}
	if dbNow.After(now) {
		now = dbNow
	}
	ids := make([]string, 0, len(rows))
	kind := pb.Kind_KIND_UNSPECIFIED
	for _, a := range rows {
		if !a.Exempt && !a.PurgeAfter.After(now) {
			return 0, ErrPurgeDue
		}
		if !a.Exempt {
			kind = effectiveKind(kind, pb.Kind(a.Kind))
		}
		ids = append(ids, a.ID.String())
	}
	// Only the rows checked above: one inserted since the read is not locked
	// and was never checked.
	r, err := tx.Exec(`UPDATE abuse SET exempt = true WHERE abuse_id IN (?) AND NOT exempt`, pg.In(ids))
	if err != nil {
		return 0, err
	}
	// The exemption shadows every row of h, the unchecked ones included: if
	// one of them is due, refuse and roll the UPDATE back. Due by either
	// clock: the database's for a row it timestamped (a hand INSERT), ours
	// for one a replica did. Not now(): that is when this transaction began,
	// before the row landed.
	// ponytail: a row landing between this read and the commit is still
	// shadowed; an advisory lock on h, taken by every writer, would close it.
	var due int
	if _, err := tx.QueryOne(pg.Scan(&due), `SELECT count(*) FROM abuse WHERE infohash = ? AND NOT exempt
		AND (purge_after IS NULL OR purge_after <= GREATEST(clock_timestamp(), ?))`, h, time.Now()); err != nil {
		return 0, err
	}
	if due > 0 {
		return 0, ErrPurgeDue
	}
	var evs []*m.BanEvent
	if r.RowsAffected() > 0 {
		evs = []*m.BanEvent{{Action: evExempt, Infohash: h, Kind: int(kind),
			Actor: actor, Port: portAdmin, Reason: reason}}
		if err := insertEvents(tx, evs); err != nil {
			return 0, errors.Wrap(err, "failed to journal")
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	observe(evs)
	// Also when nothing changed, so a retry repairs a failed reload.
	_, err = s.reloadCache(db, "")
	return r.RowsAffected(), errors.Wrap(err, "exempted")
}

// reloadCache is the cache half of Sync on a fresh read, under mu: Exempt and
// Lift run it after their commit, so a Sync that read the table before it
// prunes first and its stale rows cannot put the target back. Deleting only
// the target's key would leave the fingerprint of its rows blocking the
// payload until the next sync.
//
// lifted is an infohash Lift removed, or "". If it does not block after the
// reload, its banned_published record is deleted again: that Sync may have
// published it from its stale read and recorded it, and the record would keep
// a later delayed ban of it from being fanned out. Reports whether it deleted
// one, i.e. the purge went out after all.
func (s *Store) reloadCache(db *pg.DB, lifted string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []*m.Abuse
	if err := db.Model(&all).Select(); err != nil {
		return false, errors.Wrap(err, "failed to reload the cache")
	}
	keep, _, _, _ := s.load(all)
	if _, err := s.prune(keep); err != nil {
		return false, errors.Wrap(err, "failed to prune the cache")
	}
	if _, blocks := keep[lifted]; lifted == "" || blocks {
		return false, nil
	}
	res, err := db.Exec(`DELETE FROM banned_published WHERE infohash = ?`, lifted)
	if err != nil {
		return false, errors.Wrap(err, "failed to forget the purge")
	}
	return res.RowsAffected() > 0, nil
}

// LiftTarget is what Lift removes: an infohash, or the fingerprint of a
// fingerprint-only ban. Exactly one.
type LiftTarget struct {
	Infohash    string
	Fingerprint []byte
}

// LiftResult is what Lift did, and what it left blocking.
type LiftResult struct {
	// Rows removed.
	Rows int
	// StillBlockedRows are rows of other targets that still block the
	// payload through a fingerprint of the removed rows; StillBlockedKinds
	// their kinds, heaviest first. Looked up only when PayloadKnown: the
	// removed rows carried a fingerprint. Without one (every form ban) 0 is
	// "unknown", not "nothing else blocks it".
	StillBlockedRows  int
	StillBlockedKinds []int
	PayloadKnown      bool
	// Purged: resource.banned had gone out for the infohash; its data does
	// not come back.
	Purged bool
}

// Lift removes a ban outright, in any window and of any kind, CSAM included,
// and journals it (lift) in the same transaction. By infohash it deletes the
// infohash's rows; by fingerprint the fingerprint-only rows of it. Rows of
// other infohashes with the same fingerprint are other reports of the same
// payload and are left alone, but counted in the result when the removed
// rows carried a fingerprint to look them up by (PayloadKnown). An exempt
// infohash (any exempt row shadows them all) blocks nothing and is
// ErrLiftExempt: its exemption is the owner's decision to keep it, and with
// its rows gone the next ordinary report would ban and purge it. A ban of the
// target that landed while it ran is ErrLiftRaced; either way nothing is
// lifted. No rows is ErrNotFound.
//
// The infohash's banned_published record goes too, in the transaction, so a
// later ban of it is fanned out again: Sync would keep a record of a hash
// banned again before it ran. Like Exempt, it takes mu only after the commit,
// for the cache reload, which deletes the record once more if a Sync that read
// the rows before the commit published the hash meanwhile.
//
// ponytail: a Push of the target that read its rows before this commit can
// still take its report for a repeat and store nothing; an advisory lock on
// the target, taken by every writer, would close it.
func (s *Store) Lift(ctx context.Context, t LiftTarget, actor, reason string) (LiftResult, error) {
	if (t.Infohash == "") == (len(t.Fingerprint) == 0) {
		return LiftResult{}, errors.New("store: a lift names exactly one of an infohash and a fingerprint")
	}
	db := s.p.Get()
	if db == nil {
		return LiftResult{}, errors.New("database not initialized")
	}
	tx, err := db.BeginContext(ctx)
	if err != nil {
		return LiftResult{}, err
	}
	defer func() { _ = tx.Close() }()
	// Fingerprint-only rows have a NULL infohash (go-pg omits the empty
	// string), or an empty one put in by hand.
	where, arg := "infohash = ?", any(t.Infohash)
	if t.Infohash == "" {
		where, arg = "(infohash IS NULL OR infohash = '') AND fingerprint = ?", t.Fingerprint
	}
	// Only the columns read below: a column a later migration adds must not
	// break this image.
	var rows []*m.Abuse
	if _, err := tx.Query(&rows, `DELETE FROM abuse WHERE `+where+` RETURNING abuse_id, fingerprint, kind, exempt`, arg); err != nil {
		return LiftResult{}, errors.Wrap(err, "failed to delete the rows")
	}
	if len(rows) == 0 {
		return LiftResult{}, ErrNotFound
	}
	// Rolled back. Fingerprint-only rows share no infohash: an exempt one
	// shadows nothing, and removing it changes nothing a report would meet.
	if t.Infohash != "" && slices.ContainsFunc(rows, func(a *m.Abuse) bool { return a.Exempt }) {
		return LiftResult{}, ErrLiftExempt
	}
	// A row committed while the delete waited on a row lock is not in its
	// snapshot; this statement's is newer.
	var landed int
	if _, err := tx.QueryOne(pg.Scan(&landed), `SELECT count(*) FROM abuse WHERE `+where, arg); err != nil {
		return LiftResult{}, err
	}
	if landed > 0 {
		return LiftResult{}, ErrLiftRaced
	}
	r := LiftResult{Rows: len(rows)}
	if t.Infohash != "" {
		res, err := tx.Exec(`DELETE FROM banned_published WHERE infohash = ?`, t.Infohash)
		if err != nil {
			return LiftResult{}, errors.Wrap(err, "failed to forget the purge")
		}
		r.Purged = res.RowsAffected() > 0
	}
	kind := pb.Kind_KIND_UNSPECIFIED
	var fps [][]byte
	for _, a := range rows {
		kind = effectiveKind(kind, pb.Kind(a.Kind))
		if len(a.Fingerprint) == fingerprintSize {
			fps = append(fps, a.Fingerprint)
		}
	}
	r.PayloadKnown = len(fps) > 0
	if r.PayloadKnown {
		// The rows load caches the fingerprint of: not exempt, and not of an
		// exempt infohash. An exempt fingerprint-only row shadows nothing.
		var kinds []int
		if _, err := tx.Query(&kinds, `SELECT a.kind FROM abuse a WHERE a.fingerprint = ANY(?::bytea[]) AND NOT a.exempt
			AND NOT EXISTS (SELECT 1 FROM abuse x WHERE x.exempt AND x.infohash = a.infohash AND x.infohash <> '')`, pg.Array(fps)); err != nil {
			return LiftResult{}, errors.Wrap(err, "failed to read what still blocks the payload")
		}
		r.StillBlockedRows = len(kinds)
		for _, k := range kinds {
			if !slices.Contains(r.StillBlockedKinds, k) {
				r.StillBlockedKinds = append(r.StillBlockedKinds, k)
			}
		}
		slices.SortFunc(r.StillBlockedKinds, func(a, b int) int { return severity(pb.Kind(b)) - severity(pb.Kind(a)) })
	}
	lifted := []*m.BanEvent{{Action: evLift, Infohash: t.Infohash, Fingerprint: t.Fingerprint,
		Kind: int(kind), Actor: actor, Port: portAdmin, Reason: reason}}
	if err := insertEvents(tx, lifted); err != nil {
		return LiftResult{}, errors.Wrap(err, "failed to journal")
	}
	if err := tx.Commit(); err != nil {
		return LiftResult{}, err
	}
	observe(lifted)
	purged, err := s.reloadCache(db, t.Infohash)
	r.Purged = r.Purged || purged
	return r, errors.Wrap(err, "lifted")
}

// prune deletes every cached key not in keep and reports how many it removed.
func (s *Store) prune(keep map[string]struct{}) (int, error) {
	var stale [][]byte
	err := s.b.View(func(txn *badger.Txn) error {
		opt := badger.DefaultIteratorOptions
		opt.PrefetchValues = false
		it := txn.NewIterator(opt)
		defer it.Close()
		for it.Rewind(); it.Valid(); it.Next() {
			if _, ok := keep[string(it.Item().Key())]; !ok {
				stale = append(stale, it.Item().KeyCopy(nil))
			}
		}
		return nil
	})
	if err != nil || len(stale) == 0 {
		return 0, err
	}
	wb := s.b.NewWriteBatch()
	defer wb.Cancel()
	for _, k := range stale {
		if err := wb.Delete(k); err != nil {
			return 0, err
		}
	}
	if err := wb.Flush(); err != nil {
		return 0, err
	}
	for _, k := range stale {
		key := string(k)
		if fp, ok := bytes.CutPrefix(k, []byte("fp:")); ok {
			key = "fp:" + hex.EncodeToString(fp)
		}
		log.WithField("key", key).Info("pruned cache entry: row deleted or exempt")
	}
	return len(stale), nil
}

// fingerprintKey namespaces a raw digest so it can never collide with an
// infohash key, which is a 40-char hex string.
func fingerprintKey(v []byte) []byte {
	return append([]byte("fp:"), v...)
}

// Check reports whether the torrent is blocked, by its own infohash or by the
// fingerprint of its payload. The fingerprint arm is what catches the same
// bytes republished under a new name — a new infohash the caller has never
// been told about.
func (s *Store) Check(i string, fingerprint []byte) error {
	return s.b.View(func(txn *badger.Txn) error {
		if i != "" {
			if _, err := txn.Get([]byte(i)); err == nil {
				return nil
			} else if !errors.Is(err, badger.ErrKeyNotFound) {
				return err
			}
		}
		if len(fingerprint) == fingerprintSize {
			if _, err := txn.Get(fingerprintKey(fingerprint)); err == nil {
				return nil
			} else if !errors.Is(err, badger.ErrKeyNotFound) {
				return err
			}
		}
		return ErrNotFound
	})
}

// Push stores one infohash of a notice and reports what became of it. It
// holds mu throughout, so Sync's prune and Exempt's cache reload come before
// or after it, never in the middle, and one transaction makes the decision,
// the write and its entries in the journal (ban_event).
//
// An ordinary report of an exempt infohash is absorbed (Exempt, nothing
// stored). One of an infohash already blocked (Existed) is a Repeat, with no
// new row, when a row of the hash has its kind and risk class (a report with
// no kind is never another kind, and a kind the public port inferred matches
// a row from before kinds of the same cause) and its fingerprint, if any, is
// already on one of them; otherwise it is Escalated and gets a row of its own, so the
// heavier kind or the new fingerprint is on record and blocks. A
// fingerprint-only ban (no infohash) dedups the same way among the
// fingerprint-only rows of its fingerprint. The rule is decide, which Repeats
// shares; a hash with no rows left is never a repeat.
//
// An override (purge_now on the admin port, or a kind always purged at once:
// the owner's or the agents' ban) beats every exemption, set by hand or with
// Exempt: in the same transaction it clears exempt on the infohash's rows
// (Overridden), brings any pending purge forward (Advanced) and stores the
// row, and the caller publishes. The rows are read FOR UPDATE, so an Exempt
// racing it either commits first and is cleared here, or waits and then finds
// the ban due and refuses.
//
// ponytail: an override waits for a row lock held elsewhere (an open hand
// UPDATE in psql) while holding mu, stalling Push and Sync on the replica
// until the lock goes or ctx ends; take the row locks before mu if that bites.
func (s *Store) Push(ctx context.Context, a *m.Abuse, override bool) (NoticeHash, error) {
	return s.push(ctx, a, override, nil)
}

// push is Push journaling pre first, in the same transaction: the notice's
// own events (Confirm's), so they commit or roll back with its first hash.
func (s *Store) push(ctx context.Context, a *m.Abuse, override bool, pre []*m.BanEvent) (NoticeHash, error) {
	nh := NoticeHash{Infohash: a.Infohash}
	if len(a.Fingerprint) != 0 && len(a.Fingerprint) != fingerprintSize {
		// Refuse rather than store: a malformed digest would sit in the index
		// matching nothing while looking like coverage.
		log.WithField("infohash", a.Infohash).WithField("len", len(a.Fingerprint)).Warn("dropping fingerprint of wrong length")
		a.Fingerprint = nil
	}
	db := s.p.Get()
	if db == nil {
		return nh, errors.New("database not initialized")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := db.BeginContext(ctx)
	if err != nil {
		return nh, err
	}
	defer func() { _ = tx.Close() }()
	// Postgres, not the cache: an exemption set by hand must hold for the very
	// next report, not after the next sync.
	var rows []*m.Abuse
	q := hashRows(tx, &rows, a)
	if override {
		q = q.For("UPDATE")
	}
	if err := q.Select(); err != nil {
		return nh, errors.Wrap(err, "failed to read the infohash's rows")
	}
	exempt, existed, repeat, err := s.decide(a, rows)
	if err != nil {
		return nh, err
	}
	now := time.Now()
	// A fingerprint-only row has no purge to bring forward: only infohashes
	// are fanned out.
	if a.Infohash != "" {
		for _, r := range rows {
			nh.Advanced = nh.Advanced || override && !r.Exempt && r.PurgeAfter.After(now)
		}
	}
	evs := pre
	if exempt && !override {
		nh.Exempt = true
		evs = append(evs, banEvent(evAbsorbed, a))
		if err := insertEvents(tx, evs); err != nil {
			return nh, errors.Wrap(err, "failed to journal")
		}
		if err := tx.Commit(); err != nil {
			return nh, errors.Wrap(err, "failed to commit")
		}
		observe(evs)
		return nh, nil
	}
	nh.Overridden = exempt
	nh.Existed, nh.Repeat = existed, repeat
	nh.Escalated = nh.Existed && !nh.Repeat
	if nh.Overridden {
		evs = append(evs, banEvent(evOverride, a))
	}
	if nh.Overridden || nh.Advanced {
		if _, err := tx.Exec(`UPDATE abuse SET exempt = false, purge_after = ? WHERE infohash = ? AND (exempt OR purge_after > ?)`,
			now, a.Infohash, now); err != nil {
			return nh, errors.Wrap(err, "failed to override the exemption")
		}
	}
	switch {
	case !nh.Repeat:
		if _, err := tx.Model(a).Insert(); err != nil {
			return nh, errors.Wrapf(err, "failed to push to db abuse=%+v", a)
		}
		rows = append(rows, a)
		evs = append(evs, banEvent(evBan, a))
	case nh.Advanced:
		evs = append(evs, banEvent(evPurgeAdvanced, a))
	default:
		evs = append(evs, banEvent(evRepeat, a))
	}
	if err := insertEvents(tx, evs); err != nil {
		return nh, errors.Wrap(err, "failed to journal")
	}
	if err := tx.Commit(); err != nil {
		return nh, errors.Wrap(err, "failed to commit")
	}
	observe(evs)
	// Every row of the infohash now blocks, the fingerprints of rows an
	// override set blocking again included.
	for _, r := range rows {
		r.Exempt = false
		if err := s.pushToCache(r); err != nil {
			return nh, errors.Wrapf(err, "failed to push to cache abuse=%+v", r)
		}
	}
	return nh, nil
}

// hashRows selects the rows a report of a is decided on: its infohash's, or
// for a fingerprint-only one the fingerprint-only rows of its fingerprint.
// Those have a NULL infohash (go-pg omits the empty string). Exemption is per
// infohash: they have none to share, and an exempt one (set by hand) blocks
// nothing.
func hashRows(db orm.DB, rows *[]*m.Abuse, a *m.Abuse) *orm.Query {
	if a.Infohash == "" {
		return db.Model(rows).Where("infohash IS NULL OR infohash = ''").Where("fingerprint = ?", a.Fingerprint).Where("NOT exempt")
	}
	return db.Model(rows).Where("infohash = ?", a.Infohash)
}

// decide is the repeat rule, Push's and Repeats': what a report a is to rows,
// its hash's rows as hashRows reads them. exempt: an exempt row shadows its
// infohash. existed: it blocks already (the cache) and is not exempt.
// repeat: it existed and nothing about the report is new, so no row is
// stored (see Push).
func (s *Store) decide(a *m.Abuse, rows []*m.Abuse) (exempt, existed, repeat bool, err error) {
	if a.Infohash != "" {
		exempt = slices.ContainsFunc(rows, func(r *m.Abuse) bool { return r.Exempt })
	}
	// Deduplicate on the REPORT, not on the payload: an infohash's own key
	// only. A newly reported infohash whose payload is already blocked still
	// gets its own row, or the audit trail loses the fact that it was reported
	// at all. An exempt one was not blocked, whatever the cache still says.
	var payload []byte
	if a.Infohash == "" {
		payload = a.Fingerprint
	}
	if err := s.Check(a.Infohash, payload); errors.Is(err, ErrNotFound) {
		return exempt, false, false, nil
	} else if err != nil {
		return exempt, false, false, err
	}
	sameKind, knownFP := a.Kind == int(pb.Kind_KIND_UNSPECIFIED), len(a.Fingerprint) == 0
	for _, r := range rows {
		// An inferred kind also matches a row from before kinds (no kind, no
		// port, not relabelled) of the same cause: the caller's repeats stay
		// repeats. Not a kind-less admin ban, nor another cause's row.
		sameKind = sameKind || r.Kind == a.Kind && r.RiskClass == a.RiskClass ||
			a.KindInferred && r.Kind == int(pb.Kind_KIND_UNSPECIFIED) && r.Port == "" && !r.KindBackfilled && r.Cause == a.Cause
		knownFP = knownFP || bytes.Equal(r.Fingerprint, a.Fingerprint)
	}
	// No rows, and the cache still blocks: they were deleted by hand since
	// the last sync, and the block lapses at the next one unless this report
	// stores a row.
	return exempt, !exempt, !exempt && len(rows) > 0 && sameKind && knownFP, nil
}

// Repeats reports whether Push of a, not an override, would be a repeat and
// store nothing: decide on the rows hashRows reads, without a lock or mu, so
// a change committed meanwhile can still make Push decide otherwise.
func (s *Store) Repeats(ctx context.Context, a *m.Abuse) (bool, error) {
	db := s.p.Get()
	if db == nil {
		return false, errors.New("database not initialized")
	}
	var rows []*m.Abuse
	if err := hashRows(db.WithContext(ctx), &rows, a).Select(); err != nil {
		return false, errors.Wrap(err, "failed to read the infohash's rows")
	}
	_, _, repeat, err := s.decide(a, rows)
	return repeat, err
}

// RecordReport journals a report that bans nothing (report): its cause,
// source and port and how many infohashes it named, never the hashes or its
// text. Best effort: a failure is logged, and a nil store records nothing.
func (s *Store) RecordReport(ctx context.Context, cause, source int, port string, hashes int) {
	if s == nil || s.p == nil {
		return
	}
	db := s.p.Get()
	if db == nil {
		return
	}
	evs := []*m.BanEvent{{Action: evReport, Cause: &cause, Source: &source, Port: port, Hashes: hashes}}
	if err := insertEvents(db.WithContext(ctx), evs); err != nil {
		log.WithError(err).Error("failed to journal a report")
		return
	}
	observe(evs)
}

// csamCapLock is the advisory lock key of the CSAM-report cap ("CSAMCAP");
// nothing else takes it.
const csamCapLock int64 = 0x4353414d434150

// lockCSAMReports takes the CSAM-report cap's lock and counts the CSAM reports
// the public port banned in the last 24 hours, by the journal (one ban per
// hash) and the database's clock. The caller bans, if it may, and then calls
// release; until then no other public CSAM report on any replica counts, so
// the count it read stays true. Only that path writes those bans (kind 7 is
// cause CSAM_REPORT's alone, and such a report is never held).
//
// The lock is pg_advisory_xact_lock in a transaction of its own, held open
// across the bans: they run in Store.push's transactions, on other
// connections. Lock order: csamMu, the advisory lock, then Store.mu and any
// row lock push takes; nothing holding those waits on the first two, and this
// transaction holds no row lock, so there is no cycle. csamMu keeps it to one
// connection per replica: waiters on the advisory lock would each hold one,
// and with the pool's few spent the holder's own push could not get one.
// ctx bounds the wait on another replica's holder.
func (s *Store) lockCSAMReports(ctx context.Context) (n int, release func(), err error) {
	db := s.p.Get()
	if db == nil {
		return 0, nil, errors.New("database not initialized")
	}
	s.csamMu.Lock()
	tx, err := db.BeginContext(ctx)
	if err != nil {
		s.csamMu.Unlock()
		return 0, nil, err
	}
	// Nothing is written: closing rolls back, which drops the lock.
	release = func() {
		_ = tx.Close()
		s.csamMu.Unlock()
	}
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(?)`, csamCapLock); err != nil {
		release()
		return 0, nil, err
	}
	// After the lock, so it sees every ban the last holder committed.
	if _, err := tx.QueryOne(pg.Scan(&n), `SELECT count(*) FROM ban_event
		WHERE action = ? AND kind = ? AND port = ? AND at > now() - interval '24 hours'`,
		evBan, int(pb.Kind_KIND_CSAM_REPORT), portPublic); err != nil {
		release()
		return 0, nil, err
	}
	return n, release, nil
}

// AddUnconfirmed stores a form notice waiting for its reporter's
// confirmation, under the sha256 of its token, journals held, and returns
// when it expires.
// It blocks nothing: the row is not in abuse. More than confirmPerAddress
// notices for email, or confirmPerDay in all, created in the last 24 hours is
// ErrTooManyNotices. The table lock makes the count and the insert one step
// across replicas, so concurrent pushes cannot all take the last slot.
func (s *Store) AddUnconfirmed(ctx context.Context, tokenHash []byte, email string, notice []byte, held *m.BanEvent) (time.Time, error) {
	db := s.p.Get()
	if db == nil {
		return time.Time{}, errors.New("database not initialized")
	}
	tx, err := db.BeginContext(ctx)
	if err != nil {
		return time.Time{}, err
	}
	defer func() { _ = tx.Close() }()
	// Self-conflicting, and every other writer of the table waits on it too:
	// Confirm's claim and release, DropUnconfirmed, Sync's DELETE. Fine only
	// while this transaction is just the count and the insert; mail sent
	// inside it would stall every Confirm on every replica.
	if _, err := tx.Exec(`LOCK TABLE unconfirmed_notice IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return time.Time{}, err
	}
	var c struct{ Address, Total int }
	if _, err := tx.QueryOne(&c, `SELECT count(*) FILTER (WHERE lower(email) = lower(?)) AS address, count(*) AS total
		FROM unconfirmed_notice WHERE created_at > now() - interval '24 hours'`, email); err != nil {
		return time.Time{}, err
	}
	switch {
	case c.Address >= confirmPerAddress:
		return time.Time{}, errors.Wrapf(ErrTooManyNotices, "%d for this address in 24 hours", confirmPerAddress)
	case c.Total >= confirmPerDay:
		return time.Time{}, errors.Wrapf(ErrTooManyNotices, "%d in 24 hours", confirmPerDay)
	}
	var expires time.Time
	if _, err := tx.QueryOne(pg.Scan(&expires), `INSERT INTO unconfirmed_notice (token_hash, email, notice, expires_at)
		VALUES (?, ?, ?::jsonb, now() + ? * interval '1 second') RETURNING expires_at`,
		tokenHash, email, string(notice), confirmTTL.Seconds()); err != nil {
		return time.Time{}, err
	}
	if err := insertEvents(tx, []*m.BanEvent{held}); err != nil {
		return time.Time{}, err
	}
	if err := tx.Commit(); err != nil {
		return expires, err
	}
	observe([]*m.BanEvent{held})
	return expires, nil
}

// DropUnconfirmed deletes the notice stored under tokenHash: its confirmation
// mail did not go out, and it must not hold one of the address's slots.
func (s *Store) DropUnconfirmed(tokenHash []byte) error {
	db := s.p.Get()
	if db == nil {
		return errors.New("database not initialized")
	}
	_, err := db.Exec(`DELETE FROM unconfirmed_notice WHERE token_hash = ?`, tokenHash)
	return err
}

// Confirm claims the notice stored under tokenHash, marking it confirmed in
// one statement, and runs apply on it: of Confirms racing on a token, one
// claims it and the rest find it confirmed, so a notice is applied once.
// apply failing releases the claim, for the reporter to try again. A token
// never stored, or dropped by Sync after its expiry, is ErrNotFound.
//
// No transaction is held while apply runs: it needs connections of its own
// (Push), and Confirms waiting on a held row would each hold one, emptying
// the pool.
//
// ponytail: a release that fails leaves the notice confirmed but not applied
// (logged); a claim column with a lease would let a retry take it over.
func (s *Store) Confirm(ctx context.Context, tokenHash []byte, apply func(notice []byte) error) error {
	db := s.p.Get()
	if db == nil {
		return errors.New("database not initialized")
	}
	var notice string
	_, err := db.QueryOneContext(ctx, pg.Scan(&notice), `UPDATE unconfirmed_notice SET confirmed_at = now()
		WHERE token_hash = ? AND confirmed_at IS NULL AND expires_at > now() RETURNING notice::text`, tokenHash)
	if errors.Is(err, pg.ErrNoRows) {
		var r struct{ Confirmed, Expired bool }
		_, err = db.QueryOneContext(ctx, &r, `SELECT confirmed_at IS NOT NULL AS confirmed, expires_at <= now() AS expired
			FROM unconfirmed_notice WHERE token_hash = ?`, tokenHash)
		switch {
		case errors.Is(err, pg.ErrNoRows):
			return ErrNotFound
		case err != nil:
			return err
		case r.Confirmed:
			return ErrNoticeConfirmed
		}
		return ErrNoticeExpired
	} else if err != nil {
		return err
	}
	if err := apply([]byte(notice)); err != nil {
		// Not ctx: a caller that gave up is the likely reason apply failed.
		if _, rerr := db.Exec(`UPDATE unconfirmed_notice SET confirmed_at = NULL WHERE token_hash = ?`, tokenHash); rerr != nil {
			log.WithError(rerr).Error("failed to release a notice whose confirmation failed: it reads as confirmed")
		}
		return err
	}
	return nil
}

// pushToCacheRaw writes an arbitrary cache entry. Split out of pushToCache so
// the blocking logic can be exercised without constructing a full abuse row.
func (s *Store) pushToCacheRaw(key string, val []byte) error {
	return s.b.Update(func(txn *badger.Txn) error {
		return txn.SetEntry(badger.NewEntry([]byte(key), val))
	})
}

func (s *Store) pushFingerprintToCache(v []byte) error {
	return s.b.Update(func(txn *badger.Txn) error {
		return txn.SetEntry(badger.NewEntry(fingerprintKey(v), []byte{1}))
	})
}

// syncRow caches one row and reports whether it made it. It never returns an
// error: load must go on past an unusable row, and the startup Sync is fatal.
func (s *Store) syncRow(a *m.Abuse) bool {
	if err := s.pushToCache(a); err != nil {
		log.WithError(err).WithField("infohash", a.Infohash).WithField("notice_id", a.NoticeID).Error("failed to cache abuse row, skipping")
		return false
	}
	return true
}

// pushToCache mirrors one abuse row into the local cache: the payload
// fingerprint first, then the infohash entry.
//
// The fingerprint goes first deliberately. Badger refuses an empty key, so a
// row with no infohash — which the RPC now rejects, but which older rows and
// other writers can still produce — used to fail before its fingerprint was
// ever written, losing the one part of it that was usable. An empty infohash
// is now skipped with a warning instead.
func (s *Store) pushToCache(a *m.Abuse) error {
	if len(a.Fingerprint) == fingerprintSize {
		if err := s.pushFingerprintToCache(a.Fingerprint); err != nil {
			return errors.Wrap(err, "failed to cache fingerprint")
		}
	}
	if a.Infohash == "" {
		log.WithField("notice_id", a.NoticeID).Warn("abuse row has no infohash, caching fingerprint only")
		return nil
	}
	aa, err := json.Marshal(a)
	if err != nil {
		return errors.Wrapf(err, "failed to marshal data abuse=%v", a)
	}
	return s.b.Update(func(txn *badger.Txn) error {
		e := badger.NewEntry([]byte(a.Infohash), aa)
		return txn.SetEntry(e)
	})
}

func (s *Store) Serve() error {
	ticker := time.NewTicker(s.si)
	for range ticker.C {
		err := s.Sync()
		if err != nil {
			log.WithError(err).Error("failed to sync db")
		}
	}
	return nil
}
