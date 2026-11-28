package services

import (
	"slices"

	"github.com/go-pg/pg/v10/orm"
	m "github.com/webtor-io/abuse-store/models"
	pb "github.com/webtor-io/abuse-store/proto"
)

// Actions of the ban_event journal.
const (
	evBan            = "ban"
	evRepeat         = "repeat"
	evAbsorbed       = "absorbed"
	evExempt         = "exempt"
	evOverride       = "override"
	evPurgeAdvanced  = "purge_advanced"
	evPurgePublished = "purge_published"
	evLift           = "lift"
	evVanished       = "vanished"
	evInserted       = "inserted"
	evHeld           = "held"
	evConfirmed      = "confirmed"
	evExpired        = "expired"
	evReport         = "report"
)

// actorOutside is who made a change Sync found in the table with no RPC
// behind it (vanished, inserted): a hand edit. Never accepted from a caller.
const actorOutside = "outside"

// insertEvents journals decisions; pass the transaction that makes them.
func insertEvents(db orm.DB, evs []*m.BanEvent) error {
	if len(evs) == 0 {
		return nil
	}
	_, err := db.Model(&evs).Insert()
	return err
}

// banEvent journals action on a's target, with its kind, actor, port, cause
// and source. The reason is the caller's work for the decisions that take one
// there: bringing a purge forward, and a ban of KIND_OTHER.
func banEvent(action string, a *m.Abuse) *m.BanEvent {
	cause, source := a.Cause, a.Source
	ev := &m.BanEvent{Action: action, Infohash: a.Infohash, Fingerprint: a.Fingerprint, NoticeID: a.NoticeID,
		Kind: a.Kind, RiskClass: a.RiskClass, Actor: a.Actor, Port: a.Port, Cause: &cause, Source: &source}
	if action == evPurgeAdvanced || a.Kind == int(pb.Kind_KIND_OTHER) {
		ev.Reason = a.Work
	}
	return ev
}

// noticeEvent journals action on a whole notice (held, confirmed): its
// primary target and the number of infohashes it names.
func noticeEvent(action string, a *m.Abuse, hashes []string) *m.BanEvent {
	ev := banEvent(action, a)
	ev.Hashes = len(named(hashes))
	return ev
}

// named drops the empty primary of a fingerprint-only notice.
func named(hashes []string) []string {
	return slices.DeleteFunc(slices.Clone(hashes), func(h string) bool { return h == "" })
}
