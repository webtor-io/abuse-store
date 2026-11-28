package services

import (
	"github.com/go-pg/pg/v10/orm"
	m "github.com/webtor-io/abuse-store/models"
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

// insertEvents journals decisions; pass the transaction that makes them.
func insertEvents(db orm.DB, evs []*m.BanEvent) error {
	if len(evs) == 0 {
		return nil
	}
	_, err := db.Model(&evs).Insert()
	return err
}
