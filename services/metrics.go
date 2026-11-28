package services

import (
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	m "github.com/webtor-io/abuse-store/models"
	pb "github.com/webtor-io/abuse-store/proto"
)

var (
	decisionsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "abuse_store_decisions_total",
		Help: "Journaled decisions (ban_event rows) by action, kind, port and actor.",
	}, []string{"action", "kind", "port", "actor"})
	activeHashes = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "abuse_store_active_hashes",
		Help: "Blocking targets by effective kind, as of the last sync.",
	}, []string{"kind"})
	pendingPurge = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "abuse_store_pending_purge",
		Help: "Blocking infohashes whose data purge is not yet due, by effective kind, as of the last sync.",
	}, []string{"kind"})
	heldNotices = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "abuse_store_held_notices",
		Help: "Unconfirmed, unexpired form notices, as of the last sync.",
	})
)

func init() {
	for _, k := range pb.Kind_name {
		for _, p := range []string{portPublic, portAdmin} {
			decisionsTotal.WithLabelValues(evBan, k, p, "unspecified")
		}
		activeHashes.WithLabelValues(k)
		pendingPurge.WithLabelValues(k)
	}
}

func kindName(k int) string { return pb.Kind_name[int32(k)] }

// observe counts journaled events. Call it after the commit that wrote them,
// never inside the transaction.
func observe(evs []*m.BanEvent) {
	for _, ev := range evs {
		actor := ev.Actor
		if actor == "" {
			actor = "unspecified"
		}
		decisionsTotal.WithLabelValues(ev.Action, kindName(ev.Kind), ev.Port, actor).Inc()
	}
}

// setGauges recomputes the per-kind gauges from the rows a sync read. Only
// infohashes have a purge, so a fingerprint target is never pending.
func setGauges(rows []*m.Abuse, due map[string]struct{}) {
	active, pending := map[string]float64{}, map[string]float64{}
	for t, k := range blockingKinds(rows) {
		active[kindName(k)]++
		if _, d := due[t]; !d && !strings.HasPrefix(t, "fp:") {
			pending[kindName(k)]++
		}
	}
	for _, k := range pb.Kind_name {
		activeHashes.WithLabelValues(k).Set(active[k])
		pendingPurge.WithLabelValues(k).Set(pending[k])
	}
}
