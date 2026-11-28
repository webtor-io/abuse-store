package services

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/prometheus/client_golang/prometheus/testutil"
	m "github.com/webtor-io/abuse-store/models"
	pb "github.com/webtor-io/abuse-store/proto"
)

func TestObserveCountsEvents(t *testing.T) {
	c := decisionsTotal.WithLabelValues("ban", "KIND_CSAM", portAdmin, "owner")
	before := testutil.ToFloat64(c)
	ev := &m.BanEvent{Action: evBan, Kind: int(pb.Kind_KIND_CSAM), Port: portAdmin, Actor: "owner"}
	observe([]*m.BanEvent{ev, ev})
	if d := testutil.ToFloat64(c) - before; d != 2 {
		t.Fatalf("delta = %v, want 2", d)
	}
}

func TestObserveEmptyActor(t *testing.T) {
	c := decisionsTotal.WithLabelValues("ban", "KIND_CSAM", portAdmin, "unspecified")
	before := testutil.ToFloat64(c)
	observe([]*m.BanEvent{{Action: evBan, Kind: int(pb.Kind_KIND_CSAM), Port: portAdmin}})
	if d := testutil.ToFloat64(c) - before; d != 1 {
		t.Fatalf("delta = %v, want 1", d)
	}
}

func TestPGSyncSetsGauges(t *testing.T) {
	e := newPGEnv(t, "72h")
	in := takedown(hashC)
	in.Email = "r@example.com"
	e.held(t, in)
	e.push(t, &pb.PushRequest{Infohash: hashA, Kind: pb.Kind_KIND_CSAM})
	e.push(t, &pb.PushRequest{Infohash: hashB, Kind: pb.Kind_KIND_COPYRIGHT})
	e.sync(t)
	for name, c := range map[string]prometheus.Gauge{
		"active CSAM":       activeHashes.WithLabelValues("KIND_CSAM"),
		"active COPYRIGHT":  activeHashes.WithLabelValues("KIND_COPYRIGHT"),
		"pending COPYRIGHT": pendingPurge.WithLabelValues("KIND_COPYRIGHT"),
		"held":              heldNotices,
	} {
		if v := testutil.ToFloat64(c); v != 1 {
			t.Errorf("%s = %v, want 1", name, v)
		}
	}
	if v := testutil.ToFloat64(pendingPurge.WithLabelValues("KIND_CSAM")); v != 0 {
		t.Errorf("pending CSAM = %v, want 0 (purged at once)", v)
	}
}
