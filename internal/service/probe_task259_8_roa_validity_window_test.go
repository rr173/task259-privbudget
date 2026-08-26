package service

import (
	"testing"
	"time"

	"task259-rpkivalid/internal/store"
)

func TestHistoricalSnapshotIgnoresFutureROAValidityWindow(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()
	svc := New(st)
	now := time.Now().UTC()
	root, _ := svc.AddCertificate("ROOT", "ROOT", now.Add(-time.Hour), now.Add(2*time.Hour), true)
	inter, _ := svc.AddCertificate("INT", root.SubjectKeyID, now.Add(-time.Hour), now.Add(2*time.Hour), false)
	snap, _ := svc.CreateSnapshot("historical")
	lockAt := now.Add(-30 * time.Minute)
	_ = svc.LockMoment(snap.ID, lockAt)
	if _, err := svc.AddROA("10.0.0.0/16", 24, "65001", inter.ID, now.Add(30*time.Minute), now.Add(2*time.Hour)); err != nil {
		t.Fatalf("roa: %v", err)
	}
	if _, err := svc.AddAnnouncement(snap.ID, "10.0.0.0/24", "65001"); err != nil {
		t.Fatalf("ann: %v", err)
	}
	res, err := svc.Verify(snap.ID)
	if err != nil || len(res) != 1 || res[0].Valid || res[0].Reason != "no_covering_roa" {
		t.Fatalf("historical snapshot should ignore not-yet-valid ROA, got %+v err=%v", res, err)
	}
	current, _ := svc.CreateSnapshot("current")
	if err := svc.LockMoment(current.ID, now.Add(31*time.Minute)); err != nil {
		t.Fatalf("lock current: %v", err)
	}
	if _, err := svc.AddAnnouncement(current.ID, "10.0.0.0/24", "65001"); err != nil {
		t.Fatalf("ann2: %v", err)
	}
	cur, err := svc.Verify(current.ID)
	if err != nil || len(cur) != 1 || !cur[0].Valid {
		t.Fatalf("current snapshot should authorize once ROA is valid, got %+v err=%v", cur, err)
	}
}
