package service

import (
	"testing"
	"time"

	"task259-rpkivalid/internal/store"
)

func TestHistoricalSnapshotIgnoresLaterCertificateExpiry(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()
	svc := New(st)
	now := time.Now().UTC()
	root, err := svc.AddCertificate("ROOT", "ROOT", now.Add(-2*time.Hour), now.Add(5*time.Second), true)
	if err != nil {
		t.Fatalf("root: %v", err)
	}
	inter, err := svc.AddCertificate("INT", root.SubjectKeyID, now.Add(-2*time.Hour), now.Add(5*time.Second), false)
	if err != nil {
		t.Fatalf("inter: %v", err)
	}
	if _, err := svc.AddROA("10.0.0.0/16", 24, "65001", inter.ID, now.Add(-2*time.Hour), now.Add(time.Hour)); err != nil {
		t.Fatalf("roa: %v", err)
	}
	snap, err := svc.CreateSnapshot("historical")
	if err != nil {
		t.Fatalf("snap: %v", err)
	}
	lockAt := now.Add(-time.Hour)
	if err := svc.LockMoment(snap.ID, lockAt); err != nil {
		t.Fatalf("lock: %v", err)
	}
	if _, err := svc.AddAnnouncement(snap.ID, "10.0.0.0/24", "65001"); err != nil {
		t.Fatalf("ann: %v", err)
	}
	res, err := svc.Verify(snap.ID)
	if err != nil || len(res) != 1 || !res[0].Valid {
		t.Fatalf("expected valid at lock moment, got %+v err=%v", res, err)
	}
	time.Sleep(6 * time.Second)
	again, err := svc.Verify(snap.ID)
	if err != nil || len(again) != 1 || !again[0].Valid {
		t.Fatalf("historical snapshot changed after cert expiry wall clock: %+v err=%v", again, err)
	}
}
