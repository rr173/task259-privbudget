package service

import (
	"testing"
	"time"

	"task259-rpkivalid/internal/store"
)

func TestCoverageMatchesLockedSnapshotVerdict(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()
	svc := New(st)
	now := time.Now().UTC()
	root, _ := svc.AddCertificate("ROOT", "ROOT", now.Add(-time.Hour), now.Add(time.Hour), true)
	inter, _ := svc.AddCertificate("INT", root.SubjectKeyID, now.Add(-time.Hour), now.Add(time.Hour), false)
	roa, _ := svc.AddROA("10.0.0.0/16", 24, "65001", inter.ID, now.Add(-time.Hour), now.Add(time.Hour))
	snap, _ := svc.CreateSnapshot("locked")
	lockAt := now.Add(-30 * time.Minute)
	_ = svc.LockMoment(snap.ID, lockAt)
	ann, _ := svc.AddAnnouncement(snap.ID, "10.0.0.0/24", "65001")
	bulk, _ := svc.Verify(snap.ID)
	if len(bulk) != 1 || !bulk[0].Valid {
		t.Fatalf("bulk verify expected valid, got %+v", bulk)
	}
	_ = svc.RevokeROA(roa.ID, "later")
	cov, err := svc.CoverageForAnnouncement(ann.ID)
	if err != nil {
		t.Fatalf("coverage: %v", err)
	}
	if !cov.Valid || cov.Reason != "valid" {
		t.Fatalf("coverage drifted from locked snapshot verdict: %+v", cov)
	}
}
