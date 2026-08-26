package service

import (
	"testing"
	"time"

	"task259-rpkivalid/internal/store"
)

func TestSelfCheckAfterReverificationReportsNoDrift(t *testing.T) {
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
	if _, err := svc.Verify(snap.ID); err != nil {
		t.Fatalf("verify: %v", err)
	}
	time.Sleep(6 * time.Second)
	report, err := svc.SelfCheck()
	if err != nil {
		t.Fatalf("selfcheck: %v", err)
	}
	if ok, _ := report["ok"].(bool); !ok {
		t.Fatalf("selfcheck reported drift after historical reverification: %+v", report)
	}
}
