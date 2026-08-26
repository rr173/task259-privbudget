package service

import (
	"testing"
	"time"

	"task259-rpkivalid/internal/store"
)

func TestROAMaxLengthUpdateAffectsVerification(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()
	svc := New(st)
	now := time.Now().UTC()
	root, _ := svc.AddCertificate("ROOT", "ROOT", now.Add(-time.Hour), now.Add(time.Hour), true)
	inter, _ := svc.AddCertificate("INT", root.SubjectKeyID, now.Add(-time.Hour), now.Add(time.Hour), false)
	roa, _ := svc.AddROA("10.0.0.0/16", 20, "65001", inter.ID, now.Add(-time.Hour), now.Add(time.Hour))
	snap, _ := svc.CreateSnapshot("s")
	if _, err := svc.AddAnnouncement(snap.ID, "10.0.0.0/24", "65001"); err != nil {
		t.Fatalf("ann: %v", err)
	}
	res, _ := svc.Verify(snap.ID)
	if res[0].Valid || res[0].Reason != "max_length_exceeded" {
		t.Fatalf("expected max_length_exceeded, got %+v", res[0])
	}
	if err := svc.UpdateROA(roa.ID, 28, "active"); err != nil {
		t.Fatalf("update: %v", err)
	}
	res, err = svc.Verify(snap.ID)
	if err != nil || !res[0].Valid {
		t.Fatalf("expected valid after max-length update, got %+v err=%v", res, err)
	}
}
