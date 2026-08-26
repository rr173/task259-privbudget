package service

import (
	"testing"
	"time"

	"task259-rpkivalid/internal/store"
)

func TestPublishingNewConclusionSupersedesPrior(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()
	svc := New(st)
	now := time.Now().UTC()
	root, _ := svc.AddCertificate("ROOT", "ROOT", now.Add(-time.Hour), now.Add(time.Hour), true)
	inter, _ := svc.AddCertificate("INT", root.SubjectKeyID, now.Add(-time.Hour), now.Add(time.Hour), false)
	roa, _ := svc.AddROA("10.0.0.0/16", 28, "65001", inter.ID, now.Add(-time.Hour), now.Add(time.Hour))
	snap, _ := svc.CreateSnapshot("s")
	if _, err := svc.AddAnnouncement(snap.ID, "10.0.0.0/24", "65001"); err != nil {
		t.Fatalf("ann: %v", err)
	}
	if _, err := svc.Verify(snap.ID); err != nil {
		t.Fatalf("verify: %v", err)
	}
	c1, _ := svc.CreateConclusion(snap.ID)
	if err := svc.PublishConclusion(c1.ID); err != nil {
		t.Fatalf("publish1: %v", err)
	}
	if err := svc.UpdateROA(roa.ID, 20, "active"); err != nil {
		t.Fatalf("update roa: %v", err)
	}
	if _, err := svc.Verify(snap.ID); err != nil {
		t.Fatalf("verify2: %v", err)
	}
	c2, _ := svc.CreateConclusion(snap.ID)
	if err := svc.PublishConclusion(c2.ID); err != nil {
		t.Fatalf("publish2: %v", err)
	}
	got1, _ := svc.GetConclusion(c1.ID)
	if got1.Status != "superseded" {
		t.Fatalf("first conclusion should be superseded, got %s", got1.Status)
	}
	pub, err := st.Conclusions().GetPublished(snap.ID)
	if err != nil || pub.ID != c2.ID {
		t.Fatalf("active published conclusion should be latest, got %+v err=%v", pub, err)
	}
}
