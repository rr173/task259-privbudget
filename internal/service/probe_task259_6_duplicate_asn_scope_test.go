package service

import (
	"testing"
	"time"

	"task259-rpkivalid/internal/model"
	"task259-rpkivalid/internal/store"
)

func TestDistinctASNOnSamePrefixIsNotDuplicate(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()
	svc := New(st)
	now := time.Now().UTC()
	root, err := svc.AddCertificate("ROOT", "ROOT", now.Add(-time.Hour), now.Add(time.Hour), true)
	if err != nil {
		t.Fatalf("root: %v", err)
	}
	inter, err := svc.AddCertificate("INT", root.SubjectKeyID, now.Add(-time.Hour), now.Add(time.Hour), false)
	if err != nil {
		t.Fatalf("inter: %v", err)
	}
	if _, err := svc.AddROA("10.0.0.0/16", 24, "65002", inter.ID, now.Add(-time.Hour), now.Add(time.Hour)); err != nil {
		t.Fatalf("roa: %v", err)
	}
	snap, err := svc.CreateSnapshot("dup")
	if err != nil {
		t.Fatalf("snap: %v", err)
	}
	if _, err := svc.AddAnnouncement(snap.ID, "10.0.0.0/24", "65001"); err != nil {
		t.Fatalf("first ann: %v", err)
	}
	ann2, err := svc.AddAnnouncement(snap.ID, "10.0.0.0/24", "65002")
	if err != nil {
		t.Fatalf("second ann: %v", err)
	}
	if ann2.Status == model.AnnDuplicate {
		t.Fatalf("different origin ASN must not be flagged duplicate")
	}
	res, err := svc.Verify(snap.ID)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	for _, r := range res {
		if r.AnnouncementID == ann2.ID {
			if !r.Valid || r.Reason != "valid" {
				t.Fatalf("expected valid verdict for distinct ASN, got %+v", r)
			}
			return
		}
	}
	t.Fatalf("missing verification result for second announcement")
}
