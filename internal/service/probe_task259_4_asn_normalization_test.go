package service

import (
	"testing"
	"time"

	"task259-rpkivalid/internal/store"
)

func TestASPrefixNormalizationMatchesROA(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()
	svc := New(st)
	now := time.Now().UTC()
	root, _ := svc.AddCertificate("ROOT", "ROOT", now.Add(-time.Hour), now.Add(time.Hour), true)
	inter, _ := svc.AddCertificate("INT", root.SubjectKeyID, now.Add(-time.Hour), now.Add(time.Hour), false)
	if _, err := svc.AddROA("10.0.0.0/16", 24, "65001", inter.ID, now.Add(-time.Hour), now.Add(time.Hour)); err != nil {
		t.Fatalf("roa: %v", err)
	}
	snap, _ := svc.CreateSnapshot("s")
	if _, err := svc.AddAnnouncement(snap.ID, "10.0.0.0/24", "AS65001"); err != nil {
		t.Fatalf("ann: %v", err)
	}
	res, err := svc.Verify(snap.ID)
	if err != nil || len(res) != 1 || !res[0].Valid {
		t.Fatalf("expected AS65001 to match ROA 65001, got %+v err=%v", res, err)
	}
}
