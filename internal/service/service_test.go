package service

import (
	"testing"
	"time"

	"task259-rpkivalid/internal/store"
)

// TestRunDemo is the end-to-end integration test. It mirrors the --smoke-test
// contract: build a snapshot, tighten a ROA max-length and confirm the verdict
// flips from invalid to valid, then publish a conclusion.
func TestRunDemo(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	svc := New(st)

	now := time.Now().UTC()

	snap, err := svc.CreateSnapshot("demo-snapshot")
	if err != nil {
		t.Fatalf("create snapshot: %v", err)
	}

	root, err := svc.AddCertificate("ROOT", "ROOT", now.Add(-time.Hour), now.Add(time.Hour), true)
	if err != nil {
		t.Fatalf("add root cert: %v", err)
	}
	_ = root
	inter, err := svc.AddCertificate("INT", "ROOT", now.Add(-time.Hour), now.Add(time.Hour), false)
	if err != nil {
		t.Fatalf("add intermediate cert: %v", err)
	}

	// ROA with an overly strict max-length.
	roa, err := svc.AddROA("10.0.0.0/16", 20, "65001", inter.ID, now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatalf("add roa: %v", err)
	}

	if _, err := svc.AddAnnouncement(snap.ID, "10.0.0.0/24", "65001"); err != nil {
		t.Fatalf("add announcement: %v", err)
	}

	results, err := svc.Verify(snap.ID)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(results) != 1 || results[0].Valid {
		t.Fatalf("expected 1 invalid result, got %+v", results)
	}
	if results[0].Reason != "max_length_exceeded" {
		t.Fatalf("expected max_length_exceeded, got %s", results[0].Reason)
	}

	// Tighten the ROA: raise max-length so the /24 announcement is permitted.
	if err := svc.UpdateROA(roa.ID, 28, "active"); err != nil {
		t.Fatalf("update roa: %v", err)
	}
	results, err = svc.Verify(snap.ID)
	if err != nil {
		t.Fatalf("verify 2: %v", err)
	}
	if !results[0].Valid || results[0].Reason != "valid" {
		t.Fatalf("expected valid after tightening, got %+v", results)
	}
	if results[0].ROAID != roa.ID || len(results[0].Chain) != 2 {
		t.Fatalf("unexpected chain: %+v", results[0])
	}

	concl, err := svc.CreateConclusion(snap.ID)
	if err != nil {
		t.Fatalf("create conclusion: %v", err)
	}
	if err := svc.PublishConclusion(concl.ID); err != nil {
		t.Fatalf("publish conclusion: %v", err)
	}
	got, err := svc.GetConclusion(concl.ID)
	if err != nil {
		t.Fatalf("get conclusion: %v", err)
	}
	if got.Status != "published" {
		t.Fatalf("expected published, got %s", got.Status)
	}

	// Self-check must report no verdict drift.
	report, err := svc.SelfCheck()
	if err != nil {
		t.Fatalf("selfcheck: %v", err)
	}
	if ok, _ := report["ok"].(bool); !ok {
		t.Fatalf("selfcheck reported drift: %+v", report)
	}
}

func TestRevocationFlipsVerdict(t *testing.T) {
	st, _ := store.Open(":memory:")
	defer st.Close()
	svc := New(st)
	now := time.Now().UTC()
	snap, _ := svc.CreateSnapshot("s")
	svc.AddCertificate("ROOT", "ROOT", now.Add(-time.Hour), now.Add(time.Hour), true)
	inter, _ := svc.AddCertificate("INT", "ROOT", now.Add(-time.Hour), now.Add(time.Hour), false)
	roa, _ := svc.AddROA("10.0.0.0/16", 28, "65001", inter.ID, now.Add(-time.Hour), now.Add(time.Hour))
	svc.AddAnnouncement(snap.ID, "10.0.0.0/24", "65001")

	res, _ := svc.Verify(snap.ID)
	if !res[0].Valid {
		t.Fatalf("expected valid before revocation")
	}
	// Revoke the signing certificate -> verdict must become invalid.
	if err := svc.RevokeCertificate(inter.ID, "key compromise"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	res, _ = svc.Verify(snap.ID)
	if res[0].Valid || res[0].Reason != "cert_revoked" {
		t.Fatalf("expected cert_revoked, got %+v", res[0])
	}
	_ = roa
}
