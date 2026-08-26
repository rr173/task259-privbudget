package service

import (
	"testing"
	"time"

	"task259-rpkivalid/internal/model"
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

// TestDuplicateDetectionRequiresMatchingASN guards against regressing the
// duplicate-announcement check: only (snapshot, prefix, asn) triples that match
// exactly are duplicates. A different ASN for the same snapshot+prefix must be
// treated as a distinct announcement and verified independently.
func TestDuplicateDetectionRequiresMatchingASN(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	svc := New(st)
	now := time.Now().UTC()
	snap, _ := svc.CreateSnapshot("dup-snapshot")
	svc.AddCertificate("ROOT", "ROOT", now.Add(-time.Hour), now.Add(time.Hour), true)
	inter, _ := svc.AddCertificate("INT", "ROOT", now.Add(-time.Hour), now.Add(time.Hour), false)
	svc.AddROA("10.0.0.0/16", 28, "65001", inter.ID, now.Add(-time.Hour), now.Add(time.Hour))

	// First announcement for 10.0.0.0/24 from ASN 65001.
	first, err := svc.AddAnnouncement(snap.ID, "10.0.0.0/24", "65001")
	if err != nil {
		t.Fatalf("add first announcement: %v", err)
	}
	if first.Status != "raw" {
		t.Fatalf("first announcement should be raw, got %s", first.Status)
	}

	// Same snapshot and prefix but a different ASN (65002) must NOT be a
	// duplicate — it is a distinct announcement that must be verified.
	second, err := svc.AddAnnouncement(snap.ID, "10.0.0.0/24", "65002")
	if err != nil {
		t.Fatalf("add second announcement: %v", err)
	}
	if second.Status != "raw" {
		t.Fatalf("different-ASN announcement must not be flagged duplicate, got %s", second.Status)
	}
	if second.ID == first.ID {
		t.Fatalf("different-ASN announcement must have a distinct id")
	}

	// The genuine duplicate — same snapshot+prefix+asn — is still flagged.
	dup, err := svc.AddAnnouncement(snap.ID, "10.0.0.0/24", "65001")
	if err != nil {
		t.Fatalf("add duplicate announcement: %v", err)
	}
	if dup.Status != "duplicate" {
		t.Fatalf("exact-triple duplicate must be flagged, got %s", dup.Status)
	}

	// Verification must treat the two distinct announcements by their own ROAs:
	// 65001 is covered (valid), 65002 has no covering ROA (invalid, but not a
	// duplicate). The exact duplicate must read "duplicate".
	results, err := svc.Verify(snap.ID)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	byAnn := map[string]model.AuthorizationResult{}
	for _, r := range results {
		byAnn[r.AnnouncementID] = r
	}
	// The original 65001 announcement is covered by a ROA -> valid.
	if r := byAnn[first.ID]; !r.Valid || r.Reason == "duplicate" {
		t.Fatalf("first (65001, covered) should verify as valid, got %+v", r)
	}
	// The different-ASN (65002) announcement has no covering ROA for that ASN
	// -> invalid, but it must NOT be folded into "duplicate".
	if r := byAnn[second.ID]; r.Valid || r.Reason == "duplicate" {
		t.Fatalf("second (different ASN) must be verified, not treated as duplicate, got %+v", r)
	}
	// The exact-triple duplicate is flagged duplicate.
	if r := byAnn[dup.ID]; r.Valid || r.Reason != "duplicate" {
		t.Fatalf("exact-triple duplicate must verify as duplicate, got %+v", r)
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
