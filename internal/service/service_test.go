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

// TestRevocationDoesNotRetroactivelyInvalidateLockedSnapshot reproduces the
// historical-revalidation bug: a security engineer locks the verification
// moment and completes validation while the route is still authorized; the
// signing certificate is revoked only afterwards. Re-verifying that historical
// snapshot must keep its original "valid" verdict, because the revocation had
// not yet happened at the locked moment. A real-time coverage query (no locked
// moment) must still recognise the revocation.
func TestRevocationDoesNotRetroactivelyInvalidateLockedSnapshot(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	svc := New(st)
	now := time.Now().UTC()

	snap, err := svc.CreateSnapshot("historical")
	if err != nil {
		t.Fatalf("create snapshot: %v", err)
	}
	svc.AddCertificate("ROOT", "ROOT", now.Add(-2*time.Hour), now.Add(2*time.Hour), true)
	inter, _ := svc.AddCertificate("INT", "ROOT", now.Add(-2*time.Hour), now.Add(2*time.Hour), false)
	roa, _ := svc.AddROA("10.0.0.0/16", 28, "65001", inter.ID, now.Add(-2*time.Hour), now.Add(2*time.Hour))
	if _, err := svc.AddAnnouncement(snap.ID, "10.0.0.0/24", "65001"); err != nil {
		t.Fatalf("add announcement: %v", err)
	}

	// Lock the verification moment five minutes in the past, then verify there.
	lockedMoment := now.Add(-5 * time.Minute)
	if err := svc.LockMoment(snap.ID, lockedMoment); err != nil {
		t.Fatalf("lock moment: %v", err)
	}
	res, err := svc.Verify(snap.ID)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(res) != 1 || !res[0].Valid {
		t.Fatalf("expected valid at locked moment before revocation, got %+v", res)
	}

	// Now revoke the signing certificate (RevokedAt ~= now, strictly after the
	// locked moment) and re-run verification of the same historical snapshot.
	if err := svc.RevokeCertificate(inter.ID, "key compromise"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	res, err = svc.Verify(snap.ID)
	if err != nil {
		t.Fatalf("re-verify: %v", err)
	}
	if len(res) != 1 {
		t.Fatalf("expected one result, got %+v", res)
	}
	if !res[0].Valid {
		t.Fatalf("historical (locked-before-revocation) snapshot must stay valid, got %+v", res[0])
	}

	// Read-only recompute and per-announcement coverage must agree for the
	// historical moment, while a real-time query (fresh snapshot, no moment)
	// must still see the revocation.
	computed, err := svc.ComputeResults(snap.ID)
	if err != nil {
		t.Fatalf("compute: %v", err)
	}
	if !computed[0].Valid {
		t.Fatalf("ComputeResults must keep locked-moment verdict valid, got %+v", computed[0])
	}

	// Real-time: a snapshot with no locked moment validates at now, where the
	// revocation is in effect.
	liveSnap, _ := svc.CreateSnapshot("live")
	svc.AddAnnouncement(liveSnap.ID, "10.0.0.0/24", "65001")
	liveRes, err := svc.Verify(liveSnap.ID)
	if err != nil {
		t.Fatalf("live verify: %v", err)
	}
	if liveRes[0].Valid || liveRes[0].Reason != "cert_revoked" {
		t.Fatalf("real-time verification must recognise the revocation, got %+v", liveRes[0])
	}
	_ = roa
}

// TestRevocationMapsBoundary checks the exact moment semantics: a revocation
// is in effect at and after its RevokedAt, and excluded strictly before it.
func TestRevocationMapsBoundary(t *testing.T) {
	revokeAt := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	revs := []*model.Revocation{
		{ID: "r1", Kind: "cert", TargetID: "c-old", RevokedAt: revokeAt.Add(-time.Hour)},
		{ID: "r2", Kind: "cert", TargetID: "c-now", RevokedAt: revokeAt},
		{ID: "r3", Kind: "roa", TargetID: "roa-future", RevokedAt: revokeAt.Add(time.Hour)},
	}

	// One minute before the boundary revocation: only the old one applies.
	certs, roas := revocationMaps(revs, revokeAt.Add(-time.Minute))
	if !certs["c-old"] || certs["c-now"] || len(certs) != 1 || len(roas) != 0 {
		t.Fatalf("before boundary: certs=%v roas=%v", certs, roas)
	}

	// Exactly at the boundary: the now-revoked cert also applies; the future
	// ROA revocation still does not.
	certs, roas = revocationMaps(revs, revokeAt)
	if !certs["c-old"] || !certs["c-now"] || len(certs) != 2 || roas["roa-future"] || len(roas) != 0 {
		t.Fatalf("at boundary: certs=%v roas=%v", certs, roas)
	}

	// After the boundary: everything is in effect.
	certs, roas = revocationMaps(revs, revokeAt.Add(time.Hour))
	if !certs["c-old"] || !certs["c-now"] || len(certs) != 2 || !roas["roa-future"] || len(roas) != 1 {
		t.Fatalf("after boundary: certs=%v roas=%v", certs, roas)
	}
}
