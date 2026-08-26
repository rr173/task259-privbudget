package service

import (
	"testing"
	"time"

	"task259-rpkivalid/internal/store"
)

// TestHistoricalMomentHonorsLockAtClosingTime reproduces the bug where a
// certificate valid at the snapshot's locked moment is later re-judged as
// expired once the wall clock passes NotAfter. The signing cert is only valid
// within a window in the past (NotAfter is strictly before the live clock), so
// a time.Now()-based judgement would wrongly return cert_expired. After the
// fix, re-evaluating the snapshot must still judge it valid because the locked
// moment lies inside the cert window. A snapshot with no locked moment keeps
// using the live clock and must still surface the expired certificate.
func TestHistoricalMomentHonorsLockAtClosingTime(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	svc := New(st)

	// The cert is only valid in the past: window ended minutes ago, so the
	// live wall clock is already past NotAfter. The locked moment (now - 1h)
	// sits safely inside the window. The ROA stays active across both the
	// locked moment and the live clock so coverage passes and the verdict is
	// decided by the certificate chain.
	now := time.Now().UTC()
	lockAt := now.Add(-1 * time.Hour)
	nb := lockAt.Add(-1 * time.Hour)
	na := lockAt.Add(1 * time.Minute) // ends before "now" -> cert expired on the live clock
	roaNB := lockAt.Add(-1 * time.Hour)
	roaNA := now.Add(1 * time.Hour) // still active on the live clock

	snap, err := svc.CreateSnapshot("historical")
	if err != nil {
		t.Fatalf("create snapshot: %v", err)
	}
	if err := svc.LockMoment(snap.ID, lockAt); err != nil {
		t.Fatalf("lock moment: %v", err)
	}
	if _, err := svc.AddCertificate("ROOT", "ROOT", nb, na, true); err != nil {
		t.Fatalf("add root: %v", err)
	}
	inter, err := svc.AddCertificate("INT", "ROOT", nb, na, false)
	if err != nil {
		t.Fatalf("add inter: %v", err)
	}
	if _, err := svc.AddROA("10.0.0.0/16", 28, "65001", inter.ID, roaNB, roaNA); err != nil {
		t.Fatalf("add roa: %v", err)
	}
	if _, err := svc.AddAnnouncement(snap.ID, "10.0.0.0/24", "65001"); err != nil {
		t.Fatalf("add announcement: %v", err)
	}

	// Verify locks the verdict at the snapshot's moment: valid, because the
	// locked moment is inside the (past) cert window.
	res, err := svc.Verify(snap.ID)
	if err != nil {
		t.Fatalf("verify at lock moment: %v", err)
	}
	if !res[0].Valid || res[0].Reason != "valid" {
		t.Fatalf("expected valid at lock moment, got %+v", res[0])
	}

	// Reopen-equivalent: recompute the read-only verdict on the same store
	// (the path GET /api/verify/:id and SelfCheck use). The live clock is past
	// NotAfter, so without honoring the locked moment this would regress to
	// cert_expired. The fix keeps the historical moment -> still valid.
	again, err := svc.ComputeResults(snap.ID)
	if err != nil {
		t.Fatalf("recompute: %v", err)
	}
	if !again[0].Valid || again[0].Reason != "valid" {
		t.Fatalf("expected valid when re-evaluated at locked moment, got %+v", again[0])
	}

	// SelfCheck must report no drift: the historical verdict is stable.
	report, err := svc.SelfCheck()
	if err != nil {
		t.Fatalf("selfcheck: %v", err)
	}
	if ok, _ := report["ok"].(bool); !ok {
		t.Fatalf("selfcheck reported drift: %+v", report)
	}

	// Conversely, a snapshot with NO locked moment is judged against the live
	// clock and must still surface the now-expired certificate. ROAs are global,
	// so the historical ROA (still active on the live clock) covers this
	// announcement too; the chain stage then trips on the cert that ended at
	// na < now.
	snap2, err := svc.CreateSnapshot("live")
	if err != nil {
		t.Fatalf("create live snapshot: %v", err)
	}
	if _, err := svc.AddAnnouncement(snap2.ID, "10.0.0.0/24", "65001"); err != nil {
		t.Fatalf("add live announcement: %v", err)
	}
	live, err := svc.ComputeResults(snap2.ID)
	if err != nil {
		t.Fatalf("compute live: %v", err)
	}
	if live[0].Valid || live[0].Reason != "cert_expired" {
		t.Fatalf("expected cert_expired for live (no-moment) snapshot, got %+v", live[0])
	}
}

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
