package service

import (
	"testing"
	"time"

	"task259-rpkivalid/internal/store"
)

func TestHistoricalSnapshotIgnoresLaterCertificateRevocation(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	svc := New(st)

	before := time.Now().UTC()
	root, err := svc.AddCertificate("ROOT", "ROOT", before.Add(-time.Hour), before.Add(time.Hour), true)
	if err != nil {
		t.Fatalf("add root: %v", err)
	}
	inter, err := svc.AddCertificate("INT", root.SubjectKeyID, before.Add(-time.Hour), before.Add(time.Hour), false)
	if err != nil {
		t.Fatalf("add intermediate: %v", err)
	}
	if _, err := svc.AddROA("10.0.0.0/16", 24, "65001", inter.ID, before.Add(-time.Hour), before.Add(time.Hour)); err != nil {
		t.Fatalf("add roa: %v", err)
	}

	historical, err := svc.CreateSnapshot("historical")
	if err != nil {
		t.Fatalf("create historical snapshot: %v", err)
	}
	if err := svc.LockMoment(historical.ID, before.Add(-time.Minute)); err != nil {
		t.Fatalf("lock historical moment: %v", err)
	}
	if _, err := svc.AddAnnouncement(historical.ID, "10.0.0.0/24", "65001"); err != nil {
		t.Fatalf("add historical announcement: %v", err)
	}
	initial, err := svc.Verify(historical.ID)
	if err != nil {
		t.Fatalf("initial historical verify: %v", err)
	}
	if len(initial) != 1 || !initial[0].Valid || initial[0].Reason != "valid" {
		t.Fatalf("expected valid result before revocation, got %+v", initial)
	}

	interROA, err := svc.AddCertificate("INT-ROA", root.SubjectKeyID, before.Add(-time.Hour), before.Add(time.Hour), false)
	if err != nil {
		t.Fatalf("add roa intermediate: %v", err)
	}
	roaOnly, err := svc.AddROA("10.1.0.0/16", 24, "65001", interROA.ID, before.Add(-time.Hour), before.Add(time.Hour))
	if err != nil {
		t.Fatalf("add second roa: %v", err)
	}
	historicalROA, err := svc.CreateSnapshot("historical-roa")
	if err != nil {
		t.Fatalf("create historical roa snapshot: %v", err)
	}
	if err := svc.LockMoment(historicalROA.ID, before.Add(-time.Minute)); err != nil {
		t.Fatalf("lock historical roa moment: %v", err)
	}
	if _, err := svc.AddAnnouncement(historicalROA.ID, "10.1.0.0/24", "65001"); err != nil {
		t.Fatalf("add historical roa announcement: %v", err)
	}
	if result, err := svc.Verify(historicalROA.ID); err != nil || len(result) != 1 || !result[0].Valid {
		t.Fatalf("expected historical roa result to be valid, result=%+v err=%v", result, err)
	}
	if err := svc.RevokeROA(roaOnly.ID, "withdrawn"); err != nil {
		t.Fatalf("revoke roa: %v", err)
	}
	if result, err := svc.Verify(historicalROA.ID); err != nil || len(result) != 1 || !result[0].Valid {
		t.Fatalf("historical roa changed after later revocation: result=%+v err=%v", result, err)
	}
	currentROA, err := svc.CreateSnapshot("current-roa")
	if err != nil {
		t.Fatalf("create current roa snapshot: %v", err)
	}
	if _, err := svc.AddAnnouncement(currentROA.ID, "10.1.0.0/24", "65001"); err != nil {
		t.Fatalf("add current roa announcement: %v", err)
	}
	if result, err := svc.Verify(currentROA.ID); err != nil || len(result) != 1 || result[0].Valid || result[0].Reason != "no_covering_roa" {
		t.Fatalf("current snapshot did not observe roa revocation: result=%+v err=%v", result, err)
	}

	if err := svc.RevokeCertificate(inter.ID, "key compromise"); err != nil {
		t.Fatalf("revoke intermediate: %v", err)
	}

	historicalAgain, err := svc.Verify(historical.ID)
	if err != nil {
		t.Fatalf("reverify historical snapshot: %v", err)
	}
	if len(historicalAgain) != 1 || !historicalAgain[0].Valid || historicalAgain[0].Reason != "valid" {
		t.Fatalf("historical snapshot changed after later revocation: %+v", historicalAgain)
	}

	current, err := svc.CreateSnapshot("current")
	if err != nil {
		t.Fatalf("create current snapshot: %v", err)
	}
	if _, err := svc.AddAnnouncement(current.ID, "10.0.0.0/24", "65001"); err != nil {
		t.Fatalf("add current announcement: %v", err)
	}
	currentResult, err := svc.Verify(current.ID)
	if err != nil {
		t.Fatalf("verify current snapshot: %v", err)
	}
	if len(currentResult) != 1 || currentResult[0].Valid || currentResult[0].Reason != "cert_revoked" {
		t.Fatalf("current snapshot did not observe revocation: %+v", currentResult)
	}
}
