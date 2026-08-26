package certificate

import (
	"testing"
	"time"

	"task259-rpkivalid/internal/model"
)

func mkCert(id, subj, iss string, anchor bool, nb, na time.Time) *model.Certificate {
	return &model.Certificate{
		ID: id, SubjectKeyID: subj, IssuerKeyID: iss,
		NotBefore: nb, NotAfter: na, IsTrustAnchor: anchor, Status: model.CertValid,
	}
}

func buildMaps(certs ...*model.Certificate) (map[string]*model.Certificate, map[string]*model.Certificate) {
	byID := map[string]*model.Certificate{}
	bySubject := map[string]*model.Certificate{}
	for _, c := range certs {
		byID[c.ID] = c
		bySubject[c.SubjectKeyID] = c
	}
	return byID, bySubject
}

func TestValidChain(t *testing.T) {
	now := time.Now()
	root := mkCert("c-root", "ROOT", "ROOT", true, now.Add(-time.Hour), now.Add(time.Hour))
	inter := mkCert("c-int", "INT", "ROOT", false, now.Add(-time.Hour), now.Add(time.Hour))
	byID, bySubject := buildMaps(root, inter)
	steps, err := ValidateChain("c-int", byID, bySubject, nil, now)
	if err != nil {
		t.Fatalf("expected valid chain: %v", err)
	}
	if len(steps) != 2 || steps[0] != "INT" || steps[1] != "ROOT" {
		t.Fatalf("bad steps: %v", steps)
	}
}

func TestExpired(t *testing.T) {
	now := time.Now()
	root := mkCert("c-root", "ROOT", "ROOT", true, now.Add(-time.Hour), now.Add(time.Hour))
	inter := mkCert("c-int", "INT", "ROOT", false, now.Add(-2*time.Hour), now.Add(-time.Hour)) // expired
	byID, bySubject := buildMaps(root, inter)
	_, err := ValidateChain("c-int", byID, bySubject, nil, now)
	if err == nil {
		t.Fatal("expected expired error")
	}
	if ve, ok := err.(*VerifyError); !ok || ve.Kind != "cert_expired" {
		t.Fatalf("expected cert_expired, got %v", err)
	}
}

func TestRevoked(t *testing.T) {
	now := time.Now()
	root := mkCert("c-root", "ROOT", "ROOT", true, now.Add(-time.Hour), now.Add(time.Hour))
	inter := mkCert("c-int", "INT", "ROOT", false, now.Add(-time.Hour), now.Add(time.Hour))
	byID, bySubject := buildMaps(root, inter)
	revoked := map[string]bool{"c-root": true}
	_, err := ValidateChain("c-int", byID, bySubject, revoked, now)
	if err == nil || err.(*VerifyError).Kind != "cert_revoked" {
		t.Fatalf("expected cert_revoked, got %v", err)
	}
}

// TestRevokedIntermediate verifies that revoking a certificate anywhere along
// the chain — not just the leaf signing certificate — invalidates the
// authorization. The leaf (c-int) is left valid; the intermediate above it
// (c-mid) is revoked. The verdict must still be cert_revoked.
func TestRevokedIntermediate(t *testing.T) {
	now := time.Now()
	root := mkCert("c-root", "ROOT", "ROOT", true, now.Add(-time.Hour), now.Add(time.Hour))
	mid := mkCert("c-mid", "MID", "ROOT", false, now.Add(-time.Hour), now.Add(time.Hour))
	leaf := mkCert("c-int", "INT", "MID", false, now.Add(-time.Hour), now.Add(time.Hour))
	byID, bySubject := buildMaps(root, mid, leaf)

	// Leaf is valid on its own; only the intermediate MID is revoked.
	if _, err := ValidateChain("c-int", byID, bySubject, map[string]bool{}, now); err != nil {
		t.Fatalf("expected valid chain without revocation, got %v", err)
	}

	revoked := map[string]bool{"c-mid": true}
	steps, err := ValidateChain("c-int", byID, bySubject, revoked, now)
	if err == nil || err.(*VerifyError).Kind != "cert_revoked" {
		t.Fatalf("expected cert_revoked for revoked intermediate, got %v", err)
	}
	// Steps collected before the revoked intermediate was reached must be
	// returned so callers can still inspect the partial path.
	if len(steps) == 0 || steps[0] != "INT" {
		t.Fatalf("expected partial chain starting at INT, got %v", steps)
	}
}

func TestIncomplete(t *testing.T) {
	now := time.Now()
	inter := mkCert("c-int", "INT", "MISSING", false, now.Add(-time.Hour), now.Add(time.Hour))
	byID, bySubject := buildMaps(inter)
	_, err := ValidateChain("c-int", byID, bySubject, nil, now)
	if err == nil || err.(*VerifyError).Kind != "chain_incomplete" {
		t.Fatalf("expected chain_incomplete, got %v", err)
	}
}

func TestCycle(t *testing.T) {
	now := time.Now()
	a := mkCert("c-a", "A", "B", false, now.Add(-time.Hour), now.Add(time.Hour))
	b := mkCert("c-b", "B", "A", false, now.Add(-time.Hour), now.Add(time.Hour))
	byID, bySubject := buildMaps(a, b)
	_, err := ValidateChain("c-a", byID, bySubject, nil, now)
	if err == nil || err.(*VerifyError).Kind != "chain_cycle" {
		t.Fatalf("expected chain_cycle, got %v", err)
	}
}
