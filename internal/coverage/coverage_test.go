package coverage

import (
	"testing"
	"time"

	"task259-rpkivalid/internal/model"
)

func TestEndToEndMaxLength(t *testing.T) {
	now := time.Now()
	root := &model.Certificate{ID: "c-root", SubjectKeyID: "ROOT", IssuerKeyID: "ROOT", NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsTrustAnchor: true, Status: model.CertValid}
	inter := &model.Certificate{ID: "c-int", SubjectKeyID: "INT", IssuerKeyID: "ROOT", NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), Status: model.CertValid}
	byID := map[string]*model.Certificate{"c-root": root, "c-int": inter}
	bySubject := map[string]*model.Certificate{"ROOT": root, "INT": inter}

	roaTooShort := &model.ROA{ID: "roa-1", Prefix: "10.0.0.0/16", PrefixLen: 16, MaxLength: 20, ASN: "65001", SigningCertID: "c-int", NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), Status: model.ROAActive}
	ann := model.Announcement{ID: "ann-1", Prefix: "10.0.0.0/24", PrefixLen: 24, ASN: "65001"}

	res := Determine(ann, []*model.ROA{roaTooShort}, byID, bySubject, nil, nil, now)
	if res.Valid {
		t.Fatalf("expected invalid (max_length_exceeded), got %+v", res)
	}
	if res.Reason != "max_length_exceeded" {
		t.Fatalf("expected max_length_exceeded, got %s", res.Reason)
	}

	// tightening: raise max-length to 28 -> valid
	roaOK := &model.ROA{ID: "roa-1", Prefix: "10.0.0.0/16", PrefixLen: 16, MaxLength: 28, ASN: "65001", SigningCertID: "c-int", NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), Status: model.ROAActive}
	res = Determine(ann, []*model.ROA{roaOK}, byID, bySubject, nil, nil, now)
	if !res.Valid {
		t.Fatalf("expected valid after max-length raised, got %+v", res)
	}
	if res.ROAID != "roa-1" || len(res.Chain) != 2 {
		t.Fatalf("bad result: %+v", res)
	}
}

func TestNoCoveringAndASNMismatch(t *testing.T) {
	now := time.Now()
	root := &model.Certificate{ID: "c-root", SubjectKeyID: "ROOT", IssuerKeyID: "ROOT", NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsTrustAnchor: true}
	inter := &model.Certificate{ID: "c-int", SubjectKeyID: "INT", IssuerKeyID: "ROOT", NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	byID := map[string]*model.Certificate{"c-root": root, "c-int": inter}
	bySubject := map[string]*model.Certificate{"ROOT": root, "INT": inter}
	roa := &model.ROA{ID: "roa-1", Prefix: "10.0.0.0/16", PrefixLen: 16, MaxLength: 32, ASN: "65001", SigningCertID: "c-int", NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), Status: model.ROAActive}

	ann := model.Announcement{ID: "a", Prefix: "192.168.0.0/24", PrefixLen: 24, ASN: "65001"}
	if r := Determine(ann, []*model.ROA{roa}, byID, bySubject, nil, nil, now); r.Reason != "no_covering_roa" {
		t.Fatalf("expected no_covering_roa, got %s", r.Reason)
	}
	ann2 := model.Announcement{ID: "a2", Prefix: "10.0.0.0/24", PrefixLen: 24, ASN: "65002"}
	if r := Determine(ann2, []*model.ROA{roa}, byID, bySubject, nil, nil, now); r.Reason != "asn_mismatch" {
		t.Fatalf("expected asn_mismatch, got %s", r.Reason)
	}
}

// TestROANotYetInEffectMustNotAuthorize guards against a snapshot locked before
// a ROA's NotBefore being pre-authorized by that not-yet-effective ROA. The
// signing cert chain is valid at the moment, but the ROA itself has not taken
// effect yet, so the announcement must be unauthorized.
func TestROANotYetInEffectMustNotAuthorize(t *testing.T) {
	now := time.Now()
	root := &model.Certificate{ID: "c-root", SubjectKeyID: "ROOT", IssuerKeyID: "ROOT", NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(2 * time.Hour), IsTrustAnchor: true, Status: model.CertValid}
	inter := &model.Certificate{ID: "c-int", SubjectKeyID: "INT", IssuerKeyID: "ROOT", NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(2 * time.Hour), Status: model.CertValid}
	byID := map[string]*model.Certificate{"c-root": root, "c-int": inter}
	bySubject := map[string]*model.Certificate{"ROOT": root, "INT": inter}

	// ROA only becomes effective in the future; the snapshot moment is "now".
	roaNotYet := &model.ROA{ID: "roa-future", Prefix: "10.0.0.0/16", PrefixLen: 16, MaxLength: 28, ASN: "65001", SigningCertID: "c-int", NotBefore: now.Add(time.Hour), NotAfter: now.Add(2 * time.Hour), Status: model.ROAActive}
	ann := model.Announcement{ID: "ann-1", Prefix: "10.0.0.0/24", PrefixLen: 24, ASN: "65001"}

	res := Determine(ann, []*model.ROA{roaNotYet}, byID, bySubject, nil, nil, now)
	if res.Valid {
		t.Fatalf("expected not-yet-effective ROA to NOT authorize, got %+v", res)
	}
	if res.Reason != "no_covering_roa" {
		t.Fatalf("expected no_covering_roa for not-yet-effective ROA, got %s", res.Reason)
	}

	// Once the moment reaches the ROA's validity window, the same ROA authorizes.
	roaActive := &model.ROA{ID: "roa-now", Prefix: "10.0.0.0/16", PrefixLen: 16, MaxLength: 28, ASN: "65001", SigningCertID: "c-int", NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), Status: model.ROAActive}
	res = Determine(ann, []*model.ROA{roaActive}, byID, bySubject, nil, nil, now)
	if !res.Valid {
		t.Fatalf("expected effective ROA to authorize, got %+v", res)
	}

	// A ROA already past its NotAfter must also not authorize.
	roaExpired := &model.ROA{ID: "roa-past", Prefix: "10.0.0.0/16", PrefixLen: 16, MaxLength: 28, ASN: "65001", SigningCertID: "c-int", NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(-time.Hour), Status: model.ROAActive}
	res = Determine(ann, []*model.ROA{roaExpired}, byID, bySubject, nil, nil, now)
	if res.Valid {
		t.Fatalf("expected expired ROA to NOT authorize, got %+v", res)
	}
	if res.Reason != "no_covering_roa" {
		t.Fatalf("expected no_covering_roa for expired ROA, got %s", res.Reason)
	}
}
