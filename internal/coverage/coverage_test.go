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
