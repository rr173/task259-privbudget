// Package roa implements ROA authorization classification: it finds the ROAs
// that could authorize an announcement and explains why none qualify. This is
// the "ROA 模块管理授权" business package.
package roa

import (
	"time"

	"task259-rpkivalid/internal/model"
	"task259-rpkivalid/internal/route"
)

// Classify returns the ROAs that both cover the announcement prefix (prefix
// containment), match its origin ASN, and satisfy the max-length constraint,
// given the verification moment. Only a ROA that is active and within its own
// validity window (NotBefore..NotAfter) at the moment can cover: a ROA not
// yet in effect at the moment is excluded, so a snapshot locked before the
// ROA takes effect is not pre-authorized. revokedROAs maps roa.ID -> revokedAt.
// When no ROA qualifies, a specific failure reason is returned:
//
//	no_covering_roa     – no ROA in effect at the moment covers the announcement prefix
//	asn_mismatch        – covering ROAs exist but none match the origin ASN
//	max_length_exceeded – a covering/ASN-matching ROA sets max-length < ann len
func Classify(ann model.Announcement, roas []*model.ROA, revokedROAs map[string]time.Time, moment time.Time) ([]*model.ROA, string) {
	annP, err := route.ParsePrefix(ann.Prefix)
	if err != nil {
		return nil, "malformed_prefix"
	}
	var covering []*model.ROA
	for _, r := range roas {
		revokedAt, revoked := revokedROAs[r.ID]
		if revoked && !revokedAt.After(moment) {
			continue
		}
		if r.Status != model.ROAActive && !(r.Status == model.ROARevoked && revoked && revokedAt.After(moment)) {
			continue
		}
		// A ROA only covers an announcement at the verification moment when it
		// is actually in effect: the moment must fall within [NotBefore, NotAfter].
		// A snapshot locked before the ROA's NotBefore must not be pre-authorized
		// by a ROA that has not yet taken effect.
		if !r.NotBefore.IsZero() && moment.Before(r.NotBefore) {
			continue
		}
		if !r.NotAfter.IsZero() && moment.After(r.NotAfter) {
			continue
		}
		rp, err := route.ParsePrefix(r.Prefix)
		if err != nil {
			continue
		}
		if rp.Contains(annP) {
			covering = append(covering, r)
		}
	}
	if len(covering) == 0 {
		return nil, "no_covering_roa"
	}
	var asnMatch []*model.ROA
	for _, r := range covering {
		if r.ASN == ann.ASN {
			asnMatch = append(asnMatch, r)
		}
	}
	if len(asnMatch) == 0 {
		return nil, "asn_mismatch"
	}
	var valid []*model.ROA
	for _, r := range asnMatch {
		if r.MaxLength >= ann.PrefixLen {
			valid = append(valid, r)
		}
	}
	if len(valid) == 0 {
		return nil, "max_length_exceeded"
	}
	return valid, ""
}
