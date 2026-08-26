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
// given the verification moment. revokedROAs maps roa.ID -> true when revoked;
// the caller is expected to have time-filtered it so it only contains
// revocations that have taken effect at or before the verification moment
// (revoking a ROA later must not retroactively invalidate a snapshot locked
// earlier). When no ROA qualifies, a specific failure reason is returned:
//
//	no_covering_roa   – no ROA prefix contains the announcement
//	asn_mismatch      – covering ROAs exist but none match the origin ASN
//	max_length_exceeded – a covering/ASN-matching ROA sets max-length < ann len
func Classify(ann model.Announcement, roas []*model.ROA, revokedROAs map[string]bool, moment time.Time) ([]*model.ROA, string) {
	annP, err := route.ParsePrefix(ann.Prefix)
	if err != nil {
		return nil, "malformed_prefix"
	}
	var covering []*model.ROA
	for _, r := range roas {
		if revokedROAs[r.ID] {
			continue
		}
		if moment.Before(r.NotBefore) || moment.After(r.NotAfter) {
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
