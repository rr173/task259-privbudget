// Package coverage decides whether an announcement owns a valid RPKI
// authorization: it combines ROA classification with certificate-chain
// validation and the max-length constraint. This is the "覆盖模块判断长度"
// business package.
package coverage

import (
	"time"

	"task259-rpkivalid/internal/certificate"
	"task259-rpkivalid/internal/model"
	"task259-rpkivalid/internal/roa"
)

// Result is the authorization decision for one announcement. It is an alias of
// model.AuthorizationResult so the conclusion package can persist it directly.
type Result = model.AuthorizationResult

// Determine computes the authorization verdict for an announcement against the
// full ROA / certificate / revocation state at the verification moment.
//
// The decision proceeds in two stages:
//  1. roa.Classify narrows candidates by prefix containment, ASN match and
//     max-length; a non-empty reason here is returned as the verdict.
//  2. for each candidate ROA, certificate.ValidateChain is run; the first ROA
//     with a complete, unexpired, unrevoked chain yields a valid verdict,
//     otherwise the chain failure kind becomes the verdict reason.
func Determine(ann model.Announcement, allROAs []*model.ROA, byID, bySubject map[string]*model.Certificate, revokedCerts, revokedROAs map[string]time.Time, moment time.Time) Result {
	candidates, reason := roa.Classify(ann, allROAs, revokedROAs, moment)
	if reason != "" {
		return Result{AnnouncementID: ann.ID, Valid: false, Reason: reason}
	}
	certReason := "chain_incomplete"
	for _, r := range candidates {
		steps, err := certificate.ValidateChainAt(r.SigningCertID, byID, bySubject, revokedCerts, moment)
		if err == nil {
			return Result{AnnouncementID: ann.ID, Valid: true, Reason: "valid", ROAID: r.ID, Chain: steps}
		}
		if ve, ok := err.(*certificate.VerifyError); ok {
			certReason = ve.Kind
		}
	}
	return Result{AnnouncementID: ann.ID, Valid: false, Reason: certReason}
}
