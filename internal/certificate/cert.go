// Package certificate implements RPKI signing-chain validation: expiry,
// revocation, incompleteness and cycle checks. This is the "证书模块验证链"
// business package.
package certificate

import (
	"fmt"
	"time"

	"task259-rpkivalid/internal/model"
)

// VerifyError carries the failure kind so callers can map it to a stable
// authorization reason.
type VerifyError struct {
	Kind string // cert_expired | cert_revoked | chain_incomplete | chain_cycle
	Msg  string
}

func (e *VerifyError) Error() string { return fmt.Sprintf("%s: %s", e.Kind, e.Msg) }

// ValidateChain walks the signing chain starting at startCertID, following
// issuer_key_id -> subject_key_id up to a trust anchor. It enforces expiry,
// revocation, incompleteness and cycle constraints at the given moment.
//
// byID indexes certificates by their primary ID; bySubject indexes them by
// subject_key_id (used to resolve the issuer of each certificate). The returned
// slice lists subject key ids ordered child -> root.
// ValidateChain preserves the original boolean revocation API for callers that
// do not have historical event timestamps. New verification paths should use
// ValidateChainAt so a future revocation cannot affect an earlier moment.
func ValidateChain(startCertID string, byID map[string]*model.Certificate, bySubject map[string]*model.Certificate, revoked map[string]bool, moment time.Time) ([]string, error) {
	active := make(map[string]time.Time, len(revoked))
	for id, isRevoked := range revoked {
		if isRevoked {
			active[id] = time.Time{}
		}
	}
	return ValidateChainAt(startCertID, byID, bySubject, active, moment)
}

// ValidateChainAt validates a chain against revocations known at their event
// times. A revocation is effective only when its timestamp is not after the
// requested verification moment. Every certificate on the path — the leaf
// signing certificate and each intermediate up to the trust anchor — must be
// unrevoked (and unexpired); a revoked intermediate invalidates the whole
// authorization even when the leaf itself is still valid.
func ValidateChainAt(startCertID string, byID map[string]*model.Certificate, bySubject map[string]*model.Certificate, revoked map[string]time.Time, moment time.Time) ([]string, error) {
	if startCertID == "" {
		return nil, &VerifyError{"chain_incomplete", "missing signing certificate"}
	}
	cur, ok := byID[startCertID]
	if !ok {
		return nil, &VerifyError{"chain_incomplete", "signing certificate not found"}
	}
	visited := map[string]bool{}
	steps := []string{}
	for i := 0; i <= len(byID); i++ {
		if visited[cur.ID] {
			return steps, &VerifyError{"chain_cycle", "certificate chain contains a cycle"}
		}
		visited[cur.ID] = true
		// Revocation applies to every link on the path: a revoked intermediate
		// breaks the chain just as a revoked leaf does, regardless of whether
		// the leaf signing certificate itself is still valid.
		if revokedAt, ok := revoked[cur.ID]; ok && !revokedAt.After(moment) {
			return steps, &VerifyError{"cert_revoked", "certificate is revoked"}
		}
		if moment.Before(cur.NotBefore) || moment.After(cur.NotAfter) {
			return steps, &VerifyError{"cert_expired", "certificate expired at verification moment"}
		}
		steps = append(steps, cur.SubjectKeyID)
		if cur.IsTrustAnchor {
			return steps, nil
		}
		parent, ok := bySubject[cur.IssuerKeyID]
		if !ok {
			return steps, &VerifyError{"chain_incomplete", "chain does not reach a trust anchor"}
		}
		cur = parent
	}
	return steps, &VerifyError{"chain_incomplete", "chain too long"}
}
