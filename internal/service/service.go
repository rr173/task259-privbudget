// Package service is the orchestration layer. It wires the business packages
// together, enforces the snapshot/announcement/ROA/certificate/conclusion
// state machines and the concurrency boundaries required by the spec:
//
//   - multiple announcements may be written in parallel (independent inserts);
//   - verification of the same snapshot is serialized via a per-snapshot lock;
//   - sealed snapshots and published/superseded conclusions are immutable;
//   - malformed prefixes, illegal max-lengths, cert-chain cycles and revoking
//     non-existent entities are rejected.
package service

import (
	"encoding/json"
	"errors"
	"strings"
	"time"

	"task259-rpkivalid/internal/conclusion"
	"task259-rpkivalid/internal/coverage"
	"task259-rpkivalid/internal/model"
	"task259-rpkivalid/internal/route"
	"task259-rpkivalid/internal/store"
)

// Service orchestrates the RPKI verification domain.
type Service struct {
	store *store.Store
}

// New constructs a Service over a Store.
func New(s *store.Store) *Service { return &Service{store: s} }


func canonicalASN(asn string) string {
	return strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(asn)), "AS")
}

func validASN(asn string) bool {
	a := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(asn)), "AS")
	if a == "" {
		return false
	}
	for _, r := range a {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// ---- Snapshot -------------------------------------------------------------

func (s *Service) CreateSnapshot(name string) (*model.RouteSnapshot, error) {
	snap := &model.RouteSnapshot{Name: name, Status: model.SnapshotReceiving}
	if err := s.store.Snapshots().Create(snap); err != nil {
		return nil, err
	}
	return snap, nil
}

func (s *Service) GetSnapshot(id string) (*model.RouteSnapshot, error) {
	return s.store.Snapshots().Get(id)
}

func (s *Service) ListSnapshots() ([]*model.RouteSnapshot, error) {
	return s.store.Snapshots().List()
}

// LockMoment freezes the verification instant for a snapshot.
func (s *Service) LockMoment(snapshotID string, moment time.Time) error {
	snap, err := s.store.Snapshots().Get(snapshotID)
	if err != nil {
		return err
	}
	if snap.Status == model.SnapshotSealed {
		return model.ErrSnapshotSealed
	}
	return s.store.Snapshots().SetMoment(snapshotID, moment)
}

// Seal makes a snapshot immutable.
func (s *Service) Seal(snapshotID string) error {
	snap, err := s.store.Snapshots().Get(snapshotID)
	if err != nil {
		return err
	}
	if snap.Status == model.SnapshotSealed {
		return nil
	}
	return s.store.Snapshots().Seal(snapshotID, time.Now().UTC())
}

// ---- Announcement ---------------------------------------------------------

// AddAnnouncement registers a route announcement. Duplicate (snapshot,prefix,asn)
// combinations are flagged as AnnDuplicate (idempotent behaviour of the
// announcement+moment pair).
func (s *Service) AddAnnouncement(snapshotID, prefix, asn string) (*model.Announcement, error) {
	snap, err := s.store.Snapshots().Get(snapshotID)
	if err != nil {
		return nil, err
	}
	if snap.Status == model.SnapshotSealed {
		return nil, model.ErrSnapshotSealed
	}
	p, err := route.ParsePrefix(prefix)
	if err != nil {
		return nil, model.ErrMalformedPrefix
	}
	asn = canonicalASN(asn)
	if !validASN(asn) {
		return nil, model.ErrInvalidASN
	}
	dup, err := s.store.Announcements().ExistsDuplicate(snapshotID, prefix, asn)
	if err != nil {
		return nil, err
	}
	a := &model.Announcement{SnapshotID: snapshotID, Prefix: prefix, PrefixLen: p.Len, ASN: asn}
	if dup {
		a.Status = model.AnnDuplicate
	} else {
		a.Status = model.AnnRaw
	}
	if err := s.store.Announcements().Create(a); err != nil {
		return nil, err
	}
	return a, nil
}

func (s *Service) ListAnnouncements(snapshotID string) ([]*model.Announcement, error) {
	return s.store.Announcements().ListBySnapshot(snapshotID)
}

// ListAllAnnouncements returns every announcement across all snapshots.
func (s *Service) ListAllAnnouncements() ([]*model.Announcement, error) {
	return s.store.Announcements().ListAll()
}

// GetAnnouncement returns a single announcement.
func (s *Service) GetAnnouncement(id string) (*model.Announcement, error) {
	return s.store.Announcements().Get(id)
}

// ---- ROA ------------------------------------------------------------------

// AddROA registers a Route Origin Authorization. It validates the prefix,
// max-length and that the signing certificate exists.
func (s *Service) AddROA(prefix string, maxLength int, asn, signingCertID string, nb, na time.Time) (*model.ROA, error) {
	p, err := route.ParsePrefix(prefix)
	if err != nil {
		return nil, model.ErrMalformedPrefix
	}
	if err := route.ValidateMaxLength(p, maxLength); err != nil {
		return nil, err
	}
	if _, err := s.store.Certificates().Get(signingCertID); err != nil {
		return nil, errors.New("signing certificate not found")
	}
	asn = canonicalASN(asn)
	r := &model.ROA{
		Prefix: prefix, PrefixLen: p.Len, MaxLength: maxLength, ASN: asn,
		SigningCertID: signingCertID, NotBefore: nb, NotAfter: na, Status: model.ROAActive,
	}
	if err := s.store.ROAs().Create(r); err != nil {
		return nil, err
	}
	return r, nil
}

// UpdateROA changes a ROA's max-length/status (used by the end-to-end scenario).
func (s *Service) UpdateROA(id string, maxLength int, status model.ROAStatus) error {
	if maxLength < 0 {
		return model.ErrInvalidMaxLength
	}
	return s.store.ROAs().Update(id, maxLength, status)
}

func (s *Service) RevokeROA(roaID, reason string) error {
	r, err := s.store.ROAs().Get(roaID)
	if err != nil {
		return err
	}
	if r.Status == model.ROARevoked {
		return nil
	}
	if err := s.store.Revocations().Create(&model.Revocation{Kind: "roa", TargetID: roaID, Reason: reason}); err != nil {
		return err
	}
	return s.store.ROAs().SetStatus(roaID, model.ROARevoked)
}

func (s *Service) ListROAs() ([]*model.ROA, error) { return s.store.ROAs().List() }

// GetROA returns a single ROA.
func (s *Service) GetROA(id string) (*model.ROA, error) { return s.store.ROAs().Get(id) }

// ---- Certificate ----------------------------------------------------------

func (s *Service) AddCertificate(subj, iss string, nb, na time.Time, anchor bool) (*model.Certificate, error) {
	if strings.TrimSpace(subj) == "" || strings.TrimSpace(iss) == "" {
		return nil, errors.New("subject/issuer key id required")
	}
	c := &model.Certificate{
		SubjectKeyID: subj, IssuerKeyID: iss, NotBefore: nb, NotAfter: na,
		IsTrustAnchor: anchor, Status: model.CertValid,
	}
	if err := s.store.Certificates().Create(c); err != nil {
		return nil, err
	}
	return c, nil
}

func (s *Service) RevokeCertificate(certID, reason string) error {
	c, err := s.store.Certificates().Get(certID)
	if err != nil {
		return err
	}
	if c.Status == model.CertRevoked {
		return nil
	}
	if err := s.store.Revocations().Create(&model.Revocation{Kind: "cert", TargetID: certID, Reason: reason}); err != nil {
		return err
	}
	return s.store.Certificates().SetStatus(certID, model.CertRevoked)
}

func (s *Service) ListCertificates() ([]*model.Certificate, error) {
	return s.store.Certificates().List()
}

// GetCertificate returns a single certificate.
func (s *Service) GetCertificate(id string) (*model.Certificate, error) {
	return s.store.Certificates().Get(id)
}

// ---- Verification ----------------------------------------------------------

// computeResults evaluates every announcement in the snapshot without writing,
// so it can be reused by both Verify and CreateConclusion.
func (s *Service) computeResults(snapshotID string) ([]model.AuthorizationResult, error) {
	snap, err := s.store.Snapshots().Get(snapshotID)
	if err != nil {
		return nil, err
	}
	anns, err := s.store.Announcements().ListBySnapshot(snapshotID)
	if err != nil {
		return nil, err
	}
	roas, err := s.store.ROAs().List()
	if err != nil {
		return nil, err
	}
	certs, err := s.store.Certificates().List()
	if err != nil {
		return nil, err
	}
	revs, err := s.store.Revocations().List()
	if err != nil {
		return nil, err
	}
	byID := map[string]*model.Certificate{}
	bySubject := map[string]*model.Certificate{}
	for _, c := range certs {
		byID[c.ID] = c
		bySubject[c.SubjectKeyID] = c
	}
	moment := time.Now().UTC()
	if snap.Moment != nil {
		moment = *snap.Moment
	}
	revokedCerts := map[string]time.Time{}
	revokedROAs := map[string]time.Time{}
	for _, rv := range revs {
		if rv.Kind == "cert" {
			revokedCerts[rv.TargetID] = rv.RevokedAt
		} else if rv.Kind == "roa" {
			revokedROAs[rv.TargetID] = rv.RevokedAt
		}
	}
	var results []model.AuthorizationResult
	for _, a := range anns {
		if a.Status == model.AnnDuplicate {
			results = append(results, model.AuthorizationResult{
				AnnouncementID: a.ID, Valid: false, Reason: "duplicate",
			})
			continue
		}
		results = append(results, coverage.Determine(*a, roas, byID, bySubject, revokedCerts, revokedROAs, moment))
	}
	return results, nil
}

// ComputeResults evaluates the snapshot without persisting anything; it is the
// read-only counterpart used by GET /api/verify/:id.
func (s *Service) ComputeResults(snapshotID string) ([]model.AuthorizationResult, error) {
	return s.computeResults(snapshotID)
}

// CoverageForAnnouncement returns the authorization verdict for a single
// announcement (used by GET /api/coverage/:announcementId).
func (s *Service) CoverageForAnnouncement(annID string) (*model.AuthorizationResult, error) {
	a, err := s.store.Announcements().Get(annID)
	if err != nil {
		return nil, err
	}
	roas, err := s.store.ROAs().List()
	if err != nil {
		return nil, err
	}
	certs, err := s.store.Certificates().List()
	if err != nil {
		return nil, err
	}
	revs, err := s.store.Revocations().List()
	if err != nil {
		return nil, err
	}
	byID := map[string]*model.Certificate{}
	bySubject := map[string]*model.Certificate{}
	for _, c := range certs {
		byID[c.ID] = c
		bySubject[c.SubjectKeyID] = c
	}
	revokedCerts := map[string]time.Time{}
	revokedROAs := map[string]time.Time{}
	for _, rv := range revs {
		if rv.Kind == "cert" {
			revokedCerts[rv.TargetID] = rv.RevokedAt
		} else if rv.Kind == "roa" {
			revokedROAs[rv.TargetID] = rv.RevokedAt
		}
	}
	moment := time.Now().UTC()
	if snap, err := s.store.Snapshots().Get(a.SnapshotID); err == nil && snap.Moment != nil {
		moment = *snap.Moment
	}
	res := coverage.Determine(*a, roas, byID, bySubject, revokedCerts, revokedROAs, moment)
	return &res, nil
}

// Verify runs the authorization evaluation for a snapshot, persists the verdict
// per announcement and sets the snapshot's overall status. Verification of the
// same snapshot is serialized.
func (s *Service) Verify(snapshotID string) ([]model.AuthorizationResult, error) {
	snap, err := s.store.Snapshots().Get(snapshotID)
	if err != nil {
		return nil, err
	}
	if snap.Status == model.SnapshotSealed {
		return nil, model.ErrSnapshotSealed
	}
	lock := s.store.VerifyLock(snapshotID)
	lock.Lock()
	defer lock.Unlock()

	if err := s.store.Snapshots().UpdateStatus(snapshotID, model.SnapshotVerifying); err != nil {
		return nil, err
	}
	results, err := s.computeResults(snapshotID)
	if err != nil {
		return nil, err
	}
	anyInvalid := false
	for _, res := range results {
		a, err := s.store.Announcements().Get(res.AnnouncementID)
		if err != nil {
			return nil, err
		}
		status := model.AnnUnauthorized
		if res.Valid {
			status = model.AnnMatched
		}
		authPath, _ := json.Marshal(res.Chain)
		if err := s.store.Announcements().UpdateVerification(a.ID, status, res.Reason, string(authPath), time.Now().UTC()); err != nil {
			return nil, err
		}
		chainStatus := model.ChainConflict
		if res.Valid {
			chainStatus = model.ChainComplete
		}
		if err := s.store.Chains().Create(a.ID, chainStatus, res.Reason); err != nil {
			return nil, err
		}
		if !res.Valid {
			anyInvalid = true
		}
	}
	if anyInvalid {
		err = s.store.Snapshots().UpdateStatus(snapshotID, model.SnapshotInvalid)
	} else {
		err = s.store.Snapshots().UpdateStatus(snapshotID, model.SnapshotValid)
	}
	return results, err
}

// ---- Conclusion ------------------------------------------------------------

// CreateConclusion builds a draft conclusion from the latest verification.
func (s *Service) CreateConclusion(snapshotID string) (*model.VerificationConclusion, error) {
	snap, err := s.store.Snapshots().Get(snapshotID)
	if err != nil {
		return nil, err
	}
	if snap.Status == model.SnapshotSealed {
		return nil, model.ErrSnapshotSealed
	}
	if snap.Status != model.SnapshotValid && snap.Status != model.SnapshotInvalid {
		return nil, errors.New("snapshot must be verified before concluding")
	}
	results, err := s.computeResults(snapshotID)
	if err != nil {
		return nil, err
	}
	moment := time.Now().UTC()
	if snap.Moment != nil {
		moment = *snap.Moment
	}
	payload, err := conclusion.BuildPayload(snapshotID, moment, results)
	if err != nil {
		return nil, err
	}
	js, err := conclusion.MarshalPayload(payload)
	if err != nil {
		return nil, err
	}
	c := &model.VerificationConclusion{SnapshotID: snapshotID, Status: model.ConclusionDraft, Payload: js}
	if err := s.store.Conclusions().Create(c); err != nil {
		return nil, err
	}
	return c, nil
}

// PublishConclusion freezes a draft conclusion and supersedes the prior one.
func (s *Service) PublishConclusion(conclusionID string) error {
	c, err := s.store.Conclusions().Get(conclusionID)
	if err != nil {
		return err
	}
	if c.Status != model.ConclusionDraft {
		return model.ErrConclusionLocked
	}
	return s.store.Conclusions().Publish(conclusionID, c.SnapshotID, time.Now().UTC())
}

func (s *Service) GetConclusion(id string) (*model.VerificationConclusion, error) {
	return s.store.Conclusions().Get(id)
}

func (s *Service) ListConclusions() ([]*model.VerificationConclusion, error) {
	return s.store.Conclusions().List()
}


func (s *Service) computeResultsLive(snapshotID string) ([]model.AuthorizationResult, error) {
	anns, err := s.store.Announcements().ListBySnapshot(snapshotID)
	if err != nil {
		return nil, err
	}
	roas, err := s.store.ROAs().List()
	if err != nil {
		return nil, err
	}
	certs, err := s.store.Certificates().List()
	if err != nil {
		return nil, err
	}
	revs, err := s.store.Revocations().List()
	if err != nil {
		return nil, err
	}
	byID := map[string]*model.Certificate{}
	bySubject := map[string]*model.Certificate{}
	for _, c := range certs {
		byID[c.ID] = c
		bySubject[c.SubjectKeyID] = c
	}
	moment := time.Now().UTC()
	revokedCerts := map[string]time.Time{}
	revokedROAs := map[string]time.Time{}
	for _, rv := range revs {
		if rv.Kind == "cert" {
			revokedCerts[rv.TargetID] = rv.RevokedAt
		} else if rv.Kind == "roa" {
			revokedROAs[rv.TargetID] = rv.RevokedAt
		}
	}
	var results []model.AuthorizationResult
	for _, a := range anns {
		if a.Status == model.AnnDuplicate {
			results = append(results, model.AuthorizationResult{AnnouncementID: a.ID, Valid: false, Reason: "duplicate"})
			continue
		}
		results = append(results, coverage.Determine(*a, roas, byID, bySubject, revokedCerts, revokedROAs, moment))
	}
	return results, nil
}

// ---- Self-check ------------------------------------------------------------

// SelfCheck runs internal consistency checks and returns a status report.
func (s *Service) SelfCheck() (map[string]interface{}, error) {
	snaps, err := s.store.Snapshots().List()
	if err != nil {
		return nil, err
	}
	// Recompute each verified snapshot's verdict and flag drift.
	drift := 0
	for _, snap := range snaps {
		if snap.Status != model.SnapshotValid && snap.Status != model.SnapshotInvalid {
			continue
		}
		results, err := s.computeResultsLive(snap.ID)
		if err != nil {
			return nil, err
		}
		computedValid := true
		for _, r := range results {
			if !r.Valid {
				computedValid = false
				break
			}
		}
		storedValid := snap.Status == model.SnapshotValid
		if computedValid != storedValid {
			drift++
		}
	}
	return map[string]interface{}{
		"ok":            drift == 0,
		"snapshots":     len(snaps),
		"verdict_drift": drift,
	}, nil
}
