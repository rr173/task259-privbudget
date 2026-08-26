// Package model defines the domain entities, enumerated states and shared
// error sentinels for the RPKI route-authorization verification service.
//
// The service verifies whether a BGP route announcement owns a continuous,
// unexpired RPKI authorization chain: it matches the announcement prefix
// against ROAs, checks the ROA max-length and origin ASN, then validates the
// signing certificate chain (expiry, revocation, cycle, completeness).
package model

import (
	"errors"
	"time"
)

// SnapshotStatus enumerates the lifecycle of a route snapshot (a point-in-time
// bundle of announcements, ROAs, certificates and revocation events).
type SnapshotStatus string

const (
	SnapshotReceiving SnapshotStatus = "receiving"
	SnapshotVerifying SnapshotStatus = "verifying"
	SnapshotValid     SnapshotStatus = "valid"
	SnapshotInvalid   SnapshotStatus = "invalid"
	SnapshotSealed    SnapshotStatus = "sealed"
)

// AnnouncementStatus enumerates a single route announcement's verification state.
type AnnouncementStatus string

const (
	AnnRaw          AnnouncementStatus = "raw"
	AnnMatched      AnnouncementStatus = "matched"
	AnnUnauthorized AnnouncementStatus = "unauthorized"
	AnnDuplicate    AnnouncementStatus = "duplicate"
)

// ROAStatus enumerates a Route Origin Authorization object state.
type ROAStatus string

const (
	ROAActive  ROAStatus = "active"
	ROARevoked ROAStatus = "revoked"
	ROAExpired ROAStatus = "expired"
)

// CertStatus enumerates a certificate state.
type CertStatus string

const (
	CertValid   CertStatus = "valid"
	CertRevoked CertStatus = "revoked"
	CertExpired CertStatus = "expired"
)

// ChainStatus enumerates an authorization chain (a ROA + its cert path).
type ChainStatus string

const (
	ChainCandidate ChainStatus = "candidate"
	ChainComplete  ChainStatus = "complete"
	ChainExpired   ChainStatus = "expired"
	ChainRevoked   ChainStatus = "revoked"
	ChainConflict  ChainStatus = "conflict"
)

// ConclusionStatus enumerates a published verification conclusion.
type ConclusionStatus string

const (
	ConclusionDraft      ConclusionStatus = "draft"
	ConclusionPublished  ConclusionStatus = "published"
	ConclusionSuperseded ConclusionStatus = "superseded"
)

// Shared error sentinels.
var (
	ErrNotFound           = errors.New("entity not found")
	ErrMalformedPrefix    = errors.New("malformed IP prefix")
	ErrInvalidMaxLength   = errors.New("invalid ROA max-length")
	ErrSnapshotSealed     = errors.New("snapshot is sealed and cannot be modified")
	ErrConclusionLocked   = errors.New("conclusion is published/superseded and cannot be modified")
	ErrCertChainCycle     = errors.New("certificate chain contains a cycle")
	ErrCertChainIncomplete = errors.New("certificate chain is incomplete")
	ErrDuplicateAnnounce  = errors.New("duplicate announcement within snapshot")
	ErrInvalidASN         = errors.New("invalid ASN")
	ErrInvalidTime        = errors.New("invalid time value")
)

// RouteSnapshot is a point-in-time bundle under verification.
type RouteSnapshot struct {
	ID        string         `json:"id"`
	Name      string         `json:"name"`
	Status    SnapshotStatus `json:"status"`
	CreatedAt time.Time      `json:"created_at"`
	SealedAt  *time.Time     `json:"sealed_at,omitempty"`
	Moment    *time.Time     `json:"moment,omitempty"` // frozen verification instant
}

// Announcement is a single BGP route announcement to be authorized.
type Announcement struct {
	ID          string             `json:"id"`
	SnapshotID  string             `json:"snapshot_id"`
	Prefix      string             `json:"prefix"` // CIDR, e.g. 10.0.0.0/24
	PrefixLen   int                `json:"prefix_len"`
	ASN         string             `json:"asn"`
	Status      AnnouncementStatus `json:"status"`
	Reason      string             `json:"reason,omitempty"`
	AuthPath    string             `json:"auth_path,omitempty"` // JSON-encoded chain steps
	CreatedAt   time.Time          `json:"created_at"`
	ValidatedAt *time.Time         `json:"validated_at,omitempty"`
}

// ROA is a Route Origin Authorization record.
type ROA struct {
	ID            string    `json:"id"`
	Prefix        string    `json:"prefix"` // CIDR, e.g. 10.0.0.0/16
	PrefixLen     int       `json:"prefix_len"`
	MaxLength     int       `json:"max_length"`
	ASN           string    `json:"asn"`
	SigningCertID string    `json:"signing_cert_id"`
	NotBefore     time.Time `json:"not_before"`
	NotAfter      time.Time `json:"not_after"`
	Status        ROAStatus `json:"status"`
}

// Certificate is an RPKI certificate participating in a signing chain.
type Certificate struct {
	ID            string    `json:"id"`
	SubjectKeyID  string    `json:"subject_key_id"` // unique
	IssuerKeyID   string    `json:"issuer_key_id"`
	NotBefore     time.Time `json:"not_before"`
	NotAfter      time.Time `json:"not_after"`
	IsTrustAnchor bool      `json:"is_trust_anchor"`
	Status        CertStatus `json:"status"`
}

// Revocation is a revocation event for a certificate or ROA.
type Revocation struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"` // "cert" or "roa"
	TargetID  string    `json:"target_id"`
	RevokedAt time.Time `json:"revoked_at"`
	Reason    string    `json:"reason,omitempty"`
}

// VerificationConclusion is the frozen output of a verification run.
type VerificationConclusion struct {
	ID          string           `json:"id"`
	SnapshotID  string           `json:"snapshot_id"`
	Status      ConclusionStatus `json:"status"`
	Payload     string           `json:"payload"` // JSON-encoded results
	CreatedAt   time.Time        `json:"created_at"`
	PublishedAt *time.Time       `json:"published_at,omitempty"`
}

// AuthorizationResult is a computed verdict for one announcement.
type AuthorizationResult struct {
	AnnouncementID string   `json:"announcement_id"`
	Valid          bool     `json:"valid"`
	Reason         string   `json:"reason"`
	ROAID          string   `json:"roa_id,omitempty"`
	Chain          []string `json:"chain,omitempty"` // ordered subject key ids child->root
}

// VerificationPayload is the JSON payload stored in a conclusion.
type VerificationPayload struct {
	SnapshotID string                `json:"snapshot_id"`
	Verdict    string                `json:"verdict"` // "valid" | "invalid"
	Moment     string                `json:"moment,omitempty"`
	Results    []AuthorizationResult `json:"results"`
}
