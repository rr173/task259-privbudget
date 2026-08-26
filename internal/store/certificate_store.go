package store

import (
	"database/sql"
	"time"

	"task259-rpkivalid/internal/model"
)

// CertificateStore persists RPKI certificates.
type CertificateStore struct{ s *Store }

func (s *Store) Certificates() *CertificateStore { return &CertificateStore{s: s} }

func (st *CertificateStore) Create(c *model.Certificate) error {
	if c.ID == "" {
		c.ID = NewID("cert")
	}
	if c.Status == "" {
		c.Status = model.CertValid
	}
	anchor := 0
	if c.IsTrustAnchor {
		anchor = 1
	}
	_, err := st.s.db.Exec(
		`INSERT INTO certificates(id,subject_key_id,issuer_key_id,not_before,not_after,is_trust_anchor,status)
		 VALUES(?,?,?,?,?,?,?)`,
		c.ID, c.SubjectKeyID, c.IssuerKeyID, formatTime(c.NotBefore), formatTime(c.NotAfter), anchor, string(c.Status))
	return err
}

func (st *CertificateStore) Get(id string) (*model.Certificate, error) {
	rows, err := st.s.db.Query(
		`SELECT id,subject_key_id,issuer_key_id,not_before,not_after,is_trust_anchor,status FROM certificates WHERE id=?`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return nil, err
		}
		return nil, model.ErrNotFound
	}
	return scanCertificate(rows)
}

// List returns all certificates (used to build the chain-resolution map).
func (st *CertificateStore) List() ([]*model.Certificate, error) {
	rows, err := st.s.db.Query(
		`SELECT id,subject_key_id,issuer_key_id,not_before,not_after,is_trust_anchor,status FROM certificates`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.Certificate
	for rows.Next() {
		c, err := scanCertificate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func scanCertificate(rows *sql.Rows) (*model.Certificate, error) {
	var (
		id, subj, iss, nb, na, status string
		anchor                       int
	)
	if err := rows.Scan(&id, &subj, &iss, &nb, &na, &anchor, &status); err != nil {
		return nil, err
	}
	c := &model.Certificate{
		ID: id, SubjectKeyID: subj, IssuerKeyID: iss,
		IsTrustAnchor: anchor == 1, Status: model.CertStatus(status),
	}
	var err error
	if c.NotBefore, err = parseTime(nb); err != nil {
		return nil, err
	}
	if c.NotAfter, err = parseTime(na); err != nil {
		return nil, err
	}
	return c, nil
}

// SetStatus flips a certificate's status (revoke / expire).
func (st *CertificateStore) SetStatus(id string, status model.CertStatus) error {
	_, err := st.s.db.Exec(`UPDATE certificates SET status=? WHERE id=?`, string(status), id)
	return err
}

// RevocationStore persists revocation events for certs and ROAs.
type RevocationStore struct{ s *Store }

func (s *Store) Revocations() *RevocationStore { return &RevocationStore{s: s} }

func (st *RevocationStore) Create(r *model.Revocation) error {
	if r.ID == "" {
		r.ID = NewID("rev")
	}
	if r.RevokedAt.IsZero() {
		r.RevokedAt = time.Now().UTC()
	}
	_, err := st.s.db.Exec(
		`INSERT INTO revocations(id,kind,target_id,revoked_at,reason) VALUES(?,?,?,?,?)`,
		r.ID, r.Kind, r.TargetID, formatTime(r.RevokedAt), r.Reason)
	return err
}

// List returns all revocation events.
func (st *RevocationStore) List() ([]*model.Revocation, error) {
	rows, err := st.s.db.Query(
		`SELECT id,kind,target_id,revoked_at,reason FROM revocations`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.Revocation
	for rows.Next() {
		var id, kind, target, revoked, reason string
		if err := rows.Scan(&id, &kind, &target, &revoked, &reason); err != nil {
			return nil, err
		}
		rv := &model.Revocation{ID: id, Kind: kind, TargetID: target, Reason: reason}
		t, err := parseTime(revoked)
		if err != nil {
			return nil, err
		}
		rv.RevokedAt = t
		out = append(out, rv)
	}
	return out, rows.Err()
}
