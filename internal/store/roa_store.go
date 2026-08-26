package store

import (
	"database/sql"

	"task259-rpkivalid/internal/model"
)

// ROAStore persists Route Origin Authorizations.
type ROAStore struct{ s *Store }

func (s *Store) ROAs() *ROAStore { return &ROAStore{s: s} }

func (st *ROAStore) Create(r *model.ROA) error {
	if r.ID == "" {
		r.ID = NewID("roa")
	}
	if r.Status == "" {
		r.Status = model.ROAActive
	}
	_, err := st.s.db.Exec(
		`INSERT INTO roas(id,prefix,prefix_len,max_length,asn,signing_cert_id,not_before,not_after,status)
		 VALUES(?,?,?,?,?,?,?,?,?)`,
		r.ID, r.Prefix, r.PrefixLen, r.MaxLength, r.ASN, r.SigningCertID,
		formatTime(r.NotBefore), formatTime(r.NotAfter), string(r.Status))
	return err
}

// Update changes the max-length and/or status of a ROA (used by the
// end-to-end scenario where tightening max-length flips a verdict).
func (st *ROAStore) Update(id string, maxLength int, status model.ROAStatus) error {
	_, err := st.s.db.Exec(
		`UPDATE roas SET max_length=?, status=? WHERE id=?`, maxLength, string(status), id)
	return err
}

// SetStatus flips a ROA's status (e.g. to revoked).
func (st *ROAStore) SetStatus(id string, status model.ROAStatus) error {
	_, err := st.s.db.Exec(`UPDATE roas SET status=? WHERE id=?`, string(status), id)
	return err
}

func scanROA(rows *sql.Rows) (*model.ROA, error) {
	var (
		id, prefix, asn, status, signing, nb, na string
		plen, maxlen                            int
	)
	if err := rows.Scan(&id, &prefix, &plen, &maxlen, &asn, &signing, &nb, &na, &status); err != nil {
		return nil, err
	}
	r := &model.ROA{
		ID: id, Prefix: prefix, PrefixLen: plen, MaxLength: maxlen, ASN: asn,
		SigningCertID: signing, Status: model.ROAStatus(status),
	}
	var err error
	if r.NotBefore, err = parseTime(nb); err != nil {
		return nil, err
	}
	if r.NotAfter, err = parseTime(na); err != nil {
		return nil, err
	}
	return r, nil
}

func (st *ROAStore) Get(id string) (*model.ROA, error) {
	rows, err := st.s.db.Query(
		`SELECT id,prefix,prefix_len,max_length,asn,signing_cert_id,not_before,not_after,status FROM roas WHERE id=?`, id)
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
	return scanROA(rows)
}

func (st *ROAStore) List() ([]*model.ROA, error) {
	rows, err := st.s.db.Query(
		`SELECT id,prefix,prefix_len,max_length,asn,signing_cert_id,not_before,not_after,status FROM roas ORDER BY prefix`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.ROA
	for rows.Next() {
		r, err := scanROA(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
