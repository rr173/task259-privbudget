package store

import (
	"database/sql"
	"time"

	"task259-rpkivalid/internal/model"
)

// ConclusionStore persists verification conclusions.
type ConclusionStore struct{ s *Store }

func (s *Store) Conclusions() *ConclusionStore { return &ConclusionStore{s: s} }

func (st *ConclusionStore) Create(c *model.VerificationConclusion) error {
	if c.ID == "" {
		c.ID = NewID("concl")
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().UTC()
	}
	if c.Status == "" {
		c.Status = model.ConclusionDraft
	}
	_, err := st.s.db.Exec(
		`INSERT INTO conclusions(id,snapshot_id,status,payload,created_at,published_at)
		 VALUES(?,?,?,?,?,?)`,
		c.ID, c.SnapshotID, string(c.Status), c.Payload, formatTime(c.CreatedAt), nullTime(c.PublishedAt))
	return err
}

// SupersedePublished marks any currently-published conclusion for the snapshot
// as superseded, so a new conclusion can take its place.
func (st *ConclusionStore) SupersedePublished(snapshotID string) error {
	_, err := st.s.db.Exec(
		`UPDATE conclusions SET status=? WHERE snapshot_id=? AND status=?`,
		string(model.ConclusionSuperseded), snapshotID, string(model.ConclusionPublished))
	return err
}

// Publish flips a draft conclusion to published and supersedes the prior one.
func (st *ConclusionStore) Publish(id, snapshotID string, at time.Time) error {
	if err := st.SupersedePublished(snapshotID); err != nil {
		return err
	}
	_, err := st.s.db.Exec(
		`UPDATE conclusions SET status=?, published_at=? WHERE id=?`,
		string(model.ConclusionPublished), formatTime(at), id)
	return err
}

func scanConclusion(rows *sql.Rows) (*model.VerificationConclusion, error) {
	var (
		id, snapID, status, payload, created, published string
	)
	if err := rows.Scan(&id, &snapID, &status, &payload, &created, &published); err != nil {
		return nil, err
	}
	c := &model.VerificationConclusion{
		ID: id, SnapshotID: snapID, Status: model.ConclusionStatus(status), Payload: payload,
	}
	var err error
	if c.CreatedAt, err = parseTime(created); err != nil {
		return nil, err
	}
	if published != "" {
		t, err := parseTime(published)
		if err != nil {
			return nil, err
		}
		c.PublishedAt = &t
	}
	return c, nil
}

func (st *ConclusionStore) Get(id string) (*model.VerificationConclusion, error) {
	rows, err := st.s.db.Query(
		`SELECT id,snapshot_id,status,payload,created_at,published_at FROM conclusions WHERE id=?`, id)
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
	return scanConclusion(rows)
}

// GetPublished returns the currently published conclusion for a snapshot, if any.
func (st *ConclusionStore) GetPublished(snapshotID string) (*model.VerificationConclusion, error) {
	rows, err := st.s.db.Query(
		`SELECT id,snapshot_id,status,payload,created_at,published_at FROM conclusions
		 WHERE snapshot_id=? AND status=? ORDER BY published_at DESC LIMIT 1`,
		snapshotID, string(model.ConclusionPublished))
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
	return scanConclusion(rows)
}

func (st *ConclusionStore) List() ([]*model.VerificationConclusion, error) {
	rows, err := st.s.db.Query(
		`SELECT id,snapshot_id,status,payload,created_at,published_at FROM conclusions ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.VerificationConclusion
	for rows.Next() {
		c, err := scanConclusion(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ChainStore records the authorization chain verdict for an announcement.
type ChainStore struct{ s *Store }

func (s *Store) Chains() *ChainStore { return &ChainStore{s: s} }

func (st *ChainStore) Create(annID string, status model.ChainStatus, detail string) error {
	id := NewID("chain")
	_, err := st.s.db.Exec(
		`INSERT INTO chains(id,announcement_id,status,detail,created_at) VALUES(?,?,?,?,?)`,
		id, annID, string(status), detail, formatTime(time.Now().UTC()))
	return err
}
