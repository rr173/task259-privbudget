package store

import (
	"database/sql"
	"time"

	"task259-rpkivalid/internal/model"
)

// SnapshotStore persists route snapshots.
type SnapshotStore struct{ s *Store }

func (s *Store) Snapshots() *SnapshotStore { return &SnapshotStore{s: s} }

func (st *SnapshotStore) Create(snap *model.RouteSnapshot) error {
	if snap.ID == "" {
		snap.ID = NewID("snap")
	}
	if snap.CreatedAt.IsZero() {
		snap.CreatedAt = time.Now().UTC()
	}
	if snap.Status == "" {
		snap.Status = model.SnapshotReceiving
	}
	_, err := st.s.db.Exec(
		`INSERT INTO snapshots(id,name,status,created_at,sealed_at,moment) VALUES(?,?,?,?,?,?)`,
		snap.ID, snap.Name, string(snap.Status), formatTime(snap.CreatedAt), nullTime(snap.SealedAt), nullTime(snap.Moment))
	return err
}

func scanSnapshot(rows *sql.Rows) (*model.RouteSnapshot, error) {
	var (
		id, name, status, created, sealed, moment string
	)
	if err := rows.Scan(&id, &name, &status, &created, &sealed, &moment); err != nil {
		return nil, err
	}
	s := &model.RouteSnapshot{ID: id, Name: name, Status: model.SnapshotStatus(status)}
	var err error
	if s.CreatedAt, err = parseTime(created); err != nil {
		return nil, err
	}
	if sealed != "" {
		t, err := parseTime(sealed)
		if err != nil {
			return nil, err
		}
		s.SealedAt = &t
	}
	if moment != "" {
		t, err := parseTime(moment)
		if err != nil {
			return nil, err
		}
		s.Moment = &t
	}
	return s, nil
}

func (st *SnapshotStore) Get(id string) (*model.RouteSnapshot, error) {
	rows, err := st.s.db.Query(
		`SELECT id,name,status,created_at,sealed_at,moment FROM snapshots WHERE id=?`, id)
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
	return scanSnapshot(rows)
}

func (st *SnapshotStore) List() ([]*model.RouteSnapshot, error) {
	rows, err := st.s.db.Query(
		`SELECT id,name,status,created_at,sealed_at,moment FROM snapshots ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.RouteSnapshot
	for rows.Next() {
		s, err := scanSnapshot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (st *SnapshotStore) UpdateStatus(id string, status model.SnapshotStatus) error {
	_, err := st.s.db.Exec(`UPDATE snapshots SET status=? WHERE id=?`, string(status), id)
	return err
}

func (st *SnapshotStore) Seal(id string, at time.Time) error {
	_, err := st.s.db.Exec(`UPDATE snapshots SET status=?, sealed_at=? WHERE id=?`,
		string(model.SnapshotSealed), formatTime(at), id)
	return err
}

// SetMoment freezes the verification instant for a snapshot.
func (st *SnapshotStore) SetMoment(id string, moment time.Time) error {
	_, err := st.s.db.Exec(`UPDATE snapshots SET moment=? WHERE id=?`, formatTime(moment), id)
	return err
}
