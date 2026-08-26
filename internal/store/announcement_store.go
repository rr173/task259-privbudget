package store

import (
	"database/sql"
	"time"

	"task259-rpkivalid/internal/model"
)

// AnnouncementStore persists route announcements.
type AnnouncementStore struct{ s *Store }

func (s *Store) Announcements() *AnnouncementStore { return &AnnouncementStore{s: s} }

func (st *AnnouncementStore) Create(a *model.Announcement) error {
	if a.ID == "" {
		a.ID = NewID("ann")
	}
	if a.CreatedAt.IsZero() {
		a.CreatedAt = time.Now().UTC()
	}
	if a.Status == "" {
		a.Status = model.AnnRaw
	}
	_, err := st.s.db.Exec(
		`INSERT INTO announcements(id,snapshot_id,prefix,prefix_len,asn,status,reason,auth_path,created_at,validated_at)
		 VALUES(?,?,?,?,?,?,?,?,?,?)`,
		a.ID, a.SnapshotID, a.Prefix, a.PrefixLen, a.ASN, string(a.Status), a.Reason, a.AuthPath,
		formatTime(a.CreatedAt), nullTime(a.ValidatedAt))
	return err
}

// ExistsDuplicate reports whether an announcement with the same snapshot,
// prefix and ASN already exists (used to flag duplicates and to enforce
// idempotency of the (announcement, moment) combination).
func (st *AnnouncementStore) ExistsDuplicate(snapshotID, prefix, asn string) (bool, error) {
	var n int
	err := st.s.db.QueryRow(
		`SELECT COUNT(1) FROM announcements WHERE snapshot_id=? AND prefix=? AND asn=?`,
		snapshotID, prefix, asn).Scan(&n)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func scanAnnouncement(rows *sql.Rows) (*model.Announcement, error) {
	var (
		id, snapID, prefix, asn, status, reason, authPath, created, validated string
		plen                                                                    int
	)
	if err := rows.Scan(&id, &snapID, &prefix, &plen, &asn, &status, &reason, &authPath, &created, &validated); err != nil {
		return nil, err
	}
	a := &model.Announcement{
		ID: id, SnapshotID: snapID, Prefix: prefix, PrefixLen: plen, ASN: asn,
		Status: model.AnnouncementStatus(status), Reason: reason, AuthPath: authPath,
	}
	var err error
	if a.CreatedAt, err = parseTime(created); err != nil {
		return nil, err
	}
	if validated != "" {
		t, err := parseTime(validated)
		if err != nil {
			return nil, err
		}
		a.ValidatedAt = &t
	}
	return a, nil
}

func (st *AnnouncementStore) Get(id string) (*model.Announcement, error) {
	rows, err := st.s.db.Query(
		`SELECT id,snapshot_id,prefix,prefix_len,asn,status,reason,auth_path,created_at,validated_at
		 FROM announcements WHERE id=?`, id)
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
	return scanAnnouncement(rows)
}

func (st *AnnouncementStore) ListBySnapshot(snapshotID string) ([]*model.Announcement, error) {
	rows, err := st.s.db.Query(
		`SELECT id,snapshot_id,prefix,prefix_len,asn,status,reason,auth_path,created_at,validated_at
		 FROM announcements WHERE snapshot_id=? ORDER BY created_at`, snapshotID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.Announcement
	for rows.Next() {
		a, err := scanAnnouncement(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListAll returns every announcement across all snapshots.
func (st *AnnouncementStore) ListAll() ([]*model.Announcement, error) {
	rows, err := st.s.db.Query(
		`SELECT id,snapshot_id,prefix,prefix_len,asn,status,reason,auth_path,created_at,validated_at
		 FROM announcements ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.Announcement
	for rows.Next() {
		a, err := scanAnnouncement(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// UpdateVerification writes the verdict of a verification pass.
func (st *AnnouncementStore) UpdateVerification(id string, status model.AnnouncementStatus, reason, authPath string, at time.Time) error {
	_, err := st.s.db.Exec(
		`UPDATE announcements SET status=?, reason=?, auth_path=?, validated_at=? WHERE id=?`,
		string(status), reason, authPath, formatTime(at), id)
	return err
}
