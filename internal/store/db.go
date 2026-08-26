// Package store implements SQLite persistence for the RPKI verification
// service. It owns the schema migration, id generation, and the per-entity
// CRUD stores. All writes go through a single *sql.DB opened with WAL so the
// dataset survives process restart (the --smoke-test contract relies on this).
package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// Store is the persistence hub. It is safe for concurrent use; verification of
// the same snapshot is serialized via per-snapshot locks (see VerifyLock).
type Store struct {
	db *sql.DB
	mu sync.Map // snapshotID -> *sync.Mutex
}

// Open opens (creating if necessary) the SQLite database at path and runs the
// schema migration. The path may be ":memory:" for tests, or a file path for
// real persistence / restart-recovery checks.
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`PRAGMA journal_mode=WAL;`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("set wal: %w", err)
	}
	if _, err := db.Exec(`PRAGMA foreign_keys=ON;`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("fk on: %w", err)
	}
	if err := Migrate(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return &Store{db: db}, nil
}

// DB exposes the underlying handle (used by tests and transaction helpers).
func (s *Store) DB() *sql.DB { return s.db }

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Migrate creates all tables and indexes if they do not exist.
func Migrate(db *sql.DB) error {
	schema := `
CREATE TABLE IF NOT EXISTS snapshots (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  status TEXT NOT NULL,
  created_at TEXT NOT NULL,
  sealed_at TEXT,
  moment TEXT
);
CREATE TABLE IF NOT EXISTS announcements (
  id TEXT PRIMARY KEY,
  snapshot_id TEXT NOT NULL,
  prefix TEXT NOT NULL,
  prefix_len INTEGER NOT NULL,
  asn TEXT NOT NULL,
  status TEXT NOT NULL,
  reason TEXT,
  auth_path TEXT,
  created_at TEXT NOT NULL,
  validated_at TEXT
);
CREATE TABLE IF NOT EXISTS roas (
  id TEXT PRIMARY KEY,
  prefix TEXT NOT NULL,
  prefix_len INTEGER NOT NULL,
  max_length INTEGER NOT NULL,
  asn TEXT NOT NULL,
  signing_cert_id TEXT NOT NULL,
  not_before TEXT NOT NULL,
  not_after TEXT NOT NULL,
  status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS certificates (
  id TEXT PRIMARY KEY,
  subject_key_id TEXT NOT NULL UNIQUE,
  issuer_key_id TEXT NOT NULL,
  not_before TEXT NOT NULL,
  not_after TEXT NOT NULL,
  is_trust_anchor INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS revocations (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  target_id TEXT NOT NULL,
  revoked_at TEXT NOT NULL,
  reason TEXT
);
CREATE TABLE IF NOT EXISTS chains (
  id TEXT PRIMARY KEY,
  announcement_id TEXT NOT NULL,
  status TEXT NOT NULL,
  detail TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS conclusions (
  id TEXT PRIMARY KEY,
  snapshot_id TEXT NOT NULL,
  status TEXT NOT NULL,
  payload TEXT,
  created_at TEXT NOT NULL,
  published_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_ann_snapshot ON announcements(snapshot_id);
CREATE INDEX IF NOT EXISTS idx_roa_asn ON roas(asn);
CREATE INDEX IF NOT EXISTS idx_cert_subject ON certificates(subject_key_id);
CREATE INDEX IF NOT EXISTS idx_rev_target ON revocations(target_id);
CREATE INDEX IF NOT EXISTS idx_concl_snapshot ON conclusions(snapshot_id);
`
	if _, err := db.Exec(schema); err != nil {
		return err
	}
	return nil
}

// NewID returns a random, prefix-tagged identifier.
func NewID(prefix string) string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		// extremely unlikely; fall back to time-based token
		return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano())
	}
	return fmt.Sprintf("%s-%s", prefix, hex.EncodeToString(buf))
}

// VerifyLock returns the mutex serializing verification for a snapshot.
func (s *Store) VerifyLock(snapshotID string) *sync.Mutex {
	m, _ := s.mu.LoadOrStore(snapshotID, &sync.Mutex{})
	return m.(*sync.Mutex)
}

// formatTime / parseTime are RFC3339 helpers shared by the stores.
func formatTime(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339, s)
}

// nullTime formats an optional time; returns "" for nil.
func nullTime(t *time.Time) string {
	if t == nil {
		return ""
	}
	return formatTime(*t)
}
