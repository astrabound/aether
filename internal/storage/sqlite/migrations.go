package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
)

// Migration represents a single versioned schema change.
type Migration struct {
	Version int
	Name    string
	SQL     string
}

var defaultMigrations = []Migration{
	{
		Version: 1,
		Name:    "create_entries_table",
		SQL: `
CREATE TABLE IF NOT EXISTS entries (
	key   TEXT PRIMARY KEY,
	value BLOB NOT NULL
);`,
	},
	{
		Version: 2,
		Name:    "add_entries_updated_at",
		SQL: `
ALTER TABLE entries ADD COLUMN updated_at TEXT NOT NULL DEFAULT '';`,
	},
	{
		Version: 3,
		Name:    "create_audit_events_table",
		SQL: `
CREATE TABLE IF NOT EXISTS audit_events (
	sequence       INTEGER PRIMARY KEY,
	event_id       TEXT NOT NULL UNIQUE,
	schema_version INTEGER NOT NULL,
	timestamp      TEXT NOT NULL,
	event_type     TEXT NOT NULL,
	principal_id   TEXT NOT NULL,
	action         TEXT NOT NULL,
	resource       TEXT NOT NULL,
	outcome        TEXT NOT NULL,
	request_id     TEXT NOT NULL,
	metadata       BLOB NOT NULL,
	previous_mac   BLOB NOT NULL,
	current_mac    BLOB NOT NULL,
	mac_key_id     TEXT NOT NULL
);`,
	},
}

func runMigrations(ctx context.Context, db *sql.DB, migrations []Migration) error {
	const createTable = `
CREATE TABLE IF NOT EXISTS schema_migrations (
	version    INTEGER PRIMARY KEY,
	name       TEXT NOT NULL,
	applied_at TEXT NOT NULL DEFAULT (datetime('now'))
);`
	if _, err := db.ExecContext(ctx, createTable); err != nil {
		return fmt.Errorf("sqlite: create schema_migrations: %w", err)
	}

	applied, err := loadAppliedMigrations(ctx, db)
	if err != nil {
		return err
	}

	ordered := make([]Migration, len(migrations))
	copy(ordered, migrations)
	sort.Slice(ordered, func(i, j int) bool {
		return ordered[i].Version < ordered[j].Version
	})

	for _, m := range ordered {
		if applied[m.Version] {
			continue
		}
		if err := applyMigration(ctx, db, m); err != nil {
			return err
		}
	}

	return nil
}

func loadAppliedMigrations(ctx context.Context, db *sql.DB) (map[int]bool, error) {
	rows, err := db.QueryContext(ctx, `SELECT version FROM schema_migrations;`)
	if err != nil {
		return nil, fmt.Errorf("sqlite: query schema_migrations: %w", err)
	}
	defer func() { _ = rows.Close() }()

	applied := make(map[int]bool)
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			return nil, fmt.Errorf("sqlite: scan schema_migrations: %w", err)
		}
		applied[v] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: iterate schema_migrations: %w", err)
	}
	return applied, nil
}

func applyMigration(ctx context.Context, db *sql.DB, m Migration) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite: begin migration %d (%s): %w", m.Version, m.Name, err)
	}

	if _, err := tx.ExecContext(ctx, m.SQL); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("sqlite: exec migration %d (%s): %w", m.Version, m.Name, err)
	}

	const insert = `INSERT INTO schema_migrations (version, name) VALUES (?, ?);`
	if _, err := tx.ExecContext(ctx, insert, m.Version, m.Name); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("sqlite: record migration %d (%s): %w", m.Version, m.Name, err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("sqlite: commit migration %d (%s): %w", m.Version, m.Name, err)
	}

	return nil
}
