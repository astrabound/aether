package audit

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Record is the persisted representation of an audit_events row.
type Record struct {
	Sequence    uint64
	Event       Event
	PreviousMAC []byte
	CurrentMAC  []byte
	MACKeyID    string
}

// Repository provides append-only SQLite persistence for audit_events.
// Application-level update and delete operations are intentionally omitted.
type Repository struct {
	db *sql.DB
}

// NewRepository constructs an append-only audit repository backed by db.
func NewRepository(db *sql.DB) *Repository {
	return &Repository{db: db}
}

// Append atomically allocates the next sequence number, links PreviousMAC,
// computes CurrentMAC using key, and inserts the record.
func (r *Repository) Append(ctx context.Context, event Event, keyID string, key []byte) (Record, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return Record{}, fmt.Errorf("audit: begin tx: %w", err)
	}

	var lastSeq uint64
	var prevMAC []byte
	err = tx.QueryRowContext(ctx, `SELECT sequence, current_mac FROM audit_events ORDER BY sequence DESC LIMIT 1;`).
		Scan(&lastSeq, &prevMAC)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		_ = tx.Rollback()
		return Record{}, fmt.Errorf("audit: query chain head: %w", err)
	}
	if errors.Is(err, sql.ErrNoRows) {
		lastSeq = 0
		prevMAC = make([]byte, sha256.Size) // 32 zero bytes for genesis link
	}

	seq := lastSeq + 1
	currentMAC := computeChainMAC(key, seq, prevMAC, event.CanonicalBytes())

	metaBytes, err := json.Marshal(event.Metadata)
	if err != nil {
		_ = tx.Rollback()
		return Record{}, fmt.Errorf("audit: marshal metadata: %w", err)
	}

	const insertQuery = `
INSERT INTO audit_events (
	sequence, event_id, schema_version, timestamp, event_type,
	principal_id, action, resource, outcome, request_id,
	metadata, previous_mac, current_mac, mac_key_id
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);`

	ts := event.Timestamp.UTC().Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(ctx, insertQuery,
		seq, event.EventID, event.SchemaVersion, ts, event.EventType,
		event.PrincipalID, event.Action, event.Resource, event.Outcome, event.RequestID,
		metaBytes, prevMAC, currentMAC, keyID,
	); err != nil {
		_ = tx.Rollback()
		return Record{}, fmt.Errorf("audit: insert event: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return Record{}, fmt.Errorf("audit: commit: %w", err)
	}

	return Record{
		Sequence:    seq,
		Event:       event,
		PreviousMAC: prevMAC,
		CurrentMAC:  currentMAC,
		MACKeyID:    keyID,
	}, nil
}

// ListOrdered returns all audit records ordered by sequence ascending.
func (r *Repository) ListOrdered(ctx context.Context) ([]Record, error) {
	const query = `
SELECT sequence, event_id, schema_version, timestamp, event_type,
       principal_id, action, resource, outcome, request_id,
       metadata, previous_mac, current_mac, mac_key_id
FROM audit_events
ORDER BY sequence ASC;`

	rows, err := r.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("audit: query records: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []Record
	for rows.Next() {
		var rec Record
		var tsStr string
		var metaBytes []byte
		if err := rows.Scan(
			&rec.Sequence,
			&rec.Event.EventID,
			&rec.Event.SchemaVersion,
			&tsStr,
			&rec.Event.EventType,
			&rec.Event.PrincipalID,
			&rec.Event.Action,
			&rec.Event.Resource,
			&rec.Event.Outcome,
			&rec.Event.RequestID,
			&metaBytes,
			&rec.PreviousMAC,
			&rec.CurrentMAC,
			&rec.MACKeyID,
		); err != nil {
			return nil, fmt.Errorf("audit: scan record: %w", err)
		}
		t, err := time.Parse(time.RFC3339Nano, tsStr)
		if err != nil {
			return nil, fmt.Errorf("audit: parse timestamp: %w", err)
		}
		rec.Event.Timestamp = t.UTC()
		if len(metaBytes) > 0 && string(metaBytes) != "null" {
			if err := json.Unmarshal(metaBytes, &rec.Event.Metadata); err != nil {
				return nil, fmt.Errorf("audit: decode metadata: %w", err)
			}
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("audit: iterate records: %w", err)
	}
	return out, nil
}

func computeChainMAC(key []byte, seq uint64, prevMAC, canonicalEvent []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("aether:audit:chain:v1"))
	var seqBuf [8]byte
	binary.BigEndian.PutUint64(seqBuf[:], seq)
	mac.Write(seqBuf[:])
	mac.Write(prevMAC)
	mac.Write(canonicalEvent)
	return mac.Sum(nil)
}
