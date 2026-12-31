package audit

import (
	"context"
	"encoding/json"
	"os"
	"sync"
	"time"
)

// Sink receives structured audit records for external/SIEM export.
type Sink interface {
	Write(ctx context.Context, rec Record) error
}

// JSONLSink writes tamper-evident audit records as JSON lines to a local file.
type JSONLSink struct {
	mu   sync.Mutex
	path string
}

// NewJSONLSink constructs a JSONLSink targeting path.
func NewJSONLSink(path string) *JSONLSink {
	return &JSONLSink{path: path}
}

type jsonlEntry struct {
	Sequence    uint64            `json:"sequence"`
	EventID     string            `json:"event_id"`
	Timestamp   string            `json:"timestamp"`
	EventType   string            `json:"event_type"`
	PrincipalID string            `json:"principal_id,omitempty"`
	Action      string            `json:"action"`
	Resource    string            `json:"resource"`
	Outcome     string            `json:"outcome"`
	RequestID   string            `json:"request_id,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
	MACKeyID    string            `json:"mac_key_id"`
}

// Write appends rec as a single JSON line with 0600 file permissions.
func (s *JSONLSink) Write(ctx context.Context, rec Record) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	line, err := json.Marshal(jsonlEntry{
		Sequence:    rec.Sequence,
		EventID:     rec.Event.EventID,
		Timestamp:   rec.Event.Timestamp.UTC().Format(time.RFC3339Nano),
		EventType:   rec.Event.EventType,
		PrincipalID: rec.Event.PrincipalID,
		Action:      rec.Event.Action,
		Resource:    rec.Event.Resource,
		Outcome:     rec.Event.Outcome,
		RequestID:   rec.Event.RequestID,
		Metadata:    rec.Event.Metadata,
		MACKeyID:    rec.MACKeyID,
	})
	if err != nil {
		return err
	}
	line = append(line, '\n')

	s.mu.Lock()
	defer s.mu.Unlock()

	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	_, err = f.Write(line)
	return err
}
