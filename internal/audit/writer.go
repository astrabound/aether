package audit

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"sync"
	"time"
)

// Manager implements Service for synchronous, tamper-evident audit recording
// and chain verification.
type Manager struct {
	mu          sync.Mutex
	repo        *Repository
	keys        KeyProvider
	checkpoints CheckpointStore
	sink        Sink
}

// SetSink configures an optional external/SIEM Sink (such as JSONLSink).
func (m *Manager) SetSink(s Sink) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sink = s
}

// NewManager constructs an audit Manager. checkpoints may be nil if external
// checkpointing is not configured.
func NewManager(repo *Repository, keys KeyProvider, checkpoints CheckpointStore) *Manager {
	return &Manager{
		repo:        repo,
		keys:        keys,
		checkpoints: checkpoints,
	}
}

// Record validates event, obtains the active MAC key, and synchronously
// appends the chained record to storage.
func (m *Manager) Record(ctx context.Context, event Event) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if event.EventID == "" {
		event.EventID = NewEventID()
	}
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	} else {
		event.Timestamp = event.Timestamp.UTC()
	}
	if event.SchemaVersion == 0 {
		event.SchemaVersion = SchemaVersion
	}

	if err := event.Validate(); err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	keyID, key, err := m.keys.ActiveKey(ctx)
	if err != nil {
		return ErrMissingMACKey
	}

	rec, err := m.repo.Append(ctx, event, keyID, key)
	if err != nil {
		return err
	}

	if m.checkpoints != nil {
		cp := Checkpoint{
			Sequence:  rec.Sequence,
			ChainHead: rec.CurrentMAC,
			MACKeyID:  keyID,
			MAC:       computeCheckpointMAC(key, rec.Sequence, rec.CurrentMAC),
			Timestamp: rec.Event.Timestamp.UTC().Format(time.RFC3339Nano),
		}
		if err := m.checkpoints.StoreCheckpoint(ctx, cp); err != nil {
			return err
		}
	}

	if m.sink != nil {
		if err := m.sink.Write(ctx, rec); err != nil {
			return err
		}
	}

	return nil
}

func computeCheckpointMAC(key []byte, seq uint64, chainHead []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("aether:audit:checkpoint:v1"))
	var seqBuf [8]byte
	binary.BigEndian.PutUint64(seqBuf[:], seq)
	mac.Write(seqBuf[:])
	mac.Write(chainHead)
	return mac.Sum(nil)
}
