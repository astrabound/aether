package audit

import "context"

// KeyProvider supplies HMAC-SHA-256 keys for audit chain signing and verification.
type KeyProvider interface {
	ActiveKey(ctx context.Context) (keyID string, key []byte, err error)
	KeyByID(ctx context.Context, keyID string) ([]byte, error)
}

// Checkpoint represents an externally anchored audit chain head.
type Checkpoint struct {
	Sequence  uint64
	ChainHead []byte
	MACKeyID  string
	MAC       []byte
	Timestamp string
}

// CheckpointStore persists and loads external audit checkpoints to detect
// database truncation or rollback.
type CheckpointStore interface {
	StoreCheckpoint(ctx context.Context, cp Checkpoint) error
	LoadCheckpoint(ctx context.Context) (Checkpoint, error)
}

// VerificationResult summarizes the outcome of verifying the audit chain.
type VerificationResult struct {
	Valid          bool
	CheckedRecords int
	LastSequence   uint64
	ChainHead      []byte
	FailureReason  string
	FailedSequence uint64
}

// Service defines the tamper-evident audit logging interface.
type Service interface {
	Record(ctx context.Context, event Event) error
	Verify(ctx context.Context) (VerificationResult, error)
}
