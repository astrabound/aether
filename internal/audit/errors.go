package audit

import "errors"

var (
	// ErrInvalidEvent is returned when an audit event is missing required fields.
	ErrInvalidEvent = errors.New("audit: invalid event")

	// ErrUnsupportedSchema is returned when an event uses an unsupported schema version.
	ErrUnsupportedSchema = errors.New("audit: unsupported schema version")

	// ErrInvalidEventType is returned when an event type is not recognized.
	ErrInvalidEventType = errors.New("audit: invalid event type")

	// ErrInvalidOutcome is returned when an outcome value is not recognized.
	ErrInvalidOutcome = errors.New("audit: invalid outcome")

	// ErrMetadataTooLarge is returned when event metadata exceeds MaxMetadataBytes.
	ErrMetadataTooLarge = errors.New("audit: metadata exceeds maximum size")

	// ErrSensitiveField is returned when event metadata contains a prohibited sensitive key.
	ErrSensitiveField = errors.New("audit: sensitive field prohibited in metadata")

	// ErrMissingMACKey is returned when the MAC key required for signing or verification is unavailable.
	ErrMissingMACKey = errors.New("audit: mac key unavailable")

	// ErrIntegrityFailed is returned when audit chain verification detects tampering or corruption.
	ErrIntegrityFailed = errors.New("audit: integrity verification failed")

	// ErrCheckpointMismatch is returned when an external checkpoint does not match the chain.
	ErrCheckpointMismatch = errors.New("audit: checkpoint mismatch")

	// ErrCheckpointRollback is returned when the database chain is behind the external checkpoint.
	ErrCheckpointRollback = errors.New("audit: checkpoint rollback detected")
)
