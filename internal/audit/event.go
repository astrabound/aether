package audit

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"sort"
	"strings"
	"time"
)

const (
	// SchemaVersion is the current supported audit event schema version.
	SchemaVersion = 1

	// MaxMetadataBytes bounds serialized metadata size per event.
	MaxMetadataBytes = 4096
)

// Event types supported by Aether.
const (
	EventVaultInitialize    = "vault.initialize"
	EventVaultSeal          = "vault.seal"
	EventVaultUnseal        = "vault.unseal"
	EventAuthorizationAllow = "authorization.allow"
	EventAuthorizationDeny  = "authorization.deny"
	EventPolicyCreate       = "policy.create"
	EventPolicyUpdate       = "policy.update"
	EventPolicyDelete       = "policy.delete"
	EventAuthSuccess        = "authentication.success"
	EventAuthFailure        = "authentication.failure"
	EventSecretRead         = "secret.read"
	EventSecretWrite        = "secret.write"
	EventSecretDelete       = "secret.delete"
)

// Outcome values supported by Aether.
const (
	OutcomeAllow   = "allow"
	OutcomeDeny    = "deny"
	OutcomeSuccess = "success"
	OutcomeFailure = "failure"
	OutcomeError   = "error"
)

var validEventTypes = map[string]bool{
	EventVaultInitialize:    true,
	EventVaultSeal:          true,
	EventVaultUnseal:        true,
	EventAuthorizationAllow: true,
	EventAuthorizationDeny:  true,
	EventPolicyCreate:       true,
	EventPolicyUpdate:       true,
	EventPolicyDelete:       true,
	EventAuthSuccess:        true,
	EventAuthFailure:        true,
	EventSecretRead:         true,
	EventSecretWrite:        true,
	EventSecretDelete:       true,
}

var validOutcomes = map[string]bool{
	OutcomeAllow:   true,
	OutcomeDeny:    true,
	OutcomeSuccess: true,
	OutcomeFailure: true,
	OutcomeError:   true,
}

var prohibitedMetadataKeys = []string{
	"secret", "password", "token", "key", "root_key", "unseal_key", "share", "shamir_share", "plaintext",
}

// Event represents a single security-relevant audit event.
type Event struct {
	EventID       string
	SchemaVersion int
	Timestamp     time.Time
	EventType     string
	PrincipalID   string
	Action        string
	Resource      string
	Outcome       string
	RequestID     string
	Metadata      map[string]string
}

// NewEventID generates a random 128-bit hex event identifier.
func NewEventID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Validate checks event schema version, type, outcome, required fields, and metadata bounds.
func (e *Event) Validate() error {
	if e.SchemaVersion != SchemaVersion {
		return ErrUnsupportedSchema
	}
	if !validEventTypes[e.EventType] {
		return ErrInvalidEventType
	}
	if !validOutcomes[e.Outcome] {
		return ErrInvalidOutcome
	}
	if e.EventID == "" || e.Timestamp.IsZero() {
		return ErrInvalidEvent
	}

	metaSize := 0
	for k, v := range e.Metadata {
		lower := strings.ToLower(k)
		for _, bad := range prohibitedMetadataKeys {
			if strings.Contains(lower, bad) {
				return ErrSensitiveField
			}
		}
		metaSize += len(k) + len(v)
	}
	if metaSize > MaxMetadataBytes {
		return ErrMetadataTooLarge
	}
	return nil
}

// CanonicalBytes returns a deterministic, length-prefixed, domain-separated
// binary representation of the event for HMAC computation.
func (e *Event) CanonicalBytes() []byte {
	ts := e.Timestamp.UTC().Format(time.RFC3339Nano)
	buf := make([]byte, 0, 256)
	buf = append(buf, "aether:audit:event:v1"...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(e.SchemaVersion))
	buf = appendLengthPrefixed(buf, e.EventID)
	buf = appendLengthPrefixed(buf, ts)
	buf = appendLengthPrefixed(buf, e.EventType)
	buf = appendLengthPrefixed(buf, e.PrincipalID)
	buf = appendLengthPrefixed(buf, e.Action)
	buf = appendLengthPrefixed(buf, e.Resource)
	buf = appendLengthPrefixed(buf, e.Outcome)
	buf = appendLengthPrefixed(buf, e.RequestID)

	keys := make([]string, 0, len(e.Metadata))
	for k := range e.Metadata {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(keys)))
	for _, k := range keys {
		buf = appendLengthPrefixed(buf, k)
		buf = appendLengthPrefixed(buf, e.Metadata[k])
	}
	return buf
}

func appendLengthPrefixed(buf []byte, s string) []byte {
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(s)))
	return append(buf, s...)
}
