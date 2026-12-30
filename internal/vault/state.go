package vault

// State represents the lifecycle state of the vault.
type State int

const (
	StateUninitialized State = iota
	StateSealed
	StateUnsealed
)

// String returns a human-readable name for the vault state.
func (s State) String() string {
	switch s {
	case StateUninitialized:
		return "uninitialized"
	case StateSealed:
		return "sealed"
	case StateUnsealed:
		return "unsealed"
	default:
		return "unknown"
	}
}

// Status is a point-in-time snapshot of the vault's lifecycle state.
type Status struct {
	State       State
	Initialized bool
	Sealed      bool
}

// InitMetadata is the non-sensitive lifecycle metadata persisted when a vault
// is initialized. It never contains plaintext or wrapped root keys.
type InitMetadata struct {
	Version       int    `json:"version"`
	InitializedAt string `json:"initialized_at"`
	KeyVersion    uint32 `json:"key_version"`
	SealType      string `json:"seal_type"`
}
