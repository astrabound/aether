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

// InitConfig configures Shamir secret sharing parameters for vault initialization.
type InitConfig struct {
	SecretShares    int
	SecretThreshold int
}

// InitResult holds the generated Shamir unseal shares returned once upon initialization.
type InitResult struct {
	Shares [][]byte
}

// UnsealProgress reports the current manual unseal progress without exposing share contents.
type UnsealProgress struct {
	Sealed          bool
	Threshold       int
	Progress        int
	SharesRemaining int
}

// InitMetadata is the non-sensitive lifecycle metadata persisted when a vault
// is initialized. It never contains plaintext or wrapped root keys.
type InitMetadata struct {
	Version         int    `json:"version"`
	InitializedAt   string `json:"initialized_at"`
	KeyVersion      uint32 `json:"key_version"`
	SealType        string `json:"seal_type"`
	SecretShares    int    `json:"secret_shares"`
	SecretThreshold int    `json:"secret_threshold"`
}
