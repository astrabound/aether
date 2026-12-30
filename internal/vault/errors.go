package vault

import "errors"

var (
	// ErrAlreadyInitialized is returned when Initialize is called on an initialized vault.
	ErrAlreadyInitialized = errors.New("vault: already initialized")

	// ErrNotInitialized is returned when an operation requires an initialized vault.
	ErrNotInitialized = errors.New("vault: not initialized")

	// ErrSealed is returned when an operation is attempted while the vault is sealed.
	ErrSealed = errors.New("vault: sealed")

	// ErrAlreadySealed is returned when Seal is called on an already sealed vault.
	ErrAlreadySealed = errors.New("vault: already sealed")

	// ErrAlreadyUnsealed is returned when Unseal is called on an already unsealed vault.
	ErrAlreadyUnsealed = errors.New("vault: already unsealed")

	// ErrInvalidTransition is returned when a state transition is not permitted.
	ErrInvalidTransition = errors.New("vault: invalid state transition")

	// ErrInvalidKeyMaterial is returned when unseal key material fails validation.
	ErrInvalidKeyMaterial = errors.New("vault: invalid key material")

	// ErrInvalidThreshold is returned when share count or threshold is invalid.
	ErrInvalidThreshold = errors.New("vault: invalid share count or threshold")

	// ErrInvalidShare is returned when a submitted Shamir share is malformed or invalid.
	ErrInvalidShare = errors.New("vault: invalid unseal share")

	// ErrDuplicateShare is returned when a submitted Shamir share was already provided.
	ErrDuplicateShare = errors.New("vault: duplicate unseal share")

	// ErrUnsealVerificationFailed is returned when reconstructed key material fails
	// authenticated decryption of the root encryption key.
	ErrUnsealVerificationFailed = errors.New("vault: unseal verification failed")
)
