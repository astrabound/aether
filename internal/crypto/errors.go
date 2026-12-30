package crypto

import "errors"

var (
	// ErrInvalidKeyLength is returned when an encryption key is not 32 bytes.
	ErrInvalidKeyLength = errors.New("crypto: invalid key length")

	// ErrUnsupportedAlgorithm is returned when an envelope specifies an unknown algorithm.
	ErrUnsupportedAlgorithm = errors.New("crypto: unsupported algorithm")

	// ErrUnsupportedVersion is returned when an envelope specifies an unsupported version.
	ErrUnsupportedVersion = errors.New("crypto: unsupported envelope version")

	// ErrInvalidEnvelope is returned when an envelope is malformed or fails validation.
	ErrInvalidEnvelope = errors.New("crypto: invalid envelope")

	// ErrDecryptionFailed is returned when authentication or decryption fails.
	ErrDecryptionFailed = errors.New("crypto: decryption failed")

	// ErrInputTooLarge is returned when plaintext or envelope input exceeds configured limits.
	ErrInputTooLarge = errors.New("crypto: input exceeds maximum allowed size")
)
