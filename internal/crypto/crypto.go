package crypto

import (
	"crypto/rand"
	"fmt"
	"io"
)

const (
	// KeySize is the required AES-256 key length in bytes.
	KeySize = 32

	// NonceSize is the standard AES-GCM 96-bit nonce length in bytes.
	NonceSize = 12

	// MaxPlaintextSize bounds plaintext input to 16 MiB to prevent unbounded allocations.
	MaxPlaintextSize = 16 * 1024 * 1024

	// MaxEnvelopeSize bounds serialized envelope input to 24 MiB.
	MaxEnvelopeSize = 24 * 1024 * 1024
)

// Cipher defines authenticated encryption and decryption operations.
type Cipher interface {
	Encrypt(plaintext, aad []byte) ([]byte, error)
	Decrypt(ciphertext, aad []byte) ([]byte, error)
}

// GenerateKey generates a cryptographically random 32-byte AES-256 key
// using crypto/rand.
//
// NOTE: Go's garbage collector may retain copies of key material in memory
// until reclaimed; callers should minimize key lifetimes and avoid logging
// or serializing raw keys.
func GenerateKey() ([]byte, error) {
	key := make([]byte, KeySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("crypto: generate key: %w", err)
	}
	return key, nil
}
