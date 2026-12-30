package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"io"
)

// AESGCM implements Cipher using AES-256-GCM with random 96-bit nonces.
type AESGCM struct {
	aead cipher.AEAD
}

// NewAESGCM constructs an AES-256-GCM cipher from a 32-byte key.
func NewAESGCM(key []byte) (*AESGCM, error) {
	if len(key) != KeySize {
		return nil, ErrInvalidKeyLength
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: init aes: %w", err)
	}

	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypto: init gcm: %w", err)
	}

	return &AESGCM{aead: aead}, nil
}

// Encrypt encrypts plaintext with a fresh random nonce and authenticates aad.
// The returned slice is formatted as nonce || ciphertext+tag.
func (c *AESGCM) Encrypt(plaintext, aad []byte) ([]byte, error) {
	if len(plaintext) > MaxPlaintextSize {
		return nil, ErrInputTooLarge
	}

	nonce := make([]byte, NonceSize, NonceSize+len(plaintext)+c.aead.Overhead())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("crypto: generate nonce: %w", err)
	}

	return c.aead.Seal(nonce, nonce, plaintext, aad), nil
}

// Decrypt splits nonce || ciphertext+tag, verifies aad, and returns plaintext.
func (c *AESGCM) Decrypt(data, aad []byte) ([]byte, error) {
	if len(data) > MaxEnvelopeSize {
		return nil, ErrInputTooLarge
	}
	if len(data) < NonceSize+c.aead.Overhead() {
		return nil, ErrDecryptionFailed
	}

	nonce := data[:NonceSize]
	ciphertext := data[NonceSize:]

	plaintext, err := c.aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	return plaintext, nil
}
