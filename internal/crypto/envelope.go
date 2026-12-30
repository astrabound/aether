package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
)

const (
	// EnvelopeVersion is the current supported envelope format version.
	EnvelopeVersion = 1

	// AlgorithmAES256GCM identifies AES-256-GCM authenticated encryption.
	AlgorithmAES256GCM = "AES-256-GCM"
)

// Envelope represents a versioned, authenticated ciphertext container.
// Nonce and Ciphertext are stored as raw byte slices and base64-encoded
// when serialized to JSON.
type Envelope struct {
	Version    int    `json:"version"`
	Algorithm  string `json:"algorithm"`
	KeyVersion uint32 `json:"key_version"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

// Validate checks envelope metadata and structural invariants.
func (e *Envelope) Validate() error {
	if e == nil {
		return ErrInvalidEnvelope
	}
	if e.Version != EnvelopeVersion {
		return ErrUnsupportedVersion
	}
	if e.Algorithm != AlgorithmAES256GCM {
		return ErrUnsupportedAlgorithm
	}
	if e.KeyVersion == 0 {
		return ErrInvalidEnvelope
	}
	if len(e.Nonce) != NonceSize {
		return ErrInvalidEnvelope
	}
	if len(e.Ciphertext) < 16 || len(e.Ciphertext) > MaxEnvelopeSize {
		return ErrInvalidEnvelope
	}
	return nil
}

// SealEnvelope encrypts plaintext using AES-256-GCM and binds envelope metadata
// plus callerAAD into the AES-GCM additional authenticated data.
func SealEnvelope(key []byte, keyVersion uint32, plaintext, callerAAD []byte) (*Envelope, error) {
	if keyVersion == 0 {
		return nil, ErrInvalidEnvelope
	}
	if len(plaintext) > MaxPlaintextSize {
		return nil, ErrInputTooLarge
	}

	c, err := NewAESGCM(key)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("crypto: generate nonce: %w", err)
	}

	aad := buildAAD(EnvelopeVersion, AlgorithmAES256GCM, keyVersion, callerAAD)
	ciphertext := c.aead.Seal(nil, nonce, plaintext, aad)

	return &Envelope{
		Version:    EnvelopeVersion,
		Algorithm:  AlgorithmAES256GCM,
		KeyVersion: keyVersion,
		Nonce:      nonce,
		Ciphertext: ciphertext,
	}, nil
}

// OpenEnvelope validates the envelope, reconstructs the authenticated metadata AAD,
// and decrypts the ciphertext.
func OpenEnvelope(key []byte, env *Envelope, callerAAD []byte) ([]byte, error) {
	if err := env.Validate(); err != nil {
		return nil, err
	}

	c, err := NewAESGCM(key)
	if err != nil {
		return nil, err
	}

	aad := buildAAD(env.Version, env.Algorithm, env.KeyVersion, callerAAD)
	plaintext, err := c.aead.Open(nil, env.Nonce, env.Ciphertext, aad)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	return plaintext, nil
}

// MarshalEnvelope serializes an Envelope to JSON after validating it.
func MarshalEnvelope(env *Envelope) ([]byte, error) {
	if err := env.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(env)
}

// UnmarshalEnvelope decodes a JSON-serialized Envelope, rejecting oversized
// payloads, unknown fields, and invalid metadata.
func UnmarshalEnvelope(data []byte) (*Envelope, error) {
	if len(data) == 0 || len(data) > MaxEnvelopeSize {
		return nil, ErrInvalidEnvelope
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	var env Envelope
	if err := dec.Decode(&env); err != nil {
		return nil, ErrInvalidEnvelope
	}
	if err := env.Validate(); err != nil {
		return nil, err
	}
	return &env, nil
}

// buildAAD constructs a deterministic, length-prefixed AAD byte slice binding
// envelope metadata and callerAAD so no field can be modified or ambiguously parsed.
func buildAAD(version int, algorithm string, keyVersion uint32, callerAAD []byte) []byte {
	total := 4 + 4 + len(algorithm) + 4 + 4 + len(callerAAD)
	buf := make([]byte, 0, total)
	buf = binary.BigEndian.AppendUint32(buf, uint32(version))
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(algorithm)))
	buf = append(buf, algorithm...)
	buf = binary.BigEndian.AppendUint32(buf, keyVersion)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(callerAAD)))
	buf = append(buf, callerAAD...)
	return buf
}
