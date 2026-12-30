package crypto

import (
	"bytes"
	"errors"
	"testing"
)

func TestEnvelopeRoundTripAndJSON(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	plaintext := []byte("envelope-secret-payload")
	aad := []byte("ns=prod;path=db/password")

	env, err := SealEnvelope(key, 1, plaintext, aad)
	if err != nil {
		t.Fatalf("SealEnvelope: %v", err)
	}

	raw, err := MarshalEnvelope(env)
	if err != nil {
		t.Fatalf("MarshalEnvelope: %v", err)
	}

	parsed, err := UnmarshalEnvelope(raw)
	if err != nil {
		t.Fatalf("UnmarshalEnvelope: %v", err)
	}

	got, err := OpenEnvelope(key, parsed, aad)
	if err != nil {
		t.Fatalf("OpenEnvelope: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("expected %q, got %q", plaintext, got)
	}
}

func TestEnvelopeMetadataAndValidationErrors(t *testing.T) {
	key, _ := GenerateKey()
	env, err := SealEnvelope(key, 1, []byte("hello"), []byte("aad"))
	if err != nil {
		t.Fatalf("SealEnvelope: %v", err)
	}

	// Unsupported version.
	badVer := *env
	badVer.Version = 2
	if _, err := OpenEnvelope(key, &badVer, []byte("aad")); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("expected ErrUnsupportedVersion, got %v", err)
	}

	// Unsupported algorithm.
	badAlg := *env
	badAlg.Algorithm = "CHACHA20-POLY1305"
	if _, err := OpenEnvelope(key, &badAlg, []byte("aad")); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("expected ErrUnsupportedAlgorithm, got %v", err)
	}

	// Invalid key version.
	badKV := *env
	badKV.KeyVersion = 0
	if _, err := OpenEnvelope(key, &badKV, []byte("aad")); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("expected ErrInvalidEnvelope for key_version=0, got %v", err)
	}
	if _, err := SealEnvelope(key, 0, []byte("hello"), nil); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("expected ErrInvalidEnvelope on SealEnvelope key_version=0, got %v", err)
	}

	// Modified key_version (metadata tampering) must fail authentication.
	modKV := *env
	modKV.KeyVersion = 2
	if _, err := OpenEnvelope(key, &modKV, []byte("aad")); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed on modified key_version, got %v", err)
	}

	// Malformed JSON.
	if _, err := UnmarshalEnvelope([]byte("{not-json")); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("expected ErrInvalidEnvelope on malformed JSON, got %v", err)
	}

	// Unknown JSON field rejected.
	if _, err := UnmarshalEnvelope([]byte(`{"version":1,"algorithm":"AES-256-GCM","key_version":1,"nonce":"AAAAAAAAAAAAAAAA","ciphertext":"AAAAAAAAAAAAAAAAAAAAAA==","extra":1}`)); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("expected ErrInvalidEnvelope on unknown JSON field, got %v", err)
	}
}

func FuzzUnmarshalAndOpenEnvelope(f *testing.F) {
	key, _ := GenerateKey()
	env, _ := SealEnvelope(key, 1, []byte("seed"), []byte("aad"))
	raw, _ := MarshalEnvelope(env)
	f.Add(raw)
	f.Add([]byte("{}"))
	f.Add([]byte("not-json"))

	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := UnmarshalEnvelope(data)
		if err != nil {
			return
		}
		_, _ = OpenEnvelope(key, parsed, []byte("aad"))
	})
}
