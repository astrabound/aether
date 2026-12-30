package crypto

import (
	"bytes"
	"errors"
	"sync"
	"testing"
)

func TestGenerateKey(t *testing.T) {
	k1, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if len(k1) != KeySize {
		t.Fatalf("expected %d-byte key, got %d", KeySize, len(k1))
	}

	k2, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey 2: %v", err)
	}
	if bytes.Equal(k1, k2) {
		t.Fatal("expected two generated keys to differ")
	}
}

func TestInvalidKeySizes(t *testing.T) {
	for _, size := range []int{0, 1, 15, 16, 24, 31, 33, 64} {
		_, err := NewAESGCM(make([]byte, size))
		if !errors.Is(err, ErrInvalidKeyLength) {
			t.Fatalf("size %d: expected ErrInvalidKeyLength, got %v", size, err)
		}
	}
}

func TestAESGCMRoundTripVariants(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	c, err := NewAESGCM(key)
	if err != nil {
		t.Fatalf("NewAESGCM: %v", err)
	}

	cases := []struct {
		name      string
		plaintext []byte
		aad       []byte
	}{
		{"empty", []byte{}, []byte("ctx")},
		{"binary", []byte{0x00, 0xff, 0x10, 0xfe, 0x7f}, []byte("bin")},
		{"large", bytes.Repeat([]byte("A"), 1024*1024), []byte("large-aad")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ct, err := c.Encrypt(tc.plaintext, tc.aad)
			if err != nil {
				t.Fatalf("Encrypt: %v", err)
			}
			pt, err := c.Decrypt(ct, tc.aad)
			if err != nil {
				t.Fatalf("Decrypt: %v", err)
			}
			if !bytes.Equal(pt, tc.plaintext) {
				t.Fatalf("round-trip mismatch")
			}
		})
	}
}

func TestAESGCMRepeatedEncryptionProducesDistinctNonces(t *testing.T) {
	key, _ := GenerateKey()
	c, _ := NewAESGCM(key)

	pt := []byte("identical-plaintext")
	aad := []byte("aad")

	ct1, err := c.Encrypt(pt, aad)
	if err != nil {
		t.Fatalf("Encrypt 1: %v", err)
	}
	ct2, err := c.Encrypt(pt, aad)
	if err != nil {
		t.Fatalf("Encrypt 2: %v", err)
	}

	if bytes.Equal(ct1[:NonceSize], ct2[:NonceSize]) {
		t.Fatal("expected distinct random nonces for repeated encryption")
	}
	if bytes.Equal(ct1, ct2) {
		t.Fatal("expected distinct ciphertexts for repeated encryption")
	}
}

func TestAESGCMTamperAndWrongKey(t *testing.T) {
	key1, _ := GenerateKey()
	key2, _ := GenerateKey()
	c1, _ := NewAESGCM(key1)
	c2, _ := NewAESGCM(key2)

	ct, err := c1.Encrypt([]byte("secret"), []byte("aad"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	// Wrong key.
	if _, err := c2.Decrypt(ct, []byte("aad")); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("wrong key: expected ErrDecryptionFailed, got %v", err)
	}

	// Wrong AAD.
	if _, err := c1.Decrypt(ct, []byte("wrong-aad")); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("wrong aad: expected ErrDecryptionFailed, got %v", err)
	}

	// Modified nonce.
	modNonce := bytes.Clone(ct)
	modNonce[0] ^= 0xff
	if _, err := c1.Decrypt(modNonce, []byte("aad")); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("modified nonce: expected ErrDecryptionFailed, got %v", err)
	}

	// Modified ciphertext body.
	modBody := bytes.Clone(ct)
	modBody[NonceSize] ^= 0xff
	if _, err := c1.Decrypt(modBody, []byte("aad")); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("modified body: expected ErrDecryptionFailed, got %v", err)
	}

	// Modified auth tag (last byte).
	modTag := bytes.Clone(ct)
	modTag[len(modTag)-1] ^= 0xff
	if _, err := c1.Decrypt(modTag, []byte("aad")); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("modified tag: expected ErrDecryptionFailed, got %v", err)
	}

	// Truncated ciphertext.
	if _, err := c1.Decrypt(ct[:NonceSize+4], []byte("aad")); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("truncated: expected ErrDecryptionFailed, got %v", err)
	}
}

func TestAESGCMConcurrent(t *testing.T) {
	key, _ := GenerateKey()
	c, _ := NewAESGCM(key)

	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan error, workers)

	for i := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			pt := []byte{byte(id), 0x01, 0x02}
			aad := []byte{byte(id)}
			ct, err := c.Encrypt(pt, aad)
			if err != nil {
				errs <- err
				return
			}
			got, err := c.Decrypt(ct, aad)
			if err != nil {
				errs <- err
				return
			}
			if !bytes.Equal(got, pt) {
				errs <- errors.New("plaintext mismatch")
			}
		}(i)
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatalf("concurrent error: %v", err)
	}
}
