package vault

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestGF256IdentitiesAndAESVector(t *testing.T) {
	// Known AES Rijndael GF(2^8)/0x11b test vector: 0x57 * 0x83 = 0xc1.
	if got := gfMul(0x57, 0x83); got != 0xc1 {
		t.Fatalf("gfMul(0x57, 0x83) = 0x%02x, want 0xc1", got)
	}

	// Multiplicative identities and inverses for all non-zero elements.
	for a := 1; a <= 255; a++ {
		ba := byte(a)
		if gfMul(ba, 0) != 0 || gfMul(0, ba) != 0 {
			t.Fatalf("zero identity failed for 0x%02x", ba)
		}
		if gfMul(ba, 1) != ba || gfMul(1, ba) != ba {
			t.Fatalf("one identity failed for 0x%02x", ba)
		}
		inv := gfInv(ba)
		if prod := gfMul(ba, inv); prod != 1 {
			t.Fatalf("gfMul(0x%02x, gfInv(0x%02x)) = 0x%02x, want 1", ba, ba, prod)
		}
	}
}

func TestShamirThresholdsAndEdgeCases(t *testing.T) {
	cases := []struct {
		name      string
		parts     int
		threshold int
		secret    []byte
	}{
		{"2-of-3", 3, 2, []byte("secret-2-of-3")},
		{"3-of-5", 5, 3, []byte("secret-3-of-5")},
		{"5-of-7", 7, 5, []byte("secret-5-of-7")},
		{"zero-bytes", 4, 2, make([]byte, 32)},
		{"binary", 5, 3, []byte{0x00, 0xff, 0x10, 0xfe, 0x7f, 0x80}},
		{"max-255-of-255", 255, 255, []byte("max-threshold-secret")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			shares, err := shamirSplit(tc.secret, tc.parts, tc.threshold)
			if err != nil {
				t.Fatalf("shamirSplit: %v", err)
			}
			if len(shares) != tc.parts {
				t.Fatalf("expected %d shares, got %d", tc.parts, len(shares))
			}

			// Verify unique 1-indexed x-coordinates.
			seen := make(map[byte]bool, tc.parts)
			for _, s := range shares {
				x := s[len(s)-1]
				if x == 0 || seen[x] {
					t.Fatalf("invalid or duplicate x-coordinate: %d", x)
				}
				seen[x] = true
			}

			// Reconstruct using first threshold shares.
			got, err := shamirCombine(shares[:tc.threshold])
			if err != nil {
				t.Fatalf("shamirCombine: %v", err)
			}
			if !bytes.Equal(got, tc.secret) {
				t.Fatalf("reconstructed secret mismatch")
			}

			// Reconstruct using reversed order of threshold shares.
			rev := make([][]byte, tc.threshold)
			for i := range tc.threshold {
				rev[i] = shares[tc.threshold-1-i]
			}
			gotRev, err := shamirCombine(rev)
			if err != nil {
				t.Fatalf("shamirCombine reversed: %v", err)
			}
			if !bytes.Equal(gotRev, tc.secret) {
				t.Fatalf("reversed reconstruction mismatch")
			}
		})
	}

	// Random 32-byte secret.
	rnd := make([]byte, 32)
	if _, err := rand.Read(rnd); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	shares, err := shamirSplit(rnd, 5, 3)
	if err != nil {
		t.Fatalf("shamirSplit random: %v", err)
	}
	got, err := shamirCombine([][]byte{shares[4], shares[1], shares[3]})
	if err != nil || !bytes.Equal(got, rnd) {
		t.Fatalf("random 3-of-5 reconstruction failed: err=%v", err)
	}
}

func FuzzShamirCombine(f *testing.F) {
	shares, _ := shamirSplit([]byte("seed-secret"), 3, 2)
	f.Add(shares[0], shares[1])
	f.Add([]byte{0x01}, []byte{0x02})
	f.Add([]byte{}, []byte{})

	f.Fuzz(func(t *testing.T, a, b []byte) {
		_, _ = shamirCombine([][]byte{a, b})
	})
}
