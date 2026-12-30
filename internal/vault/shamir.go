package vault

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
)

// shamirSplit splits secret into parts shares, requiring threshold shares to reconstruct.
// Each share has length len(secret)+1, where the final byte is the 1-indexed x-coordinate.
// Arithmetic is performed in GF(2^8) using the Rijndael irreducible polynomial 0x11b.
func shamirSplit(secret []byte, parts, threshold int) ([][]byte, error) {
	if len(secret) == 0 {
		return nil, errors.New("shamir: secret must not be empty")
	}
	if threshold < 2 || threshold > parts || parts > 255 {
		return nil, errors.New("shamir: invalid parts or threshold")
	}

	out := make([][]byte, parts)
	for i := range out {
		out[i] = make([]byte, len(secret)+1)
		out[i][len(secret)] = byte(i + 1)
	}

	coeffs := make([]byte, threshold)
	defer clear(coeffs)

	for byteIdx, secretByte := range secret {
		coeffs[0] = secretByte
		if _, err := rand.Read(coeffs[1:]); err != nil {
			return nil, fmt.Errorf("shamir: rand: %w", err)
		}

		for i := range parts {
			x := byte(i + 1)
			out[i][byteIdx] = gfEval(coeffs, x)
		}
	}

	return out, nil
}

// shamirCombine reconstructs the secret from threshold or more shares.
func shamirCombine(parts [][]byte) ([]byte, error) {
	if len(parts) < 2 {
		return nil, errors.New("shamir: at least two parts required")
	}

	partLen := len(parts[0])
	if partLen < 2 {
		return nil, errors.New("shamir: part too short")
	}

	seenX := make(map[byte]bool, len(parts))
	for _, p := range parts {
		if len(p) != partLen {
			return nil, errors.New("shamir: mismatched part lengths")
		}
		x := p[partLen-1]
		if x == 0 || seenX[x] {
			return nil, errors.New("shamir: duplicate or invalid share coordinate")
		}
		seenX[x] = true
	}

	secretLen := partLen - 1
	secret := make([]byte, secretLen)

	for byteIdx := range secretLen {
		var acc byte
		for i := range parts {
			xi := parts[i][partLen-1]
			yi := parts[i][byteIdx]

			var num byte = 1
			var den byte = 1
			for j := range parts {
				if i == j {
					continue
				}
				xj := parts[j][partLen-1]
				num = gfMul(num, xj)
				den = gfMul(den, xi^xj)
			}
			lagrange := gfDiv(num, den)
			acc ^= gfMul(yi, lagrange)
		}
		secret[byteIdx] = acc
	}

	return secret, nil
}

// gfEval evaluates polynomial coeffs at x in GF(2^8) using Horner's method.
func gfEval(coeffs []byte, x byte) byte {
	var res byte
	for i := len(coeffs) - 1; i >= 0; i-- {
		res = gfMul(res, x) ^ coeffs[i]
	}
	return res
}

// gfMul multiplies a and b in GF(2^8) modulo 0x11b (constant-time).
func gfMul(a, b byte) byte {
	var p byte
	for range 8 {
		mask := byte(-(b & 1))
		p ^= a & mask
		hi := byte(-(a >> 7))
		a <<= 1
		a ^= 0x1b & hi
		b >>= 1
	}
	return p
}

// gfDiv computes a / b in GF(2^8) using Fermat's Little Theorem (b^254).
func gfDiv(a, b byte) byte {
	if subtle.ConstantTimeByteEq(b, 0) == 1 {
		panic("shamir: division by zero in GF(2^8)")
	}
	return gfMul(a, gfInv(b))
}

func gfInv(a byte) byte {
	// a^254 = a^(2+4+8+16+32+64+128)
	p := gfMul(a, a) // a^2
	res := p
	for range 6 {
		p = gfMul(p, p)
		res = gfMul(res, p)
	}
	return res
}
