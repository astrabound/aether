# Shamir Secret Sharing Verification (`internal/vault/shamir.go`)

> **Notice:** Aether is **not** yet a production-ready vault and does not claim
> security certification.

## Verification Methodology

1. **Mathematical Verification (`TestGF256IdentitiesAndAESVector`):**
   - Verified `gfMul` against the published AES/Rijndael `GF(2^8)/0x11b` vector
     `0x57 * 0x83 = 0xc1`.
   - Verified multiplicative identities (`0`, `1`) and Fermat's Little Theorem
     inverses (`a * gfInv(a) == 1`) across all 255 non-zero elements of
     `GF(2^8)`.
2. **Threshold & Edge-Case Verification (`TestShamirThresholdsAndEdgeCases`):**
   - Verified `2-of-3`, `3-of-5`, `5-of-7`, `255-of-255` (maximum supported),
     all-zero, binary, and random 32-byte secrets.
   - Verified unique 1-indexed x-coordinates and share-ordering independence.
3. **Fuzz Testing (`FuzzShamirCombine`):**
   - Verified `shamirCombine` handles malformed, truncated, empty,
     duplicate-coordinate, and mismatched-length shares without panics or
     out-of-bounds accesses.
4. **Vault Integration (`internal/vault/vault_test.go`):**
   - Verified initialization, manual threshold unseal, duplicate/malformed/mixed
     share rejection, tampered `sys/root_key` rejection, restart-always-sealed
     behavior, and concurrent unseal attempts.

## Security Review

- **Randomness:** Polynomial coefficients `coeffs[1:]` are generated via
  `crypto/rand.Read` and cleared with `clear(coeffs)` after splitting.
- **Timing:** `gfMul` and `gfInv` use branchless bitwise operations; `gfDiv`
  checks `b == 0` via `subtle.ConstantTimeByteEq`.
- **Memory:** Go's GC may retain copies of `[]byte` shares/keys until reclaimed.
- **Compatibility:** Removing `github.com/hashicorp/vault` eliminated all 4
  `govulncheck` advisories; any pre-existing external shares from
  `hashicorp/vault` would require re-keying if their field polynomial differed.
