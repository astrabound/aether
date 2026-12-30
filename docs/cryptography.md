# Cryptography Architecture (Phase 0, Milestone 0.3)

> **Important Notices**
> - Aether is **not** currently a production-ready vault.
> - Aether is **not** claiming zero-knowledge security.
> - Aether does **not** claim FIPS certification.

## Threat Model

Milestone 0.3 provides an isolated, in-memory cryptographic primitive layer (`internal/crypto`). It protects confidentiality and integrity of payloads using AES-256-GCM when provided with a valid 32-byte key and AAD. Persistent key storage, unsealing, authentication, and network transport are out of scope for this milestone.

## AES-256-GCM Usage

- Uses Go's standard `crypto/aes`, `crypto/cipher`, and `crypto/rand`.
- Requires an exact 32-byte (`KeySize`) key; all other lengths return `ErrInvalidKeyLength`.
- Generates a fresh 12-byte (`NonceSize`) random nonce per encryption via `crypto/rand.Read`.
- Never uses `math/rand` or fixed nonces.
- Enforces `MaxPlaintextSize` (16 MiB) and `MaxEnvelopeSize` (24 MiB) before allocation where practical.
- Returns generic errors (`ErrDecryptionFailed`, `ErrInvalidEnvelope`) without leaking keys, plaintext, or ciphertext.

## Ciphertext Envelope Format

`Envelope` is a versioned container:

```json
{
  "version": 1,
  "algorithm": "AES-256-GCM",
  "key_version": 1,
  "nonce": "<base64>",
  "ciphertext": "<base64>"
}
```

- `version`: Must be `1` (`EnvelopeVersion`).
- `algorithm`: Must be `"AES-256-GCM"` (`AlgorithmAES256GCM`).
- `key_version`: Must be `>= 1`.
- `nonce` and `ciphertext`: Stored as `[]byte` internally and base64-encoded in JSON. `UnmarshalEnvelope` rejects unknown fields, malformed JSON, invalid lengths, and oversized inputs.

## AAD Construction

To prevent silent modification of envelope metadata, `buildAAD` constructs a deterministic, length-prefixed binary AAD:

```text
uint32_be(version) || uint32_be(len(algorithm)) || algorithm || uint32_be(key_version) || uint32_be(len(callerAAD)) || callerAAD
```

Both envelope metadata and the caller's AAD are authenticated by AES-GCM.

## Key Hierarchy Design (Future)

```text
Unseal mechanism (Shamir / KMS)
    |
    v
Root encryption key
    |
    v
Key encryption key (KEK)
    |
    v
Data encryption key (DEK)
    |
    v
Encrypted secret
```

In Milestone 0.3, only `GenerateKey()` (32 random bytes via `crypto/rand`) is implemented. Persistent key wrapping and unsealing will be implemented in Phase 1.

## Key Versioning & Rotation Considerations

- Every `Envelope` records `key_version` so future keyrings can decrypt older ciphertexts while encrypting new writes under the latest active key version.
- Rotating a parent key (KEK/Root) will only require re-wrapping child keys.

## FIPS Compatibility Considerations

- Aether uses only Go standard library cryptographic packages, which is a prerequisite for future `GOFIPS140` builds (targeted for Phase 4).
- Using standard library packages does **not** certify Aether as FIPS-validated.

## Security Limitations

- **Memory Zeroization:** Go's garbage collector may copy or retain `[]byte` key material in memory until reclaimed. Callers should minimize key lifetimes and never log or JSON-serialize raw keys.
- **No Key Management Yet:** Keys are caller-supplied in this milestone; Shamir unseal and Cloud KMS integration are deferred to Phase 1.
