# Vault Lifecycle & Shamir Unseal (Phase 1, Milestones 1.1A & 1.1B)

> **Notice:** Aether is **not** yet a production-ready vault.

## State Machine

1. **Uninitialized:** No initialization metadata or encrypted root key exists in
   storage.
2. **Sealed:** Initialization metadata and encrypted root key exist in storage,
   but no plaintext root key is in memory.
3. **Unsealed:** The root encryption key has been decrypted and verified in
   memory.

### Allowed Transitions

```text
Uninitialized --[Initialize(shares, threshold)]--> Sealed
Sealed        --[Unseal(share) x threshold]------> Unsealed
Unsealed      --[Seal()]-------------------------> Sealed
```

## Initialization Ceremony

1. `Initialize` validates `SecretThreshold >= 2` and
   `SecretThreshold <= SecretShares`.
2. Generates a 32-byte random `unsealKey` and 32-byte random `rootKey` via
   `crypto/rand`.
3. Encrypts `rootKey` with `unsealKey` using AES-256-GCM
   (`crypto.SealEnvelope`), binding `InitMetadata` into AAD.
4. Splits `unsealKey` into `SecretShares` Shamir shares using
   `github.com/hashicorp/vault/shamir`.
5. Atomically persists `sys/init_metadata` and `sys/root_key` inside a single
   storage transaction (`PutIfAbsent`).
6. Returns the shares once; the vault remains **Sealed** until operators unseal
   it.

## Manual Threshold Unseal

- Operators submit one share at a time via `Unseal(ctx, share)`.
- Duplicate or malformed shares are rejected immediately (`ErrDuplicateShare`,
  `ErrInvalidShare`).
- Once `SecretThreshold` shares are collected, `shamir.Combine` reconstructs
  `unsealKey`, which is used to decrypt and authenticate `sys/root_key`.
- Accumulated shares are **always** cleared from memory after reconstruction
  (success or failure).
- Only after AES-GCM tag verification succeeds does the vault transition to
  `Unsealed`.

## Key Persistence Rules

- **Persisted:** `InitMetadata` (`sys/init_metadata`) and the encrypted
  `rootKey` envelope (`sys/root_key`).
- **Never Persisted:** Plaintext `rootKey`, plaintext `unsealKey`, Shamir
  shares, or partial unseal submissions.

## Recovery & Backup Considerations

- Losing more than `SecretShares - SecretThreshold` shares permanently prevents
  unsealing.
- Backups of the SQLite database contain only the encrypted `rootKey` envelope;
  operators must back up Shamir shares separately and offline.
