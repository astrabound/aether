# Vault Lifecycle & State Management (Phase 1, Milestone 1.1A)

## State Machine

Aether's vault lifecycle consists of three explicit states:

1. **Uninitialized:** No initialization metadata exists in storage. The vault is sealed.
2. **Sealed:** Initialization metadata exists in storage, but no valid unseal key material is present in memory.
3. **Unsealed:** Initialization metadata exists and valid 32-byte key material is present in memory.

### Allowed Transitions

```text
Uninitialized --[Initialize]--> Sealed
Sealed        --[Unseal(key)]--> Unsealed
Unsealed      --[Seal()]-------> Sealed
```

Invalid transitions (such as unsealing an uninitialized vault, initializing twice, or sealing an already sealed vault) return explicit errors (`ErrNotInitialized`, `ErrAlreadyInitialized`, `ErrAlreadySealed`, `ErrAlreadyUnsealed`).

## Initialization Metadata

On `Initialize`, Aether atomically persists non-sensitive metadata under `sys/init_metadata` using `store.PutIfAbsent`:

```json
{
  "version": 1,
  "initialized_at": "2026-12-30T12:00:00Z",
  "key_version": 1,
  "seal_type": "pending"
}
```

No plaintext or wrapped root keys are persisted in Milestone 1.1A.

## Restart Behavior

- On startup (`vault.New`), Aether reads `sys/init_metadata` from storage.
- If absent, the vault starts in `Uninitialized`.
- If present, the vault starts in `Sealed`.
- **Security Invariant:** Aether never persists an `unsealed` boolean. Unsealed status strictly requires valid key material in memory.

## Health Endpoint (`GET /v1/sys/health`)

- Returns `200 OK` with JSON:
  ```json
  {
    "status": "development",
    "initialized": false,
    "sealed": true
  }
  ```
- `SealedMiddleware` enforces default-deny on protected routes, returning `503 Service Unavailable` when the vault is sealed, while explicitly allowing `GET /v1/sys/health`.

## Future Integration

- **Shamir Secret Sharing:** `Initialize` will generate the root key, split the unseal key into Shamir shares, and persist the wrapped root key. `Unseal` will reconstruct the key from threshold shares.
- **KMS Auto-Unseal:** `vault.New` will optionally fetch and unwrap the root key from a configured Cloud KMS provider on startup.
