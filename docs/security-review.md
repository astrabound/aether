# Security Review & Readiness Report (Phase 1, Milestone 1.11)

> **Readiness Statement:** Aether Vault is **not** production-ready and does
> **not** claim FIPS certification or zero-knowledge security.

## Findings

### F-01: HTTP Client Followed Redirects by Default

- **Severity:** Medium
- **Affected Component:** `pkg/client/client.go`
- **Description:** `http.Client` did not set `CheckRedirect`, allowing automatic
  following of 3xx redirects (potential HTTPS-to-HTTP downgrade or SSRF hop).
- **Recommended Remediation:** Set `CheckRedirect` to return
  `http.ErrUseLastResponse`.
- **Fix Status:** **Fixed** in `pkg/client/client.go` with regression test
  `TestClientDoesNotFollowRedirects` in `pkg/client/client_test.go`.

### F-02: Plaintext HTTP Allowed on Non-Loopback Addresses

- **Severity:** Low
- **Affected Component:** `cmd/aether/main.go`, `internal/config/config.go`
- **Description:** Default bind address is loopback (`127.0.0.1:14009`), but
  configuring `AETHER_ADDRESS` to a non-loopback IP without TLS would serve
  plaintext HTTP.
- **Recommended Remediation:** Enforce TLS whenever binding to a non-loopback
  address in production startup.
- **Fix Status:** Documented (deferred to production deployment/TLS wiring).

### F-03: Sealed-State Audit Events Buffered in Memory

- **Severity:** Informational
- **Affected Component:** `internal/vault/vault.go`
- **Description:** Lifecycle events (`Initialize`, `Unseal`) occurring while
  sealed are buffered in memory if `KeyProvider` is unavailable and flushed upon
  unseal. A crash before unsealing loses buffered events.
- **Fix Status:** Documented in `docs/audit.md` as an intentional tradeoff to
  avoid bricking the vault.

### F-04: Go GC Memory Retention

- **Severity:** Informational
- **Affected Component:** `internal/crypto/`, `internal/vault/`
- **Description:** Go's garbage collector may retain copies of `[]byte` key
  material until reclaimed.
- **Fix Status:** Documented in `docs/cryptography.md` and
  `docs/threat-model.md`.

### F-05: `govulncheck` Advisories on `github.com/hashicorp/vault@v1.21.4`

- **Severity:** Informational (Resolved)
- **Affected Component:** `go.mod` / `internal/vault/shamir.go`
- **Advisories:** `GO-2026-5487`, `GO-2026-5262`, `GO-2026-5247`, `GO-2026-5199`
- **Description:** Removed `github.com/hashicorp/vault` from `go.mod` and
  replaced it with a minimal, constant-time GF(2^8) Shamir implementation in
  `internal/vault/shamir.go`.
- **Fix Status:** **Fixed**; `govulncheck ./...` reports 0 vulnerabilities.

## Release Blockers (Before v1.0)

1. Implement parked milestones: KMS Auto-Unseal (`1.2`), KV v2 (`1.3`), OIDC
   (`1.4`), Kubernetes Auth (`1.5`).
2. Enforce TLS on non-loopback listeners.
3. Integrate durable `KeyProvider` and external `CheckpointStore` for audit
   logging.
