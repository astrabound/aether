# REST API Security Hardening (Phase 1, Milestone 1.8)

> **Notice:** Aether is **not** yet a production-ready vault. No secret-management, initialization, unseal, or policy-management HTTP endpoints are exposed in this milestone.

## HTTP Server Configuration

`api.NewServer` configures `net/http.Server` with:
- `ReadHeaderTimeout`: `5s`
- `ReadTimeout`: `15s`
- `WriteTimeout`: `15s`
- `IdleTimeout`: `60s`
- `MaxHeaderBytes`: `64 KiB`
- Graceful shutdown (`srv.Shutdown`) with `10s` timeout on `SIGINT`/`SIGTERM`.

## TLS Requirements

- `api.TLSConfig(certFile, keyFile)` enforces `tls.VersionTLS12` minimum (preferring TLS 1.3).
- Invalid or missing certificate/key pairs fail startup immediately.
- Plaintext HTTP is intended only for local loopback development.

## Security Middleware Stack

1. **Request ID (`RequestIDMiddleware`):** Generates a fresh 128-bit hex `X-Request-ID` per request (ignoring client-supplied IDs), attaches it to `context.Context`, and includes it in error responses and structured logs.
2. **Security Headers (`SecurityHeadersMiddleware`):** Sets `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, and `Strict-Transport-Security` when TLS is enabled.
3. **Rate Limiting (`RateLimiter`):** Bounded per-IP fixed-window limiter keyed by `r.RemoteAddr` (never trusting spoofable `X-Forwarded-For` headers), returning `429 Too Many Requests`.
4. **Request Size Limits (`MaxBodySizeMiddleware`):** Bounds request bodies with `http.MaxBytesReader`, returning `413 Payload Too Large`.
5. **Authentication & Cedar Boundaries (`AuthMiddleware`, `AuthorizeMiddleware`):** Default-deny (`401` / `403`); never trusts caller-supplied identity headers; integrates `policy.Authorizer` and `audit.Service` with `RequestID` propagation and fail-closed audit semantics.
6. **Sealed-State Enforcement (`SealedMiddleware`):** Returns `503 Service Unavailable` for protected routes while sealed, allowing `GET /v1/sys/health`.

## Safe Error Format

All API errors return:
```json
{
  "error": {
    "code": "forbidden",
    "message": "Access denied"
  },
  "request_id": "..."
}
```
Stack traces, database errors, keys, and tokens are never included.

## Reverse-Proxy Assumptions

If deployed behind a reverse proxy, terminate TLS at the proxy only on a trusted private network, and configure trusted-proxy IP extraction before enabling `X-Forwarded-For` rate limiting.
