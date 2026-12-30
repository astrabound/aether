# OIDC Authentication (Phase 1.4)

## Overview

Aether supports human authentication via a single configurable OpenID Connect (OIDC) provider using Authorization Code Flow with PKCE (`S256`), built on `github.com/coreos/go-oidc/v3` and `golang.org/x/oauth2`.

## Configuration

`auth.OIDCConfig` requires:
- `IssuerURL` (HTTPS required for non-loopback hosts)
- `ClientID` (and optional `ClientSecret`)
- `RedirectURL` (HTTPS required for non-loopback hosts)
- `AllowedAudiences`
- `SessionDuration`

## Identity Mapping

Verified ID tokens are mapped to Cedar principals using `issuer + "|" + subject` (`Aether::User::<issuer>|<sub >`). Email addresses are never used as unique identity keys.

## Session Security

- Sessions use 256-bit random IDs (`crypto/rand`) stored in memory with strict expiration.
- No OIDC access, refresh, or ID tokens are persisted.
- Browser callbacks set `HttpOnly`, `SameSite=Lax`, and `Secure` (when TLS is enabled) cookies.
- `POST /v1/auth/logout` invalidates the session immediately.

## API Endpoints

- `GET /v1/auth/oidc/login`
- `GET /v1/auth/oidc/callback`
- `POST /v1/auth/logout`
- `GET /v1/kv/data/{path...}` (requires verified session + Cedar + unsealed vault)
- `PUT /v1/kv/data/{path...}` (requires verified session + Cedar + unsealed vault)
