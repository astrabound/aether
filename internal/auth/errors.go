package auth

import "errors"

var (
	ErrInvalidConfig     = errors.New("auth: invalid OIDC configuration")
	ErrInvalidState      = errors.New("auth: invalid or expired login state")
	ErrInvalidNonce      = errors.New("auth: invalid ID token nonce")
	ErrTokenVerification = errors.New("auth: ID token verification failed")
	ErrSessionNotFound   = errors.New("auth: session not found")
	ErrSessionExpired    = errors.New("auth: session expired")
)
