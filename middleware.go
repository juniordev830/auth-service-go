package main

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// verifiedClaimKey is private so callers cannot inject an arbitrary claim via
// a string context key. Only the middleware should populate this value.
type verifiedClaimKey struct{}

// VerifiedClaim returns a JWT claim previously verified by the middleware.
// A false result means no verified, unexpired claim is present. This check
// does not reverify a signature or provide revocation.
func VerifiedClaim(ctx context.Context) (TokenClaim, bool) {
	if ctx == nil {
		return TokenClaim{}, false
	}
	claim, ok := ctx.Value(verifiedClaimKey{}).(TokenClaim)
	if !ok || !claim.ExpiresAt.After(time.Now()) {
		return TokenClaim{}, false
	}
	return claim, true
}

// NewBearerMiddleware protects an HTTP handler with HS256 Bearer verification.
//
// By default, any valid user/admin role is accepted. Supplying role names
// restricts access to exactly those roles. Configuration is validated eagerly.
// Invalid or missing credentials return 401, while valid but unauthorized
// roles return 403. No token or secret is written to the HTTP response.
func NewBearerMiddleware(secret string, allowedRoles ...string) (func(http.Handler) http.Handler, error) {
	if err := validateSecret(secret); err != nil {
		return nil, err
	}
	allowed := make(map[string]struct{}, len(allowedRoles))
	for _, role := range allowedRoles {
		if role != "user" && role != "admin" {
			return nil, errors.New("allowed roles must be user or admin")
		}
		if _, duplicated := allowed[role]; duplicated {
			return nil, errors.New("duplicate allowed role")
		}
		allowed[role] = struct{}{}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claim, err := VerifyAuthorizationRequest(r, secret)
			if err != nil {
				writeUnauthorized(w)
				return
			}
			if len(allowed) > 0 {
				if _, ok := allowed[claim.Role]; !ok {
					w.Header().Set("Cache-Control", "no-store")
					w.Header().Set("X-Content-Type-Options", "nosniff")
					http.Error(w, "forbidden", http.StatusForbidden)
					return
				}
			}
			// Conservative default for authenticated content; a host handler
			// may explicitly choose another policy for its own response.
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			ctx := context.WithValue(r.Context(), verifiedClaimKey{}, claim)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}, nil
}

func writeUnauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="portfolio-api"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}
