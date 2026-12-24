package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestVerifyJWTRejectsUnrepresentableLifetime(t *testing.T) {
	now := time.Now().UTC().Unix()
	for _, test := range []struct {
		name string
		iat  int64
		exp  int64
	}{
		{"minimum issue timestamp", -9223372036854775808, now + 3600},
		{"maximum expiry timestamp", now, 9223372036854775807},
		{"both extremes", -9223372036854775808, 9223372036854775807},
	} {
		t.Run(test.name, func(t *testing.T) {
			const secret = middlewareTestSecret
			encode := base64.RawURLEncoding.EncodeToString
			header := encode([]byte(`{"alg":"HS256","typ":"JWT"}`))
			payload := encode([]byte(fmt.Sprintf(`{"sub":"demo-user","role":"user","exp":%d,"iat":%d,"iss":"auth-service-go","aud":"portfolio-api"}`, test.exp, test.iat)))
			unsigned := header + "." + payload
			mac := hmac.New(sha256.New, []byte(secret))
			_, _ = mac.Write([]byte(unsigned))
			token := unsigned + "." + encode(mac.Sum(nil))
			if _, err := VerifyJWT(token, secret); err == nil {
				t.Fatal("accepted token with unrepresentable lifetime")
			}
		})
	}
}

// Exercise the hosting contract over real loopback HTTP rather than only a recorder.
func TestAuthorizationBoundaryOverHTTP(t *testing.T) {
	guard, err := NewBearerMiddleware(middlewareTestSecret, "admin")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claim, ok := VerifiedClaim(r.Context())
		if !ok || claim.Role != "admin" || claim.UserID != "demo-user" {
			http.Error(w, "unexpected claim", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})))
	defer server.Close()
	admin := signedJWT(t, "demo-user", "admin")
	user := signedJWT(t, "demo-user", "user")
	for _, test := range []struct {
		name   string
		values []string
		status int
	}{
		{"missing", nil, 401},
		{"malformed", []string{"Bearer invalid"}, 401},
		{"duplicate", []string{"Bearer " + admin, "Bearer " + admin}, 401},
		{"wrong role", []string{"Bearer " + user}, 403},
		{"verified admin", []string{"Bearer " + admin}, 204},
	} {
		t.Run(test.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, server.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, value := range test.values {
				req.Header.Add("Authorization", value)
			}
			resp, err := server.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != test.status || resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
				t.Fatalf("status=%d, expected=%d; cache or nosniff policy may be missing", resp.StatusCode, test.status)
			}
			if test.status == 401 && resp.Header.Get("WWW-Authenticate") == "" {
				t.Fatal("missing challenge")
			}
		})
	}
}
