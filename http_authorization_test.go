package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestVerifyAuthorizationRequestAcceptsSingleValidBearer(t *testing.T) {
	token, err := GenerateJWT("client_123", "user", bearerTestSecret)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("GET", "/private", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	claims, err := VerifyAuthorizationRequest(request, bearerTestSecret)
	if err != nil {
		t.Fatalf("valid token was rejected: %v", err)
	}
	if claims.UserID != "client_123" || claims.Role != "user" {
		t.Fatalf("unexpected claims: %#v", claims)
	}
}

func TestVerifyAuthorizationRequestRejectsMissingDuplicateAndMalformedHeaders(t *testing.T) {
	token, err := GenerateJWT("client_123", "admin", bearerTestSecret)
	if err != nil {
		t.Fatal(err)
	}
	for name, request := range map[string]func() *http.Request{
		"missing": func() *http.Request {
			return httptest.NewRequest("GET", "/private", nil)
		},
		"duplicate": func() *http.Request {
			r := httptest.NewRequest("GET", "/private", nil)
			r.Header.Add("Authorization", "Bearer "+token)
			r.Header.Add("Authorization", "Bearer "+token)
			return r
		},
		"mixed case duplicates": func() *http.Request {
			r := httptest.NewRequest("GET", "/private", nil)
			r.Header["Authorization"] = []string{"Bearer " + token}
			r.Header["authorization"] = []string{"Bearer " + token}
			return r
		},
		"empty": func() *http.Request {
			r := httptest.NewRequest("GET", "/private", nil)
			r.Header.Set("Authorization", "")
			return r
		},
		"wrong scheme": func() *http.Request {
			r := httptest.NewRequest("GET", "/private", nil)
			r.Header.Set("Authorization", "Basic "+token)
			return r
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := VerifyAuthorizationRequest(request(), bearerTestSecret); err == nil {
				t.Fatal("expected request authorization to fail")
			}
		})
	}
	if _, err := VerifyAuthorizationRequest(nil, bearerTestSecret); err == nil {
		t.Fatal("nil requests must be rejected")
	}
}

// A programmatically assembled request may have an empty header slice under
// another spelling. It is still an ambiguous header map, even if only one
// of the keys supplies a credential.
func TestMiddlewareRejectsAmbiguousEmptyAuthorizationAlias(t *testing.T) {
	token, err := GenerateJWT("synthetic-client", "admin", bearerTestSecret)
	if err != nil {
		t.Fatal(err)
	}
	protect, err := NewBearerMiddleware(bearerTestSecret, "admin")
	if err != nil {
		t.Fatal(err)
	}
	called := false
	handler := protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, key := range []string{"authorization", "AUTHORIZATION"} {
		t.Run(key, func(t *testing.T) {
			for _, absent := range [][]string{nil, {}} {
				r := httptest.NewRequest(http.MethodGet, "/private", nil)
				r.Header.Set("Authorization", "Bearer "+token)
				r.Header[key] = absent
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, r)
				if called || w.Code != http.StatusUnauthorized {
					t.Fatalf("ambiguous header accepted: status %d", w.Code)
				}
				if w.Header().Get("Cache-Control") != "no-store" {
					t.Fatal("authentication failure must not be cached")
				}
			}
		})
	}
}
