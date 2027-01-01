package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestTokenFingerprintIsStableWithoutExposingToken(t *testing.T) {
	first, err := TokenFingerprint(" bearer-secret ")
	if err != nil {
		t.Fatal(err)
	}
	second, err := TokenFingerprint("bearer-secret")
	if err != nil {
		t.Fatal(err)
	}
	if first != second || first == "bearer-secret" || len(first) == 0 {
		t.Fatalf("unexpected fingerprint: %q %q", first, second)
	}
	if _, err := TokenFingerprint(" "); err == nil {
		t.Fatal("expected empty token to be rejected")
	}
}

func TestGenerateTokenSuccess(t *testing.T) {
	token, err := GenerateToken("usr_123", "admin")
	if err != nil {
		t.Fatalf("Expected no error, got %v", err)
	}

	if token.UserID != "usr_123" {
		t.Errorf("Expected UserID 'usr_123', got '%s'", token.UserID)
	}

	if token.Role != "admin" {
		t.Errorf("Expected Role 'admin', got '%s'", token.Role)
	}
}

func TestGenerateTokenEmptyUser(t *testing.T) {
	_, err := GenerateToken("", "admin")
	if err == nil {
		t.Fatal("Expected error for empty userID, got nil")
	}
}

func TestValidateToken(t *testing.T) {
	validToken := TokenClaim{
		UserID:    "usr_123",
		Role:      "user",
		ExpiresAt: time.Now().Add(1 * time.Hour),
	}

	if !ValidateToken(validToken) {
		t.Error("Expected token to be valid")
	}

	expiredToken := TokenClaim{
		UserID:    "usr_123",
		Role:      "user",
		ExpiresAt: time.Now().Add(-1 * time.Hour),
	}

	if ValidateToken(expiredToken) {
		t.Error("Expected expired token to be invalid")
	}
}

func TestGenerateTokenRejectsWhitespaceUser(t *testing.T) {
	if _, err := GenerateToken("   ", "user"); err == nil {
		t.Fatal("expected whitespace-only user ID to be rejected")
	}
}

func TestGenerateTokenRejectsUnknownRole(t *testing.T) {
	if _, err := GenerateToken("usr_123", "superadmin"); err == nil {
		t.Fatal("expected unsupported role to be rejected")
	}
}

func TestGenerateTokenNormalizesUserAndRole(t *testing.T) {
	token, err := GenerateToken(" usr_123 ", " ADMIN ")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if token.UserID != "usr_123" || token.Role != "admin" {
		t.Fatalf("unexpected normalized claims: %#v", token)
	}
}

func TestValidateTokenRejectsUnknownRole(t *testing.T) {
	token := TokenClaim{UserID: "usr_123", Role: "root", ExpiresAt: time.Now().Add(time.Hour)}
	if ValidateToken(token) {
		t.Fatal("expected unsupported role to be invalid")
	}
}

func TestSignedJWTRoundTrip(t *testing.T) {
	secret := "0123456789abcdef0123456789abcdef"
	token, err := GenerateJWT(" usr_123 ", " ADMIN ", secret)
	if err != nil {
		t.Fatalf("GenerateJWT failed: %v", err)
	}
	claim, err := VerifyJWT(token, secret)
	if err != nil {
		t.Fatalf("VerifyJWT failed: %v", err)
	}
	if claim.UserID != "usr_123" || claim.Role != "admin" || time.Until(claim.ExpiresAt) <= 0 {
		t.Fatalf("unexpected verified claims: %#v", claim)
	}
}

func TestSignedJWTRejectsTampering(t *testing.T) {
	secret := "0123456789abcdef0123456789abcdef"
	token, err := GenerateJWT("usr_123", "user", secret)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(token, ".")
	parts[1] = base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"attacker","role":"admin","exp":9999999999,"iat":1,"iss":"auth-service-go","aud":"portfolio-api"}`))
	if _, err := VerifyJWT(strings.Join(parts, "."), secret); err == nil {
		t.Fatal("expected tampered token to be rejected")
	}
}

func TestSignedJWTRequiresStrongSecret(t *testing.T) {
	if _, err := GenerateJWT("usr_123", "user", "short"); err == nil {
		t.Fatal("expected short secret to be rejected")
	}
}

func TestVerifyJWTRejectsOversizedToken(t *testing.T) {
	secret := "0123456789abcdef0123456789abcdef"
	token := strings.Repeat("a", maximumTokenBytes+1)
	if _, err := VerifyJWT(token, secret); err == nil {
		t.Fatal("expected oversized JWT to be rejected")
	}
}

func TestSignedJWTRejectsWrongSecret(t *testing.T) {
	secret := "0123456789abcdef0123456789abcdef"
	token, err := GenerateJWT("usr_123", "user", secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyJWT(token, "abcdef0123456789abcdef0123456789"); err == nil {
		t.Fatal("expected token signed with another secret to be rejected")
	}
}

func TestSignedJWTRejectsFutureIssuedAt(t *testing.T) {
	secret := "0123456789abcdef0123456789abcdef"
	token, err := GenerateJWT("usr_123", "user", secret)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(token, ".")
	payload := `{"sub":"usr_123","role":"user","exp":4102444800,"iat":4102444740,"iss":"auth-service-go","aud":"portfolio-api"}`
	parts[1] = base64.RawURLEncoding.EncodeToString([]byte(payload))
	unsigned := parts[0] + "." + parts[1]
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(unsigned))
	parts[2] = base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if _, err := VerifyJWT(strings.Join(parts, "."), secret); err == nil {
		t.Fatal("expected JWT with future iat to be rejected")
	}
}

func TestVerifyJWTRejectsInvalidSignedClaims(t *testing.T) {
	secret := "0123456789abcdef0123456789abcdef"
	validToken, err := GenerateJWT("usr_123", "user", secret)
	if err != nil {
		t.Fatal(err)
	}
	header := strings.Split(validToken, ".")[0]
	now := time.Now().UTC().Unix()

	tests := []struct {
		name    string
		payload string
	}{
		{
			name:    "empty subject",
			payload: `{"sub":" ","role":"user","exp":` + fmt.Sprint(now+3600) + `,"iat":` + fmt.Sprint(now) + `, "iss":"auth-service-go","aud":"portfolio-api"}`,
		},
		{
			name:    "unsupported role",
			payload: `{"sub":"usr_123","role":"root","exp":` + fmt.Sprint(now+3600) + `,"iat":` + fmt.Sprint(now) + `, "iss":"auth-service-go","aud":"portfolio-api"}`,
		},
		{
			name:    "wrong issuer",
			payload: `{"sub":"usr_123","role":"user","exp":` + fmt.Sprint(now+3600) + `,"iat":` + fmt.Sprint(now) + `, "iss":"other-service","aud":"portfolio-api"}`,
		},
		{
			name:    "wrong audience",
			payload: `{"sub":"usr_123","role":"user","exp":` + fmt.Sprint(now+3600) + `,"iat":` + fmt.Sprint(now) + `, "iss":"auth-service-go","aud":"other-api"}`,
		},
		{
			name:    "expiry not after issue time",
			payload: `{"sub":"usr_123","role":"user","exp":` + fmt.Sprint(now+3600) + `,"iat":` + fmt.Sprint(now+3600) + `,"iss":"auth-service-go","aud":"portfolio-api"}`,
		},
		{
			name:    "lifetime exceeds configured maximum",
			payload: `{"sub":"usr_123","role":"user","exp":` + fmt.Sprint(now+int64(jwtLifetime.Seconds())+3600) + `,"iat":` + fmt.Sprint(now) + `,"iss":"auth-service-go","aud":"portfolio-api"}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			payload := base64.RawURLEncoding.EncodeToString([]byte(tt.payload))
			unsigned := header + "." + payload
			mac := hmac.New(sha256.New, []byte(secret))
			_, _ = mac.Write([]byte(unsigned))
			token := unsigned + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

			if _, err := VerifyJWT(token, secret); err == nil {
				t.Fatal("expected invalid claims to be rejected")
			}
		})
	}
}

func TestGenerateTokenRejectsOversizedUserID(t *testing.T) {
	userID := strings.Repeat("u", maximumUserIDBytes+1)
	if _, err := GenerateToken(userID, "user"); err == nil {
		t.Fatal("expected oversized user ID to be rejected")
	}
}

func TestGenerateTokenAcceptsMaximumUserIDLength(t *testing.T) {
	userID := strings.Repeat("u", maximumUserIDBytes)
	claim, err := GenerateToken(userID, "user")
	if err != nil {
		t.Fatalf("unexpected error for maximum-sized user ID: %v", err)
	}
	if claim.UserID != userID {
		t.Fatal("user ID changed unexpectedly")
	}
}

func TestVerifyJWTRejectsOversizedSubject(t *testing.T) {
	secret := "0123456789abcdef0123456789abcdef"
	token, err := GenerateJWT("usr_123", "user", secret)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(token, ".")
	payload := `{"sub":"` + strings.Repeat("u", maximumUserIDBytes+1) + `","role":"user","exp":4102444800,"iat":1,"iss":"auth-service-go","aud":"portfolio-api"}`
	parts[1] = base64.RawURLEncoding.EncodeToString([]byte(payload))
	unsigned := parts[0] + "." + parts[1]
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(unsigned))
	parts[2] = base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if _, err := VerifyJWT(strings.Join(parts, "."), secret); err == nil {
		t.Fatal("expected JWT with oversized subject to be rejected")
	}
}

func TestVerifyJWTRejectsMalformedInputs(t *testing.T) {
	secret := "0123456789abcdef0123456789abcdef"
	tests := []struct {
		name  string
		token string
	}{
		{name: "missing segments", token: "only-one-segment"},
		{name: "invalid header encoding", token: "%%% .e30.signature"},
		{
			name:  "unsupported algorithm",
			token: base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + ".e30.signature",
		},
		{
			name:  "wrong token type",
			token: base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"NOT-JWT"}`)) + ".e30.signature",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := VerifyJWT(test.token, secret); err == nil {
				t.Fatal("expected malformed or unsupported JWT to be rejected")
			}
		})
	}
}

func TestValidateTokenRejectsOversizedUserID(t *testing.T) {
	claim := TokenClaim{
		UserID:    strings.Repeat("u", maximumUserIDBytes+1),
		Role:      "user",
		ExpiresAt: time.Now().Add(time.Hour),
	}
	if ValidateToken(claim) {
		t.Fatal("expected oversized in-memory user ID to be invalid")
	}
}

func TestValidateTokenRejectsNoncanonicalClaims(t *testing.T) {
	now := time.Now().UTC()
	cases := []TokenClaim{
		{UserID: " usr_123", Role: "admin", ExpiresAt: now.Add(time.Hour)},
		{UserID: "usr_123 ", Role: "user", ExpiresAt: now.Add(time.Hour)},
		{UserID: "usr_123", Role: " ADMIN ", ExpiresAt: now.Add(time.Hour)},
		{UserID: "usr_123", Role: "Admin", ExpiresAt: now.Add(time.Hour)},
		{UserID: "usr_123", Role: "admin", ExpiresAt: now.Add(72 * time.Hour)},
	}
	for _, claim := range cases {
		if ValidateToken(claim) {
			t.Fatalf("noncanonical claim must be rejected: %#v", claim)
		}
	}
}

func TestVerifyJWTRejectsSignedNoncanonicalSubject(t *testing.T) {
	secret := "0123456789abcdef0123456789abcdef"
	baseToken, err := GenerateJWT("usr_123", "user", secret)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(baseToken, ".")
	now := time.Now().UTC().Unix()
	for _, subject := range []string{" usr_123", "usr_123 ", "  "} {
		payload := fmt.Sprintf(
			`{"sub":%q,"role":"user","exp":%d,"iat":%d,"iss":"auth-service-go","aud":"portfolio-api"}`,
			subject, now+3600, now,
		)
		encodedPayload := base64.RawURLEncoding.EncodeToString([]byte(payload))
		unsigned := parts[0] + "." + encodedPayload
		mac := hmac.New(sha256.New, []byte(secret))
		_, _ = mac.Write([]byte(unsigned))
		signed := unsigned + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
		if _, err := VerifyJWT(signed, secret); err == nil {
			t.Fatalf("noncanonical signed subject %q must be rejected", subject)
		}
	}
}

func TestValidateTokenAllowsCurrentCanonicalClaim(t *testing.T) {
	claim, err := GenerateToken(" usr_123 ", " ADMIN ")
	if err != nil {
		t.Fatal(err)
	}
	if !ValidateToken(claim) {
		t.Fatal("canonical generated claim should remain valid")
	}
}

func TestUserIDPreservesUnicodeIdentity(t *testing.T) {
	invalid := string([]byte{'a', 0xff, 'b'})
	if _, err := GenerateToken(invalid, "user"); err == nil {
		t.Error("invalid UTF-8 was accepted by GenerateToken")
	}
	if _, err := GenerateJWT(invalid, "user", middlewareTestSecret); err == nil {
		t.Error("invalid UTF-8 was accepted by GenerateJWT")
	}
	if ValidateToken(TokenClaim{UserID: invalid, Role: "user", ExpiresAt: time.Now().Add(time.Hour)}) {
		t.Error("invalid UTF-8 was accepted by ValidateToken")
	}
	for _, subject := range []string{"Usuário-Ω-🚲", "literal-�", `escaped-\uD800`} {
		token, err := GenerateJWT(subject, "user", middlewareTestSecret)
		if err != nil {
			t.Fatal(err)
		}
		claim, err := VerifyJWT(token, middlewareTestSecret)
		if err != nil || claim.UserID != subject || !ValidateToken(claim) {
			t.Fatalf("valid Unicode identifier failed to round-trip")
		}
	}
}

func TestVerifyJWTRequiresCanonicalCompactEncoding(t *testing.T) {
	secret := strings.Repeat("s", minimumSecretBytes)
	token, err := GenerateJWT("synthetic-user", "user", secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyJWT(token, secret); err != nil {
		t.Fatal("issued token must verify", err)
	}
	parts := strings.Split(token, ".")
	// Require the canonical representation of the final partial Base64 digit.
	alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := strings.IndexByte(alphabet, parts[2][len(parts[2])-1])
	malformed := []string{
		token + "\r\n",
		strings.Join([]string{parts[0], parts[1], parts[2][:len(parts[2])-1] + string(alphabet[last+1])}, "."),
	}
	for i, value := range malformed {
		if _, err := VerifyJWT(value, secret); err == nil {
			t.Errorf("noncanonical fixture %d accepted", i)
		}
	}
}

func TestSubjectPresentationControlsRejectedAcrossClaims(t *testing.T) {
	now := time.Now().UTC()
	guard, err := NewBearerMiddleware(middlewareTestSecret, "user")
	if err != nil {
		t.Fatal(err)
	}
	handler := guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, fixture := range []struct{ name, subject string }{
		{"line control", "synthetic\nuser"},
		{"NUL", "synthetic\x00user"},
		{"DEL", "synthetic\x7fuser"},
		{"C1", "synthetic\u0085user"},
		{"line separator", "synthetic\u2028user"},
		{"paragraph separator", "synthetic\u2029user"},
		{"direction control", "synthetic\u202euser"},
		{"isolate control", "synthetic\u2066user"},
		{"invisible format only", "\u200d"},
		{"combining mark only", "\u0301"},
		{"leading control", "\nsynthetic"},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			if claim, err := GenerateToken(fixture.subject, "user"); err == nil || claim.UserID != "" {
				t.Error("issuance accepted an unsafe subject")
			}
			if token, err := GenerateJWT(fixture.subject, "user", middlewareTestSecret); err == nil || token != "" {
				t.Error("JWT issuance accepted an unsafe subject")
			}
			if ValidateToken(TokenClaim{UserID: fixture.subject, Role: "user", ExpiresAt: now.Add(time.Hour)}) {
				t.Error("in-memory validation accepted an unsafe subject")
			}
			payload, err := json.Marshal(jwtPayload{
				Subject: fixture.subject, Role: "user", IssuedAt: now.Unix(),
				ExpiresAt: now.Add(time.Hour).Unix(), Issuer: jwtIssuer, Audience: jwtAudience,
			})
			if err != nil {
				t.Fatal(err)
			}
			encode := base64.RawURLEncoding.EncodeToString
			unsigned := encode([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + encode(payload)
			mac := hmac.New(sha256.New, []byte(middlewareTestSecret))
			_, _ = mac.Write([]byte(unsigned))
			signed := unsigned + "." + encode(mac.Sum(nil))
			if claim, err := VerifyJWT(signed, middlewareTestSecret); err == nil || claim.UserID != "" {
				t.Error("verification accepted an unsafe subject")
			} else if strings.Contains(err.Error(), fixture.subject) {
				t.Error("diagnostic disclosed the subject")
			}
			if _, err := VerifyAuthorizationHeader("Bearer "+signed, middlewareTestSecret); err == nil {
				t.Error("Bearer accepted an unsafe subject")
			}
			response := serveAuth(t, handler, "Bearer "+signed)
			if response.Code != http.StatusUnauthorized || response.Body.String() != "unauthorized\n" {
				t.Error("middleware did not reject before exposing a claim")
			}
		})
	}
}

func TestSubjectPreservesMultilingualIdentifiers(t *testing.T) {
	for _, subject := range []string{"Usuário-Ω", "مستخدم", "👩‍💻", "e\u0301", "literal-�"} {
		token, err := GenerateJWT(" "+subject+" ", "user", middlewareTestSecret)
		if err != nil {
			t.Fatal(err)
		}
		claim, err := VerifyJWT(token, middlewareTestSecret)
		if err != nil || claim.UserID != subject || !ValidateToken(claim) {
			t.Fatal("valid identifier did not round-trip")
		}
	}
}

func TestTokenFingerprintBoundsRawInput(t *testing.T) {
	cases := []struct {
		name, value string
		valid       bool
	}{
		{"exact bound", strings.Repeat("a", maximumTokenBytes), true},
		{"padded exact bound", " " + strings.Repeat("a", maximumTokenBytes-1), true},
		{"oversized token", strings.Repeat("a", maximumTokenBytes+1), false},
		{"oversized padding", strings.Repeat(" ", maximumTokenBytes) + "a", false},
		{"oversized Unicode padding", strings.Repeat("\u2003", maximumTokenBytes/3+1) + "a", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result, err := TokenFingerprint(tc.value)
			if tc.valid {
				if err != nil || result == "" {
					t.Fatal("valid fingerprint rejected")
				}
			} else if err == nil || result != "" {
				t.Fatal("oversized raw fingerprint input accepted")
			}
		})
	}
}
