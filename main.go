package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const jwtIssuer = "auth-service-go"
const jwtAudience = "portfolio-api"
const jwtLifetime = 24 * time.Hour
const minimumSecretBytes = 32
const maximumTokenBytes = 8 * 1024
const maximumUserIDBytes = 256

type TokenClaim struct {
	UserID    string    `json:"user_id"`
	Role      string    `json:"role"`
	ExpiresAt time.Time `json:"expires_at"`
}

type jwtHeader struct {
	Algorithm string `json:"alg"`
	Type      string `json:"typ"`
}

type jwtPayload struct {
	Subject   string `json:"sub"`
	Role      string `json:"role"`
	ExpiresAt int64  `json:"exp"`
	IssuedAt  int64  `json:"iat"`
	Issuer    string `json:"iss"`
	Audience  string `json:"aud"`
}

func validateSecret(secret string) error {
	if len([]byte(secret)) < minimumSecretBytes {
		return errors.New("JWT secret must contain at least 32 bytes")
	}
	return nil
}

// normalizeUserID shares one subject policy across issuance, JWT verification
// and in-memory claims. Check controls before trimming, so an invalid identity
// is never silently repaired. Preserve ordinary multilingual text and emoji.
func normalizeUserID(userID string) (string, error) {
	if !utf8.ValidString(userID) {
		return "", errors.New("userID must be valid UTF-8")
	}
	var visible bool
	for _, r := range userID {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) || r == '\u2028' || r == '\u2029' {
			return "", errors.New("userID contains presentation controls")
		}
		if unicode.IsGraphic(r) && !unicode.IsSpace(r) && !unicode.IsMark(r) {
			visible = true
		}
	}
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return "", errors.New("userID cannot be empty")
	}
	if !visible {
		return "", errors.New("userID requires visible content")
	}
	if len(userID) > maximumUserIDBytes {
		return "", errors.New("userID exceeds maximum allowed size")
	}
	return userID, nil
}

func GenerateToken(userID string, role string) (TokenClaim, error) {
	canonical, err := normalizeUserID(userID)
	if err != nil {
		return TokenClaim{}, err
	}
	userID = canonical
	role = strings.ToLower(strings.TrimSpace(role))
	if role != "user" && role != "admin" {
		return TokenClaim{}, errors.New("role must be either user or admin")
	}
	return TokenClaim{UserID: userID, Role: role, ExpiresAt: time.Now().UTC().Add(jwtLifetime)}, nil
}

// TokenFingerprint creates a SHA-256 identifier for local log correlation.
// Bound raw input before trimming so padding cannot evade the byte limit.
// This is not verification, anonymization or protection for low-entropy inputs.
func TokenFingerprint(token string) (string, error) {
	if len(token) > maximumTokenBytes {
		return "", errors.New("JWT exceeds maximum allowed size")
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return "", errors.New("token cannot be empty")
	}
	digest := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(digest[:]), nil
}

// GenerateJWT creates a compact HS256 JWT. Callers must supply a secret from a
// secret manager or environment variable; never commit production secrets.
func GenerateJWT(userID, role, secret string) (string, error) {
	if err := validateSecret(secret); err != nil {
		return "", err
	}
	claim, err := GenerateToken(userID, role)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	headerBytes, err := json.Marshal(jwtHeader{Algorithm: "HS256", Type: "JWT"})
	if err != nil {
		return "", err
	}
	payloadBytes, err := json.Marshal(jwtPayload{
		Subject: claim.UserID, Role: claim.Role,
		ExpiresAt: claim.ExpiresAt.Unix(), IssuedAt: now.Unix(),
		Issuer: jwtIssuer, Audience: jwtAudience,
	})
	if err != nil {
		return "", err
	}
	encoder := base64.RawURLEncoding
	unsigned := encoder.EncodeToString(headerBytes) + "." + encoder.EncodeToString(payloadBytes)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(unsigned))
	return unsigned + "." + encoder.EncodeToString(mac.Sum(nil)), nil
}

// VerifyJWT verifies the signature before trusting claims and validates the
// algorithm, issuer, audience, role, subject, issue time, and expiry.
func VerifyJWT(token, secret string) (TokenClaim, error) {
	if len(token) > maximumTokenBytes {
		return TokenClaim{}, errors.New("JWT exceeds maximum allowed size")
	}
	if err := validateSecret(secret); err != nil {
		return TokenClaim{}, err
	}
	// Compact JWTs have one canonical unpadded Base64URL encoding per segment.
	// Go decoders ignore CR/LF even in strict mode, so reject them explicitly.
	if strings.ContainsAny(token, "\r\n") {
		return TokenClaim{}, errors.New("malformed JWT")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return TokenClaim{}, errors.New("malformed JWT")
	}
	encoder := base64.RawURLEncoding.Strict()
	headerBytes, err := encoder.DecodeString(parts[0])
	if err != nil {
		return TokenClaim{}, errors.New("malformed JWT header")
	}
	var header jwtHeader
	if err := decodeJWTObject(headerBytes, &header, "alg", "typ"); err != nil || header.Algorithm != "HS256" || header.Type != "JWT" {
		return TokenClaim{}, errors.New("unsupported JWT header")
	}
	signature, err := encoder.DecodeString(parts[2])
	if err != nil {
		return TokenClaim{}, errors.New("malformed JWT signature")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(parts[0] + "." + parts[1]))
	if !hmac.Equal(signature, mac.Sum(nil)) {
		return TokenClaim{}, errors.New("invalid JWT signature")
	}
	payloadBytes, err := encoder.DecodeString(parts[1])
	if err != nil {
		return TokenClaim{}, errors.New("malformed JWT payload")
	}
	var payload jwtPayload
	if err := decodeJWTObject(payloadBytes, &payload, "sub", "role", "exp", "iat", "iss", "aud"); err != nil {
		return TokenClaim{}, errors.New("malformed JWT payload")
	}
	now := time.Now().UTC().Unix()
	canonical, err := normalizeUserID(payload.Subject)
	if err != nil || canonical != payload.Subject ||
		(payload.Role != "user" && payload.Role != "admin") ||
		payload.Issuer != jwtIssuer || payload.Audience != jwtAudience ||
		payload.ExpiresAt <= now || payload.IssuedAt > now+60 ||
		payload.ExpiresAt <= payload.IssuedAt ||
		// After the expiry ordering check above, unsigned subtraction preserves
		// the exact nonnegative difference even across the int64 boundaries.
		uint64(payload.ExpiresAt)-uint64(payload.IssuedAt) > uint64(jwtLifetime/time.Second)+60 {
		return TokenClaim{}, errors.New("invalid or expired JWT claims")
	}
	return TokenClaim{
		UserID: payload.Subject, Role: payload.Role,
		ExpiresAt: time.Unix(payload.ExpiresAt, 0).UTC(),
	}, nil
}

// ValidateToken validates an in-memory claim only; it does not verify a JWT.
func ValidateToken(claim TokenClaim) bool {
	// In-memory claims must have the same canonical format as signed claims.
	// Never silently accept padded identifiers or privileged roles with whitespace.
	canonical, err := normalizeUserID(claim.UserID)
	if err != nil || canonical != claim.UserID {
		return false
	}
	if claim.Role != "user" && claim.Role != "admin" {
		return false
	}
	now := time.Now().UTC()
	return claim.ExpiresAt.After(now) && !claim.ExpiresAt.After(now.Add(jwtLifetime+time.Minute))
}

// runDemo exercises the middleware entirely in memory with a fresh synthetic
// secret. It reports only observed HTTP status codes, never credentials.
func runDemo(out io.Writer) error {
	secret := make([]byte, minimumSecretBytes)
	if _, err := rand.Read(secret); err != nil {
		return err
	}
	protect, err := NewBearerMiddleware(string(secret), "admin")
	if err != nil {
		return err
	}
	handler := protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if claim, ok := VerifiedClaim(r.Context()); !ok || claim.Role != "admin" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	cases := []struct {
		label, role string
		expected    int
	}{
		{"Missing credential", "", http.StatusUnauthorized},
		{"User credential", "user", http.StatusForbidden},
		{"Admin credential", "admin", http.StatusNoContent},
	}
	for _, sample := range cases {
		req := httptest.NewRequest(http.MethodGet, "/demo", nil)
		if sample.role != "" {
			token, err := GenerateJWT("synthetic-demo", sample.role, string(secret))
			if err != nil {
				return err
			}
			req.Header.Set("Authorization", "Bearer "+token)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		if response.Code != sample.expected {
			return errors.New("unexpected demo status")
		}
		if _, err := fmt.Fprintf(out, "%s: %d\n", sample.label, response.Code); err != nil {
			return err
		}
	}
	return nil
}

func runCommand(args []string, stdout, stderr io.Writer) int {
	const usage = "Usage: auth-service-go [--demo | --help]"
	if len(args) == 0 {
		fmt.Fprintln(stdout, "Auth Service Go: library demo. Use GenerateJWT/VerifyJWT with a strong secret.")
		return 0
	}
	if len(args) == 1 {
		switch args[0] {
		case "--help", "-h":
			fmt.Fprintln(stdout, usage)
			fmt.Fprintln(stdout, "--demo  Show the in-memory HTTP authorization demonstration (no network)")
			return 0
		case "--demo":
			if err := runDemo(stdout); err != nil {
				fmt.Fprintln(stderr, "Local demonstration failed.")
				return 1
			}
			return 0
		}
	}
	fmt.Fprintln(stderr, usage)
	return 2
}

func main() {
	os.Exit(runCommand(os.Args[1:], os.Stdout, os.Stderr))
}
