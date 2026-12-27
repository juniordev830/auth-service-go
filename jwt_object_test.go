package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestVerifyJWTRejectsAmbiguousJSONObjects(t *testing.T) {
	now := time.Now().Unix()
	header := `{"alg":"HS256","typ":"JWT"}`
	payload := fmt.Sprintf(`{"sub":"synthetic-user","role":"admin","exp":%d,"iat":%d,"iss":"auth-service-go","aud":"portfolio-api"}`, now+3600, now)
	cases := []struct{ name, header, payload string }{
		{"duplicate header", `{"alg":"none","alg":"HS256","typ":"JWT"}`, payload},
		{"capitalized algorithm", `{"ALG":"HS256","typ":"JWT"}`, payload},
		{"unsupported critical header", `{"alg":"HS256","typ":"JWT","crit":["fictional"]}`, payload},
		{"duplicate role", header, strings.Replace(payload, `"role":"admin"`, `"role":"user","role":"admin"`, 1)},
		{"escaped duplicate", header, strings.Replace(payload, `"role":"admin"`, `"role":"user","r\u006fle":"admin"`, 1)},
		{"case variant", header, strings.Replace(payload, `"role":"admin"`, `"role":"user","ROLE":"admin"`, 1)},
		{"invalid utf8", header, strings.Replace(payload, "synthetic-user", "\xff", 1)},
		{"unpaired high surrogate", header, strings.Replace(payload, "synthetic-user", `\uD800`, 1)},
		{"unpaired low surrogate", header, strings.Replace(payload, "synthetic-user", `\uDC00`, 1)},
		{"nonpaired surrogates", header, strings.Replace(payload, "synthetic-user", `\uD800\uD800`, 1)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			encode := base64.RawURLEncoding.EncodeToString
			unsigned := encode([]byte(tc.header)) + "." + encode([]byte(tc.payload))
			mac := hmac.New(sha256.New, []byte(middlewareTestSecret))
			_, _ = mac.Write([]byte(unsigned))
			token := unsigned + "." + encode(mac.Sum(nil))
			if _, err := VerifyJWT(token, middlewareTestSecret); err == nil {
				t.Fatal("ambiguous JWT object accepted")
			}
		})
	}
}

func TestDecodeJWTObjectPreservesValidUnicodeEscapes(t *testing.T) {
	for _, tc := range []struct{ raw, expected string }{
		{`"\uD83D\uDEB2"`, "🚲"},
		{`"\uFFFD"`, "�"},
		{`"\\uD800"`, `\uD800`},
	} {
		var target struct {
			Subject string `json:"sub"`
		}
		if err := decodeJWTObject([]byte(`{"sub":`+tc.raw+`}`), &target, "sub"); err != nil || target.Subject != tc.expected {
			t.Fatal("valid Unicode escape was not preserved")
		}
	}
}
