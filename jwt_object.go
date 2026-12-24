package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

// decodeJWTObject accepts only the explicitly supported, case-sensitive members
// of this demo's JWT format. encoding/json's normal struct decoder otherwise
// silently merges differently cased or repeated names.
func decodeJWTObject(data []byte, target any, fields ...string) error {
	invalid := errors.New("invalid JWT object")
	if !utf8.Valid(data) {
		return invalid
	}
	allowed := make(map[string]bool, len(fields))
	for _, field := range fields {
		allowed[field] = true
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return invalid
	}
	for decoder.More() {
		key, err := decoder.Token()
		name, ok := key.(string)
		if err != nil || !ok || !allowed[name] {
			return invalid
		}
		delete(allowed, name)
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return invalid
		}
	}
	last, err := decoder.Token()
	if err != nil || last != json.Delim('}') || len(allowed) != 0 {
		return invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return invalid
	}
	return json.Unmarshal(data, target)
}
