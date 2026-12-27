package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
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
		if err := decoder.Decode(&value); err != nil || bytes.Equal(bytes.TrimSpace(value), []byte("null")) || !validStringEscapes(value) {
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

// encoding/json accepts unpaired UTF-16 surrogates in JSON strings and
// substitutes U+FFFD. Reject those ambiguous values before struct decoding;
// valid pairs and a literal replacement character remain valid identifiers.
// RawMessage has already passed the JSON decoder's syntax checks.
func validStringEscapes(raw json.RawMessage) bool {
	if len(raw) < 2 || raw[0] != '"' {
		return true // Numeric fields are handled by the typed struct decoder.
	}
	for i := 1; i < len(raw)-1; i++ {
		if raw[i] != '\\' {
			continue
		}
		i++
		if raw[i] != 'u' {
			continue // Includes an escaped backslash; do not reinterpret it.
		}
		if i+4 >= len(raw)-1 {
			return false
		}
		unit, err := strconv.ParseUint(string(raw[i+1:i+5]), 16, 16)
		if err != nil {
			return false
		}
		i += 4
		switch {
		case unit >= 0xDC00 && unit <= 0xDFFF:
			return false // A low surrogate must follow a high surrogate.
		case unit >= 0xD800 && unit <= 0xDBFF:
			if i+6 >= len(raw)-1 || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return false
			}
			low, err := strconv.ParseUint(string(raw[i+3:i+7]), 16, 16)
			if err != nil || low < 0xDC00 || low > 0xDFFF {
				return false
			}
			i += 6
		}
	}
	return true
}
