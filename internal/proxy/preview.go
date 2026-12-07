package proxy

import (
	"bytes"
	"encoding/json"
	"strings"
	"unicode/utf8"

	"github.com/tidwall/gjson"
)

const (
	defaultMaxPreviewFields = 4
	maxPreviewValueRunes    = 80
)

var sensitiveKeySubstrings = []string{
	"key",
	"token",
	"secret",
	"password",
	"passwd",
	"pwd",
	"auth",
	"cookie",
	"card",
	"cvv",
	"cvc",
	"ssn",
	"credential",
	"private",
}

var preferredPreviewKeys = []string{
	"to",
	"recipient",
	"recipients",
	"from",
	"subject",
	"amount",
	"currency",
	"url",
	"endpoint",
	"channel",
	"email",
	"action",
	"model",
	"title",
	"target",
	"destination",
	"customer",
	"account",
	"description",
	"message",
	"name",
	"id",
}

// SanitizePayloadPreview builds a safe, concise key-value preview of a JSON request body
// for Telegram HITL approval messages.
//
// Strict Zero-Leak guarantees:
//   - Keys matching sensitive patterns (key, token, secret, password, auth, cookie, card, etc.)
//     are NEVER included, even if explicitly listed in previewFields.
//   - Values matching built-in secret/card patterns are replaced with [REDACTED].
//   - Newlines/control characters are normalized and values are truncated to 80 characters.
func SanitizePayloadPreview(body []byte, previewFields []string) string {
	return SanitizePayloadPreviewWithDLP(body, previewFields, nil)
}

// SanitizePayloadPreviewWithDLP builds a sanitized JSON payload preview and also redacts
// any field value that matches an active DLP rule (including custom regexes and canary strings).
func SanitizePayloadPreviewWithDLP(body []byte, previewFields []string, dlp *DLPScanner) string {
	if len(bytes.TrimSpace(body)) == 0 || !gjson.ValidBytes(body) {
		return ""
	}

	var lines []string

	if len(previewFields) > 0 {
		seen := make(map[string]struct{}, len(previewFields))
		for _, field := range previewFields {
			field = strings.TrimSpace(field)
			if field == "" {
				continue
			}
			if _, dup := seen[field]; dup {
				continue
			}
			seen[field] = struct{}{}
			if isSensitiveKey(field) {
				continue
			}
			res := gjson.GetBytes(body, field)
			if !res.Exists() || res.Type == gjson.Null {
				continue
			}
			lines = append(lines, field+": "+formatPreviewValue(res, dlp))
		}
		return strings.Join(lines, "\n")
	}

	parsed := gjson.ParseBytes(body)
	if !parsed.IsObject() {
		return ""
	}

	// Collect top-level non-sensitive keys while preserving their order.
	topKeys := make([]string, 0, 8)
	topVals := make(map[string]gjson.Result, 8)
	parsed.ForEach(func(k, v gjson.Result) bool {
		key := k.String()
		if key == "" || isSensitiveKey(key) || v.Type == gjson.Null {
			return true
		}
		topKeys = append(topKeys, key)
		topVals[key] = v
		return true
	})

	selected := make([]string, 0, defaultMaxPreviewFields)
	selectedSet := make(map[string]struct{}, defaultMaxPreviewFields)

	// First pick well-known high-signal keys (case-insensitive match against preferredPreviewKeys).
	for _, pref := range preferredPreviewKeys {
		if len(selected) >= defaultMaxPreviewFields {
			break
		}
		for _, k := range topKeys {
			if strings.EqualFold(k, pref) {
				if _, ok := selectedSet[k]; !ok {
					selected = append(selected, k)
					selectedSet[k] = struct{}{}
				}
				break
			}
		}
	}

	// Fill remaining slots with other top-level non-sensitive keys in document order.
	for _, k := range topKeys {
		if len(selected) >= defaultMaxPreviewFields {
			break
		}
		if _, ok := selectedSet[k]; ok {
			continue
		}
		selected = append(selected, k)
		selectedSet[k] = struct{}{}
	}

	for _, k := range selected {
		lines = append(lines, k+": "+formatPreviewValue(topVals[k], dlp))
	}
	return strings.Join(lines, "\n")
}

func isSensitiveKey(pathOrKey string) bool {
	lower := strings.ToLower(pathOrKey)
	segments := strings.Split(lower, ".")
	for _, seg := range segments {
		for _, bad := range sensitiveKeySubstrings {
			if strings.Contains(seg, bad) {
				return true
			}
		}
	}
	return false
}

func valueContainsSecret(val string, dlp *DLPScanner) bool {
	if containsBuiltinSecret(val) {
		return true
	}
	if dlp != nil && dlp.Scan([]byte(val)).Matched {
		return true
	}
	return false
}

func formatPreviewValue(res gjson.Result, dlp *DLPScanner) string {
	var raw string
	switch {
	case res.Type == gjson.String:
		raw = res.String()
	case res.IsObject() || res.IsArray():
		sanitized := sanitizeJSONValue(res, dlp)
		if b, err := json.Marshal(sanitized); err == nil {
			raw = string(b)
		} else {
			raw = "[REDACTED]"
		}
	default:
		raw = res.String()
	}

	raw = compactWhitespace(raw)
	if valueContainsSecret(raw, dlp) {
		return "[REDACTED]"
	}
	return truncateRunes(raw, maxPreviewValueRunes)
}

func sanitizeJSONValue(res gjson.Result, dlp *DLPScanner) any {
	switch {
	case res.IsObject():
		out := make(map[string]any)
		res.ForEach(func(k, v gjson.Result) bool {
			key := k.String()
			if isSensitiveKey(key) {
				return true
			}
			out[key] = sanitizeJSONValue(v, dlp)
			return true
		})
		return out
	case res.IsArray():
		out := make([]any, 0)
		res.ForEach(func(_, v gjson.Result) bool {
			out = append(out, sanitizeJSONValue(v, dlp))
			return true
		})
		return out
	case res.Type == gjson.String:
		s := compactWhitespace(res.String())
		if valueContainsSecret(s, dlp) {
			return "[REDACTED]"
		}
		return s
	default:
		return res.Value()
	}
}

func compactWhitespace(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' {
			return ' '
		}
		if r < 0x20 {
			return -1
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	if maxRunes <= 3 {
		return string(runes[:maxRunes])
	}
	return string(runes[:maxRunes-3]) + "..."
}
