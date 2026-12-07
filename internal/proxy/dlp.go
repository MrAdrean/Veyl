package proxy

import (
	"bytes"
	"context"
	"fmt"
	"regexp"
	"sync"

	"github.com/veyl/veyl/internal/db"
)

// DLPResult describes the outcome of scanning an outbound request body.
// It intentionally NEVER carries the matched secret text (Zero-Leak Telemetry).
type DLPResult struct {
	Matched  bool
	Action   string // "block" or "require_approval"
	RuleName string
	Reason   string // e.g. "dlp_block:openai_key" or "dlp_approval:openai_key"
}

type compiledDLPRule struct {
	name     string
	ruleType string
	action   string
	pattern  []byte
	re       *regexp.Regexp
}

// DLPScanner scans outbound request bodies against built-in and custom regex/canary detectors.
type DLPScanner struct {
	store *db.Store

	mu    sync.RWMutex
	rules []compiledDLPRule
}

// NewDLPScanner initializes a DLPScanner backed by store and loads active rules.
func NewDLPScanner(store *db.Store) *DLPScanner {
	s := &DLPScanner{store: store}
	if store != nil {
		_ = s.Reload(context.Background())
	}
	return s
}

// NewDLPScannerFromRules creates an in-memory DLPScanner from explicit rules (useful for testing).
func NewDLPScannerFromRules(rules []db.DLPRule) (*DLPScanner, error) {
	compiled, err := compileDLPRules(rules)
	if err != nil {
		return nil, err
	}
	return &DLPScanner{rules: compiled}, nil
}

// Reload refreshes the compiled in-memory DLP ruleset from SQLite.
func (s *DLPScanner) Reload(ctx context.Context) error {
	if s.store == nil {
		return nil
	}
	dbRules, err := s.store.ListDLPRules(ctx)
	if err != nil {
		return err
	}
	compiled, err := compileDLPRules(dbRules)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.rules = compiled
	s.mu.Unlock()
	return nil
}

// HasEnabledRules reports whether any DLP rules are currently active.
func (s *DLPScanner) HasEnabledRules() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.rules) > 0
}

// Scan checks body against all enabled DLP rules.
// If any matching rule specifies "block", block takes precedence over "require_approval".
// Never includes the matched value in the returned DLPResult.
func (s *DLPScanner) Scan(body []byte) DLPResult {
	if s == nil || len(body) == 0 {
		return DLPResult{}
	}

	s.mu.RLock()
	rules := s.rules
	s.mu.RUnlock()

	var approvalMatch *DLPResult
	for _, r := range rules {
		if matchesCompiledDLP(r, body) {
			if r.action == PayloadActionBlock {
				return DLPResult{
					Matched:  true,
					Action:   PayloadActionBlock,
					RuleName: r.name,
					Reason:   "dlp_block:" + r.name,
				}
			}
			if r.action == PayloadActionRequireApproval && approvalMatch == nil {
				approvalMatch = &DLPResult{
					Matched:  true,
					Action:   PayloadActionRequireApproval,
					RuleName: r.name,
					Reason:   "dlp_approval:" + r.name,
				}
			}
		}
	}

	if approvalMatch != nil {
		return *approvalMatch
	}
	return DLPResult{}
}

func compileDLPRules(rules []db.DLPRule) ([]compiledDLPRule, error) {
	compiled := make([]compiledDLPRule, 0, len(rules))
	for _, r := range rules {
		if !r.Enabled || r.Pattern == "" {
			continue
		}
		action := r.Action
		if action != PayloadActionRequireApproval {
			action = PayloadActionBlock
		}
		cr := compiledDLPRule{
			name:     r.Name,
			ruleType: r.RuleType,
			action:   action,
		}
		switch r.RuleType {
		case "canary":
			cr.pattern = []byte(r.Pattern)
		case "regex", "luhn_card":
			re, err := regexp.Compile(r.Pattern)
			if err != nil {
				return nil, fmt.Errorf("compile dlp rule %q: %w", r.Name, err)
			}
			cr.re = re
		default:
			re, err := regexp.Compile(r.Pattern)
			if err != nil {
				return nil, fmt.Errorf("compile dlp rule %q: %w", r.Name, err)
			}
			cr.ruleType = "regex"
			cr.re = re
		}
		compiled = append(compiled, cr)
	}
	return compiled, nil
}

func matchesCompiledDLP(r compiledDLPRule, body []byte) bool {
	switch r.ruleType {
	case "canary":
		return len(r.pattern) > 0 && bytes.Contains(body, r.pattern)
	case "luhn_card":
		if r.re == nil {
			return false
		}
		for _, candidate := range r.re.FindAll(body, -1) {
			if isValidLuhnCard(candidate) {
				return true
			}
		}
		return false
	default:
		return r.re != nil && r.re.Match(body)
	}
}

// isValidLuhnCard strips spaces and hyphens, checks length 13..19, rejects all-zero strings,
// and validates the Luhn checksum.
func isValidLuhnCard(raw []byte) bool {
	var digits [20]byte
	n := 0
	allZero := true
	for _, b := range raw {
		if b == ' ' || b == '-' {
			continue
		}
		if b < '0' || b > '9' {
			return false
		}
		if n >= 19 {
			return false
		}
		d := b - '0'
		if d != 0 {
			allZero = false
		}
		digits[n] = d
		n++
	}
	if n < 13 || n > 19 || allZero {
		return false
	}

	sum := 0
	alt := false
	for i := n - 1; i >= 0; i-- {
		d := int(digits[i])
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

// builtinSecretScanner is used by payload preview sanitization to ensure values that look like
// credentials or payment cards are redacted even if placed under non-sensitive JSON keys.
var builtinSecretScanner = func() *DLPScanner {
	s, _ := NewDLPScannerFromRules(db.BuiltinDLPRules())
	return s
}()

func containsBuiltinSecret(val string) bool {
	if builtinSecretScanner == nil || val == "" {
		return false
	}
	return builtinSecretScanner.Scan([]byte(val)).Matched
}
