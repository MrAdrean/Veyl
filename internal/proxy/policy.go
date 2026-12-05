package proxy

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	DecisionAllow         = "ALLOW"
	DecisionDenyAuth      = "DENY_AUTH"
	DecisionDenyPolicy    = "DENY_POLICY"
	DecisionDenyRateLimit = "DENY_RATE_LIMIT"
	DecisionDenyApproval  = "DENY_APPROVAL"
	DecisionNotFound      = "NOT_FOUND"
	DecisionErrorUpstream = "ERROR_UPSTREAM"
)

// ApprovalRule defines conditions under which a request must pause for human-in-the-loop approval.
type ApprovalRule struct {
	Service   string   `json:"service"`              // service name or "*"
	Methods   []string `json:"methods"`              // HTTP methods (e.g. ["POST", "DELETE"]) or ["*"]
	PathRegex string   `json:"path_regex,omitempty"` // optional regex matched against the upstream path
}

// Policy defines the Zero-Trust firewall rules bound to an agent.
// Evaluation is strictly default-deny: services and methods must be explicitly allowlisted.
type Policy struct {
	AllowedServices    []string       `json:"allowed_services"`
	AllowedMethods     []string       `json:"allowed_methods"`
	BlockedPathRegexes []string       `json:"blocked_path_regexes"`
	RateLimitPerMinute int            `json:"rate_limit_per_minute"`
	RateLimitBurst     int            `json:"rate_limit_burst"`
	ApprovalRules      []ApprovalRule `json:"approval_rules,omitempty"`
}

// ParsePolicy deserializes a JSON policy string and validates its regex patterns and limits.
func ParsePolicy(raw string) (Policy, error) {
	var p Policy
	if strings.TrimSpace(raw) == "" {
		return p, nil
	}
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return Policy{}, fmt.Errorf("invalid policy JSON: %w", err)
	}
	if err := p.Validate(); err != nil {
		return Policy{}, err
	}
	return p, nil
}

// Validate checks that all regular expressions compile and numeric limits are non-negative.
func (p Policy) Validate() error {
	if p.RateLimitPerMinute < 0 {
		return fmt.Errorf("rate_limit_per_minute must be >= 0")
	}
	if p.RateLimitBurst < 0 {
		return fmt.Errorf("rate_limit_burst must be >= 0")
	}
	for _, pattern := range p.BlockedPathRegexes {
		if pattern == "" {
			continue
		}
		if _, err := regexp.Compile(pattern); err != nil {
			return fmt.Errorf("invalid blocked_path_regex %q: %w", pattern, err)
		}
	}
	for i, rule := range p.ApprovalRules {
		if rule.PathRegex != "" {
			if _, err := regexp.Compile(rule.PathRegex); err != nil {
				return fmt.Errorf("invalid approval_rules[%d].path_regex %q: %w", i, rule.PathRegex, err)
			}
		}
	}
	return nil
}

// EvalResult describes the policy engine verdict for a single proxied request.
type EvalResult struct {
	Allowed          bool
	RequiresApproval bool
	Decision         string
	Reason           string
}

type tokenBucket struct {
	tokens     float64
	burst      float64
	ratePerMin float64
	lastRefill time.Time
}

// Evaluator enforces agent security policies and maintains per-agent in-memory token buckets.
type Evaluator struct {
	mu      sync.Mutex
	buckets map[string]*tokenBucket
	now     func() time.Time
}

// NewEvaluator creates a new policy Evaluator backed by an in-memory token-bucket rate limiter.
func NewEvaluator() *Evaluator {
	return &Evaluator{
		buckets: make(map[string]*tokenBucket),
		now:     time.Now,
	}
}

// ResetAgent clears cached rate-limiter state for an agent (e.g., after policy update or deletion).
func (e *Evaluator) ResetAgent(agentID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.buckets, agentID)
}

// Evaluate checks whether an agent is permitted to perform method on service/rawPath.
func (e *Evaluator) Evaluate(agentID string, enabled bool, policy Policy, service, method, rawPath string) EvalResult {
	if !enabled {
		return EvalResult{
			Allowed:  false,
			Decision: DecisionDenyPolicy,
			Reason:   "agent is disabled",
		}
	}

	normService := strings.ToLower(strings.TrimSpace(service))
	normMethod := strings.ToUpper(strings.TrimSpace(method))

	if !matchesList(policy.AllowedServices, normService, true) {
		return EvalResult{
			Allowed:  false,
			Decision: DecisionDenyPolicy,
			Reason:   fmt.Sprintf("service %q is not in agent allowed_services", normService),
		}
	}

	if !matchesList(policy.AllowedMethods, normMethod, true) {
		return EvalResult{
			Allowed:  false,
			Decision: DecisionDenyPolicy,
			Reason:   fmt.Sprintf("HTTP method %q is not in agent allowed_methods", normMethod),
		}
	}

	// Build candidate path representations to prevent traversal (/a/../b) or
	// percent-encoding (%2e%2e) bypasses against blocked_path_regexes.
	pathCandidates := normalizePathCandidates(rawPath)
	for _, pattern := range policy.BlockedPathRegexes {
		if pattern == "" {
			continue
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			// Fail closed if a corrupt regex ever existed in storage.
			return EvalResult{
				Allowed:  false,
				Decision: DecisionDenyPolicy,
				Reason:   "policy contains invalid blocked path regex",
			}
		}
		for _, candidate := range pathCandidates {
			if re.MatchString(candidate) {
				return EvalResult{
					Allowed:  false,
					Decision: DecisionDenyPolicy,
					Reason:   fmt.Sprintf("path blocked by regex %q", pattern),
				}
			}
		}
	}

	if policy.RateLimitPerMinute > 0 {
		burst := policy.RateLimitBurst
		if burst <= 0 {
			burst = policy.RateLimitPerMinute
		}
		if !e.allowToken(agentID, policy.RateLimitPerMinute, burst) {
			return EvalResult{
				Allowed:  false,
				Decision: DecisionDenyRateLimit,
				Reason:   fmt.Sprintf("rate limit exceeded (%d req/min, burst %d)", policy.RateLimitPerMinute, burst),
			}
		}
	}

	for _, rule := range policy.ApprovalRules {
		if matchesApprovalRule(rule, normService, normMethod, pathCandidates) {
			return EvalResult{
				Allowed:          true,
				RequiresApproval: true,
				Decision:         DecisionAllow,
				Reason:           fmt.Sprintf("matched approval rule for %s %s", normMethod, normService),
			}
		}
	}

	return EvalResult{
		Allowed:          true,
		RequiresApproval: false,
		Decision:         DecisionAllow,
	}
}

func (e *Evaluator) allowToken(agentID string, ratePerMin, burst int) bool {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.now()
	b, exists := e.buckets[agentID]
	if !exists || b.ratePerMin != float64(ratePerMin) || b.burst != float64(burst) {
		b = &tokenBucket{
			tokens:     float64(burst),
			burst:      float64(burst),
			ratePerMin: float64(ratePerMin),
			lastRefill: now,
		}
		e.buckets[agentID] = b
	}

	elapsed := now.Sub(b.lastRefill)
	if elapsed > 0 {
		refill := elapsed.Minutes() * b.ratePerMin
		b.tokens += refill
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
		b.lastRefill = now
	}

	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

func matchesList(allowed []string, target string, caseInsensitive bool) bool {
	for _, item := range allowed {
		item = strings.TrimSpace(item)
		if item == "*" {
			return true
		}
		if caseInsensitive {
			if strings.EqualFold(item, target) {
				return true
			}
		} else if item == target {
			return true
		}
	}
	return false
}

func matchesApprovalRule(rule ApprovalRule, service, method string, pathCandidates []string) bool {
	if rule.Service != "" && rule.Service != "*" && !strings.EqualFold(rule.Service, service) {
		return false
	}
	if len(rule.Methods) > 0 && !matchesList(rule.Methods, method, true) {
		return false
	}
	if rule.PathRegex != "" {
		re, err := regexp.Compile(rule.PathRegex)
		if err != nil {
			// Fail closed into requiring approval if regex is malformed.
			return true
		}
		matched := false
		for _, candidate := range pathCandidates {
			if re.MatchString(candidate) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func normalizePathCandidates(rawPath string) []string {
	if rawPath == "" {
		rawPath = "/"
	}
	if !strings.HasPrefix(rawPath, "/") {
		rawPath = "/" + rawPath
	}

	candidates := []string{rawPath}
	cleaned := path.Clean(rawPath)
	if cleaned != rawPath {
		candidates = append(candidates, cleaned)
	}

	if unescaped, err := url.PathUnescape(rawPath); err == nil && unescaped != rawPath {
		candidates = append(candidates, unescaped)
		cleanedUnescaped := path.Clean("/" + strings.TrimPrefix(unescaped, "/"))
		if cleanedUnescaped != unescaped && cleanedUnescaped != cleaned {
			candidates = append(candidates, cleanedUnescaped)
		}
	}
	return candidates
}
