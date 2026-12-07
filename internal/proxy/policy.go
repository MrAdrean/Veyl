package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tidwall/gjson"
)

const (
	DecisionAllow         = "ALLOW"
	DecisionDenyAuth      = "DENY_AUTH"
	DecisionDenyPolicy    = "DENY_POLICY"
	DecisionDenyDLP       = "DENY_DLP"
	DecisionDenyRateLimit = "DENY_RATE_LIMIT"
	DecisionDenyApproval  = "DENY_APPROVAL"
	DecisionNotFound      = "NOT_FOUND"
	DecisionErrorUpstream = "ERROR_UPSTREAM"

	PayloadActionBlock           = "block"
	PayloadActionRequireApproval = "require_approval"
)

// RuleValue accepts string, numeric, or boolean JSON values and stores them as a string.
type RuleValue string

// UnmarshalJSON parses JSON string, number, or boolean literals into RuleValue.
func (rv *RuleValue) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		*rv = ""
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		*rv = RuleValue(s)
		return nil
	}
	var num json.Number
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&num); err == nil {
		*rv = RuleValue(num.String())
		return nil
	}
	var b bool
	if err := json.Unmarshal(trimmed, &b); err == nil {
		*rv = RuleValue(strconv.FormatBool(b))
		return nil
	}
	return fmt.Errorf("payload rule value must be a string, number, or boolean")
}

// PayloadRule defines a field-level JSON inspection rule evaluated against request bodies.
type PayloadRule struct {
	Service     string    `json:"service,omitempty"` // service name or "*" (empty matches all services)
	Method      string    `json:"method"`            // e.g. "POST", "PUT", "PATCH", or "*"
	PathPattern string    `json:"path_pattern"`      // regex or path prefix (e.g. "/v1/refunds")
	JSONPath    string    `json:"json_path"`         // gjson path (e.g. "amount", "recipients.0.email")
	Operator    string    `json:"operator"`          // eq, neq, gt, lt, contains, not_ends_with, regex
	Value       RuleValue `json:"value"`             // string or number to compare against
	Action      string    `json:"action"`            // "block" or "require_approval"
}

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
	PayloadRules       []PayloadRule  `json:"payload_rules,omitempty"`
	PreviewFields      []string       `json:"preview_fields,omitempty"`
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
	for i, rule := range p.PayloadRules {
		if strings.TrimSpace(rule.JSONPath) == "" {
			return fmt.Errorf("payload_rules[%d].json_path is required", i)
		}
		if rule.PathPattern != "" && rule.PathPattern != "*" && !isPlainPathPrefix(rule.PathPattern) {
			if _, err := regexp.Compile(rule.PathPattern); err != nil {
				return fmt.Errorf("invalid payload_rules[%d].path_pattern %q: %w", i, rule.PathPattern, err)
			}
		}
		switch rule.Operator {
		case "eq", "neq", "contains", "not_ends_with":
		case "gt", "lt":
			if _, err := strconv.ParseFloat(strings.TrimSpace(string(rule.Value)), 64); err != nil {
				return fmt.Errorf("payload_rules[%d].value %q must be numeric for operator %q", i, rule.Value, rule.Operator)
			}
		case "regex":
			if _, err := regexp.Compile(string(rule.Value)); err != nil {
				return fmt.Errorf("invalid payload_rules[%d].value regex %q: %w", i, rule.Value, err)
			}
		default:
			return fmt.Errorf("invalid payload_rules[%d].operator %q", i, rule.Operator)
		}
		if rule.Action != PayloadActionBlock && rule.Action != PayloadActionRequireApproval {
			return fmt.Errorf("invalid payload_rules[%d].action %q: must be %q or %q", i, rule.Action, PayloadActionBlock, PayloadActionRequireApproval)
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

// EvaluatePolicyOnly checks enabled status, service/method allowlists, and blocked path regexes
// without consuming a rate-limit token. Used both by Evaluate and post-approval TOCTOU re-checks.
func EvaluatePolicyOnly(enabled bool, policy Policy, service, method, rawPath string) EvalResult {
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

	return EvalResult{
		Allowed:  true,
		Decision: DecisionAllow,
	}
}

// Evaluate checks whether an agent is permitted to perform method on service/rawPath.
func (e *Evaluator) Evaluate(agentID string, enabled bool, policy Policy, service, method, rawPath string) EvalResult {
	if res := EvaluatePolicyOnly(enabled, policy, service, method, rawPath); !res.Allowed {
		return res
	}

	normService := strings.ToLower(strings.TrimSpace(service))
	normMethod := strings.ToUpper(strings.TrimSpace(method))
	pathCandidates := normalizePathCandidates(rawPath)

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

// EvaluatePayload inspects a JSON request body against the agent's PayloadRules.
// Any matching "block" rule immediately denies the request (403); otherwise any matching
// "require_approval" rule escalates the request to the Human-in-the-Loop gate.
// Never logs or returns raw payload values in Reason.
func EvaluatePayload(policy Policy, service, method, rawPath string, body []byte) EvalResult {
	if len(policy.PayloadRules) == 0 {
		return EvalResult{Allowed: true, Decision: DecisionAllow}
	}

	normService := strings.ToLower(strings.TrimSpace(service))
	normMethod := strings.ToUpper(strings.TrimSpace(method))
	pathCandidates := normalizePathCandidates(rawPath)

	var matching []PayloadRule
	for _, rule := range policy.PayloadRules {
		if matchesPayloadScope(rule, normService, normMethod, pathCandidates) {
			matching = append(matching, rule)
		}
	}
	if len(matching) == 0 {
		return EvalResult{Allowed: true, Decision: DecisionAllow}
	}

	// Fail closed if matching payload rules exist for this endpoint but the JSON body is invalid.
	if len(bytes.TrimSpace(body)) == 0 || !gjson.ValidBytes(body) {
		return EvalResult{
			Allowed:  false,
			Decision: DecisionDenyPolicy,
			Reason:   "invalid JSON body for payload rule evaluation",
		}
	}

	var approvalReason string
	for _, rule := range matching {
		res := gjson.GetBytes(body, rule.JSONPath)
		if matchesPayloadCondition(res, rule.Operator, string(rule.Value)) {
			if rule.Action == PayloadActionBlock {
				return EvalResult{
					Allowed:  false,
					Decision: DecisionDenyPolicy,
					Reason:   fmt.Sprintf("payload rule blocked: %s %s %s", rule.JSONPath, rule.Operator, string(rule.Value)),
				}
			}
			if rule.Action == PayloadActionRequireApproval && approvalReason == "" {
				approvalReason = fmt.Sprintf("payload rule requires approval: %s %s %s", rule.JSONPath, rule.Operator, string(rule.Value))
			}
		}
	}

	if approvalReason != "" {
		return EvalResult{
			Allowed:          true,
			RequiresApproval: true,
			Decision:         DecisionAllow,
			Reason:           approvalReason,
		}
	}

	return EvalResult{Allowed: true, Decision: DecisionAllow}
}

func matchesPayloadScope(rule PayloadRule, service, method string, pathCandidates []string) bool {
	if rule.Service != "" && rule.Service != "*" && !strings.EqualFold(strings.TrimSpace(rule.Service), service) {
		return false
	}
	ruleMethod := strings.ToUpper(strings.TrimSpace(rule.Method))
	if ruleMethod != "" && ruleMethod != "*" && ruleMethod != method {
		return false
	}
	pattern := strings.TrimSpace(rule.PathPattern)
	if pattern == "" || pattern == "*" {
		return true
	}
	if isPlainPathPrefix(pattern) {
		for _, candidate := range pathCandidates {
			if strings.HasPrefix(candidate, pattern) {
				return true
			}
		}
		return false
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		// Fail closed into evaluating the rule if regex is corrupt.
		return true
	}
	for _, candidate := range pathCandidates {
		if re.MatchString(candidate) {
			return true
		}
	}
	return false
}

func isPlainPathPrefix(pattern string) bool {
	return strings.HasPrefix(pattern, "/") && !strings.ContainsAny(pattern, `^$*+?()[]{}|\`)
}

func matchesPayloadCondition(res gjson.Result, operator, ruleVal string) bool {
	if !res.Exists() || res.Type == gjson.Null {
		return false
	}
	if res.IsArray() {
		matched := false
		res.ForEach(func(_, elem gjson.Result) bool {
			if matchesPayloadScalar(elem, operator, ruleVal) {
				matched = true
				return false
			}
			return true
		})
		return matched
	}
	return matchesPayloadScalar(res, operator, ruleVal)
}

func matchesPayloadScalar(res gjson.Result, operator, ruleVal string) bool {
	if !res.Exists() || res.Type == gjson.Null {
		return false
	}
	switch operator {
	case "eq":
		if res.Type == gjson.Number {
			if rv, err := strconv.ParseFloat(strings.TrimSpace(ruleVal), 64); err == nil {
				return res.Float() == rv
			}
		}
		return res.String() == ruleVal

	case "neq":
		if res.Type == gjson.Number {
			if rv, err := strconv.ParseFloat(strings.TrimSpace(ruleVal), 64); err == nil {
				return res.Float() != rv
			}
		}
		return res.String() != ruleVal

	case "gt":
		rv, err := strconv.ParseFloat(strings.TrimSpace(ruleVal), 64)
		if err != nil {
			return true // fail closed
		}
		val, ok := gjsonNumeric(res)
		return ok && val > rv

	case "lt":
		rv, err := strconv.ParseFloat(strings.TrimSpace(ruleVal), 64)
		if err != nil {
			return true // fail closed
		}
		val, ok := gjsonNumeric(res)
		return ok && val < rv

	case "contains":
		return strings.Contains(res.String(), ruleVal)

	case "not_ends_with":
		return !strings.HasSuffix(res.String(), ruleVal)

	case "regex":
		re, err := regexp.Compile(ruleVal)
		if err != nil {
			return true // fail closed
		}
		return re.MatchString(res.String())

	default:
		return false
	}
}

func gjsonNumeric(res gjson.Result) (float64, bool) {
	if res.Type == gjson.Number {
		return res.Float(), true
	}
	if res.Type == gjson.String {
		if v, err := strconv.ParseFloat(strings.TrimSpace(res.String()), 64); err == nil {
			return v, true
		}
	}
	return 0, false
}
