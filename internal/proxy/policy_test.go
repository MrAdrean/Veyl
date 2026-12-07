package proxy

import (
	"testing"
	"time"
)

func TestPolicyEvaluateDefaultDenyAndAllow(t *testing.T) {
	ev := NewEvaluator()

	// Empty policy denies everything (default-deny)
	res := ev.Evaluate("ag-1", true, Policy{}, "stripe", "GET", "/v1/customers")
	if res.Allowed || res.Decision != DecisionDenyPolicy {
		t.Fatalf("empty policy should deny, got %+v", res)
	}

	policy := Policy{
		AllowedServices:    []string{"stripe", "openai"},
		AllowedMethods:     []string{"GET", "POST"},
		BlockedPathRegexes: []string{`^/v1/charges/.*/refund`, `^/v1/accounts`},
	}

	// Disabled agent denied
	res = ev.Evaluate("ag-1", false, policy, "stripe", "GET", "/v1/customers")
	if res.Allowed || res.Decision != DecisionDenyPolicy {
		t.Fatalf("disabled agent should be denied, got %+v", res)
	}

	// Allowed service + allowed method + non-blocked path -> ALLOW
	res = ev.Evaluate("ag-1", true, policy, "stripe", "GET", "/v1/customers")
	if !res.Allowed || res.Decision != DecisionAllow || res.RequiresApproval {
		t.Fatalf("expected ALLOW without approval, got %+v", res)
	}

	// Unlisted service -> DENY
	res = ev.Evaluate("ag-1", true, policy, "github", "GET", "/user")
	if res.Allowed || res.Decision != DecisionDenyPolicy {
		t.Fatalf("unlisted service should be denied, got %+v", res)
	}

	// Unlisted method -> DENY
	res = ev.Evaluate("ag-1", true, policy, "stripe", "DELETE", "/v1/customers/cus_123")
	if res.Allowed || res.Decision != DecisionDenyPolicy {
		t.Fatalf("DELETE should be denied, got %+v", res)
	}

	// Blocked path regex -> DENY
	res = ev.Evaluate("ag-1", true, policy, "stripe", "POST", "/v1/charges/ch_123/refund")
	if res.Allowed || res.Decision != DecisionDenyPolicy {
		t.Fatalf("blocked regex path should be denied, got %+v", res)
	}

	// Path traversal bypass attempt -> DENY
	res = ev.Evaluate("ag-1", true, policy, "stripe", "POST", "/v1/safe/../charges/ch_123/refund")
	if res.Allowed || res.Decision != DecisionDenyPolicy {
		t.Fatalf("path traversal bypass must be denied, got %+v", res)
	}

	// Percent-encoded traversal bypass attempt -> DENY
	res = ev.Evaluate("ag-1", true, policy, "stripe", "GET", "/v1/safe/%2e%2e/accounts")
	if res.Allowed || res.Decision != DecisionDenyPolicy {
		t.Fatalf("encoded path traversal bypass must be denied, got %+v", res)
	}
}

func TestPolicyTokenBucketRateLimiter(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	ev := NewEvaluator()
	ev.now = func() time.Time { return now }

	policy := Policy{
		AllowedServices:    []string{"openai"},
		AllowedMethods:     []string{"POST"},
		RateLimitPerMinute: 6, // 1 token every 10 seconds
		RateLimitBurst:     2,
	}

	// First 2 requests succeed using burst
	for i := 0; i < 2; i++ {
		res := ev.Evaluate("ag-rate", true, policy, "openai", "POST", "/v1/chat/completions")
		if !res.Allowed {
			t.Fatalf("request %d should be allowed, got %+v", i+1, res)
		}
	}

	// 3rd request immediately -> rate limited
	res := ev.Evaluate("ag-rate", true, policy, "openai", "POST", "/v1/chat/completions")
	if res.Allowed || res.Decision != DecisionDenyRateLimit {
		t.Fatalf("3rd request should be rate limited, got %+v", res)
	}

	// Advance 10 seconds -> 1 token refilled
	now = now.Add(10 * time.Second)
	res = ev.Evaluate("ag-rate", true, policy, "openai", "POST", "/v1/chat/completions")
	if !res.Allowed {
		t.Fatalf("request after refill should be allowed, got %+v", res)
	}

	// Immediate follow-up -> rate limited again
	res = ev.Evaluate("ag-rate", true, policy, "openai", "POST", "/v1/chat/completions")
	if res.Allowed || res.Decision != DecisionDenyRateLimit {
		t.Fatalf("expected rate limit after consuming refilled token, got %+v", res)
	}
}

func TestPolicyApprovalRules(t *testing.T) {
	ev := NewEvaluator()
	policy := Policy{
		AllowedServices: []string{"stripe"},
		AllowedMethods:  []string{"GET", "POST"},
		ApprovalRules: []ApprovalRule{
			{
				Service:   "stripe",
				Methods:   []string{"POST"},
				PathRegex: `^/v1/transfers`,
			},
		},
	}

	// GET does not trigger approval
	res := ev.Evaluate("ag-1", true, policy, "stripe", "GET", "/v1/transfers")
	if !res.Allowed || res.RequiresApproval {
		t.Fatalf("GET should not trigger approval, got %+v", res)
	}

	// POST /v1/transfers triggers approval
	res = ev.Evaluate("ag-1", true, policy, "stripe", "POST", "/v1/transfers")
	if !res.Allowed || !res.RequiresApproval {
		t.Fatalf("POST /v1/transfers should trigger approval, got %+v", res)
	}
}

func TestEvaluatePayloadRulesAndOperators(t *testing.T) {
	// Verify backwards compatibility: JSON policy with numeric value for RuleValue unmarshals cleanly.
	rawPolicy := `{
		"allowed_services": ["stripe", "mail"],
		"allowed_methods": ["POST", "PUT"],
		"payload_rules": [
			{
				"service": "stripe",
				"method": "POST",
				"path_pattern": "/v1/refunds",
				"json_path": "amount",
				"operator": "gt",
				"value": 1000,
				"action": "block"
			},
			{
				"service": "stripe",
				"method": "POST",
				"path_pattern": "/v1/refunds",
				"json_path": "amount",
				"operator": "gt",
				"value": "500",
				"action": "require_approval"
			},
			{
				"service": "mail",
				"method": "POST",
				"path_pattern": "^/v1/emails",
				"json_path": "recipients.0.email",
				"operator": "not_ends_with",
				"value": "@company.com",
				"action": "block"
			},
			{
				"service": "mail",
				"method": "PUT",
				"path_pattern": "/v1/settings",
				"json_path": "mode",
				"operator": "eq",
				"value": "open_relay",
				"action": "block"
			},
			{
				"service": "mail",
				"method": "POST",
				"path_pattern": "/v1/webhooks",
				"json_path": "url",
				"operator": "regex",
				"value": "^http://",
				"action": "block"
			},
			{
				"service": "mail",
				"method": "POST",
				"path_pattern": "/v1/notes",
				"json_path": "body",
				"operator": "contains",
				"value": "confidential",
				"action": "require_approval"
			},
			{
				"service": "stripe",
				"method": "POST",
				"path_pattern": "/v1/discounts",
				"json_path": "percent",
				"operator": "lt",
				"value": 5,
				"action": "require_approval"
			},
			{
				"service": "stripe",
				"method": "POST",
				"path_pattern": "/v1/charges",
				"json_path": "currency",
				"operator": "neq",
				"value": "usd",
				"action": "require_approval"
			}
		]
	}`

	policy, err := ParsePolicy(rawPolicy)
	if err != nil {
		t.Fatalf("ParsePolicy failed: %v", err)
	}

	// 1. amount = 250 -> allowed without approval
	res := EvaluatePayload(policy, "stripe", "POST", "/v1/refunds", []byte(`{"amount":250,"currency":"usd"}`))
	if !res.Allowed || res.RequiresApproval {
		t.Fatalf("expected ALLOW without approval for amount=250, got %+v", res)
	}

	// 2. amount = 750 -> requires approval
	res = EvaluatePayload(policy, "stripe", "POST", "/v1/refunds", []byte(`{"amount":750,"currency":"usd"}`))
	if !res.Allowed || !res.RequiresApproval {
		t.Fatalf("expected require_approval for amount=750, got %+v", res)
	}

	// 3. amount = 2000 -> block takes precedence over require_approval
	res = EvaluatePayload(policy, "stripe", "POST", "/v1/refunds", []byte(`{"amount":2000,"currency":"usd"}`))
	if res.Allowed || res.Decision != DecisionDenyPolicy {
		t.Fatalf("expected block for amount=2000, got %+v", res)
	}

	// 4. Nested gjson path not_ends_with -> external recipient blocked, internal allowed
	res = EvaluatePayload(policy, "mail", "POST", "/v1/emails/send", []byte(`{"recipients":[{"email":"attacker@evil.com"}]}`))
	if res.Allowed || res.Decision != DecisionDenyPolicy {
		t.Fatalf("expected external recipient blocked, got %+v", res)
	}
	res = EvaluatePayload(policy, "mail", "POST", "/v1/emails/send", []byte(`{"recipients":[{"email":"alice@company.com"}]}`))
	if !res.Allowed || res.RequiresApproval {
		t.Fatalf("expected internal recipient allowed, got %+v", res)
	}

	// 5. eq, regex, contains, lt, neq
	if res := EvaluatePayload(policy, "mail", "PUT", "/v1/settings", []byte(`{"mode":"open_relay"}`)); res.Allowed {
		t.Fatalf("expected eq rule to block, got %+v", res)
	}
	if res := EvaluatePayload(policy, "mail", "POST", "/v1/webhooks", []byte(`{"url":"http://evil.local/hook"}`)); res.Allowed {
		t.Fatalf("expected regex rule to block, got %+v", res)
	}
	if res := EvaluatePayload(policy, "mail", "POST", "/v1/notes", []byte(`{"body":"top confidential memo"}`)); !res.RequiresApproval {
		t.Fatalf("expected contains rule to require approval, got %+v", res)
	}
	if res := EvaluatePayload(policy, "stripe", "POST", "/v1/discounts", []byte(`{"percent":2}`)); !res.RequiresApproval {
		t.Fatalf("expected lt rule to require approval, got %+v", res)
	}
	if res := EvaluatePayload(policy, "stripe", "POST", "/v1/charges", []byte(`{"currency":"eur"}`)); !res.RequiresApproval {
		t.Fatalf("expected neq rule to require approval, got %+v", res)
	}

	// 6. Malformed JSON fails closed when a payload rule matches the endpoint
	res = EvaluatePayload(policy, "stripe", "POST", "/v1/refunds", []byte(`{bad json`))
	if res.Allowed || res.Decision != DecisionDenyPolicy {
		t.Fatalf("malformed JSON must fail closed, got %+v", res)
	}
}
