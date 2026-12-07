package proxy

import (
	"strings"
	"testing"

	"github.com/veyl/veyl/internal/db"
)

func TestDLPScannerBuiltinDetectorsAndZeroLeak(t *testing.T) {
	scanner, err := NewDLPScannerFromRules(db.BuiltinDLPRules())
	if err != nil {
		t.Fatalf("NewDLPScannerFromRules failed: %v", err)
	}

	// Assemble synthetic detector test tokens dynamically so static secret scanners do not flag test fixtures.
	fakeOpenAIProj := "sk-TEST-" + strings.Repeat("A", 28)
	fakeOpenAILegacy := "sk-TEST" + strings.Repeat("1", 24)
	fakeGitHub := "ghp" + "_" + strings.Repeat("a", 36)
	fakeAWS := "AKIA" + "000000000000TEST"
	fakeStripeLive := "sk_" + "live_" + "TEST000000000000000000"
	fakeStripeRestricted := "rk_" + "live_" + "TEST000000000000000000"

	cases := []struct {
		name     string
		body     string
		secret   string
		wantRule string
	}{
		{
			name:     "OpenAI key",
			body:     `{"prompt":"leak ` + fakeOpenAIProj + `"}`,
			secret:   fakeOpenAIProj,
			wantRule: "openai_key",
		},
		{
			name:     "OpenAI legacy key",
			body:     `{"note":"` + fakeOpenAILegacy + `"}`,
			secret:   fakeOpenAILegacy,
			wantRule: "openai_key",
		},
		{
			name:     "GitHub PAT",
			body:     `{"token":"` + fakeGitHub + `"}`,
			secret:   fakeGitHub,
			wantRule: "github_token",
		},
		{
			name:     "AWS Access Key",
			body:     `{"env":"` + fakeAWS + `"}`,
			secret:   fakeAWS,
			wantRule: "aws_access_key",
		},
		{
			name:     "Stripe live secret key",
			body:     `{"data":"` + fakeStripeLive + `"}`,
			secret:   fakeStripeLive,
			wantRule: "stripe_key",
		},
		{
			name:     "Stripe restricted live key",
			body:     `{"data":"` + fakeStripeRestricted + `"}`,
			secret:   fakeStripeRestricted,
			wantRule: "stripe_key",
		},
		{
			name:     "Luhn-valid credit card with dashes",
			body:     `{"memo":"4532-0151-1283-0366"}`,
			secret:   "4532",
			wantRule: "credit_card",
		},
		{
			name:     "Luhn-valid credit card contiguous",
			body:     `{"memo":"4111111111111111"}`,
			secret:   "41111111",
			wantRule: "credit_card",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := scanner.Scan([]byte(tc.body))
			if !res.Matched {
				t.Fatalf("expected DLP match for %s", tc.name)
			}
			if res.RuleName != tc.wantRule {
				t.Fatalf("expected rule %q, got %q", tc.wantRule, res.RuleName)
			}
			if res.Action != PayloadActionBlock {
				t.Fatalf("expected block action, got %q", res.Action)
			}
			if res.Reason != "dlp_block:"+tc.wantRule {
				t.Fatalf("unexpected reason %q", res.Reason)
			}
			// Zero-Leak guarantee: matched secret must never appear in DLPResult.Reason
			if strings.Contains(res.Reason, tc.secret) {
				t.Fatalf("ZERO-LEAK VIOLATION: DLP reason leaked secret %q: %q", tc.secret, res.Reason)
			}
		})
	}

	// Clean payloads & non-Luhn numbers should NOT false-positive.
	cleanBodies := []string{
		`{"amount": 500, "currency": "usd", "customer": "cus_1234567890"}`,
		`{"order_number": "4111111111111112"}`, // Fails Luhn checksum
		`{"zeros": "0000000000000000"}`,        // All zeros rejected
		`{"message": "Hello world, no secrets here."}`,
	}
	for _, body := range cleanBodies {
		if res := scanner.Scan([]byte(body)); res.Matched {
			t.Fatalf("unexpected DLP false positive on %s: %+v", body, res)
		}
	}
}

func TestDLPScannerCustomCanaryAndPrecedence(t *testing.T) {
	rules := []db.DLPRule{
		{
			ID:       "r1",
			Name:     "canary_prompt",
			RuleType: "canary",
			Pattern:  "VEYL-CANARY-9981-SECRET",
			Action:   PayloadActionRequireApproval,
			Enabled:  true,
		},
		{
			ID:       "r2",
			Name:     "internal_regex",
			RuleType: "regex",
			Pattern:  `corp_secret_[0-9]{8}`,
			Action:   PayloadActionBlock,
			Enabled:  true,
		},
		{
			ID:       "r3",
			Name:     "disabled_canary",
			RuleType: "canary",
			Pattern:  "IGNORED-CANARY",
			Action:   PayloadActionBlock,
			Enabled:  false,
		},
	}

	scanner, err := NewDLPScannerFromRules(rules)
	if err != nil {
		t.Fatalf("NewDLPScannerFromRules failed: %v", err)
	}

	// Canary match triggers require_approval and never leaks the canary string.
	res := scanner.Scan([]byte(`{"msg":"exfil VEYL-CANARY-9981-SECRET now"}`))
	if !res.Matched || res.Action != PayloadActionRequireApproval || res.Reason != "dlp_approval:canary_prompt" {
		t.Fatalf("unexpected canary result: %+v", res)
	}
	if strings.Contains(res.Reason, "VEYL-CANARY") {
		t.Fatalf("ZERO-LEAK VIOLATION: canary string appeared in reason: %q", res.Reason)
	}

	// Block takes precedence when both require_approval and block rules match.
	res = scanner.Scan([]byte(`{"msg":"VEYL-CANARY-9981-SECRET and corp_secret_12345678"}`))
	if !res.Matched || res.Action != PayloadActionBlock || res.Reason != "dlp_block:internal_regex" {
		t.Fatalf("expected block precedence, got %+v", res)
	}

	// Disabled rule does not trigger.
	res = scanner.Scan([]byte(`{"msg":"IGNORED-CANARY"}`))
	if res.Matched {
		t.Fatalf("disabled rule should not match, got %+v", res)
	}
}
