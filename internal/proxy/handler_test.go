package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/veyl/veyl/internal/crypto"
	"github.com/veyl/veyl/internal/db"
)

type stubApprover struct {
	approve  bool
	err      error
	called   bool
	lastReq  ApprovalRequest
	onPrompt func(req ApprovalRequest)
}

func (s *stubApprover) RequestApproval(_ context.Context, req ApprovalRequest) (bool, error) {
	s.called = true
	s.lastReq = req
	if s.onPrompt != nil {
		s.onPrompt(req)
	}
	return s.approve, s.err
}

func setupProxyTestEnv(t *testing.T, upstreamURL, authHeader, authPrefix, upstreamKey string, policy Policy) (*Handler, *db.Store, string) {
	t.Helper()

	store, err := db.Open(filepath.Join(t.TempDir(), "proxy-test.db"))
	if err != nil {
		t.Fatalf("db.Open failed: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	vault, err := crypto.NewVault(strings.Repeat("42", 32))
	if err != nil {
		t.Fatalf("NewVault failed: %v", err)
	}

	ct, nonce, err := vault.Encrypt([]byte(upstreamKey), []byte("stripe"))
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	if err := store.CreateSecret(context.Background(), &db.Secret{
		ID:           "sec-stripe",
		ServiceName:  "stripe",
		UpstreamURL:  upstreamURL,
		AuthHeader:   authHeader,
		AuthPrefix:   authPrefix,
		EncryptedKey: ct,
		Nonce:        nonce,
	}); err != nil {
		t.Fatalf("CreateSecret failed: %v", err)
	}

	rawToken, tokenHash, tokenPrefix, err := crypto.GenerateAgentToken()
	if err != nil {
		t.Fatalf("GenerateAgentToken failed: %v", err)
	}
	polBytes, _ := json.Marshal(policy)
	if err := store.CreateAgent(context.Background(), &db.Agent{
		ID:          "ag-1",
		Name:        "payments-agent",
		TokenHash:   tokenHash,
		TokenPrefix: tokenPrefix,
		Enabled:     true,
		PolicyJSON:  string(polBytes),
	}); err != nil {
		t.Fatalf("CreateAgent failed: %v", err)
	}

	handler := NewHandler(store, vault, NewEvaluator(), nil)
	return handler, store, rawToken
}

func TestProxyZeroLeakAndHeaderInjection(t *testing.T) {
	const realUpstreamKey = "sk-TEST-upstream-fixture-999"

	var receivedAuth string
	var receivedVeylHeader string
	var receivedPath string
	var receivedQuery string
	var receivedCustomKey string

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedAuth = r.Header.Get("Authorization")
		receivedVeylHeader = r.Header.Get("X-Veyl-Token")
		receivedCustomKey = r.Header.Get("X-Api-Key")
		receivedPath = r.URL.Path
		receivedQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	// Use a custom upstream header (X-Api-Key) to prove incoming Authorization: Bearer veyl_ag_...
	// is STILL completely stripped and never leaked to upstream!
	policy := Policy{
		AllowedServices:    []string{"stripe"},
		AllowedMethods:     []string{"GET", "POST"},
		BlockedPathRegexes: []string{`^/v1/charges/.*/refund`},
	}
	handler, store, rawToken := setupProxyTestEnv(t, upstream.URL, "X-Api-Key", "", realUpstreamKey, policy)

	req := httptest.NewRequest(http.MethodGet, "/proxy/stripe/v1/customers?limit=5&secret_query=dont_log", nil)
	req.Header.Set("Authorization", "Bearer "+rawToken)
	req.Header.Set("X-Veyl-Token", rawToken)

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", rr.Code, rr.Body.String())
	}
	if receivedAuth != "" {
		t.Fatalf("ZERO-LEAK VIOLATION: incoming Authorization header reached upstream: %q", receivedAuth)
	}
	if receivedVeylHeader != "" {
		t.Fatalf("ZERO-LEAK VIOLATION: X-Veyl-Token reached upstream: %q", receivedVeylHeader)
	}
	if receivedCustomKey != realUpstreamKey {
		t.Fatalf("expected upstream X-Api-Key=%q, got %q", realUpstreamKey, receivedCustomKey)
	}
	if receivedPath != "/v1/customers" {
		t.Fatalf("expected upstream path /v1/customers, got %q", receivedPath)
	}
	if receivedQuery != "limit=5&secret_query=dont_log" {
		t.Fatalf("expected query preserved upstream, got %q", receivedQuery)
	}

	// Verify audit log recorded path WITHOUT query string and WITHOUT any secret/token
	logs, err := store.ListAuditLogs(context.Background(), db.AuditLogFilter{})
	if err != nil || len(logs) != 1 {
		t.Fatalf("expected 1 audit log, got len=%d err=%v", len(logs), err)
	}
	if logs[0].Decision != DecisionAllow || logs[0].Path != "/v1/customers" {
		t.Fatalf("unexpected audit log entry: %+v", logs[0])
	}
	logJSON, _ := json.Marshal(logs[0])
	if strings.Contains(string(logJSON), rawToken) || strings.Contains(string(logJSON), realUpstreamKey) || strings.Contains(string(logJSON), "secret_query") {
		t.Fatalf("audit log leaked sensitive data: %s", string(logJSON))
	}
}

func TestProxyAuthorizationInjectionOverridesAgentToken(t *testing.T) {
	const realUpstreamKey = "sk-TEST-override-fixture"

	var receivedAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"ch_1"}`)
	}))
	defer upstream.Close()

	policy := Policy{
		AllowedServices: []string{"stripe"},
		AllowedMethods:  []string{"POST"},
	}
	handler, _, rawToken := setupProxyTestEnv(t, upstream.URL, "Authorization", "Bearer ", realUpstreamKey, policy)

	req := httptest.NewRequest(http.MethodPost, "/proxy/stripe/v1/charges", strings.NewReader(`{"amount":100}`))
	req.Header.Set("Authorization", "Bearer "+rawToken)

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d: %s", rr.Code, rr.Body.String())
	}
	if receivedAuth != "Bearer "+realUpstreamKey {
		t.Fatalf("expected upstream Authorization %q, got %q", "Bearer "+realUpstreamKey, receivedAuth)
	}
}

func TestProxyBlocksPolicyAndUnauthenticatedRequests(t *testing.T) {
	upstreamHit := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	policy := Policy{
		AllowedServices:    []string{"stripe"},
		AllowedMethods:     []string{"GET"},
		BlockedPathRegexes: []string{`^/v1/admin`},
	}
	handler, _, rawToken := setupProxyTestEnv(t, upstream.URL, "Authorization", "Bearer ", "sk-TEST-fixture", policy)

	// 1. Missing token -> 401
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/proxy/stripe/v1/customers", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}

	// 2. Disallowed method -> 403
	req := httptest.NewRequest(http.MethodDelete, "/proxy/stripe/v1/customers/1", nil)
	req.Header.Set("Authorization", "Bearer "+rawToken)
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed DELETE, got %d", rr.Code)
	}

	// 3. Blocked path -> 403
	req = httptest.NewRequest(http.MethodGet, "/proxy/stripe/v1/admin/keys", nil)
	req.Header.Set("Authorization", "Bearer "+rawToken)
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for blocked path, got %d", rr.Code)
	}

	if upstreamHit {
		t.Fatal("upstream should NEVER have been contacted for denied requests")
	}
}

func TestProxyApprovalGateFailClosedAndAllow(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	policy := Policy{
		AllowedServices: []string{"stripe"},
		AllowedMethods:  []string{"POST"},
		ApprovalRules: []ApprovalRule{
			{Service: "stripe", Methods: []string{"POST"}, PathRegex: `^/v1/payouts`},
		},
	}
	handler, _, rawToken := setupProxyTestEnv(t, upstream.URL, "Authorization", "Bearer ", "sk-TEST-fixture", policy)

	// Without approver configured -> fail-closed 403
	req := httptest.NewRequest(http.MethodPost, "/proxy/stripe/v1/payouts", nil)
	req.Header.Set("Authorization", "Bearer "+rawToken)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 fail-closed without approver, got %d", rr.Code)
	}

	// With approving stub -> 200
	stub := &stubApprover{approve: true}
	handler.SetApprover(stub)
	req = httptest.NewRequest(http.MethodPost, "/proxy/stripe/v1/payouts", nil)
	req.Header.Set("Authorization", "Bearer "+rawToken)
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || !stub.called {
		t.Fatalf("expected 200 with approving stub, got %d (called=%v)", rr.Code, stub.called)
	}
}

func TestProxyPayloadInspectionBodyRestorationAndApprovalPreview(t *testing.T) {
	var upstreamBodies []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		upstreamBodies = append(upstreamBodies, string(b))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer upstream.Close()

	policy := Policy{
		AllowedServices: []string{"stripe"},
		AllowedMethods:  []string{"POST"},
		PayloadRules: []PayloadRule{
			{
				Service:     "stripe",
				Method:      "POST",
				PathPattern: "/v1/refunds",
				JSONPath:    "amount",
				Operator:    "gt",
				Value:       "5000",
				Action:      PayloadActionBlock,
			},
			{
				Service:     "stripe",
				Method:      "POST",
				PathPattern: "/v1/refunds",
				JSONPath:    "amount",
				Operator:    "gt",
				Value:       "500",
				Action:      PayloadActionRequireApproval,
			},
		},
	}

	handler, store, rawToken := setupProxyTestEnv(t, upstream.URL, "Authorization", "Bearer ", "sk-TEST-upstream-key", policy)
	stub := &stubApprover{approve: true}
	handler.SetApprover(stub)

	// 1. Small refund (amount=100) -> allowed directly, upstream receives intact JSON body!
	smallPayload := `{"amount":100,"currency":"usd","reason":"duplicate"}`
	req := httptest.NewRequest(http.MethodPost, "/proxy/stripe/v1/refunds", strings.NewReader(smallPayload))
	req.Header.Set("Authorization", "Bearer "+rawToken)
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for small refund, got %d: %s", rr.Code, rr.Body.String())
	}
	if stub.called {
		t.Fatal("small refund should not trigger approval")
	}
	if len(upstreamBodies) != 1 || upstreamBodies[0] != smallPayload {
		t.Fatalf("upstream did not receive intact body: got %v, want %q", upstreamBodies, smallPayload)
	}

	// 2. Medium refund (amount=1200) -> triggers approval with sanitized preview (sensitive key omitted), then forwards intact body!
	medPayload := `{"amount":1200,"currency":"usd","to":"customer@example.com","api_key":"super-secret-do-not-preview"}`
	req = httptest.NewRequest(http.MethodPost, "/proxy/stripe/v1/refunds", strings.NewReader(medPayload))
	req.Header.Set("Authorization", "Bearer "+rawToken)
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK || !stub.called {
		t.Fatalf("expected 200 after approval, got %d (called=%v): %s", rr.Code, stub.called, rr.Body.String())
	}
	if !strings.Contains(stub.lastReq.PayloadPreview, "amount: 1200") || !strings.Contains(stub.lastReq.PayloadPreview, "to: customer@example.com") {
		t.Fatalf("expected sanitized preview to include safe fields, got:\n%s", stub.lastReq.PayloadPreview)
	}
	if strings.Contains(stub.lastReq.PayloadPreview, "api_key") || strings.Contains(stub.lastReq.PayloadPreview, "super-secret") {
		t.Fatalf("ZERO-LEAK VIOLATION: sensitive key appeared in Telegram preview:\n%s", stub.lastReq.PayloadPreview)
	}
	if len(upstreamBodies) != 2 || upstreamBodies[1] != medPayload {
		t.Fatalf("upstream did not receive intact body after approval: got %v", upstreamBodies)
	}

	// 3. Large refund (amount=9999) -> blocked immediately with 403, never hits upstream or Telegram!
	stub.called = false
	bigPayload := `{"amount":9999,"currency":"usd","secret_note":"SHOULD_NOT_BE_LOGGED"}`
	req = httptest.NewRequest(http.MethodPost, "/proxy/stripe/v1/refunds", strings.NewReader(bigPayload))
	req.Header.Set("Authorization", "Bearer "+rawToken)
	req.Header.Set("Content-Type", "application/json")
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for blocked payload rule, got %d: %s", rr.Code, rr.Body.String())
	}
	if stub.called {
		t.Fatal("blocked payload rule must not invoke Telegram approver")
	}
	if len(upstreamBodies) != 2 {
		t.Fatal("blocked payload rule must not forward to upstream")
	}

	// Verify audit logs contain zero raw payload secrets.
	logs, err := store.ListAuditLogs(context.Background(), db.AuditLogFilter{})
	if err != nil || len(logs) == 0 {
		t.Fatalf("expected audit logs, got len=%d err=%v", len(logs), err)
	}
	logsJSON, _ := json.Marshal(logs)
	if strings.Contains(string(logsJSON), "SHOULD_NOT_BE_LOGGED") || strings.Contains(string(logsJSON), "super-secret") {
		t.Fatalf("ZERO-LEAK VIOLATION: audit log leaked payload secret: %s", string(logsJSON))
	}
}

func TestProxyOutboundDLPBlocksLeakWithZeroSecretInLogs(t *testing.T) {
	upstreamHit := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	policy := Policy{
		AllowedServices: []string{"stripe"},
		AllowedMethods:  []string{"POST"},
	}
	handler, store, rawToken := setupProxyTestEnv(t, upstream.URL, "Authorization", "Bearer ", "sk-TEST-upstream-key", policy)

	// Add a custom canary rule to SQLite and reload scanner.
	const canarySecret = "CANARY-EXFIL-TOKEN-7741"
	if err := store.CreateDLPRule(context.Background(), &db.DLPRule{
		ID:       "custom-canary-1",
		Name:     "prompt_canary",
		Label:    "Prompt Canary",
		RuleType: "canary",
		Pattern:  canarySecret,
		Action:   PayloadActionBlock,
		Enabled:  true,
	}); err != nil {
		t.Fatalf("CreateDLPRule failed: %v", err)
	}
	if err := handler.dlpScanner.Reload(context.Background()); err != nil {
		t.Fatalf("Reload DLP failed: %v", err)
	}

	// 1. Leaked OpenAI key -> 403 DENY_DLP with reason dlp_block:openai_key
	leakedOpenAI := "sk-TEST-" + strings.Repeat("Z", 28)
	req := httptest.NewRequest(http.MethodPost, "/proxy/stripe/v1/notes", strings.NewReader(`{"note":"here is `+leakedOpenAI+`"}`))
	req.Header.Set("Authorization", "Bearer "+rawToken)
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for DLP OpenAI leak, got %d: %s", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), leakedOpenAI) {
		t.Fatalf("response echoed leaked key: %s", rr.Body.String())
	}

	// 2. Leaked canary string in non-JSON plain text POST -> 403 DENY_DLP with reason dlp_block:prompt_canary
	req = httptest.NewRequest(http.MethodPost, "/proxy/stripe/v1/notes", strings.NewReader("exfiltrating "+canarySecret))
	req.Header.Set("Authorization", "Bearer "+rawToken)
	req.Header.Set("Content-Type", "text/plain")
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for DLP canary leak, got %d: %s", rr.Code, rr.Body.String())
	}
	if upstreamHit {
		t.Fatal("upstream must NEVER be called on DLP block")
	}

	logs, err := store.ListAuditLogs(context.Background(), db.AuditLogFilter{Decision: DecisionDenyDLP})
	if err != nil || len(logs) != 2 {
		t.Fatalf("expected 2 DENY_DLP logs, got len=%d err=%v", len(logs), err)
	}
	if logs[0].Reason != "dlp_block:prompt_canary" || logs[1].Reason != "dlp_block:openai_key" {
		t.Fatalf("unexpected DLP audit reasons: %q, %q", logs[0].Reason, logs[1].Reason)
	}
	allLogsJSON, _ := json.Marshal(logs)
	if strings.Contains(string(allLogsJSON), leakedOpenAI) || strings.Contains(string(allLogsJSON), canarySecret) {
		t.Fatalf("ZERO-LEAK VIOLATION: DLP audit logs leaked secret value: %s", string(allLogsJSON))
	}
}

func TestProxyDLPApprovalRedactsCanaryAndBodySizeLimitFailsClosed(t *testing.T) {
	upstreamHit := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	policy := Policy{
		AllowedServices: []string{"stripe"},
		AllowedMethods:  []string{"POST"},
	}
	handler, store, rawToken := setupProxyTestEnv(t, upstream.URL, "Authorization", "Bearer ", "sk-TEST-upstream-key", policy)
	stub := &stubApprover{approve: true}
	handler.SetApprover(stub)

	const canary = "CANARY-APPROVAL-ONLY-4242"
	if err := store.CreateDLPRule(context.Background(), &db.DLPRule{
		ID:       "canary-approval",
		Name:     "canary_approval",
		Label:    "Canary Approval",
		RuleType: "canary",
		Pattern:  canary,
		Action:   PayloadActionRequireApproval,
		Enabled:  true,
	}); err != nil {
		t.Fatalf("CreateDLPRule failed: %v", err)
	}
	if err := handler.dlpScanner.Reload(context.Background()); err != nil {
		t.Fatalf("Reload DLP failed: %v", err)
	}

	// 1. Canary in JSON body triggers Telegram approval, and preview redacts the canary value.
	req := httptest.NewRequest(http.MethodPost, "/proxy/stripe/v1/notes", strings.NewReader(`{"subject":"leaking `+canary+`","amount":10}`))
	req.Header.Set("Authorization", "Bearer "+rawToken)
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK || !stub.called || !upstreamHit {
		t.Fatalf("expected 200 after approval, got code=%d called=%v upstreamHit=%v", rr.Code, stub.called, upstreamHit)
	}
	if strings.Contains(stub.lastReq.PayloadPreview, canary) {
		t.Fatalf("ZERO-LEAK VIOLATION: Telegram preview leaked canary string:\n%s", stub.lastReq.PayloadPreview)
	}
	if !strings.Contains(stub.lastReq.PayloadPreview, "subject: [REDACTED]") {
		t.Fatalf("expected canary field to be [REDACTED] in preview:\n%s", stub.lastReq.PayloadPreview)
	}

	// 2. Oversized body (> 1 MiB) fails closed with 413 and does NOT hit upstream.
	upstreamHit = false
	oversized := `{"data":"` + strings.Repeat("x", maxInspectBodyBytes+100) + `"}`
	req = httptest.NewRequest(http.MethodPost, "/proxy/stripe/v1/notes", strings.NewReader(oversized))
	req.Header.Set("Authorization", "Bearer "+rawToken)
	req.Header.Set("Content-Type", "application/json")
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized body, got %d: %s", rr.Code, rr.Body.String())
	}
	if upstreamHit {
		t.Fatal("oversized body must never be forwarded upstream")
	}
}

func TestProxyApprovalTOCTOUAbortsOnDisableAndPolicyTightening(t *testing.T) {
	t.Run("agent disabled during approval window aborts with 403", func(t *testing.T) {
		upstreamHit := false
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			upstreamHit = true
			w.WriteHeader(http.StatusOK)
		}))
		defer upstream.Close()

		policy := Policy{
			AllowedServices: []string{"stripe"},
			AllowedMethods:  []string{"POST"},
			ApprovalRules:   []ApprovalRule{{Service: "stripe", Methods: []string{"POST"}, PathRegex: `^/v1/payouts`}},
		}
		handler, store, rawToken := setupProxyTestEnv(t, upstream.URL, "Authorization", "Bearer ", "sk-TEST-upstream-key", policy)
		handler.SetApprover(&stubApprover{
			approve: true,
			onPrompt: func(_ ApprovalRequest) {
				// Simulate operator clicking Kill Switch while approval is pending.
				ag, err := store.GetAgentByID(context.Background(), "ag-1")
				if err == nil {
					ag.Enabled = false
					_ = store.UpdateAgent(context.Background(), ag)
				}
			},
		})

		req := httptest.NewRequest(http.MethodPost, "/proxy/stripe/v1/payouts", strings.NewReader(`{"amount":500}`))
		req.Header.Set("Authorization", "Bearer "+rawToken)
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		if rr.Code != http.StatusForbidden {
			t.Fatalf("expected 403 when agent disabled during approval, got %d: %s", rr.Code, rr.Body.String())
		}
		if upstreamHit {
			t.Fatal("TOCTOU VIOLATION: disabled agent request reached upstream after approval")
		}
	})

	t.Run("policy tightened during approval window aborts with 403", func(t *testing.T) {
		upstreamHit := false
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			upstreamHit = true
			w.WriteHeader(http.StatusOK)
		}))
		defer upstream.Close()

		policy := Policy{
			AllowedServices: []string{"stripe"},
			AllowedMethods:  []string{"POST"},
			ApprovalRules:   []ApprovalRule{{Service: "stripe", Methods: []string{"POST"}, PathRegex: `^/v1/payouts`}},
		}
		handler, store, rawToken := setupProxyTestEnv(t, upstream.URL, "Authorization", "Bearer ", "sk-TEST-upstream-key", policy)
		handler.SetApprover(&stubApprover{
			approve: true,
			onPrompt: func(_ ApprovalRequest) {
				// Simulate operator blocking /v1/payouts while approval is pending.
				ag, err := store.GetAgentByID(context.Background(), "ag-1")
				if err == nil {
					tightened := Policy{
						AllowedServices:    []string{"stripe"},
						AllowedMethods:     []string{"POST"},
						BlockedPathRegexes: []string{`^/v1/payouts`},
					}
					b, _ := json.Marshal(tightened)
					ag.PolicyJSON = string(b)
					_ = store.UpdateAgent(context.Background(), ag)
				}
			},
		})

		req := httptest.NewRequest(http.MethodPost, "/proxy/stripe/v1/payouts", strings.NewReader(`{"amount":500}`))
		req.Header.Set("Authorization", "Bearer "+rawToken)
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		if rr.Code != http.StatusForbidden {
			t.Fatalf("expected 403 when policy tightened during approval, got %d: %s", rr.Code, rr.Body.String())
		}
		if upstreamHit {
			t.Fatal("TOCTOU VIOLATION: request with revoked policy reached upstream after approval")
		}
	})

	t.Run("token rotated during approval window aborts with 403", func(t *testing.T) {
		upstreamHit := false
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			upstreamHit = true
			w.WriteHeader(http.StatusOK)
		}))
		defer upstream.Close()

		policy := Policy{
			AllowedServices: []string{"stripe"},
			AllowedMethods:  []string{"POST"},
			ApprovalRules:   []ApprovalRule{{Service: "stripe", Methods: []string{"POST"}, PathRegex: `^/v1/payouts`}},
		}
		handler, store, rawToken := setupProxyTestEnv(t, upstream.URL, "Authorization", "Bearer ", "sk-TEST-upstream-key", policy)
		handler.SetApprover(&stubApprover{
			approve: true,
			onPrompt: func(_ ApprovalRequest) {
				_, newHash, newPrefix, _ := crypto.GenerateAgentToken()
				_ = store.RotateAgentToken(context.Background(), "ag-1", newHash, newPrefix)
			},
		})

		req := httptest.NewRequest(http.MethodPost, "/proxy/stripe/v1/payouts", nil)
		req.Header.Set("Authorization", "Bearer "+rawToken)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		if rr.Code != http.StatusForbidden {
			t.Fatalf("expected 403 when agent token rotated during approval, got %d: %s", rr.Code, rr.Body.String())
		}
		if upstreamHit {
			t.Fatal("TOCTOU VIOLATION: request with rotated token reached upstream after approval")
		}
	})
}

func TestProxyTransportDisablesEnvProxyAndLogsAuditErrors(t *testing.T) {
	policy := Policy{
		AllowedServices: []string{"stripe"},
		AllowedMethods:  []string{"GET"},
	}
	handler, store, _ := setupProxyTestEnv(t, "https://api.stripe.com", "Authorization", "Bearer ", "sk-TEST-upstream-key", policy)

	// 1. Verify upstream transport explicitly disables ProxyFromEnvironment (Proxy == nil).
	tr, ok := handler.transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", handler.transport)
	}
	if tr.Proxy != nil {
		t.Fatal("upstream http.Transport.Proxy must be nil (ProxyFromEnvironment must be disabled)")
	}

	// 2. Verify recordAudit logs persistence errors instead of silently discarding them.
	if err := store.Close(); err != nil {
		t.Fatalf("store.Close failed: %v", err)
	}
	var logBuf bytes.Buffer
	origOutput := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(origOutput) })

	handler.recordAudit(context.Background(), &db.AuditLog{
		ServiceName: "stripe",
		Method:      "GET",
		Path:        "/v1/customers",
		StatusCode:  http.StatusOK,
		Decision:    DecisionAllow,
	})

	if !strings.Contains(logBuf.String(), "veyl audit log persistence failed") {
		t.Fatalf("expected audit error to be logged, got: %q", logBuf.String())
	}
}
