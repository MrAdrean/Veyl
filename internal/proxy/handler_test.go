package proxy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/veyl/veyl/internal/crypto"
	"github.com/veyl/veyl/internal/db"
)

type stubApprover struct {
	approve bool
	err     error
	called  bool
}

func (s *stubApprover) RequestApproval(_ context.Context, _ ApprovalRequest) (bool, error) {
	s.called = true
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
	const realUpstreamKey = "sk_live_REAL_UPSTREAM_SECRET_999"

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
	const realUpstreamKey = "sk_live_OVERRIDE_TEST"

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
	handler, _, rawToken := setupProxyTestEnv(t, upstream.URL, "Authorization", "Bearer ", "sk_secret", policy)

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
	handler, _, rawToken := setupProxyTestEnv(t, upstream.URL, "Authorization", "Bearer ", "sk_secret", policy)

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
