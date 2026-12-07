package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/veyl/veyl/internal/crypto"
	"github.com/veyl/veyl/internal/db"
	"github.com/veyl/veyl/internal/proxy"
)

func setupAdminTest(t *testing.T, adminKey string) (*AdminHandler, *db.Store, *crypto.Vault) {
	t.Helper()
	store, err := db.Open(filepath.Join(t.TempDir(), "admin.db"))
	if err != nil {
		t.Fatalf("db.Open failed: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	vault, err := crypto.NewVault(strings.Repeat("55", 32))
	if err != nil {
		t.Fatalf("NewVault failed: %v", err)
	}

	h := NewAdminHandler(store, vault, proxy.NewEvaluator(), adminKey)
	return h, store, vault
}

const testAdminKey = "test-admin-key-0123456789"

func authedReq(method, target string, body string) *http.Request {
	var r *http.Request
	if body != "" {
		r = httptest.NewRequest(method, target, bytes.NewBufferString(body))
	} else {
		r = httptest.NewRequest(method, target, nil)
	}
	r.Header.Set("X-Admin-Key", testAdminKey)
	return r
}

func TestAdminHandlerFailsClosedWhenAdminKeyEmpty(t *testing.T) {
	h, _, _ := setupAdminTest(t, "")

	for _, ep := range []string{"/api/secrets", "/api/agents", "/api/dlp/rules", "/api/logs", "/api/stats"} {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, ep, nil))
		if rr.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 fail-closed on %s with empty adminKey, got %d: %s", ep, rr.Code, rr.Body.String())
		}
	}
}

func TestAdminSecretsLifecycleNeverReturnsKey(t *testing.T) {
	h, store, vault := setupAdminTest(t, testAdminKey)

	const fakeAPIKey = "sk-TEST-super-secret-value"
	body := `{
		"service_name": "OpenAI",
		"upstream_url": "https://api.openai.com",
		"auth_header": "Authorization",
		"auth_prefix": "Bearer ",
		"api_key": "` + fakeAPIKey + `"
	}`
	req := authedReq(http.MethodPost, "/api/secrets", body)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), fakeAPIKey) {
		t.Fatal("POST /api/secrets must never echo plaintext api_key")
	}

	var created db.Secret
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal secret failed: %v", err)
	}
	if created.ServiceName != "openai" {
		t.Fatalf("expected normalized service_name 'openai', got %q", created.ServiceName)
	}

	// Verify DB holds encrypted ciphertext that decrypts cleanly
	stored, err := store.GetSecretByService(req.Context(), "openai")
	if err != nil {
		t.Fatalf("GetSecretByService failed: %v", err)
	}
	plain, err := vault.Decrypt(stored.EncryptedKey, stored.Nonce, []byte("openai"))
	if err != nil || string(plain) != fakeAPIKey {
		t.Fatalf("decrypt mismatch: plain=%q err=%v", plain, err)
	}

	// GET /api/secrets returns metadata only
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, authedReq(http.MethodGet, "/api/secrets", ""))
	if rr.Code != http.StatusOK || strings.Contains(rr.Body.String(), fakeAPIKey) {
		t.Fatalf("unexpected GET /api/secrets response: %d %s", rr.Code, rr.Body.String())
	}

	// DELETE /api/secrets/{id}
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, authedReq(http.MethodDelete, "/api/secrets/"+created.ID, ""))
	if rr.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on delete, got %d", rr.Code)
	}
}

func TestAdminAgentCreateTokenReturnedOnceAndHashed(t *testing.T) {
	h, store, _ := setupAdminTest(t, "secret-admin-key")

	// Unauthenticated request rejected when VEYL_ADMIN_KEY is set
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/agents", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without admin key, got %d", rr.Code)
	}

	// Create agent with valid admin key
	payload := `{
		"name": "research-agent",
		"description": "Read-only GitHub agent",
		"policy": {
			"allowed_services": ["github"],
			"allowed_methods": ["GET"],
			"blocked_path_regexes": ["^/admin"],
			"rate_limit_per_minute": 30
		}
	}`
	req := httptest.NewRequest(http.MethodPost, "/api/agents", bytes.NewBufferString(payload))
	req.Header.Set("Authorization", "Bearer secret-admin-key")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rr.Code, rr.Body.String())
	}

	var created struct {
		Agent agentResponse `json:"agent"`
		Token string        `json:"token"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal create agent response failed: %v", err)
	}
	if !crypto.IsValidAgentTokenFormat(created.Token) {
		t.Fatalf("invalid generated token: %q", created.Token)
	}

	// Verify DB stored ONLY the SHA-256 hash
	dbAgent, err := store.GetAgentByID(req.Context(), created.Agent.ID)
	if err != nil {
		t.Fatalf("GetAgentByID failed: %v", err)
	}
	if dbAgent.TokenHash != crypto.HashToken(created.Token) {
		t.Fatal("stored token_hash does not match SHA-256 of returned token")
	}

	// Subsequent GET /api/agents must NOT contain raw token or hash
	req = httptest.NewRequest(http.MethodGet, "/api/agents", nil)
	req.Header.Set("X-Admin-Key", "secret-admin-key")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/agents failed: %d", rr.Code)
	}
	if strings.Contains(rr.Body.String(), created.Token) || strings.Contains(rr.Body.String(), dbAgent.TokenHash) {
		t.Fatal("GET /api/agents leaked raw token or token hash")
	}

	// Invalid regex in policy must be rejected with 400
	badPayload := `{"name":"bad-agent","policy":{"blocked_path_regexes":["[unclosed"]}}`
	req = httptest.NewRequest(http.MethodPost, "/api/agents", bytes.NewBufferString(badPayload))
	req.Header.Set("X-Admin-Key", "secret-admin-key")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid regex, got %d: %s", rr.Code, rr.Body.String())
	}
}

func TestAdminDLPRulesLifecycleAndValidation(t *testing.T) {
	h, store, _ := setupAdminTest(t, testAdminKey)
	scanner := proxy.NewDLPScanner(store)
	h.SetDLPScanner(scanner)

	// 1. GET /api/dlp/rules returns seeded built-in detectors
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, authedReq(http.MethodGet, "/api/dlp/rules", ""))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET /api/dlp/rules, got %d: %s", rr.Code, rr.Body.String())
	}
	var listResp struct {
		Rules []db.DLPRule `json:"rules"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal DLP rules failed: %v", err)
	}
	if len(listResp.Rules) < 5 {
		t.Fatalf("expected >=5 built-in DLP rules, got %d", len(listResp.Rules))
	}

	// 2. Built-in rule cannot be deleted, but can be toggled and switched to require_approval
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, authedReq(http.MethodDelete, "/api/dlp/rules/builtin-openai-key", ""))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when deleting built-in rule, got %d", rr.Code)
	}

	updateBody := `{"action":"require_approval","enabled":true}`
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, authedReq(http.MethodPut, "/api/dlp/rules/builtin-openai-key", updateBody))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 updating built-in rule, got %d: %s", rr.Code, rr.Body.String())
	}

	// 3. Create custom canary rule and verify scanner reloads immediately
	createBody := `{"name":"my_canary","label":"My Canary","rule_type":"canary","pattern":"CANARY-XYZ-999","action":"block","enabled":true}`
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, authedReq(http.MethodPost, "/api/dlp/rules", createBody))
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating custom DLP rule, got %d: %s", rr.Code, rr.Body.String())
	}
	var created db.DLPRule
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created DLP rule failed: %v", err)
	}

	if res := scanner.Scan([]byte("leaking CANARY-XYZ-999")); !res.Matched || res.RuleName != "my_canary" {
		t.Fatalf("expected reloaded scanner to match custom canary, got %+v", res)
	}

	// 4. Invalid regex rejected with 400
	badRegex := `{"name":"bad_rx","label":"Bad","rule_type":"regex","pattern":"[unclosed","action":"block"}`
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, authedReq(http.MethodPost, "/api/dlp/rules", badRegex))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid DLP regex, got %d", rr.Code)
	}

	// 5. Delete custom rule succeeds and reloads scanner
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, authedReq(http.MethodDelete, "/api/dlp/rules/"+created.ID, ""))
	if rr.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting custom rule, got %d", rr.Code)
	}
	if res := scanner.Scan([]byte("leaking CANARY-XYZ-999")); res.Matched {
		t.Fatalf("deleted canary should no longer match, got %+v", res)
	}
}
