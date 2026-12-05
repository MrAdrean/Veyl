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

func TestAdminSecretsLifecycleNeverReturnsKey(t *testing.T) {
	h, store, vault := setupAdminTest(t, "")

	body := `{
		"service_name": "OpenAI",
		"upstream_url": "https://api.openai.com",
		"auth_header": "Authorization",
		"auth_prefix": "Bearer ",
		"api_key": "sk-proj-super-secret-value"
	}`
	req := httptest.NewRequest(http.MethodPost, "/api/secrets", bytes.NewBufferString(body))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), "sk-proj-super-secret-value") {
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
	if err != nil || string(plain) != "sk-proj-super-secret-value" {
		t.Fatalf("decrypt mismatch: plain=%q err=%v", plain, err)
	}

	// GET /api/secrets returns metadata only
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/secrets", nil))
	if rr.Code != http.StatusOK || strings.Contains(rr.Body.String(), "sk-proj-super-secret-value") {
		t.Fatalf("unexpected GET /api/secrets response: %d %s", rr.Code, rr.Body.String())
	}

	// DELETE /api/secrets/{id}
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodDelete, "/api/secrets/"+created.ID, nil))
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
