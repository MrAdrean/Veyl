package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/veyl/veyl/internal/crypto"
	"github.com/veyl/veyl/internal/db"
	"github.com/veyl/veyl/internal/proxy"
)

const maxAdminBodyBytes = 1 << 20 // 1 MiB

var (
	validServiceName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	validHeaderName  = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
)

// AdminHandler serves the Veyl control-plane REST API (/api/secrets, /api/agents, /api/dlp/rules, /api/logs, /api/stats).
type AdminHandler struct {
	store      *db.Store
	vault      *crypto.Vault
	evaluator  *proxy.Evaluator
	dlpScanner *proxy.DLPScanner
	adminKey   string
	mux        *http.ServeMux
}

// NewAdminHandler builds and wires all admin REST endpoints.
func NewAdminHandler(store *db.Store, vault *crypto.Vault, evaluator *proxy.Evaluator, adminKey string) *AdminHandler {
	h := &AdminHandler{
		store:     store,
		vault:     vault,
		evaluator: evaluator,
		adminKey:  adminKey,
		mux:       http.NewServeMux(),
	}

	h.mux.HandleFunc("GET /api/secrets", h.handleListSecrets)
	h.mux.HandleFunc("POST /api/secrets", h.handleCreateSecret)
	h.mux.HandleFunc("PUT /api/secrets/{id}", h.handleUpdateSecret)
	h.mux.HandleFunc("DELETE /api/secrets/{id}", h.handleDeleteSecret)

	h.mux.HandleFunc("GET /api/agents", h.handleListAgents)
	h.mux.HandleFunc("POST /api/agents", h.handleCreateAgent)
	h.mux.HandleFunc("PUT /api/agents/{id}", h.handleUpdateAgent)
	h.mux.HandleFunc("POST /api/agents/{id}/rotate", h.handleRotateAgentToken)
	h.mux.HandleFunc("DELETE /api/agents/{id}", h.handleDeleteAgent)

	h.mux.HandleFunc("GET /api/dlp/rules", h.handleListDLPRules)
	h.mux.HandleFunc("POST /api/dlp/rules", h.handleCreateDLPRule)
	h.mux.HandleFunc("PUT /api/dlp/rules/{id}", h.handleUpdateDLPRule)
	h.mux.HandleFunc("DELETE /api/dlp/rules/{id}", h.handleDeleteDLPRule)

	h.mux.HandleFunc("GET /api/logs", h.handleListLogs)
	h.mux.HandleFunc("GET /api/stats", h.handleGetStats)

	return h
}

// SetDLPScanner attaches a shared proxy DLPScanner so rule edits reload immediately.
func (h *AdminHandler) SetDLPScanner(s *proxy.DLPScanner) {
	h.dlpScanner = s
}

func (h *AdminHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Fail closed: never allow unauthenticated access to /api/* when VEYL_ADMIN_KEY is unset.
	if strings.TrimSpace(h.adminKey) == "" {
		writeJSONError(w, http.StatusServiceUnavailable, "admin API disabled: VEYL_ADMIN_KEY is not configured")
		return
	}
	provided := extractAdminKey(r)
	if !crypto.ConstantTimeEqual(provided, h.adminKey) {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized: invalid admin API key")
		return
	}
	h.mux.ServeHTTP(w, r)
}

// --- Secret DTOs & Handlers ---

type createSecretRequest struct {
	ServiceName string  `json:"service_name"`
	UpstreamURL string  `json:"upstream_url"`
	AuthHeader  string  `json:"auth_header"`
	AuthPrefix  *string `json:"auth_prefix"`
	APIKey      string  `json:"api_key"`
}

type updateSecretRequest struct {
	ServiceName *string `json:"service_name"`
	UpstreamURL *string `json:"upstream_url"`
	AuthHeader  *string `json:"auth_header"`
	AuthPrefix  *string `json:"auth_prefix"`
	APIKey      *string `json:"api_key"`
}

func (h *AdminHandler) handleListSecrets(w http.ResponseWriter, r *http.Request) {
	secrets, err := h.store.ListSecrets(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to list secrets")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"secrets": secrets})
}

func (h *AdminHandler) handleCreateSecret(w http.ResponseWriter, r *http.Request) {
	var req createSecretRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	serviceName := strings.ToLower(strings.TrimSpace(req.ServiceName))
	if !validServiceName.MatchString(serviceName) {
		writeJSONError(w, http.StatusBadRequest, "invalid service_name: use lowercase letters, digits, '.', '_', or '-'")
		return
	}
	if err := validateUpstreamURL(req.UpstreamURL); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.APIKey) == "" {
		writeJSONError(w, http.StatusBadRequest, "api_key is required")
		return
	}

	authHeader := strings.TrimSpace(req.AuthHeader)
	if authHeader == "" {
		authHeader = "Authorization"
	}
	if !validHeaderName.MatchString(authHeader) {
		writeJSONError(w, http.StatusBadRequest, "invalid auth_header name")
		return
	}

	authPrefix := "Bearer "
	if req.AuthPrefix != nil {
		if strings.ContainsAny(*req.AuthPrefix, "\r\n") {
			writeJSONError(w, http.StatusBadRequest, "auth_prefix must not contain newlines")
			return
		}
		authPrefix = *req.AuthPrefix
	}

	id, err := crypto.GenerateID()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to generate secret ID")
		return
	}

	keyBytes := []byte(req.APIKey)
	defer crypto.ZeroBytes(keyBytes)

	ct, nonce, err := h.vault.Encrypt(keyBytes, []byte(serviceName))
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to encrypt secret")
		return
	}

	sec := &db.Secret{
		ID:           id,
		ServiceName:  serviceName,
		UpstreamURL:  strings.TrimSpace(req.UpstreamURL),
		AuthHeader:   authHeader,
		AuthPrefix:   authPrefix,
		EncryptedKey: ct,
		Nonce:        nonce,
	}

	if err := h.store.CreateSecret(r.Context(), sec); err != nil {
		if errors.Is(err, db.ErrConflict) {
			writeJSONError(w, http.StatusConflict, fmt.Sprintf("service %q already exists", serviceName))
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to save secret")
		return
	}

	writeJSON(w, http.StatusCreated, sec)
}

func (h *AdminHandler) handleUpdateSecret(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	existing, err := h.store.GetSecretByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "secret not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to load secret")
		return
	}

	var req updateSecretRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	oldServiceName := existing.ServiceName
	if req.ServiceName != nil {
		sn := strings.ToLower(strings.TrimSpace(*req.ServiceName))
		if !validServiceName.MatchString(sn) {
			writeJSONError(w, http.StatusBadRequest, "invalid service_name")
			return
		}
		existing.ServiceName = sn
	}
	if req.UpstreamURL != nil {
		if err := validateUpstreamURL(*req.UpstreamURL); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		existing.UpstreamURL = strings.TrimSpace(*req.UpstreamURL)
	}
	if req.AuthHeader != nil {
		hdr := strings.TrimSpace(*req.AuthHeader)
		if hdr == "" || !validHeaderName.MatchString(hdr) {
			writeJSONError(w, http.StatusBadRequest, "invalid auth_header name")
			return
		}
		existing.AuthHeader = hdr
	}
	if req.AuthPrefix != nil {
		if strings.ContainsAny(*req.AuthPrefix, "\r\n") {
			writeJSONError(w, http.StatusBadRequest, "auth_prefix must not contain newlines")
			return
		}
		existing.AuthPrefix = *req.AuthPrefix
	}

	// Re-encrypt if the API key was rotated OR if the service_name (AAD) changed.
	if req.APIKey != nil && strings.TrimSpace(*req.APIKey) != "" {
		keyBytes := []byte(*req.APIKey)
		defer crypto.ZeroBytes(keyBytes)

		ct, nonce, err := h.vault.Encrypt(keyBytes, []byte(existing.ServiceName))
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "failed to encrypt rotated secret")
			return
		}
		existing.EncryptedKey = ct
		existing.Nonce = nonce
	} else if existing.ServiceName != oldServiceName {
		plain, err := h.vault.Decrypt(existing.EncryptedKey, existing.Nonce, []byte(oldServiceName))
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "failed to re-bind secret AAD")
			return
		}
		defer crypto.ZeroBytes(plain)

		ct, nonce, err := h.vault.Encrypt(plain, []byte(existing.ServiceName))
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "failed to re-encrypt secret")
			return
		}
		existing.EncryptedKey = ct
		existing.Nonce = nonce
	}

	if err := h.store.UpdateSecret(r.Context(), existing); err != nil {
		if errors.Is(err, db.ErrConflict) {
			writeJSONError(w, http.StatusConflict, fmt.Sprintf("service %q already exists", existing.ServiceName))
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to update secret")
		return
	}

	writeJSON(w, http.StatusOK, existing)
}

func (h *AdminHandler) handleDeleteSecret(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := h.store.DeleteSecret(r.Context(), id); err != nil {
		if errors.Is(err, db.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "secret not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to delete secret")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- Agent DTOs & Handlers ---

type agentResponse struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Description string       `json:"description"`
	TokenPrefix string       `json:"token_prefix"`
	Enabled     bool         `json:"enabled"`
	Policy      proxy.Policy `json:"policy"`
	CreatedAt   time.Time    `json:"created_at"`
	UpdatedAt   time.Time    `json:"updated_at"`
}

type createAgentRequest struct {
	Name        string       `json:"name"`
	Description string       `json:"description"`
	Enabled     *bool        `json:"enabled"`
	Policy      proxy.Policy `json:"policy"`
}

type updateAgentRequest struct {
	Name        *string       `json:"name"`
	Description *string       `json:"description"`
	Enabled     *bool         `json:"enabled"`
	Policy      *proxy.Policy `json:"policy"`
}

func toAgentResponse(a db.Agent) agentResponse {
	pol, _ := proxy.ParsePolicy(a.PolicyJSON)
	return agentResponse{
		ID:          a.ID,
		Name:        a.Name,
		Description: a.Description,
		TokenPrefix: a.TokenPrefix,
		Enabled:     a.Enabled,
		Policy:      pol,
		CreatedAt:   a.CreatedAt,
		UpdatedAt:   a.UpdatedAt,
	}
}

func (h *AdminHandler) handleListAgents(w http.ResponseWriter, r *http.Request) {
	agents, err := h.store.ListAgents(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to list agents")
		return
	}
	resp := make([]agentResponse, 0, len(agents))
	for _, a := range agents {
		resp = append(resp, toAgentResponse(a))
	}
	writeJSON(w, http.StatusOK, map[string]any{"agents": resp})
}

func (h *AdminHandler) handleCreateAgent(w http.ResponseWriter, r *http.Request) {
	var req createAgentRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 128 {
		writeJSONError(w, http.StatusBadRequest, "agent name is required (max 128 chars)")
		return
	}
	if err := req.Policy.Validate(); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	policyBytes, err := json.Marshal(req.Policy)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to serialize policy")
		return
	}

	id, err := crypto.GenerateID()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to generate agent ID")
		return
	}

	rawToken, tokenHash, tokenPrefix, err := crypto.GenerateAgentToken()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to generate agent token")
		return
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	agent := &db.Agent{
		ID:          id,
		Name:        name,
		Description: strings.TrimSpace(req.Description),
		TokenHash:   tokenHash,
		TokenPrefix: tokenPrefix,
		Enabled:     enabled,
		PolicyJSON:  string(policyBytes),
	}

	if err := h.store.CreateAgent(r.Context(), agent); err != nil {
		if errors.Is(err, db.ErrConflict) {
			writeJSONError(w, http.StatusConflict, fmt.Sprintf("agent %q already exists", name))
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to create agent")
		return
	}

	// Return rawToken ONCE on creation; only the SHA-256 hash is stored in SQLite.
	writeJSON(w, http.StatusCreated, map[string]any{
		"agent": toAgentResponse(*agent),
		"token": rawToken,
	})
}

func (h *AdminHandler) handleUpdateAgent(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	existing, err := h.store.GetAgentByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "agent not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to load agent")
		return
	}

	var req updateAgentRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if name == "" || len(name) > 128 {
			writeJSONError(w, http.StatusBadRequest, "agent name is required (max 128 chars)")
			return
		}
		existing.Name = name
	}
	if req.Description != nil {
		existing.Description = strings.TrimSpace(*req.Description)
	}
	if req.Enabled != nil {
		existing.Enabled = *req.Enabled
	}
	if req.Policy != nil {
		if err := req.Policy.Validate(); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		policyBytes, err := json.Marshal(req.Policy)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "failed to serialize policy")
			return
		}
		existing.PolicyJSON = string(policyBytes)
	}

	if err := h.store.UpdateAgent(r.Context(), existing); err != nil {
		if errors.Is(err, db.ErrConflict) {
			writeJSONError(w, http.StatusConflict, fmt.Sprintf("agent %q already exists", existing.Name))
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to update agent")
		return
	}

	if h.evaluator != nil {
		h.evaluator.ResetAgent(existing.ID)
	}

	writeJSON(w, http.StatusOK, toAgentResponse(*existing))
}

func (h *AdminHandler) handleRotateAgentToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rawToken, tokenHash, tokenPrefix, err := crypto.GenerateAgentToken()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to generate replacement token")
		return
	}

	if err := h.store.RotateAgentToken(r.Context(), id, tokenHash, tokenPrefix); err != nil {
		if errors.Is(err, db.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "agent not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to rotate token")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"id":           id,
		"token_prefix": tokenPrefix,
		"token":        rawToken,
	})
}

func (h *AdminHandler) handleDeleteAgent(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := h.store.DeleteAgent(r.Context(), id); err != nil {
		if errors.Is(err, db.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "agent not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to delete agent")
		return
	}
	if h.evaluator != nil {
		h.evaluator.ResetAgent(id)
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- DLP Rules DTOs & Handlers ---

type createDLPRuleRequest struct {
	Name     string `json:"name"`
	Label    string `json:"label"`
	RuleType string `json:"rule_type"` // "regex" or "canary"
	Pattern  string `json:"pattern"`
	Action   string `json:"action"` // "block" or "require_approval"
	Enabled  *bool  `json:"enabled"`
}

type updateDLPRuleRequest struct {
	Name     *string `json:"name"`
	Label    *string `json:"label"`
	RuleType *string `json:"rule_type"`
	Pattern  *string `json:"pattern"`
	Action   *string `json:"action"`
	Enabled  *bool   `json:"enabled"`
}

func (h *AdminHandler) handleListDLPRules(w http.ResponseWriter, r *http.Request) {
	rules, err := h.store.ListDLPRules(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to list DLP rules")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

func (h *AdminHandler) handleCreateDLPRule(w http.ResponseWriter, r *http.Request) {
	var req createDLPRuleRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	name := strings.ToLower(strings.TrimSpace(req.Name))
	if !validServiceName.MatchString(name) {
		writeJSONError(w, http.StatusBadRequest, "invalid DLP rule name: use lowercase letters, digits, '.', '_', or '-'")
		return
	}

	label := strings.TrimSpace(req.Label)
	if label == "" {
		label = name
	}

	ruleType := strings.ToLower(strings.TrimSpace(req.RuleType))
	if ruleType == "" {
		ruleType = "canary"
	}
	if ruleType != "regex" && ruleType != "canary" {
		writeJSONError(w, http.StatusBadRequest, "rule_type must be 'regex' or 'canary'")
		return
	}

	pattern := req.Pattern
	if strings.TrimSpace(pattern) == "" {
		writeJSONError(w, http.StatusBadRequest, "pattern is required")
		return
	}
	if ruleType == "regex" {
		if _, err := regexp.Compile(pattern); err != nil {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid DLP regex: %v", err))
			return
		}
	}

	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = proxy.PayloadActionBlock
	}
	if action != proxy.PayloadActionBlock && action != proxy.PayloadActionRequireApproval {
		writeJSONError(w, http.StatusBadRequest, "action must be 'block' or 'require_approval'")
		return
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	id, err := crypto.GenerateID()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to generate DLP rule ID")
		return
	}

	rule := &db.DLPRule{
		ID:       id,
		Name:     name,
		Label:    label,
		RuleType: ruleType,
		Pattern:  pattern,
		Action:   action,
		Enabled:  enabled,
		Builtin:  false,
	}

	if err := h.store.CreateDLPRule(r.Context(), rule); err != nil {
		if errors.Is(err, db.ErrConflict) {
			writeJSONError(w, http.StatusConflict, fmt.Sprintf("DLP rule %q already exists", name))
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to create DLP rule")
		return
	}

	if h.dlpScanner != nil {
		_ = h.dlpScanner.Reload(r.Context())
	}

	writeJSON(w, http.StatusCreated, rule)
}

func (h *AdminHandler) handleUpdateDLPRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	existing, err := h.store.GetDLPRuleByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "DLP rule not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to load DLP rule")
		return
	}

	var req updateDLPRuleRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	if req.Action != nil {
		action := strings.ToLower(strings.TrimSpace(*req.Action))
		if action != proxy.PayloadActionBlock && action != proxy.PayloadActionRequireApproval {
			writeJSONError(w, http.StatusBadRequest, "action must be 'block' or 'require_approval'")
			return
		}
		existing.Action = action
	}
	if req.Enabled != nil {
		existing.Enabled = *req.Enabled
	}

	// Custom rules also allow editing name, label, rule_type, and pattern.
	if !existing.Builtin {
		if req.Name != nil {
			name := strings.ToLower(strings.TrimSpace(*req.Name))
			if !validServiceName.MatchString(name) {
				writeJSONError(w, http.StatusBadRequest, "invalid DLP rule name")
				return
			}
			existing.Name = name
		}
		if req.Label != nil {
			label := strings.TrimSpace(*req.Label)
			if label != "" {
				existing.Label = label
			}
		}
		if req.RuleType != nil {
			rt := strings.ToLower(strings.TrimSpace(*req.RuleType))
			if rt != "regex" && rt != "canary" {
				writeJSONError(w, http.StatusBadRequest, "rule_type must be 'regex' or 'canary'")
				return
			}
			existing.RuleType = rt
		}
		if req.Pattern != nil {
			if strings.TrimSpace(*req.Pattern) == "" {
				writeJSONError(w, http.StatusBadRequest, "pattern cannot be empty")
				return
			}
			existing.Pattern = *req.Pattern
		}
		if existing.RuleType == "regex" {
			if _, err := regexp.Compile(existing.Pattern); err != nil {
				writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid DLP regex: %v", err))
				return
			}
		}
	}

	if err := h.store.UpdateDLPRule(r.Context(), existing); err != nil {
		if errors.Is(err, db.ErrConflict) {
			writeJSONError(w, http.StatusConflict, fmt.Sprintf("DLP rule %q already exists", existing.Name))
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to update DLP rule")
		return
	}

	if h.dlpScanner != nil {
		_ = h.dlpScanner.Reload(r.Context())
	}

	writeJSON(w, http.StatusOK, existing)
}

func (h *AdminHandler) handleDeleteDLPRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	existing, err := h.store.GetDLPRuleByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "DLP rule not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to load DLP rule")
		return
	}
	if existing.Builtin {
		writeJSONError(w, http.StatusBadRequest, "built-in DLP detectors cannot be deleted; disable them instead")
		return
	}
	if err := h.store.DeleteDLPRule(r.Context(), id); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to delete DLP rule")
		return
	}
	if h.dlpScanner != nil {
		_ = h.dlpScanner.Reload(r.Context())
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- Audit Logs & Stats Handlers ---

func (h *AdminHandler) handleListLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter := db.AuditLogFilter{
		AgentID:     strings.TrimSpace(q.Get("agent_id")),
		ServiceName: strings.TrimSpace(q.Get("service")),
		Decision:    strings.TrimSpace(q.Get("decision")),
	}
	if v := q.Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			filter.Limit = n
		}
	}
	if v := q.Get("offset"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			filter.Offset = n
		}
	}

	logs, err := h.store.ListAuditLogs(r.Context(), filter)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to query audit logs")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": logs})
}

func (h *AdminHandler) handleGetStats(w http.ResponseWriter, r *http.Request) {
	stats, err := h.store.GetStats(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to load stats")
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

// --- Helpers ---

func validateUpstreamURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("upstream_url must be a valid http:// or https:// URL")
	}
	return nil
}

func extractAdminKey(r *http.Request) string {
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); auth != "" {
		parts := strings.SplitN(auth, " ", 2)
		if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
			return strings.TrimSpace(parts[1])
		}
	}
	return strings.TrimSpace(r.Header.Get("X-Admin-Key"))
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxAdminBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON payload: %w", err)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
