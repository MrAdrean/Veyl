package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/veyl/veyl/internal/crypto"
	"github.com/veyl/veyl/internal/db"
)

const maxInspectBodyBytes = 1 << 20 // 1 MiB cap for request body inspection (prevents OOM)

var validServiceSlug = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// ApprovalRequest carries sanitized request metadata to a human-in-the-loop approver (Phase 3 Telegram).
type ApprovalRequest struct {
	AgentID        string
	AgentName      string
	ServiceName    string
	Method         string
	Path           string
	ClientIP       string
	Reason         string
	PayloadPreview string
}

// Approver pauses a request until a human approves or denies it (or ctx expires).
type Approver interface {
	RequestApproval(ctx context.Context, req ApprovalRequest) (bool, error)
}

// Handler is the Zero-Trust ReverseProxy HTTP handler serving /proxy/{service}/*.
type Handler struct {
	store      *db.Store
	vault      *crypto.Vault
	evaluator  *Evaluator
	approver   Approver
	dlpScanner *DLPScanner
	transport  http.RoundTripper
}

// NewHandler constructs a proxy Handler with hardened HTTP transport defaults.
func NewHandler(store *db.Store, vault *crypto.Vault, evaluator *Evaluator, approver Approver) *Handler {
	transport := &http.Transport{
		// Explicitly disable HTTP(S)_PROXY env vars so credential-bearing upstream traffic cannot be hijacked.
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
	}

	return &Handler{
		store:      store,
		vault:      vault,
		evaluator:  evaluator,
		approver:   approver,
		dlpScanner: NewDLPScanner(store),
		transport:  transport,
	}
}

// SetApprover attaches or replaces the human-in-the-loop Approver.
func (h *Handler) SetApprover(a Approver) {
	h.approver = a
}

// SetDLPScanner attaches or replaces the Outbound DLP scanner.
func (h *Handler) SetDLPScanner(s *DLPScanner) {
	h.dlpScanner = s
}

// ServeHTTP handles requests routed to /proxy/{service}/*.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	clientIP := extractClientIP(r)

	service, subPath, ok := parseProxyPath(r.URL.Path)
	if !ok {
		writeProxyJSONError(w, http.StatusBadRequest, "invalid proxy path: expected /proxy/{service}/...")
		return
	}

	// Sanitized path for audit logging — never includes query string.
	auditPath := subPath

	// 1. Authenticate agent using bearer token (hashed via SHA-256).
	rawToken := extractAgentToken(r)
	if !crypto.IsValidAgentTokenFormat(rawToken) {
		h.recordAudit(r.Context(), &db.AuditLog{
			ServiceName: service,
			Method:      r.Method,
			Path:        auditPath,
			StatusCode:  http.StatusUnauthorized,
			Decision:    DecisionDenyAuth,
			Reason:      "missing or malformed agent token",
			LatencyMs:   time.Since(start).Milliseconds(),
			ClientIP:    clientIP,
		})
		writeProxyJSONError(w, http.StatusUnauthorized, "unauthorized: missing or invalid Veyl agent token")
		return
	}

	tokenHash := crypto.HashToken(rawToken)
	agent, err := h.store.GetAgentByTokenHash(r.Context(), tokenHash)
	if err != nil {
		decision := DecisionDenyAuth
		status := http.StatusUnauthorized
		reason := "unknown agent token"
		if !errors.Is(err, db.ErrNotFound) {
			status = http.StatusInternalServerError
			reason = "internal authentication error"
		}
		h.recordAudit(r.Context(), &db.AuditLog{
			ServiceName: service,
			Method:      r.Method,
			Path:        auditPath,
			StatusCode:  status,
			Decision:    decision,
			Reason:      reason,
			LatencyMs:   time.Since(start).Milliseconds(),
			ClientIP:    clientIP,
		})
		writeProxyJSONError(w, status, "unauthorized")
		return
	}

	// 2. Evaluate agent Zero-Trust security policy BEFORE touching the vault.
	policy, err := ParsePolicy(agent.PolicyJSON)
	if err != nil {
		h.recordAudit(r.Context(), &db.AuditLog{
			AgentID:     agent.ID,
			AgentName:   agent.Name,
			ServiceName: service,
			Method:      r.Method,
			Path:        auditPath,
			StatusCode:  http.StatusForbidden,
			Decision:    DecisionDenyPolicy,
			Reason:      "corrupt agent policy configuration",
			LatencyMs:   time.Since(start).Milliseconds(),
			ClientIP:    clientIP,
		})
		writeProxyJSONError(w, http.StatusForbidden, "forbidden: invalid agent policy")
		return
	}

	evalRes := h.evaluator.Evaluate(agent.ID, agent.Enabled, policy, service, r.Method, subPath)
	if !evalRes.Allowed {
		status := http.StatusForbidden
		if evalRes.Decision == DecisionDenyRateLimit {
			status = http.StatusTooManyRequests
			w.Header().Set("Retry-After", "10")
		}
		h.recordAudit(r.Context(), &db.AuditLog{
			AgentID:     agent.ID,
			AgentName:   agent.Name,
			ServiceName: service,
			Method:      r.Method,
			Path:        auditPath,
			StatusCode:  status,
			Decision:    evalRes.Decision,
			Reason:      evalRes.Reason,
			LatencyMs:   time.Since(start).Milliseconds(),
			ClientIP:    clientIP,
		})
		writeProxyJSONError(w, status, evalRes.Reason)
		return
	}

	requiresApproval := evalRes.RequiresApproval
	approvalReason := evalRes.Reason

	// 2b. Request Body Inspection (Outbound DLP + JSON Payload Rules) for POST/PUT/PATCH.
	var bodyBytes []byte
	isJSON := isJSONContentType(r.Header.Get("Content-Type"))
	dlpActive := h.dlpScanner != nil && h.dlpScanner.HasEnabledRules()

	if isBodyInspectMethod(r.Method) && (isJSON || dlpActive) && r.Body != nil {
		limited := io.LimitReader(r.Body, maxInspectBodyBytes+1)
		readBytes, readErr := io.ReadAll(limited)
		_ = r.Body.Close()
		if readErr != nil {
			h.recordAudit(r.Context(), &db.AuditLog{
				AgentID:     agent.ID,
				AgentName:   agent.Name,
				ServiceName: service,
				Method:      r.Method,
				Path:        auditPath,
				StatusCode:  http.StatusBadRequest,
				Decision:    DecisionDenyPolicy,
				Reason:      "failed to read request body for inspection",
				LatencyMs:   time.Since(start).Milliseconds(),
				ClientIP:    clientIP,
			})
			writeProxyJSONError(w, http.StatusBadRequest, "failed to read request body")
			return
		}
		if len(readBytes) > maxInspectBodyBytes {
			h.recordAudit(r.Context(), &db.AuditLog{
				AgentID:     agent.ID,
				AgentName:   agent.Name,
				ServiceName: service,
				Method:      r.Method,
				Path:        auditPath,
				StatusCode:  http.StatusRequestEntityTooLarge,
				Decision:    DecisionDenyPolicy,
				Reason:      "request body exceeds 1MB inspection limit",
				LatencyMs:   time.Since(start).Milliseconds(),
				ClientIP:    clientIP,
			})
			writeProxyJSONError(w, http.StatusRequestEntityTooLarge, "request body exceeds maximum inspection size")
			return
		}
		bodyBytes = readBytes
		// Restore request body so the upstream server receives the intact payload.
		r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		r.ContentLength = int64(len(bodyBytes))
		r.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(bodyBytes)), nil
		}

		// Outbound DLP scan (all POST/PUT/PATCH bodies).
		if dlpActive && len(bodyBytes) > 0 {
			dlpRes := h.dlpScanner.Scan(bodyBytes)
			if dlpRes.Matched {
				if dlpRes.Action == PayloadActionBlock {
					h.recordAudit(r.Context(), &db.AuditLog{
						AgentID:     agent.ID,
						AgentName:   agent.Name,
						ServiceName: service,
						Method:      r.Method,
						Path:        auditPath,
						StatusCode:  http.StatusForbidden,
						Decision:    DecisionDenyDLP,
						Reason:      dlpRes.Reason,
						LatencyMs:   time.Since(start).Milliseconds(),
						ClientIP:    clientIP,
					})
					writeProxyJSONError(w, http.StatusForbidden, dlpRes.Reason)
					return
				}
				if dlpRes.Action == PayloadActionRequireApproval {
					requiresApproval = true
					approvalReason = appendReason(approvalReason, dlpRes.Reason)
				}
			}
		}

		// JSON Field-Level Payload Rules (only when Content-Type contains application/json).
		if isJSON {
			payloadRes := EvaluatePayload(policy, service, r.Method, subPath, bodyBytes)
			if !payloadRes.Allowed {
				h.recordAudit(r.Context(), &db.AuditLog{
					AgentID:     agent.ID,
					AgentName:   agent.Name,
					ServiceName: service,
					Method:      r.Method,
					Path:        auditPath,
					StatusCode:  http.StatusForbidden,
					Decision:    payloadRes.Decision,
					Reason:      payloadRes.Reason,
					LatencyMs:   time.Since(start).Milliseconds(),
					ClientIP:    clientIP,
				})
				writeProxyJSONError(w, http.StatusForbidden, payloadRes.Reason)
				return
			}
			if payloadRes.RequiresApproval {
				requiresApproval = true
				approvalReason = appendReason(approvalReason, payloadRes.Reason)
			}
		}
	}

	// 3. Resolve upstream secret metadata from SQLite.
	secret, err := h.store.GetSecretByService(r.Context(), service)
	if err != nil {
		status := http.StatusNotFound
		decision := DecisionNotFound
		reason := fmt.Sprintf("service %q not configured in vault", service)
		if !errors.Is(err, db.ErrNotFound) {
			status = http.StatusInternalServerError
			decision = DecisionErrorUpstream
			reason = "failed to load service configuration"
		}
		h.recordAudit(r.Context(), &db.AuditLog{
			AgentID:     agent.ID,
			AgentName:   agent.Name,
			ServiceName: service,
			Method:      r.Method,
			Path:        auditPath,
			StatusCode:  status,
			Decision:    decision,
			Reason:      reason,
			LatencyMs:   time.Since(start).Milliseconds(),
			ClientIP:    clientIP,
		})
		writeProxyJSONError(w, status, reason)
		return
	}

	targetURL, err := url.Parse(secret.UpstreamURL)
	if err != nil || (targetURL.Scheme != "http" && targetURL.Scheme != "https") || targetURL.Host == "" {
		h.recordAudit(r.Context(), &db.AuditLog{
			AgentID:     agent.ID,
			AgentName:   agent.Name,
			ServiceName: service,
			Method:      r.Method,
			Path:        auditPath,
			StatusCode:  http.StatusBadGateway,
			Decision:    DecisionErrorUpstream,
			Reason:      "invalid upstream_url configured for service",
			LatencyMs:   time.Since(start).Milliseconds(),
			ClientIP:    clientIP,
		})
		writeProxyJSONError(w, http.StatusBadGateway, "upstream service misconfigured")
		return
	}

	// 4. Optional Human-in-the-Loop approval gate (fail-closed when required and unconfigured).
	if requiresApproval {
		if h.approver == nil {
			reason := "request requires human approval, but no approver is configured"
			h.recordAudit(r.Context(), &db.AuditLog{
				AgentID:     agent.ID,
				AgentName:   agent.Name,
				ServiceName: service,
				Method:      r.Method,
				Path:        auditPath,
				StatusCode:  http.StatusForbidden,
				Decision:    DecisionDenyApproval,
				Reason:      reason,
				LatencyMs:   time.Since(start).Milliseconds(),
				ClientIP:    clientIP,
			})
			writeProxyJSONError(w, http.StatusForbidden, reason)
			return
		}

		var payloadPreview string
		if isJSON && len(bodyBytes) > 0 {
			payloadPreview = SanitizePayloadPreviewWithDLP(bodyBytes, policy.PreviewFields, h.dlpScanner)
		}

		approved, err := h.approver.RequestApproval(r.Context(), ApprovalRequest{
			AgentID:        agent.ID,
			AgentName:      agent.Name,
			ServiceName:    service,
			Method:         r.Method,
			Path:           auditPath,
			ClientIP:       clientIP,
			Reason:         approvalReason,
			PayloadPreview: payloadPreview,
		})
		if err != nil || !approved {
			status := http.StatusForbidden
			reason := "human approval denied"
			if err != nil {
				if errors.Is(err, context.DeadlineExceeded) {
					status = http.StatusGatewayTimeout
					reason = "human approval timed out"
				} else {
					reason = "human approval failed"
				}
			}
			h.recordAudit(r.Context(), &db.AuditLog{
				AgentID:     agent.ID,
				AgentName:   agent.Name,
				ServiceName: service,
				Method:      r.Method,
				Path:        auditPath,
				StatusCode:  status,
				Decision:    DecisionDenyApproval,
				Reason:      reason,
				LatencyMs:   time.Since(start).Milliseconds(),
				ClientIP:    clientIP,
			})
			writeProxyJSONError(w, status, reason)
			return
		}

		// TOCTOU defense: re-fetch the agent and re-evaluate policy AFTER approval returns
		// so disabling the agent, rotating/deleting its token, or tightening its policy during
		// the 60s approval window aborts before decrypting any upstream credential.
		freshAgent, fetchErr := h.store.GetAgentByTokenHash(r.Context(), tokenHash)
		if fetchErr != nil {
			reason := "agent revoked or deleted during approval window"
			if !errors.Is(fetchErr, db.ErrNotFound) {
				reason = "failed to re-verify agent after approval"
			}
			h.recordAudit(r.Context(), &db.AuditLog{
				AgentID:     agent.ID,
				AgentName:   agent.Name,
				ServiceName: service,
				Method:      r.Method,
				Path:        auditPath,
				StatusCode:  http.StatusForbidden,
				Decision:    DecisionDenyPolicy,
				Reason:      reason,
				LatencyMs:   time.Since(start).Milliseconds(),
				ClientIP:    clientIP,
			})
			writeProxyJSONError(w, http.StatusForbidden, reason)
			return
		}

		freshPolicy, parseErr := ParsePolicy(freshAgent.PolicyJSON)
		if parseErr != nil {
			reason := "corrupt agent policy configuration after approval"
			h.recordAudit(r.Context(), &db.AuditLog{
				AgentID:     freshAgent.ID,
				AgentName:   freshAgent.Name,
				ServiceName: service,
				Method:      r.Method,
				Path:        auditPath,
				StatusCode:  http.StatusForbidden,
				Decision:    DecisionDenyPolicy,
				Reason:      reason,
				LatencyMs:   time.Since(start).Milliseconds(),
				ClientIP:    clientIP,
			})
			writeProxyJSONError(w, http.StatusForbidden, reason)
			return
		}

		if recheck := EvaluatePolicyOnly(freshAgent.Enabled, freshPolicy, service, r.Method, subPath); !recheck.Allowed {
			reason := "policy revoked during approval window: " + recheck.Reason
			h.recordAudit(r.Context(), &db.AuditLog{
				AgentID:     freshAgent.ID,
				AgentName:   freshAgent.Name,
				ServiceName: service,
				Method:      r.Method,
				Path:        auditPath,
				StatusCode:  http.StatusForbidden,
				Decision:    DecisionDenyPolicy,
				Reason:      reason,
				LatencyMs:   time.Since(start).Milliseconds(),
				ClientIP:    clientIP,
			})
			writeProxyJSONError(w, http.StatusForbidden, reason)
			return
		}

		if isBodyInspectMethod(r.Method) && isJSON {
			if payloadRecheck := EvaluatePayload(freshPolicy, service, r.Method, subPath, bodyBytes); !payloadRecheck.Allowed {
				reason := "payload policy revoked during approval window: " + payloadRecheck.Reason
				h.recordAudit(r.Context(), &db.AuditLog{
					AgentID:     freshAgent.ID,
					AgentName:   freshAgent.Name,
					ServiceName: service,
					Method:      r.Method,
					Path:        auditPath,
					StatusCode:  http.StatusForbidden,
					Decision:    payloadRecheck.Decision,
					Reason:      reason,
					LatencyMs:   time.Since(start).Milliseconds(),
					ClientIP:    clientIP,
				})
				writeProxyJSONError(w, http.StatusForbidden, reason)
				return
			}
		}

		if h.dlpScanner != nil && len(bodyBytes) > 0 {
			if dlpRecheck := h.dlpScanner.Scan(bodyBytes); dlpRecheck.Matched && dlpRecheck.Action == PayloadActionBlock {
				h.recordAudit(r.Context(), &db.AuditLog{
					AgentID:     freshAgent.ID,
					AgentName:   freshAgent.Name,
					ServiceName: service,
					Method:      r.Method,
					Path:        auditPath,
					StatusCode:  http.StatusForbidden,
					Decision:    DecisionDenyDLP,
					Reason:      dlpRecheck.Reason,
					LatencyMs:   time.Since(start).Milliseconds(),
					ClientIP:    clientIP,
				})
				writeProxyJSONError(w, http.StatusForbidden, dlpRecheck.Reason)
				return
			}
		}

		agent = freshAgent
	}

	// 5. Decrypt real upstream API key in memory ONLY at the moment of forwarding.
	decryptedKey, err := h.vault.Decrypt(secret.EncryptedKey, secret.Nonce, []byte(secret.ServiceName))
	if err != nil {
		h.recordAudit(r.Context(), &db.AuditLog{
			AgentID:     agent.ID,
			AgentName:   agent.Name,
			ServiceName: service,
			Method:      r.Method,
			Path:        auditPath,
			StatusCode:  http.StatusInternalServerError,
			Decision:    DecisionErrorUpstream,
			Reason:      "failed to decrypt vault secret",
			LatencyMs:   time.Since(start).Milliseconds(),
			ClientIP:    clientIP,
		})
		writeProxyJSONError(w, http.StatusInternalServerError, "vault decryption error")
		return
	}
	defer crypto.ZeroBytes(decryptedKey)

	authHeader := secret.AuthHeader
	if strings.TrimSpace(authHeader) == "" {
		authHeader = "Authorization"
	}
	injectedValue := secret.AuthPrefix + string(decryptedKey)

	// 6. Reverse proxy with strict Zero-Leak header stripping & upstream credential injection.
	var upstreamFailed bool
	var upstreamFailReason string

	rp := &httputil.ReverseProxy{
		Transport: h.transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			// Zero-Leak Guarantee: Strip all incoming agent authentication headers
			// before injecting the decrypted upstream API credential.
			pr.Out.Header.Del("Authorization")
			pr.Out.Header.Del("X-Veyl-Token")
			pr.Out.Header.Del("Proxy-Authorization")

			// Rewrite path to the stripped upstream subpath, preserving RawQuery.
			pr.Out.URL.Path = subPath
			pr.Out.URL.RawPath = ""
			pr.SetURL(targetURL)

			// Inject decrypted upstream API key.
			pr.Out.Header.Set(authHeader, injectedValue)
		},
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, proxyErr error) {
			upstreamFailed = true
			upstreamFailReason = "upstream request failed"
			writeProxyJSONError(rw, http.StatusBadGateway, "upstream service unreachable")
		},
	}

	rec := &statusRecorder{ResponseWriter: w, statusCode: http.StatusOK}
	rp.ServeHTTP(rec, r)

	decision := DecisionAllow
	reason := ""
	if upstreamFailed {
		decision = DecisionErrorUpstream
		reason = upstreamFailReason
	}

	h.recordAudit(context.Background(), &db.AuditLog{
		AgentID:     agent.ID,
		AgentName:   agent.Name,
		ServiceName: service,
		Method:      r.Method,
		Path:        auditPath,
		StatusCode:  rec.statusCode,
		Decision:    decision,
		Reason:      reason,
		LatencyMs:   time.Since(start).Milliseconds(),
		ClientIP:    clientIP,
	})
}

func (h *Handler) recordAudit(ctx context.Context, entry *db.AuditLog) {
	// Best-effort audit persistence with a bounded timeout so canceled client
	// contexts don't silently drop security audit entries.
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := h.store.InsertAuditLog(writeCtx, entry); err != nil {
		log.Printf("veyl audit log persistence failed (service=%s decision=%s): %v", entry.ServiceName, entry.Decision, err)
	}
}

// parseProxyPath extracts the service slug and remaining upstream path from /proxy/{service}[/...].
func parseProxyPath(reqPath string) (service string, subPath string, ok bool) {
	if !strings.HasPrefix(reqPath, "/proxy/") {
		return "", "", false
	}
	trimmed := strings.TrimPrefix(reqPath, "/proxy/")
	if trimmed == "" {
		return "", "", false
	}

	slashIdx := strings.IndexByte(trimmed, '/')
	if slashIdx == -1 {
		service = strings.ToLower(trimmed)
		subPath = "/"
	} else {
		service = strings.ToLower(trimmed[:slashIdx])
		subPath = trimmed[slashIdx:]
		if subPath == "" {
			subPath = "/"
		}
	}

	if !validServiceSlug.MatchString(service) {
		return "", "", false
	}
	return service, subPath, true
}

func extractAgentToken(r *http.Request) string {
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); auth != "" {
		parts := strings.SplitN(auth, " ", 2)
		if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
			return strings.TrimSpace(parts[1])
		}
	}
	if tok := strings.TrimSpace(r.Header.Get("X-Veyl-Token")); tok != "" {
		return tok
	}
	return ""
}

func extractClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func writeProxyJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func isBodyInspectMethod(method string) bool {
	switch strings.ToUpper(method) {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		return true
	default:
		return false
	}
}

func isJSONContentType(contentType string) bool {
	return strings.Contains(strings.ToLower(contentType), "application/json")
}

func appendReason(existing, next string) string {
	if existing == "" {
		return next
	}
	if next == "" || strings.Contains(existing, next) {
		return existing
	}
	return existing + "; " + next
}

type statusRecorder struct {
	http.ResponseWriter
	statusCode int
	wrote      bool
}

func (sr *statusRecorder) WriteHeader(code int) {
	if !sr.wrote {
		sr.statusCode = code
		sr.wrote = true
	}
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(b []byte) (int, error) {
	if !sr.wrote {
		sr.wrote = true
	}
	return sr.ResponseWriter.Write(b)
}

func (sr *statusRecorder) Flush() {
	if f, ok := sr.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
