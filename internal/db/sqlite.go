package db

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

//go:embed schema.sql
var schemaSQL string

var (
	ErrNotFound = errors.New("record not found")
	ErrConflict = errors.New("record already exists")
)

// Store wraps the SQLite database connection pool and provides typed repository methods.
type Store struct {
	db *sql.DB
}

// Secret represents an upstream API credential stored encrypted at rest.
// EncryptedKey and Nonce are explicitly excluded from JSON marshaling.
type Secret struct {
	ID           string    `json:"id"`
	ServiceName  string    `json:"service_name"`
	UpstreamURL  string    `json:"upstream_url"`
	AuthHeader   string    `json:"auth_header"`
	AuthPrefix   string    `json:"auth_prefix"`
	EncryptedKey []byte    `json:"-"`
	Nonce        []byte    `json:"-"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// Agent represents an autonomous AI agent authorized to call Veyl.
// TokenHash is never serialized to JSON.
type Agent struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	TokenHash   string    `json:"-"`
	TokenPrefix string    `json:"token_prefix"`
	Enabled     bool      `json:"enabled"`
	PolicyJSON  string    `json:"-"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// AuditLog records a single proxy request evaluation and outcome.
// Neither upstream API keys nor agent bearer tokens are ever stored here.
type AuditLog struct {
	ID          int64     `json:"id"`
	Timestamp   time.Time `json:"timestamp"`
	AgentID     string    `json:"agent_id"`
	AgentName   string    `json:"agent_name"`
	ServiceName string    `json:"service_name"`
	Method      string    `json:"method"`
	Path        string    `json:"path"`
	StatusCode  int       `json:"status_code"`
	Decision    string    `json:"decision"`
	Reason      string    `json:"reason"`
	LatencyMs   int64     `json:"latency_ms"`
	ClientIP    string    `json:"client_ip"`
}

// AuditLogFilter narrows results returned by ListAuditLogs.
type AuditLogFilter struct {
	AgentID     string
	ServiceName string
	Decision    string
	Limit       int
	Offset      int
}

// Stats provides aggregate dashboard counts.
type Stats struct {
	TotalSecrets   int `json:"total_secrets"`
	TotalAgents    int `json:"total_agents"`
	ActiveAgents   int `json:"active_agents"`
	TotalRequests  int `json:"total_requests"`
	AllowedCount   int `json:"allowed_count"`
	DeniedCount    int `json:"denied_count"`
}

// DLPRule represents a built-in or user-defined Outbound DLP detector stored in SQLite.
type DLPRule struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Label     string    `json:"label"`
	RuleType  string    `json:"rule_type"` // "regex", "canary", "luhn_card"
	Pattern   string    `json:"pattern"`
	Action    string    `json:"action"` // "block" or "require_approval"
	Enabled   bool      `json:"enabled"`
	Builtin   bool      `json:"builtin"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// BuiltinDLPRules returns the default set of built-in outbound DLP detectors.
func BuiltinDLPRules() []DLPRule {
	return []DLPRule{
		{
			ID:       "builtin-openai-key",
			Name:     "openai_key",
			Label:    "OpenAI API Key",
			RuleType: "regex",
			Pattern:  `\bsk-(?:proj-|svcacct-|admin-)?[a-zA-Z0-9_-]{20,}`,
			Action:   "block",
			Enabled:  true,
			Builtin:  true,
		},
		{
			ID:       "builtin-github-token",
			Name:     "github_token",
			Label:    "GitHub Personal Access Token",
			RuleType: "regex",
			Pattern:  `\bghp_[a-zA-Z0-9]{36}\b`,
			Action:   "block",
			Enabled:  true,
			Builtin:  true,
		},
		{
			ID:       "builtin-aws-access-key",
			Name:     "aws_access_key",
			Label:    "AWS Access Key ID",
			RuleType: "regex",
			Pattern:  `\bAKIA[0-9A-Z]{16}\b`,
			Action:   "block",
			Enabled:  true,
			Builtin:  true,
		},
		{
			ID:       "builtin-stripe-key",
			Name:     "stripe_key",
			Label:    "Stripe Live / Restricted Key",
			RuleType: "regex",
			Pattern:  `\b(?:sk|rk)_live_[0-9a-zA-Z]{16,}\b`,
			Action:   "block",
			Enabled:  true,
			Builtin:  true,
		},
		{
			ID:       "builtin-credit-card",
			Name:     "credit_card",
			Label:    "Credit Card Number (Luhn)",
			RuleType: "luhn_card",
			Pattern:  `\b(?:\d[ -]?){12,18}\d\b`,
			Action:   "block",
			Enabled:  true,
			Builtin:  true,
		},
	}
}

// Open initializes a pure-Go SQLite database at path with WAL mode and schema migration.
func Open(path string) (*Store, error) {
	sqldb, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %q: %w", path, err)
	}

	// Single writer connection prevents SQLITE_BUSY contention under concurrent HTTP traffic.
	sqldb.SetMaxOpenConns(1)
	sqldb.SetMaxIdleConns(1)

	pragmas := []string{
		"PRAGMA journal_mode = WAL;",
		"PRAGMA foreign_keys = ON;",
		"PRAGMA busy_timeout = 5000;",
		"PRAGMA synchronous = NORMAL;",
	}
	for _, p := range pragmas {
		if _, err := sqldb.Exec(p); err != nil {
			_ = sqldb.Close()
			return nil, fmt.Errorf("apply pragma %q: %w", p, err)
		}
	}

	if _, err := sqldb.Exec(schemaSQL); err != nil {
		_ = sqldb.Close()
		return nil, fmt.Errorf("apply schema: %w", err)
	}

	store := &Store{db: sqldb}
	if err := store.seedBuiltinDLPRules(context.Background()); err != nil {
		_ = sqldb.Close()
		return nil, fmt.Errorf("seed builtin dlp rules: %w", err)
	}

	return store, nil
}

// Close closes the underlying SQLite database handle.
func (s *Store) Close() error {
	return s.db.Close()
}

// GetOrCreateKDFSalt fetches the persisted Argon2id salt from vault_meta, or
// generates and stores a new one if this is a fresh database.
func (s *Store) GetOrCreateKDFSalt(ctx context.Context, generator func() ([]byte, error)) ([]byte, error) {
	const metaKey = "kdf_salt"

	var salt []byte
	err := s.db.QueryRowContext(ctx, `SELECT value FROM vault_meta WHERE key = ?`, metaKey).Scan(&salt)
	if err == nil {
		return salt, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("query kdf salt: %w", err)
	}

	newSalt, err := generator()
	if err != nil {
		return nil, fmt.Errorf("generate kdf salt: %w", err)
	}

	_, err = s.db.ExecContext(ctx, `INSERT OR IGNORE INTO vault_meta (key, value) VALUES (?, ?)`, metaKey, newSalt)
	if err != nil {
		return nil, fmt.Errorf("persist kdf salt: %w", err)
	}

	// Re-read in case of concurrent init.
	if err := s.db.QueryRowContext(ctx, `SELECT value FROM vault_meta WHERE key = ?`, metaKey).Scan(&salt); err != nil {
		return nil, fmt.Errorf("re-read kdf salt: %w", err)
	}
	return salt, nil
}

// --- Secrets ---

func (s *Store) CreateSecret(ctx context.Context, sec *Secret) error {
	now := time.Now().UTC()
	sec.CreatedAt = now
	sec.UpdatedAt = now
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO secrets (id, service_name, upstream_url, auth_header, auth_prefix, encrypted_key, nonce, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sec.ID, sec.ServiceName, sec.UpstreamURL, sec.AuthHeader, sec.AuthPrefix,
		sec.EncryptedKey, sec.Nonce, sec.CreatedAt, sec.UpdatedAt,
	)
	return mapSQLiteErr(err)
}

func (s *Store) ListSecrets(ctx context.Context) ([]Secret, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, service_name, upstream_url, auth_header, auth_prefix, created_at, updated_at
		FROM secrets
		ORDER BY service_name ASC`)
	if err != nil {
		return nil, fmt.Errorf("list secrets: %w", err)
	}
	defer rows.Close()

	secrets := make([]Secret, 0)
	for rows.Next() {
		var sec Secret
		if err := rows.Scan(
			&sec.ID, &sec.ServiceName, &sec.UpstreamURL, &sec.AuthHeader, &sec.AuthPrefix,
			&sec.CreatedAt, &sec.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan secret: %w", err)
		}
		secrets = append(secrets, sec)
	}
	return secrets, rows.Err()
}

func (s *Store) GetSecretByService(ctx context.Context, serviceName string) (*Secret, error) {
	var sec Secret
	err := s.db.QueryRowContext(ctx, `
		SELECT id, service_name, upstream_url, auth_header, auth_prefix, encrypted_key, nonce, created_at, updated_at
		FROM secrets
		WHERE service_name = ?`, strings.ToLower(serviceName)).Scan(
		&sec.ID, &sec.ServiceName, &sec.UpstreamURL, &sec.AuthHeader, &sec.AuthPrefix,
		&sec.EncryptedKey, &sec.Nonce, &sec.CreatedAt, &sec.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get secret by service: %w", err)
	}
	return &sec, nil
}

func (s *Store) GetSecretByID(ctx context.Context, id string) (*Secret, error) {
	var sec Secret
	err := s.db.QueryRowContext(ctx, `
		SELECT id, service_name, upstream_url, auth_header, auth_prefix, encrypted_key, nonce, created_at, updated_at
		FROM secrets
		WHERE id = ?`, id).Scan(
		&sec.ID, &sec.ServiceName, &sec.UpstreamURL, &sec.AuthHeader, &sec.AuthPrefix,
		&sec.EncryptedKey, &sec.Nonce, &sec.CreatedAt, &sec.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get secret by id: %w", err)
	}
	return &sec, nil
}

func (s *Store) UpdateSecret(ctx context.Context, sec *Secret) error {
	sec.UpdatedAt = time.Now().UTC()
	res, err := s.db.ExecContext(ctx, `
		UPDATE secrets
		SET service_name = ?, upstream_url = ?, auth_header = ?, auth_prefix = ?,
		    encrypted_key = ?, nonce = ?, updated_at = ?
		WHERE id = ?`,
		sec.ServiceName, sec.UpstreamURL, sec.AuthHeader, sec.AuthPrefix,
		sec.EncryptedKey, sec.Nonce, sec.UpdatedAt, sec.ID,
	)
	if err != nil {
		return mapSQLiteErr(err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteSecret(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM secrets WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete secret: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- Agents ---

func (s *Store) CreateAgent(ctx context.Context, agent *Agent) error {
	now := time.Now().UTC()
	agent.CreatedAt = now
	agent.UpdatedAt = now
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO agents (id, name, description, token_hash, token_prefix, enabled, policy_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		agent.ID, agent.Name, agent.Description, agent.TokenHash, agent.TokenPrefix,
		boolToInt(agent.Enabled), agent.PolicyJSON, agent.CreatedAt, agent.UpdatedAt,
	)
	return mapSQLiteErr(err)
}

func (s *Store) ListAgents(ctx context.Context) ([]Agent, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, description, token_prefix, enabled, policy_json, created_at, updated_at
		FROM agents
		ORDER BY created_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("list agents: %w", err)
	}
	defer rows.Close()

	agents := make([]Agent, 0)
	for rows.Next() {
		var a Agent
		var enabled int
		if err := rows.Scan(
			&a.ID, &a.Name, &a.Description, &a.TokenPrefix, &enabled,
			&a.PolicyJSON, &a.CreatedAt, &a.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan agent: %w", err)
		}
		a.Enabled = enabled != 0
		agents = append(agents, a)
	}
	return agents, rows.Err()
}

func (s *Store) GetAgentByTokenHash(ctx context.Context, tokenHash string) (*Agent, error) {
	var a Agent
	var enabled int
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, description, token_hash, token_prefix, enabled, policy_json, created_at, updated_at
		FROM agents
		WHERE token_hash = ?`, tokenHash).Scan(
		&a.ID, &a.Name, &a.Description, &a.TokenHash, &a.TokenPrefix,
		&enabled, &a.PolicyJSON, &a.CreatedAt, &a.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get agent by token hash: %w", err)
	}
	a.Enabled = enabled != 0
	return &a, nil
}

func (s *Store) GetAgentByID(ctx context.Context, id string) (*Agent, error) {
	var a Agent
	var enabled int
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, description, token_hash, token_prefix, enabled, policy_json, created_at, updated_at
		FROM agents
		WHERE id = ?`, id).Scan(
		&a.ID, &a.Name, &a.Description, &a.TokenHash, &a.TokenPrefix,
		&enabled, &a.PolicyJSON, &a.CreatedAt, &a.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get agent by id: %w", err)
	}
	a.Enabled = enabled != 0
	return &a, nil
}

func (s *Store) UpdateAgent(ctx context.Context, agent *Agent) error {
	agent.UpdatedAt = time.Now().UTC()
	res, err := s.db.ExecContext(ctx, `
		UPDATE agents
		SET name = ?, description = ?, enabled = ?, policy_json = ?, updated_at = ?
		WHERE id = ?`,
		agent.Name, agent.Description, boolToInt(agent.Enabled), agent.PolicyJSON, agent.UpdatedAt, agent.ID,
	)
	if err != nil {
		return mapSQLiteErr(err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) RotateAgentToken(ctx context.Context, id, newTokenHash, newTokenPrefix string) error {
	now := time.Now().UTC()
	res, err := s.db.ExecContext(ctx, `
		UPDATE agents
		SET token_hash = ?, token_prefix = ?, updated_at = ?
		WHERE id = ?`,
		newTokenHash, newTokenPrefix, now, id,
	)
	if err != nil {
		return mapSQLiteErr(err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteAgent(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM agents WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete agent: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- Audit Logs ---

func (s *Store) InsertAuditLog(ctx context.Context, entry *AuditLog) error {
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO audit_logs (timestamp, agent_id, agent_name, service_name, method, path, status_code, decision, reason, latency_ms, client_ip)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		entry.Timestamp, entry.AgentID, entry.AgentName, entry.ServiceName, entry.Method,
		entry.Path, entry.StatusCode, entry.Decision, entry.Reason, entry.LatencyMs, entry.ClientIP,
	)
	if err != nil {
		return fmt.Errorf("insert audit log: %w", err)
	}
	if id, err := res.LastInsertId(); err == nil {
		entry.ID = id
	}
	return nil
}

func (s *Store) ListAuditLogs(ctx context.Context, f AuditLogFilter) ([]AuditLog, error) {
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}

	var where []string
	var args []any

	if f.AgentID != "" {
		where = append(where, "agent_id = ?")
		args = append(args, f.AgentID)
	}
	if f.ServiceName != "" {
		where = append(where, "service_name = ?")
		args = append(args, strings.ToLower(f.ServiceName))
	}
	if f.Decision != "" {
		where = append(where, "decision = ?")
		args = append(args, strings.ToUpper(f.Decision))
	}

	query := `
		SELECT id, timestamp, agent_id, agent_name, service_name, method, path, status_code, decision, reason, latency_ms, client_ip
		FROM audit_logs`
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY id DESC LIMIT ? OFFSET ?"
	args = append(args, limit, offset)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list audit logs: %w", err)
	}
	defer rows.Close()

	logs := make([]AuditLog, 0)
	for rows.Next() {
		var l AuditLog
		if err := rows.Scan(
			&l.ID, &l.Timestamp, &l.AgentID, &l.AgentName, &l.ServiceName, &l.Method,
			&l.Path, &l.StatusCode, &l.Decision, &l.Reason, &l.LatencyMs, &l.ClientIP,
		); err != nil {
			return nil, fmt.Errorf("scan audit log: %w", err)
		}
		logs = append(logs, l)
	}
	return logs, rows.Err()
}

func (s *Store) GetStats(ctx context.Context) (*Stats, error) {
	var st Stats
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM secrets`).Scan(&st.TotalSecrets); err != nil {
		return nil, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM agents`).Scan(&st.TotalAgents); err != nil {
		return nil, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM agents WHERE enabled = 1`).Scan(&st.ActiveAgents); err != nil {
		return nil, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs`).Scan(&st.TotalRequests); err != nil {
		return nil, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs WHERE decision = 'ALLOW'`).Scan(&st.AllowedCount); err != nil {
		return nil, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs WHERE decision LIKE 'DENY%'`).Scan(&st.DeniedCount); err != nil {
		return nil, err
	}
	return &st, nil
}

// --- DLP Rules ---

func (s *Store) seedBuiltinDLPRules(ctx context.Context) error {
	now := time.Now().UTC()
	for _, r := range BuiltinDLPRules() {
		_, err := s.db.ExecContext(ctx, `
			INSERT OR IGNORE INTO dlp_rules (id, name, label, rule_type, pattern, action, enabled, builtin, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.ID, r.Name, r.Label, r.RuleType, r.Pattern, r.Action,
			boolToInt(r.Enabled), boolToInt(r.Builtin), now, now,
		)
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) ListDLPRules(ctx context.Context) ([]DLPRule, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, label, rule_type, pattern, action, enabled, builtin, created_at, updated_at
		FROM dlp_rules
		ORDER BY builtin DESC, created_at ASC, name ASC`)
	if err != nil {
		return nil, fmt.Errorf("list dlp rules: %w", err)
	}
	defer rows.Close()

	rules := make([]DLPRule, 0)
	for rows.Next() {
		var r DLPRule
		var enabled, builtin int
		if err := rows.Scan(
			&r.ID, &r.Name, &r.Label, &r.RuleType, &r.Pattern, &r.Action,
			&enabled, &builtin, &r.CreatedAt, &r.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan dlp rule: %w", err)
		}
		r.Enabled = enabled != 0
		r.Builtin = builtin != 0
		rules = append(rules, r)
	}
	return rules, rows.Err()
}

func (s *Store) GetDLPRuleByID(ctx context.Context, id string) (*DLPRule, error) {
	var r DLPRule
	var enabled, builtin int
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, label, rule_type, pattern, action, enabled, builtin, created_at, updated_at
		FROM dlp_rules
		WHERE id = ?`, id).Scan(
		&r.ID, &r.Name, &r.Label, &r.RuleType, &r.Pattern, &r.Action,
		&enabled, &builtin, &r.CreatedAt, &r.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get dlp rule by id: %w", err)
	}
	r.Enabled = enabled != 0
	r.Builtin = builtin != 0
	return &r, nil
}

func (s *Store) CreateDLPRule(ctx context.Context, rule *DLPRule) error {
	now := time.Now().UTC()
	rule.CreatedAt = now
	rule.UpdatedAt = now
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO dlp_rules (id, name, label, rule_type, pattern, action, enabled, builtin, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rule.ID, rule.Name, rule.Label, rule.RuleType, rule.Pattern, rule.Action,
		boolToInt(rule.Enabled), boolToInt(rule.Builtin), rule.CreatedAt, rule.UpdatedAt,
	)
	return mapSQLiteErr(err)
}

func (s *Store) UpdateDLPRule(ctx context.Context, rule *DLPRule) error {
	rule.UpdatedAt = time.Now().UTC()
	res, err := s.db.ExecContext(ctx, `
		UPDATE dlp_rules
		SET name = ?, label = ?, rule_type = ?, pattern = ?, action = ?, enabled = ?, updated_at = ?
		WHERE id = ?`,
		rule.Name, rule.Label, rule.RuleType, rule.Pattern, rule.Action,
		boolToInt(rule.Enabled), rule.UpdatedAt, rule.ID,
	)
	if err != nil {
		return mapSQLiteErr(err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteDLPRule(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM dlp_rules WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete dlp rule: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func mapSQLiteErr(err error) error {
	if err == nil {
		return nil
	}
	if strings.Contains(err.Error(), "UNIQUE constraint failed") {
		return ErrConflict
	}
	return err
}
