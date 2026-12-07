package db

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open(%q) failed: %v", dbPath, err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func TestStoreKDFSaltPersistence(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	expected := []byte("0123456789abcdef")
	salt1, err := store.GetOrCreateKDFSalt(ctx, func() ([]byte, error) {
		return expected, nil
	})
	if err != nil {
		t.Fatalf("first GetOrCreateKDFSalt failed: %v", err)
	}
	if !bytes.Equal(salt1, expected) {
		t.Fatalf("got salt %x, want %x", salt1, expected)
	}

	// Second call must return existing salt without invoking generator result
	salt2, err := store.GetOrCreateKDFSalt(ctx, func() ([]byte, error) {
		return []byte("fedcba9876543210"), nil
	})
	if err != nil {
		t.Fatalf("second GetOrCreateKDFSalt failed: %v", err)
	}
	if !bytes.Equal(salt2, expected) {
		t.Fatalf("expected persisted salt %x, got %x", expected, salt2)
	}
}

func TestStoreSecretsCRUDAndJSONRedaction(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	sec := &Secret{
		ID:           "sec-1",
		ServiceName:  "stripe",
		UpstreamURL:  "https://api.stripe.com",
		AuthHeader:   "Authorization",
		AuthPrefix:   "Bearer ",
		EncryptedKey: []byte("encrypted-bytes"),
		Nonce:        []byte("123456789012"),
	}
	if err := store.CreateSecret(ctx, sec); err != nil {
		t.Fatalf("CreateSecret failed: %v", err)
	}

	// Duplicate service_name must return ErrConflict
	dup := *sec
	dup.ID = "sec-2"
	if err := store.CreateSecret(ctx, &dup); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict for duplicate service_name, got %v", err)
	}

	got, err := store.GetSecretByService(ctx, "STRIPE")
	if err != nil {
		t.Fatalf("GetSecretByService failed: %v", err)
	}
	if !bytes.Equal(got.EncryptedKey, sec.EncryptedKey) || !bytes.Equal(got.Nonce, sec.Nonce) {
		t.Fatal("stored ciphertext or nonce mismatch")
	}

	// Ensure JSON marshaling never leaks EncryptedKey or Nonce
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	if strings.Contains(string(b), "encrypted-bytes") || strings.Contains(string(b), "nonce") {
		t.Fatalf("Secret JSON leaked sensitive fields: %s", string(b))
	}

	list, err := store.ListSecrets(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("ListSecrets got len=%d err=%v", len(list), err)
	}
	if len(list[0].EncryptedKey) != 0 || len(list[0].Nonce) != 0 {
		t.Fatal("ListSecrets must not populate EncryptedKey or Nonce")
	}

	if err := store.DeleteSecret(ctx, sec.ID); err != nil {
		t.Fatalf("DeleteSecret failed: %v", err)
	}
	if _, err := store.GetSecretByID(ctx, sec.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
}

func TestStoreAgentsAndAuditLogs(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	agent := &Agent{
		ID:          "ag-1",
		Name:        "billing-bot",
		Description: "Reads invoices",
		TokenHash:   strings.Repeat("a", 64),
		TokenPrefix: "veyl_ag_12345678",
		Enabled:     true,
		PolicyJSON:  `{"allowed_services":["stripe"],"allowed_methods":["GET"]}`,
	}
	if err := store.CreateAgent(ctx, agent); err != nil {
		t.Fatalf("CreateAgent failed: %v", err)
	}

	found, err := store.GetAgentByTokenHash(ctx, agent.TokenHash)
	if err != nil {
		t.Fatalf("GetAgentByTokenHash failed: %v", err)
	}
	if found.Name != "billing-bot" || !found.Enabled {
		t.Fatalf("unexpected agent: %+v", found)
	}

	// Ensure Agent JSON never leaks TokenHash
	b, _ := json.Marshal(found)
	if strings.Contains(string(b), agent.TokenHash) {
		t.Fatalf("Agent JSON leaked TokenHash: %s", string(b))
	}

	// Audit log insert and filtered query
	if err := store.InsertAuditLog(ctx, &AuditLog{
		AgentID:     agent.ID,
		AgentName:   agent.Name,
		ServiceName: "stripe",
		Method:      "GET",
		Path:        "/v1/invoices",
		StatusCode:  200,
		Decision:    "ALLOW",
		LatencyMs:   42,
		ClientIP:    "127.0.0.1",
	}); err != nil {
		t.Fatalf("InsertAuditLog failed: %v", err)
	}

	logs, err := store.ListAuditLogs(ctx, AuditLogFilter{ServiceName: "stripe", Decision: "ALLOW"})
	if err != nil || len(logs) != 1 {
		t.Fatalf("ListAuditLogs got len=%d err=%v", len(logs), err)
	}
	if logs[0].Path != "/v1/invoices" {
		t.Fatalf("unexpected log path: %q", logs[0].Path)
	}
}

func TestStoreDLPRulesSeedingAndMigrationIdempotency(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "migrate.db")
	store, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	ctx := context.Background()
	rules, err := store.ListDLPRules(ctx)
	if err != nil {
		t.Fatalf("ListDLPRules failed: %v", err)
	}
	if len(rules) != len(BuiltinDLPRules()) {
		t.Fatalf("expected %d built-in DLP rules, got %d", len(BuiltinDLPRules()), len(rules))
	}

	// Disable one built-in rule and close/reopen DB to verify edits survive migration re-run.
	r := rules[0]
	r.Enabled = false
	r.Action = "require_approval"
	if err := store.UpdateDLPRule(ctx, &r); err != nil {
		t.Fatalf("UpdateDLPRule failed: %v", err)
	}
	_ = store.Close()

	reopened, err := Open(dbPath)
	if err != nil {
		t.Fatalf("re-Open failed: %v", err)
	}
	defer reopened.Close()

	got, err := reopened.GetDLPRuleByID(ctx, r.ID)
	if err != nil {
		t.Fatalf("GetDLPRuleByID failed: %v", err)
	}
	if got.Enabled || got.Action != "require_approval" {
		t.Fatalf("re-opening DB overwrote user DLP settings: %+v", got)
	}
}
