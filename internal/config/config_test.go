package config

import (
	"testing"
)

func TestLoadConfigDefaultsAndValidation(t *testing.T) {
	t.Setenv("VEYL_MASTER_KEY", "")
	t.Setenv("VEYL_ADMIN_KEY", "")
	t.Setenv("VEYL_PORT", "")
	t.Setenv("VEYL_DB_PATH", "")
	t.Setenv("TELEGRAM_ALLOWED_USER_ID", "")
	if _, err := Load(); err == nil {
		t.Fatal("expected error when VEYL_MASTER_KEY is empty")
	}

	t.Setenv("VEYL_MASTER_KEY", "short")
	if _, err := Load(); err == nil {
		t.Fatal("expected error when VEYL_MASTER_KEY is too short")
	}

	// Missing or too-short VEYL_ADMIN_KEY must fail closed
	t.Setenv("VEYL_MASTER_KEY", "super-secret-master-key-123456")
	if _, err := Load(); err == nil {
		t.Fatal("expected error when VEYL_ADMIN_KEY is empty")
	}
	t.Setenv("VEYL_ADMIN_KEY", "short-admin")
	if _, err := Load(); err == nil {
		t.Fatal("expected error when VEYL_ADMIN_KEY is too short")
	}

	t.Setenv("VEYL_ADMIN_KEY", "super-secret-admin-key-123456")
	t.Setenv("VEYL_PORT", "invalid")
	if _, err := Load(); err == nil {
		t.Fatal("expected error for invalid VEYL_PORT")
	}

	t.Setenv("VEYL_PORT", "")
	t.Setenv("TELEGRAM_ALLOWED_USER_ID", "555123456")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}
	if cfg.Port != "8080" || cfg.Addr() != ":8080" || cfg.DBPath != "./veyl.db" {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if cfg.AdminKey != "super-secret-admin-key-123456" || cfg.TelegramAllowedUserID != "555123456" {
		t.Fatalf("unexpected loaded security config: %+v", cfg)
	}
}
