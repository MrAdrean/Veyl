package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Config holds all runtime configuration loaded from environment variables.
type Config struct {
	MasterKey             string
	Port                  string
	DBPath                string
	AdminKey              string
	TelegramBotToken      string
	TelegramChatID        string
	TelegramAllowedUserID string
}

// Load reads configuration from environment variables and applies secure defaults.
func Load() (*Config, error) {
	cfg := &Config{
		MasterKey:             strings.TrimSpace(os.Getenv("VEYL_MASTER_KEY")),
		Port:                  strings.TrimSpace(os.Getenv("VEYL_PORT")),
		DBPath:                strings.TrimSpace(os.Getenv("VEYL_DB_PATH")),
		AdminKey:              strings.TrimSpace(os.Getenv("VEYL_ADMIN_KEY")),
		TelegramBotToken:      strings.TrimSpace(os.Getenv("TELEGRAM_BOT_TOKEN")),
		TelegramChatID:        strings.TrimSpace(os.Getenv("TELEGRAM_CHAT_ID")),
		TelegramAllowedUserID: strings.TrimSpace(os.Getenv("TELEGRAM_ALLOWED_USER_ID")),
	}

	if cfg.MasterKey == "" {
		return nil, errors.New("VEYL_MASTER_KEY environment variable is required")
	}
	if len(cfg.MasterKey) < 16 {
		return nil, errors.New("VEYL_MASTER_KEY must be at least 16 characters (or a 64-character hex key)")
	}

	if cfg.AdminKey == "" {
		return nil, errors.New("VEYL_ADMIN_KEY environment variable is required")
	}
	if len(cfg.AdminKey) < 16 {
		return nil, errors.New("VEYL_ADMIN_KEY must be at least 16 characters")
	}

	if cfg.Port == "" {
		cfg.Port = "8080"
	} else {
		p, err := strconv.Atoi(cfg.Port)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid VEYL_PORT %q: must be an integer between 1 and 65535", cfg.Port)
		}
	}

	if cfg.DBPath == "" {
		cfg.DBPath = "./veyl.db"
	}

	return cfg, nil
}

// Addr returns the HTTP listen address (e.g. ":8080").
func (c *Config) Addr() string {
	return ":" + c.Port
}
