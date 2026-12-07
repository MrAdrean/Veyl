package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/veyl/veyl/internal/api"
	"github.com/veyl/veyl/internal/config"
	"github.com/veyl/veyl/internal/crypto"
	"github.com/veyl/veyl/internal/db"
	"github.com/veyl/veyl/internal/proxy"
	"github.com/veyl/veyl/web"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("veyl configuration error: %v", err)
	}

	store, err := db.Open(cfg.DBPath)
	if err != nil {
		log.Fatalf("veyl database initialization failed: %v", err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			log.Printf("error closing database: %v", err)
		}
	}()

	initCtx, initCancel := context.WithTimeout(context.Background(), 5*time.Second)
	salt, err := store.GetOrCreateKDFSalt(initCtx, crypto.GenerateSalt)
	initCancel()
	if err != nil {
		log.Fatalf("veyl vault salt initialization failed: %v", err)
	}

	vault, err := crypto.NewVaultWithSalt(cfg.MasterKey, salt)
	if err != nil {
		log.Fatalf("veyl crypto vault initialization failed: %v", err)
	}

	appCtx, appCancel := context.WithCancel(context.Background())
	defer appCancel()

	var approver proxy.Approver
	telegramEnabled := false
	if cfg.TelegramBotToken != "" && cfg.TelegramChatID != "" {
		var tgOpts []proxy.TelegramOption
		if cfg.TelegramAllowedUserID != "" {
			tgOpts = append(tgOpts, proxy.WithAllowedUserID(cfg.TelegramAllowedUserID))
		}
		tg, err := proxy.NewTelegramApprover(cfg.TelegramBotToken, cfg.TelegramChatID, tgOpts...)
		if err != nil {
			log.Fatalf("veyl telegram approver initialization failed: %v", err)
		}
		tg.Start(appCtx)
		approver = tg
		telegramEnabled = true
		log.Printf("Telegram Human-in-the-Loop approval enabled (chat_id=%s)", cfg.TelegramChatID)
	} else {
		log.Printf("Telegram Human-in-the-Loop approval disabled (set TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID to enable)")
	}

	evaluator := proxy.NewEvaluator()
	dlpScanner := proxy.NewDLPScanner(store)
	proxyHandler := proxy.NewHandler(store, vault, evaluator, approver)
	proxyHandler.SetDLPScanner(dlpScanner)
	adminHandler := api.NewAdminHandler(store, vault, evaluator, cfg.AdminKey)
	adminHandler.SetDLPScanner(dlpScanner)

	mux := http.NewServeMux()
	mux.Handle("/proxy/", proxyHandler)
	mux.Handle("/api/", adminHandler)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":           "ok",
			"service":          "veyl",
			"telegram_enabled": telegramEnabled,
		})
	})
	mux.Handle("/", web.Handler())

	srv := &http.Server{
		Addr:              cfg.Addr(),
		Handler:           zeroLeakAccessLog(mux),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		log.Printf("Veyl listening on %s (db=%s)", cfg.Addr(), cfg.DBPath)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("HTTP server error: %v", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sig := <-sigCh
	log.Printf("received signal %s, shutting down gracefully...", sig)
	appCancel()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Fatalf("graceful shutdown failed: %v", err)
	}
	log.Println("Veyl stopped cleanly.")
}

// zeroLeakAccessLog logs minimal request telemetry (method, path without query, status, duration)
// and strictly omits headers, tokens, query parameters, and request bodies.
func zeroLeakAccessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &logStatusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)
		log.Printf("%s %s -> %d (%dms)", r.Method, r.URL.Path, sw.status, time.Since(start).Milliseconds())
	})
}

type logStatusWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (l *logStatusWriter) WriteHeader(code int) {
	if !l.wrote {
		l.status = code
		l.wrote = true
	}
	l.ResponseWriter.WriteHeader(code)
}

func (l *logStatusWriter) Write(b []byte) (int, error) {
	if !l.wrote {
		l.wrote = true
	}
	return l.ResponseWriter.Write(b)
}

func (l *logStatusWriter) Flush() {
	if f, ok := l.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
