package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"aegis-vault/internal/config"
	"aegis-vault/internal/server"
)

func main() {
	cfg := config.Load()

	// Directory permission preflight check
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		log.Fatalf("cannot create data dir %s: %v", cfg.DataDir, err)
	}
	probe := filepath.Join(cfg.DataDir, ".permission_test")
	if err := os.WriteFile(probe, []byte("ok"), 0o600); err != nil {
		log.Fatalf("data dir %s is not writable: %v", cfg.DataDir, err)
	}
	_ = os.Remove(probe)

	srv := server.New(cfg)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	srv.StartMonitor(ctx)

	addr := fmt.Sprintf("%s:%d", cfg.BindAddr, cfg.Port)
	httpServer := &http.Server{
		Addr:              addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			// Go 1.24 enables X25519MLKEM768 hybrid PQ key exchange by default in TLS 1.3
			CurvePreferences: []tls.CurveID{
				tls.X25519MLKEM768,
				tls.X25519,
			},
		},
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()

	if cfg.TLSCertFile != "" && cfg.TLSKeyFile != "" {
		log.Printf("aegis-vault listening on https://%s (TLS 1.3 + X25519MLKEM768)", addr)
		if err := httpServer.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile); err != nil && err != http.ErrServerClosed {
			log.Fatalf("https server error: %v", err)
		}
	} else {
		log.Printf("aegis-vault listening on http://%s (PQ at-rest: X25519+ML-KEM-1024)", addr)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http server error: %v", err)
		}
	}
}