// Secrets Manager Server
//
// A secure secrets management server that provides a REST API for storing,
// retrieving, and managing encrypted secrets for development teams.
//
// Features:
// - AES-256-GCM encryption for secrets at rest
// - JWT authentication with refresh tokens
// - API key support for CI/CD integration
// - Project-based access control
// - Comprehensive audit logging
//
// Usage:
//
//	secrets-server [flags]
//
// Flags:
//
//	-config string    Path to configuration file (default "config.yaml")
//	-init-key         Generate a new master encryption key and exit
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/rs/zerolog"
	"github.com/team/secrets-manager/internal/crypto"
	"github.com/team/secrets-manager/internal/server/api"
	"github.com/team/secrets-manager/internal/server/auth"
	"github.com/team/secrets-manager/internal/server/config"
	"github.com/team/secrets-manager/internal/server/store"
)

func main() {
	// Parse command line flags
	configPath := flag.String("config", "config.yaml", "Path to configuration file")
	initKey := flag.Bool("init-key", false, "Generate a new master encryption key and exit")
	flag.Parse()

	// Set up logging
	logger := zerolog.New(os.Stdout).With().Timestamp().Logger()

	// Handle key generation
	if *initKey {
		if err := generateMasterKey(logger); err != nil {
			logger.Fatal().Err(err).Msg("failed to generate master key")
		}
		return
	}

	// Load configuration
	cfg, err := config.Load(*configPath)
	if err != nil {
		logger.Fatal().Err(err).Msg("failed to load configuration")
	}

	// Configure log level
	switch cfg.Logging.Level {
	case "debug":
		zerolog.SetGlobalLevel(zerolog.DebugLevel)
	case "info":
		zerolog.SetGlobalLevel(zerolog.InfoLevel)
	case "warn":
		zerolog.SetGlobalLevel(zerolog.WarnLevel)
	case "error":
		zerolog.SetGlobalLevel(zerolog.ErrorLevel)
	}

	// Load master encryption key
	masterKey, err := crypto.LoadKeyFromFile(cfg.Security.MasterKeyFile)
	if err != nil {
		logger.Fatal().Err(err).Str("path", cfg.Security.MasterKeyFile).
			Msg("failed to load master key - run with -init-key to generate one")
	}

	// Initialize database
	store, err := store.New(cfg.Database.Path, masterKey)
	if err != nil {
		logger.Fatal().Err(err).Msg("failed to initialize database")
	}
	defer store.Close()

	logger.Info().Str("database", cfg.Database.Path).Msg("database initialized")

	// Check if we need to prompt for initial admin user
	userCount, _ := store.UserCount()
	if userCount == 0 {
		logger.Warn().Msg("no users found - first registered user will become admin")
	}

	// Initialize JWT manager
	jwtManager := auth.NewJWTManager(
		cfg.Security.JWTSecret,
		cfg.Security.AccessTokenExpiry,
		cfg.Security.RefreshTokenExpiry,
	)

	// Set up HTTP router
	router := api.NewRouter(store, jwtManager, logger)

	// Configure server
	server := &http.Server{
		Addr:         cfg.Address(),
		Handler:      router,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	// TLS configuration
	if cfg.Server.TLS.Enabled {
		server.TLSConfig = &tls.Config{
			MinVersion:               tls.VersionTLS12,
			PreferServerCipherSuites: true,
			CipherSuites: []uint16{
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			},
		}
	}

	// Start server in goroutine
	go func() {
		protocol := "http"
		if cfg.Server.TLS.Enabled {
			protocol = "https"
			logger.Info().
				Str("address", cfg.Address()).
				Str("protocol", protocol).
				Msg("starting server with TLS")
			if err := server.ListenAndServeTLS(cfg.Server.TLS.CertFile, cfg.Server.TLS.KeyFile); err != nil && err != http.ErrServerClosed {
				logger.Fatal().Err(err).Msg("server failed")
			}
		} else {
			logger.Warn().Msg("TLS is disabled - this is not recommended for production")
			logger.Info().
				Str("address", cfg.Address()).
				Str("protocol", protocol).
				Msg("starting server without TLS")
			if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				logger.Fatal().Err(err).Msg("server failed")
			}
		}
	}()

	// Wait for interrupt signal
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	logger.Info().Msg("shutting down server...")

	// Graceful shutdown with timeout
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := server.Shutdown(ctx); err != nil {
		logger.Fatal().Err(err).Msg("server forced to shutdown")
	}

	logger.Info().Msg("server stopped")
}

// generateMasterKey creates a new master encryption key and saves it.
func generateMasterKey(logger zerolog.Logger) error {
	keyPath := "data/master.key"

	// Check if key already exists
	if _, err := os.Stat(keyPath); err == nil {
		return fmt.Errorf("key file already exists at %s - remove it first if you want to regenerate", keyPath)
	}

	// Create the data directory if needed
	if err := os.MkdirAll("data", 0700); err != nil {
		return fmt.Errorf("failed to create data directory: %w", err)
	}

	// Generate and save the key
	key, err := crypto.GenerateAndSaveKey(keyPath)
	if err != nil {
		return err
	}

	logger.Info().
		Str("path", keyPath).
		Int("key_size", len(key)*8).
		Msg("master encryption key generated")

	fmt.Printf("\n✓ Master key generated and saved to: %s\n", keyPath)
	fmt.Println("\n⚠️  IMPORTANT: Back up this key securely! If lost, all secrets will be unrecoverable.")
	fmt.Println("   Store a copy in a secure location (password manager, secure backup, etc.)")

	return nil
}
