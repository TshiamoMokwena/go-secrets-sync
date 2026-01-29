// Package config provides configuration management for the secrets server.
package config

import (
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// Config holds all server configuration.
type Config struct {
	Server   ServerConfig   `yaml:"server"`
	Database DatabaseConfig `yaml:"database"`
	Security SecurityConfig `yaml:"security"`
	Logging  LoggingConfig  `yaml:"logging"`
}

// ServerConfig holds HTTP server settings.
type ServerConfig struct {
	Host string    `yaml:"host"`
	Port int       `yaml:"port"`
	TLS  TLSConfig `yaml:"tls"`
}

// TLSConfig holds TLS certificate paths.
type TLSConfig struct {
	Enabled  bool   `yaml:"enabled"`
	CertFile string `yaml:"cert"`
	KeyFile  string `yaml:"key"`
}

// DatabaseConfig holds database connection settings.
type DatabaseConfig struct {
	Path string `yaml:"path"`
}

// SecurityConfig holds security-related settings.
type SecurityConfig struct {
	MasterKeyFile      string        `yaml:"master_key_file"`
	JWTSecret          string        `yaml:"jwt_secret"`
	AccessTokenExpiry  time.Duration `yaml:"access_token_expiry"`
	RefreshTokenExpiry time.Duration `yaml:"refresh_token_expiry"`
	BcryptCost         int           `yaml:"bcrypt_cost"`
}

// LoggingConfig holds logging settings.
type LoggingConfig struct {
	Level  string `yaml:"level"`  // debug, info, warn, error
	Format string `yaml:"format"` // json, text
	Output string `yaml:"output"` // stdout, stderr, or file path
}

// DefaultConfig returns a configuration with sensible defaults.
func DefaultConfig() *Config {
	return &Config{
		Server: ServerConfig{
			Host: "0.0.0.0",
			Port: 8443,
			TLS: TLSConfig{
				Enabled:  true,
				CertFile: "certs/server.crt",
				KeyFile:  "certs/server.key",
			},
		},
		Database: DatabaseConfig{
			Path: "data/secrets.db",
		},
		Security: SecurityConfig{
			MasterKeyFile:      "data/master.key",
			JWTSecret:          "", // Must be set via env or config
			AccessTokenExpiry:  15 * time.Minute,
			RefreshTokenExpiry: 7 * 24 * time.Hour,
			BcryptCost:         12,
		},
		Logging: LoggingConfig{
			Level:  "info",
			Format: "json",
			Output: "stdout",
		},
	}
}

// Load reads configuration from a YAML file and environment variables.
// Environment variables take precedence over file values.
func Load(path string) (*Config, error) {
	cfg := DefaultConfig()

	// Load from file if it exists
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			if !os.IsNotExist(err) {
				return nil, fmt.Errorf("failed to read config file: %w", err)
			}
			// File doesn't exist, use defaults
		} else {
			if err := yaml.Unmarshal(data, cfg); err != nil {
				return nil, fmt.Errorf("failed to parse config file: %w", err)
			}
		}
	}

	// Override with environment variables
	cfg.loadFromEnv()

	// Validate required fields
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	return cfg, nil
}

// loadFromEnv overrides configuration with environment variables.
func (c *Config) loadFromEnv() {
	if v := os.Getenv("SECRETS_HOST"); v != "" {
		c.Server.Host = v
	}
	if v := os.Getenv("SECRETS_PORT"); v != "" {
		var port int
		if _, err := fmt.Sscanf(v, "%d", &port); err == nil {
			c.Server.Port = port
		}
	}
	if v := os.Getenv("SECRETS_TLS_CERT"); v != "" {
		c.Server.TLS.CertFile = v
	}
	if v := os.Getenv("SECRETS_TLS_KEY"); v != "" {
		c.Server.TLS.KeyFile = v
	}
	if v := os.Getenv("SECRETS_TLS_ENABLED"); v != "" {
		c.Server.TLS.Enabled = v == "true" || v == "1"
	}
	if v := os.Getenv("SECRETS_DB_PATH"); v != "" {
		c.Database.Path = v
	}
	if v := os.Getenv("SECRETS_MASTER_KEY_FILE"); v != "" {
		c.Security.MasterKeyFile = v
	}
	if v := os.Getenv("SECRETS_JWT_SECRET"); v != "" {
		c.Security.JWTSecret = v
	}
	if v := os.Getenv("SECRETS_LOG_LEVEL"); v != "" {
		c.Logging.Level = v
	}
	if v := os.Getenv("SECRETS_LOG_FORMAT"); v != "" {
		c.Logging.Format = v
	}
}

// Validate checks that all required configuration is present.
func (c *Config) Validate() error {
	if c.Security.JWTSecret == "" {
		return fmt.Errorf("JWT secret is required: set SECRETS_JWT_SECRET or security.jwt_secret in config")
	}
	if len(c.Security.JWTSecret) < 32 {
		return fmt.Errorf("JWT secret must be at least 32 characters")
	}
	if c.Server.TLS.Enabled {
		if c.Server.TLS.CertFile == "" || c.Server.TLS.KeyFile == "" {
			return fmt.Errorf("TLS certificate and key paths are required when TLS is enabled")
		}
	}
	return nil
}

// Address returns the server address in host:port format.
func (c *Config) Address() string {
	return fmt.Sprintf("%s:%d", c.Server.Host, c.Server.Port)
}
