// Package config provides configuration management for the CLI client.
package config

import (
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// Config holds CLI client configuration.
type Config struct {
	Server  ServerConfig  `yaml:"server"`
	Default DefaultConfig `yaml:"defaults"`
}

// ServerConfig holds server connection settings.
type ServerConfig struct {
	URL             string `yaml:"url"`
	InsecureSkipTLS bool   `yaml:"insecure_skip_verify"`
}

// DefaultConfig holds default values.
type DefaultConfig struct {
	Project string `yaml:"project"`
}

// DefaultConfig returns a configuration with sensible defaults.
func Default() *Config {
	return &Config{
		Server: ServerConfig{
			URL: "https://localhost:8443",
		},
	}
}

// Load reads configuration from the default config file.
func Load() (*Config, error) {
	configPath := getConfigPath()

	cfg := Default()

	data, err := os.ReadFile(configPath)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil // Use defaults if no config file
		}
		return nil, fmt.Errorf("failed to read config: %w", err)
	}

	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config: %w", err)
	}

	return cfg, nil
}

// Save writes configuration to the default config file.
func (c *Config) Save() error {
	configPath := getConfigPath()

	// Ensure directory exists
	dir := filepath.Dir(configPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("failed to create config directory: %w", err)
	}

	data, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}

	if err := os.WriteFile(configPath, data, 0600); err != nil {
		return fmt.Errorf("failed to write config: %w", err)
	}

	return nil
}

// getConfigPath returns the path to the config file.
func getConfigPath() string {
	// Check for explicit path in environment
	if path := os.Getenv("SECRETS_CONFIG"); path != "" {
		return path
	}

	// Use standard config location
	configDir, err := os.UserConfigDir()
	if err != nil {
		configDir = "."
	}

	return filepath.Join(configDir, "secrets-manager", "config.yaml")
}

// GetConfigDir returns the directory containing the config file.
func GetConfigDir() string {
	return filepath.Dir(getConfigPath())
}
