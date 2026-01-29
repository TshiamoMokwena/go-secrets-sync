// Package keyring provides secure credential storage using the OS keyring.
package keyring

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/zalando/go-keyring"
)

const (
	serviceName = "secrets-manager"
	accountName = "auth-tokens"
)

// Credentials holds the stored authentication tokens.
type Credentials struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ServerURL    string `json:"server_url"`
}

// Store saves credentials to the OS keyring.
func Store(creds *Credentials) error {
	data, err := json.Marshal(creds)
	if err != nil {
		return fmt.Errorf("failed to marshal credentials: %w", err)
	}

	// Try OS keyring first
	if err := keyring.Set(serviceName, accountName, string(data)); err != nil {
		// Fall back to file-based storage if keyring not available
		return storeFallback(data)
	}

	return nil
}

// Load retrieves credentials from the OS keyring.
func Load() (*Credentials, error) {
	// Try OS keyring first
	data, err := keyring.Get(serviceName, accountName)
	if err != nil {
		// Try fallback storage
		return loadFallback()
	}

	var creds Credentials
	if err := json.Unmarshal([]byte(data), &creds); err != nil {
		return nil, fmt.Errorf("failed to unmarshal credentials: %w", err)
	}

	return &creds, nil
}

// Clear removes stored credentials.
func Clear() error {
	// Try OS keyring first
	if err := keyring.Delete(serviceName, accountName); err != nil {
		// Try clearing fallback storage
		return clearFallback()
	}

	// Also try to clear fallback if it exists
	_ = clearFallback()

	return nil
}

// Fallback file-based storage for systems without keyring support

func getFallbackPath() string {
	configDir, _ := os.UserConfigDir()
	return filepath.Join(configDir, "secrets-manager", ".credentials")
}

func storeFallback(data []byte) error {
	path := getFallbackPath()

	// Ensure directory exists
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("failed to create credentials directory: %w", err)
	}

	// Write with restricted permissions
	if err := os.WriteFile(path, data, 0600); err != nil {
		return fmt.Errorf("failed to write credentials: %w", err)
	}

	return nil
}

func loadFallback() (*Credentials, error) {
	path := getFallbackPath()

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, errors.New("not logged in - run 'secrets login' first")
		}
		return nil, fmt.Errorf("failed to read credentials: %w", err)
	}

	var creds Credentials
	if err := json.Unmarshal(data, &creds); err != nil {
		return nil, fmt.Errorf("failed to unmarshal credentials: %w", err)
	}

	return &creds, nil
}

func clearFallback() error {
	path := getFallbackPath()
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove credentials: %w", err)
	}
	return nil
}

// Update modifies the access token while keeping other credentials.
func Update(accessToken string) error {
	creds, err := Load()
	if err != nil {
		return err
	}

	creds.AccessToken = accessToken
	return Store(creds)
}
