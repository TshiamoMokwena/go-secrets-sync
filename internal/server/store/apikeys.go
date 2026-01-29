package store

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/team/secrets-manager/pkg/models"
)

// CreateAPIKey generates a new API key for a user.
func (s *Store) CreateAPIKey(userID, name string, expiresInDays int) (*models.CreateAPIKeyResponse, error) {
	// Generate a random 32-byte key
	keyBytes := make([]byte, 32)
	if _, err := rand.Read(keyBytes); err != nil {
		return nil, fmt.Errorf("failed to generate API key: %w", err)
	}

	// Format as hex with a prefix
	key := "sm_" + hex.EncodeToString(keyBytes)

	// Hash the key for storage
	hash := sha256.Sum256([]byte(key))
	keyHash := hex.EncodeToString(hash[:])

	// Extract prefix for identification
	keyPrefix := key[:11] // "sm_" + 8 chars

	id := uuid.New().String()
	now := time.Now()

	var expiresAt *time.Time
	if expiresInDays > 0 {
		exp := now.Add(time.Duration(expiresInDays) * 24 * time.Hour)
		expiresAt = &exp
	}

	_, err := s.db.Exec(
		`INSERT INTO api_keys (id, user_id, name, key_hash, key_prefix, expires_at, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		id, userID, name, keyHash, keyPrefix, expiresAt, now,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to store API key: %w", err)
	}

	return &models.CreateAPIKeyResponse{
		ID:        id,
		Name:      name,
		Key:       key, // Full key, shown only once
		ExpiresAt: expiresAt,
	}, nil
}

// ValidateAPIKey checks if an API key is valid and returns the user ID.
func (s *Store) ValidateAPIKey(key string) (string, error) {
	// Hash the provided key
	hash := sha256.Sum256([]byte(key))
	keyHash := hex.EncodeToString(hash[:])

	var userID string
	var expiresAt *time.Time

	err := s.db.QueryRow(
		`SELECT user_id, expires_at FROM api_keys WHERE key_hash = ?`,
		keyHash,
	).Scan(&userID, &expiresAt)

	if err == sql.ErrNoRows {
		return "", fmt.Errorf("invalid API key")
	}
	if err != nil {
		return "", fmt.Errorf("failed to validate API key: %w", err)
	}

	// Check expiration
	if expiresAt != nil && time.Now().After(*expiresAt) {
		return "", fmt.Errorf("API key has expired")
	}

	return userID, nil
}

// ListAPIKeys returns all API keys for a user.
func (s *Store) ListAPIKeys(userID string) ([]models.APIKey, error) {
	rows, err := s.db.Query(
		`SELECT id, user_id, name, key_prefix, expires_at, created_at
		 FROM api_keys
		 WHERE user_id = ?
		 ORDER BY created_at DESC`,
		userID,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to list API keys: %w", err)
	}
	defer rows.Close()

	var keys []models.APIKey
	for rows.Next() {
		var key models.APIKey
		if err := rows.Scan(&key.ID, &key.UserID, &key.Name, &key.KeyPrefix, &key.ExpiresAt, &key.CreatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan API key: %w", err)
		}
		keys = append(keys, key)
	}

	return keys, rows.Err()
}

// DeleteAPIKey removes an API key.
func (s *Store) DeleteAPIKey(id, userID string) error {
	result, err := s.db.Exec(
		`DELETE FROM api_keys WHERE id = ? AND user_id = ?`,
		id, userID,
	)
	if err != nil {
		return fmt.Errorf("failed to delete API key: %w", err)
	}

	rows, _ := result.RowsAffected()
	if rows == 0 {
		return fmt.Errorf("API key not found")
	}

	return nil
}

// DeleteUserAPIKeys removes all API keys for a user.
func (s *Store) DeleteUserAPIKeys(userID string) error {
	_, err := s.db.Exec(`DELETE FROM api_keys WHERE user_id = ?`, userID)
	if err != nil {
		return fmt.Errorf("failed to delete API keys: %w", err)
	}
	return nil
}

// CleanExpiredAPIKeys removes expired API keys.
func (s *Store) CleanExpiredAPIKeys() (int64, error) {
	result, err := s.db.Exec(
		`DELETE FROM api_keys WHERE expires_at IS NOT NULL AND expires_at < ?`,
		time.Now(),
	)
	if err != nil {
		return 0, fmt.Errorf("failed to clean expired API keys: %w", err)
	}

	return result.RowsAffected()
}
