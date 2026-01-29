package store

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// RefreshToken represents a stored refresh token.
type RefreshToken struct {
	ID        string
	UserID    string
	TokenHash string
	ExpiresAt time.Time
	CreatedAt time.Time
}

// CreateRefreshToken generates and stores a new refresh token.
func (s *Store) CreateRefreshToken(userID string, expiry time.Duration) (string, error) {
	// Generate a random 32-byte token
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return "", fmt.Errorf("failed to generate refresh token: %w", err)
	}

	token := hex.EncodeToString(tokenBytes)

	// Hash the token for storage
	hash := sha256.Sum256([]byte(token))
	tokenHash := hex.EncodeToString(hash[:])

	id := uuid.New().String()
	now := time.Now()
	expiresAt := now.Add(expiry)

	_, err := s.db.Exec(
		`INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at, created_at)
		 VALUES (?, ?, ?, ?, ?)`,
		id, userID, tokenHash, expiresAt, now,
	)
	if err != nil {
		return "", fmt.Errorf("failed to store refresh token: %w", err)
	}

	return token, nil
}

// ValidateRefreshToken checks if a refresh token is valid and returns the user ID.
func (s *Store) ValidateRefreshToken(token string) (string, error) {
	// Hash the provided token
	hash := sha256.Sum256([]byte(token))
	tokenHash := hex.EncodeToString(hash[:])

	var userID string
	var expiresAt time.Time

	err := s.db.QueryRow(
		`SELECT user_id, expires_at FROM refresh_tokens WHERE token_hash = ?`,
		tokenHash,
	).Scan(&userID, &expiresAt)

	if err == sql.ErrNoRows {
		return "", fmt.Errorf("invalid refresh token")
	}
	if err != nil {
		return "", fmt.Errorf("failed to validate refresh token: %w", err)
	}

	// Check expiration
	if time.Now().After(expiresAt) {
		return "", fmt.Errorf("refresh token has expired")
	}

	return userID, nil
}

// DeleteRefreshToken invalidates a specific refresh token (for logout).
func (s *Store) DeleteRefreshToken(token string) error {
	hash := sha256.Sum256([]byte(token))
	tokenHash := hex.EncodeToString(hash[:])

	_, err := s.db.Exec(`DELETE FROM refresh_tokens WHERE token_hash = ?`, tokenHash)
	if err != nil {
		return fmt.Errorf("failed to delete refresh token: %w", err)
	}

	return nil
}

// DeleteUserRefreshTokens invalidates all refresh tokens for a user.
func (s *Store) DeleteUserRefreshTokens(userID string) error {
	_, err := s.db.Exec(`DELETE FROM refresh_tokens WHERE user_id = ?`, userID)
	if err != nil {
		return fmt.Errorf("failed to delete refresh tokens: %w", err)
	}
	return nil
}

// CleanExpiredRefreshTokens removes expired refresh tokens.
func (s *Store) CleanExpiredRefreshTokens() (int64, error) {
	result, err := s.db.Exec(
		`DELETE FROM refresh_tokens WHERE expires_at < ?`,
		time.Now(),
	)
	if err != nil {
		return 0, fmt.Errorf("failed to clean expired refresh tokens: %w", err)
	}

	return result.RowsAffected()
}

// RotateRefreshToken invalidates an old token and creates a new one.
// This provides additional security by ensuring tokens are single-use.
func (s *Store) RotateRefreshToken(oldToken string, expiry time.Duration) (string, error) {
	// Validate the old token first
	userID, err := s.ValidateRefreshToken(oldToken)
	if err != nil {
		return "", err
	}

	// Delete the old token
	if err := s.DeleteRefreshToken(oldToken); err != nil {
		return "", err
	}

	// Create a new token
	return s.CreateRefreshToken(userID, expiry)
}
