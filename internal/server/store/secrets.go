package store

import (
	"database/sql"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/team/secrets-manager/internal/crypto"
	"github.com/team/secrets-manager/pkg/models"
)

// SetSecret creates or updates a secret.
func (s *Store) SetSecret(projectID, key, value, createdBy string) (*models.Secret, error) {
	// Encrypt the value
	encrypted, err := crypto.EncryptString(value, s.masterKey)
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt secret: %w", err)
	}

	now := time.Now()

	// Try to update first
	result, err := s.db.Exec(
		`UPDATE secrets SET encrypted_value = ?, updated_at = ? 
		 WHERE project_id = ? AND key = ?`,
		encrypted, now, projectID, key,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to update secret: %w", err)
	}

	rows, _ := result.RowsAffected()
	if rows > 0 {
		// Updated existing secret
		return s.GetSecret(projectID, key)
	}

	// Insert new secret
	secret := &models.Secret{
		ID:        uuid.New().String(),
		ProjectID: projectID,
		Key:       key,
		Value:     value, // Store decrypted for return
		CreatedBy: createdBy,
		CreatedAt: now,
		UpdatedAt: now,
	}

	_, err = s.db.Exec(
		`INSERT INTO secrets (id, project_id, key, encrypted_value, created_by, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		secret.ID, secret.ProjectID, secret.Key, encrypted, secret.CreatedBy, secret.CreatedAt, secret.UpdatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create secret: %w", err)
	}

	return secret, nil
}

// GetSecret retrieves a single secret by project and key.
func (s *Store) GetSecret(projectID, key string) (*models.Secret, error) {
	var secret models.Secret
	var encrypted string

	err := s.db.QueryRow(
		`SELECT id, project_id, key, encrypted_value, created_by, created_at, updated_at
		 FROM secrets WHERE project_id = ? AND key = ?`,
		projectID, key,
	).Scan(&secret.ID, &secret.ProjectID, &secret.Key, &encrypted, &secret.CreatedBy, &secret.CreatedAt, &secret.UpdatedAt)

	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get secret: %w", err)
	}

	// Decrypt the value
	decrypted, err := crypto.DecryptString(encrypted, s.masterKey)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt secret: %w", err)
	}
	secret.Value = decrypted

	return &secret, nil
}

// ListSecrets returns all secrets for a project (without values).
func (s *Store) ListSecrets(projectID string) ([]models.SecretListItem, error) {
	rows, err := s.db.Query(
		`SELECT s.key, u.username, s.updated_at
		 FROM secrets s
		 JOIN users u ON s.created_by = u.id
		 WHERE s.project_id = ?
		 ORDER BY s.key`,
		projectID,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to list secrets: %w", err)
	}
	defer rows.Close()

	var secrets []models.SecretListItem
	for rows.Next() {
		var item models.SecretListItem
		if err := rows.Scan(&item.Key, &item.CreatedBy, &item.UpdatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan secret: %w", err)
		}
		secrets = append(secrets, item)
	}

	return secrets, rows.Err()
}

// GetAllSecrets returns all secrets for a project with decrypted values.
func (s *Store) GetAllSecrets(projectID string) (map[string]string, error) {
	rows, err := s.db.Query(
		`SELECT key, encrypted_value FROM secrets WHERE project_id = ?`,
		projectID,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to get secrets: %w", err)
	}
	defer rows.Close()

	secrets := make(map[string]string)
	for rows.Next() {
		var key, encrypted string
		if err := rows.Scan(&key, &encrypted); err != nil {
			return nil, fmt.Errorf("failed to scan secret: %w", err)
		}

		decrypted, err := crypto.DecryptString(encrypted, s.masterKey)
		if err != nil {
			return nil, fmt.Errorf("failed to decrypt secret %s: %w", key, err)
		}
		secrets[key] = decrypted
	}

	return secrets, rows.Err()
}

// DeleteSecret removes a secret.
func (s *Store) DeleteSecret(projectID, key string) error {
	result, err := s.db.Exec(
		`DELETE FROM secrets WHERE project_id = ? AND key = ?`,
		projectID, key,
	)
	if err != nil {
		return fmt.Errorf("failed to delete secret: %w", err)
	}

	rows, _ := result.RowsAffected()
	if rows == 0 {
		return fmt.Errorf("secret not found")
	}

	return nil
}

// ReEncryptSecrets re-encrypts all secrets with a new key.
// This is used during master key rotation.
func (s *Store) ReEncryptSecrets(newKey []byte) error {
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("failed to start transaction: %w", err)
	}
	defer tx.Rollback()

	rows, err := tx.Query(`SELECT id, encrypted_value FROM secrets`)
	if err != nil {
		return fmt.Errorf("failed to query secrets: %w", err)
	}

	type secretUpdate struct {
		id           string
		newEncrypted string
	}

	var updates []secretUpdate
	for rows.Next() {
		var id, encrypted string
		if err := rows.Scan(&id, &encrypted); err != nil {
			rows.Close()
			return fmt.Errorf("failed to scan secret: %w", err)
		}

		// Decrypt with old key
		decrypted, err := crypto.DecryptString(encrypted, s.masterKey)
		if err != nil {
			rows.Close()
			return fmt.Errorf("failed to decrypt secret %s: %w", id, err)
		}

		// Re-encrypt with new key
		newEncrypted, err := crypto.EncryptString(decrypted, newKey)
		if err != nil {
			rows.Close()
			return fmt.Errorf("failed to re-encrypt secret %s: %w", id, err)
		}

		updates = append(updates, secretUpdate{id: id, newEncrypted: newEncrypted})
	}
	rows.Close()

	// Apply updates
	for _, update := range updates {
		if _, err := tx.Exec(
			`UPDATE secrets SET encrypted_value = ?, updated_at = ? WHERE id = ?`,
			update.newEncrypted, time.Now(), update.id,
		); err != nil {
			return fmt.Errorf("failed to update secret %s: %w", update.id, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit transaction: %w", err)
	}

	return nil
}
