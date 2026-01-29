package models

import "time"

// Secret represents an encrypted secret value within a project.
type Secret struct {
	ID        string    `json:"id"`
	ProjectID string    `json:"project_id"`
	Key       string    `json:"key"`
	Value     string    `json:"value,omitempty"` // Decrypted value (only sent in API responses)
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// SecretListItem is a summary of a secret without the value.
type SecretListItem struct {
	Key       string    `json:"key"`
	CreatedBy string    `json:"created_by"`
	UpdatedAt time.Time `json:"updated_at"`
}

// SetSecretRequest is the request body for creating/updating a secret.
type SetSecretRequest struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// SecretResponse wraps a secret for API responses.
type SecretResponse struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// SecretsListResponse is the response for listing secrets in a project.
type SecretsListResponse struct {
	Project string           `json:"project"`
	Secrets []SecretListItem `json:"secrets"`
}

// SecretsExportResponse contains all secrets for sync/export.
type SecretsExportResponse struct {
	Project string            `json:"project"`
	Secrets map[string]string `json:"secrets"`
}
