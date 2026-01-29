package models

import "time"

// APIKey represents a long-lived API key for CI/CD integration.
type APIKey struct {
	ID        string     `json:"id"`
	UserID    string     `json:"user_id"`
	Name      string     `json:"name"`
	KeyHash   string     `json:"-"` // Never exposed
	KeyPrefix string     `json:"key_prefix"` // First 8 chars for identification
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

// CreateAPIKeyRequest is the request for generating a new API key.
type CreateAPIKeyRequest struct {
	Name      string `json:"name"`
	ExpiresIn int    `json:"expires_in,omitempty"` // Days until expiration (0 = never)
}

// CreateAPIKeyResponse includes the full key (only shown once).
type CreateAPIKeyResponse struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Key       string     `json:"key"` // Full key, shown only on creation
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// ErrorResponse is a standard error response format.
type ErrorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
	Code    int    `json:"code,omitempty"`
}

// SuccessResponse is a standard success response.
type SuccessResponse struct {
	Message string `json:"message"`
}
