// Package api provides the HTTP client for the secrets server.
package api

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/team/secrets-manager/internal/client/keyring"
	"github.com/team/secrets-manager/pkg/models"
)

// Client provides methods for interacting with the secrets server.
type Client struct {
	baseURL    string
	httpClient *http.Client
	creds      *keyring.Credentials
}

// NewClient creates a new API client.
func NewClient(baseURL string, insecureSkipTLS bool) *Client {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: insecureSkipTLS,
		},
	}

	return &Client{
		baseURL: baseURL,
		httpClient: &http.Client{
			Timeout:   30 * time.Second,
			Transport: transport,
		},
	}
}

// WithCredentials loads stored credentials and configures the client.
func (c *Client) WithCredentials() error {
	creds, err := keyring.Load()
	if err != nil {
		return err
	}
	c.creds = creds

	// Update base URL if credentials specify a different server
	if creds.ServerURL != "" {
		c.baseURL = creds.ServerURL
	}

	return nil
}

// Helper methods

func (c *Client) doRequest(method, path string, body interface{}, result interface{}) error {
	var bodyReader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("failed to marshal request: %w", err)
		}
		bodyReader = bytes.NewReader(data)
	}

	req, err := http.NewRequest(method, c.baseURL+path, bodyReader)
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")

	// Add authorization header if we have credentials
	if c.creds != nil && c.creds.AccessToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.creds.AccessToken)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("failed to read response: %w", err)
	}

	// Handle token expiration
	if resp.StatusCode == http.StatusUnauthorized {
		// Try to refresh the token
		if c.creds != nil && c.creds.RefreshToken != "" {
			if err := c.refreshToken(); err == nil {
				// Retry the request with new token
				return c.doRequest(method, path, body, result)
			}
		}
		return fmt.Errorf("authentication failed - please login again")
	}

	// Handle errors
	if resp.StatusCode >= 400 {
		var errResp models.ErrorResponse
		if json.Unmarshal(respBody, &errResp) == nil && errResp.Message != "" {
			return fmt.Errorf("%s", errResp.Message)
		}
		return fmt.Errorf("request failed with status %d", resp.StatusCode)
	}

	// Parse result if provided
	if result != nil {
		if err := json.Unmarshal(respBody, result); err != nil {
			return fmt.Errorf("failed to parse response: %w", err)
		}
	}

	return nil
}

func (c *Client) refreshToken() error {
	if c.creds == nil || c.creds.RefreshToken == "" {
		return fmt.Errorf("no refresh token available")
	}

	req := models.RefreshTokenRequest{
		RefreshToken: c.creds.RefreshToken,
	}

	var resp models.TokenResponse
	if err := c.doRequestNoAuth("POST", "/api/auth/refresh", req, &resp); err != nil {
		return err
	}

	// Update stored credentials
	c.creds.AccessToken = resp.AccessToken
	c.creds.RefreshToken = resp.RefreshToken

	if err := keyring.Store(c.creds); err != nil {
		return fmt.Errorf("failed to store refreshed credentials: %w", err)
	}

	return nil
}

// doRequestNoAuth performs a request without automatic token refresh
func (c *Client) doRequestNoAuth(method, path string, body interface{}, result interface{}) error {
	var bodyReader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("failed to marshal request: %w", err)
		}
		bodyReader = bytes.NewReader(data)
	}

	req, err := http.NewRequest(method, c.baseURL+path, bodyReader)
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("failed to read response: %w", err)
	}

	if resp.StatusCode >= 400 {
		var errResp models.ErrorResponse
		if json.Unmarshal(respBody, &errResp) == nil && errResp.Message != "" {
			return fmt.Errorf("%s", errResp.Message)
		}
		return fmt.Errorf("request failed with status %d", resp.StatusCode)
	}

	if result != nil {
		if err := json.Unmarshal(respBody, result); err != nil {
			return fmt.Errorf("failed to parse response: %w", err)
		}
	}

	return nil
}

// ============================================================
// Authentication
// ============================================================

// Login authenticates with the server and stores credentials.
func (c *Client) Login(username, password string) error {
	req := models.LoginRequest{
		Username: username,
		Password: password,
	}

	var resp models.TokenResponse
	if err := c.doRequestNoAuth("POST", "/api/auth/login", req, &resp); err != nil {
		return err
	}

	// Store credentials
	creds := &keyring.Credentials{
		AccessToken:  resp.AccessToken,
		RefreshToken: resp.RefreshToken,
		ServerURL:    c.baseURL,
	}

	if err := keyring.Store(creds); err != nil {
		return fmt.Errorf("failed to store credentials: %w", err)
	}

	c.creds = creds
	return nil
}

// Logout invalidates the current session.
func (c *Client) Logout() error {
	if c.creds != nil && c.creds.RefreshToken != "" {
		req := models.RefreshTokenRequest{
			RefreshToken: c.creds.RefreshToken,
		}
		// Best effort - don't fail if server is unreachable
		_ = c.doRequest("POST", "/api/auth/logout", req, nil)
	}

	return keyring.Clear()
}

// ============================================================
// Projects
// ============================================================

// ListProjects returns all accessible projects.
func (c *Client) ListProjects() ([]models.ProjectWithAccess, error) {
	var resp struct {
		Projects []models.ProjectWithAccess `json:"projects"`
	}

	if err := c.doRequest("GET", "/api/projects", nil, &resp); err != nil {
		return nil, err
	}

	return resp.Projects, nil
}

// ============================================================
// Secrets
// ============================================================

// ListSecrets returns all secret keys for a project.
func (c *Client) ListSecrets(project string) (*models.SecretsListResponse, error) {
	var resp models.SecretsListResponse
	if err := c.doRequest("GET", "/api/projects/"+project+"/secrets", nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// GetSecret retrieves a single secret value.
func (c *Client) GetSecret(project, key string) (*models.SecretResponse, error) {
	var resp models.SecretResponse
	if err := c.doRequest("GET", "/api/projects/"+project+"/secrets/"+key, nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// GetAllSecrets retrieves all secrets for a project.
func (c *Client) GetAllSecrets(project string) (*models.SecretsExportResponse, error) {
	var resp models.SecretsExportResponse
	if err := c.doRequest("GET", "/api/projects/"+project+"/secrets/all", nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// SetSecret creates or updates a secret.
func (c *Client) SetSecret(project, key, value string) error {
	req := models.SetSecretRequest{
		Key:   key,
		Value: value,
	}

	return c.doRequest("POST", "/api/projects/"+project+"/secrets", req, nil)
}

// DeleteSecret removes a secret.
func (c *Client) DeleteSecret(project, key string) error {
	return c.doRequest("DELETE", "/api/projects/"+project+"/secrets/"+key, nil, nil)
}

// ============================================================
// Health
// ============================================================

// Health checks if the server is reachable.
func (c *Client) Health() error {
	var resp map[string]string
	return c.doRequestNoAuth("GET", "/health", nil, &resp)
}
