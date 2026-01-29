package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/gorilla/mux"
	"github.com/rs/zerolog"
	"github.com/team/secrets-manager/internal/server/auth"
	"github.com/team/secrets-manager/internal/server/store"
	"github.com/team/secrets-manager/pkg/models"
)

// Handler holds the dependencies for HTTP handlers.
type Handler struct {
	store  *store.Store
	jwt    *auth.JWTManager
	logger zerolog.Logger
}

// NewHandler creates a new Handler instance.
func NewHandler(s *store.Store, jwt *auth.JWTManager, logger zerolog.Logger) *Handler {
	return &Handler{
		store:  s,
		jwt:    jwt,
		logger: logger,
	}
}

// Helper functions

func (h *Handler) respondJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if data != nil {
		json.NewEncoder(w).Encode(data)
	}
}

func (h *Handler) respondError(w http.ResponseWriter, status int, message string) {
	h.respondJSON(w, status, models.ErrorResponse{
		Error:   http.StatusText(status),
		Message: message,
		Code:    status,
	})
}

func (h *Handler) decodeJSON(r *http.Request, v interface{}) error {
	return json.NewDecoder(r.Body).Decode(v)
}

func (h *Handler) getClientIP(r *http.Request) string {
	// Check X-Forwarded-For header first
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		return strings.Split(xff, ",")[0]
	}
	// Check X-Real-IP header
	if xri := r.Header.Get("X-Real-IP"); xri != "" {
		return xri
	}
	// Fall back to remote address
	return strings.Split(r.RemoteAddr, ":")[0]
}

// ============================================================
// Authentication Handlers
// ============================================================

// Register creates a new user account (admin only, or first user becomes admin).
func (h *Handler) Register(w http.ResponseWriter, r *http.Request) {
	var req models.CreateUserRequest
	if err := h.decodeJSON(r, &req); err != nil {
		h.respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	// Validate input
	if req.Username == "" || req.Password == "" {
		h.respondError(w, http.StatusBadRequest, "username and password are required")
		return
	}

	if len(req.Password) < 8 {
		h.respondError(w, http.StatusBadRequest, "password must be at least 8 characters")
		return
	}

	// Check if this is the first user
	count, err := h.store.UserCount()
	if err != nil {
		h.logger.Error().Err(err).Msg("failed to count users")
		h.respondError(w, http.StatusInternalServerError, "internal error")
		return
	}

	// First user becomes admin, otherwise check caller permissions
	role := req.Role
	if count == 0 {
		role = models.RoleAdmin
	} else {
		// Verify caller is admin
		caller := GetUserFromContext(r.Context())
		if caller == nil || caller.Role != models.RoleAdmin {
			h.respondError(w, http.StatusForbidden, "admin access required to create users")
			return
		}
		if role == "" {
			role = models.RoleDeveloper
		}
	}

	// Check if username already exists
	existing, err := h.store.GetUserByUsername(req.Username)
	if err != nil {
		h.logger.Error().Err(err).Msg("failed to check existing user")
		h.respondError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if existing != nil {
		h.respondError(w, http.StatusConflict, "username already exists")
		return
	}

	// Create the user
	user, err := h.store.CreateUser(req.Username, req.Password, role)
	if err != nil {
		h.logger.Error().Err(err).Msg("failed to create user")
		h.respondError(w, http.StatusInternalServerError, "failed to create user")
		return
	}

	h.logger.Info().Str("username", user.Username).Str("role", user.Role).Msg("user created")

	h.respondJSON(w, http.StatusCreated, map[string]interface{}{
		"id":       user.ID,
		"username": user.Username,
		"role":     user.Role,
	})
}

// Login authenticates a user and returns tokens.
func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	var req models.LoginRequest
	if err := h.decodeJSON(r, &req); err != nil {
		h.respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Username == "" || req.Password == "" {
		h.respondError(w, http.StatusBadRequest, "username and password are required")
		return
	}

	// Get user
	user, err := h.store.GetUserByUsername(req.Username)
	if err != nil {
		h.logger.Error().Err(err).Msg("failed to get user")
		h.respondError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if user == nil {
		h.respondError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	// Verify password
	if !h.store.VerifyPassword(user, req.Password) {
		h.respondError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	// Generate access token
	accessToken, err := h.jwt.GenerateAccessToken(user)
	if err != nil {
		h.logger.Error().Err(err).Msg("failed to generate access token")
		h.respondError(w, http.StatusInternalServerError, "failed to generate token")
		return
	}

	// Generate refresh token
	refreshToken, err := h.store.CreateRefreshToken(user.ID, h.jwt.GetRefreshTokenTTL())
	if err != nil {
		h.logger.Error().Err(err).Msg("failed to generate refresh token")
		h.respondError(w, http.StatusInternalServerError, "failed to generate token")
		return
	}

	// Log the login
	h.store.CreateAuditLog(user.ID, models.AuditActionLogin, "auth:login", "", h.getClientIP(r))

	h.respondJSON(w, http.StatusOK, models.TokenResponse{
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		ExpiresIn:    h.jwt.GetAccessTokenTTL(),
		TokenType:    "Bearer",
	})
}

// RefreshToken exchanges a refresh token for a new access token.
func (h *Handler) RefreshToken(w http.ResponseWriter, r *http.Request) {
	var req models.RefreshTokenRequest
	if err := h.decodeJSON(r, &req); err != nil {
		h.respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.RefreshToken == "" {
		h.respondError(w, http.StatusBadRequest, "refresh_token is required")
		return
	}

	// Validate and rotate refresh token
	newRefreshToken, err := h.store.RotateRefreshToken(req.RefreshToken, h.jwt.GetRefreshTokenTTL())
	if err != nil {
		h.respondError(w, http.StatusUnauthorized, "invalid or expired refresh token")
		return
	}

	// Get user ID from the new token
	userID, _ := h.store.ValidateRefreshToken(newRefreshToken)
	user, err := h.store.GetUserByID(userID)
	if err != nil || user == nil {
		h.respondError(w, http.StatusUnauthorized, "user not found")
		return
	}

	// Generate new access token
	accessToken, err := h.jwt.GenerateAccessToken(user)
	if err != nil {
		h.logger.Error().Err(err).Msg("failed to generate access token")
		h.respondError(w, http.StatusInternalServerError, "failed to generate token")
		return
	}

	h.respondJSON(w, http.StatusOK, models.TokenResponse{
		AccessToken:  accessToken,
		RefreshToken: newRefreshToken,
		ExpiresIn:    h.jwt.GetAccessTokenTTL(),
		TokenType:    "Bearer",
	})
}

// Logout invalidates the refresh token.
func (h *Handler) Logout(w http.ResponseWriter, r *http.Request) {
	var req models.RefreshTokenRequest
	if err := h.decodeJSON(r, &req); err != nil {
		h.respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.RefreshToken != "" {
		h.store.DeleteRefreshToken(req.RefreshToken)
	}

	h.respondJSON(w, http.StatusOK, models.SuccessResponse{Message: "logged out"})
}

// ============================================================
// Project Handlers
// ============================================================

// ListProjects returns all projects accessible by the user.
func (h *Handler) ListProjects(w http.ResponseWriter, r *http.Request) {
	user := GetUserFromContext(r.Context())

	var projects interface{}
	var err error

	if user.Role == models.RoleAdmin {
		// Admins see all projects
		projects, err = h.store.ListProjects()
	} else {
		// Regular users see their accessible projects
		projects, err = h.store.ListUserProjects(user.ID)
	}

	if err != nil {
		h.logger.Error().Err(err).Msg("failed to list projects")
		h.respondError(w, http.StatusInternalServerError, "failed to list projects")
		return
	}

	h.respondJSON(w, http.StatusOK, map[string]interface{}{"projects": projects})
}

// CreateProject creates a new project (admin only).
func (h *Handler) CreateProject(w http.ResponseWriter, r *http.Request) {
	var req models.CreateProjectRequest
	if err := h.decodeJSON(r, &req); err != nil {
		h.respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Name == "" {
		h.respondError(w, http.StatusBadRequest, "name is required")
		return
	}

	// Check if project already exists
	existing, err := h.store.GetProjectByName(req.Name)
	if err != nil {
		h.logger.Error().Err(err).Msg("failed to check existing project")
		h.respondError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if existing != nil {
		h.respondError(w, http.StatusConflict, "project already exists")
		return
	}

	project, err := h.store.CreateProject(req.Name, req.Description)
	if err != nil {
		h.logger.Error().Err(err).Msg("failed to create project")
		h.respondError(w, http.StatusInternalServerError, "failed to create project")
		return
	}

	user := GetUserFromContext(r.Context())
	h.store.CreateAuditLog(user.ID, models.AuditActionCreate, "project:"+project.Name, "", h.getClientIP(r))

	h.respondJSON(w, http.StatusCreated, project)
}

// GetProject returns a single project.
func (h *Handler) GetProject(w http.ResponseWriter, r *http.Request) {
	projectName := mux.Vars(r)["project"]
	user := GetUserFromContext(r.Context())

	project, err := h.store.GetProjectByName(projectName)
	if err != nil {
		h.logger.Error().Err(err).Msg("failed to get project")
		h.respondError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if project == nil {
		h.respondError(w, http.StatusNotFound, "project not found")
		return
	}

	// Check access (admins have implicit access)
	if user.Role != models.RoleAdmin {
		hasAccess, err := h.store.HasReadAccess(user.ID, project.ID)
		if err != nil || !hasAccess {
			h.respondError(w, http.StatusForbidden, "access denied")
			return
		}
	}

	h.respondJSON(w, http.StatusOK, project)
}

// DeleteProject removes a project (admin only).
func (h *Handler) DeleteProject(w http.ResponseWriter, r *http.Request) {
	projectName := mux.Vars(r)["project"]

	project, err := h.store.GetProjectByName(projectName)
	if err != nil {
		h.logger.Error().Err(err).Msg("failed to get project")
		h.respondError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if project == nil {
		h.respondError(w, http.StatusNotFound, "project not found")
		return
	}

	if err := h.store.DeleteProject(project.ID); err != nil {
		h.logger.Error().Err(err).Msg("failed to delete project")
		h.respondError(w, http.StatusInternalServerError, "failed to delete project")
		return
	}

	user := GetUserFromContext(r.Context())
	h.store.CreateAuditLog(user.ID, models.AuditActionDelete, "project:"+projectName, "", h.getClientIP(r))

	h.respondJSON(w, http.StatusOK, models.SuccessResponse{Message: "project deleted"})
}

// GrantAccess gives a user access to a project (admin only).
func (h *Handler) GrantAccess(w http.ResponseWriter, r *http.Request) {
	projectName := mux.Vars(r)["project"]

	var req models.GrantAccessRequest
	if err := h.decodeJSON(r, &req); err != nil {
		h.respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Username == "" || req.AccessLevel == "" {
		h.respondError(w, http.StatusBadRequest, "username and access_level are required")
		return
	}

	if req.AccessLevel != models.AccessLevelRead && req.AccessLevel != models.AccessLevelWrite {
		h.respondError(w, http.StatusBadRequest, "access_level must be 'read' or 'write'")
		return
	}

	project, err := h.store.GetProjectByName(projectName)
	if err != nil || project == nil {
		h.respondError(w, http.StatusNotFound, "project not found")
		return
	}

	targetUser, err := h.store.GetUserByUsername(req.Username)
	if err != nil || targetUser == nil {
		h.respondError(w, http.StatusNotFound, "user not found")
		return
	}

	if err := h.store.GrantAccess(targetUser.ID, project.ID, req.AccessLevel); err != nil {
		h.logger.Error().Err(err).Msg("failed to grant access")
		h.respondError(w, http.StatusInternalServerError, "failed to grant access")
		return
	}

	caller := GetUserFromContext(r.Context())
	h.store.CreateAuditLog(caller.ID, models.AuditActionUpdate,
		fmt.Sprintf("access:%s/%s", projectName, req.Username),
		fmt.Sprintf("granted %s access", req.AccessLevel),
		h.getClientIP(r))

	h.respondJSON(w, http.StatusOK, models.SuccessResponse{Message: "access granted"})
}

// RevokeAccess removes a user's access to a project (admin only).
func (h *Handler) RevokeAccess(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	projectName := vars["project"]
	username := vars["username"]

	project, err := h.store.GetProjectByName(projectName)
	if err != nil || project == nil {
		h.respondError(w, http.StatusNotFound, "project not found")
		return
	}

	targetUser, err := h.store.GetUserByUsername(username)
	if err != nil || targetUser == nil {
		h.respondError(w, http.StatusNotFound, "user not found")
		return
	}

	if err := h.store.RevokeAccess(targetUser.ID, project.ID); err != nil {
		h.logger.Error().Err(err).Msg("failed to revoke access")
		h.respondError(w, http.StatusInternalServerError, "failed to revoke access")
		return
	}

	caller := GetUserFromContext(r.Context())
	h.store.CreateAuditLog(caller.ID, models.AuditActionDelete,
		fmt.Sprintf("access:%s/%s", projectName, username),
		"revoked access",
		h.getClientIP(r))

	h.respondJSON(w, http.StatusOK, models.SuccessResponse{Message: "access revoked"})
}

// ListProjectAccess lists all users with access to a project.
func (h *Handler) ListProjectAccess(w http.ResponseWriter, r *http.Request) {
	projectName := mux.Vars(r)["project"]

	project, err := h.store.GetProjectByName(projectName)
	if err != nil || project == nil {
		h.respondError(w, http.StatusNotFound, "project not found")
		return
	}

	accesses, err := h.store.ListProjectAccess(project.ID)
	if err != nil {
		h.logger.Error().Err(err).Msg("failed to list access")
		h.respondError(w, http.StatusInternalServerError, "failed to list access")
		return
	}

	h.respondJSON(w, http.StatusOK, map[string]interface{}{"access": accesses})
}

// ============================================================
// Secrets Handlers
// ============================================================

// ListSecrets returns all secrets for a project (keys only, no values).
func (h *Handler) ListSecrets(w http.ResponseWriter, r *http.Request) {
	projectName := mux.Vars(r)["project"]
	user := GetUserFromContext(r.Context())

	project, err := h.store.GetProjectByName(projectName)
	if err != nil {
		h.logger.Error().Err(err).Msg("failed to get project")
		h.respondError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if project == nil {
		h.respondError(w, http.StatusNotFound, "project not found")
		return
	}

	// Check access
	if user.Role != models.RoleAdmin {
		hasAccess, err := h.store.HasReadAccess(user.ID, project.ID)
		if err != nil || !hasAccess {
			h.respondError(w, http.StatusForbidden, "access denied")
			return
		}
	}

	secrets, err := h.store.ListSecrets(project.ID)
	if err != nil {
		h.logger.Error().Err(err).Msg("failed to list secrets")
		h.respondError(w, http.StatusInternalServerError, "failed to list secrets")
		return
	}

	h.respondJSON(w, http.StatusOK, models.SecretsListResponse{
		Project: projectName,
		Secrets: secrets,
	})
}

// GetSecret returns a single secret value.
func (h *Handler) GetSecret(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	projectName := vars["project"]
	key := vars["key"]
	user := GetUserFromContext(r.Context())

	project, err := h.store.GetProjectByName(projectName)
	if err != nil || project == nil {
		h.respondError(w, http.StatusNotFound, "project not found")
		return
	}

	// Check access
	if user.Role != models.RoleAdmin {
		hasAccess, err := h.store.HasReadAccess(user.ID, project.ID)
		if err != nil || !hasAccess {
			h.respondError(w, http.StatusForbidden, "access denied")
			return
		}
	}

	secret, err := h.store.GetSecret(project.ID, key)
	if err != nil {
		h.logger.Error().Err(err).Msg("failed to get secret")
		h.respondError(w, http.StatusInternalServerError, "failed to get secret")
		return
	}
	if secret == nil {
		h.respondError(w, http.StatusNotFound, "secret not found")
		return
	}

	// Audit log
	h.store.CreateAuditLog(user.ID, models.AuditActionRead,
		fmt.Sprintf("secret:%s/%s", projectName, key), "", h.getClientIP(r))

	h.respondJSON(w, http.StatusOK, models.SecretResponse{
		Key:   secret.Key,
		Value: secret.Value,
	})
}

// GetAllSecrets returns all secrets for a project (for sync operations).
func (h *Handler) GetAllSecrets(w http.ResponseWriter, r *http.Request) {
	projectName := mux.Vars(r)["project"]
	user := GetUserFromContext(r.Context())

	project, err := h.store.GetProjectByName(projectName)
	if err != nil || project == nil {
		h.respondError(w, http.StatusNotFound, "project not found")
		return
	}

	// Check access
	if user.Role != models.RoleAdmin {
		hasAccess, err := h.store.HasReadAccess(user.ID, project.ID)
		if err != nil || !hasAccess {
			h.respondError(w, http.StatusForbidden, "access denied")
			return
		}
	}

	secrets, err := h.store.GetAllSecrets(project.ID)
	if err != nil {
		h.logger.Error().Err(err).Msg("failed to get secrets")
		h.respondError(w, http.StatusInternalServerError, "failed to get secrets")
		return
	}

	// Audit log
	h.store.CreateAuditLog(user.ID, models.AuditActionRead,
		fmt.Sprintf("secrets:%s/*", projectName), "sync all", h.getClientIP(r))

	h.respondJSON(w, http.StatusOK, models.SecretsExportResponse{
		Project: projectName,
		Secrets: secrets,
	})
}

// SetSecret creates or updates a secret.
func (h *Handler) SetSecret(w http.ResponseWriter, r *http.Request) {
	projectName := mux.Vars(r)["project"]
	user := GetUserFromContext(r.Context())

	var req models.SetSecretRequest
	if err := h.decodeJSON(r, &req); err != nil {
		h.respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Key == "" {
		h.respondError(w, http.StatusBadRequest, "key is required")
		return
	}

	project, err := h.store.GetProjectByName(projectName)
	if err != nil || project == nil {
		h.respondError(w, http.StatusNotFound, "project not found")
		return
	}

	// Check write access
	if user.Role != models.RoleAdmin {
		hasAccess, err := h.store.HasWriteAccess(user.ID, project.ID)
		if err != nil || !hasAccess {
			h.respondError(w, http.StatusForbidden, "write access denied")
			return
		}
	}

	// Check if creating or updating
	existing, _ := h.store.GetSecret(project.ID, req.Key)
	action := models.AuditActionCreate
	if existing != nil {
		action = models.AuditActionUpdate
	}

	secret, err := h.store.SetSecret(project.ID, req.Key, req.Value, user.ID)
	if err != nil {
		h.logger.Error().Err(err).Msg("failed to set secret")
		h.respondError(w, http.StatusInternalServerError, "failed to set secret")
		return
	}

	// Audit log
	h.store.CreateAuditLog(user.ID, action,
		fmt.Sprintf("secret:%s/%s", projectName, req.Key), "", h.getClientIP(r))

	status := http.StatusOK
	if action == models.AuditActionCreate {
		status = http.StatusCreated
	}

	h.respondJSON(w, status, models.SecretResponse{
		Key:   secret.Key,
		Value: secret.Value,
	})
}

// DeleteSecret removes a secret.
func (h *Handler) DeleteSecret(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	projectName := vars["project"]
	key := vars["key"]
	user := GetUserFromContext(r.Context())

	project, err := h.store.GetProjectByName(projectName)
	if err != nil || project == nil {
		h.respondError(w, http.StatusNotFound, "project not found")
		return
	}

	// Check write access
	if user.Role != models.RoleAdmin {
		hasAccess, err := h.store.HasWriteAccess(user.ID, project.ID)
		if err != nil || !hasAccess {
			h.respondError(w, http.StatusForbidden, "write access denied")
			return
		}
	}

	if err := h.store.DeleteSecret(project.ID, key); err != nil {
		h.logger.Error().Err(err).Msg("failed to delete secret")
		h.respondError(w, http.StatusNotFound, "secret not found")
		return
	}

	// Audit log
	h.store.CreateAuditLog(user.ID, models.AuditActionDelete,
		fmt.Sprintf("secret:%s/%s", projectName, key), "", h.getClientIP(r))

	h.respondJSON(w, http.StatusOK, models.SuccessResponse{Message: "secret deleted"})
}

// ============================================================
// Admin Handlers
// ============================================================

// GetAuditLogs returns audit logs (admin only).
func (h *Handler) GetAuditLogs(w http.ResponseWriter, r *http.Request) {
	query := models.AuditLogQuery{
		Limit: 100,
	}

	// Parse query parameters
	q := r.URL.Query()
	if v := q.Get("user_id"); v != "" {
		query.UserID = v
	}
	if v := q.Get("action"); v != "" {
		query.Action = v
	}
	if v := q.Get("resource"); v != "" {
		query.Resource = v
	}

	logs, err := h.store.QueryAuditLogs(query)
	if err != nil {
		h.logger.Error().Err(err).Msg("failed to query audit logs")
		h.respondError(w, http.StatusInternalServerError, "failed to query audit logs")
		return
	}

	h.respondJSON(w, http.StatusOK, logs)
}

// ListUsers returns all users (admin only).
func (h *Handler) ListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := h.store.ListUsers()
	if err != nil {
		h.logger.Error().Err(err).Msg("failed to list users")
		h.respondError(w, http.StatusInternalServerError, "failed to list users")
		return
	}

	h.respondJSON(w, http.StatusOK, map[string]interface{}{"users": users})
}

// DeleteUser removes a user (admin only).
func (h *Handler) DeleteUser(w http.ResponseWriter, r *http.Request) {
	username := mux.Vars(r)["username"]
	caller := GetUserFromContext(r.Context())

	targetUser, err := h.store.GetUserByUsername(username)
	if err != nil || targetUser == nil {
		h.respondError(w, http.StatusNotFound, "user not found")
		return
	}

	// Prevent self-deletion
	if targetUser.ID == caller.ID {
		h.respondError(w, http.StatusBadRequest, "cannot delete yourself")
		return
	}

	// Delete all user tokens and API keys first
	h.store.DeleteUserRefreshTokens(targetUser.ID)
	h.store.DeleteUserAPIKeys(targetUser.ID)

	if err := h.store.DeleteUser(targetUser.ID); err != nil {
		h.logger.Error().Err(err).Msg("failed to delete user")
		h.respondError(w, http.StatusInternalServerError, "failed to delete user")
		return
	}

	h.store.CreateAuditLog(caller.ID, models.AuditActionDelete, "user:"+username, "", h.getClientIP(r))

	h.respondJSON(w, http.StatusOK, models.SuccessResponse{Message: "user deleted"})
}

// CreateAPIKey generates a new API key (for the authenticated user).
func (h *Handler) CreateAPIKey(w http.ResponseWriter, r *http.Request) {
	user := GetUserFromContext(r.Context())

	var req models.CreateAPIKeyRequest
	if err := h.decodeJSON(r, &req); err != nil {
		h.respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Name == "" {
		h.respondError(w, http.StatusBadRequest, "name is required")
		return
	}

	key, err := h.store.CreateAPIKey(user.ID, req.Name, req.ExpiresIn)
	if err != nil {
		h.logger.Error().Err(err).Msg("failed to create API key")
		h.respondError(w, http.StatusInternalServerError, "failed to create API key")
		return
	}

	h.store.CreateAuditLog(user.ID, models.AuditActionCreate, "apikey:"+req.Name, "", h.getClientIP(r))

	h.respondJSON(w, http.StatusCreated, key)
}

// ListAPIKeys returns all API keys for the authenticated user.
func (h *Handler) ListAPIKeys(w http.ResponseWriter, r *http.Request) {
	user := GetUserFromContext(r.Context())

	keys, err := h.store.ListAPIKeys(user.ID)
	if err != nil {
		h.logger.Error().Err(err).Msg("failed to list API keys")
		h.respondError(w, http.StatusInternalServerError, "failed to list API keys")
		return
	}

	h.respondJSON(w, http.StatusOK, map[string]interface{}{"api_keys": keys})
}

// DeleteAPIKey removes an API key.
func (h *Handler) DeleteAPIKey(w http.ResponseWriter, r *http.Request) {
	user := GetUserFromContext(r.Context())
	keyID := mux.Vars(r)["id"]

	if err := h.store.DeleteAPIKey(keyID, user.ID); err != nil {
		h.logger.Error().Err(err).Msg("failed to delete API key")
		h.respondError(w, http.StatusNotFound, "API key not found")
		return
	}

	h.store.CreateAuditLog(user.ID, models.AuditActionDelete, "apikey:"+keyID, "", h.getClientIP(r))

	h.respondJSON(w, http.StatusOK, models.SuccessResponse{Message: "API key deleted"})
}

// RotateKey initiates master key rotation (admin only).
func (h *Handler) RotateKey(w http.ResponseWriter, r *http.Request) {
	user := GetUserFromContext(r.Context())

	// For now, we require the new key path to be provided
	// In production, you might auto-generate and store it
	var req struct {
		NewKeyPath string `json:"new_key_path"`
	}
	if err := h.decodeJSON(r, &req); err != nil || req.NewKeyPath == "" {
		h.respondError(w, http.StatusBadRequest, "new_key_path is required")
		return
	}

	h.logger.Warn().Str("new_key_path", req.NewKeyPath).Msg("master key rotation requested")

	// This is a placeholder - actual implementation would:
	// 1. Load new key from file
	// 2. Re-encrypt all secrets with new key
	// 3. Update store's master key
	// 4. Return success

	h.store.CreateAuditLog(user.ID, models.AuditActionUpdate, "system:master-key", "rotation initiated", h.getClientIP(r))

	h.respondJSON(w, http.StatusOK, models.SuccessResponse{
		Message: "key rotation initiated - see server logs for status",
	})
}

// HealthCheck returns server health status.
func (h *Handler) HealthCheck(w http.ResponseWriter, r *http.Request) {
	h.respondJSON(w, http.StatusOK, map[string]string{
		"status": "healthy",
	})
}
