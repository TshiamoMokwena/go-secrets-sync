package api

import (
	"net/http"

	"github.com/gorilla/mux"
	"github.com/rs/zerolog"
	"github.com/team/secrets-manager/internal/server/auth"
	"github.com/team/secrets-manager/internal/server/store"
)

// NewRouter creates and configures the HTTP router with all routes.
func NewRouter(s *store.Store, jwt *auth.JWTManager, logger zerolog.Logger) http.Handler {
	h := NewHandler(s, jwt, logger)
	m := NewMiddleware(s, jwt, logger)

	r := mux.NewRouter()

	// Apply global middleware
	r.Use(m.CORS)
	r.Use(m.Logging)

	// Health check (no auth required)
	r.HandleFunc("/health", h.HealthCheck).Methods(http.MethodGet)

	// API routes
	api := r.PathPrefix("/api").Subrouter()

	// ================================================================
	// Authentication routes (no auth required)
	// ================================================================
	auth := api.PathPrefix("/auth").Subrouter()
	auth.HandleFunc("/register", h.Register).Methods(http.MethodPost)
	auth.HandleFunc("/login", h.Login).Methods(http.MethodPost)
	auth.HandleFunc("/refresh", h.RefreshToken).Methods(http.MethodPost)
	auth.HandleFunc("/logout", h.Logout).Methods(http.MethodPost)

	// ================================================================
	// Protected routes (require authentication)
	// ================================================================
	protected := api.NewRoute().Subrouter()
	protected.Use(m.Authenticate)

	// User's own API keys
	protected.HandleFunc("/api-keys", h.ListAPIKeys).Methods(http.MethodGet)
	protected.HandleFunc("/api-keys", h.CreateAPIKey).Methods(http.MethodPost)
	protected.HandleFunc("/api-keys/{id}", h.DeleteAPIKey).Methods(http.MethodDelete)

	// Projects (read access)
	protected.HandleFunc("/projects", h.ListProjects).Methods(http.MethodGet)
	protected.HandleFunc("/projects/{project}", h.GetProject).Methods(http.MethodGet)

	// Secrets
	protected.HandleFunc("/projects/{project}/secrets", h.ListSecrets).Methods(http.MethodGet)
	protected.HandleFunc("/projects/{project}/secrets/all", h.GetAllSecrets).Methods(http.MethodGet)
	protected.HandleFunc("/projects/{project}/secrets", h.SetSecret).Methods(http.MethodPost)
	protected.HandleFunc("/projects/{project}/secrets/{key}", h.GetSecret).Methods(http.MethodGet)
	protected.HandleFunc("/projects/{project}/secrets/{key}", h.DeleteSecret).Methods(http.MethodDelete)

	// ================================================================
	// Admin routes (require admin role)
	// ================================================================
	admin := protected.NewRoute().Subrouter()
	admin.Use(m.RequireAdmin)

	// Project management
	admin.HandleFunc("/projects", h.CreateProject).Methods(http.MethodPost)
	admin.HandleFunc("/projects/{project}", h.DeleteProject).Methods(http.MethodDelete)
	admin.HandleFunc("/projects/{project}/access", h.ListProjectAccess).Methods(http.MethodGet)
	admin.HandleFunc("/projects/{project}/access", h.GrantAccess).Methods(http.MethodPost)
	admin.HandleFunc("/projects/{project}/access/{username}", h.RevokeAccess).Methods(http.MethodDelete)

	// User management
	admin.HandleFunc("/users", h.ListUsers).Methods(http.MethodGet)
	admin.HandleFunc("/users", h.Register).Methods(http.MethodPost) // Admin can create users
	admin.HandleFunc("/users/{username}", h.DeleteUser).Methods(http.MethodDelete)

	// Audit logs
	admin.HandleFunc("/audit", h.GetAuditLogs).Methods(http.MethodGet)

	// System
	admin.HandleFunc("/rotate-key", h.RotateKey).Methods(http.MethodPost)

	return r
}
