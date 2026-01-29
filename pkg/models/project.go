package models

import "time"

// Project represents a collection of secrets (e.g., backend-dev, frontend-prod).
type Project struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
}

// ProjectAccess defines a user's access level to a project.
type ProjectAccess struct {
	UserID      string `json:"user_id"`
	Username    string `json:"username,omitempty"`
	ProjectID   string `json:"project_id"`
	ProjectName string `json:"project_name,omitempty"`
	AccessLevel string `json:"access_level"` // "read" or "write"
}

// Access level constants
const (
	AccessLevelRead  = "read"
	AccessLevelWrite = "write"
)

// CreateProjectRequest is the request body for creating a new project.
type CreateProjectRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// GrantAccessRequest is the request body for granting project access.
type GrantAccessRequest struct {
	Username    string `json:"username"`
	AccessLevel string `json:"access_level"`
}

// ProjectWithAccess includes project details and the current user's access level.
type ProjectWithAccess struct {
	Project
	AccessLevel string `json:"access_level"`
}
