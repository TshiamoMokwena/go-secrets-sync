package store

import (
	"database/sql"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/team/secrets-manager/pkg/models"
)

// CreateProject creates a new project.
func (s *Store) CreateProject(name, description string) (*models.Project, error) {
	project := &models.Project{
		ID:          uuid.New().String(),
		Name:        name,
		Description: description,
		CreatedAt:   time.Now(),
	}

	_, err := s.db.Exec(
		`INSERT INTO projects (id, name, description, created_at)
		 VALUES (?, ?, ?, ?)`,
		project.ID, project.Name, project.Description, project.CreatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create project: %w", err)
	}

	return project, nil
}

// GetProject retrieves a project by ID.
func (s *Store) GetProject(id string) (*models.Project, error) {
	var project models.Project
	err := s.db.QueryRow(
		`SELECT id, name, description, created_at FROM projects WHERE id = ?`,
		id,
	).Scan(&project.ID, &project.Name, &project.Description, &project.CreatedAt)

	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get project: %w", err)
	}

	return &project, nil
}

// GetProjectByName retrieves a project by name.
func (s *Store) GetProjectByName(name string) (*models.Project, error) {
	var project models.Project
	err := s.db.QueryRow(
		`SELECT id, name, description, created_at FROM projects WHERE name = ?`,
		name,
	).Scan(&project.ID, &project.Name, &project.Description, &project.CreatedAt)

	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get project: %w", err)
	}

	return &project, nil
}

// ListProjects returns all projects.
func (s *Store) ListProjects() ([]models.Project, error) {
	rows, err := s.db.Query(
		`SELECT id, name, description, created_at FROM projects ORDER BY name`,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to list projects: %w", err)
	}
	defer rows.Close()

	var projects []models.Project
	for rows.Next() {
		var project models.Project
		if err := rows.Scan(&project.ID, &project.Name, &project.Description, &project.CreatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan project: %w", err)
		}
		projects = append(projects, project)
	}

	return projects, rows.Err()
}

// ListUserProjects returns projects accessible by a specific user.
func (s *Store) ListUserProjects(userID string) ([]models.ProjectWithAccess, error) {
	rows, err := s.db.Query(
		`SELECT p.id, p.name, p.description, p.created_at, pa.access_level
		 FROM projects p
		 JOIN project_access pa ON p.id = pa.project_id
		 WHERE pa.user_id = ?
		 ORDER BY p.name`,
		userID,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to list user projects: %w", err)
	}
	defer rows.Close()

	var projects []models.ProjectWithAccess
	for rows.Next() {
		var project models.ProjectWithAccess
		if err := rows.Scan(&project.ID, &project.Name, &project.Description, &project.CreatedAt, &project.AccessLevel); err != nil {
			return nil, fmt.Errorf("failed to scan project: %w", err)
		}
		projects = append(projects, project)
	}

	return projects, rows.Err()
}

// UpdateProject updates a project's details.
func (s *Store) UpdateProject(id, name, description string) error {
	result, err := s.db.Exec(
		`UPDATE projects SET name = ?, description = ? WHERE id = ?`,
		name, description, id,
	)
	if err != nil {
		return fmt.Errorf("failed to update project: %w", err)
	}

	rows, _ := result.RowsAffected()
	if rows == 0 {
		return fmt.Errorf("project not found")
	}

	return nil
}

// DeleteProject removes a project and all its secrets.
func (s *Store) DeleteProject(id string) error {
	result, err := s.db.Exec(`DELETE FROM projects WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("failed to delete project: %w", err)
	}

	rows, _ := result.RowsAffected()
	if rows == 0 {
		return fmt.Errorf("project not found")
	}

	return nil
}

// GrantAccess gives a user access to a project.
func (s *Store) GrantAccess(userID, projectID, accessLevel string) error {
	_, err := s.db.Exec(
		`INSERT INTO project_access (user_id, project_id, access_level)
		 VALUES (?, ?, ?)
		 ON CONFLICT(user_id, project_id) DO UPDATE SET access_level = ?`,
		userID, projectID, accessLevel, accessLevel,
	)
	if err != nil {
		return fmt.Errorf("failed to grant access: %w", err)
	}

	return nil
}

// RevokeAccess removes a user's access to a project.
func (s *Store) RevokeAccess(userID, projectID string) error {
	result, err := s.db.Exec(
		`DELETE FROM project_access WHERE user_id = ? AND project_id = ?`,
		userID, projectID,
	)
	if err != nil {
		return fmt.Errorf("failed to revoke access: %w", err)
	}

	rows, _ := result.RowsAffected()
	if rows == 0 {
		return fmt.Errorf("access not found")
	}

	return nil
}

// GetUserAccess checks a user's access level for a project.
func (s *Store) GetUserAccess(userID, projectID string) (*models.ProjectAccess, error) {
	var access models.ProjectAccess
	err := s.db.QueryRow(
		`SELECT user_id, project_id, access_level 
		 FROM project_access 
		 WHERE user_id = ? AND project_id = ?`,
		userID, projectID,
	).Scan(&access.UserID, &access.ProjectID, &access.AccessLevel)

	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get access: %w", err)
	}

	return &access, nil
}

// ListProjectAccess returns all users with access to a project.
func (s *Store) ListProjectAccess(projectID string) ([]models.ProjectAccess, error) {
	rows, err := s.db.Query(
		`SELECT pa.user_id, u.username, pa.project_id, pa.access_level
		 FROM project_access pa
		 JOIN users u ON pa.user_id = u.id
		 WHERE pa.project_id = ?
		 ORDER BY u.username`,
		projectID,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to list project access: %w", err)
	}
	defer rows.Close()

	var accesses []models.ProjectAccess
	for rows.Next() {
		var access models.ProjectAccess
		if err := rows.Scan(&access.UserID, &access.Username, &access.ProjectID, &access.AccessLevel); err != nil {
			return nil, fmt.Errorf("failed to scan access: %w", err)
		}
		accesses = append(accesses, access)
	}

	return accesses, rows.Err()
}

// HasReadAccess checks if a user has at least read access to a project.
func (s *Store) HasReadAccess(userID, projectID string) (bool, error) {
	access, err := s.GetUserAccess(userID, projectID)
	if err != nil {
		return false, err
	}
	return access != nil, nil
}

// HasWriteAccess checks if a user has write access to a project.
func (s *Store) HasWriteAccess(userID, projectID string) (bool, error) {
	access, err := s.GetUserAccess(userID, projectID)
	if err != nil {
		return false, err
	}
	return access != nil && access.AccessLevel == models.AccessLevelWrite, nil
}
