package store

import (
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/team/secrets-manager/pkg/models"
)

// CreateAuditLog records an action in the audit log.
func (s *Store) CreateAuditLog(userID, action, resource, details, ipAddress string) error {
	log := &models.AuditLog{
		ID:        uuid.New().String(),
		UserID:    userID,
		Action:    action,
		Resource:  resource,
		Details:   details,
		IPAddress: ipAddress,
		Timestamp: time.Now(),
	}

	_, err := s.db.Exec(
		`INSERT INTO audit_logs (id, user_id, action, resource, details, ip_address, timestamp)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		log.ID, log.UserID, log.Action, log.Resource, log.Details, log.IPAddress, log.Timestamp,
	)
	if err != nil {
		return fmt.Errorf("failed to create audit log: %w", err)
	}

	return nil
}

// QueryAuditLogs retrieves audit logs based on filter criteria.
func (s *Store) QueryAuditLogs(query models.AuditLogQuery) (*models.AuditLogsResponse, error) {
	// Build the query dynamically based on filters
	baseQuery := `
		SELECT al.id, al.user_id, u.username, al.action, al.resource, al.details, al.ip_address, al.timestamp
		FROM audit_logs al
		JOIN users u ON al.user_id = u.id
		WHERE 1=1`
	countQuery := `SELECT COUNT(*) FROM audit_logs al WHERE 1=1`

	args := []interface{}{}

	if query.UserID != "" {
		baseQuery += ` AND al.user_id = ?`
		countQuery += ` AND al.user_id = ?`
		args = append(args, query.UserID)
	}
	if query.Action != "" {
		baseQuery += ` AND al.action = ?`
		countQuery += ` AND al.action = ?`
		args = append(args, query.Action)
	}
	if query.Resource != "" {
		baseQuery += ` AND al.resource LIKE ?`
		countQuery += ` AND al.resource LIKE ?`
		args = append(args, "%"+query.Resource+"%")
	}
	if !query.StartTime.IsZero() {
		baseQuery += ` AND al.timestamp >= ?`
		countQuery += ` AND al.timestamp >= ?`
		args = append(args, query.StartTime)
	}
	if !query.EndTime.IsZero() {
		baseQuery += ` AND al.timestamp <= ?`
		countQuery += ` AND al.timestamp <= ?`
		args = append(args, query.EndTime)
	}

	// Get total count
	var total int
	if err := s.db.QueryRow(countQuery, args...).Scan(&total); err != nil {
		return nil, fmt.Errorf("failed to count audit logs: %w", err)
	}

	// Add ordering and pagination
	baseQuery += ` ORDER BY al.timestamp DESC`

	limit := query.Limit
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	baseQuery += fmt.Sprintf(` LIMIT %d`, limit)

	if query.Offset > 0 {
		baseQuery += fmt.Sprintf(` OFFSET %d`, query.Offset)
	}

	// Execute query
	rows, err := s.db.Query(baseQuery, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query audit logs: %w", err)
	}
	defer rows.Close()

	var logs []models.AuditLog
	for rows.Next() {
		var log models.AuditLog
		var details *string

		if err := rows.Scan(
			&log.ID, &log.UserID, &log.Username, &log.Action,
			&log.Resource, &details, &log.IPAddress, &log.Timestamp,
		); err != nil {
			return nil, fmt.Errorf("failed to scan audit log: %w", err)
		}

		if details != nil {
			log.Details = *details
		}
		logs = append(logs, log)
	}

	return &models.AuditLogsResponse{
		Logs:  logs,
		Total: total,
	}, rows.Err()
}

// GetRecentAuditLogs returns the most recent audit logs.
func (s *Store) GetRecentAuditLogs(limit int) ([]models.AuditLog, error) {
	if limit <= 0 {
		limit = 50
	}

	rows, err := s.db.Query(
		`SELECT al.id, al.user_id, u.username, al.action, al.resource, al.details, al.ip_address, al.timestamp
		 FROM audit_logs al
		 JOIN users u ON al.user_id = u.id
		 ORDER BY al.timestamp DESC
		 LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to get recent audit logs: %w", err)
	}
	defer rows.Close()

	var logs []models.AuditLog
	for rows.Next() {
		var log models.AuditLog
		var details *string

		if err := rows.Scan(
			&log.ID, &log.UserID, &log.Username, &log.Action,
			&log.Resource, &details, &log.IPAddress, &log.Timestamp,
		); err != nil {
			return nil, fmt.Errorf("failed to scan audit log: %w", err)
		}

		if details != nil {
			log.Details = *details
		}
		logs = append(logs, log)
	}

	return logs, rows.Err()
}

// CleanOldAuditLogs removes audit logs older than the specified duration.
func (s *Store) CleanOldAuditLogs(olderThan time.Duration) (int64, error) {
	cutoff := time.Now().Add(-olderThan)
	result, err := s.db.Exec(
		`DELETE FROM audit_logs WHERE timestamp < ?`,
		cutoff,
	)
	if err != nil {
		return 0, fmt.Errorf("failed to clean old audit logs: %w", err)
	}

	return result.RowsAffected()
}
