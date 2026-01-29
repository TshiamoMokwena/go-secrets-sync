package models

import "time"

// AuditLog represents a record of an action taken in the system.
type AuditLog struct {
	ID        string    `json:"id"`
	UserID    string    `json:"user_id"`
	Username  string    `json:"username"`
	Action    string    `json:"action"`   // "login", "read", "create", "update", "delete"
	Resource  string    `json:"resource"` // e.g., "secret:backend-dev/DB_PASSWORD"
	Details   string    `json:"details,omitempty"`
	IPAddress string    `json:"ip_address"`
	Timestamp time.Time `json:"timestamp"`
}

// Audit action constants
const (
	AuditActionLogin  = "login"
	AuditActionRead   = "read"
	AuditActionCreate = "create"
	AuditActionUpdate = "update"
	AuditActionDelete = "delete"
)

// AuditLogQuery defines filters for querying audit logs.
type AuditLogQuery struct {
	UserID    string    `json:"user_id,omitempty"`
	Action    string    `json:"action,omitempty"`
	Resource  string    `json:"resource,omitempty"`
	StartTime time.Time `json:"start_time,omitempty"`
	EndTime   time.Time `json:"end_time,omitempty"`
	Limit     int       `json:"limit,omitempty"`
	Offset    int       `json:"offset,omitempty"`
}

// AuditLogsResponse is the paginated response for audit log queries.
type AuditLogsResponse struct {
	Logs  []AuditLog `json:"logs"`
	Total int        `json:"total"`
}
