# Secrets Manager

A secure, lightweight secrets management system for small development teams. Safely share environment variables (API keys, database credentials, etc.) without committing them to Git.

## Features

- 🔐 **AES-256-GCM encryption** for secrets at rest
- 🔑 **JWT authentication** with refresh tokens
- 📋 **Project-based organization** with access control
- 📝 **Audit logging** for all secret access
- 💻 **Cross-platform CLI** with secure credential storage
- 🚀 **Single binary deployment** with SQLite storage

## Quick Start

### 1. Build

```bash
# Build server
go build -o bin/secrets-server ./cmd/server

# Build CLI
go build -o bin/secrets ./cmd/secrets
```

### 2. Initialize Server

```bash
# Generate master encryption key
./bin/secrets-server -init-key

# Generate TLS certificates (development only)
# Linux/macOS:
./scripts/generate-certs.sh

# Windows PowerShell:
# ./scripts/generate-certs.ps1

# Create config file
cp configs/server.example.yaml config.yaml

# Set JWT secret (minimum 32 characters)
# Linux/macOS (bash):
export SECRETS_JWT_SECRET="your-very-long-secret-key-at-least-32-chars"

# Windows PowerShell:
# $env:SECRETS_JWT_SECRET = "your-very-long-secret-key-at-least-32-chars"

# Start server
./bin/secrets-server -config config.yaml
```

### 3. Create Admin User

```bash
# First user to register becomes admin
curl -X POST https://localhost:8443/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"securepassword123"}' \
  -k
```

### 4. Use CLI

```bash
# Configure CLI
./bin/secrets config set-server https://localhost:8443

# Login
./bin/secrets login

# Create project and add secrets
./bin/secrets set backend-dev DB_HOST "localhost"
./bin/secrets set backend-dev DB_PASSWORD "secret123"

# Sync to .env file
./bin/secrets sync backend-dev
```

## Project Structure

```
├── cmd/
│   ├── server/     # Server binary
│   └── secrets/    # CLI binary
├── internal/
│   ├── crypto/     # AES encryption
│   ├── server/     # Server components
│   │   ├── api/    # HTTP handlers
│   │   ├── auth/   # JWT management
│   │   ├── config/ # Configuration
│   │   └── store/  # Database layer
│   └── client/     # CLI components
├── pkg/models/     # Shared data types
├── configs/        # Example configs
├── scripts/        # Helper scripts
└── docs/           # Documentation
```

## Documentation

- [Setup & Deployment Guide](docs/setup.md)
- [Developer Usage Guide](docs/usage.md)
- [Security Best Practices](docs/security.md)

## API Endpoints

### Authentication
- `POST /api/auth/register` - Create user (admin only after first user)
- `POST /api/auth/login` - Authenticate and get tokens
- `POST /api/auth/refresh` - Refresh access token
- `POST /api/auth/logout` - Invalidate refresh token

### Projects
- `GET /api/projects` - List accessible projects
- `POST /api/projects` - Create project (admin)
- `DELETE /api/projects/{project}` - Delete project (admin)
- `POST /api/projects/{project}/access` - Grant access (admin)
- `DELETE /api/projects/{project}/access/{user}` - Revoke access (admin)

### Secrets
- `GET /api/projects/{project}/secrets` - List secret keys
- `GET /api/projects/{project}/secrets/all` - Get all secrets (for sync)
- `GET /api/projects/{project}/secrets/{key}` - Get single secret
- `POST /api/projects/{project}/secrets` - Set secret
- `DELETE /api/projects/{project}/secrets/{key}` - Delete secret

### Admin
- `GET /api/admin/audit` - View audit logs
- `GET /api/users` - List users
- `DELETE /api/users/{username}` - Delete user

## CLI Commands

```
secrets login                          # Authenticate with server
secrets logout                         # Clear stored credentials
secrets list                           # List accessible projects
secrets list <project>                 # List secrets in project
secrets get <project> [key]            # Get secret(s)
secrets set <project> <key> <value>    # Set a secret
secrets set <project> --from-env .env  # Import from file
secrets delete <project> <key>         # Remove a secret
secrets sync <project>                 # Generate .env file
secrets config show                    # Show configuration
secrets config set-server <url>        # Set server URL
```

## Environment Variables

### Server
- `SECRETS_JWT_SECRET` - JWT signing secret (required)
- `SECRETS_HOST` - Server host
- `SECRETS_PORT` - Server port
- `SECRETS_TLS_ENABLED` - Enable/disable TLS
- `SECRETS_TLS_CERT` - TLS certificate path
- `SECRETS_TLS_KEY` - TLS key path
- `SECRETS_DB_PATH` - Database file path
- `SECRETS_MASTER_KEY_FILE` - Master key file path
- `SECRETS_LOG_LEVEL` - Log level (debug/info/warn/error)

### CLI
- `SECRETS_CONFIG` - Path to CLI config file

## Security Considerations

1. **Always use HTTPS** in production
2. **Back up the master key** - it's required to decrypt secrets
3. **Use strong JWT secrets** - minimum 32 characters
4. **Rotate the master key** periodically using the admin API
5. **Add `.env` to `.gitignore`** to prevent accidental commits

## License

MIT
