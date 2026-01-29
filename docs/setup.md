# Setup & Deployment Guide

This guide covers deploying the Secrets Manager server and distributing the CLI to your team.

## Prerequisites

- Go 1.21 or later
- OpenSSL (for generating TLS certificates)
- SQLite 3 (included in Go driver)

## Building from Source

### Build Server

```bash
go build -o bin/secrets-server ./cmd/server
```

### Build CLI

```bash
# Current platform
go build -o bin/secrets ./cmd/secrets

# Cross-compile for all platforms
GOOS=windows GOARCH=amd64 go build -o bin/secrets-windows-amd64.exe ./cmd/secrets
GOOS=darwin GOARCH=amd64 go build -o bin/secrets-darwin-amd64 ./cmd/secrets
GOOS=darwin GOARCH=arm64 go build -o bin/secrets-darwin-arm64 ./cmd/secrets
GOOS=linux GOARCH=amd64 go build -o bin/secrets-linux-amd64 ./cmd/secrets
```

## Server Setup

### 1. Generate Master Encryption Key

```bash
./bin/secrets-server -init-key
```

This creates `data/master.key`. **Back up this file securely!** Without it, all secrets are unrecoverable.

### 2. Generate TLS Certificates

#### Development (Self-Signed)

```bash
# Linux/macOS
./scripts/generate-certs.sh

# Windows (PowerShell)
./scripts/generate-certs.ps1
```

#### Production (Let's Encrypt)

Use certbot or your hosting provider's SSL certificates:

```bash
# Example with certbot
certbot certonly --standalone -d secrets.yourdomain.com

# Update config.yaml
# tls:
#   cert: /etc/letsencrypt/live/secrets.yourdomain.com/fullchain.pem
#   key: /etc/letsencrypt/live/secrets.yourdomain.com/privkey.pem
```

### 3. Create Configuration File

```bash
cp configs/server.example.yaml config.yaml
```

Edit `config.yaml`:

```yaml
server:
  host: "0.0.0.0"
  port: 8443
  tls:
    enabled: true
    cert: "certs/server.crt"
    key: "certs/server.key"

database:
  path: "data/secrets.db"

security:
  master_key_file: "data/master.key"
  jwt_secret: "${SECRETS_JWT_SECRET}"  # Set via environment variable
  access_token_expiry: "15m"
  refresh_token_expiry: "168h"

logging:
  level: "info"
  format: "json"
```

### 4. Set JWT Secret

Generate a secure random string (minimum 32 characters):

```bash
# Generate random secret
openssl rand -base64 48
```

Set as environment variable:

```bash
export SECRETS_JWT_SECRET="your-generated-secret-here"
```

### 5. Start the Server

```bash
./bin/secrets-server -config config.yaml
```

### 6. Create First Admin User

The first user to register automatically becomes an admin:

```bash
curl -X POST https://localhost:8443/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"your-secure-password"}' \
  -k
```

## Running as a Service

### Linux (systemd)

Create `/etc/systemd/system/secrets-manager.service`:

```ini
[Unit]
Description=Secrets Manager Server
After=network.target

[Service]
Type=simple
User=secrets
Group=secrets
WorkingDirectory=/opt/secrets-manager
ExecStart=/opt/secrets-manager/secrets-server -config /opt/secrets-manager/config.yaml
Restart=always
RestartSec=5
Environment=SECRETS_JWT_SECRET=your-secret-here

# Security hardening
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/opt/secrets-manager/data

[Install]
WantedBy=multi-user.target
```

Enable and start:

```bash
sudo systemctl enable secrets-manager
sudo systemctl start secrets-manager
```

### Windows (Service)

Use [NSSM](https://nssm.cc/) to run as a Windows service:

```powershell
nssm install SecretsManager "C:\SecretsManager\secrets-server.exe"
nssm set SecretsManager AppDirectory "C:\SecretsManager"
nssm set SecretsManager AppParameters "-config config.yaml"
nssm set SecretsManager AppEnvironmentExtra "SECRETS_JWT_SECRET=your-secret-here"
nssm start SecretsManager
```

## Distributing the CLI

1. **Build for all platforms** (see above)
2. **Share binaries** via internal file share, artifact repository, or direct download
3. **Provide a one-liner install** for developers:

```bash
# Example install script
curl -sL https://internal/secrets-cli/install.sh | bash
```

## Team Onboarding

### Onboarding Checklist

1. ☐ Distribute CLI binary
2. ☐ Share server URL
3. ☐ Create user account (admin creates via API or CLI)
4. ☐ Grant project access
5. ☐ Verify login works

### Creating Users (Admin)

```bash
# Using curl
curl -X POST https://secrets.example.com:8443/api/users \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"username":"newdev","password":"temppassword","role":"developer"}'
```

### Granting Project Access (Admin)

```bash
curl -X POST https://secrets.example.com:8443/api/projects/backend-dev/access \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"username":"newdev","access_level":"write"}'
```

## Backup & Recovery

### Backup

Back up these files regularly:

1. `data/secrets.db` - Database with all secrets (encrypted)
2. `data/master.key` - Encryption key (**critical!**)
3. `config.yaml` - Configuration

```bash
# Example backup script
tar -czf backup-$(date +%Y%m%d).tar.gz data/ config.yaml
```

### Recovery

1. Restore `master.key` (without this, secrets are lost!)
2. Restore `secrets.db`
3. Restore `config.yaml`
4. Start server

## Revoking Access

When a team member leaves:

1. **Delete their user account:**
   ```bash
   curl -X DELETE https://secrets.example.com:8443/api/users/username \
     -H "Authorization: Bearer $ADMIN_TOKEN"
   ```

2. **Rotate any secrets they had access to** (recommended)

3. **Review audit logs** to see what they accessed:
   ```bash
   curl https://secrets.example.com:8443/api/admin/audit?user_id=<user-id> \
     -H "Authorization: Bearer $ADMIN_TOKEN"
   ```

## Troubleshooting

### Cannot connect to server

1. Check server is running: `curl https://localhost:8443/health -k`
2. Check firewall rules
3. Verify TLS certificate paths

### Invalid token errors

1. Token expired - CLI will auto-refresh, or re-login
2. Check system clock is accurate

### Master key errors

1. Verify `master.key` file exists and is readable
2. Check file permissions (should be `600`)
3. Ensure the key is exactly 32 bytes (or base64-encoded 32 bytes)
