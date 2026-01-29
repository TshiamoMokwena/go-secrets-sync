# Security Best Practices

This document explains the security architecture of Secrets Manager and provides best practices for secure deployment.

## Security Architecture

### Encryption

**At Rest (AES-256-GCM)**
- All secrets are encrypted before storage using AES-256 in GCM mode
- Each secret gets a unique random nonce (12 bytes)
- The master key is stored separately from the database
- Encryption happens in the server; clients never see encrypted data

**In Transit (TLS)**
- All API communication uses TLS 1.2+
- Strong cipher suites enforced (ECDHE + AES-GCM)
- Self-signed certificates accepted for development only

### Authentication

**JWT Tokens**
- Short-lived access tokens (15 minutes default)
- Longer-lived refresh tokens (7 days default)
- Refresh tokens are hashed (SHA-256) before storage
- Token rotation on refresh prevents replay attacks

**API Keys**
- For CI/CD and programmatic access
- Hashed (SHA-256) before storage
- Optional expiration dates
- Prefix (`sm_`) for easy identification in logs

### Password Storage

- bcrypt with configurable cost factor (default: 12)
- Passwords never logged or exposed via API

### Access Control

- Role-based: `admin` and `developer` roles
- Project-level permissions: `read` or `write`
- Admins have implicit access to all projects

## Best Practices

### Server Deployment

1. **Always use HTTPS in production**
   ```yaml
   server:
     tls:
       enabled: true
       cert: /path/to/cert.pem
       key: /path/to/key.pem
   ```

2. **Use a strong JWT secret**
   - Minimum 32 characters
   - Randomly generated
   - Never commit to version control
   ```bash
   export SECRETS_JWT_SECRET=$(openssl rand -base64 48)
   ```

3. **Protect the master key**
   - Store in a secure location (not in the code repository)
   - Back up to multiple secure locations
   - Consider using a key management service in production
   - Set restrictive file permissions: `chmod 600 data/master.key`

4. **Run as a non-root user**
   ```bash
   useradd -r -s /bin/false secrets
   chown -R secrets:secrets /opt/secrets-manager
   ```

5. **Use a reverse proxy**
   - nginx or Caddy in front of the server
   - Handles TLS termination
   - Adds rate limiting
   - Provides additional logging

6. **Enable firewall rules**
   ```bash
   # Only allow HTTPS
   ufw allow 443/tcp
   ufw deny 8443/tcp  # Block direct access if using proxy
   ```

### Secret Management

1. **Use descriptive project names**
   - `backend-dev`, `backend-staging`, `backend-prod`
   - `frontend-dev`, `frontend-prod`
   - `mobile-ios-dev`, `mobile-android-dev`

2. **Follow the principle of least privilege**
   - Only grant `write` access to those who need to modify secrets
   - Give `read` access for developers who just need to use secrets

3. **Rotate secrets regularly**
   - API keys: every 90 days
   - Database passwords: every 30-90 days
   - After any team member leaves

4. **Use environment-specific secrets**
   - Never share production secrets with development
   - Use different values for each environment

### CLI Usage

1. **Keep the CLI updated**
   - New versions may include security fixes

2. **Don't share credentials**
   - Each developer should have their own account
   - Never share API keys between people

3. **Always add .env to .gitignore**
   ```gitignore
   .env
   .env.*
   !.env.example
   ```

4. **Clear credentials when done**
   ```bash
   secrets logout
   ```

5. **Verify the server URL**
   ```bash
   secrets config show
   ```

### Team Off-boarding

When a team member leaves:

1. **Delete their user account immediately**
   ```bash
   curl -X DELETE https://secrets.example.com/api/users/username \
     -H "Authorization: Bearer $ADMIN_TOKEN"
   ```

2. **Revoke any API keys they created**

3. **Review audit logs** for their activity

4. **Rotate critical secrets** they had access to, especially:
   - Production database passwords
   - Third-party API keys
   - Encryption keys

### Audit & Monitoring

1. **Review audit logs regularly**
   ```bash
   curl https://secrets.example.com/api/admin/audit \
     -H "Authorization: Bearer $ADMIN_TOKEN"
   ```

2. **Monitor for unusual access patterns**
   - Access from unusual IP addresses
   - Large number of secret reads
   - Access to multiple projects in a short time

3. **Set up alerts**
   - Failed authentication attempts
   - Access to production secrets from new IPs
   - Changes to user permissions

## Security Checklist

### Initial Setup
- [ ] Generate a strong master encryption key
- [ ] Set up TLS certificates (production: use a real CA)
- [ ] Generate a strong JWT secret (32+ characters)
- [ ] Set restrictive file permissions on key files
- [ ] Configure firewall rules

### Ongoing Operations
- [ ] Back up master key and database regularly
- [ ] Review audit logs weekly
- [ ] Rotate secrets quarterly (or after any breach)
- [ ] Remove departed team members immediately
- [ ] Keep server and CLI updated

### Production Hardening
- [ ] Use a reverse proxy (nginx/Caddy)
- [ ] Enable rate limiting
- [ ] Set up monitoring and alerting
- [ ] Run as a non-root user
- [ ] Use a dedicated VM or container

## Known Limitations

1. **Single master key**: All secrets share one encryption key. Consider a key-per-project approach for high-security environments.

2. **No secret versioning**: Old values are overwritten. Consider database-level backups for recovery.

3. **No hardware security module (HSM) support**: Master key is stored in a file. For high-security needs, integrate with AWS KMS, HashiCorp Vault, or similar.

4. **No multi-factor authentication**: Consider adding TOTP or WebAuthn for sensitive environments.

## Reporting Security Issues

If you discover a security vulnerability, please report it privately to your security team. Do not create public issues for security problems.
