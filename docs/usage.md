# Developer Usage Guide

This guide covers daily usage of the Secrets Manager CLI for developers.

## Getting Started

### 1. Install the CLI

Download the appropriate binary for your platform from your team's distribution channel, then add it to your PATH.

### 2. Configure Server URL

```bash
secrets config set-server https://secrets.yourcompany.com:8443
```

### 3. Log In

```bash
secrets login
```

Enter your username and password when prompted. Credentials are stored securely in your OS keychain.

## Common Workflows

### View Available Projects

```bash
secrets list
```

Output:
```
Projects:
  backend-dev        [write] Development backend secrets
  backend-prod       [read]  Production backend secrets  
  frontend-dev       [write] Development frontend secrets
```

### View Secrets in a Project

```bash
secrets list backend-dev
```

Output:
```
Secrets in backend-dev:
  API_KEY                        (updated by alice)
  DATABASE_URL                   (updated by bob)
  REDIS_URL                      (updated by alice)
```

### Get a Single Secret

```bash
# Print to stdout (useful for piping)
secrets get backend-dev API_KEY
```

### Get All Secrets

```bash
# Print all secrets as KEY=VALUE
secrets get backend-dev
```

### Set a Secret

```bash
secrets set backend-dev NEW_API_KEY "sk-abc123xyz"
```

### Delete a Secret

```bash
secrets delete backend-dev OLD_API_KEY
```

## Syncing to .env Files

The most common workflow is syncing secrets to a local `.env` file before starting your application:

```bash
# Sync to .env (default)
secrets sync backend-dev

# Sync to a custom file
secrets sync backend-dev --output .env.local

# Output to stdout (for piping)
secrets sync backend-dev --output -
```

### Recommended Workflow

Add to your project's `package.json` or `Makefile`:

```json
{
  "scripts": {
    "predev": "secrets sync backend-dev",
    "dev": "node server.js"
  }
}
```

```makefile
.PHONY: dev
dev: sync
	go run ./cmd/server

.PHONY: sync
sync:
	secrets sync backend-dev
```

### .gitignore

**Always** add `.env` files to `.gitignore`:

```gitignore
# Environment files (secrets - do not commit!)
.env
.env.local
.env.*.local
```

## Importing Existing .env Files

If you're migrating from a local `.env` file:

```bash
secrets set backend-dev --from-env .env.local
```

This reads the file and uploads each key-value pair to the server.

## Working with Multiple Projects

### Typical Project Structure

| Project Name | Environment | Description |
|--------------|-------------|-------------|
| backend-dev | Development | Local/development backend secrets |
| backend-staging | Staging | Staging/QA backend secrets |
| backend-prod | Production | Production backend secrets |
| frontend-dev | Development | Frontend development secrets |
| frontend-prod | Production | Frontend production secrets |

### Switching Between Projects

```bash
# Sync development secrets
secrets sync backend-dev

# Later, sync staging for testing
secrets sync backend-staging --output .env.staging
```

## Using in CI/CD

### API Keys for Automation

Generate an API key for CI/CD pipelines:

```bash
# Create API key (never expires)
secrets login  # as yourself first
# Then ask admin to create a service account

# Using API key in scripts
curl -H "X-API-Key: sm_abc123..." https://secrets.example.com/api/projects/backend-prod/secrets
```

### GitHub Actions Example

```yaml
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - name: Download Secrets
        run: |
          curl -H "X-API-Key: ${{ secrets.SECRETS_API_KEY }}" \
            https://secrets.yourcompany.com/api/projects/backend-prod/secrets/all \
            | jq -r '.secrets | to_entries[] | "\(.key)=\(.value)"' > .env
```

## CLI Commands Reference

| Command | Description |
|---------|-------------|
| `secrets login` | Authenticate with the server |
| `secrets logout` | Clear stored credentials |
| `secrets list` | List accessible projects |
| `secrets list <project>` | List secrets in a project |
| `secrets get <project> [key]` | Get one or all secrets |
| `secrets set <project> <key> <value>` | Set a secret |
| `secrets set <project> --from-env <file>` | Import from .env file |
| `secrets delete <project> <key>` | Delete a secret |
| `secrets sync <project>` | Generate .env file |
| `secrets config show` | Show current configuration |
| `secrets config set-server <url>` | Set server URL |
| `secrets config set-default-project <name>` | Set default project |

## Tips & Tricks

### Shell Completion

```bash
# Bash
secrets completion bash > /etc/bash_completion.d/secrets

# Zsh
secrets completion zsh > ~/.zsh/completions/_secrets
```

### Using Secrets in Commands

```bash
# Use a secret as an environment variable
export DB_PASSWORD=$(secrets get backend-dev DB_PASSWORD)

# Or inline
DB_PASSWORD=$(secrets get backend-dev DB_PASSWORD) ./run-migration.sh
```

### Quick Secret Lookup

```bash
# Add to your .bashrc/.zshrc
function sec() {
  secrets get "$1" "$2" | tr -d '\n' | pbcopy  # macOS
  # secrets get "$1" "$2" | tr -d '\n' | xclip -selection c  # Linux
  echo "Copied to clipboard"
}

# Use: sec backend-dev API_KEY
```

## Troubleshooting

### "Not logged in" error

```bash
secrets login
```

### "Access denied" error

You don't have access to this project. Ask an admin to grant you access.

### "Cannot connect to server" error

1. Check your internet connection
2. Verify the server URL: `secrets config show`
3. Try: `curl https://your-server/health -k`

### Token expired

The CLI automatically refreshes tokens. If you still see errors, re-login:

```bash
secrets logout
secrets login
```
