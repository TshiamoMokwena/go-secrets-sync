// Secrets CLI
//
// A command-line tool for managing secrets securely across your development team.
// This tool communicates with the Secrets Manager server to store, retrieve,
// and sync environment variables without committing them to version control.
//
// Usage:
//
//	secrets <command> [arguments]
//
// Commands:
//
//	login      Authenticate with the secrets server
//	logout     Clear stored credentials
//	list       List projects or secrets
//	get        Retrieve a secret value
//	set        Store a secret value
//	delete     Remove a secret
//	sync       Generate a .env file from project secrets
//	config     Configure CLI settings
//
// Examples:
//
//	secrets login
//	secrets list
//	secrets get backend-dev DB_PASSWORD
//	secrets set backend-dev DB_PASSWORD "supersecret"
//	secrets sync backend-dev --output .env
package main

import (
	"bufio"
	"fmt"
	"os"
	"sort"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
	"github.com/team/secrets-manager/internal/client/api"
	"github.com/team/secrets-manager/internal/client/config"
	"github.com/team/secrets-manager/internal/client/keyring"
	"golang.org/x/term"
)

var (
	cfg       *config.Config
	serverURL string
	insecure  bool
)

func main() {
	// Load configuration
	var err error
	cfg, err = config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Warning: failed to load config: %v\n", err)
		cfg = config.Default()
	}

	rootCmd := &cobra.Command{
		Use:   "secrets",
		Short: "Manage secrets securely across your team",
		Long: `Secrets CLI - Secure secrets management for development teams.

Store, retrieve, and sync environment variables without committing them to Git.
All secrets are encrypted at rest and transmitted securely over HTTPS.`,
	}

	// Global flags
	rootCmd.PersistentFlags().StringVar(&serverURL, "server", cfg.Server.URL, "Secrets server URL")
	rootCmd.PersistentFlags().BoolVar(&insecure, "insecure", cfg.Server.InsecureSkipTLS, "Skip TLS verification (not recommended)")

	// Add commands
	rootCmd.AddCommand(loginCmd())
	rootCmd.AddCommand(logoutCmd())
	rootCmd.AddCommand(listCmd())
	rootCmd.AddCommand(getCmd())
	rootCmd.AddCommand(setCmd())
	rootCmd.AddCommand(deleteCmd())
	rootCmd.AddCommand(syncCmd())
	rootCmd.AddCommand(configCmd())

	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

// getClient creates an API client with credentials loaded.
func getClient() (*api.Client, error) {
	client := api.NewClient(serverURL, insecure)
	if err := client.WithCredentials(); err != nil {
		return nil, err
	}
	return client, nil
}

// ============================================================
// Login Command
// ============================================================

func loginCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "login",
		Short: "Authenticate with the secrets server",
		Long: `Authenticate with the secrets server and store credentials securely.

Your credentials are stored in your OS keychain (Windows Credential Manager,
macOS Keychain, or Linux Secret Service) for secure access.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			client := api.NewClient(serverURL, insecure)

			// Check server connectivity
			if err := client.Health(); err != nil {
				return fmt.Errorf("cannot connect to server at %s: %v", serverURL, err)
			}

			// Get username
			reader := bufio.NewReader(os.Stdin)
			fmt.Print("Username: ")
			username, _ := reader.ReadString('\n')
			username = strings.TrimSpace(username)

			// Get password (hidden input)
			fmt.Print("Password: ")
			passwordBytes, err := term.ReadPassword(int(syscall.Stdin))
			if err != nil {
				return fmt.Errorf("failed to read password: %v", err)
			}
			fmt.Println() // New line after hidden input
			password := string(passwordBytes)

			// Attempt login
			if err := client.Login(username, password); err != nil {
				return fmt.Errorf("login failed: %v", err)
			}

			fmt.Println("✓ Logged in successfully")
			fmt.Printf("  Server: %s\n", serverURL)
			fmt.Printf("  User: %s\n", username)

			return nil
		},
	}
}

// ============================================================
// Logout Command
// ============================================================

func logoutCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "Clear stored credentials",
		Long:  `Log out from the secrets server and remove stored credentials.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			client := api.NewClient(serverURL, insecure)
			_ = client.WithCredentials() // Ignore error, we're logging out anyway

			if err := client.Logout(); err != nil {
				return fmt.Errorf("logout failed: %v", err)
			}

			fmt.Println("✓ Logged out successfully")
			return nil
		},
	}
}

// ============================================================
// List Command
// ============================================================

func listCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list [project]",
		Short: "List projects or secrets in a project",
		Long: `List all accessible projects, or list all secrets in a specific project.

Examples:
  secrets list              # List all projects
  secrets list backend-dev  # List secrets in backend-dev project`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := getClient()
			if err != nil {
				return err
			}

			if len(args) == 0 {
				// List projects
				projects, err := client.ListProjects()
				if err != nil {
					return fmt.Errorf("failed to list projects: %v", err)
				}

				if len(projects) == 0 {
					fmt.Println("No projects found. Ask an admin to grant you access.")
					return nil
				}

				fmt.Println("Projects:")
				for _, p := range projects {
					access := p.AccessLevel
					if access == "" {
						access = "admin"
					}
					fmt.Printf("  %-20s [%s] %s\n", p.Name, access, p.Description)
				}
				return nil
			}

			// List secrets in project
			project := args[0]
			resp, err := client.ListSecrets(project)
			if err != nil {
				return fmt.Errorf("failed to list secrets: %v", err)
			}

			if len(resp.Secrets) == 0 {
				fmt.Printf("No secrets in project '%s'\n", project)
				return nil
			}

			fmt.Printf("Secrets in %s:\n", project)
			for _, s := range resp.Secrets {
				fmt.Printf("  %-30s (updated by %s)\n", s.Key, s.CreatedBy)
			}
			return nil
		},
	}
}

// ============================================================
// Get Command
// ============================================================

func getCmd() *cobra.Command {
	var outputFormat string

	cmd := &cobra.Command{
		Use:   "get <project> [key]",
		Short: "Retrieve a secret value",
		Long: `Retrieve one or all secret values from a project.

Examples:
  secrets get backend-dev DB_PASSWORD      # Get single secret
  secrets get backend-dev                  # Get all secrets (json format)
  secrets get backend-dev --format env     # Get all secrets (env format)`,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := getClient()
			if err != nil {
				return err
			}

			project := args[0]

			if len(args) == 1 {
				// Get all secrets
				resp, err := client.GetAllSecrets(project)
				if err != nil {
					return fmt.Errorf("failed to get secrets: %v", err)
				}

				if len(resp.Secrets) == 0 {
					fmt.Printf("No secrets in project '%s'\n", project)
					return nil
				}

				// Sort keys for consistent output
				keys := make([]string, 0, len(resp.Secrets))
				for k := range resp.Secrets {
					keys = append(keys, k)
				}
				sort.Strings(keys)

				switch outputFormat {
				case "env":
					for _, k := range keys {
						fmt.Printf("%s=%s\n", k, resp.Secrets[k])
					}
				default:
					for _, k := range keys {
						fmt.Printf("%s=%s\n", k, resp.Secrets[k])
					}
				}
				return nil
			}

			// Get single secret
			key := args[1]
			resp, err := client.GetSecret(project, key)
			if err != nil {
				return fmt.Errorf("failed to get secret: %v", err)
			}

			fmt.Print(resp.Value)
			return nil
		},
	}

	cmd.Flags().StringVarP(&outputFormat, "format", "f", "env", "Output format (env, json)")
	return cmd
}

// ============================================================
// Set Command
// ============================================================

func setCmd() *cobra.Command {
	var fromEnvFile string

	cmd := &cobra.Command{
		Use:   "set <project> <key> <value>",
		Short: "Store a secret value",
		Long: `Store a secret value in a project.

Examples:
  secrets set backend-dev DB_PASSWORD "mysecret"
  secrets set backend-dev --from-env .env.local  # Import from file`,
		Args: cobra.RangeArgs(1, 3),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := getClient()
			if err != nil {
				return err
			}

			project := args[0]

			// Import from file
			if fromEnvFile != "" {
				return importEnvFile(client, project, fromEnvFile)
			}

			if len(args) < 3 {
				return fmt.Errorf("key and value are required, or use --from-env to import from file")
			}

			key := args[1]
			value := args[2]

			if err := client.SetSecret(project, key, value); err != nil {
				return fmt.Errorf("failed to set secret: %v", err)
			}

			fmt.Printf("✓ Set %s in %s\n", key, project)
			return nil
		},
	}

	cmd.Flags().StringVar(&fromEnvFile, "from-env", "", "Import secrets from an env file")
	return cmd
}

func importEnvFile(client *api.Client, project, filePath string) error {
	file, err := os.Open(filePath)
	if err != nil {
		return fmt.Errorf("failed to open env file: %v", err)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	count := 0

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())

		// Skip comments and empty lines
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Parse KEY=VALUE
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}

		key := strings.TrimSpace(parts[0])
		value := strings.TrimSpace(parts[1])

		// Remove surrounding quotes if present
		if len(value) >= 2 {
			if (value[0] == '"' && value[len(value)-1] == '"') ||
				(value[0] == '\'' && value[len(value)-1] == '\'') {
				value = value[1 : len(value)-1]
			}
		}

		if err := client.SetSecret(project, key, value); err != nil {
			fmt.Printf("✗ Failed to set %s: %v\n", key, err)
			continue
		}

		fmt.Printf("✓ Set %s\n", key)
		count++
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("error reading env file: %v", err)
	}

	fmt.Printf("\nImported %d secrets to %s\n", count, project)
	return nil
}

// ============================================================
// Delete Command
// ============================================================

func deleteCmd() *cobra.Command {
	var force bool

	cmd := &cobra.Command{
		Use:   "delete <project> <key>",
		Short: "Remove a secret",
		Long: `Remove a secret from a project.

Examples:
  secrets delete backend-dev OLD_API_KEY`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := getClient()
			if err != nil {
				return err
			}

			project := args[0]
			key := args[1]

			// Confirm deletion unless --force
			if !force {
				reader := bufio.NewReader(os.Stdin)
				fmt.Printf("Delete '%s' from '%s'? [y/N]: ", key, project)
				response, _ := reader.ReadString('\n')
				response = strings.TrimSpace(strings.ToLower(response))
				if response != "y" && response != "yes" {
					fmt.Println("Cancelled")
					return nil
				}
			}

			if err := client.DeleteSecret(project, key); err != nil {
				return fmt.Errorf("failed to delete secret: %v", err)
			}

			fmt.Printf("✓ Deleted %s from %s\n", key, project)
			return nil
		},
	}

	cmd.Flags().BoolVarP(&force, "force", "f", false, "Skip confirmation prompt")
	return cmd
}

// ============================================================
// Sync Command
// ============================================================

func syncCmd() *cobra.Command {
	var outputFile string

	cmd := &cobra.Command{
		Use:   "sync <project>",
		Short: "Generate a .env file from project secrets",
		Long: `Download all secrets from a project and write them to a .env file.

This is the recommended way to populate your local development environment
with the latest secrets before starting your application.

Examples:
  secrets sync backend-dev                  # Write to .env
  secrets sync backend-dev --output .env.local`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := getClient()
			if err != nil {
				return err
			}

			project := args[0]

			resp, err := client.GetAllSecrets(project)
			if err != nil {
				return fmt.Errorf("failed to get secrets: %v", err)
			}

			if len(resp.Secrets) == 0 {
				fmt.Printf("No secrets in project '%s'\n", project)
				return nil
			}

			// Sort keys for consistent output
			keys := make([]string, 0, len(resp.Secrets))
			for k := range resp.Secrets {
				keys = append(keys, k)
			}
			sort.Strings(keys)

			// Build env file content
			var builder strings.Builder
			builder.WriteString("# Generated by secrets-manager\n")
			builder.WriteString(fmt.Sprintf("# Project: %s\n", project))
			builder.WriteString("# Do not commit this file to version control!\n\n")

			for _, k := range keys {
				// Quote values that contain spaces or special chars
				value := resp.Secrets[k]
				if strings.ContainsAny(value, " \t\n\"'$#") {
					value = fmt.Sprintf("\"%s\"", strings.ReplaceAll(value, "\"", "\\\""))
				}
				builder.WriteString(fmt.Sprintf("%s=%s\n", k, value))
			}

			content := builder.String()

			// Write to file or stdout
			if outputFile == "-" {
				fmt.Print(content)
				return nil
			}

			if err := os.WriteFile(outputFile, []byte(content), 0600); err != nil {
				return fmt.Errorf("failed to write env file: %v", err)
			}

			fmt.Printf("✓ Synced %d secrets to %s\n", len(resp.Secrets), outputFile)

			// Remind about .gitignore
			fmt.Println("\n⚠️  Remember to add this file to .gitignore!")
			return nil
		},
	}

	cmd.Flags().StringVarP(&outputFile, "output", "o", ".env", "Output file path (use - for stdout)")
	return cmd
}

// ============================================================
// Config Command
// ============================================================

func configCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Configure CLI settings",
		Long:  `View or modify CLI configuration settings.`,
	}

	// Subcommand: config show
	cmd.AddCommand(&cobra.Command{
		Use:   "show",
		Short: "Show current configuration",
		RunE: func(cmd *cobra.Command, args []string) error {
			fmt.Printf("Server URL: %s\n", cfg.Server.URL)
			fmt.Printf("Skip TLS Verification: %v\n", cfg.Server.InsecureSkipTLS)
			fmt.Printf("Default Project: %s\n", cfg.Default.Project)
			fmt.Printf("\nConfig Location: %s\n", config.GetConfigDir())

			// Show credential status
			creds, err := keyring.Load()
			if err != nil {
				fmt.Println("\nCredentials: Not logged in")
			} else {
				fmt.Printf("\nCredentials: Logged in (server: %s)\n", creds.ServerURL)
			}

			return nil
		},
	})

	// Subcommand: config set-server
	cmd.AddCommand(&cobra.Command{
		Use:   "set-server <url>",
		Short: "Set the default server URL",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg.Server.URL = args[0]
			if err := cfg.Save(); err != nil {
				return fmt.Errorf("failed to save config: %v", err)
			}
			fmt.Printf("✓ Server URL set to: %s\n", args[0])
			return nil
		},
	})

	// Subcommand: config set-default-project
	cmd.AddCommand(&cobra.Command{
		Use:   "set-default-project <project>",
		Short: "Set the default project",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg.Default.Project = args[0]
			if err := cfg.Save(); err != nil {
				return fmt.Errorf("failed to save config: %v", err)
			}
			fmt.Printf("✓ Default project set to: %s\n", args[0])
			return nil
		},
	})

	return cmd
}
