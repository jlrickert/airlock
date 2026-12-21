package daemon

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/passwd"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/vault"
)

// UsageError makes the process exit with status 2.
type UsageError struct{ Err error }

func (e *UsageError) Error() string { return e.Err.Error() }
func (e *UsageError) Unwrap() error { return e.Err }

func usagef(format string, args ...any) error {
	return &UsageError{Err: fmt.Errorf(format, args...)}
}

// IO is the command's standard streams.
type IO struct {
	In       io.Reader
	Out, Err io.Writer
	// InFile is stdin as a file, for terminal checks and hidden prompts.
	InFile *os.File
}

func (s IO) interactive() bool {
	return s.InFile != nil && term.IsTerminal(int(s.InFile.Fd()))
}

// readSecret prompts on a terminal (twice when confirm is set) or reads
// one line from stdin when fromStdin is set.
func (s IO) readSecret(prompt string, fromStdin, confirm bool) (string, error) {
	if fromStdin {
		line, err := bufio.NewReader(s.In).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			return "", usagef("no secret on stdin")
		}
		return line, nil
	}
	if !s.interactive() {
		return "", usagef("no terminal to prompt on; pipe the secret and use the --*-stdin flag")
	}
	ask := func(p string) (string, error) {
		fmt.Fprint(s.Err, p)
		b, err := term.ReadPassword(int(s.InFile.Fd()))
		fmt.Fprintln(s.Err)
		return string(b), err
	}
	v, err := ask(prompt + ": ")
	if err != nil {
		return "", err
	}
	if confirm {
		again, err := ask("Repeat: ")
		if err != nil {
			return "", err
		}
		if again != v {
			return "", errors.New("the two entries differ")
		}
	}
	return v, nil
}

// NewCommand builds the airlockd command tree.
func NewCommand(version string, stdio IO) *cobra.Command {
	var cfgPath string
	root := &cobra.Command{
		Use:           "airlockd",
		Short:         "airlock gateway: approved scripts as MCP tools on remote servers",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetIn(stdio.In)
	root.SetOut(stdio.Out)
	root.SetErr(stdio.Err)
	root.PersistentFlags().StringVar(&cfgPath, "config", "", "config file (default $AIRLOCK_CONFIG or "+DefaultConfigPath+")")
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return &UsageError{Err: err} })

	loadCfg := func() (*Config, error) {
		p := cfgPath
		if p == "" {
			p = os.Getenv("AIRLOCK_CONFIG")
		}
		if p == "" {
			p = DefaultConfigPath
		}
		return LoadConfig(p)
	}

	// serve
	root.AddCommand(&cobra.Command{
		Use:   "serve",
		Short: "Run the gateway",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadCfg()
			if err != nil {
				return err
			}
			return Serve(cmd.Context(), cfg, Options{Version: version, Stderr: stdio.Err})
		},
	})

	// init
	var genKey bool
	initCmd := &cobra.Command{
		Use:   "init",
		Short: "Create the state file and initialize the vault from the configured secret",
		Long: "Creates state_dir and the vault. The vault secret comes from the systemd credential " +
			"airlock-vault-key, AIRLOCK_VAULT_KEY_FILE or AIRLOCK_VAULT_KEY. With --generate-key and no " +
			"secret configured, a new raw key is generated and printed once: store it as one of those sources.",
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			cfg, err := loadCfg()
			if err != nil {
				return err
			}
			return runInit(cfg, genKey, stdio)
		},
	}
	initCmd.Flags().BoolVar(&genKey, "generate-key", false, "generate and print a raw key if no secret is configured")
	root.AddCommand(initCmd)

	// config check
	configCmd := &cobra.Command{Use: "config", Short: "Configuration commands", Args: cobra.NoArgs}
	configCmd.AddCommand(&cobra.Command{
		Use:   "check",
		Short: "Check the configuration file",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			cfg, err := loadCfg()
			if err != nil {
				return err
			}
			certs, err := cfg.checkCerts()
			if err != nil {
				return err
			}
			fmt.Fprintf(stdio.Out, "config ok: listen %s, state %s, tls %v\n", cfg.API.Listen, cfg.StateDir, cfg.API.TLS != nil)
			for _, c := range certs {
				fmt.Fprintln(stdio.Out, c)
			}
			return nil
		},
	})
	root.AddCommand(configCmd)

	// owner token
	var tokName, tokExpires string
	ownerCmd := &cobra.Command{Use: "owner", Short: "Owner credentials", Args: cobra.NoArgs}
	tokenCmd := &cobra.Command{
		Use:   "token",
		Short: "Create an owner API token for the airlock CLI (shown once)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadCfg()
			if err != nil {
				return err
			}
			req := OwnerTokenRequest{Name: tokName, Expires: tokExpires}
			var res OwnerTokenResponse
			err = withAdmin(cfg, func(c *AdminClient) error {
				return c.Do(cmd.Context(), "POST", "/owner-token", req, &res)
			}, func(a admin) error {
				res, err = a.ownerToken(req)
				return err
			})
			if err != nil {
				return err
			}
			fmt.Fprintln(stdio.Out, res.Secret)
			exp := "never"
			if !res.Expires.IsZero() {
				exp = res.Expires.Format("2006-01-02 15:04 MST")
			}
			fmt.Fprintf(stdio.Err, "owner token %q created; expires %s. It is not shown again.\n", res.Name, exp)
			return nil
		},
	}
	tokenCmd.Flags().StringVar(&tokName, "name", "", "token name (default owner-<time>)")
	tokenCmd.Flags().StringVar(&tokExpires, "expires", "30d", "lifetime, e.g. 12h or 30d; 0 for never")
	ownerCmd.AddCommand(tokenCmd)

	var pwStdin bool
	setPwCmd := &cobra.Command{
		Use:   "set-password",
		Short: "Set the password for the web GUI",
		Long: "Sets the owner's web GUI password. Web sessions end" +
			", TOTP (sealed under the old password) is turned off" +
			", and passkeys are kept" +
			".",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadCfg()
			if err != nil {
				return err
			}
			pw, err := stdio.readSecret("New password", pwStdin, true)
			if err != nil {
				return err
			}
			if err := passwd.Check(pw); err != nil {
				return usagef("%v", err)
			}
			err = withAdmin(cfg, func(c *AdminClient) error {
				return c.Do(cmd.Context(), "POST", "/owner/password", PasswordRequest{Password: pw}, nil)
			}, func(a admin) error { return a.setPassword(pw) })
			if err != nil {
				return err
			}
			fmt.Fprintln(stdio.Err, "password set; TOTP is off and web sessions have ended")
			return nil
		},
	}
	setPwCmd.Flags().BoolVar(&pwStdin, "password-stdin", false, "read the password from stdin")
	ownerCmd.AddCommand(setPwCmd)

	ownerCmd.AddCommand(&cobra.Command{
		Use:   "reset-factors",
		Short: "Break glass: remove passkeys and TOTP and turn password login back on",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadCfg()
			if err != nil {
				return err
			}
			err = withAdmin(cfg, func(c *AdminClient) error {
				return c.Do(cmd.Context(), "POST", "/owner/reset-factors", nil, nil)
			}, func(a admin) error { return a.resetFactors() })
			if err != nil {
				return err
			}
			fmt.Fprintln(stdio.Err, "passkeys and TOTP removed; password login is on; web sessions have ended")
			return nil
		},
	})
	root.AddCommand(ownerCmd)

	// vault
	vaultCmd := &cobra.Command{Use: "vault", Short: "Vault commands", Args: cobra.NoArgs}
	vaultCmd.AddCommand(&cobra.Command{
		Use:   "genkey",
		Short: "Print a new random raw vault key",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			fmt.Fprintln(stdio.Out, vault.GenerateKey())
			return nil
		},
	})
	var newStdin, newGen bool
	rekeyCmd := &cobra.Command{
		Use:   "rekey",
		Short: "Wrap the vault's data key with a new secret",
		Long: "Re-wraps the vault's data key; stored secrets are not re-encrypted. Afterwards replace the " +
			"configured secret source with the new secret before airlockd restarts.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadCfg()
			if err != nil {
				return err
			}
			var secret string
			switch {
			case newGen && newStdin:
				return usagef("use --generate-key or --new-secret-stdin, not both")
			case newGen:
				secret = vault.GenerateKey()
			default:
				if secret, err = stdio.readSecret("New vault secret", newStdin, true); err != nil {
					return err
				}
			}
			var res RekeyResponse
			err = withAdmin(cfg, func(c *AdminClient) error {
				return c.Do(cmd.Context(), "POST", "/vault/rekey", SecretRequest{Secret: secret}, &res)
			}, func(a admin) error {
				if err := unlockDirect(a, stdio); err != nil {
					return err
				}
				res, err = a.rekey(secret)
				return err
			})
			if err != nil {
				return err
			}
			if newGen {
				fmt.Fprintln(stdio.Out, secret)
			}
			fmt.Fprintf(stdio.Err, "vault rekeyed (%s). Update the secret source before airlockd restarts.\n", res.KDF)
			return nil
		},
	}
	rekeyCmd.Flags().BoolVar(&newStdin, "new-secret-stdin", false, "read the new secret from stdin")
	rekeyCmd.Flags().BoolVar(&newGen, "generate-key", false, "generate a new raw key and print it")
	vaultCmd.AddCommand(rekeyCmd)
	root.AddCommand(vaultCmd)
	root.AddCommand(backupCmd(loadCfg, stdio), statusCmd(loadCfg, stdio))

	root.AddCommand(&cobra.Command{
		Use:   "version",
		Short: "Print the version",
		Args:  cobra.NoArgs,
		Run:   func(_ *cobra.Command, _ []string) { fmt.Fprintln(stdio.Out, "airlockd", version) },
	})
	return root
}

// withAdmin runs viaSocket against a running daemon, or direct against
// the state file when none is running.
func withAdmin(cfg *Config, viaSocket func(*AdminClient) error, direct func(admin) error) error {
	c, err := DialAdmin(cfg.SocketPath())
	if err == nil {
		return viaSocket(c)
	}
	if !errors.Is(err, ErrNotRunning) {
		return err
	}
	st, err := store.Open(cfg.DBPath())
	if err != nil {
		return err
	}
	defer st.Close()
	vs := &vault.State{}
	defer vs.Set(nil)
	// The change is recorded where the daemon records: in the audit
	// file, when there is one.
	var events *audit.Log
	if cfg.AuditLog != "" {
		f, err := openAuditFile(cfg.AuditLog)
		if err != nil {
			return fmt.Errorf("audit log: %w", err)
		}
		defer func() { _ = f.Close() }()
		events = audit.NewLog(slog.NewJSONHandler(f, nil).WithAttrs([]slog.Attr{slog.String("log", "audit")}))
	}
	return direct(newAdmin(st, vs, events, newLogger(io.Discard, "error"), nil))
}

// unlockDirect unlocks the vault from the configured source, or by prompt.
func unlockDirect(a admin, stdio IO) error {
	h, err := a.st.VaultHeader()
	if err != nil {
		return err
	}
	if h == nil {
		return errors.New("the vault is not initialized; run airlockd init")
	}
	s, _, err := vault.LoadSecret()
	if errors.Is(err, vault.ErrNoSecret) {
		v, perr := stdio.readSecret("Current vault secret", false, false)
		if perr != nil {
			return perr
		}
		s = vault.ParseSecret([]byte(v))
	} else if err != nil {
		return err
	}
	defer s.Wipe()
	k, err := vault.Unlock(h, s)
	if err != nil {
		return err
	}
	a.vs.Set(k)
	return nil
}

func runInit(cfg *Config, genKey bool, stdio IO) error {
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return err
	}
	if c, err := DialAdmin(cfg.SocketPath()); err == nil && c != nil {
		return errors.New("airlockd is running; init is only for a new state folder")
	}
	st, err := store.Open(cfg.DBPath())
	if err != nil {
		return err
	}
	defer st.Close()
	if h, err := st.VaultHeader(); err != nil {
		return err
	} else if h != nil {
		return fmt.Errorf("the vault in %s is already initialized", cfg.DBPath())
	}
	secret, source, err := vault.LoadSecret()
	generated := ""
	switch {
	case errors.Is(err, vault.ErrNoSecret) && genKey:
		generated = vault.GenerateKey()
		secret, source = vault.ParseSecret([]byte(generated)), "generated"
	case errors.Is(err, vault.ErrNoSecret):
		return usagef("no vault secret configured: set the systemd credential %s, %s or %s, or pass --generate-key",
			vault.CredentialName, vault.EnvKeyFile, vault.EnvKey)
	case err != nil:
		return err
	}
	defer secret.Wipe()
	h, k, err := vault.Init(secret)
	if err != nil {
		return err
	}
	k.Close()
	if err := st.InitVault(h); err != nil {
		return err
	}
	if generated != "" {
		fmt.Fprintln(stdio.Out, generated)
		fmt.Fprintln(stdio.Err, "Vault key printed above. It is not stored anywhere; save it as the systemd credential "+
			vault.CredentialName+" or in the file named by "+vault.EnvKeyFile+" (mode 0600).")
	}
	fmt.Fprintf(stdio.Err, "initialized %s (vault: %s, secret from %s)\n", cfg.DBPath(), h.KDF, source)
	fmt.Fprintln(stdio.Err, "next: airlockd serve, then airlockd owner token for the airlock CLI")
	return nil
}
