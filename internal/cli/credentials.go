package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/spf13/cobra"

	"github.com/jlrickert/airlock/internal/bundle"
	"github.com/jlrickert/airlock/internal/client"
	"github.com/jlrickert/airlock/internal/sshkey"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

// credentialFileItem is one entry of a plain credential import file.
// Paths are relative to the import file.
type credentialFileItem struct {
	Name           string `json:"name"`
	Type           string `json:"type"` // ssh_key or password
	KeyFile        string `json:"key_file,omitempty"`
	PassphraseFile string `json:"passphrase_file,omitempty"`
	User           string `json:"user,omitempty"`
	Password       string `json:"password,omitempty"`
	PasswordFile   string `json:"password_file,omitempty"`
}

func credentialCmd(a *App) *cobra.Command {
	c := noun("credential", "Login credentials in the vault (SSH keys and passwords)")

	c.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List credentials",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var cs []store.Credential
			if err := a.call(cmd.Context(), "GET", "/credentials", nil, &cs); err != nil {
				return err
			}
			return a.show(cs, func() {
				var rows [][]string
				for _, c := range cs {
					rows = append(rows, []string{c.Name, c.Kind, orDash(c.User), orDash(c.Fingerprint)})
				}
				a.table([]string{"NAME", "KIND", "USER", "FINGERPRINT"}, rows)
			})
		},
	})

	c.AddCommand(&cobra.Command{
		Use:   "show NAME",
		Short: "Show a credential's public part (never the secret)",
		Args:  nameArg(resourceNameRe, "credential"),
		RunE: func(cmd *cobra.Command, args []string) error {
			var cr store.Credential
			if err := a.call(cmd.Context(), "GET", client.Path("credentials", args[0]), nil, &cr); err != nil {
				return err
			}
			return a.show(cr, func() { a.showCredential(cr) })
		},
	})

	var kind, keyFile, user string
	var keyPassStdin, pwStdin bool
	create := &cobra.Command{
		Use:   "create NAME --type ssh_key|password",
		Short: "Store a credential in the vault: an SSH key or a password",
		Long: `Stores a credential in the vault. --type says which:

  ssh_key   an ed25519 key made in the vault, whose public key is printed;
            or, with --file, an existing OpenSSH private key.
  password  a login user (--user) and password, from a prompt or stdin.`,
		Args: nameArg(resourceNameRe, "credential"),
		RunE: func(cmd *cobra.Command, args []string) error {
			only := map[string][]string{
				store.CredentialSSHKey:   {"file", "passphrase-stdin"},
				store.CredentialPassword: {"user", "password-stdin"},
			}
			allowed, ok := only[kind]
			if !ok {
				return usagef("--type must be ssh_key or password")
			}
			for _, flags := range only {
				for _, f := range flags {
					if cmd.Flags().Changed(f) && !slices.Contains(allowed, f) {
						return usagef("--%s is not for --type %s", f, kind)
					}
				}
			}
			req := wire.CredentialCreate{Name: args[0], Kind: kind}
			switch kind {
			case store.CredentialSSHKey:
				if keyFile == "" {
					if keyPassStdin {
						return usagef("--passphrase-stdin is for a key read with --file")
					}
					req.Generate = true
					break
				}
				pem, err := readFile(keyFile)
				if err != nil {
					return err
				}
				defer clear(pem)
				if req.Passphrase, err = a.keyPassphrase(pem, keyFile, keyPassStdin); err != nil {
					return err
				}
				req.PrivateKey = string(pem)
			case store.CredentialPassword:
				if user == "" {
					return usagef("--user USER is required")
				}
				pw, err := a.readSecret("Password", "--password-stdin", pwStdin, true)
				if err != nil {
					return err
				}
				req.User, req.Password = user, pw
			}
			defer func() { req.PrivateKey, req.Password, req.Passphrase = "", "", "" }()
			var cr store.Credential
			if err := a.call(cmd.Context(), "POST", "/credentials", req, &cr); err != nil {
				return err
			}
			if a.jsonOut {
				return a.printJSON(cr)
			}
			switch {
			case req.Generate:
				fmt.Fprintf(a.Err, "created %s (%s); public key:\n", cr.Name, cr.Fingerprint)
				fmt.Fprintln(a.Out, cr.PublicKey)
			case cr.Fingerprint != "":
				fmt.Fprintf(a.Err, "stored %s (%s)\n", cr.Name, cr.Fingerprint)
			default:
				fmt.Fprintf(a.Err, "stored %s\n", cr.Name)
			}
			return nil
		},
	}
	create.Flags().StringVar(&kind, "type", "", "ssh_key or password")
	create.Flags().StringVar(&keyFile, "file", "", "ssh_key: an existing private key file, instead of making one")
	create.Flags().BoolVar(&keyPassStdin, "passphrase-stdin", false, "ssh_key: read the key file's passphrase from stdin")
	create.Flags().StringVar(&user, "user", "", "password: the login user")
	create.Flags().BoolVar(&pwStdin, "password-stdin", false, "password: read the password from stdin")
	_ = create.RegisterFlagCompletionFunc("type", cobra.FixedCompletions(
		[]string{store.CredentialSSHKey, store.CredentialPassword}, cobra.ShellCompDirectiveNoFileComp))
	c.AddCommand(create)

	c.AddCommand(&cobra.Command{
		Use:   "delete NAME",
		Short: "Delete a credential (refused while a connection uses it)",
		Args:  nameArg(resourceNameRe, "credential"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.call(cmd.Context(), "DELETE", client.Path("credentials", args[0]), nil, nil); err != nil {
				return err
			}
			fmt.Fprintf(a.Err, "deleted credential %s\n", args[0])
			return nil
		},
	})

	var impFile string
	var impPassStdin, impReplace bool
	imp := &cobra.Command{
		Use:   "import",
		Short: "Add many credentials from a JSON list or an encrypted bundle (all or nothing)",
		Long: `Add many credentials at once. FILE is either an encrypted bundle from
"airlock credential export", or a JSON list like:

  [{"name": "web-key", "type": "ssh_key", "key_file": "./id_ed25519", "passphrase_file": "./pass"},
   {"name": "db", "type": "password", "user": "app", "password_file": "./db.pw"}]

key_file, passphrase_file and password_file are relative to FILE. Existing
names are refused unless --replace is given.`,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if impFile == "" {
				return usagef("--file FILE is required")
			}
			data, err := readFile(impFile)
			if err != nil {
				return err
			}
			defer clear(data)
			req := wire.CredentialImport{Replace: impReplace}
			if isBundle(data) {
				req.Bundle = data
				if req.Passphrase, err = a.readSecret("Bundle passphrase", "--bundle-passphrase-stdin", impPassStdin, false); err != nil {
					return err
				}
			} else {
				if impPassStdin {
					return usagef("--bundle-passphrase-stdin is only for bundles; %s is a plain list", impFile)
				}
				if req.Items, err = loadCredentialList(impFile, data); err != nil {
					return err
				}
				defer func() {
					for i := range req.Items {
						req.Items[i].PrivateKey, req.Items[i].Password, req.Items[i].Passphrase = "", "", ""
					}
				}()
			}
			var sum wire.ImportSummary
			if err := a.call(cmd.Context(), "POST", "/credentials/import", req, &sum); err != nil {
				return err
			}
			return a.show(sum, func() { a.showImport(sum) })
		},
	}
	imp.Flags().StringVar(&impFile, "file", "", "JSON list or bundle")
	imp.Flags().BoolVar(&impPassStdin, "bundle-passphrase-stdin", false, "read the bundle passphrase from stdin")
	imp.Flags().BoolVar(&impReplace, "replace", false, "replace credentials that already exist")
	c.AddCommand(imp)

	var expFile string
	var expNames []string
	var expPassStdin bool
	exp := &cobra.Command{
		Use:   "export",
		Short: "Write credentials to an encrypted bundle (never plaintext)",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if expFile == "" {
				return usagef("--file FILE is required")
			}
			if _, err := os.Lstat(expFile); err == nil {
				return usagef("%s already exists; choose a new file", expFile)
			}
			pass, err := a.readSecret("Bundle passphrase", "--bundle-passphrase-stdin", expPassStdin, true)
			if err != nil {
				return err
			}
			if len(pass) < bundle.MinPassphrase {
				return usagef("the bundle passphrase needs at least %d characters", bundle.MinPassphrase)
			}
			var raw json.RawMessage
			if err := a.call(cmd.Context(), "POST", "/credentials/export", wire.CredentialExport{Names: expNames, Passphrase: pass}, &raw); err != nil {
				return err
			}
			f, err := os.OpenFile(expFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- user-named file
			if err != nil {
				return err
			}
			if _, err := f.Write(append(raw, '\n')); err != nil {
				_ = f.Close()
				return err
			}
			if err := f.Close(); err != nil {
				return err
			}
			fmt.Fprintf(a.Err, "wrote encrypted bundle %s\n", expFile)
			return nil
		},
	}
	exp.Flags().StringVar(&expFile, "file", "", "bundle file to create (mode 0600)")
	exp.Flags().StringArrayVar(&expNames, "name", nil, "credential to export (repeatable; default all)")
	exp.Flags().BoolVar(&expPassStdin, "bundle-passphrase-stdin", false, "read the bundle passphrase from stdin")
	c.AddCommand(exp)
	return c
}

// keyPassphrase returns the passphrase a key needs: none for a plain key,
// otherwise from stdin or a prompt. It checks the key locally first, so a
// typo is caught before anything is sent.
func (a *App) keyPassphrase(pem []byte, file string, fromStdin bool) (string, error) {
	if !fromStdin {
		_, err := sshkey.Parse(pem, nil)
		switch {
		case err == nil:
			return "", nil
		case errors.Is(err, sshkey.ErrInvalid):
			return "", &ExitErr{Code: ExitError, Err: fmt.Errorf("%s: not a usable private key", file)}
		case !errors.Is(err, sshkey.ErrPassphrase):
			return "", err
		}
	}
	pass, err := a.readSecret("Key passphrase", "--passphrase-stdin", fromStdin, false)
	if err != nil {
		return "", err
	}
	if _, err := sshkey.Parse(pem, []byte(pass)); err != nil {
		return "", &ExitErr{Code: ExitError, Err: fmt.Errorf("%s: %w", file, err)}
	}
	return pass, nil
}

func isBundle(data []byte) bool {
	var probe struct {
		Format string `json:"format"`
	}
	return bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) &&
		json.Unmarshal(data, &probe) == nil && probe.Format == bundle.Format
}

// loadCredentialList reads a plain import list and the files it names.
func loadCredentialList(path string, data []byte) ([]wire.CredentialCreate, error) {
	var items []credentialFileItem
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&items); err != nil {
		return nil, &ExitErr{Code: ExitError, Err: fmt.Errorf("%s: %w", path, err)}
	}
	if len(items) == 0 {
		return nil, usagef("%s lists no credentials", path)
	}
	base := filepath.Dir(path)
	rel := func(p string) string {
		if filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(base, p)
	}
	readTrim := func(p string) (string, error) {
		b, err := readFile(rel(p))
		if err != nil {
			return "", err
		}
		return string(bytes.TrimRight(b, "\r\n")), nil
	}
	out := make([]wire.CredentialCreate, 0, len(items))
	for _, it := range items {
		where := fmt.Sprintf("%s: %s", path, it.Name)
		if !resourceNameRe.MatchString(it.Name) {
			return nil, usagef("%s: credential name %q must match %s", path, it.Name, resourceNameRe)
		}
		cc := wire.CredentialCreate{Name: it.Name, User: it.User}
		switch it.Type {
		case store.CredentialSSHKey:
			if it.KeyFile == "" || it.Password != "" || it.PasswordFile != "" {
				return nil, usagef("%s: an ssh_key needs key_file and no password", where)
			}
			cc.Kind = store.CredentialSSHKey
			pem, err := readFile(rel(it.KeyFile))
			if err != nil {
				return nil, err
			}
			cc.PrivateKey = string(pem)
			if it.PassphraseFile != "" {
				if cc.Passphrase, err = readTrim(it.PassphraseFile); err != nil {
					return nil, err
				}
			}
			if _, err := sshkey.Parse(pem, []byte(cc.Passphrase)); err != nil {
				return nil, &ExitErr{Code: ExitError, Err: fmt.Errorf("%s: %w", where, err)}
			}
		case store.CredentialPassword:
			if it.User == "" || it.KeyFile != "" || it.PassphraseFile != "" {
				return nil, usagef("%s: a password needs user and no key_file", where)
			}
			if (it.Password == "") == (it.PasswordFile == "") {
				return nil, usagef("%s: give password or password_file", where)
			}
			cc.Kind, cc.Password = store.CredentialPassword, it.Password
			if it.PasswordFile != "" {
				var err error
				if cc.Password, err = readTrim(it.PasswordFile); err != nil {
					return nil, err
				}
			}
		default:
			return nil, usagef("%s: type must be ssh_key or password", where)
		}
		out = append(out, cc)
	}
	return out, nil
}

func (a *App) showImport(sum wire.ImportSummary) {
	var rows [][]string
	for _, r := range sum.Results {
		rows = append(rows, []string{r.Name, r.Action})
	}
	a.table([]string{"NAME", "RESULT"}, rows)
}

func (a *App) showCredential(c store.Credential) {
	fmt.Fprintf(a.Out, "name:        %s\n", c.Name)
	fmt.Fprintf(a.Out, "kind:        %s\n", c.Kind)
	if c.User != "" {
		fmt.Fprintf(a.Out, "user:        %s\n", c.User)
	}
	if c.Fingerprint != "" {
		fmt.Fprintf(a.Out, "fingerprint: %s\n", c.Fingerprint)
		fmt.Fprintf(a.Out, "public key:  %s\n", c.PublicKey)
	}
}
