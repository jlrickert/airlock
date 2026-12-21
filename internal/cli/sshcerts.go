package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jlrickert/airlock/internal/client"
	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

var serialRe = regexp.MustCompile(`^[0-9]{1,19}$`)

// defaultKeys are the public keys sshcert issue looks for, in ssh's own
// order of preference.
var defaultKeys = []string{"id_ed25519.pub", "id_ecdsa.pub", "id_rsa.pub"}

// publicKeyPath finds the public key to certify: key if given (a private
// key's path works too), else the first default key in ~/.ssh.
func (a *App) publicKeyPath(key string) (string, error) {
	if key != "" {
		if !strings.HasSuffix(key, ".pub") {
			key += ".pub"
		}
		return key, nil
	}
	home := a.RT.Get("HOME")
	if home == "" {
		return "", usagef("give the public key with --key")
	}
	for _, n := range defaultKeys {
		p := filepath.Join(home, ".ssh", n)
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", usagef("no key in %s (%s); give one with --key", filepath.Join(home, ".ssh"), strings.Join(defaultKeys, ", "))
}

func certState(c store.SSHCert, now time.Time) string {
	switch {
	case !c.Revoked.IsZero():
		return "revoked"
	case !now.Before(c.Expires):
		return "expired"
	}
	return "valid"
}

func sshcertCmd(a *App) *cobra.Command {
	c := noun("sshcert", "Short-lived certificates for the SSH endpoint, instead of registered keys")

	c.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List issued certificates and the authority that signs them",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var l wire.SSHCertList
			if err := a.call(cmd.Context(), "GET", "/sshcerts", nil, &l); err != nil {
				return err
			}
			return a.show(l, func() {
				if l.CA == nil {
					fmt.Fprintf(a.Out, "authority: none yet; the first airlock sshcert issue makes it\n")
				} else {
					fmt.Fprintf(a.Out, "authority: %s\n", l.CA.Fingerprint)
				}
				fmt.Fprintf(a.Out, "lifetime:  %s by default, %s at most\n", l.DefaultTTL, l.MaxTTL)
				if len(l.Certificates) == 0 {
					return
				}
				now := time.Now()
				var rows [][]string
				for _, c := range l.Certificates {
					rows = append(rows, []string{strconv.FormatUint(c.Serial, 10), certState(c, now), c.Fingerprint,
						strings.Join(c.Connections, ","), c.Issued.Local().Format("2006-01-02 15:04"), c.Expires.Local().Format("2006-01-02 15:04")})
				}
				a.table([]string{"SERIAL", "STATE", "KEY", "CONNECTIONS", "ISSUED", "EXPIRES"}, rows)
			})
		},
	})

	var key, out, ttl string
	var conns []string
	issue := &cobra.Command{
		Use:   "issue",
		Short: "Get a certificate for your SSH key, good for a few hours",
		Long: "Asks airlockd to sign your public key. The certificate is saved next to the key as KEY-cert.pub, where ssh " +
			"finds it by itself, so ssh -p PORT CONNECTION@GATEWAY then works with no key registered on the gateway. " +
			"It names the connections it may reach and expires by itself; airlock sshcert revoke ends it sooner. " +
			"Only your public key leaves this machine. Use your own key, never one an agent can read.",
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pub, err := a.publicKeyPath(key)
			if err != nil {
				return err
			}
			data, err := readFile(pub)
			if err != nil {
				return err
			}
			req := wire.SSHCertRequest{PublicKey: string(data), Connections: conns}
			if ttl != "" {
				d, err := spec.ParseDuration(ttl)
				if err != nil {
					return usagef("--ttl: %v", err)
				}
				req.TTL = d.String()
			}
			var got wire.SSHCertIssued
			if err := a.call(cmd.Context(), "POST", "/sshcerts", req, &got); err != nil {
				return err
			}
			if out == "" {
				out = strings.TrimSuffix(pub, ".pub") + "-cert.pub"
			}
			// A certificate is public; ssh wants it readable. Renewing
			// replaces the old one.
			if err := os.WriteFile(out, []byte(got.Certificate+"\n"), 0o644); err != nil { // #nosec G306 G304 -- a public certificate at a user-named path
				return &ExitErr{Code: ExitError, Err: err}
			}
			return a.show(got, func() {
				fmt.Fprintf(a.Err, "certificate %d saved to %s\n", got.Serial, out)
				fmt.Fprintf(a.Err, "valid until %s for: %s\n", got.Expires.Local().Format("2006-01-02 15:04"), strings.Join(got.Connections, ", "))
			})
		},
	}
	issue.Flags().StringVar(&key, "key", "", "your public key file (default: the first of ~/.ssh/id_ed25519.pub, id_ecdsa.pub, id_rsa.pub)")
	issue.Flags().StringArrayVar(&conns, "connection", nil, "connection the certificate may reach (repeatable; default: all the SSH endpoint serves)")
	issue.Flags().StringVar(&ttl, "ttl", "", "how long it is valid, like 8h or 30m (default 8h; the gateway sets the most)")
	issue.Flags().StringVar(&out, "out", "", "where to save the certificate (default: KEY-cert.pub next to the key)")
	c.AddCommand(issue)

	c.AddCommand(&cobra.Command{
		Use:   "revoke SERIAL",
		Short: "Revoke a certificate; its sessions end within seconds",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) != 1 || !serialRe.MatchString(args[0]) {
				return usagef("expected one certificate serial number (see airlock sshcert list)")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			var rec store.SSHCert
			if err := a.call(cmd.Context(), "DELETE", client.Path("sshcerts", args[0]), nil, &rec); err != nil {
				return err
			}
			return a.show(rec, func() { fmt.Fprintf(a.Err, "revoked certificate %s\n", args[0]) })
		},
	})
	return c
}

// liveCertSerials lists the serials of certificates that still work.
func liveCertSerials(ctx context.Context, a *App) []string {
	var l wire.SSHCertList
	if !a.completeGet(ctx, "/sshcerts", &l) {
		return nil
	}
	now := time.Now()
	var out []string
	for _, c := range l.Certificates {
		if c.Live(now) {
			out = append(out, strconv.FormatUint(c.Serial, 10))
		}
	}
	return out
}
