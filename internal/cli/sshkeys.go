package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/jlrickert/airlock/internal/client"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

func sshkeyCmd(a *App) *cobra.Command {
	c := noun("sshkey", "Public keys for the SSH endpoint: yours, and agents' bound to a token")

	c.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List registered keys",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var keys []store.SSHKey
			if err := a.call(cmd.Context(), "GET", "/sshkeys", nil, &keys); err != nil {
				return err
			}
			return a.show(keys, func() {
				var rows [][]string
				for _, k := range keys {
					scope := "owner"
					if k.Token != "" {
						scope = "token " + k.Token
					}
					rows = append(rows, []string{k.Name, scope, k.Fingerprint, orDash(k.Comment), k.Created.Local().Format("2006-01-02 15:04")})
				}
				a.table([]string{"NAME", "ACTS AS", "FINGERPRINT", "COMMENT", "ADDED"}, rows)
			})
		},
	})

	var file, token string
	create := &cobra.Command{
		Use:   "create NAME",
		Short: "Register a public key (one line of a .pub file)",
		Long: "Registers a public key for the SSH endpoint. Without --token it is your own key: it logs in as any " +
			"connection's name, forwards that connection's tunnel ports and, where the connection allows shells, " +
			"opens one. Never register a key an agent can read that way. For an agent's key give --token: the key " +
			"is then held to that agent token's scope (its connections, tunnel ports, shell switch, addresses and " +
			"expiry) and is removed when the token is revoked.",
		Args: nameArg(resourceNameRe, "ssh key"),
		RunE: func(cmd *cobra.Command, args []string) error {
			data, err := readFile(file)
			if err != nil {
				return err
			}
			var k store.SSHKey
			if err := a.call(cmd.Context(), "POST", "/sshkeys", wire.SSHKeyRequest{Name: args[0], PublicKey: string(data), Token: token}, &k); err != nil {
				return err
			}
			return a.show(k, func() {
				if k.Token != "" {
					fmt.Fprintf(a.Err, "created ssh key %s (%s), held to agent token %s\n", k.Name, k.Fingerprint, k.Token)
					return
				}
				fmt.Fprintf(a.Err, "created ssh key %s (%s) as your own: it reaches everything the endpoint serves\n", k.Name, k.Fingerprint)
			})
		},
	}
	create.Flags().StringVar(&file, "file", "", "public key file, e.g. ~/.ssh/id_ed25519.pub (required)")
	create.Flags().StringVar(&token, "token", "", "agent token whose scope the key is held to (for a key an agent uses)")
	_ = create.MarkFlagRequired("file")
	c.AddCommand(create)

	c.AddCommand(&cobra.Command{
		Use:   "delete NAME",
		Short: "Remove a key; its open tunnels close",
		Args:  nameArg(resourceNameRe, "ssh key"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.call(cmd.Context(), "DELETE", client.Path("sshkeys", args[0]), nil, nil); err != nil {
				return err
			}
			fmt.Fprintf(a.Err, "deleted ssh key %s\n", args[0])
			return nil
		},
	})
	return c
}
