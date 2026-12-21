package cli

import (
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/spf13/cobra"
)

// origin reduces a URL to scheme://host:port, with default ports filled
// in, for comparison.
func origin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", fmt.Errorf("%q is not an http(s) URL", raw)
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return u.Scheme + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port), nil
}

func sameOrigin(a, b string) (bool, error) {
	oa, err := origin(a)
	if err != nil {
		return false, err
	}
	ob, err := origin(b)
	if err != nil {
		return false, err
	}
	return oa == ob, nil
}

func mcpCmd(a *App) *cobra.Command {
	c := noun("mcp", "Helpers for MCP clients such as Claude Code")

	var tokenName string
	headers := &cobra.Command{
		Use:   "headers",
		Short: "Print the Authorization header for an MCP client's headersHelper",
		Long: "Prints {\"Authorization\":\"Bearer …\"} for a saved agent token and nothing else, for Claude Code's " +
			"headersHelper. Without --token-name it walks up from the working directory to the nearest .airlock.json " +
			"({\"url\":…,\"token\":NAME}), then falls back to the default token, and fails if there is neither " +
			"(airlock use NAME sets both). It refuses when the saved token's gateway is not the " +
			"server in .airlock.json or in $CLAUDE_CODE_MCP_SERVER_URL.",
		Args: noArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			name, pinned, _, err := a.pickSaved(tokenName)
			if err != nil {
				return err
			}
			p, err := a.readSaved(name)
			if err != nil {
				return err
			}
			for _, check := range [][2]string{
				{projectFileName, pinned},
				{"$CLAUDE_CODE_MCP_SERVER_URL", a.RT.Get("CLAUDE_CODE_MCP_SERVER_URL")},
			} {
				what, want := check[0], check[1]
				if want == "" {
					continue
				}
				same, err := sameOrigin(p.Server, want)
				if err != nil {
					return fmt.Errorf("%s: %w", what, err)
				}
				if !same {
					return fmt.Errorf("saved token %s is for %s, but %s points at %s; refusing to send its token there", name, p.Server, what, want)
				}
			}
			b, err := marshalHeaders(p.Token)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(a.Out, string(b))
			return err
		},
	}
	headers.Flags().StringVar(&tokenName, "token-name", "", "name of a saved token (default: from the nearest "+projectFileName+", then the default token)")

	c.AddCommand(headers)
	return c
}
