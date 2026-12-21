package client

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/url"

	"github.com/jlrickert/airlock/internal/wire"
)

// DialShell opens a shell session on the connection with an agent token
// or a shell grant; after it returns, the connection carries shell frames.
func (c *Client) DialShell(ctx context.Context, bearer, connection string, req wire.ShellOpen) (net.Conn, error) {
	b, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	h := http.Header{}
	h.Set(wire.ShellHeader, base64.RawURLEncoding.EncodeToString(b))
	return c.upgrade(ctx, bearer, wire.ShellPath+url.PathEscape(connection), wire.ShellProtocol, h)
}
