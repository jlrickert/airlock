package client

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/jlrickert/airlock/internal/wire"
)

// handshakeTimeout bounds connecting and the upgrade exchange.
const handshakeTimeout = 30 * time.Second

// DialTunnel opens one tunnel to 127.0.0.1:port on the connection's
// server, through the gateway's /tunnel endpoint. bearer is an agent token
// or a grant from POST /tunnels. Each call is its own HTTP/1.1 connection
// upgraded to raw bytes, so tunnels never wait on each other. The result
// supports CloseWrite, which passes a half-close through to the server.
//
// meta may carry wire.TunnelSessionHeader and wire.TunnelEntryHeader, which tell
// the owner's lists which command a tunnel belongs to.
func (c *Client) DialTunnel(ctx context.Context, bearer, connection string, port int, meta http.Header) (net.Conn, error) {
	return c.upgrade(ctx, bearer, wire.TunnelPath+url.PathEscape(connection)+"?port="+strconv.Itoa(port), wire.TunnelProtocol, meta)
}

// DialService opens one tunnel to a named service on the connection's
// server, the way DialTunnel does for a port.
func (c *Client) DialService(ctx context.Context, bearer, connection, service string, meta http.Header) (net.Conn, error) {
	return c.upgrade(ctx, bearer, wire.TunnelPath+url.PathEscape(connection)+"?service="+url.QueryEscape(service), wire.TunnelProtocol, meta)
}

// upgrade opens a connection to path on the server and switches it to
// protocol with an HTTP/1.1 Upgrade.
func (c *Client) upgrade(ctx context.Context, bearer, path, protocol string, extra http.Header) (net.Conn, error) {
	u, err := url.Parse(c.Base)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("server %q is not an http(s) URL", c.Base)
	}
	addr := u.Host
	if u.Port() == "" {
		addr = net.JoinHostPort(u.Hostname(), map[string]string{"https": "443", "http": "80"}[u.Scheme])
	}
	hctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	d := &net.Dialer{KeepAlive: 30 * time.Second}
	var nc net.Conn
	if u.Scheme == "https" {
		cfg := c.tlsConfig()
		cfg.ServerName = u.Hostname()
		// Upgrade needs HTTP/1.1; HTTP/2 has no hijackable connection.
		cfg.NextProtos = []string{"http/1.1"}
		nc, err = (&tls.Dialer{NetDialer: d, Config: cfg}).DialContext(hctx, "tcp", addr)
	} else {
		nc, err = d.DialContext(hctx, "tcp", addr)
	}
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = nc.Close()
		}
	}()
	if dl, has := hctx.Deadline(); has {
		_ = nc.SetDeadline(dl)
	}
	req, err := http.NewRequestWithContext(hctx, http.MethodGet,
		c.Base+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", protocol)
	req.Header.Set("Authorization", "Bearer "+bearer)
	for k, v := range extra {
		req.Header[k] = v
	}
	req.Header.Set("User-Agent", "airlock")
	if err := req.Write(nc); err != nil {
		return nil, err
	}
	br := bufio.NewReaderSize(nc, 64<<10)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return nil, fmt.Errorf("%s handshake: %w", protocol, err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		defer resp.Body.Close()
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		var e struct {
			Error wire.Error `json:"error"`
		}
		if json.Unmarshal(data, &e) == nil && e.Error.Message != "" {
			return nil, &Error{Status: resp.StatusCode, Code: e.Error.Code, Message: e.Error.Message}
		}
		return nil, &Error{Status: resp.StatusCode, Message: fmt.Sprintf("HTTP %d (does a proxy in front of airlockd pass upgrades?)", resp.StatusCode)}
	}
	_ = nc.SetDeadline(time.Time{})
	ok = true
	return &upgraded{Conn: nc, r: br}, nil
}

func (c *Client) tlsConfig() *tls.Config {
	if c.HTTP != nil {
		if t, ok := c.HTTP.Transport.(*http.Transport); ok && t.TLSClientConfig != nil {
			return t.TLSClientConfig.Clone()
		}
	}
	return &tls.Config{MinVersion: tls.VersionTLS13}
}

// upgraded reads through the handshake's buffer, which may already hold
// the first tunnelled bytes.
type upgraded struct {
	net.Conn
	r *bufio.Reader
}

func (c *upgraded) Read(p []byte) (int, error) { return c.r.Read(p) }

func (c *upgraded) CloseWrite() error {
	if cw, ok := c.Conn.(wire.CloseWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}
