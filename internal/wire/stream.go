package wire

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// WriteError answers a request with an Error.
func WriteError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]Error{"error": {Code: code, Message: msg}})
}

// Bearer is the request's bearer credential.
func Bearer(r *http.Request) (string, bool) {
	secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return strings.TrimSpace(secret), ok
}

// ClientAddr is the request's client address without the port.
func ClientAddr(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// Upgrades reports whether the request asks to switch to protocol.
func Upgrades(r *http.Request, protocol string) bool {
	if !strings.EqualFold(r.Header.Get("Upgrade"), protocol) {
		return false
	}
	for _, v := range r.Header.Values("Connection") {
		for part := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), "upgrade") {
				return true
			}
		}
	}
	return false
}

// Accept takes over the request's connection and answers 101 for
// protocol. After it the connection carries the protocol's bytes, and
// those the client sent right after its request come first.
func Accept(w http.ResponseWriter, protocol string) (net.Conn, error) {
	nc, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return nil, err
	}
	_ = nc.SetDeadline(time.Time{})
	if _, err := io.WriteString(nc, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: "+protocol+"\r\n\r\n"); err != nil {
		_ = nc.Close()
		return nil, err
	}
	if n := brw.Reader.Buffered(); n > 0 {
		early, _ := brw.Peek(n)
		return &earlyConn{Conn: nc, r: io.MultiReader(bytes.NewReader(bytes.Clone(early)), nc)}, nil
	}
	return nc, nil
}

// earlyConn replays bytes read ahead of the upgrade.
type earlyConn struct {
	net.Conn
	r io.Reader
}

func (c *earlyConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// CloseWrite passes a half-close on where the connection has one.
func (c *earlyConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// NetConn is the connection underneath.
func (c *earlyConn) NetConn() net.Conn { return c.Conn }

// CloseWriter is implemented by connections that can end their sending
// half while still reading (TCP, TLS, SSH channels and tunnels).
type CloseWriter interface {
	CloseWrite() error
}
