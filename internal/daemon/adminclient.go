package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"syscall"
	"time"
)

func dialUnix(path string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	return (&net.Dialer{}).DialContext(ctx, "unix", path)
}

// ErrNotRunning means no daemon answers on the admin socket.
var ErrNotRunning = errors.New("airlockd is not running")

// AdminClient talks to a running daemon over its admin socket.
type AdminClient struct {
	http *http.Client
}

// DialAdmin connects to the admin socket, or returns ErrNotRunning.
func DialAdmin(path string) (*AdminClient, error) {
	c, err := dialUnix(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENOENT) {
			return nil, ErrNotRunning
		}
		return nil, err
	}
	_ = c.Close()
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		},
	}
	return &AdminClient{http: &http.Client{Timeout: 30 * time.Second, Transport: tr}}, nil
}

// Do sends one admin request.
func (c *AdminClient) Do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://airlockd"+path, body)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		var e map[string]string
		if json.Unmarshal(data, &e) == nil && e["error"] != "" {
			return errors.New(e["error"])
		}
		return fmt.Errorf("admin socket: %s", resp.Status)
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}
