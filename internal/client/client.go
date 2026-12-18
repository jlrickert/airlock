// Package client calls airlockd's owner API.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jlrickert/airlock/internal/api"
)

// Client is an authenticated API client.
type Client struct {
	Base  string // e.g. https://airlock.example.com
	Token string
	HTTP  *http.Client
}

// New returns a client for server with an owner token.
func New(server, token string) *Client {
	return &Client{Base: strings.TrimRight(server, "/"), Token: token, HTTP: &http.Client{Timeout: 20 * time.Minute}}
}

// Error is an API error response.
type Error struct {
	Status   int
	Code     string
	Message  string
	Problems []string
}

func (e *Error) Error() string {
	msg := e.Message
	if len(e.Problems) > 0 {
		msg += ":\n  - " + strings.Join(e.Problems, "\n  - ")
	}
	return msg
}

// NotFound reports whether the error is a 404.
func (e *Error) NotFound() bool { return e.Status == http.StatusNotFound }

// Do sends a request; in is encoded as JSON, the response is decoded into
// out (unless nil).
func (c *Client) Do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+api.Prefix+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error api.Error `json:"error"`
		}
		if json.Unmarshal(data, &e) == nil && e.Error.Code != "" {
			return &Error{Status: resp.StatusCode, Code: e.Error.Code, Message: e.Error.Message, Problems: e.Error.Problems}
		}
		if resp.StatusCode == http.StatusUnauthorized {
			return &Error{Status: resp.StatusCode, Code: api.CodeUnauthorized, Message: "not logged in or token expired; run airlock login"}
		}
		return &Error{Status: resp.StatusCode, Code: "http", Message: resp.Status}
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}

// Path joins escaped path segments, e.g. Path("scripts", name).
func Path(segs ...string) string {
	var sb strings.Builder
	for _, s := range segs {
		sb.WriteString("/")
		sb.WriteString(url.PathEscape(s))
	}
	return sb.String()
}
