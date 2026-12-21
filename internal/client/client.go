// Package client calls airlockd's owner API.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jlrickert/airlock/internal/wire"
)

// Client is an authenticated API client.
type Client struct {
	Base  string // e.g. https://airlock.example.com
	Token string
	HTTP  *http.Client
	// Notify, when set, is told where to approve a change the gateway
	// holds for the owner's passkey.
	Notify io.Writer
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
// out (unless nil). A change the gateway holds for the owner's passkey is
// waited for (see awaitApproval) and its eventual answer used instead.
func (c *Client) Do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	status, data, err := c.send(ctx, method, path, body, in != nil)
	if err != nil {
		return err
	}
	if status == http.StatusAccepted {
		var held wire.ApprovalStatus
		if json.Unmarshal(data, &held) == nil && held.Approval.ID != "" {
			if status, data, err = c.awaitApproval(ctx, held.Approval); err != nil {
				return err
			}
		}
	}
	if status >= 300 {
		var e struct {
			Error wire.Error `json:"error"`
		}
		if json.Unmarshal(data, &e) == nil && e.Error.Code != "" {
			return &Error{Status: status, Code: e.Error.Code, Message: e.Error.Message, Problems: e.Error.Problems}
		}
		if status == http.StatusUnauthorized {
			return &Error{Status: status, Code: wire.CodeUnauthorized, Message: "not logged in or token expired; run airlock login"}
		}
		return &Error{Status: status, Code: "http", Message: fmt.Sprintf("HTTP %d", status)}
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}

func (c *Client) send(ctx context.Context, method, path string, body io.Reader, isJSON bool) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.Base+wire.Prefix+path, body)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/json")
	if isJSON {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	return resp.StatusCode, data, err
}

// awaitApproval says where to approve a held change, then long-polls until
// it ran (its answer is returned), was denied, or expired.
func (c *Client) awaitApproval(ctx context.Context, a wire.ApprovalInfo) (int, []byte, error) {
	if c.Notify != nil {
		fmt.Fprintf(c.Notify, "This change needs your approval. Approve it with your passkey at:\n\n  %s\n\nWaiting until %s...\n",
			a.URL, a.Expires.Local().Format("15:04"))
	}
	for {
		status, data, err := c.send(ctx, http.MethodGet, "/approvals/"+url.PathEscape(a.ID)+"?wait=30s", nil, false)
		if err != nil {
			return 0, nil, err
		}
		if status != http.StatusOK {
			return status, data, nil
		}
		var st wire.ApprovalStatus
		if err := json.Unmarshal(data, &st); err != nil {
			return 0, nil, fmt.Errorf("decode approval: %w", err)
		}
		switch st.Approval.State {
		case approvalDone:
			if st.Result == nil {
				return 0, nil, errors.New("the approved change returned no result")
			}
			return st.Result.Status, st.Result.Body, nil
		case approvalDenied:
			return 0, nil, &Error{Status: http.StatusForbidden, Code: wire.CodeApprovalDenied, Message: "the change was denied in the browser"}
		case approvalExpired:
			return 0, nil, &Error{Status: http.StatusForbidden, Code: wire.CodeApprovalExpired, Message: "the change was not approved in time; nothing was changed"}
		}
	}
}

// Approval states, as the gateway reports them.
const (
	approvalDone    = "done"
	approvalDenied  = "denied"
	approvalExpired = "expired"
)

// Path joins escaped path segments, e.g. Path("scripts", name).
func Path(segs ...string) string {
	var sb strings.Builder
	for _, s := range segs {
		sb.WriteString("/")
		sb.WriteString(url.PathEscape(s))
	}
	return sb.String()
}

// Stream sends a GET and returns the response body for the caller to read
// and close. It never waits for approval (reads need none).
func (c *Client) Stream(ctx context.Context, path string, h http.Header) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Base+wire.Prefix+path, nil)
	if err != nil {
		return nil, err
	}
	for k, v := range h {
		req.Header[k] = v
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		defer resp.Body.Close()
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		var e struct {
			Error wire.Error `json:"error"`
		}
		if json.Unmarshal(data, &e) == nil && e.Error.Code != "" {
			return nil, &Error{Status: resp.StatusCode, Code: e.Error.Code, Message: e.Error.Message}
		}
		return nil, &Error{Status: resp.StatusCode, Code: "http", Message: fmt.Sprintf("HTTP %d", resp.StatusCode)}
	}
	return resp.Body, nil
}
