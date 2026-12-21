package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/jlrickert/airlock/internal/wire"
)

// StartDevice begins a device login (RFC 8628) on server. No credential is
// sent.
func StartDevice(ctx context.Context, server, client string) (wire.DeviceCode, error) {
	var dc wire.DeviceCode
	err := New(server, "").public(ctx, "/device", wire.DeviceStart{Client: client}, func(status int, data []byte) error {
		if status != http.StatusOK {
			return apiError(status, data)
		}
		return json.Unmarshal(data, &dc)
	})
	return dc, err
}

// PollDevice asks whether a device login is approved. outcome is an RFC
// 8628 error code (authorization_pending, slow_down, access_denied,
// expired_token) or empty when tok holds the session token.
func PollDevice(ctx context.Context, server, deviceCode string) (tok wire.DeviceToken, outcome string, err error) {
	err = New(server, "").public(ctx, "/device/token", wire.DeviceTokenRequest{DeviceCode: deviceCode}, func(status int, data []byte) error {
		if status == http.StatusOK {
			return json.Unmarshal(data, &tok)
		}
		var raw struct {
			Error json.RawMessage `json:"error"`
		}
		var code string
		if status == http.StatusBadRequest && json.Unmarshal(data, &raw) == nil && json.Unmarshal(raw.Error, &code) == nil {
			outcome = code
			return nil
		}
		return apiError(status, data)
	})
	return tok, outcome, err
}

// public posts in to an unauthenticated endpoint and hands the answer to f.
func (c *Client) public(ctx context.Context, path string, in any, f func(status int, data []byte) error) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Base+wire.Prefix+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	return f(resp.StatusCode, data)
}

// apiError turns an error answer into an *Error.
func apiError(status int, data []byte) error {
	var e struct {
		Error wire.Error `json:"error"`
	}
	if json.Unmarshal(data, &e) == nil && e.Error.Code != "" {
		return &Error{Status: status, Code: e.Error.Code, Message: e.Error.Message, Problems: e.Error.Problems}
	}
	return &Error{Status: status, Code: "http", Message: fmt.Sprintf("HTTP %d", status)}
}
