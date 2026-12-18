// Package fake is an in-memory transport for tests.
package fake

import (
	"context"
	"sync"

	"github.com/jlrickert/airlock/internal/protocol"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
)

// Call is one recorded Run.
type Call struct {
	Connection string
	Request    protocol.Request
}

// Transport answers with the configured functions and records calls.
type Transport struct {
	RunFunc       func(ctx context.Context, conn store.Connection, req protocol.Request) (protocol.Response, error)
	TestFunc      func(ctx context.Context, conn store.Connection) (transport.Report, error)
	UninstallFunc func(ctx context.Context, conn store.Connection) error

	mu    sync.Mutex
	calls []Call
}

var _ transport.Transport = (*Transport)(nil)

// Run implements transport.Transport.
func (t *Transport) Run(ctx context.Context, conn store.Connection, req protocol.Request) (protocol.Response, error) {
	t.mu.Lock()
	t.calls = append(t.calls, Call{Connection: conn.Name, Request: req})
	t.mu.Unlock()
	if t.RunFunc == nil {
		return protocol.Response{V: protocol.Version, OK: true, RequestID: req.RequestID}, nil
	}
	return t.RunFunc(ctx, conn, req)
}

// Test implements transport.Transport.
func (t *Transport) Test(ctx context.Context, conn store.Connection) (transport.Report, error) {
	if t.TestFunc == nil {
		return transport.Report{Connection: conn.Name, RunnerMode: conn.RunnerMode, RunnerStatus: transport.RunnerCurrent}, nil
	}
	return t.TestFunc(ctx, conn)
}

// Uninstall implements transport.Transport.
func (t *Transport) Uninstall(ctx context.Context, conn store.Connection) error {
	if t.UninstallFunc == nil {
		return nil
	}
	return t.UninstallFunc(ctx, conn)
}

// Calls returns the recorded Run calls.
func (t *Transport) Calls() []Call {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]Call(nil), t.calls...)
}
