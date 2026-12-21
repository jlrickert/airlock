// Package fake is an in-memory transport for tests.
package fake

import (
	"context"
	"net"
	"sync"

	"github.com/jlrickert/airlock/internal/protocol"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/wire"
)

// Call is one recorded Run.
type Call struct {
	Connection string
	Request    protocol.Request
}

// Transport answers with the configured functions and records calls.
type Transport struct {
	RunFunc       func(ctx context.Context, conn store.Connection, req protocol.Request) (protocol.Response, error)
	TestFunc      func(ctx context.Context, conn store.Connection) (wire.TestReport, error)
	UninstallFunc func(ctx context.Context, conn store.Connection) error
	// TunnelFunc answers Dial for a port. Nil refuses every tunnel with
	// transport.ErrTunnel.
	TunnelFunc func(ctx context.Context, conn store.Connection, port int) (net.Conn, error)

	mu    sync.Mutex
	calls []Call
}

var _ transport.Transport = (*Transport)(nil)

// Run implements transport.Runner.
func (t *Transport) Run(ctx context.Context, conn store.Connection, req protocol.Request) (protocol.Response, error) {
	t.mu.Lock()
	t.calls = append(t.calls, Call{Connection: conn.Name, Request: req})
	t.mu.Unlock()
	if t.RunFunc == nil {
		return protocol.Response{V: protocol.Version, OK: true, RequestID: req.RequestID}, nil
	}
	return t.RunFunc(ctx, conn, req)
}

// Test implements transport.Admin.
func (t *Transport) Test(ctx context.Context, conn store.Connection) (wire.TestReport, error) {
	if t.TestFunc == nil {
		return wire.TestReport{Connection: conn.Name, RunnerMode: conn.RunnerMode, RunnerStatus: wire.RunnerCurrent}, nil
	}
	return t.TestFunc(ctx, conn)
}

// Uninstall implements transport.Admin.
func (t *Transport) Uninstall(ctx context.Context, conn store.Connection) error {
	if t.UninstallFunc == nil {
		return nil
	}
	return t.UninstallFunc(ctx, conn)
}

// Dial implements transport.Dialer.
func (t *Transport) Dial(ctx context.Context, conn store.Connection, to transport.Dest) (net.Conn, error) {
	switch {
	case t.TunnelFunc != nil:
		return t.TunnelFunc(ctx, conn, to.Port)
	}
	return nil, transport.ErrTunnel
}

// Calls returns the recorded Run calls.
func (t *Transport) Calls() []Call {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]Call(nil), t.calls...)
}
