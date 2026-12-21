package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/jlrickert/airlock/internal/client"
	"github.com/jlrickert/airlock/internal/human"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

// tunnelDialer opens one tunnel; cleanup ends the grant, if any.
type tunnelDialer struct {
	dial    func(ctx context.Context) (net.Conn, error)
	cleanup func()
}

// tunnelCredential picks a saved agent token, or asks the gateway
// for a grant with the logged-in session (approved once with the
// passkey when approval is on). Without --token-name and without a session
// it uses the saved token airlock use chose.
//
// entry says where this command takes the bytes in ("stdio" or "listen
// ADDR"). It goes to the gateway with a random ID for the command, so the
// gateway can tell the command and group its connections, for the owner's
// Tunnels page.
func (a *App) tunnelCredential(ctx context.Context, tokenName, name string, port int, service, entry string) (*tunnelDialer, error) {
	id := make([]byte, 8)
	_, _ = rand.Read(id)
	meta := http.Header{wire.TunnelSessionHeader: {hex.EncodeToString(id)}, wire.TunnelEntryHeader: {entry}}
	dial := func(c *client.Client, bearer string) func(ctx context.Context) (net.Conn, error) {
		return func(ctx context.Context) (net.Conn, error) {
			if service != "" {
				return c.DialService(ctx, bearer, name, service, meta)
			}
			return c.DialTunnel(ctx, bearer, name, port, meta)
		}
	}
	p, ok, err := a.fallbackSaved(tokenName)
	if err != nil {
		return nil, err
	}
	if ok {
		c := client.New(p.Server, "")
		return &tunnelDialer{dial: dial(c, p.Token), cleanup: func() {}}, nil
	}
	c, err := a.client()
	if err != nil {
		return nil, err
	}
	var g wire.TunnelGrant
	if err := c.Do(ctx, "POST", "/tunnels", wire.TunnelRequest{Connection: name, Port: port, Service: service, Entry: entry}, &g); err != nil {
		return nil, err
	}
	return &tunnelDialer{dial: dial(c, g.Secret), cleanup: func() {
		// The command's context is done by now (Ctrl-C); end the grant anyway.
		dctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = c.Do(dctx, "DELETE", client.Path("tunnels", g.ID), nil, nil)
	}}, nil
}

func checkListen(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return usagef("--listen %q must be host:port", addr)
	}
	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return usagef("--listen must be a loopback address such as 127.0.0.1:5432, so only this machine can use the tunnel")
	}
	return nil
}

func tunnelCmd(a *App) *cobra.Command {
	c := noun("tunnel", "Reach a server's services and loopback ports through airlockd")

	var port int
	var listen, tokenName, service string
	var stdio bool
	open := &cobra.Command{
		Use:   "open NAME",
		Short: "Forward a local port (or stdin/stdout) to a loopback port or a service on a connection's server",
		Long: "With --service NAME it forwards to one of the connection's services: a loopback port, a unix " +
			"socket, or a stream script whose input and output are the stream (airlock target list shows " +
			"the services a token may use). With --port N it forwards to 127.0.0.1:N as seen from the " +
			"connection's server; the port must be one of the connection's tunnel ports.\n\n" +
			"With the logged-in session the gateway issues a grant for this service or port, which waits for " +
			"your passkey when approval is on. With --token-name NAME that saved agent token is used; it must " +
			"list the service or port (airlock token update NAME --add-tunnel-port P or --add-service S).\n\n" +
			"Without --stdio it listens on --listen (loopback only) and prints the address; each connection " +
			"to it is its own tunnel. With --stdio it carries one connection on stdin/stdout, e.g. as an " +
			"ssh ProxyCommand, or to save a script service's output: " +
			"airlock tunnel open NAME --service S --stdio > FILE. Runs until interrupted or, with --stdio, " +
			"until the stream ends.",
		Args: nameArg(resourceNameRe, "connection"),
		RunE: func(cmd *cobra.Command, args []string) error {
			switch {
			case service != "" && cmd.Flags().Changed("port"):
				return usagef("--service and --port are exclusive")
			case service != "" && !store.ServiceNameRe.MatchString(service):
				return usagef("--service %q is not a service name", service)
			case service == "" && (port < 1 || port > 65535):
				return usagef("give --service NAME, or --port 1-65535")
			}
			if stdio && cmd.Flags().Changed("listen") {
				return usagef("--stdio and --listen are exclusive")
			}
			if !stdio {
				if err := checkListen(listen); err != nil {
					return err
				}
			}
			ctx := cmd.Context()
			if stdio {
				td, err := a.tunnelCredential(ctx, tokenName, args[0], port, service, "stdio")
				if err != nil {
					return err
				}
				defer td.cleanup()
				return a.tunnelStdio(ctx, td)
			}
			// Listen first, so the gateway is told the real address.
			ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", listen)
			if err != nil {
				return err
			}
			defer func() { _ = ln.Close() }()
			td, err := a.tunnelCredential(ctx, tokenName, args[0], port, service, "listen "+ln.Addr().String())
			if err != nil {
				return err
			}
			defer td.cleanup()
			return a.tunnelListen(ctx, td, ln, args[0], port, service)
		},
	}
	f := open.Flags()
	f.StringVar(&service, "service", "", "one of the connection's services, by name")
	f.IntVar(&port, "port", 0, "port on the server's loopback, instead of a service")
	f.StringVar(&listen, "listen", "127.0.0.1:0", "local loopback address to listen on (port 0 picks one)")
	f.BoolVar(&stdio, "stdio", false, "carry one connection on stdin/stdout instead of listening")
	f.StringVar(&tokenName, "token-name", "", "use this saved agent token instead of the session")
	c.AddCommand(open, tunnelListCmd(a), tunnelEndCmd(a), tunnelRevokeCmd(a))
	return c
}

var (
	tunnelIDRe = regexp.MustCompile(`^tun_[0-9a-f]{8}$`)
	grantIDRe  = regexp.MustCompile(`^[0-9a-f]{12}$`)
)

func tunnelListCmd(a *App) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List open tunnels and owner grants",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var st wire.TunnelStatus
			if err := a.call(cmd.Context(), "GET", "/tunnels", nil, &st); err != nil {
				return err
			}
			return a.show(st, func() {
				now := time.Now()
				var rows [][]string
				for _, t := range st.Tunnels {
					rows = append(rows, []string{t.ID, t.Kind + ":" + t.Name, orDash(t.Addr), orDash(t.Via), orDash(t.Entry),
						tunnelTarget(t.Connection, t.Service, t.Port), human.Duration(now.Sub(t.Opened)),
						human.Bytes(t.Up), human.Bytes(t.Down), human.Duration(now.Sub(t.LastActive))})
				}
				if len(rows) == 0 {
					fmt.Fprintln(a.Out, "no open tunnels")
				} else {
					a.table([]string{"ID", "WHO", "FROM", "VIA", "ENTRY", "TARGET", "AGE", "UP", "DOWN", "IDLE"}, rows)
				}
				if len(st.Grants) > 0 {
					fmt.Fprintln(a.Out)
					rows = rows[:0]
					for _, g := range st.Grants {
						rows = append(rows, []string{g.ID, g.Token, orDash(g.Entry), tunnelTarget(g.Connection, g.Service, g.Port),
							g.Expires.Local().Format("2006-01-02 15:04")})
					}
					a.table([]string{"GRANT", "TOKEN", "ENTRY", "TARGET", "EXPIRES"}, rows)
				}
				fmt.Fprintf(a.Out, "\nlimits: %d per connection, idle %s, max %s\n",
					st.Limits.PerConnection, st.Limits.IdleTimeout, st.Limits.MaxDuration)
			})
		},
	}
}

// tunnelTarget names what a tunnel or grant reaches: connection/service,
// or connection:port for a bare port.
func tunnelTarget(conn, service string, port int) string {
	if service != "" {
		return conn + "/" + service
	}
	return fmt.Sprintf("%s:%d", conn, port)
}

func tunnelEndCmd(a *App) *cobra.Command {
	return &cobra.Command{
		Use:   "end ID",
		Short: "End an open tunnel (IDs from airlock tunnel list)",
		Args:  nameArg(tunnelIDRe, "tunnel id"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.call(cmd.Context(), "DELETE", client.Path("tunnels", "open", args[0]), nil, nil); err != nil {
				return err
			}
			fmt.Fprintf(a.Err, "ended tunnel %s\n", args[0])
			return nil
		},
	}
}

func tunnelRevokeCmd(a *App) *cobra.Command {
	return &cobra.Command{
		Use:   "revoke ID",
		Short: "Revoke an owner grant; tunnels opened with it end",
		Args:  nameArg(grantIDRe, "grant id"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.call(cmd.Context(), "DELETE", client.Path("tunnels", args[0]), nil, nil); err != nil {
				return err
			}
			fmt.Fprintf(a.Err, "revoked grant %s\n", args[0])
			return nil
		},
	}
}

func (a *App) tunnelStdio(ctx context.Context, td *tunnelDialer) error {
	tc, err := td.dial(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tc.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = tc.Close() })
	defer stop()
	up := make(chan struct{})
	go func() {
		defer close(up)
		_, _ = io.Copy(tc, a.In)
		_ = tc.(wire.CloseWriter).CloseWrite()
	}()
	_, err = io.Copy(a.Out, tc)
	if ctx.Err() != nil {
		return nil
	}
	if err != nil {
		return err
	}
	// The server finished sending. Pass that on by closing stdout, then
	// let the upload finish: a server may stop writing and still read.
	// Without a stdout to close the reader could never tell, so stop here.
	c, ok := a.Out.(io.Closer)
	if !ok {
		return nil
	}
	_ = c.Close()
	select {
	case <-up:
	case <-ctx.Done():
	}
	return nil
}

func (a *App) tunnelListen(ctx context.Context, td *tunnelDialer, ln net.Listener, name string, port int, service string) error {
	addr := ln.Addr().String()
	if a.jsonOut {
		out := map[string]any{"listen": addr, "connection": name}
		if service != "" {
			out["service"] = service
		} else {
			out["port"] = port
		}
		if err := a.printJSON(out); err != nil {
			_ = ln.Close()
			return err
		}
	} else {
		fmt.Fprintln(a.Out, addr)
		if service != "" {
			fmt.Fprintf(a.Err, "forwarding %s to %s's service %s; Ctrl-C to stop\n", addr, name, service)
		} else {
			fmt.Fprintf(a.Err, "forwarding %s to %s's 127.0.0.1:%d; Ctrl-C to stop\n", addr, name, port)
		}
	}

	var mu sync.Mutex
	open := map[net.Conn]bool{}
	track := func(c net.Conn, on bool) {
		mu.Lock()
		defer mu.Unlock()
		if on {
			open[c] = true
		} else {
			delete(open, c)
		}
	}
	stop := context.AfterFunc(ctx, func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for c := range open {
			_ = c.Close()
		}
	})
	defer stop()

	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		lc, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		track(lc, true)
		wg.Go(func() {
			defer func() { track(lc, false); _ = lc.Close() }()
			tc, err := td.dial(ctx)
			if err != nil {
				fmt.Fprintf(a.Err, "airlock: tunnel: %v\n", err)
				return
			}
			track(tc, true)
			defer func() { track(tc, false); _ = tc.Close() }()
			splice(lc, tc)
		})
	}
}

// splice copies both ways, passing each side's EOF on as a half-close,
// and returns when both directions are done or one fails.
func splice(a, b net.Conn) {
	done := make(chan struct{}, 2)
	half := func(dst, src net.Conn) {
		defer func() { done <- struct{}{} }()
		if _, err := io.Copy(dst, src); err != nil {
			_ = a.Close()
			_ = b.Close()
			return
		}
		if cw, ok := dst.(wire.CloseWriter); ok {
			_ = cw.CloseWrite()
		}
	}
	go half(a, b)
	go half(b, a)
	<-done
	<-done
}
