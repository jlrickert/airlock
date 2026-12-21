package daemon

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/approval"
	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/web"
)

// daemonInfo is what only a running daemon knows, for airlockd status.
type daemonInfo struct {
	version   string
	started   time.Time
	listeners []Listener
	live      *live.Registry
	grants    *access.Grants
	approvals *approval.Queue
}

// Listener is one of the daemon's listening sockets.
type Listener struct {
	Name   string `json:"name"`
	Addr   string `json:"addr"`
	Detail string `json:"detail,omitempty"`
}

// DaemonStatus is airlockd status: a running daemon's health.
type DaemonStatus struct {
	Version          string     `json:"version"`
	Started          time.Time  `json:"started"`
	Uptime           string     `json:"uptime"`
	Vault            string     `json:"vault"` // unlocked, sealed
	Listeners        []Listener `json:"listeners"`
	Connections      int        `json:"connections"`
	Blocked          []string   `json:"blocked"`
	OpenTunnels      int        `json:"open_tunnels"`
	TunnelGrants     int        `json:"tunnel_grants"`
	OpenShells       int        `json:"open_shells"`
	PendingApprovals int        `json:"pending_approvals"`
	WebSessions      int        `json:"web_sessions"`
}

func (a admin) daemonStatus() (DaemonStatus, error) {
	d := a.info
	now := time.Now()
	s := DaemonStatus{Version: d.version, Started: d.started, Uptime: now.Sub(d.started).Round(time.Second).String(),
		Vault: "unlocked", Listeners: d.listeners, Blocked: []string{}}
	if a.vs.Sealed() {
		s.Vault = "sealed"
	}
	if e := a.own.SSHEndpointNow(); e != nil {
		// What may log in changes while running (the GUI's switches).
		s.Listeners = slices.Clone(d.listeners)
		for i, l := range s.Listeners {
			if l.Name == "ssh endpoint" {
				s.Listeners[i].Detail += ", accepts " + e.Accepts()
			}
		}
	}
	conns, err := a.st.ListConnections()
	if err != nil {
		return s, err
	}
	s.Connections = len(conns)
	breakers, err := a.st.ListBreakers()
	if err != nil {
		return s, err
	}
	for _, b := range breakers {
		if b.Open(now) {
			s.Blocked = append(s.Blocked, b.Connection)
		}
	}
	sort.Strings(s.Blocked)
	sessions, err := a.st.ListWebSessions()
	if err != nil {
		return s, err
	}
	s.WebSessions = liveSessions(sessions, now)
	if d.live != nil {
		s.OpenTunnels, s.OpenShells = len(d.live.Tunnels()), len(d.live.Shells())
	}
	if d.grants != nil {
		s.TunnelGrants = len(d.grants.List())
	}
	if d.approvals != nil {
		s.PendingApprovals = len(d.approvals.Pending())
	}
	return s, nil
}

// liveSessions counts web sessions that have not timed out.
func liveSessions(ss []store.WebSession, now time.Time) int {
	n := 0
	for _, ws := range ss {
		if now.Sub(ws.LastSeen) <= web.IdleTimeout && now.Sub(ws.Created) <= web.MaxAge {
			n++
		}
	}
	return n
}

func statusCmd(loadCfg func() (*Config, error), stdio IO) *cobra.Command {
	var asJSON bool
	c := &cobra.Command{
		Use:   "status",
		Short: "Show a running daemon's health (exit 1 if none runs)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadCfg()
			if err != nil {
				return err
			}
			ac, err := DialAdmin(cfg.SocketPath())
			if err != nil {
				return err
			}
			var s DaemonStatus
			if err := ac.Do(cmd.Context(), "GET", "/daemon", nil, &s); err != nil {
				return err
			}
			if asJSON {
				enc := json.NewEncoder(stdio.Out)
				enc.SetIndent("", "  ")
				return enc.Encode(s)
			}
			w := stdio.Out
			fmt.Fprintf(w, "airlockd %s, up %s (since %s)\n", s.Version, s.Uptime, s.Started.Local().Format("2006-01-02 15:04"))
			fmt.Fprintf(w, "vault: %s\n", s.Vault)
			for _, l := range s.Listeners {
				fmt.Fprintf(w, "%s: %s", l.Name, l.Addr)
				if l.Detail != "" {
					fmt.Fprintf(w, " (%s)", l.Detail)
				}
				fmt.Fprintln(w)
			}
			blocked := "none blocked"
			if len(s.Blocked) > 0 {
				blocked = "blocked: " + strings.Join(s.Blocked, ", ")
			}
			fmt.Fprintf(w, "connections: %d, %s\n", s.Connections, blocked)
			fmt.Fprintf(w, "tunnels: %d open, %d grants; shells: %d open\n", s.OpenTunnels, s.TunnelGrants, s.OpenShells)
			fmt.Fprintf(w, "approvals waiting: %d; web sessions: %d\n", s.PendingApprovals, s.WebSessions)
			return nil
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return c
}
