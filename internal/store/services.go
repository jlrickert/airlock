package store

import (
	"slices"
)

// AllowsLoopbackPort reports whether the owner may tunnel to the port:
// it is in tunnel_ports.
func (c *Connection) AllowsLoopbackPort(port int) bool {
	return slices.Contains(c.TunnelPorts, port)
}

// HasTunnels reports whether anything on the connection can be tunnelled
// to.
func (c *Connection) HasTunnels() bool { return len(c.TunnelPorts) > 0 }
