package store

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/jlrickert/airlock/internal/builtin"
	"github.com/jlrickert/airlock/internal/spec"
)

// What a token may do: the scopes it carries, and the questions asked of
// it. Everything that lets an agent token through goes by these.

// Scope selects connections or tools: all of them (All), the ones it
// names, and those with any of Tags; minus the ones it denies by name or
// by any of DenyTags. Deny always wins.
type Scope struct {
	All       bool     `json:"all,omitempty"`
	Names     []string `json:"names,omitempty"`
	Tags      []string `json:"tags,omitempty"`
	DenyNames []string `json:"deny_names,omitempty"`
	DenyTags  []string `json:"deny_tags,omitempty"`
}

// Reason says why the scope selects the thing with this name and tags,
// or why not: "all", "name" or "tag:T"; "denied:name" or "denied:tag:T"
// when deny removed what was allowed; "" when nothing allows it.
func (sc Scope) Reason(name string, tags []string) string {
	r := ""
	switch {
	case sc.All:
		r = "all"
	case slices.Contains(sc.Names, name):
		r = "name"
	default:
		if tg := spec.FirstTag(tags, sc.Tags); tg != "" {
			r = "tag:" + tg
		}
	}
	if r == "" {
		return ""
	}
	if slices.Contains(sc.DenyNames, name) {
		return "denied:name"
	}
	if tg := spec.FirstTag(tags, sc.DenyTags); tg != "" {
		return "denied:tag:" + tg
	}
	return r
}

// Empty reports whether the scope allows and denies nothing.
func (sc Scope) Empty() bool {
	return !sc.All && len(sc.Names)+len(sc.Tags)+len(sc.DenyNames)+len(sc.DenyTags) == 0
}

// Selects reports whether the scope could select anything: it allows
// all, a name or a tag.
func (sc Scope) Selects() bool { return sc.All || len(sc.Names)+len(sc.Tags) > 0 }

// check normalizes the scope's lists and validates them; names must
// match nameRe, and what says what they name.
func (sc *Scope) check(what string, nameRe *regexp.Regexp) error {
	for _, l := range []*[]string{&sc.Names, &sc.DenyNames} {
		*l = normalizeList(*l)
		for _, n := range *l {
			if !nameRe.MatchString(n) {
				return invalid("%s name %q must match %s", what, n, nameRe)
			}
		}
	}
	for _, l := range []*[]string{&sc.Tags, &sc.DenyTags} {
		*l = spec.NormalizeTags(*l)
		if err := spec.CheckTags(*l); err != nil {
			return invalid("%v", err)
		}
	}
	return nil
}

// Allowed reports whether a reason from ConnectionReason or ToolReason
// lets the token through.
func Allowed(reason string) bool {
	return reason != "" && !strings.HasPrefix(reason, "denied:")
}

// ConnectionReason says why the token reaches the connection, or why not.
func (t *Token) ConnectionReason(c *Connection) string {
	return t.Connections.Reason(c.Name, c.Tags)
}

// AllowsConnection reports whether the token reaches the connection.
func (t *Token) AllowsConnection(c *Connection) bool { return Allowed(t.ConnectionReason(c)) }

// ToolReason says why the token may call the tool, or why not. tags are
// the tool's tags including the automatic ones.
func (t *Token) ToolReason(name string, tags []string) string {
	if name == builtin.ListTargets {
		return "all"
	}
	return t.Tools.Reason(name, tags)
}

// AllowsTool reports whether the token may call the tool.
func (t *Token) AllowsTool(name string, tags []string) bool { return Allowed(t.ToolReason(name, tags)) }

// AllowsTunnel reports whether an agent token may tunnel to port on the
// connection: it reaches the connection and both list the port.
func (t *Token) AllowsTunnel(c *Connection, port int) bool {
	return t.Kind == TokenAgent && t.AllowsConnection(c) &&
		slices.Contains(t.TunnelPorts, port) && slices.Contains(c.TunnelPorts, port)
}

// AllowsService reports whether an agent token may open the named
// service on the connection: it reaches the connection, lists the name,
// and the connection has the service.
func (t *Token) AllowsService(c *Connection, name string) bool {
	_, has := c.Services[name]
	return t.Kind == TokenAgent && has && t.AllowsConnection(c) && slices.Contains(t.Services, name)
}

// AllowsPort reports whether an agent token may tunnel to the loopback
// port on the connection: through tunnel_ports on both, or through a
// port service the token lists.
func (t *Token) AllowsPort(c *Connection, port int) bool {
	for name, svc := range c.Services {
		if svc.Port == port && t.AllowsService(c, name) {
			return true
		}
	}
	return t.AllowsTunnel(c, port)
}

// AllowsShell reports whether an agent token may open shells or run
// commands on the connection: the token has Shell, reaches the
// connection, and the connection allows shells.
func (t *Token) AllowsShell(c *Connection) bool {
	return t.Kind == TokenAgent && t.Shell && t.AllowsConnection(c) && c.AllowShell
}

// UnmapPrefix masks p and writes an IPv4-mapped prefix (::ffff:10.0.0.0/104)
// as the IPv4 prefix it covers, since addresses are unmapped before they
// are matched.
func UnmapPrefix(p netip.Prefix) netip.Prefix {
	p = p.Masked()
	if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	return p
}

// AllowsAddr reports whether a request from addr may use the token.
func (t *Token) AllowsAddr(addr netip.Addr) bool {
	if len(t.CIDRs) == 0 {
		return true
	}
	addr = addr.Unmap()
	for _, c := range t.CIDRs {
		if p, err := netip.ParsePrefix(c); err == nil && UnmapPrefix(p).Contains(addr) {
			return true
		}
	}
	return false
}
