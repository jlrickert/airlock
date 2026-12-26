package wire

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

type clientAddrKey struct{}

// BehindProxies makes ClientAddr believe the X-Forwarded-For header of
// requests that come from one of the trusted proxies.
func BehindProxies(trusted []netip.Prefix, next http.Handler) http.Handler {
	if len(trusted) == 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), clientAddrKey{}, ForwardedAddr(r, trusted))
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// ClientAddr is the request's client address without the port: the one
// BehindProxies found, or else the address of the connection.
func ClientAddr(r *http.Request) string {
	if a, ok := r.Context().Value(clientAddrKey{}).(string); ok {
		return a
	}
	return peerAddr(r)
}

// ForwardedAddr is the address of the connection, unless that is a trusted
// proxy. A trusted proxy's X-Forwarded-For header is then read from the
// right, past any further trusted proxies, to the first address that is not
// one. Anything left of that came from the client and is not believed.
func ForwardedAddr(r *http.Request, trusted []netip.Prefix) string {
	host := peerAddr(r)
	if peer, err := netip.ParseAddr(host); err != nil || !AddrIn(trusted, peer) {
		return host
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hop, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		if !AddrIn(trusted, hop) {
			return hop.Unmap().String()
		}
	}
	return host
}

// AddrIn reports whether one of the prefixes contains a.
func AddrIn(prefixes []netip.Prefix, a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func peerAddr(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
