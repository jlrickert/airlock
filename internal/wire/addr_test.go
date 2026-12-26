package wire

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestClientAddr(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32"), netip.MustParsePrefix("192.0.2.0/24")}
	for _, c := range []struct {
		name    string
		trusted []netip.Prefix
		remote  string
		xff     []string
		want    string
	}{
		{"no proxies: the header is ignored", nil, "127.0.0.1:5000", []string{"10.1.2.3"}, "127.0.0.1"},
		{"untrusted peer: the header is ignored", trusted, "198.51.100.7:5000", []string{"10.1.2.3"}, "198.51.100.7"},
		{"trusted peer", trusted, "127.0.0.1:5000", []string{"10.1.2.3"}, "10.1.2.3"},
		{"trusted peer, mapped address", trusted, "[::ffff:127.0.0.1]:5000", []string{"::ffff:10.1.2.3"}, "10.1.2.3"},
		{"trusted peer without the header", trusted, "127.0.0.1:5000", nil, "127.0.0.1"},
		{"what the client sent is not believed", trusted, "127.0.0.1:5000", []string{"10.1.2.3, 198.51.100.7"}, "198.51.100.7"},
		{"nor in a header of its own", trusted, "127.0.0.1:5000", []string{"10.1.2.3", "198.51.100.7"}, "198.51.100.7"},
		{"a chain of trusted proxies", trusted, "127.0.0.1:5000", []string{"198.51.100.7, 192.0.2.9"}, "198.51.100.7"},
		{"garbage", trusted, "127.0.0.1:5000", []string{"10.1.2.3, nonsense"}, "127.0.0.1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = c.remote
			for _, v := range c.xff {
				r.Header.Add("X-Forwarded-For", v)
			}
			var got string
			BehindProxies(c.trusted, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = ClientAddr(r) })).
				ServeHTTP(httptest.NewRecorder(), r)
			if got != c.want {
				t.Errorf("got %s, want %s", got, c.want)
			}
		})
	}
}
