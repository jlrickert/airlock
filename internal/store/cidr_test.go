package store

import (
	"net/netip"
	"testing"
)

func TestUnmapPrefix(t *testing.T) {
	for in, want := range map[string]string{
		"::ffff:10.0.5.0/120": "10.0.5.0/24",
		"::ffff:10.0.5.9/128": "10.0.5.9/32",
		"10.0.0.0/8":          "10.0.0.0/8",
		"2001:db8::1/64":      "2001:db8::/64",
		"::/0":                "::/0",
	} {
		if got := UnmapPrefix(netip.MustParsePrefix(in)).String(); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	tok := Token{CIDRs: []string{"::ffff:10.0.5.0/120"}}
	if !tok.AllowsAddr(netip.MustParseAddr("10.0.5.7")) || !tok.AllowsAddr(netip.MustParseAddr("::ffff:10.0.5.7")) {
		t.Fatal("mapped prefix does not match")
	}
}
