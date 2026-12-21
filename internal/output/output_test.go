package output

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/jlrickert/airlock/internal/store"
)

func TestOrder(t *testing.T) {
	// Rewrite runs before redaction, so a rewrite cannot reveal a secret
	// that redaction would hide, and redaction runs before truncation, so
	// a cut cannot split a secret into an unrecognized prefix.
	rules := []store.Rewrite{{From: "web-1.internal.example.com", To: "web-1"}}
	in := "host web-1.internal.example.com key AKIAABCDEFGHIJKLMNOP end"
	got, cut := Clean(in, rules, 1000)
	if cut || got != "host web-1 key [redacted aws key id] end" {
		t.Fatalf("%q %v", got, cut)
	}
}

func TestRedactions(t *testing.T) {
	for _, s := range []string{
		"-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----",
		"ghp_" + strings.Repeat("A", 36),
		"xoxb-1234567890-abcdef",
	} {
		if got := Redact("x " + s + " y"); strings.Contains(got, s) || !strings.Contains(got, "[redacted") {
			t.Errorf("not redacted: %q", got)
		}
	}
	// Every kind of airlock secret, and a single-use grant ("alt_").
	prefixes := []string{"alt_"}
	for _, p := range store.TokenPrefixes() {
		prefixes = append(prefixes, p)
	}
	for _, p := range prefixes {
		s := p + strings.Repeat("a", 43)
		if got := Redact("x " + s + " y"); got != "x [redacted airlock token] y" {
			t.Errorf("%s secret not redacted: %q", p, got)
		}
	}
	if got := Redact("plain text 12345"); got != "plain text 12345" {
		t.Errorf("changed plain text: %q", got)
	}
}

func TestTruncateUTF8(t *testing.T) {
	s := strings.Repeat("é", 10) // 2 bytes each
	got, cut := Truncate(s, 5)
	if !cut || !utf8.ValidString(got) || len(got) != 4 {
		t.Fatalf("%q %v", got, cut)
	}
	if got, cut := Truncate("abc", 10); cut || got != "abc" {
		t.Fatal("short string changed")
	}
	if got, _ := Clean("a\xffb", nil, 100); !utf8.ValidString(got) {
		t.Fatal("invalid UTF-8 kept")
	}
}
