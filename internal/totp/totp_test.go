package totp

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

// RFC 6238 appendix B, SHA-1 rows. The RFC gives 8 digits; a 6-digit code
// is their last six.
func TestRFC6238(t *testing.T) {
	secret := []byte("12345678901234567890")
	for unix, want := range map[int64]string{
		59:          "94287082",
		1111111109:  "07081804",
		1111111111:  "14050471",
		1234567890:  "89005924",
		2000000000:  "69279037",
		20000000000: "65353130",
	} {
		if got := Code(secret, Step(time.Unix(unix, 0))); got != want[2:] {
			t.Errorf("t=%d: %s, want %s", unix, got, want[2:])
		}
	}
}

func TestVerify(t *testing.T) {
	secret := NewSecret()
	now := time.Unix(1_800_000_000, 0)
	cur := Step(now)
	for _, d := range []int64{-1, 0, 1} {
		if s, ok := Verify(secret, Code(secret, cur+d), now, 0); !ok || s != cur+d {
			t.Errorf("step %+d: %d %v", d, s, ok)
		}
	}
	for _, d := range []int64{-2, 2} {
		if _, ok := Verify(secret, Code(secret, cur+d), now, 0); ok {
			t.Errorf("step %+d accepted", d)
		}
	}
	// A code is accepted once: not again, and no earlier one after it.
	if _, ok := Verify(secret, Code(secret, cur), now, cur); ok {
		t.Error("replay accepted")
	}
	if _, ok := Verify(secret, Code(secret, cur-1), now, cur); ok {
		t.Error("earlier code accepted after a later one")
	}
	if _, ok := Verify(secret, Code(secret, cur+1), now, cur); !ok {
		t.Error("next code refused")
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef"} {
		if _, ok := Verify(secret, bad, now, 0); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestURI(t *testing.T) {
	secret := []byte("12345678901234567890")
	u, err := url.Parse(URI(secret, "airlock", "owner@airlock.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Scheme != "otpauth" || u.Host != "totp" || !strings.HasPrefix(u.Path, "/airlock:owner@") ||
		q.Get("secret") != "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" || q.Get("issuer") != "airlock" ||
		q.Get("digits") != "6" || q.Get("period") != "30" {
		t.Fatalf("uri %s", u)
	}
}
