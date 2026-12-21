//go:build integration

package itest

import (
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// webOrigin is the GUI's base_url in dev/gateway/airlockd.json. The test
// reaches it on another port, so it sends the Origin a browser would.
const webOrigin = "http://localhost:8445"

// testWebSignIn signs in to the GUI with the password stack.sh set, then
// signs out with a CSRF-protected form post.
func testWebSignIn(t *testing.T) {
	pw, err := os.ReadFile(filepath.Join(stateDir, "owner.password"))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var cookie *http.Cookie
	type reply struct {
		StatusCode int
		cookies    []*http.Cookie
	}
	send := func(method, path string, form url.Values) (reply, string) {
		t.Helper()
		var body io.Reader
		if form != nil {
			body = strings.NewReader(form.Encode())
		}
		req, _ := http.NewRequest(method, webURL+path, body)
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", webOrigin)
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return reply{resp.StatusCode, resp.Cookies()}, string(b)
	}

	if resp, _ := send("GET", "/", nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("anonymous overview: %d", resp.StatusCode)
	}
	if resp, _ := send("POST", "/login", url.Values{"password": {"not the password"}}); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password: %d", resp.StatusCode)
	}
	resp, _ := send("POST", "/login", url.Values{"password": {strings.TrimSpace(string(pw))}})
	if resp.StatusCode != http.StatusSeeOther || len(resp.cookies) == 0 {
		t.Fatalf("sign-in: %d", resp.StatusCode)
	}
	cookie = resp.cookies[0]
	resp, page := send("GET", "/", nil)
	if resp.StatusCode != 200 || !strings.Contains(page, "Overview") || !strings.Contains(page, "unlocked") {
		t.Fatalf("overview: %d\n%s", resp.StatusCode, page)
	}
	m := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page)
	if m == nil {
		t.Fatal("no CSRF token on the overview")
	}
	if resp, _ := send("POST", "/logout", url.Values{}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("sign-out without CSRF: %d", resp.StatusCode)
	}
	if resp, _ := send("POST", "/logout", url.Values{"csrf": {m[1]}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign-out: %d", resp.StatusCode)
	}
	if resp, _ := send("GET", "/", nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("overview after sign-out: %d", resp.StatusCode)
	}
}

// testConnectionFilters checks that the GUI's connection list filters by
// tag and words.
func testConnectionFilters(t *testing.T) {
	web := signInWeb(t)
	status, page := web.send("GET", "/connections?tag=no-runner&q=web+bare", nil)
	if status != 200 || !strings.Contains(page, `href="/connections/web-2-bare"`) || strings.Contains(page, `href="/connections/web-1"`) {
		t.Fatalf("filtered connections: %d\n%.3000s", status, page)
	}
	if status, page = web.send("GET", "/connections?q=no-such-thing-anywhere", nil); status != 200 || strings.Contains(page, `href="/connections/web-1"`) {
		t.Fatalf("a search that matches nothing lists web-1: %d", status)
	}
}

// webClient is a signed-in GUI session over plain HTTP.
type webClient struct {
	t      *testing.T
	client *http.Client
	cookie *http.Cookie
}

func signInWeb(t *testing.T) *webClient {
	t.Helper()
	pw, err := os.ReadFile(filepath.Join(stateDir, "owner.password"))
	if err != nil {
		t.Fatal(err)
	}
	c := &webClient{t: t, client: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	req, _ := http.NewRequest("POST", webURL+"/login", strings.NewReader(url.Values{"password": {strings.TrimSpace(string(pw))}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", webOrigin)
	resp, err := c.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || len(resp.Cookies()) == 0 {
		t.Fatalf("sign-in: %d", resp.StatusCode)
	}
	c.cookie = resp.Cookies()[0]
	return c
}

func (c *webClient) send(method, path string, form url.Values) (int, string) {
	c.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, _ := http.NewRequest(method, webURL+path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", webOrigin)
	}
	req.AddCookie(c.cookie)
	resp, err := c.client.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}
