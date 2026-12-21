package web

import (
	"math"
	"regexp"
	"strconv"
	"testing"

	"github.com/jlrickert/airlock/internal/store"
)

var (
	themeBlockRe = regexp.MustCompile(`(?m)^ *(?::root,\n *)?\[data-theme="([a-z-]+)"\] \{\n((?: +--[^\n]*\n)+) *\}`)
	themeVarRe   = regexp.MustCompile(`--([a-z-]+): light-dark\(#([0-9a-f]{6}), #([0-9a-f]{6})\);`)
)

// themeColors reads app.css's theme blocks: theme, then scheme ("light" or
// "dark"), then variable, as #rrggbb.
func themeColors(t *testing.T) map[string]map[string]map[string]string {
	t.Helper()
	css, err := staticFS.ReadFile("static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]map[string]string{}
	for _, m := range themeBlockRe.FindAllStringSubmatch(string(css), -1) {
		name := m[1]
		vars := themeVarRe.FindAllStringSubmatch(m[2], -1)
		if len(vars) == 0 {
			continue
		}
		out[name] = map[string]map[string]string{"light": {}, "dark": {}}
		for _, v := range vars {
			out[name]["light"][v[1]], out[name]["dark"][v[1]] = v[2], v[3]
		}
	}
	return out
}

func luminance(hex string) float64 {
	lin := func(i int) float64 {
		n, _ := strconv.ParseUint(hex[i:i+2], 16, 8)
		c := float64(n) / 255
		if c <= 0.04045 {
			return c / 12.92
		}
		return math.Pow((c+0.055)/1.055, 2.4)
	}
	return 0.2126*lin(0) + 0.7152*lin(2) + 0.0722*lin(4)
}

func contrast(a, b string) float64 {
	la, lb := luminance(a), luminance(b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

// TestThemeContrast holds every theme, light and dark, to WCAG AA: text
// colors 4.5:1 on the surfaces text sits on; the accent, used only for
// focus rings and borders, 3:1; and a button's ink on its link-colored
// ground 4.5:1.
func TestThemeContrast(t *testing.T) {
	themes := themeColors(t)
	for _, name := range store.Themes() {
		schemes, ok := themes[name]
		if !ok {
			t.Errorf("app.css has no colors for theme %s", name)
			continue
		}
		for scheme, c := range schemes {
			if len(c) != 12 {
				t.Errorf("%s %s: %d colors, want the same 12 as every theme", name, scheme, len(c))
			}
			check := func(fg, bg string, min float64) {
				if r := contrast(c[fg], c[bg]); r < min {
					t.Errorf("%s %s: --%s #%s on --%s #%s is %.2f:1, want %.1f:1", name, scheme, fg, c[fg], bg, c[bg], r, min)
				}
			}
			for _, fg := range []string{"ink", "ink-dim", "link", "ok", "warn", "err"} {
				check(fg, "surface", 4.5)
				check(fg, "surface-raised", 4.5)
			}
			// Flashes, toasts and the current page in the rail.
			check("ink", "surface-high", 4.5)
			check("link", "surface-high", 4.5)
			check("accent", "surface", 3)
			check("accent", "surface-raised", 3)
			check("action-ink", "link", 4.5)
		}
	}
}
