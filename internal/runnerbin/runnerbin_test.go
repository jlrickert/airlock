package runnerbin

import "testing"

func TestArch(t *testing.T) {
	for in, want := range map[string]string{"x86_64\n": "amd64", "aarch64": "arm64", "arm64": "arm64"} {
		if got, err := Arch(in); err != nil || got != want {
			t.Errorf("Arch(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := Arch("riscv64"); err == nil {
		t.Error("riscv64 accepted")
	}
}
