package builtin

import "testing"

func TestAllBuiltinsLoad(t *testing.T) {
	want := []string{"checksum", "disk_usage", "find", "grep", "list_dir", "read_file", "stat", "tail_file"}
	got := Names()
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v", got)
		}
	}
}

func TestReserved(t *testing.T) {
	if !Reserved("grep") || !Reserved("list_targets") || Reserved("my_tool") {
		t.Fatal("reserved names wrong")
	}
}
