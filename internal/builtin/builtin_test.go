package builtin

import "testing"

func TestReserved(t *testing.T) {
	if !Reserved("list_targets") || Reserved("my_tool") {
		t.Fatal("reserved names wrong")
	}
}
