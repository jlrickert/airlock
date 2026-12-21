package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"testing"
)

func TestLogRecord(t *testing.T) {
	ring := NewRing(4)
	var out bytes.Buffer
	log := NewLog(ring.Handler(slog.NewJSONHandler(&out, nil)))
	who := Actor{Name: "ci", Kind: "agent", Via: ViaAPI, Addr: "192.0.2.7", Login: "ssh_1a2b"}
	log.Record(Event{Type: ToolCall, Actor: who, Target: "web-1", Attrs: []any{"port", 5432}})
	log.Record(Event{Type: ToolCall, Actor: Actor{Name: "ci", Via: ViaMCP}, Target: "web-1", Tool: "uptime",
		Subject: "out_1", Err: errors.New(" the server is unreachable\n")})

	recs, _ := ring.Read(0, Filter{}, 0)
	if len(recs) != 2 {
		t.Fatalf("%d records", len(recs))
	}
	open, call := recs[0], recs[1]
	if open.Type != ToolCall || !open.OK() || open.Str(KeyActor) != "ci" || open.Str(KeyActorKind) != "agent" ||
		open.Str(KeyVia) != ViaAPI || open.Str(KeyAddr) != "192.0.2.7" || open.Str(KeyLogin) != "ssh_1a2b" ||
		open.Str(KeyTarget) != "web-1" || open.Attrs["port"] != int64(5432) {
		t.Fatalf("open = %+v", open)
	}
	// What an event does not say is left out, not written empty.
	for _, k := range []string{KeySubject, KeyTool, KeyError} {
		if _, ok := open.Attrs[k]; ok {
			t.Errorf("open has %q", k)
		}
	}
	if call.OK() || call.Str(KeyError) != "the server is unreachable" || call.Str(KeyTool) != "uptime" ||
		call.Str(KeySubject) != "out_1" {
		t.Fatalf("call = %+v", call)
	}
	if _, ok := call.Attrs[KeyLogin]; ok {
		t.Error("a call outside a login names one")
	}

	// The file gets the type as the message, and a refusal as a warning.
	var lines []map[string]any
	for _, l := range bytes.Split(bytes.TrimSpace(out.Bytes()), []byte("\n")) {
		var m map[string]any
		if err := json.Unmarshal(l, &m); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, m)
	}
	if lines[0]["msg"] != ToolCall || lines[0]["level"] != "INFO" || lines[1]["level"] != "WARN" || lines[1]["ok"] != false {
		t.Fatalf("lines = %v", lines)
	}

	// The ring keeps records its next handler would not take.
	quiet := NewRing(1)
	NewLog(quiet.Handler(slog.DiscardHandler)).Record(Event{Type: ToolCall})
	if recs, _ := quiet.Read(0, Filter{}, 0); len(recs) != 1 {
		t.Fatalf("a discarding handler lost the record: %v", recs)
	}

	// A nil log drops events.
	var none *Log
	none.Record(Event{Type: ToolCall})
}
