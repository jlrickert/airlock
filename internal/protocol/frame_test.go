package protocol

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestStreamRequestFraming(t *testing.T) {
	framed, err := EncodeStreamRequest(streamReq(t, `{"db":"app"}`, "cat"))
	if err != nil {
		t.Fatal(err)
	}
	// What follows the request stays unread, byte for byte.
	in := bytes.NewReader(append(framed, "the stream\n"...))
	req, perr := ReadStreamRequest(in)
	if perr != nil {
		t.Fatal(perr.Message)
	}
	if req.Op != OpStream || string(req.Script) != "cat" || !req.Tool.Stream {
		t.Fatalf("request = %+v", req)
	}
	if rest, _ := io.ReadAll(in); string(rest) != "the stream\n" {
		t.Fatalf("rest = %q", rest)
	}

	for name, in := range map[string]string{
		"empty":         "",
		"no size":       "{}\n",
		"huge size":     "99999999\n",
		"long size":     "123456789\n",
		"short body":    "50\n{}",
		"not json":      "3\nabc",
		"another op":    "25\n" + `{"v":1,"op":"run","x":"y"}`,
		"unknown field": "30\n" + `{"v":1,"op":"stream","zzz":true}`,
	} {
		if _, perr := ReadStreamRequest(strings.NewReader(in)); perr == nil || perr.Code != CodeBadRequest {
			t.Errorf("%s: %+v", name, perr)
		}
	}
}

func TestReadRequest(t *testing.T) {
	body, err := EncodeRequest(Request{Op: OpProbe, RequestID: "r1"})
	if err != nil {
		t.Fatal(err)
	}
	req, perr := ReadRequest(bytes.NewReader(body))
	if perr != nil || req.V != Version || req.Op != OpProbe || req.RequestID != "r1" {
		t.Fatalf("request = %+v, %+v", req, perr)
	}
	for name, in := range map[string]string{
		"not json":      `nope`,
		"wrong version": `{"v":2,"op":"probe"}`,
		"unknown field": `{"v":1,"op":"probe","command":"id"}`,
		"trailing":      `{"v":1,"op":"probe"} {"v":1}`,
		"too large":     `{"v":1,"op":"probe","request_id":"` + strings.Repeat("x", MaxRequest) + `"}`,
	} {
		if _, perr := ReadRequest(strings.NewReader(in)); perr == nil || perr.Code != CodeBadRequest {
			t.Errorf("%s: %+v", name, perr)
		}
	}
	// A refusal still names the request it answers.
	if req, perr := ReadRequest(strings.NewReader(`{"v":2,"op":"probe","request_id":"r2"}`)); perr == nil || req.RequestID != "r2" {
		t.Errorf("request ID lost: %+v, %+v", req, perr)
	}
	if _, err := EncodeRequest(Request{Op: OpRun, Script: make([]byte, MaxRequest)}); err == nil {
		t.Error("a request over the limit was encoded")
	}
}
