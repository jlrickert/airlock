package protocol

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
)

// EncodeRequest is a request as ReadRequest reads it.
func EncodeRequest(req Request) ([]byte, error) {
	req.V = Version
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	if len(body) > MaxRequest {
		return nil, fmt.Errorf("request larger than %d bytes", MaxRequest)
	}
	return body, nil
}

// ReadRequest reads the one request that is the whole of in. The request
// comes back with an error too, as far as it was read, so the answer can
// carry its ID.
func ReadRequest(in io.Reader) (Request, *Error) {
	data, err := io.ReadAll(io.LimitReader(in, MaxRequest+1))
	if err != nil {
		return Request{}, bad("could not read the request")
	}
	if len(data) > MaxRequest {
		return Request{}, bad("request too large")
	}
	return decodeRequest(data)
}

// EncodeStreamRequest is a stream request as ReadStreamRequest reads it:
// the request's size in decimal, a newline, then that many bytes of JSON.
func EncodeStreamRequest(req Request) ([]byte, error) {
	req.Op = OpStream
	body, err := EncodeRequest(req)
	if err != nil {
		return nil, err
	}
	return append(strconv.AppendInt(nil, int64(len(body)), 10), append([]byte{'\n'}, body...)...), nil
}

// ReadStreamRequest reads a length-prefixed stream request. It reads a
// byte at a time up to the newline and then exactly the request, so
// whatever follows stays unread for the script.
func ReadStreamRequest(in io.Reader) (Request, *Error) {
	var digits []byte
	one := make([]byte, 1)
	for {
		if _, err := io.ReadFull(in, one); err != nil {
			return Request{}, bad("could not read the request size")
		}
		if one[0] == '\n' {
			break
		}
		if one[0] < '0' || one[0] > '9' || len(digits) >= 8 {
			return Request{}, bad("the request size is not a number")
		}
		digits = append(digits, one[0])
	}
	n, err := strconv.Atoi(string(digits))
	if err != nil || n < 2 || n > MaxRequest {
		return Request{}, bad("the request size is out of range")
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(in, data); err != nil {
		return Request{}, bad("could not read the request")
	}
	req, perr := decodeRequest(data)
	if perr == nil && req.Op != OpStream {
		perr = bad(fmt.Sprintf("op %q is not a stream", req.Op))
	}
	return req, perr
}

// decodeRequest accepts exactly one request of this protocol version, with
// no field it does not know.
func decodeRequest(data []byte) (Request, *Error) {
	var req Request
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return Request{}, bad("request is not valid JSON")
	}
	if dec.More() {
		return req, bad("trailing data after the request")
	}
	if req.V != Version {
		return req, bad(fmt.Sprintf("unsupported protocol version %d", req.V))
	}
	return req, nil
}

func bad(msg string) *Error { return &Error{Code: CodeBadRequest, Message: msg} }
