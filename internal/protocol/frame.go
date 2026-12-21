package protocol

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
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
