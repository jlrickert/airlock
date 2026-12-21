// Package wire is what airlockd says and reads outside MCP: the API's
// request and response bodies, the error codes of the API and the owner's
// operations, the byte-stream endpoints for tunnels and their upgrade
// handshake, the shells endpoint and its frames, the shapes of what is
// open, a connection test's report, and a request's bearer and client
// address. The airlock binary imports it and nothing else of the server.
package wire
