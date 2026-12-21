// Package wire is what airlockd says and reads outside MCP: the API's
// request and response bodies, the error codes of the API and the owner's
// operations, a connection test's report, and a request's bearer and client
// address. The airlock binary imports it and nothing else of the server.
package wire
