package wire

// Error is the error body: {"error": {...}}.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}
