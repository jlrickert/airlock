package wire

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// ShellProtocol is the Upgrade token of the HTTPS shell endpoint.
const ShellProtocol = "airlock-shell/1"

// ShellPath is where the endpoint is mounted: GET /shell/{connection}.
const ShellPath = "/shell/"

// ShellHeader carries the ShellOpen as base64url JSON, so the command
// stays out of URLs and errors can still be plain HTTP responses.
const ShellHeader = "Airlock-Shell"

// ShellOpen says what to run. No command means a login shell.
type ShellOpen struct {
	Command string            `json:"command,omitempty"`
	PTY     bool              `json:"pty,omitempty"`
	Term    string            `json:"term,omitempty"`
	Cols    int               `json:"cols,omitempty"`
	Rows    int               `json:"rows,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
}

// After the 101 both sides exchange frames: a type byte, a big-endian
// uint32 payload length, and the payload.
const (
	FrameStdin  byte = 'i' // client: bytes for the session's stdin
	FrameEOF    byte = 'e' // client: stdin is finished
	FrameResize byte = 'r' // client: JSON TermSize
	FrameSignal byte = 's' // client: signal name (INT, TERM, ...)
	FrameStdout byte = 'o' // server: stdout bytes
	FrameStderr byte = 'E' // server: stderr bytes
	FrameExit   byte = 'x' // server: JSON ShellExit, then the connection closes
)

// MaxFrame bounds one frame's payload.
const MaxFrame = 1 << 20

// ShellExited is the reason of a session whose remote side ended it.
const ShellExited = "exited"

// TermSize is a terminal size.
type TermSize struct {
	Cols int `json:"cols"`
	Rows int `json:"rows"`
}

// ShellExit ends a session. Reason is ShellExited when the remote side
// ended it; anything else means airlock did.
type ShellExit struct {
	Code      int    `json:"code"`
	Signal    string `json:"signal,omitempty"`
	Reason    string `json:"reason"`
	Recording string `json:"recording,omitempty"`
}

// ReadFrame reads one frame.
func ReadFrame(r *bufio.Reader) (byte, []byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(h[1:])
	if n > MaxFrame {
		return 0, nil, fmt.Errorf("frame of %d bytes is too large", n)
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return 0, nil, err
	}
	return h[0], p, nil
}

// FrameWriter writes frames from several goroutines.
type FrameWriter struct {
	mu sync.Mutex
	W  io.Writer
}

// Frame writes one frame, splitting payloads over MaxFrame.
func (f *FrameWriter) Frame(t byte, p []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for first := true; first || len(p) > 0; first = false {
		n := min(len(p), MaxFrame)
		var h [5]byte
		h[0] = t
		binary.BigEndian.PutUint32(h[1:], uint32(n))
		if _, err := f.W.Write(append(h[:], p[:n]...)); err != nil {
			return err
		}
		p = p[n:]
	}
	return nil
}

// JSON writes a frame with a JSON payload.
func (f *FrameWriter) JSON(t byte, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return f.Frame(t, b)
}

// FrameStream is an io.Writer that sends each write as frames of one type.
type FrameStream struct {
	F    *FrameWriter
	Type byte
}

func (s FrameStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := s.F.Frame(s.Type, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// ShellRequest asks for a shell grant.
type ShellRequest struct {
	Connection string `json:"connection"`
}

// ShellGrant is a single-use grant to open one shell on a connection.
// Grant is its secret, shown once; the CLI presents it at /shell in place
// of the owner's token.
type ShellGrant struct {
	ID         string    `json:"id"`
	Connection string    `json:"connection"`
	Expires    time.Time `json:"expires"`
	Secret     string    `json:"grant"`
}

// ShellStatus lists open sessions.
type ShellStatus struct {
	Sessions []ShellInfo `json:"sessions"`
	Limits   LimitView   `json:"limits"`
}

// ShellInfo describes an open shell or command, or a file transfer.
type ShellInfo struct {
	ID string `json:"id"` // its recording ID
	// Mode is the kind of session, as its recording names it.
	Mode string `json:"mode"`
	// Kind and Name say who opened it.
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	Addr       string `json:"addr,omitempty"`
	Via        string `json:"via,omitempty"`
	Connection string `json:"connection"`
	// Parent is the owner's grant it belongs to, or the SSH login.
	Parent     string    `json:"parent,omitempty"`
	Opened     time.Time `json:"opened"`
	LastActive time.Time `json:"last_active"`
}

// RecordingAccess is a single-use pass to read one recording.
type RecordingAccess struct {
	ID      string    `json:"id"`
	Secret  string    `json:"secret"`
	Expires time.Time `json:"expires"`
}

// RecordingAccessHeader carries a RecordingAccess secret on
// GET /recordings/{id}.
const RecordingAccessHeader = "Airlock-Recording-Access"
