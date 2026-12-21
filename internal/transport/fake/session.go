package fake

import (
	"io"
	"sync"

	"github.com/jlrickert/airlock/internal/transport"
)

// Session is an in-memory transport.Session driven by a function.
type Session struct {
	inR, outR, errR *io.PipeReader
	inW, outW, errW *io.PipeWriter

	mu      sync.Mutex
	Resizes [][2]int
	Signals []string
	exit    transport.Exit
	done    chan struct{}
	once    sync.Once
	sig     chan string
}

// NewSession runs fn with the session's stdin, stdout and stderr; its
// return value is the exit. Resize and Signal calls are recorded, and a
// signal is delivered to sig when it is not nil.
func NewSession(fn func(stdin io.Reader, stdout, stderr io.Writer, sig <-chan string) transport.Exit) *Session {
	s := &Session{done: make(chan struct{})}
	s.inR, s.inW = io.Pipe()
	s.outR, s.outW = io.Pipe()
	s.errR, s.errW = io.Pipe()
	sig := make(chan string, 8)
	s.sig = sig
	go func() {
		e := fn(s.inR, s.outW, s.errW, sig)
		s.mu.Lock()
		s.exit = e
		s.mu.Unlock()
		_ = s.outW.Close()
		_ = s.errW.Close()
		close(s.done)
	}()
	return s
}

// Stdin implements transport.Session.
func (s *Session) Stdin() io.WriteCloser { return s.inW }

// Stdout implements transport.Session.
func (s *Session) Stdout() io.Reader { return s.outR }

// Stderr implements transport.Session.
func (s *Session) Stderr() io.Reader { return s.errR }

// Resize implements transport.Session.
func (s *Session) Resize(w, h int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Resizes = append(s.Resizes, [2]int{w, h})
	return nil
}

// Signal implements transport.Session.
func (s *Session) Signal(name string) error {
	s.mu.Lock()
	s.Signals = append(s.Signals, name)
	s.mu.Unlock()
	select {
	case s.sig <- name:
	default:
	}
	return nil
}

// Wait implements transport.Session.
func (s *Session) Wait() (transport.Exit, error) {
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.exit, nil
}

// Close implements transport.Session; it ends stdin and output.
func (s *Session) Close() error {
	s.once.Do(func() {
		_ = s.inW.Close()
		_ = s.inR.Close()
		_ = s.outR.Close()
		_ = s.errR.Close()
	})
	return nil
}

// Seen returns the recorded resizes and signals.
func (s *Session) Seen() ([][2]int, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][2]int(nil), s.Resizes...), append([]string(nil), s.Signals...)
}
