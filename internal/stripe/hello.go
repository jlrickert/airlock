package stripe

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// magic starts every lane, so a stray connection to the relay's socket is
// refused at once.
var magic = [4]byte{'A', 'L', 'N', '1'}

// SecretLen is the length of the relay's secret.
const SecretLen = 32

// Hello is a lane's first message, from airlockd to the relay: which
// stream the lane belongs to and where the stream goes.
type Hello struct {
	Secret [SecretLen]byte
	ID     [16]byte
	Lane   uint8
	Lanes  uint8
	// Network is "tcp" (Addr is 127.0.0.1:PORT) or "unix" (Addr is a
	// socket path).
	Network string
	Addr    string
}

const (
	maxNetwork = 8
	maxAddr    = 512
	maxReply   = 1024
)

// WriteTo sends the hello.
func (h Hello) WriteTo(w io.Writer) (int64, error) {
	if len(h.Network) > maxNetwork || len(h.Addr) > maxAddr {
		return 0, errors.New("stripe: hello too long")
	}
	b := make([]byte, 0, 4+SecretLen+16+3+len(h.Network)+2+len(h.Addr))
	b = append(b, magic[:]...)
	b = append(b, h.Secret[:]...)
	b = append(b, h.ID[:]...)
	b = append(b, h.Lane, h.Lanes, uint8(len(h.Network))) //nolint:gosec // checked against maxNetwork above
	b = append(b, h.Network...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(h.Addr))) //nolint:gosec // checked against maxAddr above
	b = append(b, h.Addr...)
	n, err := w.Write(b)
	return int64(n), err
}

// ReadHello reads a lane's hello. It checks only the shape; the relay
// checks the secret and the destination.
func ReadHello(r io.Reader) (Hello, error) {
	var h Hello
	var fixed [4 + SecretLen + 16 + 3]byte
	if _, err := io.ReadFull(r, fixed[:]); err != nil {
		return h, err
	}
	if [4]byte(fixed[:4]) != magic {
		return h, errors.New("stripe: not a lane")
	}
	copy(h.Secret[:], fixed[4:4+SecretLen])
	copy(h.ID[:], fixed[4+SecretLen:4+SecretLen+16])
	rest := fixed[4+SecretLen+16:]
	h.Lane, h.Lanes = rest[0], rest[1]
	nn := int(rest[2])
	if nn > maxNetwork {
		return h, errors.New("stripe: bad hello")
	}
	nb := make([]byte, nn+2)
	if _, err := io.ReadFull(r, nb); err != nil {
		return h, err
	}
	h.Network = string(nb[:nn])
	an := int(binary.BigEndian.Uint16(nb[nn:]))
	if an > maxAddr {
		return h, errors.New("stripe: bad hello")
	}
	ab := make([]byte, an)
	if _, err := io.ReadFull(r, ab); err != nil {
		return h, err
	}
	h.Addr = string(ab)
	if h.Lanes == 0 || h.Lanes > MaxLanes || h.Lane >= h.Lanes {
		return h, fmt.Errorf("stripe: lane %d of %d", h.Lane, h.Lanes)
	}
	return h, nil
}

// WriteReply answers a hello: an empty message for ready, else why not.
func WriteReply(w io.Writer, msg string) error {
	if len(msg) > maxReply {
		msg = msg[:maxReply]
	}
	b := make([]byte, 0, 3+len(msg))
	status := byte(0)
	if msg != "" {
		status = 1
	}
	b = append(b, status)
	b = binary.BigEndian.AppendUint16(b, uint16(len(msg))) //nolint:gosec // cut to maxReply above
	b = append(b, msg...)
	_, err := w.Write(b)
	return err
}

// RefusedError is the relay's refusal: it could not reach the destination
// or did not accept the lane.
type RefusedError struct{ Msg string }

func (e *RefusedError) Error() string { return e.Msg }

// ReadReply reads the relay's answer: nil when the lane is joined, a
// *RefusedError when the relay refused.
func ReadReply(r io.Reader) error {
	var hdr [3]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := int(binary.BigEndian.Uint16(hdr[1:]))
	if n > maxReply {
		return errors.New("stripe: bad reply")
	}
	msg := make([]byte, n)
	if _, err := io.ReadFull(r, msg); err != nil {
		return err
	}
	if hdr[0] == 0 {
		return nil
	}
	if n == 0 {
		msg = []byte("refused")
	}
	return &RefusedError{Msg: string(msg)}
}
