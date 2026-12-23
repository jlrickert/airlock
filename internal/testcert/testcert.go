// Package testcert makes certificates for tests, and a database server
// that shows one.
package testcert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"testing"
	"time"
)

// New is a certificate for the names, good until a time, and the PEM of
// the CA that vouches for it, which is itself.
func New(t testing.TB, until time.Time, names ...string) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: until.AddDate(-1, 0, 0), NotAfter: until,
		DNSNames: names, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// PostgreSQL listens on this machine as a PostgreSQL server that logs
// anyone in and then answers every query with nothing. It offers TLS when it has a
// certificate. Each login is reported on the channel as whether it was
// over TLS.
func PostgreSQL(t testing.TB, cert *tls.Certificate) (port int, logins <-chan bool) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	out := make(chan bool, 100)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(time.Minute))
				serve(conn, cert, out)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, out
}

// serve answers a request for TLS, which is a startup message with a code
// of its own, and then a login.
func serve(conn net.Conn, cert *tls.Certificate, logins chan<- bool) {
	secure := false
	for {
		var head [8]byte
		if _, err := io.ReadFull(conn, head[:]); err != nil {
			return
		}
		if binary.BigEndian.Uint32(head[4:]) == 80877103 {
			if cert == nil {
				_, _ = conn.Write([]byte("N"))
				continue
			}
			_, _ = conn.Write([]byte("S"))
			conn, secure = tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12}), true
			continue
		}
		if _, err := io.CopyN(io.Discard, conn, int64(binary.BigEndian.Uint32(head[:4]))-8); err != nil {
			return
		}
		logins <- secure
		// Logged in, the key to cancel with, and ready.
		_, _ = conn.Write([]byte("R\x00\x00\x00\x08\x00\x00\x00\x00" + "K\x00\x00\x00\x0c\x00\x00\x00\x07\x01\x02\x03\x04" + "Z\x00\x00\x00\x05I"))
		for {
			// A type and a length, which counts itself.
			var head [5]byte
			if _, err := io.ReadFull(conn, head[:]); err != nil {
				return
			}
			if _, err := io.CopyN(io.Discard, conn, int64(binary.BigEndian.Uint32(head[1:]))-4); err != nil {
				return
			}
			if head[0] == 'Q' { // a ping: an empty answer, and ready
				_, _ = conn.Write([]byte("I\x00\x00\x00\x04" + "Z\x00\x00\x00\x05I"))
			}
		}
	}
}
