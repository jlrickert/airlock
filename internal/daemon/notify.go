package daemon

import (
	"net"
	"os"
)

// notifySystemd tells systemd how the service is doing ("READY=1",
// "STOPPING=1") when it runs under a Type=notify unit. With the unit
// waiting for READY, `systemctl start` returns only once every listener
// and the admin socket accept connections, so a command run right after
// it finds the daemon. Outside systemd it does nothing.
func notifySystemd(state string) {
	path := os.Getenv("NOTIFY_SOCKET")
	if path == "" {
		return
	}
	if path[0] == '@' { // an abstract socket
		path = "\x00" + path[1:]
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		return
	}
	defer func() { _ = c.Close() }()
	_, _ = c.Write([]byte(state))
}
