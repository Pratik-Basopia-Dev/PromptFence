//go:build windows

package transport

import (
	"net"
	"time"

	"github.com/Microsoft/go-winio"
)

// listenControl listens on a named pipe (Windows) or TCP address.
func listenControl(network, address string) (net.Listener, error) {
	if network == "pipe" {
		return winio.ListenPipe(address, &winio.PipeConfig{
			SecurityDescriptor: "D:P(A;;GA;;;OW)", // owner-only access
		})
	}
	return net.Listen(network, address)
}

// dialControl dials a named pipe (Windows) or TCP address.
func dialControl(network, address string, timeout time.Duration) (net.Conn, error) {
	if network == "pipe" {
		return winio.DialPipe(address, &timeout)
	}
	return net.DialTimeout(network, address, timeout)
}
