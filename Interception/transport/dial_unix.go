//go:build !windows

package transport

import (
	"net"
	"time"
)

// listenControl listens on a Unix socket or TCP address.
func listenControl(network, address string) (net.Listener, error) {
	return net.Listen(network, address)
}

// dialControl dials a Unix socket or TCP address.
func dialControl(network, address string, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout(network, address, timeout)
}
