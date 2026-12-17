// Package netx holds small networking helpers shared by protoM's listeners.
package netx

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"
)

// IsLoopbackListen reports whether addr binds to a loopback interface
// (127.0.0.0/8, ::1, or localhost).
func IsLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().IsLoopback()
	}
	return false
}

const (
	backoffMin = 5 * time.Millisecond
	backoffMax = time.Second
)

// Accept returns the next connection. It waits out failures such as running out
// of file descriptors, which an attacker can cause: a listener must survive them
// and work again once connections close. It fails only when the listener is
// closed.
func Accept(ln net.Listener) (net.Conn, error) {
	backoff := backoffMin
	for {
		c, err := ln.Accept()
		if err == nil {
			return c, nil
		}
		if errors.Is(err, net.ErrClosed) {
			return nil, err
		}
		time.Sleep(backoff)
		backoff = min(2*backoff, backoffMax)
	}
}
