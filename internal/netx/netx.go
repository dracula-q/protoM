// Package netx holds small networking helpers shared by protoM's listeners.
package netx

import (
	"errors"
	"net"
	"time"
)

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
