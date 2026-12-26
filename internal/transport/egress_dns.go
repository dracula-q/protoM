package transport

import (
	"io"
	"net/netip"

	"github.com/dracula-q/protoM/internal/egress"
	"github.com/dracula-q/protoM/internal/routeinfo"
)

// Observe length-prefixed DNS in both directions. Each TCP connection owns
// its pending requests. Only matching replies enter the user's routing cache.
type dnsConn struct {
	io.ReadWriteCloser
	requests, replies routeinfo.DNSStream
}

func observeDNS(conn io.ReadWriteCloser, routes *egress.Router) *dnsConn {
	c := &dnsConn{ReadWriteCloser: conn}
	var pending routeinfo.DNSQueries
	c.requests.OnMsg = func(msg []byte) {
		pending.Sent(netip.AddrPort{}, msg)
	}
	c.replies.OnMsg = func(msg []byte) {
		if pending.Accept(netip.AddrPort{}, msg) {
			routes.LearnDNS(msg)
		}
	}
	return c
}

func (c *dnsConn) Write(data []byte) (int, error) {
	c.requests.Feed(data)
	return c.ReadWriteCloser.Write(data)
}

func (c *dnsConn) Read(data []byte) (int, error) {
	n, err := c.ReadWriteCloser.Read(data)
	c.replies.Feed(data[:n])
	return n, err
}

func (c *dnsConn) CloseWrite() error {
	if cw, ok := c.ReadWriteCloser.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
