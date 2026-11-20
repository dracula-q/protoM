package exitpolicy

import (
	"net"
	"net/netip"
	"syscall"
	"testing"
)

func TestAllowed(t *testing.T) {
	p := New(false)
	for _, s := range []string{
		"127.0.0.1", "127.1.2.3", "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1",
		"169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255",
		"::1", "::", "fe80::1", "fc00::1", "fd12::1", "ff02::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1",
		"64:ff9b::7f00:1",
	} {
		if p.Allowed(netip.MustParseAddr(s)) {
			t.Errorf("%s allowed", s)
		}
	}
	for _, s := range []string{"1.1.1.1", "8.8.8.8", "172.32.0.1", "2606:4700::1111", "::ffff:8.8.8.8"} {
		if !p.Allowed(netip.MustParseAddr(s)) {
			t.Errorf("%s refused", s)
		}
	}
	if !New(true).Allowed(netip.MustParseAddr("127.0.0.1")) {
		t.Error("allowPrivate ignored")
	}
}

func TestDialerRefusesPrivateTargets(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	d := net.Dialer{}
	d.ControlContext = nil
	p := New(false)
	d.Control = func(network, address string, c syscallRawConn) error { return p.Control(network, address, c) }
	if _, err := d.Dial("tcp", ln.Addr().String()); err == nil {
		t.Fatal("dial to loopback succeeded")
	}
	// A name resolving to loopback is checked after resolution.
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	if _, err := d.Dial("tcp", net.JoinHostPort("localhost", port)); err == nil {
		t.Fatal("dial by name to loopback succeeded")
	}
}

type syscallRawConn = syscall.RawConn
