package udp

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dracula-q/protoM/internal/egress"
	"github.com/dracula-q/protoM/internal/exitpolicy"
	"github.com/dracula-q/protoM/internal/mux"
)

func TestEgressUDPRejectBeforeDNSAndRespectPolicy(t *testing.T) {
	proxy, hits := startTestSOCKS5UDPRelay(t, "", "", nil)
	routes, err := egress.Compile(&egress.Config{Rules: []egress.Rule{
		{DomainNames: []string{"blocked.test"}, Action: "REJECT"},
		{IPRanges: []string{"*"}, DomainNames: []string{"*"}, Action: "PROXY"},
	}}, proxy)
	if err != nil {
		t.Fatal(err)
	}
	var lookups atomic.Int32
	resolver := func(string) (*net.UDPAddr, error) {
		lookups.Add(1)
		return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}, nil
	}
	e, err := newRoutedExit(exitpolicy.New(false), resolver, routes, func(mux.Addr, []byte) { t.Error("unexpected reply") })
	if err != nil {
		t.Fatal(err)
	}
	defer e.close()
	e.send(mux.Addr{ATYP: 3, Host: "blocked.test", Port: 1234}, []byte("reject"))
	e.send(mux.Addr{ATYP: 1, Host: "127.0.0.1", Port: 1234}, []byte("private"))
	e.send(mux.Addr{ATYP: 3, Host: "private.test", Port: 1234}, []byte("private"))
	deadline := time.Now().Add(2 * time.Second)
	for {
		e.mu.Lock()
		n := len(e.waiting)
		e.mu.Unlock()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("lookup did not complete")
		}
		time.Sleep(time.Millisecond)
	}
	if lookups.Load() != 1 {
		t.Fatalf("got %d lookups, want only private.test", lookups.Load())
	}
	e.proxies.mu.Lock()
	defer e.proxies.mu.Unlock()
	if len(e.proxies.entries) != 0 || hits.Load() != 0 {
		t.Fatal("blocked datagrams opened a proxy association")
	}
}

func TestEgressUDPSlowProxyDoesNotBlockDirectOrClose(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	routes, err := egress.Compile(&egress.Config{Rules: []egress.Rule{
		{IPRanges: []string{"127.0.0.1"}, Action: "PROXY"},
	}}, ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	resolver := func(string) (*net.UDPAddr, error) { return peer.LocalAddr().(*net.UDPAddr), nil }
	e, err := newRoutedExit(allowAll, resolver, routes, func(mux.Addr, []byte) {})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		start := time.Now()
		e.close()
		if time.Since(start) > 2*time.Second {
			t.Error("closing exit waited for the SOCKS handshake")
		}
	}()
	port := uint16(peer.LocalAddr().(*net.UDPAddr).Port)
	_ = ln.SetDeadline(time.Now().Add(2 * time.Second))
	e.send(mux.Addr{ATYP: 1, Host: "127.0.0.1", Port: port}, []byte("must not go direct"))
	control, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	// Never reply to the greeting. Closing the exit must cancel this handshake.
	t.Cleanup(func() { _ = control.Close() })
	e.send(mux.Addr{ATYP: 3, Host: "direct.test", Port: port}, []byte("direct"))
	_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, _, err := peer.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "direct" {
		t.Fatalf("direct datagram = %q, err=%v", buf[:n], err)
	}
}

func TestEgressUDPRetainsBusyFlowOnSharedIP(t *testing.T) {
	routes, err := egress.Compile(&egress.Config{Rules: []egress.Rule{
		{DomainNames: []string{"a.test"}, Action: "PROXY"},
	}}, "127.0.0.1:1080")
	if err != nil {
		t.Fatal(err)
	}
	routes = routes.ForUser()
	e := &exit{routes: routes}
	// A response for a.test, then b.test, with the same address.
	resp := []byte{0, 7, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 1, 'a', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1,
		0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1}
	routes.LearnDNS(resp)
	dst := mux.Addr{ATYP: 1, Host: "192.0.2.1", Port: 443}
	ep, _ := e.route(dst)
	if ep == nil {
		t.Fatal("did not learn DNS route")
	}
	resp[13] = 'b'
	routes.LearnDNS(resp)
	if next, _ := e.route(dst); next != ep {
		t.Fatal("active flow switched routes")
	}
	dst.Port++
	if next, _ := e.route(dst); next != nil {
		t.Fatal("new flow guessed a domain on shared IP")
	}
}
