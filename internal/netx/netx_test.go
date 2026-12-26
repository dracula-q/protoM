package netx

import (
	"errors"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestSplitPortRange(t *testing.T) {
	for in, want := range map[string][3]any{
		"0.0.0.0:443":         {"0.0.0.0", 443, 443},
		"0.0.0.0:20000-20100": {"0.0.0.0", 20000, 20100},
		"[::]:8443":           {"::", 8443, 8443},
		"127.0.0.1:0":         {"127.0.0.1", 0, 0},
	} {
		h, lo, hi, err := SplitPortRange(in)
		if err != nil || h != want[0] || lo != want[1] || hi != want[2] {
			t.Errorf("%s: %s %d %d %v", in, h, lo, hi, err)
		}
		if back := JoinPortRange(h, lo, hi); back != in {
			t.Errorf("%s: joined back as %s", in, back)
		}
	}
	for _, bad := range []string{"host", "h:70000", "h:20-10", "h:1-2000", "h:0-10", "h:a-b", "h:1-"} {
		if _, _, _, err := SplitPortRange(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

type failing struct {
	net.Listener
	n atomic.Int64
}

func (l *failing) Accept() (net.Conn, error) {
	if l.n.Add(-1) >= 0 {
		return nil, &net.OpError{Op: "accept", Err: syscall.EMFILE}
	}
	return l.Listener.Accept()
}

func TestAcceptWaitsOutFailures(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &failing{Listener: ln}
	f.n.Store(3)
	go func() {
		time.Sleep(50 * time.Millisecond)
		c, err := net.Dial("tcp", ln.Addr().String())
		if err == nil {
			c.Close()
		}
	}()
	c, err := Accept(f)
	if err != nil {
		t.Fatalf("Accept gave up: %v", err)
	}
	c.Close()
	ln.Close()
	if _, err := Accept(f); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed listener: %v", err)
	}
}

// Regression: replies to a SOCKS5 UDP association must come from the relay
// address returned by UDP ASSOCIATE, not from an unrelated UDP source.
func TestSOCKS5UDPAssocReadFromRejectsOtherSources(t *testing.T) {
	loopback := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	relay, err := net.ListenUDP("udp4", loopback)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	sock, err := net.ListenUDP("udp4", loopback)
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	attacker, err := net.ListenUDP("udp4", loopback)
	if err != nil {
		t.Fatal(err)
	}
	defer attacker.Close()

	assoc := &SOCKS5UDPAssoc{udpConn: sock, relayAddr: relay.LocalAddr().(*net.UDPAddr)}
	clientAddr := sock.LocalAddr().(*net.UDPAddr)
	bad, err := EncodeSOCKS5UDPDatagram(SOCKS5ATYPIPv4, "127.0.0.1", 53, []byte("injected"))
	if err != nil {
		t.Fatal(err)
	}
	good, err := EncodeSOCKS5UDPDatagram(SOCKS5ATYPIPv4, "127.0.0.1", 53, []byte("relay"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := attacker.WriteToUDP(bad, clientAddr); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if _, err := relay.WriteToUDP(good, clientAddr); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	type result struct {
		payload string
		err     error
	}
	got := make(chan result, 1)
	go func() {
		_, _, _, _, payload, err := assoc.ReadFrom(buf)
		got <- result{string(payload), err}
	}()
	select {
	case res := <-got:
		if res.err != nil || res.payload != "relay" {
			t.Fatalf("ReadFrom = %q, %v; want relay payload", res.payload, res.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadFrom did not return the relay reply")
	}
}
