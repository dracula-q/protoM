package udp

import (
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dracula-q/protoM/internal/mux"
)

func TestServerPerUserSessionCap(t *testing.T) {
	d := testDialect(t)
	s, err := NewServer(ServerConfig{
		Listen:             "127.0.0.1:0",
		Policy:             allowAll,
		MaxSessions:        10,
		MaxSessionsPerUser: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	alice := [8]byte{1}
	bob := [8]byte{2}
	for i := range 2 {
		id, keys := testKeys(t)
		if err := s.Bind(alice, id, d, keys); err != nil {
			t.Fatalf("alice bind %d: %v", i, err)
		}
	}
	id3, keys3 := testKeys(t)
	if err := s.Bind(alice, id3, d, keys3); !errors.Is(err, ErrTooManySessions) {
		t.Fatalf("alice 3rd bind = %v, want ErrTooManySessions", err)
	}
	// Bob must still be able to bind within the global limit.
	idBob, keysBob := testKeys(t)
	if err := s.Bind(bob, idBob, d, keysBob); err != nil {
		t.Fatalf("bob bind failed despite per-user cap: %v", err)
	}
}

func TestServerOnTrafficAccountsAndDropsWhenDisallowed(t *testing.T) {
	d := testDialect(t)
	var rxBytes, txBytes, rxPkts, txPkts atomic.Int64
	var allow atomic.Bool
	allow.Store(true)

	s, err := NewServer(ServerConfig{
		Listen: "127.0.0.1:0",
		Policy: allowAll,
		OnTraffic: func(_ [8]byte, up, down, rPkt, tPkt int64) bool {
			rxBytes.Add(up)
			txBytes.Add(down)
			rxPkts.Add(rPkt)
			txPkts.Add(tPkt)
			return allow.Load()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(buf[:n], from)
		}
	}()

	id, keys := testKeys(t)
	if err := s.Bind([8]byte{7}, id, d, keys); err != nil {
		t.Fatal(err)
	}
	lo, hi := s.Ports()
	got := make(chan []byte, 4)
	a, err := Dial(ClientConfig{
		Host:     "127.0.0.1",
		PortLow:  lo,
		PortHigh: hi,
		Dialect:  d,
		Keys:     keys,
		Recv:     func(_ mux.Addr, p []byte) { got <- append([]byte(nil), p...) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	echoAddr := mux.Addr{ATYP: 1, Host: "127.0.0.1", Port: uint16(echo.LocalAddr().(*net.UDPAddr).Port)}
	if err := a.Send(echoAddr, []byte("hello-udp")); err != nil {
		t.Fatal(err)
	}
	select {
	case p := <-got:
		if string(p) != "hello-udp" {
			t.Fatalf("got %q, want hello-udp", p)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for UDP echo")
	}

	if rxBytes.Load() == 0 || txBytes.Load() == 0 || rxPkts.Load() < 1 || txPkts.Load() < 1 {
		t.Fatalf("expected non-zero UDP accounting: rxB=%d txB=%d rxP=%d txP=%d",
			rxBytes.Load(), txBytes.Load(), rxPkts.Load(), txPkts.Load())
	}

	// Disallow traffic: next packet must immediately drop the server session.
	allow.Store(false)
	_ = a.Send(echoAddr, []byte("over-quota"))
	deadline := time.Now().Add(2 * time.Second)
	for s.Sessions() != 0 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if s.Sessions() != 0 {
		t.Fatalf("expected disallowed UDP session to be dropped, sessions=%d", s.Sessions())
	}
}

func TestServeTunnelCloseWriteAndAssocPingClose(t *testing.T) {
	rwc, err := ServeTunnel(allowAll)
	if err != nil {
		t.Fatal(err)
	}
	cw, ok := rwc.(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("ServeTunnel does not implement CloseWrite")
	}
	if err := cw.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	var buf [16]byte
	if _, err := rwc.Read(buf[:]); err == nil {
		t.Fatal("expected error reading after CloseWrite on tunnel")
	}

	// Verify Assoc.Ping unblocks promptly on Close().
	d := testDialect(t)
	s, err := NewServer(ServerConfig{Listen: "127.0.0.1:0", Policy: allowAll})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	id, keys := testKeys(t)
	if err := s.Bind([8]byte{9}, id, d, keys); err != nil {
		t.Fatal(err)
	}
	lo, hi := s.Ports()
	a, err := Dial(ClientConfig{
		Host:     "127.0.0.1",
		PortLow:  lo,
		PortHigh: hi,
		Dialect:  d,
		Keys:     keys,
		Recv:     func(mux.Addr, []byte) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Close server so pings won't answer, then close assoc mid-Ping.
	s.Close()
	start := time.Now()
	time.AfterFunc(40*time.Millisecond, func() { _ = a.Close() })
	_, _, err = a.Ping(5, 5*time.Second)
	if !errors.Is(err, ErrClosed) {
		t.Fatalf("Ping after Close = %v, want ErrClosed", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("Ping took too long after Close: %v", time.Since(start))
	}
}
