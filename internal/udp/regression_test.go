package udp

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dracula-q/protoM/internal/dialect"
	"github.com/dracula-q/protoM/internal/exitpolicy"
	"github.com/dracula-q/protoM/internal/handshake"
	"github.com/dracula-q/protoM/internal/mux"
)

// Regression: randDuration must span the full [lo, hi] interval without uint32
// truncation or divide-by-zero near 2^32 nanoseconds (~4.29 s).
func TestRandDurationCoversFullRange(t *testing.T) {
	var minD, maxD time.Duration = time.Hour, 0
	for range 5000 {
		d := randDuration(keepaliveMin, keepaliveMax)
		if d < keepaliveMin || d > keepaliveMax {
			t.Fatalf("randDuration = %v, outside [%v, %v]", d, keepaliveMin, keepaliveMax)
		}
		if d < minD {
			minD = d
		}
		if d > maxD {
			maxD = d
		}
	}
	if maxD < 22*time.Second {
		t.Fatalf("randDuration max = %v, expected close to %v", maxD, keepaliveMax)
	}
	// Edge case that used to divide by zero: uint32(hi-lo+1) == 0.
	edge := randDuration(0, time.Duration((1<<32)-1))
	if edge < 0 || edge > time.Duration((1<<32)-1) {
		t.Fatalf("edge randDuration = %v", edge)
	}
}

// Regression: oversized datagrams must return ErrBadPacket instead of silently
// truncating the 16-bit payload length.
func TestOversizedPayloadRejected(t *testing.T) {
	d := dialect.FromServerSecret([32]byte{1}, "test")
	s := &handshake.Session{}
	a := &Assoc{
		cfg:  ClientConfig{Dialect: d, Keys: s.UDPKeys([8]byte{1})},
		lost: make(chan struct{}),
	}
	huge := make([]byte, maxDatagram)
	if err := a.Send(mux.Addr{ATYP: 1, Host: "1.1.1.1", Port: 53}, huge); err != ErrBadPacket {
		t.Fatalf("Send(huge) = %v, want ErrBadPacket", err)
	}
}

// Regression: inbound datagrams from source IPs forbidden by exitpolicy must be
// dropped and must not refresh activity.
func TestExitDropsInboundFromBlockedPolicyIP(t *testing.T) {
	var delivered atomic.Int64
	e, err := newExit(exitpolicy.New(false), defaultResolver, nil, func(mux.Addr, []byte) {
		delivered.Add(1)
	})
	if err != nil {
		t.Fatal(err)
	}
	defer e.close()

	old := time.Now().Add(-time.Minute).UnixNano()
	e.active.Store(old)

	exitAddr := e.conn.LocalAddr().(*net.UDPAddr)
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: exitAddr.Port}
	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()

	for range 5 {
		if _, err := sender.WriteToUDP([]byte("spoofed"), dst); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(100 * time.Millisecond)

	if got := delivered.Load(); got != 0 {
		t.Fatalf("delivered %d packets from blocked loopback source, want 0", got)
	}
	if e.active.Load() != old {
		t.Fatal("blocked inbound packet refreshed exit activity")
	}
}

// Regression: unsolicited inbound datagrams from uncontacted senders must not
// keep an idle UDP session alive indefinitely.
func TestExitUnsolicitedInboundDoesNotRefreshIdle(t *testing.T) {
	d := testDialect(t)
	s, err := NewServer(ServerConfig{Listen: "127.0.0.1:0", Policy: allowAll, Idle: 150 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	id, keys := testKeys(t)
	if err := s.Bind([8]byte{}, id, d, keys); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	sess := s.sessions[id]
	s.mu.Unlock()
	exitPort := sess.exit.conn.LocalAddr().(*net.UDPAddr).Port

	stranger, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Close()
	target := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: exitPort}

	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(15 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
				stranger.WriteToUDP([]byte("unsolicited"), target)
			}
		}
	}()
	defer func() {
		close(stop)
		<-done
	}()

	deadline := time.Now().Add(2 * time.Second)
	for s.Sessions() != 0 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if s.Sessions() != 0 {
		t.Fatalf("session stayed alive under unsolicited inbound datagrams (%d sessions)", s.Sessions())
	}
}

// Sanity check: replies from a peer the client actually contacted DO refresh
// exit activity so one-way streaming downloads stay alive.
func TestExitKnownPeerReplyRefreshesActivity(t *testing.T) {
	got := make(chan []byte, 4)
	e, err := newExit(allowAll, defaultResolver, nil, func(_ mux.Addr, p []byte) {
		got <- append([]byte(nil), p...)
	})
	if err != nil {
		t.Fatal(err)
	}
	defer e.close()

	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	peerAddr := peer.LocalAddr().(*net.UDPAddr)

	e.send(mux.Addr{ATYP: 1, Host: "127.0.0.1", Port: uint16(peerAddr.Port)}, []byte("hi"))
	buf := make([]byte, 64)
	peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, from, err := peer.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}

	old := time.Now().Add(-time.Minute).UnixNano()
	e.active.Store(old)
	if _, err := peer.WriteToUDP([]byte("reply"), from); err != nil {
		t.Fatal(err)
	}
	select {
	case <-got:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for peer reply")
	}
	if e.active.Load() == old {
		t.Fatal("reply from contacted peer did not refresh activity")
	}
}
