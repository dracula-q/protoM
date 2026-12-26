package udp

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dracula-q/protoM/internal/dialect"
	"github.com/dracula-q/protoM/internal/exitpolicy"
	"github.com/dracula-q/protoM/internal/handshake"
	"github.com/dracula-q/protoM/internal/mux"
)

var allowAll = exitpolicy.New(true)

func port(s *Server) uint16 {
	lo, _ := s.Ports()
	return lo
}

func testDialect(t *testing.T) *dialect.Dialect {
	t.Helper()
	var secret [32]byte
	rand.Read(secret[:])
	return dialect.FromServerSecret(secret, "udp-test")
}

func testKeys(t *testing.T) ([8]byte, handshake.UDPKeys) {
	t.Helper()
	var s handshake.Session
	rand.Read(s.UDPSecret[:])
	var id [8]byte
	rand.Read(id[:])
	return id, s.UDPKeys(id)
}

// startUDPEcho returns a UDP echo target and a counter of datagrams it got.
func startUDPEcho(t *testing.T) (mux.Addr, *atomic.Int64) {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	var n atomic.Int64
	go func() {
		buf := make([]byte, 65535)
		for {
			k, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			n.Add(1)
			c.WriteToUDP(buf[:k], from)
		}
	}()
	return mux.Addr{ATYP: 1, Host: "127.0.0.1", Port: uint16(c.LocalAddr().(*net.UDPAddr).Port)}, &n
}

type inbox struct {
	ch chan []byte
}

func newInbox() *inbox { return &inbox{ch: make(chan []byte, 256)} }

func (b *inbox) recv(_ mux.Addr, p []byte) {
	b.ch <- append([]byte(nil), p...)
}

func (b *inbox) want(t *testing.T, msg []byte) {
	t.Helper()
	select {
	case got := <-b.ch:
		if !bytes.Equal(got, msg) {
			t.Fatalf("got %q, want %q", got, msg)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("no reply for %q", msg)
	}
}

func startPair(t *testing.T, mut func(*ClientConfig)) (*Server, *Assoc, *inbox) {
	t.Helper()
	d := testDialect(t)
	s, err := NewServer(ServerConfig{Listen: "127.0.0.1:0", Policy: allowAll})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	id, keys := testKeys(t)
	if err := s.Bind([8]byte{}, id, d, keys); err != nil {
		t.Fatal(err)
	}
	in := newInbox()
	cfg := ClientConfig{Dialect: d, Host: "127.0.0.1", PortLow: port(s), Keys: keys, Recv: in.recv}
	if mut != nil {
		mut(&cfg)
	}
	a, err := Dial(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	return s, a, in
}

func TestEchoOverUDP(t *testing.T) {
	_, a, in := startPair(t, nil)
	echo, _ := startUDPEcho(t)
	if a.UsesTunnel() {
		t.Fatal("fell back to the tunnel on a working path")
	}
	for i := 0; i < 50; i++ {
		msg := []byte("datagram " + strconv.Itoa(i))
		if err := a.Send(echo, msg); err != nil {
			t.Fatal(err)
		}
		in.want(t, msg)
	}
	// A domain resolves at the exit.
	byName := mux.Addr{ATYP: 3, Host: "localhost", Port: echo.Port}
	if err := a.Send(byName, []byte("named")); err != nil {
		t.Fatal(err)
	}
	in.want(t, []byte("named"))
}

func TestPacketsLookRandomAndKeepSize(t *testing.T) {
	d := testDialect(t)
	_, keys := testKeys(t)
	s, err := newSender(d, keys.C2S)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for i := 0; i < 2000; i++ {
		p := s.seal(typeData, make([]byte, 100))
		off := 0
		if i < prefixedPackets {
			off = 8 // inspect past any prefix
		}
		tag := string(p[off : off+tagSize])
		if seen[tag] {
			t.Fatalf("tag repeats at packet %d", i)
		}
		seen[tag] = true
		if i >= prefixedPackets {
			if extra := len(p) - 100 - Overhead; extra < d.UDPPad.Lo || extra > d.UDPPad.Hi {
				t.Fatalf("padding %d outside %+v", extra, d.UDPPad)
			}
		}
	}
	// Padding must not push a full-size datagram past the path MTU.
	for i := 0; i < 200; i++ {
		s.counter.Store(100)
		if p := s.seal(typeData, make([]byte, 1400)); len(p) > padMTU {
			t.Fatalf("%d-byte packet", len(p))
		}
	}
}

// udpRelay forwards datagrams between a client and the server and can inject
// copies, to play the part of an attacker on the path.
type udpRelay struct {
	c      *net.UDPConn
	mu     sync.Mutex
	client *net.UDPAddr
	seen   [][]byte
	server *net.UDPAddr
}

func startRelay(t *testing.T, server string, maxUp, maxDown int) *udpRelay {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	u, err := net.ResolveUDPAddr("udp", server)
	if err != nil {
		t.Fatal(err)
	}
	r := &udpRelay{c: c, server: u}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if from.IP.Equal(u.IP) && from.Port == u.Port {
				r.mu.Lock()
				to := r.client
				r.mu.Unlock()
				if to != nil && n <= maxDown {
					c.WriteToUDP(buf[:n], to)
				}
				continue
			}
			r.mu.Lock()
			r.client = from
			r.seen = append(r.seen, append([]byte(nil), buf[:n]...))
			r.mu.Unlock()
			if n <= maxUp {
				c.WriteToUDP(buf[:n], u)
			}
		}
	}()
	return r
}

func TestReplayIsIgnored(t *testing.T) {
	d := testDialect(t)
	s, err := NewServer(ServerConfig{Listen: "127.0.0.1:0", Policy: allowAll})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	id, keys := testKeys(t)
	if err := s.Bind([8]byte{}, id, d, keys); err != nil {
		t.Fatal(err)
	}
	echo, count := startUDPEcho(t)
	in := newInbox()
	// Direct path for the client; the attacker replays what it records.
	a, err := Dial(ClientConfig{Dialect: d, Host: "127.0.0.1", PortLow: port(s), Keys: keys, Recv: in.recv})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	// Seal the packet the attacker would have recorded.
	b, _ := appendAddr(nil, echo)
	pkt := a.send.seal(typeData, append(b, []byte("once")...))
	attacker, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port(s))})
	if err != nil {
		t.Fatal(err)
	}
	defer attacker.Close()
	for i := 0; i < 5; i++ {
		attacker.Write(pkt)
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if got := count.Load(); got != 1 {
		t.Fatalf("target got the datagram %d times", got)
	}
}

func TestStrangersGetSilence(t *testing.T) {
	s, a, in := startPair(t, nil)
	echo, count := startUDPEcho(t)
	c, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port(s))})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, n := range []int{0, 1, 7, 8, 26, 27, 64, 1400} {
		b := make([]byte, n)
		rand.Read(b)
		c.Write(b)
	}
	c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, _ := c.Read(make([]byte, 64)); n > 0 {
		t.Fatalf("server answered a stranger with %d bytes", n)
	}
	if count.Load() != 0 {
		t.Fatal("garbage reached a target")
	}
	// The real client is unaffected.
	a.Send(echo, []byte("still here"))
	in.want(t, []byte("still here"))
}

func TestTamperedPacketRejected(t *testing.T) {
	d := testDialect(t)
	_, keys := testKeys(t)
	snd, err := newSender(d, keys.C2S)
	if err != nil {
		t.Fatal(err)
	}
	tb := newTable()
	if _, err := newReceiver(tb, keys.C2S, nil); err != nil {
		t.Fatal(err)
	}
	pkt := snd.seal(typeData, []byte("payload"))
	for i := range pkt {
		bad := append([]byte(nil), pkt...)
		bad[i] ^= 0x40
		if r, _, _ := tb.open(bad, d.UDPPrefix.Hi); r != nil {
			t.Fatalf("flipped byte %d accepted", i)
		}
	}
	// A failed attempt must not consume the tag of the real packet.
	if r, typ, p := tb.open(pkt, d.UDPPrefix.Hi); r == nil || typ != typeData || string(p) != "payload" {
		t.Fatal("real packet lost after tampered copies")
	}
	if r, _, _ := tb.open(pkt, d.UDPPrefix.Hi); r != nil {
		t.Fatal("second delivery accepted")
	}
}

func TestWindowHandlesReorderingAndAge(t *testing.T) {
	d := testDialect(t)
	_, keys := testKeys(t)
	snd, err := newSender(d, keys.C2S)
	if err != nil {
		t.Fatal(err)
	}
	tb := newTable()
	r, err := newReceiver(tb, keys.C2S, nil)
	if err != nil {
		t.Fatal(err)
	}
	var pkts [][]byte
	for i := 0; i < 5000; i++ {
		pkts = append(pkts, snd.seal(typeData, []byte{byte(i)}))
	}
	open := func(i int) bool {
		got, _, _ := tb.open(pkts[i], d.UDPPrefix.Hi)
		return got != nil
	}
	// Out of order within the window.
	for _, i := range []int{5, 3, 4, 0, 2, 1, 900, 700} {
		if !open(i) {
			t.Fatalf("packet %d refused", i)
		}
	}
	// Past the window ahead: lost, not fatal.
	if open(900 + windowAhead + 5) {
		t.Fatal("packet far ahead of the window accepted")
	}
	// Sliding forward makes old packets invalid and adds new tags only.
	for i := 901; i < 2000; i++ {
		if !open(i) {
			t.Fatalf("packet %d refused", i)
		}
	}
	if open(100) {
		t.Fatal("packet older than the window accepted")
	}
	tb.mu.Lock()
	entries := len(tb.m)
	tb.mu.Unlock()
	if entries > windowAhead+windowBehind+2 {
		t.Fatalf("table holds %d tags: window leaks", entries)
	}
	r.remove()
	if len(tb.m) != 0 {
		t.Fatalf("%d tags left after remove", len(tb.m))
	}
}

func TestPortChangesKeepFlow(t *testing.T) {
	s, a, in := startPair(t, func(c *ClientConfig) { c.HopEvery = 30 * time.Millisecond })
	echo, _ := startUDPEcho(t)
	ports := map[int]bool{}
	deadline := time.Now().Add(3 * time.Second)
	for i := 0; len(ports) < 4 && time.Now().Before(deadline); i++ {
		msg := []byte("hop " + strconv.Itoa(i))
		a.Send(echo, msg)
		in.want(t, msg)
		ports[a.sock.Load().LocalAddr().(*net.UDPAddr).Port] = true
		time.Sleep(15 * time.Millisecond)
	}
	if len(ports) < 4 {
		t.Fatalf("saw only %d local ports", len(ports))
	}
	if s.Sessions() != 1 {
		t.Fatalf("%d sessions after hops", s.Sessions())
	}
}

func dialTunnel() (io.ReadWriteCloser, error) { return ServeTunnel(allowAll) }

func TestFallbackToTunnelWhenBlocked(t *testing.T) {
	// A UDP port nothing answers on: as if the network drops UDP.
	black, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer black.Close()
	echo, _ := startUDPEcho(t)
	in := newInbox()
	_, keys := testKeys(t)
	a, err := Dial(ClientConfig{
		Dialect: testDialect(t), Host: "127.0.0.1", PortLow: uint16(black.LocalAddr().(*net.UDPAddr).Port), Keys: keys,
		Recv: in.recv, OpenTunnel: dialTunnel,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if !a.UsesTunnel() {
		t.Fatal("no fallback on a dead path")
	}
	a.Send(echo, []byte("via tcp"))
	in.want(t, []byte("via tcp"))
}

func TestNoServerPortUsesTunnelAtOnce(t *testing.T) {
	echo, _ := startUDPEcho(t)
	in := newInbox()
	a, err := Dial(ClientConfig{Dialect: testDialect(t), Recv: in.recv, OpenTunnel: dialTunnel})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	a.Send(echo, []byte("x"))
	in.want(t, []byte("x"))
}

func TestTunnelReopensAfterRotation(t *testing.T) {
	echo, _ := startUDPEcho(t)
	in := newInbox()
	var mu sync.Mutex
	var cur io.ReadWriteCloser
	a, err := Dial(ClientConfig{Dialect: testDialect(t), Recv: in.recv, OpenTunnel: func() (io.ReadWriteCloser, error) {
		t, err := ServeTunnel(allowAll)
		mu.Lock()
		cur = t
		mu.Unlock()
		return t, err
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	a.Send(echo, []byte("before"))
	in.want(t, []byte("before"))

	mu.Lock()
	first := cur
	mu.Unlock()
	first.Close() // the TCP connection under the tunnel rotated away

	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		now := cur
		mu.Unlock()
		if now != first {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("tunnel was not reopened")
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	a.Send(echo, []byte("after"))
	in.want(t, []byte("after"))
}

func TestSessionLifecycle(t *testing.T) {
	d := testDialect(t)
	s, err := NewServer(ServerConfig{Listen: "127.0.0.1:0", Policy: allowAll, Idle: 150 * time.Millisecond, MaxSessions: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	id1, keys1 := testKeys(t)
	id2, keys2 := testKeys(t)
	id3, keys3 := testKeys(t)
	if err := s.Bind([8]byte{}, id1, d, keys1); err != nil {
		t.Fatal(err)
	}
	if err := s.Bind([8]byte{}, id1, d, keys1); err == nil {
		t.Fatal("duplicate bind accepted")
	}
	if err := s.Bind([8]byte{}, id2, d, keys2); err != nil {
		t.Fatal(err)
	}
	if err := s.Bind([8]byte{}, id3, d, keys3); err != ErrTooManySessions {
		t.Fatalf("over the limit: %v", err)
	}
	// Idle sessions go away, with their tags.
	deadline := time.Now().Add(3 * time.Second)
	for s.Sessions() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if s.Sessions() != 0 {
		t.Fatalf("%d sessions after idling", s.Sessions())
	}
	s.t.mu.Lock()
	left := len(s.t.m)
	s.t.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d tags left", left)
	}
}

func TestCloseTellsServer(t *testing.T) {
	s, a, _ := startPair(t, nil)
	if s.Sessions() != 1 {
		t.Fatal("no session")
	}
	a.Close()
	deadline := time.Now().Add(3 * time.Second)
	for s.Sessions() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if s.Sessions() != 0 {
		t.Fatal("session survived the close")
	}
	if err := a.Send(mux.Addr{ATYP: 1, Host: "127.0.0.1", Port: 9}, nil); err != ErrClosed {
		t.Fatalf("send after close: %v", err)
	}
}

func TestAddrRoundTrip(t *testing.T) {
	for _, a := range []mux.Addr{
		{ATYP: 1, Host: "10.1.2.3", Port: 53},
		{ATYP: 3, Host: "example.test", Port: 443},
		{ATYP: 4, Host: "2001:db8::1", Port: 3478},
	} {
		b, err := appendAddr(nil, a)
		if err != nil {
			t.Fatal(err)
		}
		got, rest, err := splitAddr(append(b, 'x'))
		if err != nil || got != a || string(rest) != "x" {
			t.Fatalf("%+v: got %+v rest %q err %v", a, got, rest, err)
		}
		for i := range b {
			if _, _, err := splitAddr(b[:i]); err == nil {
				t.Fatalf("%+v: truncated to %d accepted", a, i)
			}
		}
	}
	for _, a := range []mux.Addr{
		{ATYP: 3, Host: "", Port: 53},
		{ATYP: 3, Host: " ", Port: 53},
		{ATYP: 3, Host: ".", Port: 53},
		{ATYP: 3, Host: "a b", Port: 53},
	} {
		if _, err := appendAddr(nil, a); err == nil {
			t.Fatalf("appendAddr accepted malformed %+v", a)
		}
	}
	for _, wire := range [][]byte{
		{3, 0, 0, 53},
		{3, 1, ' ', 0, 53},
		{3, 1, '.', 0, 53},
	} {
		if _, _, err := splitAddr(wire); err == nil {
			t.Fatalf("splitAddr accepted malformed %v", wire)
		}
	}
}

// FuzzOpen: arbitrary datagrams never panic the receive path.
func FuzzOpen(f *testing.F) {
	var secret [32]byte
	d := dialect.FromServerSecret(secret, "fuzz")
	var s handshake.Session
	keys := s.UDPKeys([8]byte{})
	snd, _ := newSender(d, keys.C2S)
	f.Add(snd.seal(typeData, []byte("seed")))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		tb := newTable()
		r, err := newReceiver(tb, keys.C2S, nil)
		if err != nil {
			t.Fatal(err)
		}
		tb.open(b, d.UDPPrefix.Hi)
		splitAddr(b)
		r.remove()
	})
}

func TestExitRefusesPrivateTargets(t *testing.T) {
	d := testDialect(t)
	s, err := NewServer(ServerConfig{Listen: "127.0.0.1:0", Policy: exitpolicy.New(false)})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	id, keys := testKeys(t)
	if err := s.Bind([8]byte{}, id, d, keys); err != nil {
		t.Fatal(err)
	}
	a, err := Dial(ClientConfig{Dialect: d, Host: "127.0.0.1", PortLow: port(s), Keys: keys, Recv: func(mux.Addr, []byte) {}})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	echo, count := startUDPEcho(t)
	a.Send(echo, []byte("a"))
	a.Send(mux.Addr{ATYP: 3, Host: "localhost", Port: echo.Port}, []byte("b"))
	time.Sleep(200 * time.Millisecond)
	if count.Load() != 0 {
		t.Fatalf("%d datagrams reached the server's loopback", count.Load())
	}
}

// A slow name lookup for one user must not stall the shared UDP port.
func TestSlowResolveDoesNotBlockPort(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	var once sync.Once
	d := testDialect(t)
	s, err := NewServer(ServerConfig{Listen: "127.0.0.1:0", Policy: allowAll, Resolve: func(string) (*net.UDPAddr, error) {
		once.Do(func() { close(started) })
		<-release
		return nil, errors.New("no such host")
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	id, keys := testKeys(t)
	if err := s.Bind([8]byte{}, id, d, keys); err != nil {
		t.Fatal(err)
	}
	in := newInbox()
	a, err := Dial(ClientConfig{Dialect: d, Host: "127.0.0.1", PortLow: port(s), Keys: keys, Recv: in.recv})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	echo, _ := startUDPEcho(t)
	a.Send(mux.Addr{ATYP: 3, Host: "slow.invalid", Port: 53}, []byte("first"))
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("the lookup never started")
	}
	a.Send(echo, []byte("after"))
	in.want(t, []byte("after"))
}

func TestHopsDoNotAccumulateSockets(t *testing.T) {
	_, a, _ := startPair(t, func(c *ClientConfig) { c.HopEvery = 10 * time.Millisecond })
	time.Sleep(hopOverlap + 500*time.Millisecond)
	a.mu.Lock()
	n := len(a.socks)
	a.mu.Unlock()
	// About hopOverlap's worth of sockets may overlap; 10 ms hops would have
	// made over 300 if old ones stayed.
	if limit := int(hopOverlap/(10*time.Millisecond)) + 5; n > limit {
		t.Fatalf("%d sockets tracked, limit %d", n, limit)
	}
}

func freeUDPRange(t *testing.T, n int) int {
	t.Helper()
	for base := 30000 + int(time.Now().UnixNano()%20000); base < 60000; base += n + 7 {
		var held []*net.UDPConn
		ok := true
		for p := base; p < base+n; p++ {
			c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p})
			if err != nil {
				ok = false
				break
			}
			held = append(held, c)
		}
		for _, c := range held {
			c.Close()
		}
		if ok {
			return base
		}
	}
	t.Fatal("no free UDP port range")
	return 0
}

// TestServerPortRange: with a port range, the client moves across the server's
// ports too, and the flow survives every move.
func TestServerPortRange(t *testing.T) {
	d := testDialect(t)
	base := freeUDPRange(t, 4)
	s, err := NewServer(ServerConfig{Listen: "127.0.0.1:" + strconv.Itoa(base) + "-" + strconv.Itoa(base+3), Policy: allowAll})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if lo, hi := s.Ports(); int(lo) != base || int(hi) != base+3 {
		t.Fatalf("ports %d-%d", lo, hi)
	}
	id, keys := testKeys(t)
	if err := s.Bind([8]byte{}, id, d, keys); err != nil {
		t.Fatal(err)
	}
	in := newInbox()
	lo, hi := s.Ports()
	a, err := Dial(ClientConfig{Dialect: d, Host: "127.0.0.1", PortLow: lo, PortHigh: hi, Keys: keys, Recv: in.recv, HopEvery: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	echo, _ := startUDPEcho(t)
	seen := map[int]bool{}
	deadline := time.Now().Add(5 * time.Second)
	for i := 0; len(seen) < 4 && time.Now().Before(deadline); i++ {
		msg := []byte("range " + strconv.Itoa(i))
		a.Send(echo, msg)
		in.want(t, msg)
		seen[a.dst.Load().Port] = true
		time.Sleep(10 * time.Millisecond)
	}
	if len(seen) < 3 {
		t.Fatalf("used only %d of 4 server ports", len(seen))
	}
}

// TestReplyComesFromTheContactedPort: a NAT in front of the client lets in only
// replies from the server port the client sent to, so with a port range the
// server must answer from exactly that port.
func TestReplyComesFromTheContactedPort(t *testing.T) {
	d := testDialect(t)
	base := freeUDPRange(t, 3)
	s, err := NewServer(ServerConfig{Listen: "127.0.0.1:" + strconv.Itoa(base) + "-" + strconv.Itoa(base+2), Policy: allowAll})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	id, keys := testKeys(t)
	if err := s.Bind([8]byte{}, id, d, keys); err != nil {
		t.Fatal(err)
	}
	snd, err := newSender(d, keys.C2S)
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	buf := make([]byte, 2048)
	for _, port := range []int{base + 2, base, base + 1, base + 2} {
		c.WriteToUDP(snd.seal(typePing, nil), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, from, err := c.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("no pong via port %d: %v", port, err)
		}
		if from.Port != port {
			t.Fatalf("sent to port %d, answer came from %d", port, from.Port)
		}
	}
	// Data replies follow the same rule.
	echo, _ := startUDPEcho(t)
	b, _ := appendAddr(nil, echo)
	c.WriteToUDP(snd.seal(typeData, append(b, 'x')), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: base + 1})
	for {
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, from, err := c.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("no data reply: %v", err)
		}
		if from.Port != base+1 {
			t.Fatalf("data reply from %d, sent to %d", from.Port, base+1)
		}
		return
	}
}

// With ReportLoss, a server that stops answering ends the association within a
// few seconds of unanswered sending, instead of moving it into the tunnel.
func TestLostServerIsReported(t *testing.T) {
	t.Parallel()
	tunnels := 0
	s, a, in := startPair(t, func(c *ClientConfig) {
		c.ReportLoss = true
		c.OpenTunnel = func() (io.ReadWriteCloser, error) { tunnels++; return dialTunnel() }
	})
	echo, _ := startUDPEcho(t)
	a.Send(echo, []byte("hello"))
	in.want(t, []byte("hello"))

	s.Close()
	start := time.Now()
	for {
		a.Send(echo, []byte("anyone?"))
		select {
		case <-a.Lost():
			if took := time.Since(start); took > 8*time.Second {
				t.Fatalf("loss took %v to notice", took)
			}
			if tunnels != 0 || a.UsesTunnel() {
				t.Fatal("moved into the tunnel instead of reporting the loss")
			}
			if err := a.Send(echo, []byte("late")); err != ErrLost {
				t.Fatalf("Send after loss: %v, want ErrLost", err)
			}
			return
		case <-time.After(200 * time.Millisecond):
		}
		if time.Since(start) > 10*time.Second {
			t.Fatal("loss was never reported")
		}
	}
}

// A target that never answers is not a lost server: the server itself answers
// the association's pings.
func TestSilentTargetIsNotLoss(t *testing.T) {
	t.Parallel()
	_, a, _ := startPair(t, func(c *ClientConfig) { c.ReportLoss = true })
	sink, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	dst := mux.Addr{ATYP: 1, Host: "127.0.0.1", Port: uint16(sink.LocalAddr().(*net.UDPAddr).Port)}
	deadline := time.Now().Add(silenceCheck + 4*time.Second)
	for time.Now().Before(deadline) {
		if err := a.Send(dst, []byte("into the void")); err != nil {
			t.Fatal(err)
		}
		select {
		case <-a.Lost():
			t.Fatal("a silent target was taken for a lost server")
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// In the tunnel, ReportLoss ends the association when the tunnel cannot be
// reopened, instead of retrying forever.
func TestLostTunnelIsReported(t *testing.T) {
	t.Parallel()
	in := newInbox()
	var mu sync.Mutex
	var cur io.ReadWriteCloser
	down := false
	a, err := Dial(ClientConfig{Dialect: testDialect(t), Recv: in.recv, ReportLoss: true, OpenTunnel: func() (io.ReadWriteCloser, error) {
		mu.Lock()
		defer mu.Unlock()
		if down {
			return nil, io.ErrUnexpectedEOF
		}
		t, err := ServeTunnel(allowAll)
		cur = t
		return t, err
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	mu.Lock()
	down = true
	cur.Close()
	mu.Unlock()
	select {
	case <-a.Lost():
	case <-time.After(5 * time.Second):
		t.Fatal("an unreachable tunnel was not reported")
	}
}

func TestSizeProbeMeasuresDirections(t *testing.T) {
	_, assoc, _ := startPair(t, func(cfg *ClientConfig) {
		relay := startRelay(t, net.JoinHostPort(cfg.Host, strconv.Itoa(int(cfg.PortLow))), 1000, 1350)
		cfg.PortLow = uint16(relay.c.LocalAddr().(*net.UDPAddr).Port)
	})
	for _, tc := range []struct {
		up, down int
		want     bool
	}{
		{1000, 1350, true}, {1001, SmallProbe, false}, {SmallProbe, 1351, false}, {SmallProbe, 1350, true},
	} {
		got, err := assoc.ProbeSize(tc.up, tc.down, 200*time.Millisecond)
		if err != nil || got != tc.want {
			t.Fatalf("%d/%d: %t, %v", tc.up, tc.down, got, err)
		}
	}
}
