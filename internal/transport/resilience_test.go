package transport

import (
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dracula-q/protoM/internal/dialect"
	"github.com/dracula-q/protoM/internal/handshake"
	"github.com/dracula-q/protoM/internal/mux"
)

func addrOf(t *testing.T, hostport string) mux.Addr {
	t.Helper()
	host, ps, err := net.SplitHostPort(hostport)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(ps)
	return mux.Addr{ATYP: 1, Host: host, Port: uint16(port)}
}

// faultProxy forwards TCP and applies a fault per connection, as a path with a
// censor on it would.
type faultProxy struct {
	ln     net.Listener
	target string
	// cutAfter resets a connection after this many total bytes; 0 never does.
	cutAfter atomic.Int64
	// blackholeAfter silently stops forwarding after this many bytes.
	blackholeAfter atomic.Int64
	// killOpens resets this many connections at their first client bytes after
	// the handshake: the client talks only after the server's flight, so these
	// bytes are its first OPEN.
	killOpens atomic.Int64
	conns     atomic.Int64
	cuts      atomic.Int64
}

func startFaultProxy(t *testing.T, target string) *faultProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &faultProxy{ln: ln, target: target}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.serve(c)
		}
	}()
	return p
}

func (p *faultProxy) Addr() string { return p.ln.Addr().String() }

func (p *faultProxy) serve(c net.Conn) {
	defer c.Close()
	u, err := net.Dial("tcp", p.target)
	if err != nil {
		return
	}
	defer u.Close()
	p.conns.Add(1)
	var total atomic.Int64
	kill := p.killOpens.Add(-1) >= 0
	var serverSpoke atomic.Bool
	var once sync.Once
	cut := func() {
		once.Do(func() {
			p.cuts.Add(1)
			c.(*net.TCPConn).SetLinger(0)
			u.(*net.TCPConn).SetLinger(0)
			c.Close()
			u.Close()
		})
	}
	var wg sync.WaitGroup
	wg.Add(2)
	pump := func(dst, src net.Conn) {
		defer wg.Done()
		buf := make([]byte, 4096)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				now := total.Add(int64(n))
				if lim := p.cutAfter.Load(); lim > 0 && now > lim {
					cut()
					return
				}
				if lim := p.blackholeAfter.Load(); lim > 0 && now > lim {
					// Keep reading, deliver nothing: no RST, no FIN.
					continue
				}
				if src == u {
					serverSpoke.Store(true)
				} else if kill && serverSpoke.Load() {
					cut()
					return
				}
				if _, werr := dst.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				if cw, ok := dst.(*net.TCPConn); ok {
					cw.CloseWrite()
				}
				return
			}
		}
	}
	go pump(u, c)
	go pump(c, u)
	wg.Wait()
}

func newTestServer(t *testing.T, mut func(*ServerConfig)) (*Server, handshake.User, [32]byte) {
	t.Helper()
	user := testUser(t)
	var secret [32]byte
	rand.Read(secret[:])
	srv := startServer(t, []handshake.User{user}, secret, func(c *ServerConfig) {
		c.StrangerMin, c.StrangerMax = time.Minute, time.Minute
		if mut != nil {
			mut(c)
		}
	})
	return srv, user, secret
}

func TestExitRefusesPrivateTargetsByDefault(t *testing.T) {
	srv, user, secret := newTestServer(t, func(c *ServerConfig) { c.AllowPrivate = false })
	echo := startEcho(t)
	cli := NewClient(newClientCfg(srv.Addr().String(), user, secret))
	t.Cleanup(cli.Close)

	targets := []mux.Addr{addrOf(t, echo)}
	_, port, _ := net.SplitHostPort(echo)
	p, _ := strconv.Atoi(port)
	targets = append(targets, mux.Addr{ATYP: 3, Host: "localhost", Port: uint16(p)})
	for _, a := range targets {
		st, err := cli.Open(a, nil)
		if err != nil {
			t.Fatalf("%v: the server itself failed: %v", a, err)
		}
		if err := st.WaitReady(); err == nil {
			t.Fatalf("%v: reached the server's own loopback", a)
		}
	}
	// The services that are part of the protocol still work.
	st, err := cli.Open(CheckAddr(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WaitReady(); err != nil {
		t.Fatalf("check service refused: %v", err)
	}
	st.Reset()
}

func TestShieldOffWorksEndToEnd(t *testing.T) {
	srv, user, secret := newTestServer(t, func(c *ServerConfig) { c.NoShield = true })
	echo := startEcho(t)
	cfg := newClientCfg(srv.Addr().String(), user, secret)
	cfg.NoShield = true
	cli := NewClient(cfg)
	t.Cleanup(cli.Close)
	dialEcho(t, cli, echo)

	// A mismatch cannot connect: the setting is as binding as the secret.
	bad := newClientCfg(srv.Addr().String(), user, secret)
	bad.ConnectTimeout = 200 * time.Millisecond
	mismatch := NewClient(bad)
	t.Cleanup(mismatch.Close)
	if _, err := mismatch.Open(addrOf(t, echo), nil); err == nil {
		t.Fatal("client with the shield on connected to a server with it off")
	}
}

func TestEpochSource(t *testing.T) {
	var secret [32]byte
	rand.Read(secret[:])
	s := newDialectSource(secret, "base", 30, false)
	const period = 30 * 86400
	boundary := time.Unix(period*700, 0)

	// Far from a change, one dialect.
	if got := s.acceptable(boundary.Add(10 * 24 * time.Hour)); len(got) != 1 {
		t.Fatalf("%d dialects mid-period", len(got))
	}
	// Near it, both, with the current first, on either side.
	before := s.acceptable(boundary.Add(-time.Minute))
	after := s.acceptable(boundary.Add(time.Minute))
	if len(before) != 2 || len(after) != 2 {
		t.Fatalf("%d and %d dialects near the change", len(before), len(after))
	}
	if before[0] == after[0] || before[0] != after[1] || before[1] != after[0] {
		t.Fatal("wrong dialects around the change")
	}
	// A client on each side of the boundary is accepted on the other.
	user := testUser(t)
	for _, tc := range []struct {
		name   string
		client *dialect.Dialect
		server []*dialect.Dialect
	}{{"client behind", before[0], after}, {"client ahead", after[0], before}} {
		init, err := handshake.ClientInitiate(tc.client, user, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		ok := false
		for _, d := range tc.server {
			if _, err := handshake.ServerRespond(d, []handshake.User{user}, nil, init.Wire, rand.Reader); err == nil {
				ok = true
			}
		}
		if !ok {
			t.Fatalf("%s: refused", tc.name)
		}
	}
	// The cache stays small over a long uptime.
	for i := 0; i < 50; i++ {
		s.current(boundary.Add(time.Duration(i) * 40 * 24 * time.Hour))
	}
	if len(s.cache) > 4 {
		t.Fatalf("%d cached dialects", len(s.cache))
	}
}

func TestAutoEpochEndToEnd(t *testing.T) {
	srv, user, secret := newTestServer(t, func(c *ServerConfig) { c.EpochDays = 30; c.UDPListen = "127.0.0.1:0" })
	echo := startEcho(t)
	cfg := newClientCfg(srv.Addr().String(), user, secret)
	cfg.EpochDays = 30
	cli := NewClient(cfg)
	t.Cleanup(cli.Close)
	dialEcho(t, cli, echo)
	got := make(chan []byte, 1)
	a, err := cli.DialUDP(func(_ mux.Addr, p []byte) { got <- append([]byte(nil), p...) }, false)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if a.UsesTunnel() {
		t.Fatal("UDP unavailable with an automatic epoch")
	}
	a.Send(udpEchoTarget(t), []byte("x"))
	select {
	case <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("no UDP reply")
	}
}

func TestOpenRetriesOnAnotherConnection(t *testing.T) {
	srv, user, secret := newTestServer(t, nil)
	echo := startEcho(t)
	p := startFaultProxy(t, srv.Addr().String())
	p.killOpens.Store(2)
	cli := NewClient(newClientCfg(p.Addr(), user, secret))
	t.Cleanup(cli.Close)
	st, err := cli.Open(addrOf(t, echo), nil)
	if err != nil {
		t.Fatalf("Open: %v, after %d cuts", err, p.cuts.Load())
	}
	defer st.Reset()
	if err := st.WaitReady(); err != nil {
		t.Fatalf("stream: %v", err)
	}
	if _, err := st.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(st, make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	if got := p.cuts.Load(); got != 2 {
		t.Fatalf("%d connections killed, the test meant 2", got)
	}
}

func TestOpenGivesUpOnADeadServer(t *testing.T) {
	srv, user, secret := newTestServer(t, nil)
	echo := startEcho(t)
	p := startFaultProxy(t, srv.Addr().String())
	p.killOpens.Store(1000)
	cli := NewClient(newClientCfg(p.Addr(), user, secret))
	t.Cleanup(cli.Close)
	if _, err := cli.Open(addrOf(t, echo), nil); err == nil {
		t.Fatal("Open succeeded although every connection dies")
	}
	if got := p.cuts.Load(); got != maxOpenAttempts {
		t.Fatalf("%d attempts, want %d", got, maxOpenAttempts)
	}
}

func TestTargetRefusalIsNotAServerFailure(t *testing.T) {
	srv, user, secret := newTestServer(t, nil)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := l.Addr().String()
	l.Close()
	cli := NewClient(newClientCfg(srv.Addr().String(), user, secret))
	t.Cleanup(cli.Close)
	st, err := cli.Open(addrOf(t, closed), nil)
	if err != nil {
		t.Fatalf("a refused target was treated as a server failure: %v", err)
	}
	if err := st.WaitReady(); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("WaitReady: %v", err)
	}
	if got := srv.Accepts(); got != 1 {
		t.Fatalf("a target refusal caused %d connections", got)
	}
}

func TestSilentCutIsDetected(t *testing.T) {
	srv, user, secret := newTestServer(t, nil)
	echo := startEcho(t)
	p := startFaultProxy(t, srv.Addr().String())
	cfg := newClientCfg(p.Addr(), user, secret)
	cfg.StallProbe = time.Second
	cli := NewClient(cfg)
	t.Cleanup(cli.Close)
	st, err := cli.Open(addrOf(t, echo), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(st, make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	// From now on nothing passes, with no RST or FIN to notice.
	p.blackholeAfter.Store(1)
	st.Write([]byte("lost"))
	start := time.Now()
	_, err = io.ReadFull(st, make([]byte, 4))
	if !errors.Is(err, mux.ErrStalled) {
		t.Fatalf("read: %v", err)
	}
	if took := time.Since(start); took > 8*time.Second {
		t.Fatalf("took %v to notice", took)
	}
}

func TestSlowTargetIsNotAStall(t *testing.T) {
	srv, user, secret := newTestServer(t, nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	// A target that answers only after several stall probes.
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		io.ReadFull(c, make([]byte, 1))
		time.Sleep(4 * time.Second)
		c.Write([]byte("late"))
	}()
	cfg := newClientCfg(srv.Addr().String(), user, secret)
	cfg.StallProbe = time.Second
	cli := NewClient(cfg)
	t.Cleanup(cli.Close)
	st, err := cli.Open(addrOf(t, ln.Addr().String()), nil)
	if err != nil {
		t.Fatal(err)
	}
	st.Write([]byte("x"))
	got := make([]byte, 4)
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("slow target was taken for a stall: %v", err)
	}
}

func TestCutoffTracker(t *testing.T) {
	now := time.Now()
	var tr cutoffTracker
	// Scattered volumes are ordinary failures.
	for _, v := range []int64{100 << 10, 900 << 10, 5 << 20, 30 << 10} {
		if _, changed := tr.add(v, now); changed {
			t.Fatalf("limit set from scattered volume %d", v)
		}
	}
	var fresh cutoffTracker
	// Volumes at about the same place are a pattern.
	var limit int
	for _, v := range []int64{64 << 10, 66 << 10, 62 << 10} {
		limit, _ = fresh.add(v, now)
	}
	if limit < 30<<10 || limit > 45<<10 {
		t.Fatalf("limit %d for a 64 KiB cut", limit)
	}
	if got := fresh.current(now); got != limit {
		t.Fatalf("current %d, want %d", got, limit)
	}
	// Large equal volumes are not suspicious: that is rotation doing its job.
	var large cutoffTracker
	for i := 0; i < 5; i++ {
		if _, changed := large.add(64<<20, now); changed {
			t.Fatal("limit set above the suspicious range")
		}
	}
	// The limit expires, because censor rules change.
	if got := fresh.current(now.Add(cutoffForget + time.Minute)); got != 0 {
		t.Fatalf("limit %d survived its expiry", got)
	}
}

// TestLearnsToAvoidVolumeCut: a censor resets connections at a fixed volume. After
// a few cuts the client rotates below it, and small streams stop dying.
func TestLearnsToAvoidVolumeCut(t *testing.T) {
	// Stream-count rotation off: it would otherwise avoid the cut by itself.
	srv, user, secret := newTestServer(t, func(c *ServerConfig) { c.RotStreams = 1000 })
	p := startFaultProxy(t, srv.Addr().String())
	const cutAt = 128 << 10
	p.cutAfter.Store(cutAt)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	const response = 8 << 10
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.ReadFull(c, make([]byte, 1))
				c.Write(make([]byte, response))
			}()
		}
	}()
	notices := make(chan string, 8)
	cfg := newClientCfg(p.Addr(), user, secret)
	cfg.RotStreams = 1000
	cfg.Notice = func(s string) { notices <- s }
	cli := NewClient(cfg)
	t.Cleanup(cli.Close)
	target := addrOf(t, ln.Addr().String())

	fetch := func() error {
		st, err := cli.Open(target, nil)
		if err != nil {
			return err
		}
		defer st.Close()
		if err := st.WaitReady(); err != nil {
			return err
		}
		if _, err := st.Write([]byte("x")); err != nil {
			return err
		}
		_, err = io.ReadFull(st, make([]byte, response))
		return err
	}
	// Learning phase: failures are expected.
	deadline := time.Now().Add(30 * time.Second)
	for cli.CutoffLimit() == 0 && time.Now().Before(deadline) {
		fetch()
	}
	limit := cli.CutoffLimit()
	if limit == 0 || limit >= cutAt {
		t.Fatalf("limit %d for a cut at %d, after %d cuts", limit, cutAt, p.cuts.Load())
	}
	select {
	case msg := <-notices:
		if strings.Contains(msg, ln.Addr().String()) {
			t.Fatalf("the notice names a target: %s", msg)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no notice about the cut")
	}
	// A connection may have been mid-flight at the moment of the lesson.
	fetch()
	time.Sleep(50 * time.Millisecond)

	cutsBefore, connsBefore := p.cuts.Load(), p.conns.Load()
	for i := 0; i < 60; i++ {
		if err := fetch(); err != nil {
			t.Fatalf("fetch %d after learning: %v (limit %d)", i, err, limit)
		}
	}
	if extra := p.cuts.Load() - cutsBefore; extra != 0 {
		t.Fatalf("%d more cuts after learning", extra)
	}
	if p.conns.Load() == connsBefore {
		t.Fatal("no rotation happened: the limit is not applied")
	}
}
