package transport

import (
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/dracula-q/protoM/internal/handshake"
	"github.com/dracula-q/protoM/internal/mux"
	"github.com/dracula-q/protoM/internal/relay"
)

// probeEnd sends n random bytes and reports how the server ended the
// connection: "FIN", "RST", "data" (it answered) or "open" (still open at
// the deadline).
func probeEnd(t *testing.T, addr string, n int, wait time.Duration) (string, time.Duration) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	start := time.Now()
	if n > 0 {
		b := make([]byte, n)
		rand.Read(b)
		c.SetWriteDeadline(time.Now().Add(wait))
		if _, err := c.Write(b); err != nil {
			if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
				return "RST", time.Since(start)
			}
			t.Fatalf("write: %v", err)
		}
	}
	c.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 64)
	k, err := c.Read(buf)
	took := time.Since(start)
	switch {
	case k > 0:
		return "data", took
	case errors.Is(err, io.EOF):
		return "FIN", took
	case errors.Is(err, syscall.ECONNRESET):
		return "RST", took
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "open", took
	}
	t.Fatalf("read: %v", err)
	return "", took
}

// TestProbesMeasureNoThreshold guards the stranger path against an old flaw: it
// closed at exactly 2×DrainMS, sooner above 64 KiB, and with an instant RST above
// 64 KiB + DrainBytes. Every probe size must end the same way, at a time unrelated
// to its size.
func TestProbesMeasureNoThreshold(t *testing.T) {
	user := testUser(t)
	var secret [32]byte
	rand.Read(secret[:])
	const lo, hi = 400 * time.Millisecond, 900 * time.Millisecond
	srv := startServer(t, []handshake.User{user}, secret, func(c *ServerConfig) {
		c.StrangerMin, c.StrangerMax = lo, hi
	})

	sizes := []int{0, 1, 100, 1024, 4096, 8192, 32 << 10, 64<<10 - 1, 64 << 10, 64<<10 + 1,
		80 << 10, 256 << 10, 4 << 20}
	type outcome struct {
		end  string
		took time.Duration
	}
	got := make([]outcome, len(sizes))
	var wg sync.WaitGroup
	for i, n := range sizes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			end, took := probeEnd(t, srv.Addr().String(), n, 20*time.Second)
			got[i] = outcome{end, took}
		}()
	}
	wg.Wait()

	distinct := make(map[time.Duration]bool)
	for i, o := range got {
		if o.end != "FIN" {
			t.Errorf("%d bytes: ended with %s after %v", sizes[i], o.end, o.took)
		}
		if o.took < lo-50*time.Millisecond || o.took > hi+2*time.Second {
			t.Errorf("%d bytes: closed after %v, outside the window", sizes[i], o.took)
		}
		distinct[o.took.Round(5*time.Millisecond)] = true
	}
	// Sampled per connection, so the close times must not cluster.
	if len(distinct) < len(sizes)/2 {
		t.Errorf("close times cluster: %d distinct of %d: %v", len(distinct), len(sizes), got)
	}
}

func TestPeerCloseEndsStranger(t *testing.T) {
	user := testUser(t)
	var secret [32]byte
	rand.Read(secret[:])
	srv := startServer(t, []handshake.User{user}, secret, func(c *ServerConfig) {
		c.StrangerMin, c.StrangerMax = time.Hour, time.Hour
	})
	c, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.(*net.TCPConn).CloseWrite()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 8)); !errors.Is(err, io.EOF) {
		t.Fatalf("server did not follow the peer's close: %v", err)
	}
	c.Close()
}

func TestPendingEvictionKeepsClientsOut(t *testing.T) {
	// A flood of silent connections evicts the oldest ones, not new clients.
	user := testUser(t)
	var secret [32]byte
	rand.Read(secret[:])
	srv := startServer(t, []handshake.User{user}, secret, func(c *ServerConfig) {
		c.MaxPending = 4
		c.StrangerMin, c.StrangerMax = time.Hour, time.Hour
	})
	var silent []net.Conn
	defer func() {
		for _, c := range silent {
			c.Close()
		}
	}()
	dial := func() net.Conn {
		c, err := net.Dial("tcp", srv.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		silent = append(silent, c)
		return c
	}
	first := dial()
	waitPending := func(n int) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			srv.mu.Lock()
			got := srv.pending.Len()
			srv.mu.Unlock()
			if got == n {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("pending never reached %d", n)
	}
	waitPending(1)
	for i := 0; i < 8; i++ {
		dial()
	}
	waitPending(4)

	first.SetReadDeadline(time.Now().Add(6 * time.Second))
	if n, err := first.Read(make([]byte, 8)); n > 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("evicted connection: n=%d err=%v, want a plain FIN", n, err)
	}

	echo := startEcho(t)
	cli := NewClient(newClientCfg(srv.Addr().String(), user, secret))
	t.Cleanup(cli.Close)
	dialEcho(t, cli, echo)
}

func TestMaxConnsLooksLikeAnyStranger(t *testing.T) {
	// A full server must not reveal itself by answering differently, even to
	// a client with a valid hello.
	user := testUser(t)
	var secret [32]byte
	rand.Read(secret[:])
	const wait = 400 * time.Millisecond
	srv := startServer(t, []handshake.User{user}, secret, func(c *ServerConfig) {
		c.MaxConns = 1
		c.StrangerMin, c.StrangerMax = wait, wait
	})
	flight := func() []byte {
		init, err := handshake.ClientInitiate(srv.d, user, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return init.Wire
	}
	first, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	first.Write(flight())
	first.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := first.Read(make([]byte, 64)); n == 0 {
		t.Fatalf("first client got no answer: %v", err)
	}

	second, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	start := time.Now()
	second.Write(flight())
	second.SetReadDeadline(time.Now().Add(6 * time.Second))
	n, err := second.Read(make([]byte, 64))
	if n > 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("client over the limit: n=%d err=%v, want silence then FIN", n, err)
	}
	if took := time.Since(start); took < wait-50*time.Millisecond {
		t.Fatalf("client over the limit closed after %v, before the stranger wait", took)
	}
}

func dialEcho(t *testing.T, cli *Client, echo string) {
	t.Helper()
	host, ps, _ := net.SplitHostPort(echo)
	port, _ := strconv.Atoi(ps)
	st, err := cli.Dial(mux.Addr{ATYP: 1, Host: host, Port: uint16(port)})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer st.Close()
	if err := st.WaitReady(); err != nil {
		t.Fatalf("ready: %v", err)
	}
	msg := []byte("hello through protoM")
	if _, err := st.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != string(msg) {
		t.Fatalf("echo mismatch: %q", got)
	}
}

// chunkProxy forwards TCP in pieces of at most chunk bytes with a pause
// between them, the way a real path delivers a large write.
func chunkProxy(t *testing.T, target string, chunk int) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	pump := func(dst, src net.Conn) {
		defer dst.Close()
		buf := make([]byte, chunk)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				if _, werr := dst.Write(buf[:n]); werr != nil {
					return
				}
				time.Sleep(200 * time.Microsecond)
			}
			if err != nil {
				return
			}
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			u, err := net.Dial("tcp", target)
			if err != nil {
				c.Close()
				continue
			}
			go pump(u, c)
			go pump(c, u)
		}
	}()
	return ln.Addr().String()
}

// TestFragmentedPath guards against a lost-bytes bug: once,
// half of the connections died at 536-byte segments, with "input is not a
// protoM frame".
func TestFragmentedPath(t *testing.T) {
	for _, chunk := range []int{1, 7, 64, 536, 1460} {
		attempts := 10
		if chunk < 64 {
			attempts = 2 // about 1 ms per byte through the proxy
		}
		for i := 0; i < attempts; i++ {
			user := testUser(t)
			var secret [32]byte
			rand.Read(secret[:])
			// A real window: a slow path must not time the handshake out.
			srv := startServer(t, []handshake.User{user}, secret, func(c *ServerConfig) {
				c.StrangerMin, c.StrangerMax = time.Minute, time.Minute
			})
			echo := startEcho(t)
			cfg := newClientCfg(chunkProxy(t, srv.Addr().String(), chunk), user, secret)
			// The client needs the same real window: at about 1 ms per byte a
			// large flight pair takes up to ~10 s, which hit the default 10 s
			// connect timeout now and then (also on the committed version).
			cfg.ConnectTimeout = time.Minute
			cli := NewClient(cfg)
			dialEcho(t, cli, echo)
			cli.Close()
		}
	}
}

func TestLeftoverConn(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go b.Write([]byte("socket"))
	c := withLeftover(a, []byte("left"))
	got := make([]byte, 10)
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "leftsocket" {
		t.Fatalf("read %q", got)
	}
	if withLeftover(a, nil) != a {
		t.Fatal("no leftover must return the connection itself")
	}
}

// sendFlight delivers a flight and reports whether the server answered.
func sendFlight(t *testing.T, addr string, wire []byte) bool {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write(wire); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _ := c.Read(make([]byte, 64))
	return n > 0
}

// TestReplayAfterRestart: a cache kept only in memory would let a recorded
// hello got an answer again after a restart, confirming the server.
func TestReplayAfterRestart(t *testing.T) {
	user := testUser(t)
	var secret [32]byte
	rand.Read(secret[:])
	path := filepath.Join(t.TempDir(), "replay.cache")
	persist := func(c *ServerConfig) { c.ReplayFile = path }

	srv := startServer(t, []handshake.User{user}, secret, persist)
	init, err := handshake.ClientInitiate(srv.d, user, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if !sendFlight(t, srv.Addr().String(), init.Wire) {
		t.Fatal("first delivery got no answer")
	}
	if sendFlight(t, srv.Addr().String(), init.Wire) {
		t.Fatal("replay answered before the restart")
	}
	srv.Close()

	restarted := startServer(t, []handshake.User{user}, secret, persist)
	if sendFlight(t, restarted.Addr().String(), init.Wire) {
		t.Fatal("replay answered after a restart")
	}

	// New hellos still work, and the control: without the file the same
	// recorded hello does get an answer.
	fresh, err := handshake.ClientInitiate(restarted.d, user, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if !sendFlight(t, restarted.Addr().String(), fresh.Wire) {
		t.Fatal("fresh hello refused after a restart")
	}
	memory := startServer(t, []handshake.User{user}, secret, nil)
	if !sendFlight(t, memory.Addr().String(), init.Wire) {
		t.Fatal("control failed: a memory-only server should answer the old hello")
	}
}

func TestReplayCacheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "replay.cache")
	now := uint64(time.Now().Unix())
	id := func(b byte) (r [32]byte, n [16]byte, u [8]byte) {
		r[0], n[0], u[0] = b, b, b
		return
	}
	rc, err := newReplayCache(100, path)
	if err != nil {
		t.Fatal(err)
	}
	r1, n1, u1 := id(1)
	if rc.isReplay(r1, n1, u1, now) {
		t.Fatal("new entry reported as replay")
	}
	if !rc.isReplay(r1, n1, u1, now) {
		t.Fatal("replay not detected")
	}
	// Long expired: must be dropped on load.
	r2, n2, u2 := id(2)
	rc.isReplay(r2, n2, u2, now-uint64((replayRetention+time.Hour)/time.Second))
	rc.Close()

	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %v", st.Mode().Perm())
	}

	// A torn record at the end must not break loading.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.Write([]byte{1, 2, 3})
	f.Close()

	rc2, err := newReplayCache(100, path)
	if err != nil {
		t.Fatal(err)
	}
	defer rc2.Close()
	if !rc2.isReplay(r1, n1, u1, now) {
		t.Fatal("entry lost across reload")
	}
	if len(rc2.seen) != 1 {
		t.Fatalf("%d entries after reload, want 1 (expired one dropped)", len(rc2.seen))
	}
	st, err = os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() != replayRecordSize {
		t.Fatalf("file not compacted on load: %d bytes", st.Size())
	}
}

func TestReplayCacheCompacts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "replay.cache")
	rc, err := newReplayCache(10, path)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	now := uint64(time.Now().Unix())
	for i := 0; i < replayCompactSlack+200; i++ {
		var r [32]byte
		var n [16]byte
		copy(r[:], []byte(strconv.Itoa(i)))
		rc.isReplay(r, n, [8]byte{}, now)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() > int64((replayCompactSlack+50)*replayRecordSize) {
		t.Fatalf("file grows without bound: %d bytes", st.Size())
	}
	if len(rc.seen) != 10 {
		t.Fatalf("cache holds %d entries, cap is 10", len(rc.seen))
	}
}

func TestSilentServerErrorHintsAtCauses(t *testing.T) {
	user := testUser(t)
	var secret [32]byte
	rand.Read(secret[:])
	srv := startServer(t, []handshake.User{user}, secret, nil)
	wrong := user
	rand.Read(wrong.PSK[:])
	cfg := newClientCfg(srv.Addr().String(), wrong, secret)
	cfg.ConnectTimeout = 100 * time.Millisecond
	cli := NewClient(cfg)
	t.Cleanup(cli.Close)
	_, err := cli.Dial(mux.Addr{ATYP: 1, Host: "127.0.0.1", Port: 1})
	if err == nil || !strings.Contains(err.Error(), "clock") {
		t.Fatalf("error does not mention the clock: %v", err)
	}
}

// TestSlowReaderSurvivesDrain: a server that finished its streams must not cut
// off a client still reading them. The client's trailing credits used to hit a
// closed socket, and the resulting reset destroyed the unread tail.
func TestSlowReaderSurvivesDrain(t *testing.T) {
	const total = 2 << 20
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.ReadFull(c, make([]byte, 1))
				c.Write(make([]byte, total))
			}()
		}
	}()
	host, ps, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(ps)

	for i := 0; i < 15; i++ {
		user := testUser(t)
		var secret [32]byte
		rand.Read(secret[:])
		srv := startServer(t, []handshake.User{user}, secret, func(c *ServerConfig) {
			c.RotBytes = 32 << 10
		})
		cfg := newClientCfg(srv.Addr().String(), user, secret)
		cfg.RotBytes = 32 << 10
		cli := NewClient(cfg)
		st, err := cli.Dial(mux.Addr{ATYP: 1, Host: host, Port: uint16(port)})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.WaitReady(); err != nil {
			t.Fatal(err)
		}
		st.Write([]byte("x"))
		st.Close()
		buf := make([]byte, 8<<10)
		got := 0
		for {
			n, err := st.Read(buf)
			got += n
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("dialect %d: lost the tail after %d of %d bytes: %v", i, got, total, err)
			}
			if got%(256<<10) < 8<<10 {
				time.Sleep(time.Millisecond)
			}
		}
		if got != total {
			t.Fatalf("dialect %d: got %d of %d bytes", i, got, total)
		}
		cli.Close()
		srv.Close()
	}
}

func udpEchoTarget(t *testing.T) mux.Addr {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			c.WriteToUDP(buf[:n], from)
		}
	}()
	return mux.Addr{ATYP: 1, Host: "127.0.0.1", Port: uint16(c.LocalAddr().(*net.UDPAddr).Port)}
}

func TestUDPThroughFullStack(t *testing.T) {
	cases := []struct {
		name       string
		serverUDP  bool
		disable    bool
		wantTunnel bool
	}{
		{"udp", true, false, false},
		{"server has no udp port", false, false, true},
		{"client disabled udp", true, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			user := testUser(t)
			var secret [32]byte
			rand.Read(secret[:])
			srv := startServer(t, []handshake.User{user}, secret, func(c *ServerConfig) {
				if tc.serverUDP {
					c.UDPListen = "127.0.0.1:0"
				}
				c.StrangerMin, c.StrangerMax = time.Minute, time.Minute
			})
			cfg := newClientCfg(srv.Addr().String(), user, secret)
			cfg.DisableUDP = tc.disable
			cli := NewClient(cfg)
			t.Cleanup(cli.Close)
			got := make(chan []byte, 8)
			a, err := cli.DialUDP(func(_ mux.Addr, p []byte) { got <- append([]byte(nil), p...) }, false)
			if err != nil {
				t.Fatal(err)
			}
			defer a.Close()
			if a.UsesTunnel() != tc.wantTunnel {
				t.Fatalf("UsesTunnel = %v", a.UsesTunnel())
			}
			echo := udpEchoTarget(t)
			if err := a.Send(echo, []byte("voice frame")); err != nil {
				t.Fatal(err)
			}
			select {
			case p := <-got:
				if string(p) != "voice frame" {
					t.Fatalf("got %q", p)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("no reply")
			}
		})
	}
}

// TestUDPOutlivesTCPConnection: an association has its own keys, so rotation of
// the TCP connection that created it must not touch it.
func TestUDPOutlivesTCPConnection(t *testing.T) {
	user := testUser(t)
	var secret [32]byte
	rand.Read(secret[:])
	srv := startServer(t, []handshake.User{user}, secret, func(c *ServerConfig) {
		c.UDPListen = "127.0.0.1:0"
	})
	cli := NewClient(newClientCfg(srv.Addr().String(), user, secret))
	got := make(chan []byte, 8)
	a, err := cli.DialUDP(func(_ mux.Addr, p []byte) { got <- append([]byte(nil), p...) }, false)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	cli.Close() // every TCP connection of the client is gone
	echo := udpEchoTarget(t)
	a.Send(echo, []byte("after rotation"))
	select {
	case p := <-got:
		if string(p) != "after rotation" {
			t.Fatalf("got %q", p)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("association died with its TCP connection")
	}
}

// The real pieces together: a client reaches its server through relays, and a
// dead relay only costs it that path.
func TestEntryRelays(t *testing.T) {
	user := testUser(t)
	var secret [32]byte
	rand.Read(secret[:])
	srv := startServer(t, []handshake.User{user}, secret, func(c *ServerConfig) {
		c.StrangerMin, c.StrangerMax = time.Minute, time.Minute
	})
	var entries []string
	for i := 0; i < 3; i++ {
		r, err := relay.New(relay.Config{Listen: "127.0.0.1:0", To: srv.Addr().String()})
		if err != nil {
			t.Fatal(err)
		}
		go r.Serve()
		t.Cleanup(func() { r.Close() })
		entries = append(entries, r.Addr().String())
	}
	// One entry is dead: a port nothing listens on.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := l.Addr().String()
	l.Close()
	entries = append(entries, dead)

	echo := startEcho(t)
	cfg := newClientCfg(srv.Addr().String(), user, secret)
	cfg.Entries = entries
	cfg.RotStreams = 1 // a new connection, so a new entry, for every stream
	cli := NewClient(cfg)
	t.Cleanup(cli.Close)
	for i := 0; i < 12; i++ {
		dialEcho(t, cli, echo)
	}
	if got := srv.Accepts(); got < 3 {
		t.Fatalf("only %d connections reached the server", got)
	}
}

func TestRelayKeepsStrangerSilence(t *testing.T) {
	user := testUser(t)
	var secret [32]byte
	rand.Read(secret[:])
	srv := startServer(t, []handshake.User{user}, secret, nil)
	r, err := relay.New(relay.Config{Listen: "127.0.0.1:0", To: srv.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	go r.Serve()
	defer r.Close()
	end, _ := probeEnd(t, r.Addr().String(), 256<<10, 10*time.Second)
	if end != "FIN" {
		t.Fatalf("relay changed the reaction to a probe: %s", end)
	}
}
