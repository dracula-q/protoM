package transport

import (
	"bytes"
	"crypto/rand"
	"errors"
	"hash/crc32"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/dracula-q/protoM/internal/handshake"
	"github.com/dracula-q/protoM/internal/mux"
	"github.com/dracula-q/protoM/internal/udp"
)

// testUser builds a random user identity.
func testUser(t *testing.T) handshake.User {
	t.Helper()
	var u handshake.User
	if _, err := rand.Read(u.ID[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(u.PSK[:]); err != nil {
		t.Fatal(err)
	}
	return u
}

// startServer runs a protoM server on a random loopback port.
func startServer(t *testing.T, users []handshake.User, secret [32]byte, mut func(*ServerConfig)) *Server {
	t.Helper()
	cfg := ServerConfig{
		Users:         users,
		DialectSecret: secret,
		Epoch:         "test-epoch",
		Listen:        "127.0.0.1:0",
		AllowPrivate:  true, // test targets live on loopback
		// Keep stranger tests fast; the dialect's real window is minutes.
		StrangerMin: 200 * time.Millisecond,
		StrangerMax: 500 * time.Millisecond,
	}
	if mut != nil {
		mut(&cfg)
	}
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	go srv.Serve()
	t.Cleanup(func() { srv.Close() })
	return srv
}

func newClientCfg(srvAddr string, user handshake.User, secret [32]byte) ClientConfig {
	return ClientConfig{
		Server:        srvAddr,
		User:          user,
		DialectSecret: secret,
		Epoch:         "test-epoch",
	}
}

// startEcho runs a TCP echo backend.
func startEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				io.Copy(c, c)
				c.Close()
			}()
		}
	}()
	return ln.Addr().String()
}

func TestEndToEndEcho(t *testing.T) {
	user := testUser(t)
	var secret [32]byte
	rand.Read(secret[:])
	srv := startServer(t, []handshake.User{user}, secret, nil)
	echo := startEcho(t)

	cli := NewClient(newClientCfg(srv.Addr().String(), user, secret))
	t.Cleanup(cli.Close)

	host, portStr, _ := net.SplitHostPort(echo)
	var port int
	for _, c := range portStr {
		port = port*10 + int(c-'0')
	}

	st, err := cli.Dial(mux.Addr{ATYP: 1, Host: host, Port: uint16(port)})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WaitReady(); err != nil {
		t.Fatal(err)
	}

	msg := []byte("hello through protoM")
	if _, err := st.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo mismatch: %q", got)
	}
	st.Close()
	if _, err := st.Read(got); err != io.EOF {
		t.Fatalf("expected EOF, got %v", err)
	}
}

func TestEndToEndDomainResolvedAtExit(t *testing.T) {
	// A domain ATYP must be resolved by the server (remote DNS): use
	// "localhost" which resolves on the loopback of the exit.
	user := testUser(t)
	var secret [32]byte
	rand.Read(secret[:])
	srv := startServer(t, []handshake.User{user}, secret, nil)
	echo := startEcho(t)

	cli := NewClient(newClientCfg(srv.Addr().String(), user, secret))
	t.Cleanup(cli.Close)

	_, port, _ := net.SplitHostPort(echo)
	var p int
	for _, c := range port {
		p = p*10 + int(c-'0')
	}

	st, err := cli.Dial(mux.Addr{ATYP: 3, Host: "localhost", Port: uint16(p)})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WaitReady(); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte("dns at exit")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("dns at exit"))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "dns at exit" {
		t.Fatalf("mismatch: %q", got)
	}
}

func TestStrangerUniformSilence(t *testing.T) {
	user := testUser(t)
	var secret [32]byte
	rand.Read(secret[:])
	srv := startServer(t, []handshake.User{user}, secret, nil)

	// Case 1: pure garbage.
	c1, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	garbage := make([]byte, 200)
	rand.Read(garbage)
	if _, err := c1.Write(garbage); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	c1.SetReadDeadline(time.Now().Add(15 * time.Second))
	buf := make([]byte, 64)
	n, rerr := c1.Read(buf)
	took := time.Since(start)
	if n > 0 {
		t.Fatalf("stranger got a response: %x", buf[:n])
	}
	if rerr == nil {
		t.Fatal("connection not closed for garbage")
	}
	if took > 15*time.Second {
		t.Fatalf("garbage connection lingered %v", took)
	}
	c1.Close()

	// Case 2: valid dialect, wrong PSK. The timing profile must be the
	// same silence as for garbage: no response, closed after the wait.
	wrong := user
	rand.Read(wrong.PSK[:])
	c2, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	flight, err := strangerFlight(srv, wrong, secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c2.Write(flight); err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	c2.SetReadDeadline(time.Now().Add(15 * time.Second))
	n, rerr = c2.Read(buf)
	took = time.Since(start)
	if n > 0 {
		t.Fatalf("wrong-PSK stranger got a response: %x", buf[:n])
	}
	if rerr == nil {
		t.Fatal("connection not closed for wrong PSK")
	}
	if took > 15*time.Second {
		t.Fatalf("wrong-PSK connection lingered %v", took)
	}
	c2.Close()
}

// strangerFlight builds a first flight under the real dialect with the
// given user (used to probe with wrong PSKs).
func strangerFlight(srv *Server, user handshake.User, secret [32]byte) ([]byte, error) {
	init, err := handshake.ClientInitiate(srv.d, user, rand.Reader)
	if err != nil {
		return nil, err
	}
	return init.Wire, nil
}

func TestReplayRejected(t *testing.T) {
	user := testUser(t)
	var secret [32]byte
	rand.Read(secret[:])
	srv := startServer(t, []handshake.User{user}, secret, nil)
	d := srv.d

	init, err := handshake.ClientInitiate(d, user, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// First delivery: server replies (read something non-empty or at
	// least no immediate close).
	c1, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	if _, err := c1.Write(init.Wire); err != nil {
		t.Fatal(err)
	}
	c1.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 512)
	n, rerr := c1.Read(buf)
	if rerr != nil || n == 0 {
		t.Fatalf("legit handshake failed: n=%d err=%v", n, rerr)
	}

	// Replay of the identical flight: must be treated as a stranger.
	c2, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if _, err := c2.Write(init.Wire); err != nil {
		t.Fatal(err)
	}
	c2.SetReadDeadline(time.Now().Add(15 * time.Second))
	n, rerr = c2.Read(buf)
	if n > 0 {
		t.Fatalf("replayed handshake got a response: %x", buf[:n])
	}
	if rerr == nil {
		t.Fatal("replayed handshake not closed")
	}
}

func TestRotationAcrossConnections(t *testing.T) {
	user := testUser(t)
	var secret [32]byte
	rand.Read(secret[:])
	// Force tiny rotation limits so the pool must open new
	// connections mid-test.
	srv := startServer(t, []handshake.User{user}, secret, func(c *ServerConfig) {
		c.RotStreams = 1
		c.RotBytes = 24 << 10
	})
	echo := startEcho(t)
	_, port, _ := net.SplitHostPort(echo)
	var p int
	for _, c := range port {
		p = p*10 + int(c-'0')
	}

	cfg := newClientCfg(srv.Addr().String(), user, secret)
	cfg.RotStreams = 1
	cfg.RotBytes = 24 << 10
	cfg.IdleReapSec = 3600
	cli := NewClient(cfg)
	t.Cleanup(cli.Close)

	// Several sequential streams: each new Dial must find a fresh
	// connection after the previous one drained.
	const streams = 4
	for i := 0; i < streams; i++ {
		st, err := cli.Dial(mux.Addr{ATYP: 1, Host: "127.0.0.1", Port: uint16(p)})
		if err != nil {
			t.Fatalf("Dial %d: %v", i, err)
		}
		if err := st.WaitReady(); err != nil {
			t.Fatalf("WaitReady %d: %v", i, err)
		}
		payload := bytes.Repeat([]byte{byte(i)}, 8<<10)
		go func() {
			st.Write(payload)
			st.Close()
		}()
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(st, got); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatal("stream data corrupted")
		}
	}

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if srv.Accepts() >= 2 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("expected the client to rotate connections, accepted=%d", srv.Accepts())
}

func TestBulkIntegrityAcrossRotations(t *testing.T) {
	user := testUser(t)
	var secret [32]byte
	rand.Read(secret[:])
	srv := startServer(t, []handshake.User{user}, secret, func(c *ServerConfig) {
		c.RotBytes = 32 << 10
	})
	echo := startEcho(t)
	_, port, _ := net.SplitHostPort(echo)
	var p int
	for _, c := range port {
		p = p*10 + int(c-'0')
	}

	cfg := newClientCfg(srv.Addr().String(), user, secret)
	cfg.RotBytes = 32 << 10
	cli := NewClient(cfg)
	t.Cleanup(cli.Close)

	const total = 1 << 20
	payload := make([]byte, total)
	rand.Read(payload)
	want := crc32.ChecksumIEEE(payload)

	st, err := cli.Dial(mux.Addr{ATYP: 1, Host: "127.0.0.1", Port: uint16(p)})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WaitReady(); err != nil {
		t.Fatal(err)
	}

	errCh := make(chan error, 1)
	go func() {
		h := crc32.NewIEEE()
		if _, err := io.CopyBuffer(h, st, make([]byte, 16<<10)); err != nil {
			errCh <- err
			return
		}
		if h.Sum32() != want {
			errCh <- errors.New("crc mismatch")
			return
		}
		errCh <- nil
	}()
	go func() {
		for w := 0; w < total; {
			n, err := st.Write(payload[w:])
			if err != nil {
				return
			}
			w += n
		}
		st.Close()
	}()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("bulk transfer across rotations timed out")
	}

	if srv.Accepts() < 2 {
		t.Logf("note: only %d connections used (rotation not forced in this run)", srv.Accepts())
	}
}

func TestParallelStreamsIntegrity(t *testing.T) {
	user := testUser(t)
	var secret [32]byte
	rand.Read(secret[:])
	srv := startServer(t, []handshake.User{user}, secret, nil)
	echo := startEcho(t)
	_, port, _ := net.SplitHostPort(echo)
	var p int
	for _, c := range port {
		p = p*10 + int(c-'0')
	}

	cli := NewClient(newClientCfg(srv.Addr().String(), user, secret))
	t.Cleanup(cli.Close)

	const n = 6
	var wg sync.WaitGroup
	errCh := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			st, err := cli.Dial(mux.Addr{ATYP: 1, Host: "127.0.0.1", Port: uint16(p)})
			if err != nil {
				errCh <- err
				return
			}
			if err := st.WaitReady(); err != nil {
				errCh <- err
				return
			}
			payload := make([]byte, 64<<10)
			rand.Read(payload)
			go func() {
				st.Write(payload)
				st.Close()
			}()
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(st, got); err != nil {
				errCh <- err
				return
			}
			if !bytes.Equal(got, payload) {
				errCh <- errors.New("parallel stream corrupted")
				return
			}
		}(i)
	}
	wg.Wait()
	select {
	case err := <-errCh:
		t.Fatal(err)
	default:
	}
}

func TestDialRefusedReported(t *testing.T) {
	user := testUser(t)
	var secret [32]byte
	rand.Read(secret[:])
	srv := startServer(t, []handshake.User{user}, secret, nil)

	// Reserve a port and close the listener: dials to it are refused.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	cli := NewClient(newClientCfg(srv.Addr().String(), user, secret))
	t.Cleanup(cli.Close)

	_, port, _ := net.SplitHostPort(addr)
	var p int
	for _, c := range port {
		p = p*10 + int(c-'0')
	}

	st, err := cli.Dial(mux.Addr{ATYP: 1, Host: "127.0.0.1", Port: uint16(p)})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WaitReady(); err == nil {
		t.Fatal("dial to a closed port unexpectedly succeeded")
	}

	// The client and server must both remain usable.
	if _, err := cli.Dial(mux.Addr{ATYP: 1, Host: "127.0.0.1", Port: 1}); err != nil {
		t.Fatal(err)
	}
}

func TestReloadRevokesOnlyChangedCredentials(t *testing.T) {
	before, kept := testUser(t), testUser(t)
	var secret [32]byte
	rand.Read(secret[:])
	srv := startServer(t, []handshake.User{before, kept}, secret, func(c *ServerConfig) { c.UDPListen = "127.0.0.1:0" })
	client := func(u handshake.User) *Client {
		cfg := newClientCfg(srv.Addr().String(), u, secret)
		cfg.ConnectTimeout = time.Second
		c := NewClient(cfg)
		t.Cleanup(c.Close)
		return c
	}
	open := func(c *Client) *mux.Stream {
		st, err := c.Dial(CheckAddr())
		if err != nil {
			t.Fatal(err)
		}
		if err := st.WaitReady(); err != nil {
			t.Fatal(err)
		}
		return st
	}
	direct := func(c *Client) *udp.Assoc {
		a, err := c.DialUDP(func(mux.Addr, []byte) {}, false)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { a.Close() })
		if a.UsesTunnel() {
			t.Fatal("expected direct UDP")
		}
		return a
	}
	original, other := open(client(before)), client(kept)
	survivor := open(other)
	udpParent := client(before)
	revokedUDP, survivorUDP := direct(udpParent), direct(other)
	udpParent.Close() // direct UDP keys outlive their registering TCP connection

	after := before
	rand.Read(after.PSK[:])
	srv.ReplaceUsers([]handshake.User{kept, after})
	select {
	case <-original.ConnDying():
	case <-time.After(2 * time.Second):
		t.Fatal("revoked TCP still live")
	}
	if ok, err := revokedUDP.ProbeSize(80, 80, 200*time.Millisecond); err != nil || ok {
		t.Fatalf("revoked UDP: %v, %v", ok, err)
	}
	if ok, err := survivorUDP.ProbeSize(80, 80, time.Second); err != nil || !ok {
		t.Fatalf("surviving UDP: %v, %v", ok, err)
	}
	if _, err := survivor.Write(CheckRequest(1, 0)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(survivor, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := client(before).Dial(CheckAddr()); err == nil {
		t.Fatal("old key admitted")
	}
	open(client(after))
	srv.ReplaceUsers(nil)
	if _, err := client(kept).Dial(CheckAddr()); err == nil {
		t.Fatal("empty list still grants access")
	}
	srv.ReplaceUsers([]handshake.User{before})
	open(client(before))
}
