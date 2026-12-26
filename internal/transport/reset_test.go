package transport

import (
	"context"
	"crypto/rand"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dracula-q/protoM/internal/handshake"
	"github.com/dracula-q/protoM/internal/mux"
)

func resetTestAddr(t *testing.T, addr string) mux.Addr {
	t.Helper()
	h, pStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split %q: %v", addr, err)
	}
	p, err := strconv.Atoi(pStr)
	if err != nil {
		t.Fatalf("port %q: %v", pStr, err)
	}
	return mux.Addr{ATYP: 1, Host: h, Port: uint16(p)}
}

func TestClient_ResetConnections(t *testing.T) {
	user := testUser(t)
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		t.Fatal(err)
	}
	srv := startServer(t, []handshake.User{user}, secret, nil)
	echoAddr := startEcho(t)

	var dials atomic.Int32
	cfg := newClientCfg(srv.Addr().String(), user, secret)
	cfg.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	c := NewClient(cfg)
	defer c.Close()

	// Prime cutoff tracker so we can verify ResetConnections clears learned backoff.
	now := time.Now()
	for i := 0; i < cutoffMinHits; i++ {
		c.cutoff.add(100<<10, now)
	}
	if c.CutoffLimit() == 0 {
		t.Fatalf("expected non-zero cutoff limit before reset")
	}

	dst := resetTestAddr(t, echoAddr)
	st1, err := c.Open(dst, []byte("ping1"))
	if err != nil {
		t.Fatalf("Open #1: %v", err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(st1, buf); err != nil {
		t.Fatalf("read #1: %v", err)
	}
	if string(buf) != "ping1" {
		t.Fatalf("got %q, want ping1", buf)
	}
	_ = st1.Close()

	before := c.Status()
	if before.PoolConns != 1 {
		t.Fatalf("expected 1 pooled conn before reset, got %d", before.PoolConns)
	}
	if before.BytesSent == 0 || before.BytesRecv == 0 {
		t.Fatalf("expected non-zero transport bytes before reset: %+v", before)
	}
	if ips := c.ResolvedRemoteIPs(); len(ips) == 0 {
		t.Fatalf("expected resolved remote IP from pooled connection")
	}

	// Simulate OS sleep/wake or network switch.
	c.ResetConnections()

	after := c.Status()
	if after.PoolConns != 0 {
		t.Fatalf("expected 0 pooled conns after reset, got %d", after.PoolConns)
	}
	if after.BytesSent < before.BytesSent || after.BytesRecv < before.BytesRecv {
		t.Fatalf("transport byte counters regressed across reset: before=%+v after=%+v", before, after)
	}
	if c.CutoffLimit() != 0 {
		t.Fatalf("expected CutoffLimit == 0 after reset, got %d", c.CutoffLimit())
	}

	// Next Open must immediately dial a brand new transport connection and succeed.
	dialsBefore := dials.Load()
	st2, err := c.Open(dst, []byte("ping2"))
	if err != nil {
		t.Fatalf("Open #2 after reset: %v", err)
	}
	if _, err := io.ReadFull(st2, buf); err != nil {
		t.Fatalf("read #2: %v", err)
	}
	if string(buf) != "ping2" {
		t.Fatalf("got %q, want ping2", buf)
	}
	_ = st2.Close()

	if dials.Load() <= dialsBefore {
		t.Fatalf("expected fresh dial after ResetConnections (before=%d after=%d)", dialsBefore, dials.Load())
	}
}

func TestClient_ResetConnectionsCancelsInFlightDial(t *testing.T) {
	user := testUser(t)
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		t.Fatal(err)
	}
	srv := startServer(t, []handshake.User{user}, secret, nil)
	echoAddr := startEcho(t)

	firstDialStarted := make(chan struct{})
	var attempt atomic.Int32
	cfg := newClientCfg(srv.Addr().String(), user, secret)
	cfg.ConnectTimeout = 5 * time.Second
	cfg.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		n := attempt.Add(1)
		if n == 1 {
			close(firstDialStarted)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	c := NewClient(cfg)
	defer c.Close()

	dst := resetTestAddr(t, echoAddr)
	type openRes struct {
		st  *mux.Stream
		err error
	}
	resCh := make(chan openRes, 1)
	go func() {
		st, err := c.Open(dst, []byte("wake!"))
		resCh <- openRes{st, err}
	}()

	select {
	case <-firstDialStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for first dial to start")
	}

	// ResetConnections must cancel the hung pre-wake dial and let Open retry immediately.
	c.ResetConnections()

	select {
	case res := <-resCh:
		if res.err != nil {
			t.Fatalf("Open after in-flight reset failed: %v", res.err)
		}
		buf := make([]byte, 5)
		if _, err := io.ReadFull(res.st, buf); err != nil {
			t.Fatalf("read after in-flight reset: %v", err)
		}
		if string(buf) != "wake!" {
			t.Fatalf("got %q, want wake!", buf)
		}
		_ = res.st.Close()
	case <-time.After(4 * time.Second):
		t.Fatal("Open hung after ResetConnections canceled in-flight dial")
	}
}

func TestClient_ResetConnectionsConcurrent(t *testing.T) {
	user := testUser(t)
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		t.Fatal(err)
	}
	srv := startServer(t, []handshake.User{user}, secret, nil)
	c := NewClient(newClientCfg(srv.Addr().String(), user, secret))
	defer c.Close()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				c.ResetConnections()
				_ = c.Status()
				_ = c.ResolvedRemoteIPs()
			}
		}()
	}
	wg.Wait()
}
