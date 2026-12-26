package transport

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/dracula-q/protoM/internal/handshake"
	"github.com/dracula-q/protoM/internal/mux"
)

func mustAddr(t *testing.T, addr string) mux.Addr {
	t.Helper()
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(p)
	if err != nil {
		t.Fatal(err)
	}
	return mux.Addr{ATYP: 1, Host: h, Port: uint16(port)}
}

// Regression: concurrent dials against an empty client pool must coalesce into
// a single initial TCP connection instead of a handshake storm.
func TestEntryCoalescesConcurrentConnects(t *testing.T) {
	user := testUser(t)
	secret := [32]byte{42}
	srv := startServer(t, []handshake.User{user}, secret, func(cfg *ServerConfig) {
		cfg.RotStreams = 32
	})
	echo := startEcho(t)

	cli := NewClient(ClientConfig{
		Server:        srv.Addr().String(),
		User:          user,
		DialectSecret: secret,
		Epoch:         "test-epoch",
		RotStreams:    32,
	})
	defer cli.Close()

	const n = 12
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, err := cli.Open(mustAddr(t, echo), nil)
			if err != nil {
				errs <- err
				return
			}
			st.Close()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if accepts := srv.Accepts(); accepts > 2 {
		t.Fatalf("thundering herd: %d parallel dials opened %d TCP connections", n, accepts)
	}
}

func TestServerShutdownGracefulAndStatus(t *testing.T) {
	user := testUser(t)
	secret := [32]byte{43}
	srv := startServer(t, []handshake.User{user}, secret, func(cfg *ServerConfig) {
		cfg.RotStreams = 32
	})
	echo := startEcho(t)

	cli := NewClient(ClientConfig{
		Server:        srv.Addr().String(),
		User:          user,
		DialectSecret: secret,
		Epoch:         "test-epoch",
	})
	defer cli.Close()

	st, err := cli.Open(mustAddr(t, echo), nil)
	if err != nil {
		t.Fatal(err)
	}
	st.Write([]byte("hi"))
	buf := make([]byte, 2)
	if _, err := st.Read(buf); err != nil {
		t.Fatal(err)
	}
	status := srv.Status()
	if status.Conns != 1 || status.Users != 1 {
		t.Fatalf("unexpected server status: %+v", status)
	}
	cs := cli.Status()
	if cs.PoolConns != 1 || cs.ActiveStreams != 1 {
		t.Fatalf("unexpected client status: %+v", cs)
	}

	// Start graceful shutdown while stream is open, then close stream shortly after.
	done := make(chan error, 1)
	go func() { done <- srv.Shutdown(2 * time.Second) }()
	time.Sleep(50 * time.Millisecond)
	st.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Shutdown timed out")
	}
}

// Regression for BUG-02: a second server sharing replay_file must fail before
// touching replay.cache, leaving the running server's cache file intact.
func TestReplayCacheLockPreventsSecondInstance(t *testing.T) {
	dir := t.TempDir()
	replayPath := filepath.Join(dir, "replay.cache")
	user := testUser(t)
	secret := [32]byte{99}

	srv1 := startServer(t, []handshake.User{user}, secret, func(cfg *ServerConfig) {
		cfg.ReplayFile = replayPath
	})
	echo := startEcho(t)

	// Make one handshake so replay.cache has live data.
	cli1 := NewClient(ClientConfig{
		Server:        srv1.Addr().String(),
		User:          user,
		DialectSecret: secret,
		Epoch:         "test-epoch",
	})
	st, err := cli1.Open(mustAddr(t, echo), nil)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	cli1.Close()

	beforeInfo, err := os.Stat(replayPath)
	if err != nil {
		t.Fatal(err)
	}

	// Second server using the same replay_file must fail immediately.
	if srv2, err := NewServer(ServerConfig{
		Users:         []handshake.User{user},
		DialectSecret: secret,
		Epoch:         "test-epoch",
		Listen:        "127.0.0.1:0",
		ReplayFile:    replayPath,
	}); err == nil {
		srv2.Close()
		t.Fatal("second server acquired already-locked replay.cache")
	}

	// Verify replay.cache was NOT replaced (same inode) and srv1 keeps writing to it.
	afterInfo, err := os.Stat(replayPath)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(beforeInfo, afterInfo) {
		t.Fatal("failed second server replaced replay.cache inode")
	}

	cli2 := NewClient(ClientConfig{
		Server:        srv1.Addr().String(),
		User:          user,
		DialectSecret: secret,
		Epoch:         "test-epoch",
	})
	st2, err := cli2.Open(mustAddr(t, echo), nil)
	if err != nil {
		t.Fatal(err)
	}
	st2.Close()
	cli2.Close()

	growInfo, err := os.Stat(replayPath)
	if err != nil || growInfo.Size() <= beforeInfo.Size() {
		t.Fatalf("first server stopped appending to replay.cache: before=%d after=%d", beforeInfo.Size(), growInfo.Size())
	}

	// Closing srv1 releases the lock so a subsequent instance can start cleanly.
	srv1.Close()
	srv3, err := NewServer(ServerConfig{
		Users:         []handshake.User{user},
		DialectSecret: secret,
		Epoch:         "test-epoch",
		Listen:        "127.0.0.1:0",
		ReplayFile:    replayPath,
	})
	if err != nil {
		t.Fatalf("new server after close failed to acquire replay lock: %v", err)
	}
	srv3.Close()
}
