package transport

import (
	"errors"
	"io"
	"net"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/dracula-q/protoM/internal/handshake"
	"github.com/dracula-q/protoM/internal/mux"
)

func TestServeCheckHalfCloseAllowsDownloadAndShortUploadExits(t *testing.T) {
	// 1. Exact upload + half-close -> full download succeeds.
	c := serveCheck()
	cw, ok := c.(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("serveCheck must implement CloseWrite")
	}
	if _, err := c.Write(CheckRequest(1024, 16)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	if err := cw.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("ReadAll after CloseWrite: %v", err)
	}
	if len(got) != 1024 {
		t.Fatalf("got %d bytes, want 1024", len(got))
	}
	_ = c.Close()

	// 2. Short upload + half-close -> server goroutine exits cleanly instead of hanging.
	c2 := serveCheck()
	cw2 := c2.(interface{ CloseWrite() error })
	if _, err := c2.Write(CheckRequest(1024, 100000)); err != nil {
		t.Fatal(err)
	}
	if _, err := c2.Write([]byte("short")); err != nil {
		t.Fatal(err)
	}
	if err := cw2.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		_, _ = io.ReadAll(c2)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("serveCheck hung after client half-closed short of declared upload")
	}
	_ = c2.Close()
}

func TestDirectUDPAccountingAndQuotaEnforcement(t *testing.T) {
	var secret [32]byte
	secret[0] = 0x42
	user := handshake.User{ID: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}}
	user.PSK[0] = 0x99

	srv, err := NewServer(ServerConfig{
		Accounts: []UserAccount{{
			Name:       "alice",
			Keys:       user,
			Enabled:    true,
			QuotaBytes: 4096, // tight quota: enough for handshake + a few UDP packets
		}},
		DialectSecret: secret,
		Epoch:         "audit-udp-quota",
		Listen:        "127.0.0.1:0",
		UDPListen:     "127.0.0.1:0",
		AllowPrivate:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	go srv.Serve()
	defer srv.Close()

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

	cli := NewClient(ClientConfig{
		Server:        srv.Addr().String(),
		User:          user,
		DialectSecret: secret,
		Epoch:         "audit-udp-quota",
	})
	defer cli.Close()

	a, err := cli.DialUDP(func(mux.Addr, []byte) {}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if a.UsesTunnel() {
		t.Fatal("expected direct UDP")
	}

	echoAddr := mux.Addr{ATYP: 1, Host: "127.0.0.1", Port: uint16(echo.LocalAddr().(*net.UDPAddr).Port)}
	payload := make([]byte, 900)
	for range 12 {
		_ = a.Send(echoAddr, payload)
		time.Sleep(15 * time.Millisecond)
	}

	deadline := time.Now().Add(3 * time.Second)
	for srv.Status().UDPSessions != 0 && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if srv.Status().UDPSessions != 0 {
		t.Fatalf("expected direct UDP session to be revoked after exceeding quota, remaining=%d", srv.Status().UDPSessions)
	}
	snap := srv.MetricsSnapshot()
	if snap.UDPPacketsRX == 0 || snap.BytesRX == 0 {
		t.Fatalf("expected direct UDP metrics to be accounted: udpRX=%d bytesRX=%d", snap.UDPPacketsRX, snap.BytesRX)
	}
}

func TestReplayCacheRewriteClosesBeforeRename(t *testing.T) {
	path := filepath.Join(t.TempDir(), "replay.cache")
	rc, err := newReplayCache(128, path)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()

	var rep [32]byte
	var nonce [16]byte
	var user [8]byte
	now := uint64(time.Now().Unix())
	for i := range 8 {
		nonce[0] = byte(i)
		if rc.isReplay(rep, nonce, user, now) {
			t.Fatalf("unexpected replay on entry %d", i)
		}
	}
	rc.mu.Lock()
	err = rc.rewrite()
	rc.mu.Unlock()
	if err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	// Further writes after rewrite must persist cleanly.
	nonce[0] = 99
	if rc.isReplay(rep, nonce, user, now) {
		t.Fatal("unexpected replay after rewrite")
	}
	if err := rc.Close(); err != nil {
		t.Fatal(err)
	}
	// Reload and confirm entry 99 survived.
	rc2, err := newReplayCache(128, path)
	if err != nil {
		t.Fatal(err)
	}
	defer rc2.Close()
	if !rc2.isReplay(rep, nonce, user, now) {
		t.Fatal("expected entry 99 to be replayed after reload")
	}
}

func TestEvictedPendingClosesImmediately(t *testing.T) {
	var secret [32]byte
	secret[0] = 0x11
	user := handshake.User{ID: [8]byte{9}}
	srv, err := NewServer(ServerConfig{
		Users:         []handshake.User{user},
		DialectSecret: secret,
		Epoch:         "audit-evict",
		Listen:        "127.0.0.1:0",
		MaxPending:    1,
		StrangerMin:   30 * time.Second,
		StrangerMax:   30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	go srv.Serve()
	defer srv.Close()

	c1, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()

	// Wait for c1 to enter pending.
	deadline := time.Now().Add(2 * time.Second)
	for srv.Status().Pending < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	// Connecting c2 evicts c1; c1 should see EOF/error well below closeGraceMin (1s).
	start := time.Now()
	c2, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()

	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	var b [1]byte
	_, rerr := c1.Read(b[:])
	if rerr == nil {
		t.Fatal("expected evicted connection to close")
	}
	var ne net.Error
	if errors.As(rerr, &ne) && ne.Timeout() {
		t.Fatal("evicted connection timed out instead of closing promptly")
	}
	// Evicted connection must also be forgotten quickly (not stuck in 1-3s closeQuietly).
	for time.Since(start) < 800*time.Millisecond {
		srv.mu.Lock()
		n := len(srv.conns)
		srv.mu.Unlock()
		if n <= 1 {
			return
		}
		runtime.Gosched()
		time.Sleep(10 * time.Millisecond)
	}
	srv.mu.Lock()
	n := len(srv.conns)
	srv.mu.Unlock()
	t.Fatalf("evicted pending connection lingered in s.conns (%d total)", n)
}
