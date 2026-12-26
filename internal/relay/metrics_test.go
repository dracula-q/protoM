package relay

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// waitStats polls counters with a bounded deadline instead of assuming that a
// write completed on one goroutine is visible on another without synchronization.
func waitStats(t *testing.T, r *Relay, what string, ok func(Stats) bool) Stats {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		st := r.Stats()
		if ok(st) {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s; last stats=%+v", what, st)
		}
		time.Sleep(time.Millisecond)
	}
}

// testConn is a controllable net.Conn used to deterministically block or fail
// writes without relying on socket buffer sizes or timing.
type testConn struct {
	started   chan struct{}
	release   chan struct{}
	closed    chan struct{}
	readFn    func([]byte) (int, error)
	writeFn   func([]byte) (int, error)
	startOnce sync.Once
	closeOnce sync.Once
}

func newTestConn() *testConn {
	return &testConn{closed: make(chan struct{})}
}

func (c *testConn) Read(p []byte) (int, error) {
	if c.readFn != nil {
		return c.readFn(p)
	}
	return 0, io.EOF
}

func (c *testConn) Write(p []byte) (int, error) {
	if c.started != nil {
		c.startOnce.Do(func() { close(c.started) })
	}
	if c.writeFn != nil {
		return c.writeFn(p)
	}
	if c.release != nil {
		select {
		case <-c.release:
			return len(p), nil
		case <-c.closed:
			return 0, net.ErrClosed
		}
	}
	return len(p), nil
}

func (c *testConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func (c *testConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *testConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *testConn) SetDeadline(time.Time) error      { return nil }
func (c *testConn) SetReadDeadline(time.Time) error  { return nil }
func (c *testConn) SetWriteDeadline(time.Time) error { return nil }

func TestRelayStatsTCPAndUDP(t *testing.T) {
	// TCP echo exit.
	tcpExit, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpExit.Close()
	go func() {
		for {
			c, err := tcpExit.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()

	// UDP echo exit.
	udpExit, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udpExit.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := udpExit.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpExit.WriteToUDP(buf[:n], from)
		}
	}()

	r, err := New(Config{
		Listen:         "127.0.0.1:0",
		To:             tcpExit.Addr().String(),
		MaxConns:       1,
		EvictIdleAfter: time.Hour,
		UDPListen:      "127.0.0.1:0",
		UDPTo:          udpExit.LocalAddr().String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	go r.Serve()

	// Active TCP connection that moves bytes (non-evictable).
	c1, err := net.DialTimeout("tcp", r.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	msg := []byte("hello-relay-metrics")
	if _, err := c1.Write(msg); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, len(msg))
	if _, err := io.ReadFull(c1, reply); err != nil || !bytes.Equal(reply, msg) {
		t.Fatalf("tcp echo = %q, %v", reply, err)
	}

	// Second TCP connection must be rejected since MaxConns=1 and c1 is active.
	c2, err := net.DialTimeout("tcp", r.Addr().String(), time.Second)
	if err == nil {
		_, _ = io.ReadAll(c2)
		c2.Close()
	}

	// UDP echo packet.
	uc, err := net.DialUDP("udp", nil, r.UDPAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	if _, err := uc.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	uc.SetReadDeadline(time.Now().Add(2 * time.Second))
	ubuf := make([]byte, 64)
	n, err := uc.Read(ubuf)
	if err != nil || string(ubuf[:n]) != "ping" {
		t.Fatalf("udp echo = %q, %v", ubuf[:n], err)
	}

	st := waitStats(t, r, "relay tcp and udp stats", func(st Stats) bool {
		return st.ActiveConns == 1 && st.ConnsOK == 1 && st.ConnsRejected >= 1 &&
			st.BytesClientToExit == int64(len(msg)) && st.BytesExitToClient == int64(len(msg)) &&
			st.UDPPacketsRX >= 1 && st.UDPPacketsTX >= 1
	})
	if st.ActiveConns != 1 {
		t.Fatalf("ActiveConns = %d, want 1", st.ActiveConns)
	}
	if st.ConnsOK != 1 {
		t.Fatalf("ConnsOK = %d, want 1", st.ConnsOK)
	}
	if st.ConnsRejected < 1 {
		t.Fatalf("ConnsRejected = %d, want >= 1", st.ConnsRejected)
	}
	if st.BytesClientToExit != int64(len(msg)) || st.BytesExitToClient != int64(len(msg)) {
		t.Fatalf("bytes c2e=%d e2c=%d, want %d", st.BytesClientToExit, st.BytesExitToClient, len(msg))
	}
	if st.UDPPacketsRX < 1 || st.UDPPacketsTX < 1 {
		t.Fatalf("udp pkts rx=%d tx=%d, want >= 1", st.UDPPacketsRX, st.UDPPacketsTX)
	}
}

func TestRelayUDPStatsConvergeAfterReply(t *testing.T) {
	udpExit, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udpExit.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := udpExit.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpExit.WriteToUDP(buf[:n], from)
		}
	}()

	r, err := New(Config{
		Listen:    "127.0.0.1:0",
		To:        "127.0.0.1:1",
		UDPListen: "127.0.0.1:0",
		UDPTo:     udpExit.LocalAddr().String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	go r.Serve()

	uc, err := net.DialUDP("udp", nil, r.UDPAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	msg := []byte("ping")
	buf := make([]byte, 64)
	for i := 1; i <= 100; i++ {
		if _, err := uc.Write(msg); err != nil {
			t.Fatal(err)
		}
		_ = uc.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := uc.Read(buf)
		if err != nil || string(buf[:n]) != string(msg) {
			t.Fatalf("iteration %d: echo = %q, %v", i, buf[:n], err)
		}
		st := waitStats(t, r, "udp stats after reply", func(st Stats) bool {
			return st.UDPPacketsRX >= int64(i) && st.UDPPacketsTX >= int64(i)
		})
		if st.UDPPacketsRX < int64(i) || st.UDPPacketsTX < int64(i) {
			t.Fatalf("iteration %d: stats rx=%d tx=%d, want at least %d", i, st.UDPPacketsRX, st.UDPPacketsTX, i)
		}
	}
}

func TestRelayTCPPartialWriteAccounting(t *testing.T) {
	t.Run("partial write with error", func(t *testing.T) {
		payload := []byte("abcdefghij")
		errShort := errors.New("short write")
		src := newTestConn()
		pos := 0
		src.readFn = func(p []byte) (int, error) {
			if pos >= len(payload) {
				return 0, io.EOF
			}
			n := copy(p, payload[pos:])
			pos += n
			return n, nil
		}
		var attempts atomic.Int32
		dst := newTestConn()
		dst.writeFn = func(p []byte) (int, error) {
			attempts.Add(1)
			return 3, errShort
		}
		var counter atomic.Int64
		s := &tcpSession{}
		pipeStream(s, dst, src, &counter)
		if got := counter.Load(); got != 3 {
			t.Fatalf("BytesClientToExit = %d, want 3 (partial bytes before error)", got)
		}
		if got := attempts.Load(); got != 1 {
			t.Fatalf("write attempts = %d, want 1", got)
		}
		if got := s.movedBytes.Load(); got != int64(len(payload)) {
			t.Fatalf("movedBytes = %d, want %d", got, len(payload))
		}
	})

	t.Run("full then partial write", func(t *testing.T) {
		payload := []byte("0123456789")
		errSecond := errors.New("second write failed")
		src := newTestConn()
		stage := 0
		src.readFn = func(p []byte) (int, error) {
			switch stage {
			case 0:
				stage = 1
				return copy(p, payload[:4]), nil
			case 1:
				stage = 2
				return copy(p, payload[4:]), nil
			default:
				return 0, io.EOF
			}
		}
		var calls atomic.Int32
		dst := newTestConn()
		dst.writeFn = func(p []byte) (int, error) {
			if calls.Add(1) == 1 {
				return len(p), nil
			}
			return 2, errSecond
		}
		var counter atomic.Int64
		s := &tcpSession{}
		pipeStream(s, dst, src, &counter)
		if got := counter.Load(); got != 6 {
			t.Fatalf("counter = %d, want 6 (4 full + 2 partial)", got)
		}
		if got := calls.Load(); got != 2 {
			t.Fatalf("write calls = %d, want 2", got)
		}
	})
}

func TestRelayStatsNonBlockingDuringStuckWrite(t *testing.T) {
	// UDP echo exit.
	udpExit, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udpExit.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := udpExit.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpExit.WriteToUDP(buf[:n], from)
		}
	}()

	stuck := newTestConn()
	stuck.started = make(chan struct{})
	stuck.release = make(chan struct{})
	var dials atomic.Int32

	r, err := New(Config{
		Listen:      "127.0.0.1:0",
		To:          "exit.invalid:1",
		UDPListen:   "127.0.0.1:0",
		UDPTo:       udpExit.LocalAddr().String(),
		IdleTimeout: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	r.dialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if dials.Add(1) == 1 {
			return stuck, nil
		}
		p1, p2 := net.Pipe()
		go func() {
			defer p2.Close()
			_, _ = io.Copy(p2, p2)
		}()
		return p1, nil
	}
	go r.Serve()
	defer r.Close()

	c1, err := net.DialTimeout("tcp", r.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	_ = c1.SetDeadline(time.Now().Add(10 * time.Second))
	msg1 := []byte("blocked-payload")
	if _, err := c1.Write(msg1); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stuck.started:
	case <-time.After(5 * time.Second):
		t.Fatal("relay did not start writing to the first exit")
	}

	// Stats must return promptly and must not expose bytes from an in-flight write.
	statsCh := make(chan Stats, 1)
	go func() { statsCh <- r.Stats() }()
	select {
	case st := <-statsCh:
		if st.BytesClientToExit != 0 {
			t.Fatalf("counter published before write completed: %d", st.BytesClientToExit)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Stats blocked on an in-flight TCP write")
	}

	// A second TCP session must progress while the first write is still stuck.
	c2, err := net.DialTimeout("tcp", r.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	_ = c2.SetDeadline(time.Now().Add(10 * time.Second))
	msg2 := []byte("second-session")
	if _, err := c2.Write(msg2); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, len(msg2))
	if _, err := io.ReadFull(c2, reply); err != nil || !bytes.Equal(reply, msg2) {
		t.Fatalf("second tcp echo = %q, %v", reply, err)
	}

	// UDP forwarding must also progress while the first TCP write is stuck.
	uc, err := net.DialUDP("udp", nil, r.UDPAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	_ = uc.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := uc.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	ubuf := make([]byte, 64)
	n, err := uc.Read(ubuf)
	if err != nil || string(ubuf[:n]) != "ping" {
		t.Fatalf("udp echo = %q, %v", ubuf[:n], err)
	}

	waitStats(t, r, "second session and UDP progress", func(st Stats) bool {
		return st.ConnsOK == 2 && st.ActiveConns == 2 &&
			st.BytesClientToExit == int64(len(msg2)) &&
			st.BytesExitToClient == int64(len(msg2)) &&
			st.UDPPacketsRX == 1 && st.UDPPacketsTX == 1
	})

	// Unblock the first write: its bytes are accounted exactly once and the
	// session closes, leaving the final totals exact.
	close(stuck.release)
	c1.Close()
	c2.Close()
	uc.Close()
	totalC2E := int64(len(msg1) + len(msg2))
	final := waitStats(t, r, "exact counters after unblocking", func(st Stats) bool {
		return st.ActiveConns == 0 &&
			st.BytesClientToExit == totalC2E &&
			st.BytesExitToClient == int64(len(msg2)) &&
			st.UDPPacketsRX == 1 && st.UDPPacketsTX == 1
	})
	if final.BytesClientToExit != totalC2E || final.BytesExitToClient != int64(len(msg2)) {
		t.Fatalf("final bytes c2e=%d e2c=%d, want %d/%d", final.BytesClientToExit, final.BytesExitToClient, totalC2E, len(msg2))
	}
}
