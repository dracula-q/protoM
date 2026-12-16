package relay

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func startTCPEcho(t *testing.T) string {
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
			go func(c net.Conn) {
				defer c.Close()
				io.Copy(c, c)
			}(c)
		}
	}()
	return ln.Addr().String()
}

// Regression: MaxConns counts forwarded sessions (not 2x sockets), so
// MaxConns=1 must forward one full connection cleanly.
func TestRelayMaxConnsExact(t *testing.T) {
	echo := startTCPEcho(t)
	r, err := New(Config{Listen: "127.0.0.1:0", To: echo, MaxConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	go r.Serve()
	defer r.Close()

	c1, err := net.DialTimeout("tcp", r.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	c1.SetDeadline(time.Now().Add(time.Second))
	if _, err := c1.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c1, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo through MaxConns=1 relay failed: %q, %v", buf, err)
	}

	// Because c1 is active (moved bytes > 0), a second connection must be rejected.
	c2, err := net.DialTimeout("tcp", r.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	c2.SetDeadline(time.Now().Add(500 * time.Millisecond))
	c2.Write([]byte("x"))
	if _, err := io.ReadFull(c2, make([]byte, 1)); err == nil {
		t.Fatal("second active connection passed MaxConns=1 cap")
	}
}

// A flood of silent connections at MaxConns must be evicted so legitimate
// clients are not locked out.
func TestRelayEvictsSilentFlood(t *testing.T) {
	echo := startTCPEcho(t)
	r, err := New(Config{Listen: "127.0.0.1:0", To: echo, MaxConns: 2})
	if err != nil {
		t.Fatal(err)
	}
	go r.Serve()
	defer r.Close()

	var silent []net.Conn
	for range 2 {
		c, err := net.DialTimeout("tcp", r.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		silent = append(silent, c)
		defer c.Close()
	}
	time.Sleep(50 * time.Millisecond)

	// Real client must evict one silent connection and succeed.
	realConn, err := net.DialTimeout("tcp", r.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer realConn.Close()
	realConn.SetDeadline(time.Now().Add(time.Second))
	realConn.Write([]byte("hello"))
	buf := make([]byte, 5)
	if _, err := io.ReadFull(realConn, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("legitimate client blocked by silent flood: %q, %v", buf, err)
	}
}

func TestRelayIdleTimeout(t *testing.T) {
	echo := startTCPEcho(t)
	r, err := New(Config{Listen: "127.0.0.1:0", To: echo, IdleTimeout: 250 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	go r.Serve()
	defer r.Close()

	c, err := net.DialTimeout("tcp", r.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected idle connection to be closed")
	}
}

func TestRelayUDPForwarding(t *testing.T) {
	echo := startTCPEcho(t)
	udpEcho, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udpEcho.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := udpEcho.ReadFromUDP(buf)
			if err != nil {
				return
			}
			udpEcho.WriteToUDP(buf[:n], from)
		}
	}()

	r, err := New(Config{
		Listen:    "127.0.0.1:0",
		To:        echo,
		UDPListen: "127.0.0.1:0",
		UDPTo:     udpEcho.LocalAddr().String(),
		UDPIdle:   200 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	go r.Serve()
	defer r.Close()

	c, err := net.DialUDP("udp", nil, r.UDPAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	msg := []byte("blind-udp-payload")
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 64)
	n, err := c.Read(got)
	if err != nil || !bytes.Equal(got[:n], msg) {
		t.Fatalf("UDP relay echo = %q, %v", got[:n], err)
	}
}

// Regression for BUG-06: after the upstream UDP server stops and restarts on
// the same port, the client must keep receiving replies from its original local
// UDP port without reconnecting.
func TestRelayUDPRecoversAfterServerRestart(t *testing.T) {
	echoTCP := startTCPEcho(t)
	startUDPEcho := func(addr string) (*net.UDPConn, string) {
		uaddr, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			t.Fatal(err)
		}
		uc, err := net.ListenUDP("udp", uaddr)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			buf := make([]byte, 2048)
			for {
				n, from, err := uc.ReadFromUDP(buf)
				if err != nil {
					return
				}
				uc.WriteToUDP(buf[:n], from)
			}
		}()
		return uc, uc.LocalAddr().String()
	}

	udpSrv1, udpAddr := startUDPEcho("127.0.0.1:0")
	r, err := New(Config{
		Listen:    "127.0.0.1:0",
		To:        echoTCP,
		UDPListen: "127.0.0.1:0",
		UDPTo:     udpAddr,
		UDPIdle:   time.Minute,
	})
	if err != nil {
		udpSrv1.Close()
		t.Fatal(err)
	}
	go r.Serve()
	defer r.Close()

	// Single persistent client UDP socket (fixed local port).
	cli, err := net.DialUDP("udp", nil, r.UDPAddr().(*net.UDPAddr))
	if err != nil {
		udpSrv1.Close()
		t.Fatal(err)
	}
	defer cli.Close()

	roundTrip := func(msg string) error {
		cli.SetDeadline(time.Now().Add(time.Second))
		if _, err := cli.Write([]byte(msg)); err != nil {
			return err
		}
		buf := make([]byte, 64)
		n, err := cli.Read(buf)
		if err != nil {
			return err
		}
		if string(buf[:n]) != msg {
			t.Fatalf("got %q, want %q", buf[:n], msg)
		}
		return nil
	}

	// 1. Works before restart.
	if err := roundTrip("before"); err != nil {
		udpSrv1.Close()
		t.Fatalf("before restart: %v", err)
	}

	// 2. Stop server and send packets from the same client port to trigger ICMP
	// Port Unreachable (ECONNREFUSED) on the relay's upstream UDP socket.
	udpSrv1.Close()
	for range 3 {
		cli.Write([]byte("while-down"))
		time.Sleep(20 * time.Millisecond)
	}

	// 3. Restart server on the exact same port.
	udpSrv2, _ := startUDPEcho(udpAddr)
	defer udpSrv2.Close()

	// 4. Replies must resume on the exact same client socket/port.
	var lastErr error
	for range 5 {
		if lastErr = roundTrip("after"); lastErr == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if lastErr != nil {
		t.Fatalf("after restart on same client port: %v", lastErr)
	}
}

// Regression: sending 1 byte per connection must not defeat MaxConns eviction
// once the flooder goes idle, while an actively transferring connection stays alive.
func TestRelayEvictsOneByteIdleFlood(t *testing.T) {
	echo := startTCPEcho(t)
	r, err := New(Config{
		Listen:         "127.0.0.1:0",
		To:             echo,
		MaxConns:       2,
		EvictIdleAfter: 80 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	go r.Serve()
	defer r.Close()

	// Flooder sends 1 byte and then stays idle.
	flood, err := net.DialTimeout("tcp", r.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer flood.Close()
	flood.SetDeadline(time.Now().Add(time.Second))
	flood.Write([]byte("1"))
	if _, err := io.ReadFull(flood, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}

	// Legitimate client stays active.
	active, err := net.DialTimeout("tcp", r.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer active.Close()
	active.SetDeadline(time.Now().Add(2 * time.Second))
	active.Write([]byte("a"))
	if _, err := io.ReadFull(active, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}

	// Let flooder age past EvictIdleAfter while keeping active fresh.
	for range 3 {
		time.Sleep(40 * time.Millisecond)
		active.Write([]byte("k"))
		if _, err := io.ReadFull(active, make([]byte, 1)); err != nil {
			t.Fatalf("active connection dropped early: %v", err)
		}
	}

	// New legitimate client must evict the idle 1-byte flooder and succeed.
	fresh, err := net.DialTimeout("tcp", r.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	fresh.SetDeadline(time.Now().Add(time.Second))
	fresh.Write([]byte("ok"))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(fresh, buf); err != nil || string(buf) != "ok" {
		t.Fatalf("new client failed against 1-byte idle flooder: %q, %v", buf, err)
	}

	// The actively transferring client must still work.
	active.Write([]byte("z"))
	if _, err := io.ReadFull(active, make([]byte, 1)); err != nil {
		t.Fatalf("active connection evicted instead of idle flooder: %v", err)
	}
}

func TestRelayMaxConnsPerIP(t *testing.T) {
	echo := startTCPEcho(t)
	r, err := New(Config{
		Listen:         "127.0.0.1:0",
		To:             echo,
		MaxConns:       10,
		MaxConnsPerIP:  1,
		EvictIdleAfter: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	go r.Serve()
	defer r.Close()

	c1, err := net.DialTimeout("tcp", r.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	c1.SetDeadline(time.Now().Add(time.Second))
	c1.Write([]byte("ok"))
	if _, err := io.ReadFull(c1, make([]byte, 2)); err != nil {
		t.Fatal(err)
	}

	c2, err := net.DialTimeout("tcp", r.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	c2.SetDeadline(time.Now().Add(400 * time.Millisecond))
	c2.Write([]byte("x"))
	if _, err := io.ReadFull(c2, make([]byte, 1)); err == nil {
		t.Fatal("second active connection from same IP bypassed MaxConnsPerIP=1")
	}
}
