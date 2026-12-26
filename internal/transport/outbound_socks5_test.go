package transport

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dracula-q/protoM/internal/handshake"
	"github.com/dracula-q/protoM/internal/mux"
	"github.com/dracula-q/protoM/internal/netx"
)

type mockSOCKS5Proxy struct {
	ln           net.Listener
	requireUser  string
	requirePass  string
	forceRepHost map[string]byte

	tcpHits atomic.Int32
	udpHits atomic.Int32

	wg sync.WaitGroup
}

func startMockSOCKS5Proxy(t *testing.T, user, pass string, forceRepHost map[string]byte) *mockSOCKS5Proxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock socks5: %v", err)
	}
	m := &mockSOCKS5Proxy{
		ln:           ln,
		requireUser:  user,
		requirePass:  pass,
		forceRepHost: forceRepHost,
	}
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			m.wg.Add(1)
			go func() {
				defer m.wg.Done()
				m.handleConn(conn)
			}()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		m.wg.Wait()
	})
	return m
}

func (m *mockSOCKS5Proxy) Addr() string { return m.ln.Addr().String() }

func (m *mockSOCKS5Proxy) handleConn(c net.Conn) {
	defer c.Close()
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	needAuth := m.requireUser != "" || m.requirePass != ""
	if needAuth {
		hasUserPass := false
		for _, mm := range methods {
			if mm == 0x02 {
				hasUserPass = true
				break
			}
		}
		if !hasUserPass {
			_, _ = c.Write([]byte{0x05, 0xFF})
			return
		}
		_, _ = c.Write([]byte{0x05, 0x02})
		var ah [2]byte
		if _, err := io.ReadFull(c, ah[:]); err != nil || ah[0] != 0x01 {
			return
		}
		ubuf := make([]byte, int(ah[1]))
		if _, err := io.ReadFull(c, ubuf); err != nil {
			return
		}
		var pl [1]byte
		if _, err := io.ReadFull(c, pl[:]); err != nil {
			return
		}
		pbuf := make([]byte, int(pl[0]))
		if _, err := io.ReadFull(c, pbuf); err != nil {
			return
		}
		if string(ubuf) != m.requireUser || string(pbuf) != m.requirePass {
			_, _ = c.Write([]byte{0x01, 0x01})
			return
		}
		_, _ = c.Write([]byte{0x01, 0x00})
	} else {
		_, _ = c.Write([]byte{0x05, 0x00})
	}

	var req [3]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != 0x05 {
		return
	}
	_, dstHost, _, dstPort, err := netx.ReadSOCKS5Addr(c)
	if err != nil {
		return
	}

	switch req[1] {
	case 0x01: // CONNECT
		m.tcpHits.Add(1)
		if rep, ok := m.forceRepHost[dstHost]; ok {
			_, _ = c.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		up, derr := net.DialTimeout("tcp", net.JoinHostPort(dstHost, strconv.Itoa(int(dstPort))), 3*time.Second)
		if derr != nil {
			_, _ = c.Write([]byte{0x05, netx.SOCKS5RepConnRefused, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer up.Close()
		_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 1})
		done := make(chan struct{}, 2)
		go func() { _, _ = io.Copy(up, c); done <- struct{}{} }()
		go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
		<-done

	case 0x03: // UDP ASSOCIATE
		relayConn, uerr := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if uerr != nil {
			_, _ = c.Write([]byte{0x05, netx.SOCKS5RepGeneralFailure, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer relayConn.Close()
		relayPort := uint16(relayConn.LocalAddr().(*net.UDPAddr).Port)
		// Return 0.0.0.0:<port> to also test RFC 1928 wildcard-IP substitution!
		rep := []byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
		binary.BigEndian.PutUint16(rep[8:10], relayPort)
		if _, err := c.Write(rep); err != nil {
			return
		}

		// Forward client datagrams to target and wrap target replies back to client.
		outConn, oerr := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if oerr != nil {
			return
		}
		defer outConn.Close()

		var clientMu sync.Mutex
		var clientAddr *net.UDPAddr

		go func() {
			buf := make([]byte, 65535)
			for {
				n, src, err := outConn.ReadFromUDP(buf)
				if err != nil {
					return
				}
				clientMu.Lock()
				dst := clientAddr
				clientMu.Unlock()
				if dst == nil {
					continue
				}
				frame, ferr := netx.EncodeSOCKS5UDPDatagram(netx.SOCKS5ATYPIPv4, src.IP.String(), uint16(src.Port), buf[:n])
				if ferr == nil {
					_, _ = relayConn.WriteToUDP(frame, dst)
				}
			}
		}()

		go func() {
			buf := make([]byte, 65535)
			for {
				n, src, err := relayConn.ReadFromUDP(buf)
				if err != nil {
					return
				}
				_, thost, _, tport, payload, perr := netx.ParseSOCKS5UDPHeader(buf[:n])
				if perr != nil {
					continue
				}
				m.udpHits.Add(1)
				clientMu.Lock()
				clientAddr = src
				clientMu.Unlock()
				targetAddr, rerr := net.ResolveUDPAddr("udp4", net.JoinHostPort(thost, strconv.Itoa(int(tport))))
				if rerr == nil {
					_, _ = outConn.WriteToUDP(payload, targetAddr)
				}
			}
		}()

		// Hold association open until TCP control conn closes.
		var scratch [16]byte
		for {
			if _, err := c.Read(scratch[:]); err != nil {
				return
			}
		}
	}
}

func startLocalTCPEcho(t *testing.T) *net.TCPAddr {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr)
}

func startLocalUDPEcho(t *testing.T) *net.UDPAddr {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, src, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDP(buf[:n], src)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr)
}

func TestServerOutboundSOCKS5_TCPUDPAuthAndPolicy(t *testing.T) {
	echoTCP := startLocalTCPEcho(t)
	echoUDP := startLocalUDPEcho(t)

	var secret [32]byte
	secret[0] = 0x63
	user := handshake.User{ID: [8]byte{1, 3, 5, 7, 9, 2, 4, 6}}
	user.PSK[0] = 0xAA

	t.Run("tcp_and_udp_with_auth_and_reply_mapping", func(t *testing.T) {
		proxy := startMockSOCKS5Proxy(t, "warpuser", "warppass", map[string]byte{
			"refused.test":     netx.SOCKS5RepConnRefused,
			"unreachable.test": netx.SOCKS5RepHostUnreachable,
		})

		srv, err := NewServer(ServerConfig{
			Listen:         "127.0.0.1:0",
			UDPListen:      "127.0.0.1:0",
			Accounts:       []UserAccount{{Name: "u", Keys: user, Enabled: true}},
			DialectSecret:  secret,
			Epoch:          "socks5-e2e",
			AllowPrivate:   true,
			OutboundSOCKS5: "socks5://warpuser:warppass@" + proxy.Addr(),
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		if err := srv.Listen(); err != nil {
			t.Fatalf("Listen: %v", err)
		}
		defer srv.Close()
		go func() { _ = srv.Serve() }()

		cli := NewClient(ClientConfig{
			Server:         srv.Addr().String(),
			User:           user,
			DialectSecret:  secret,
			Epoch:          "socks5-e2e",
			ConnectTimeout: 3 * time.Second,
		})
		defer cli.Close()

		// 1. TCP CONNECT echo via authenticated SOCKS5 proxy.
		st, err := cli.Open(mux.Addr{ATYP: 1, Host: "127.0.0.1", Port: uint16(echoTCP.Port)}, []byte("hello-warp"))
		if err != nil {
			t.Fatalf("Open TCP via SOCKS5: %v", err)
		}
		buf := make([]byte, 10)
		if _, err := io.ReadFull(st, buf); err != nil {
			t.Fatalf("read TCP echo: %v", err)
		}
		_ = st.Close()
		if string(buf) != "hello-warp" {
			t.Fatalf("TCP echo = %q, want hello-warp", string(buf))
		}
		if proxy.tcpHits.Load() == 0 {
			t.Fatal("expected mock SOCKS5 proxy to handle TCP CONNECT")
		}

		// 2. SOCKS5 reply mapping: refused -> FailRefused, host unreachable -> FailUnreachable.
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if _, err := srv.exitDialContext(ctx, mux.Addr{ATYP: 3, Host: "refused.test", Port: 443}); err == nil {
			t.Fatal("expected error for refused.test")
		} else {
			var de *dialError
			if !errors.As(err, &de) || de.reason != mux.FailRefused {
				t.Fatalf("refused.test error = %v, want FailRefused", err)
			}
		}
		if _, err := srv.exitDialContext(ctx, mux.Addr{ATYP: 3, Host: "unreachable.test", Port: 443}); err == nil {
			t.Fatal("expected error for unreachable.test")
		} else {
			var de *dialError
			if !errors.As(err, &de) || de.reason != mux.FailUnreachable {
				t.Fatalf("unreachable.test error = %v, want FailUnreachable", err)
			}
		}

		// 3. Direct UDP via SOCKS5 UDP ASSOCIATE.
		gotCh := make(chan []byte, 1)
		dg, err := cli.DialUDP(func(_ mux.Addr, payload []byte) {
			gotCh <- append([]byte(nil), payload...)
		}, false)
		if err != nil {
			t.Fatalf("DialUDP: %v", err)
		}
		defer dg.Close()
		if err := dg.Send(mux.Addr{ATYP: 1, Host: "127.0.0.1", Port: uint16(echoUDP.Port)}, []byte("udp-warp-direct")); err != nil {
			t.Fatalf("dg.Send: %v", err)
		}
		select {
		case got := <-gotCh:
			if string(got) != "udp-warp-direct" {
				t.Fatalf("direct UDP echo = %q, want udp-warp-direct", string(got))
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for direct UDP echo through SOCKS5")
		}
		if proxy.udpHits.Load() == 0 {
			t.Fatal("expected mock SOCKS5 proxy to handle UDP ASSOCIATE")
		}

		// 4. TCP-tunneled UDP (DisableUDP=true -> udp.ServeTunnelWithOutbound) via SOCKS5 UDP ASSOCIATE.
		cliTun := NewClient(ClientConfig{
			Server:         srv.Addr().String(),
			User:           user,
			DialectSecret:  secret,
			Epoch:          "socks5-e2e",
			DisableUDP:     true,
			ConnectTimeout: 3 * time.Second,
		})
		defer cliTun.Close()
		tunGot := make(chan []byte, 1)
		dgTun, err := cliTun.DialUDP(func(_ mux.Addr, payload []byte) {
			tunGot <- append([]byte(nil), payload...)
		}, false)
		if err != nil {
			t.Fatalf("DialUDP (tunneled): %v", err)
		}
		defer dgTun.Close()
		if err := dgTun.Send(mux.Addr{ATYP: 1, Host: "127.0.0.1", Port: uint16(echoUDP.Port)}, []byte("udp-warp-tunnel")); err != nil {
			t.Fatalf("dgTun.Send: %v", err)
		}
		select {
		case got := <-tunGot:
			if string(got) != "udp-warp-tunnel" {
				t.Fatalf("tunneled UDP echo = %q, want udp-warp-tunnel", string(got))
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for tunneled UDP echo through SOCKS5")
		}
	})

	t.Run("wrong_auth_rejected", func(t *testing.T) {
		proxy := startMockSOCKS5Proxy(t, "warpuser", "warppass", nil)
		srv, err := NewServer(ServerConfig{
			Listen:         "127.0.0.1:0",
			Accounts:       []UserAccount{{Name: "u", Keys: user, Enabled: true}},
			DialectSecret:  secret,
			Epoch:          "socks5-badauth",
			AllowPrivate:   true,
			OutboundSOCKS5: "socks5://warpuser:wrongpass@" + proxy.Addr(),
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if _, err := srv.exitDialContext(ctx, mux.Addr{ATYP: 1, Host: "127.0.0.1", Port: uint16(echoTCP.Port)}); err == nil {
			t.Fatal("expected auth failure with wrong SOCKS5 password")
		}
	})

	t.Run("allow_private_false_blocks_ssrf_before_socks5", func(t *testing.T) {
		proxy := startMockSOCKS5Proxy(t, "", "", nil)
		srv, err := NewServer(ServerConfig{
			Listen:         "127.0.0.1:0",
			Accounts:       []UserAccount{{Name: "u", Keys: user, Enabled: true}},
			DialectSecret:  secret,
			Epoch:          "socks5-ssrf",
			AllowPrivate:   false,
			OutboundSOCKS5: proxy.Addr(), // bare host:port form
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		for _, target := range []mux.Addr{
			{ATYP: 1, Host: "127.0.0.1", Port: uint16(echoTCP.Port)},
			{ATYP: 1, Host: "10.0.0.1", Port: 80},
			{ATYP: 1, Host: "169.254.169.254", Port: 80},
			{ATYP: 4, Host: "::1", Port: 80},
			{ATYP: 3, Host: "localhost", Port: uint16(echoTCP.Port)},
		} {
			_, err := srv.exitDialContext(ctx, target)
			var de *dialError
			if !errors.As(err, &de) || de.reason != mux.FailRefused {
				t.Fatalf("target %+v: got %v, want FailRefused", target, err)
			}
		}
		if hits := proxy.tcpHits.Load(); hits != 0 {
			t.Fatalf("SSRF violation: mock SOCKS5 proxy received %d CONNECT hits when AllowPrivate=false", hits)
		}
	})
}
