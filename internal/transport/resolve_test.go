package transport

import (
	"bytes"
	"context"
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

	"github.com/dracula-q/protoM/internal/handshake"
	"github.com/dracula-q/protoM/internal/mux"
)

func TestClientTCPUsesResolveIP(t *testing.T) {
	user := testUser(t)
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		t.Fatal(err)
	}
	srv := startServer(t, []handshake.User{user}, secret, nil)
	echo := startEcho(t)

	_, srvPort, err := net.SplitHostPort(srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	const syntheticHost = "node.protom.invalid" // RFC 2606: never resolves via system DNS
	var mu sync.Mutex
	var resolvedHosts []string

	cfg := newClientCfg(net.JoinHostPort(syntheticHost, srvPort), user, secret)
	cfg.ResolveIP = func(ctx context.Context, host string) (net.IP, error) {
		mu.Lock()
		resolvedHosts = append(resolvedHosts, host)
		mu.Unlock()
		if host != syntheticHost {
			return nil, errors.New("unexpected host: " + host)
		}
		return net.ParseIP("127.0.0.1"), nil
	}

	cli := NewClient(cfg)
	t.Cleanup(cli.Close)

	echoHost, echoPortStr, _ := net.SplitHostPort(echo)
	echoPort, _ := strconv.Atoi(echoPortStr)

	st, err := cli.Dial(mux.Addr{ATYP: 1, Host: echoHost, Port: uint16(echoPort)})
	if err != nil {
		t.Fatalf("Dial via ResolveIP failed: %v", err)
	}
	if err := st.WaitReady(); err != nil {
		t.Fatalf("WaitReady: %v", err)
	}

	want := []byte("tcp-through-preresolved-ip")
	if _, err := st.Write(want); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("echo mismatch: got %q want %q", got, want)
	}
	st.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(resolvedHosts) == 0 || resolvedHosts[0] != syntheticHost {
		t.Fatalf("expected ResolveIP to be called with %q, got %v", syntheticHost, resolvedHosts)
	}
	if cli.cfg.Server != net.JoinHostPort(syntheticHost, srvPort) {
		t.Fatalf("expected original Server hostname to remain preserved, got %q", cli.cfg.Server)
	}
}

func TestClientTCPResolveIPNeverFallsBackToSystemDNS(t *testing.T) {
	user := testUser(t)
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		t.Fatal(err)
	}
	srv := startServer(t, []handshake.User{user}, secret, nil)
	_, srvPort, err := net.SplitHostPort(srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	sentinel := errors.New("blocked system dns")
	var calls atomic.Int32

	// Use "localhost" which WOULD resolve via system DNS if fallback occurred.
	cfg := newClientCfg(net.JoinHostPort("localhost", srvPort), user, secret)
	cfg.ConnectTimeout = 2 * time.Second
	cfg.ResolveIP = func(ctx context.Context, host string) (net.IP, error) {
		calls.Add(1)
		return nil, sentinel
	}

	cli := NewClient(cfg)
	t.Cleanup(cli.Close)

	_, err = cli.Dial(mux.Addr{ATYP: 1, Host: "127.0.0.1", Port: 9})
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected ResolveIP error %v (no system DNS fallback), got: %v", sentinel, err)
	}
	if calls.Load() == 0 {
		t.Fatal("expected ResolveIP to be invoked")
	}
}

func TestClientTCPResolveIPWithEntriesPortRangeAndDialContext(t *testing.T) {
	user := testUser(t)
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		t.Fatal(err)
	}
	srv := startServer(t, []handshake.User{user}, secret, nil)
	echo := startEcho(t)
	_, srvPortStr, _ := net.SplitHostPort(srv.Addr().String())
	echoHost, echoPortStr, _ := net.SplitHostPort(echo)
	echoPort, _ := strconv.Atoi(echoPortStr)

	t.Run("entries", func(t *testing.T) {
		var dialTargets []string
		var mu sync.Mutex
		cfg := newClientCfg("unused.protom.invalid:443", user, secret)
		cfg.Entries = []string{net.JoinHostPort("relay.protom.invalid", srvPortStr)}
		cfg.ResolveIP = func(ctx context.Context, host string) (net.IP, error) {
			if host != "relay.protom.invalid" {
				return nil, errors.New("unexpected entry host: " + host)
			}
			return net.ParseIP("127.0.0.1"), nil
		}
		cfg.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			mu.Lock()
			dialTargets = append(dialTargets, addr)
			mu.Unlock()
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}

		cli := NewClient(cfg)
		t.Cleanup(cli.Close)

		st, err := cli.Dial(mux.Addr{ATYP: 1, Host: echoHost, Port: uint16(echoPort)})
		if err != nil {
			t.Fatalf("Dial via entry failed: %v", err)
		}
		if err := st.WaitReady(); err != nil {
			t.Fatalf("WaitReady: %v", err)
		}
		st.Close()

		mu.Lock()
		defer mu.Unlock()
		wantAddr := net.JoinHostPort("127.0.0.1", srvPortStr)
		if len(dialTargets) == 0 || dialTargets[0] != wantAddr {
			t.Fatalf("expected DialContext to receive pre-resolved %q, got %v", wantAddr, dialTargets)
		}
	})

	t.Run("portRange", func(t *testing.T) {
		var resolved atomic.Int32
		var dialedMu sync.Mutex
		var dialedTarget string
		cfg := newClientCfg("range.protom.invalid:1", user, secret)
		cfg.PortLow = 40000
		cfg.PortHigh = 40010
		cfg.ResolveIP = func(ctx context.Context, host string) (net.IP, error) {
			if host != "range.protom.invalid" {
				return nil, errors.New("unexpected host: " + host)
			}
			resolved.Add(1)
			return net.ParseIP("127.0.0.1"), nil
		}
		cfg.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialedMu.Lock()
			dialedTarget = addr
			dialedMu.Unlock()
			var d net.Dialer
			return d.DialContext(ctx, network, srv.Addr().String())
		}

		cli := NewClient(cfg)
		t.Cleanup(cli.Close)

		st, err := cli.Dial(mux.Addr{ATYP: 1, Host: echoHost, Port: uint16(echoPort)})
		if err != nil {
			t.Fatalf("Dial via port range failed: %v", err)
		}
		if err := st.WaitReady(); err != nil {
			t.Fatalf("WaitReady: %v", err)
		}
		st.Close()

		if resolved.Load() == 0 {
			t.Fatal("expected ResolveIP to be called for port-range server")
		}
		dialedMu.Lock()
		gotTarget := dialedTarget
		dialedMu.Unlock()
		h, pStr, err := net.SplitHostPort(gotTarget)
		if err != nil {
			t.Fatalf("invalid dialed target %q: %v", gotTarget, err)
		}
		p, err := strconv.Atoi(pStr)
		if err != nil || h != "127.0.0.1" || p < cfg.PortLow || p > cfg.PortHigh {
			t.Fatalf("expected resolved 127.0.0.1 with port in [%d,%d], got %q", cfg.PortLow, cfg.PortHigh, gotTarget)
		}
	})

	t.Run("ipLiteralSkipsResolveIP", func(t *testing.T) {
		var calls atomic.Int32
		cfg := newClientCfg(srv.Addr().String(), user, secret)
		cfg.ResolveIP = func(ctx context.Context, host string) (net.IP, error) {
			calls.Add(1)
			return nil, errors.New("should not resolve IP literal")
		}

		cli := NewClient(cfg)
		t.Cleanup(cli.Close)

		st, err := cli.Dial(mux.Addr{ATYP: 1, Host: echoHost, Port: uint16(echoPort)})
		if err != nil {
			t.Fatalf("Dial IP literal failed: %v", err)
		}
		if err := st.WaitReady(); err != nil {
			t.Fatalf("WaitReady: %v", err)
		}
		st.Close()

		if calls.Load() != 0 {
			t.Fatalf("expected ResolveIP not to be called for IP literal, called %d times", calls.Load())
		}
	})

	t.Run("resolveIPsFailoverToSecondAddressPreservingHostname", func(t *testing.T) {
		// Find an unused local port by binding and closing, then reuse srv's port on a closed address via DialContext.
		_, srvPort, err := net.SplitHostPort(srv.Addr().String())
		if err != nil {
			t.Fatalf("SplitHostPort: %v", err)
		}
		syntheticHost := "multi-ip.protom.invalid"
		cfg := newClientCfg(net.JoinHostPort(syntheticHost, srvPort), user, secret)
		cfg.ResolveIPs = func(ctx context.Context, host string) ([]net.IP, error) {
			if host != syntheticHost {
				t.Errorf("ResolveIPs host = %q, want %q", host, syntheticHost)
			}
			// First IP (IPv4) fails; second IP (IPv6 or IPv4) succeeds.
			return []net.IP{net.ParseIP("198.51.100.1"), net.ParseIP("127.0.0.1")}, nil
		}
		var triedMu sync.Mutex
		var tried []string
		cfg.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			triedMu.Lock()
			tried = append(tried, addr)
			triedMu.Unlock()
			if strings.HasPrefix(addr, "198.51.100.1:") {
				return nil, errors.New("connect: connection refused")
			}
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}

		cli := NewClient(cfg)
		t.Cleanup(cli.Close)

		st, err := cli.Dial(mux.Addr{ATYP: 1, Host: echoHost, Port: uint16(echoPort)})
		if err != nil {
			t.Fatalf("Dial with multi-IP failover failed: %v", err)
		}
		if err := st.WaitReady(); err != nil {
			t.Fatalf("WaitReady: %v", err)
		}
		st.Close()

		triedMu.Lock()
		gotTried := append([]string(nil), tried...)
		triedMu.Unlock()
		if len(gotTried) < 2 || !strings.HasPrefix(gotTried[0], "198.51.100.1:") || !strings.HasPrefix(gotTried[1], "127.0.0.1:") {
			t.Fatalf("expected failover from first IP to second IP, tried=%v", gotTried)
		}
		if cli.cfg.Server != net.JoinHostPort(syntheticHost, srvPort) {
			t.Fatalf("original Server hostname mutated: got %q", cli.cfg.Server)
		}
	})

	t.Run("resolveIPsFailoverIPv4ToIPv6", func(t *testing.T) {
		_, srvPort, err := net.SplitHostPort(srv.Addr().String())
		if err != nil {
			t.Fatalf("SplitHostPort: %v", err)
		}
		syntheticHost := "dualstack.protom.invalid"
		cfg := newClientCfg(net.JoinHostPort(syntheticHost, srvPort), user, secret)
		cfg.ResolveIPs = func(ctx context.Context, host string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("198.51.100.1"), net.ParseIP("2001:db8::2")}, nil
		}
		var triedMu sync.Mutex
		var tried []string
		cfg.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			triedMu.Lock()
			tried = append(tried, addr)
			triedMu.Unlock()
			if strings.HasPrefix(addr, "198.51.100.1:") {
				return nil, errors.New("connect: connection refused")
			}
			// Verify bracketed IPv6 target and route to local test server.
			if addr != net.JoinHostPort("2001:db8::2", srvPort) {
				return nil, errors.New("unexpected target: " + addr)
			}
			var d net.Dialer
			return d.DialContext(ctx, network, srv.Addr().String())
		}

		cli := NewClient(cfg)
		t.Cleanup(cli.Close)

		st, err := cli.Dial(mux.Addr{ATYP: 1, Host: echoHost, Port: uint16(echoPort)})
		if err != nil {
			t.Fatalf("Dial with IPv4->IPv6 failover failed: %v", err)
		}
		if err := st.WaitReady(); err != nil {
			t.Fatalf("WaitReady: %v", err)
		}
		st.Close()

		triedMu.Lock()
		gotTried := append([]string(nil), tried...)
		triedMu.Unlock()
		if len(gotTried) < 2 || gotTried[0] != net.JoinHostPort("198.51.100.1", srvPort) || gotTried[1] != net.JoinHostPort("2001:db8::2", srvPort) {
			t.Fatalf("expected IPv4->IPv6 failover sequence, tried=%v", gotTried)
		}
	})
}
