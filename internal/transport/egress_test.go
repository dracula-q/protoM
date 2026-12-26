package transport

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/dracula-q/protoM/internal/egress"
	"github.com/dracula-q/protoM/internal/exitpolicy"
	"github.com/dracula-q/protoM/internal/handshake"
	"github.com/dracula-q/protoM/internal/mux"
)

func TestEgressMixedDestinations(t *testing.T) {
	proxy := startMockSOCKS5Proxy(t, "user", "password", nil)
	tcp := startLocalTCPEcho(t)
	udp := startLocalUDPEcho(t)
	user := handshake.User{ID: [8]byte{1}, PSK: [32]byte{7}}
	cfg := ServerConfig{
		Listen: "127.0.0.1:0", UDPListen: "127.0.0.1:0",
		Users: []handshake.User{user}, Epoch: "routing", AllowPrivate: true,
		Egress: &egress.Config{
			Proxies: []egress.Proxy{{
				Name: "warp", Protocol: "SOCKS5_PROXY_PROTOCOL", Host: "127.0.0.1", Port: proxy.ln.Addr().(*net.TCPAddr).Port,
				SOCKS5Authentication: &egress.Authentication{User: "user", Password: "password"},
			}},
			Rules: []egress.Rule{
				{DomainNames: []string{"blocked.test"}, Action: "REJECT"},
				{DomainNames: []string{"localhost"}, Action: "PROXY", ProxyNames: []string{"warp"}},
				{IPRanges: []string{"*"}, Action: "DIRECT"},
			},
		},
	}
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() { _ = srv.Serve() }()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := srv.exitDialContext(ctx, mux.Addr{ATYP: 3, Host: "sub.blocked.test", Port: 443}); !errors.Is(err, exitpolicy.ErrBlocked) {
		t.Fatalf("REJECT returned %v", err)
	}
	for _, dst := range []mux.Addr{
		{ATYP: 1, Host: "127.0.0.1", Port: uint16(tcp.Port)},
		{ATYP: 3, Host: "localhost", Port: uint16(tcp.Port)},
	} {
		c, err := srv.exitDialContext(ctx, dst)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		if (proxy.tcpHits.Load() == 1) != (dst.ATYP == 3) {
			t.Fatalf("wrong TCP path for %v", dst)
		}
	}
	for _, tunnel := range []bool{false, true} {
		name := "udp"
		if tunnel {
			name = "udp_over_tcp"
		}
		t.Run(name, func(t *testing.T) {
			client := NewClient(ClientConfig{
				Server: srv.Addr().String(), User: user, Epoch: cfg.Epoch, DisableUDP: tunnel, ConnectTimeout: 3 * time.Second,
			})
			defer client.Close()
			replies := make(chan string, 8)
			dg, err := client.DialUDP(func(_ mux.Addr, p []byte) { replies <- string(p) }, false)
			if err != nil {
				t.Fatal(err)
			}
			defer dg.Close()
			wantHits := proxy.udpHits.Load()
			for _, host := range []string{"127.0.0.1", "localhost", "127.0.0.1", "localhost"} {
				dst := mux.Addr{ATYP: 1, Host: host, Port: uint16(udp.Port)}
				if host == "localhost" {
					dst.ATYP = 3
					wantHits++
				}
				if err := dg.Send(dst, []byte(host)); err != nil {
					t.Fatal(err)
				}
				select {
				case got := <-replies:
					if got != host || proxy.udpHits.Load() != wantHits {
						t.Fatalf("%v: reply %q, proxy hits %d, want %d", dst, got, proxy.udpHits.Load(), wantHits)
					}
				case <-time.After(3 * time.Second):
					t.Fatalf("no reply from %v", dst)
				}
			}
			if dg.UsesTunnel() != tunnel {
				t.Fatal("unexpected UDP transport")
			}
		})
	}
	cfg.AllowPrivate = false
	protected, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer protected.Close()
	if _, err := protected.exitDialContext(ctx, mux.Addr{ATYP: 3, Host: "localhost", Port: uint16(tcp.Port)}); !errors.Is(err, exitpolicy.ErrBlocked) || proxy.tcpHits.Load() != 1 {
		t.Fatalf("private target reached proxy or returned wrong error: %v", err)
	}
}

func TestEgressProxyFailureDoesNotDialDirect(t *testing.T) {
	proxy := startMockSOCKS5Proxy(t, "user", "password", nil)
	tcp := startLocalTCPEcho(t)
	srv, err := NewServer(ServerConfig{Users: []handshake.User{{ID: [8]byte{1}}}, Epoch: "routing", AllowPrivate: true,
		OutboundSOCKS5: "socks5://user:wrong@" + proxy.Addr(),
		Egress:         &egress.Config{Rules: []egress.Rule{{IPRanges: []string{"127.0.0.0/8"}, Action: "PROXY"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if c, err := srv.exitDialContext(ctx, mux.Addr{ATYP: 1, Host: "127.0.0.1", Port: uint16(tcp.Port)}); err == nil {
		c.Close()
		t.Fatal("proxy failure silently fell back to direct")
	}
}
