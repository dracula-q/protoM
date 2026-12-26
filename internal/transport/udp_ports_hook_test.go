package transport

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/dracula-q/protoM/internal/handshake"
	"github.com/dracula-q/protoM/internal/mux"
)

func TestDialUDPInvokesOnServerUDPPortsBeforeListenUDP(t *testing.T) {
	var secret [32]byte
	secret[0] = 0x51
	user := handshake.User{ID: [8]byte{9, 8, 7, 6, 5, 4, 3, 2}}
	user.PSK[0] = 0x77

	srv, err := NewServer(ServerConfig{
		Listen: "127.0.0.1:0",
		Accounts: []UserAccount{{
			Name:    "bob",
			Keys:    user,
			Enabled: true,
		}},
		DialectSecret: secret,
		Epoch:         "udp-hook-order",
		AllowPrivate:  true,
		UDPListen:     "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatalf("srv.Listen: %v", err)
	}
	defer srv.Close()
	go func() { _ = srv.Serve() }()

	var mu sync.Mutex
	var events []string
	var gotHost string
	var gotLo, gotHi uint16

	cli := NewClient(ClientConfig{
		Server:         srv.Addr().String(),
		User:           user,
		DialectSecret:  secret,
		Epoch:          "udp-hook-order",
		ConnectTimeout: 3 * time.Second,
		OnServerUDPPorts: func(host string, lo, hi uint16) {
			mu.Lock()
			events = append(events, "on_udp_ports")
			gotHost, gotLo, gotHi = host, lo, hi
			mu.Unlock()
		},
		ListenUDP: func(ctx context.Context, network, addr string) (*net.UDPConn, error) {
			mu.Lock()
			events = append(events, "listen_udp")
			mu.Unlock()
			var lc net.ListenConfig
			pc, err := lc.ListenPacket(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return pc.(*net.UDPConn), nil
		},
	})
	defer cli.Close()

	dg, err := cli.DialUDP(func(mux.Addr, []byte) {}, false)
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer dg.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(events) < 2 || events[0] != "on_udp_ports" || events[1] != "listen_udp" {
		t.Fatalf("expected OnServerUDPPorts strictly before ListenUDP, got events=%v", events)
	}
	if gotHost != "127.0.0.1" || gotLo == 0 || gotHi < gotLo {
		t.Fatalf("unexpected OnServerUDPPorts args: host=%q lo=%d hi=%d", gotHost, gotLo, gotHi)
	}
}
