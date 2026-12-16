// protom-client runs the local SOCKS5 (and optional HTTP) entry and a protoM
// client, with one or several servers.
//
// Usage:
//
//	protom-client -config client.json
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"protom/internal/balance"
	"protom/internal/config"
	"protom/internal/diag"
	"protom/internal/handshake"
	"protom/internal/httpproxy"
	"protom/internal/mux"
	"protom/internal/socks5"
	"protom/internal/transport"
)

func isLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().IsLoopback()
	}
	return false
}

func warnOpenLocalProxies(cfg *config.Client) {
	if cfg.SOCKS5Auth != nil {
		return
	}
	if !isLoopbackListen(cfg.SOCKS5) {
		log.Printf("WARNING: socks5 listens on non-loopback address %s without socks5_auth", cfg.SOCKS5)
	}
	if cfg.HTTP != "" && !isLoopbackListen(cfg.HTTP) {
		log.Printf("WARNING: http listens on non-loopback address %s without socks5_auth", cfg.HTTP)
	}
}

func main() {
	cfgPath := flag.String("config", "client.json", "configuration file")
	version := flag.Bool("version", false, "print the version, then exit")
	check := flag.Bool("check", false, "measure the path to each server, print a report, then exit")
	testConfig := flag.Bool("test-config", false, "validate the configuration file, then exit")
	flag.Parse()
	if flag.NArg() != 0 {
		log.Fatalf("unexpected arguments: %s (use -config FILE)", strings.Join(flag.Args(), " "))
	}
	if *version {
		fmt.Println("protoM", transport.Version)
		return
	}
	if *testConfig && *check {
		log.Fatal("-test-config and -check cannot be used together")
	}

	cfg, err := config.LoadClient(*cfgPath)
	if err != nil {
		log.Fatalf("loading config: %v", err)
	}
	servers, err := cfg.Servers()
	if err != nil {
		log.Fatalf("loading config: %v", err)
	}
	if *testConfig {
		warnOpenLocalProxies(cfg)
		if cfg.HTTP != "" {
			fmt.Printf("config OK: socks5=%s http=%s servers=%d\n", cfg.SOCKS5, cfg.HTTP, len(servers))
		} else {
			fmt.Printf("config OK: socks5=%s servers=%d\n", cfg.SOCKS5, len(servers))
		}
		return
	}

	clientCfg := func(s config.Link) transport.ClientConfig {
		return transport.ClientConfig{
			Server:         s.Server,
			PortLow:        s.PortLow,
			PortHigh:       s.PortHigh,
			Entries:        s.Via,
			User:           handshake.User{ID: s.UserID, PSK: s.PSK},
			DialectSecret:  s.DialectSecret,
			Epoch:          s.Epoch,
			EpochDays:      s.EpochDays,
			NoShield:       s.NoShield,
			RotBytes:       cfg.Rotation.Bytes,
			RotSec:         cfg.Rotation.Sec,
			RotStreams:     cfg.Rotation.Streams,
			GoAwayGraceSec: cfg.Rotation.GraceSec,
			HoldMs:         cfg.Rotation.HoldMs,
			IdleReapSec:    cfg.IdleReapSec,
			IdleJunkSec:    cfg.IdleJunkSec,
			DisableUDP:     cfg.DisableUDP,
			Notice:         func(msg string) { log.Print(msg) },
		}
	}

	if *check {
		failed := false
		for i, s := range servers {
			name := s.Name
			if name == "" {
				name = fmt.Sprintf("server %d (%s)", i+1, s.Server)
			}
			if !diag.Run(diag.Target{Name: name, Cfg: clientCfg(s)}, diag.Options{}, os.Stdout).Connected {
				failed = true
			}
		}
		if failed {
			os.Exit(1)
		}
		return
	}

	pins, err := cfg.PinIndexes(servers)
	if err != nil {
		log.Fatalf("loading config: %v", err)
	}
	clients := make([]*transport.Client, 0, len(servers))
	backends := make([]balance.Backend, 0, len(servers))
	for _, s := range servers {
		tc := transport.NewClient(clientCfg(s))
		clients = append(clients, tc)
		backends = append(backends, balance.FromClient(tc))
	}
	bal, err := balance.New(backends, balance.Options{
		Mode:       balance.Mode(cfg.Balance.Mode),
		Active:     cfg.Balance.Active,
		NoFailover: !cfg.Balance.FailoverOn(),
		Pins:       pins,
	})
	if err != nil {
		log.Fatalf("balance: %v", err)
	}
	defer bal.Close()

	dial := func(a mux.Addr, first []byte) (*mux.Stream, error) {
		st, err := bal.Open(a, first)
		if err != nil {
			// The server is silent about every failure, so this log
			// is the only place a user can learn what went wrong. It
			// does not name the target.
			log.Printf("tunnel: %v", err)
		}
		return st, err
	}

	var authUser, authPass string
	if cfg.SOCKS5Auth != nil {
		authUser, authPass = cfg.SOCKS5Auth.Username, cfg.SOCKS5Auth.Password
	}
	warnOpenLocalProxies(cfg)

	socksCfg := socks5.Config{
		Listen:        cfg.SOCKS5,
		FirstDataWait: 50 * time.Millisecond,
		Username:      authUser,
		Password:      authPass,
		Dial:          dial,
		UDP: func(recv func(mux.Addr, []byte)) (socks5.Association, error) {
			a, err := bal.DialUDP(recv)
			if err != nil {
				log.Printf("tunnel: %v", err)
				return nil, err
			}
			return a, nil
		},
	}
	if cfg.QUICBlocked() {
		socksCfg.DropUDP = func(dst mux.Addr) bool { return dst.Port == 443 }
	}
	entry := socks5.New(socksCfg)
	if err := entry.Listen(); err != nil {
		log.Fatalf("socks5 listen: %v", err)
	}

	var httpEntry *httpproxy.Server
	if cfg.HTTP != "" {
		httpEntry = httpproxy.New(httpproxy.Config{
			Listen:   cfg.HTTP,
			Username: authUser,
			Password: authPass,
			Dial:     dial,
		})
		if err := httpEntry.Listen(); err != nil {
			entry.Close()
			log.Fatalf("http listen: %v", err)
		}
		log.Printf("protoM %s client: SOCKS5 on %s, HTTP on %s, %d server(s)",
			transport.Version, entry.Addr(), httpEntry.Addr(), len(servers))
	} else {
		log.Printf("protoM %s client: SOCKS5 on %s, %d server(s)", transport.Version, entry.Addr(), len(servers))
	}

	stopStatus := watchStatusSignal(func() {
		bs := bal.Status()
		for i, tc := range clients {
			cs := tc.Status()
			name := servers[i].Name
			if name == "" {
				name = servers[i].Server
			}
			log.Printf("status [%s]: pool=%d streams=%d cutoff=%d failures=%d cooling=%t",
				name, cs.PoolConns, cs.ActiveStreams, cs.CutoffLimit, bs[i].Failures, bs[i].Cooling)
		}
	})
	defer stopStatus()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sig
		log.Print("shutting down")
		entry.Close()
		if httpEntry != nil {
			httpEntry.Close()
		}
	}()

	errCh := make(chan error, 2)
	if httpEntry != nil {
		go func() { errCh <- httpEntry.Serve() }()
	}
	go func() { errCh <- entry.Serve() }()

	if err := <-errCh; err != nil {
		entry.Close()
		if httpEntry != nil {
			httpEntry.Close()
		}
		log.Fatalf("serve: %v", err)
	}
	if httpEntry != nil {
		if err := <-errCh; err != nil {
			log.Fatalf("http serve: %v", err)
		}
	}
}
