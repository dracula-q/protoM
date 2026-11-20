// protom-client runs the local SOCKS5 entry and a protoM client, with one
// or several servers.
//
// Usage:
//
//	protom-client -config client.json
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"protom/internal/balance"
	"protom/internal/config"
	"protom/internal/diag"
	"protom/internal/handshake"
	"protom/internal/mux"
	"protom/internal/socks5"
	"protom/internal/transport"
)

func main() {
	cfgPath := flag.String("config", "client.json", "configuration file")
	version := flag.Bool("version", false, "print the version, then exit")
	check := flag.Bool("check", false, "measure the path to each server, print a report, then exit")
	flag.Parse()
	if *version {
		fmt.Println("protoM", transport.Version)
		return
	}

	cfg, err := config.LoadClient(*cfgPath)
	if err != nil {
		log.Fatalf("loading config: %v", err)
	}
	servers, err := cfg.Servers()
	if err != nil {
		log.Fatalf("loading config: %v", err)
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
	backends := make([]balance.Backend, 0, len(servers))
	for _, s := range servers {
		backends = append(backends, balance.FromClient(transport.NewClient(clientCfg(s))))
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

	socksCfg := socks5.Config{
		Listen:        cfg.SOCKS5,
		FirstDataWait: 50 * time.Millisecond,
		Dial: func(a mux.Addr, first []byte) (*mux.Stream, error) {
			st, err := bal.Open(a, first)
			if err != nil {
				// The server is silent about every failure, so this log
				// is the only place a user can learn what went wrong. It
				// does not name the target.
				log.Printf("tunnel: %v", err)
			}
			return st, err
		},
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
	log.Printf("protoM %s client: SOCKS5 on %s, %d server(s)", transport.Version, entry.Addr(), len(servers))

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sig
		log.Print("shutting down")
		entry.Close()
	}()

	if err := entry.Serve(); err != nil {
		log.Fatalf("socks5 serve: %v", err)
	}
}
