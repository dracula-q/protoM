// protom-relay is an entry node: it forwards TCP (and optionally UDP) to one
// protoM exit server. It holds no keys and sees only ciphertext.
//
// Usage:
//
//	protom-relay -listen 0.0.0.0:443 -to 203.0.113.10:443
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"protom/internal/relay"
	"protom/internal/transport"
)

func main() {
	listen := flag.String("listen", "0.0.0.0:443", "address to accept TCP connections on")
	to := flag.String("to", "", "exit server TCP address, host:port")
	udpListen := flag.String("udp-listen", "", "optional address to accept UDP packets on")
	udpTo := flag.String("udp-to", "", "exit server UDP address, host:port (with -udp-listen)")
	maxConns := flag.Int("max-conns", 1024, "concurrent TCP connections")
	maxConnsPerIP := flag.Int("max-conns-per-ip", 0, "optional per-source-IP concurrent TCP connection limit (0 disables)")
	idleTimeout := flag.Duration("idle-timeout", 30*time.Minute, "close silent TCP connections after this duration (keep it above 15m: the exit's own silent wait for probes)")
	version := flag.Bool("version", false, "print the version, then exit")
	flag.Parse()

	if flag.NArg() != 0 {
		log.Fatalf("unexpected arguments: %s", strings.Join(flag.Args(), " "))
	}
	if *version {
		fmt.Println("protoM", transport.Version)
		return
	}
	if *maxConns < 1 {
		log.Fatal("-max-conns must be at least 1")
	}
	if *maxConnsPerIP < 0 {
		log.Fatal("-max-conns-per-ip must not be negative")
	}
	if *idleTimeout < 0 {
		log.Fatal("-idle-timeout must not be negative")
	}

	r, err := relay.New(relay.Config{
		Listen:        *listen,
		To:            *to,
		MaxConns:      *maxConns,
		MaxConnsPerIP: *maxConnsPerIP,
		IdleTimeout:   *idleTimeout,
		UDPListen:     *udpListen,
		UDPTo:         *udpTo,
	})
	if err != nil {
		log.Fatalf("relay: %v", err)
	}
	if r.UDPAddr() != nil {
		log.Printf("protoM %s relay: TCP %s -> %s, UDP %s -> %s", transport.Version, r.Addr(), *to, r.UDPAddr(), *udpTo)
	} else {
		log.Printf("protoM %s relay: %s -> %s", transport.Version, r.Addr(), *to)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sig
		r.Close()
	}()
	if err := r.Serve(); err != nil {
		log.Fatalf("relay: %v", err)
	}
}
