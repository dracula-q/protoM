// protom-relay is an entry node: it forwards TCP to one protoM exit server. It
// holds no keys and sees only ciphertext.
//
// Usage:
//
//	protom-relay -listen 0.0.0.0:443 -to 203.0.113.10:443
package main

import (
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"protom/internal/relay"
)

func main() {
	listen := flag.String("listen", "0.0.0.0:443", "address to accept connections on")
	to := flag.String("to", "", "exit server, host:port")
	maxConns := flag.Int("max-conns", 1024, "concurrent connections")
	flag.Parse()

	r, err := relay.New(relay.Config{Listen: *listen, To: *to, MaxConns: *maxConns})
	if err != nil {
		log.Fatalf("relay: %v", err)
	}
	log.Printf("protoM relay: %s -> %s", r.Addr(), *to)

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
