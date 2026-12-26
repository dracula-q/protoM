// protom-relay is an entry node: it forwards TCP (and optionally UDP) to one
// protoM exit server. It holds no keys and sees only ciphertext.
//
// Usage:
//
//	protom-relay -listen 0.0.0.0:443 -to 203.0.113.10:443
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/dracula-q/protoM/internal/metrics"
	"github.com/dracula-q/protoM/internal/relay"
	"github.com/dracula-q/protoM/internal/transport"
)

func main() {
	listen := flag.String("listen", "0.0.0.0:443", "address to accept TCP connections on")
	to := flag.String("to", "", "exit server TCP address, host:port")
	udpListen := flag.String("udp-listen", "", "optional address to accept UDP packets on")
	udpTo := flag.String("udp-to", "", "exit server UDP address, host:port (with -udp-listen)")
	maxConns := flag.Int("max-conns", 1024, "concurrent TCP connections")
	maxConnsPerIP := flag.Int("max-conns-per-ip", 0, "optional per-source-IP concurrent TCP connection limit (0 disables)")
	idleTimeout := flag.Duration("idle-timeout", 30*time.Minute, "close silent TCP connections after this duration (keep it above 15m: the exit's own silent wait for probes)")
	metricsListen := flag.String("metrics-listen", "", "optional address to expose Prometheus /metrics on (e.g. 127.0.0.1:9101; empty disables)")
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
	if *metricsListen != "" {
		if err := metrics.ValidateListenAddr(*metricsListen); err != nil {
			log.Fatalf("-metrics-listen: %v", err)
		}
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

	var metricsSrv *http.Server
	if *metricsListen != "" {
		reg := metrics.NewRegistry()
		reg.Register(metrics.RelayCollector(transport.Version, func() metrics.RelayMetrics {
			st := r.Stats()
			return metrics.RelayMetrics{
				UptimeSeconds:     st.UptimeSeconds,
				ActiveConns:       st.ActiveConns,
				ConnsOK:           st.ConnsOK,
				ConnsRejected:     st.ConnsRejected,
				ConnsError:        st.ConnsError,
				BytesClientToExit: st.BytesClientToExit,
				BytesExitToClient: st.BytesExitToClient,
				UDPPacketsTX:      st.UDPPacketsTX,
				UDPPacketsRX:      st.UDPPacketsRX,
			}
		}))
		srv, ln, err := metrics.StartHTTPServer(*metricsListen, reg)
		if err != nil {
			r.Close()
			log.Fatalf("metrics: %v", err)
		}
		metricsSrv = srv
		log.Printf("protoM %s relay metrics listening on http://%s/metrics", transport.Version, ln.Addr())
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
		if metricsSrv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = metricsSrv.Shutdown(ctx)
			cancel()
		}
		r.Close()
	}()
	if err := r.Serve(); err != nil {
		log.Fatalf("relay: %v", err)
	}
}
