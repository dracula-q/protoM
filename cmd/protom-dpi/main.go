// protom-dpi is protoM's detection test bench. It captures traffic from real
// protoM servers under many dialects and from other protocols on loopback,
// then measures how well a classifier spots dialects it has never seen.
//
// Usage:
//
//	protom-dpi -dialects 40 -conns 12
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	"protom/internal/minidpi"
)

func main() {
	cfg := minidpi.Config{}
	flag.IntVar(&cfg.Dialects, "dialects", 40, "protoM servers, each with its own dialect")
	flag.IntVar(&cfg.Conns, "conns", 12, "client sessions per protoM server")
	flag.IntVar(&cfg.SimServers, "sim-servers", 10, "simulated servers per noise class")
	flag.IntVar(&cfg.SimConns, "sim-conns", 12, "sessions per simulated server")
	flag.IntVar(&cfg.RealConns, "real-conns", 60, "sessions of TLS 1.3 and of cleartext")
	flag.IntVar(&cfg.Parallel, "parallel", 8, "capture concurrency")
	flag.Uint64Var(&cfg.Seed, "seed", 1, "seed for dialects and workloads")
	flag.BoolVar(&cfg.NoShield, "no-shield", false, "measure protoM with opening_shield off")
	flag.Parse()

	start := time.Now()
	samples, err := minidpi.Collect(cfg)
	if err != nil {
		log.Fatal(err)
	}
	captured := time.Since(start)
	rep := minidpi.Evaluate(samples, cfg.Seed)
	rep.Print(os.Stdout)
	fmt.Printf("\nCaptured in %v, evaluated in %v, seed %d\n",
		captured.Round(time.Second), (time.Since(start) - captured).Round(time.Second), cfg.Seed)
}
