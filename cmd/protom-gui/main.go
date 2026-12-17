// Command protom-gui launches the native GPU-accelerated Gio desktop client for
// protoM on Linux (amd64) and Windows (amd64).
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"gioui.org/app"

	"protom/internal/gui"
	"protom/internal/platform"
	"protom/internal/profiles"
	"protom/internal/transport"
	"protom/internal/tunnel"
)

func normalizeWintunPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return p
	}
	if strings.EqualFold(filepath.Base(abs), "wintun.dll") {
		return filepath.Dir(abs)
	}
	if fi, err := os.Stat(abs); err == nil && !fi.IsDir() {
		return filepath.Dir(abs)
	}
	return abs
}

func main() {
	stateDir := flag.String("state-dir", "", "state directory for encrypted profiles and proxy recovery journal")
	memoryOnly := flag.Bool("memory-only", false, "run with volatile in-memory profile storage only")
	wintunDLL := flag.String("wintun-dll", "", "trusted absolute directory or path to wintun.dll (Windows)")
	tunName := flag.String("tun-name", platform.DefaultTunName, "TUN interface name")
	tunCIDR := flag.String("tun-cidr", platform.DefaultTunIPv4CIDR, "TUN IPv4 CIDR")
	tunDNS := flag.String("tun-dns", platform.DefaultTunDNSIP, "virtual DNS IP inside TUN")
	ipv6Str := flag.String("ipv6", string(tunnel.IPv6Block), "TUN IPv6 policy: block | tunnel")
	showVersion := flag.Bool("version", false, "print protoM version and exit")
	flag.Parse()

	for _, a := range flag.Args() {
		lower := strings.ToLower(strings.TrimSpace(a))
		if strings.Contains(lower, "protom://") || strings.HasPrefix(lower, "{") {
			fmt.Fprintln(os.Stderr, "error: refusing raw link or profile content in command-line arguments")
			os.Exit(2)
		}
	}
	if flag.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "error: unexpected positional arguments")
		os.Exit(2)
	}

	if *showVersion {
		fmt.Println("protoM", transport.Version)
		return
	}

	ipv6Policy := tunnel.IPv6Policy(strings.TrimSpace(*ipv6Str))
	if ipv6Policy != tunnel.IPv6Block && ipv6Policy != tunnel.IPv6Tunnel {
		fmt.Fprintf(os.Stderr, "error: invalid -ipv6 %q (must be block or tunnel)\n", *ipv6Str)
		os.Exit(2)
	}

	backend, err := gui.NewLiveBackend(gui.LiveBackendOptions{
		StateDir:     *stateDir,
		MemoryOnly:   *memoryOnly,
		WintunDLLDir: normalizeWintunPath(*wintunDLL),
		TunName:      *tunName,
		TunCIDR:      *tunCIDR,
		TunDNS:       *tunDNS,
		IPv6Policy:   ipv6Policy,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: initialize backend: %s\n", profiles.RedactError(err))
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		defer stop()
		if err := runWindow(ctx, backend); err != nil {
			fmt.Fprintf(os.Stderr, "error: %s\n", profiles.RedactError(err))
			os.Exit(1)
		}
		os.Exit(0)
	}()

	app.Main()
}
