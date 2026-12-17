package platform

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// netInterfaceInfo is an OS-independent snapshot of a network interface used by
// PreflightTun so collision detection is 100% unit-testable without root.
type netInterfaceInfo struct {
	Name     string
	Up       bool
	Running  bool
	Loopback bool
	Prefixes []netip.Prefix
}

type tunPreflightProbe struct {
	goos          string
	sysfsExists   func(name string) bool
	listInterface func() ([]netInterfaceInfo, error)
}

func defaultPreflightProbe() tunPreflightProbe {
	return tunPreflightProbe{
		goos: runtime.GOOS,
		sysfsExists: func(name string) bool {
			if runtime.GOOS != "linux" {
				return false
			}
			_, err := os.Stat(filepath.Join("/sys/class/net", name))
			return err == nil
		},
		listInterface: listOSInterfaces,
	}
}

func listOSInterfaces() ([]netInterfaceInfo, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]netInterfaceInfo, 0, len(ifaces))
	for _, iface := range ifaces {
		info := netInterfaceInfo{
			Name:     iface.Name,
			Up:       iface.Flags&net.FlagUp != 0,
			Running:  iface.Flags&net.FlagRunning != 0,
			Loopback: iface.Flags&net.FlagLoopback != 0,
		}
		addrs, err := iface.Addrs()
		if err == nil {
			for _, a := range addrs {
				ipNet, ok := a.(*net.IPNet)
				if !ok {
					continue
				}
				addr, ok := netip.AddrFromSlice(ipNet.IP)
				if !ok {
					continue
				}
				addr = addr.Unmap()
				ones, _ := ipNet.Mask.Size()
				if p := netip.PrefixFrom(addr, ones); p.IsValid() {
					info.Prefixes = append(info.Prefixes, p)
				}
			}
		}
		out = append(out, info)
	}
	return out, nil
}

// PreflightTun checks for interface name and subnet collisions BEFORE creating
// a TUN device or modifying host routing tables. Inspired by Throne's HostTun.cpp.
func PreflightTun(cfg TunConfig) error {
	return preflightTunWith(cfg, defaultPreflightProbe())
}

func preflightTunWith(cfg TunConfig, probe tunPreflightProbe) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	wantV4, err := netip.ParsePrefix(strings.TrimSpace(cfg.IPv4CIDR))
	if err != nil {
		return err
	}
	var wantV6 netip.Prefix
	if strings.TrimSpace(cfg.IPv6CIDR) != "" {
		wantV6, err = netip.ParsePrefix(strings.TrimSpace(cfg.IPv6CIDR))
		if err != nil {
			return err
		}
	}

	// 1. On Linux, a non-persistent TUN disappears when its fd closes, so an
	// existing /sys/class/net/<name> entry proves a live owner already holds it.
	if probe.goos == "linux" && probe.sysfsExists != nil && probe.sysfsExists(cfg.Name) {
		return fmt.Errorf("%w: network interface %q already exists (another protoM instance or VPN is running)", ErrTunConflict, cfg.Name)
	}

	ifaces, err := probe.listInterface()
	if err != nil {
		return fmt.Errorf("platform: enumerate network interfaces for TUN preflight: %w", err)
	}

	for _, iface := range ifaces {
		// 2. Interface name check.
		// On Windows, a crashed Wintun adapter may linger in a down state; only
		// live Up+Running adapters indicate a running owner (matching Throne).
		if probe.goos == "windows" {
			if iface.Up && iface.Running && strings.HasPrefix(strings.ToLower(iface.Name), strings.ToLower(cfg.Name)) {
				return fmt.Errorf("%w: active network interface %q already exists (another protoM instance or VPN is running)", ErrTunConflict, iface.Name)
			}
		} else if strings.EqualFold(iface.Name, cfg.Name) {
			return fmt.Errorf("%w: network interface %q already exists (another protoM instance or VPN is running)", ErrTunConflict, iface.Name)
		}

		// 3. Active non-loopback subnet overlap check (Docker, bridges, LAN, VPN).
		if !iface.Up || iface.Loopback {
			continue
		}
		for _, existing := range iface.Prefixes {
			if !existing.IsValid() {
				continue
			}
			if existing.Addr().Is4() && wantV4.Overlaps(existing) {
				return fmt.Errorf(
					"%w: TUN IPv4 range %s collides with active interface %q (%s); choose an unused tun IPv4 CIDR",
					ErrTunConflict, wantV4.String(), iface.Name, existing.String(),
				)
			}
			if wantV6.IsValid() && existing.Addr().Is6() && wantV6.Overlaps(existing) {
				return fmt.Errorf(
					"%w: TUN IPv6 range %s collides with active interface %q (%s); choose an unused tun IPv6 CIDR",
					ErrTunConflict, wantV6.String(), iface.Name, existing.String(),
				)
			}
		}
	}
	return nil
}
