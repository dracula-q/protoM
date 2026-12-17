package platform

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// TUN sentinel errors.
var (
	// ErrTunConflict indicates a TUN interface name or subnet collision with an
	// existing active network interface (LAN, Docker/bridge, or another VPN).
	ErrTunConflict = errors.New("platform: TUN interface or subnet conflict")

	// ErrTunPermission indicates missing privileges or device access required to
	// create a TUN device or configure OS routes/DNS.
	ErrTunPermission = errors.New("platform: insufficient privileges for TUN")

	// ErrWintunMissing indicates wintun.dll was not found in the trusted directory.
	ErrWintunMissing = errors.New("platform: wintun.dll not found in trusted directory")

	// ErrWintunInvalid indicates wintun.dll failed path, architecture, or SHA-256 validation.
	ErrWintunInvalid = errors.New("platform: wintun.dll validation failed")
)

const (
	DefaultTunName     = "protom-tun"
	DefaultTunMTU      = 1400
	DefaultTunIPv4CIDR = "198.18.0.1/30"
	DefaultTunDNSIP    = "198.18.0.2"
)

// TunDevice is a raw L3 IP packet tunnel device.
type TunDevice interface {
	ReadPacket(buf []byte) (int, error)
	WritePacket(pkt []byte) (int, error)
	MTU() int
	Name() string
	Close() error
}

// TunConfig configures a host TUN device, its addressing, DNS, and bypass routes.
type TunConfig struct {
	Name         string       // interface name (default "protom-tun")
	MTU          int          // link MTU in bytes (default 1400)
	IPv4CIDR     string       // interface IPv4 CIDR (default "198.18.0.1/30")
	IPv6CIDR     string       // optional interface IPv6 CIDR
	DNSServers   []string     // DNS server IP literals assigned to the TUN interface
	BypassIPs    []netip.Addr // server and entry relay IPs that must bypass TUN
	RouteDefault bool         // route default traffic through TUN

	// Windows Wintun loading constraints: wintun.dll is ONLY loaded by full
	// absolute path from WintunDLLDir (never via PATH search).
	WintunDLLDir string
	WintunSHA256 string // optional expected lowercase/uppercase hex SHA-256 digest
}

// DefaultTunConfig returns safe defaults for protoM TUN mode.
func DefaultTunConfig() TunConfig {
	return TunConfig{
		Name:         DefaultTunName,
		MTU:          DefaultTunMTU,
		IPv4CIDR:     DefaultTunIPv4CIDR,
		DNSServers:   []string{DefaultTunDNSIP},
		RouteDefault: true,
	}
}

// Validate checks TunConfig fields without touching the OS.
func (c *TunConfig) Validate() error {
	if strings.TrimSpace(c.Name) == "" {
		c.Name = DefaultTunName
	}
	if len(c.Name) > 15 {
		return fmt.Errorf("platform: TUN interface name %q exceeds 15 characters", c.Name)
	}
	for _, r := range c.Name {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
			return fmt.Errorf("platform: TUN interface name %q contains invalid character %q", c.Name, r)
		}
	}
	if c.MTU == 0 {
		c.MTU = DefaultTunMTU
	}
	if c.MTU < 576 || c.MTU > 65535 {
		return fmt.Errorf("platform: TUN MTU %d must be between 576 and 65535", c.MTU)
	}
	if strings.TrimSpace(c.IPv4CIDR) == "" {
		c.IPv4CIDR = DefaultTunIPv4CIDR
	}
	p4, err := netip.ParsePrefix(strings.TrimSpace(c.IPv4CIDR))
	if err != nil || !p4.Addr().Is4() {
		return fmt.Errorf("platform: invalid IPv4 CIDR %q", c.IPv4CIDR)
	}
	if p4.Bits() < 8 || p4.Bits() > 30 {
		return fmt.Errorf("platform: IPv4 CIDR %q prefix length must be between /8 and /30", c.IPv4CIDR)
	}
	if strings.TrimSpace(c.IPv6CIDR) != "" {
		p6, err := netip.ParsePrefix(strings.TrimSpace(c.IPv6CIDR))
		if err != nil || !p6.Addr().Is6() {
			return fmt.Errorf("platform: invalid IPv6 CIDR %q", c.IPv6CIDR)
		}
	}
	for _, s := range c.DNSServers {
		if _, err := netip.ParseAddr(strings.TrimSpace(s)); err != nil {
			return fmt.Errorf("platform: invalid TUN DNS server %q", s)
		}
	}
	for _, ip := range c.BypassIPs {
		if !ip.IsValid() {
			return errors.New("platform: invalid bypass IP in TunConfig")
		}
	}
	return nil
}

// OpenTun runs conflict preflight checks and opens a host TUN device with
// OS addressing, bypass/default routes, and DNS configuration.
func OpenTun(cfg TunConfig) (TunDevice, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if err := PreflightTun(cfg); err != nil {
		return nil, err
	}
	return openPlatformTun(cfg)
}
