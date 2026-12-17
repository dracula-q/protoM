package platform

import (
	"errors"
	"net/netip"
	"testing"
)

func TestTunConfig_Validate(t *testing.T) {
	cfg := DefaultTunConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("DefaultTunConfig().Validate(): %v", err)
	}

	badCases := []struct {
		name string
		mut  func(*TunConfig)
	}{
		{"too long name", func(c *TunConfig) { c.Name = "this-name-is-way-too-long" }},
		{"bad char in name", func(c *TunConfig) { c.Name = "tun;rm" }},
		{"mtu too low", func(c *TunConfig) { c.MTU = 100 }},
		{"bad ipv4 cidr", func(c *TunConfig) { c.IPv4CIDR = "not-a-cidr" }},
		{"ipv6 in ipv4 field", func(c *TunConfig) { c.IPv4CIDR = "fd00::1/64" }},
		{"bad dns", func(c *TunConfig) { c.DNSServers = []string{"not-an-ip"} }},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			c := DefaultTunConfig()
			tc.mut(&c)
			if err := c.Validate(); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestPreflightTun_NameAndSubnetCollisions(t *testing.T) {
	baseCfg := DefaultTunConfig()
	baseCfg.Name = "protom-tun"
	baseCfg.IPv4CIDR = "198.18.0.1/30"

	// 1. Clean host -> passes.
	probeClean := tunPreflightProbe{
		goos:        "linux",
		sysfsExists: func(string) bool { return false },
		listInterface: func() ([]netInterfaceInfo, error) {
			return []netInterfaceInfo{
				{Name: "lo", Up: true, Running: true, Loopback: true, Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}},
				{Name: "eth0", Up: true, Running: true, Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.50/24")}},
				{Name: "docker0", Up: true, Running: true, Prefixes: []netip.Prefix{netip.MustParsePrefix("172.17.0.1/16")}},
			}, nil
		},
	}
	if err := preflightTunWith(baseCfg, probeClean); err != nil {
		t.Fatalf("clean preflight failed: %v", err)
	}

	// 2. Linux sysfs existing interface -> ErrTunConflict.
	probeSysfs := probeClean
	probeSysfs.sysfsExists = func(name string) bool { return name == "protom-tun" }
	if err := preflightTunWith(baseCfg, probeSysfs); !errors.Is(err, ErrTunConflict) {
		t.Fatalf("linux sysfs conflict err = %v, want ErrTunConflict", err)
	}

	// 3. Docker/LAN subnet overlap -> ErrTunConflict.
	dockerCfg := baseCfg
	dockerCfg.IPv4CIDR = "172.17.5.1/24"
	if err := preflightTunWith(dockerCfg, probeClean); !errors.Is(err, ErrTunConflict) {
		t.Fatalf("docker subnet collision err = %v, want ErrTunConflict", err)
	}

	// 4. Windows: down leftover adapter after crash is allowed, UP+RUNNING adapter is rejected.
	winDownProbe := tunPreflightProbe{
		goos:        "windows",
		sysfsExists: func(string) bool { return false },
		listInterface: func() ([]netInterfaceInfo, error) {
			return []netInterfaceInfo{
				{Name: "protom-tun", Up: false, Running: false},
			}, nil
		},
	}
	if err := preflightTunWith(baseCfg, winDownProbe); err != nil {
		t.Fatalf("windows down leftover adapter should be allowed, got: %v", err)
	}

	winUpProbe := tunPreflightProbe{
		goos:        "windows",
		sysfsExists: func(string) bool { return false },
		listInterface: func() ([]netInterfaceInfo, error) {
			return []netInterfaceInfo{
				{Name: "protom-tun 2", Up: true, Running: true},
			}, nil
		},
	}
	if err := preflightTunWith(baseCfg, winUpProbe); !errors.Is(err, ErrTunConflict) {
		t.Fatalf("windows live adapter conflict err = %v, want ErrTunConflict", err)
	}
}
