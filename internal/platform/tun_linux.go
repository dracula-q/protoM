//go:build linux && !android

package platform

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	linuxTunDevicePath = "/dev/net/tun"
	linuxCapNetAdmin   = 12
	linuxNetCmdTimeout = 10 * time.Second
)

// CheckLinuxTunPrivileges verifies /dev/net/tun read/write access, CAP_NET_ADMIN
// (or root), and the `ip` tool BEFORE creating a TUN device or modifying routes.
func CheckLinuxTunPrivileges() error {
	if err := unix.Access(linuxTunDevicePath, unix.R_OK|unix.W_OK); err != nil {
		return fmt.Errorf("%w: cannot access %s (%v); ensure the tun kernel module is loaded and permissions allow access", ErrTunPermission, linuxTunDevicePath, err)
	}
	if !hasLinuxCapNetAdmin() {
		return fmt.Errorf("%w: CAP_NET_ADMIN (or root / privileged helper) is required to configure TUN interface and routes", ErrTunPermission)
	}
	if _, err := exec.LookPath("ip"); err != nil {
		return fmt.Errorf("%w: iproute2 'ip' command not found in PATH", ErrUnsupported)
	}
	return nil
}

func hasLinuxCapNetAdmin() bool {
	if os.Geteuid() == 0 {
		return true
	}
	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	return parseCapEffHasBit(string(raw), linuxCapNetAdmin)
}

func parseCapEffHasBit(procStatus string, bit uint) bool {
	for _, line := range strings.Split(procStatus, "\n") {
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		hexVal := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
		v, err := strconv.ParseUint(hexVal, 16, 64)
		if err != nil {
			return false
		}
		return (v & (1 << bit)) != 0
	}
	return false
}

type linuxIfReq struct {
	name  [unix.IFNAMSIZ]byte
	flags uint16
	_     [22]byte
}

type linuxDefaultRoute struct {
	Gateway string
	Dev     string
}

func openPlatformTun(cfg TunConfig) (TunDevice, error) {
	if err := CheckLinuxTunPrivileges(); err != nil {
		return nil, err
	}

	fd, err := unix.Open(linuxTunDevicePath, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: open %s: %v", ErrTunPermission, linuxTunDevicePath, err)
	}

	var ifr linuxIfReq
	copy(ifr.name[:unix.IFNAMSIZ-1], cfg.Name)
	ifr.flags = unix.IFF_TUN | unix.IFF_NO_PI

	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.TUNSETIFF), uintptr(unsafe.Pointer(&ifr)))
	if errno != 0 {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("platform: TUNSETIFF %q: %w", cfg.Name, errno)
	}
	actualName := string(bytes.TrimRight(ifr.name[:], "\x00"))
	if actualName == "" {
		actualName = cfg.Name
	}

	var rollbacks []func() error
	addRollback := func(fn func() error) {
		rollbacks = append(rollbacks, fn)
	}
	runRollbacks := func() error {
		var errs []error
		for i := len(rollbacks) - 1; i >= 0; i-- {
			if rerr := rollbacks[i](); rerr != nil {
				errs = append(errs, rerr)
			}
		}
		return errors.Join(errs...)
	}

	fail := func(err error) (TunDevice, error) {
		_ = runRollbacks()
		_ = unix.Close(fd)
		return nil, err
	}

	if err := runNetCmd("ip", "addr", "replace", cfg.IPv4CIDR, "dev", actualName); err != nil {
		return fail(fmt.Errorf("platform: assign IPv4 %s to %s: %w", cfg.IPv4CIDR, actualName, err))
	}
	if cfg.IPv6CIDR != "" {
		if err := runNetCmd("ip", "-6", "addr", "replace", cfg.IPv6CIDR, "dev", actualName); err != nil {
			return fail(fmt.Errorf("platform: assign IPv6 %s to %s: %w", cfg.IPv6CIDR, actualName, err))
		}
	}
	if err := runNetCmd("ip", "link", "set", "dev", actualName, "mtu", strconv.Itoa(cfg.MTU), "up"); err != nil {
		return fail(fmt.Errorf("platform: bring up %s: %w", actualName, err))
	}
	addRollback(func() error {
		return runNetCmd("ip", "link", "set", "dev", actualName, "down")
	})

	if cfg.RouteDefault {
		defRoute, err := queryLinuxDefaultRoute()
		if err != nil {
			return fail(fmt.Errorf("platform: determine original default route before TUN routing: %w", err))
		}
		seen := make(map[netip.Addr]bool, len(cfg.BypassIPs))
		for _, ip := range cfg.BypassIPs {
			ip = ip.Unmap()
			if !ip.Is4() || ip.IsLoopback() || seen[ip] {
				continue
			}
			seen[ip] = true
			cidr := ip.String() + "/32"
			args := []string{"-4", "route", "replace", cidr}
			delArgs := []string{"-4", "route", "del", cidr}
			if defRoute.Gateway != "" {
				args = append(args, "via", defRoute.Gateway)
				delArgs = append(delArgs, "via", defRoute.Gateway)
			}
			if defRoute.Dev != "" {
				args = append(args, "dev", defRoute.Dev)
				delArgs = append(delArgs, "dev", defRoute.Dev)
			}
			if err := runNetCmd("ip", args...); err != nil {
				return fail(fmt.Errorf("platform: install bypass route for %s: %w", cidr, err))
			}
			delCopy := append([]string(nil), delArgs...)
			addRollback(func() error {
				return runNetCmd("ip", delCopy...)
			})
		}

		// Use split /1 routes instead of replacing the OS default route so the
		// underlying physical gateway stays intact and rollback only deletes
		// protoM's own routes.
		for _, split := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
			if err := runNetCmd("ip", "-4", "route", "replace", split, "dev", actualName); err != nil {
				return fail(fmt.Errorf("platform: install TUN route %s: %w", split, err))
			}
			route := split
			addRollback(func() error {
				return runNetCmd("ip", "-4", "route", "del", route, "dev", actualName)
			})
		}
	}

	if len(cfg.DNSServers) > 0 {
		if rb, err := configureLinuxDNS(actualName, cfg.DNSServers); err == nil && rb != nil {
			addRollback(rb)
		}
	}

	dev, err := newFDTunDevice(fd, actualName, cfg.MTU, runRollbacks)
	if err != nil {
		_ = runRollbacks()
		return nil, err
	}
	return dev, nil
}

func queryLinuxDefaultRoute() (linuxDefaultRoute, error) {
	out, err := runNetCmdOutput("ip", "-4", "route", "show", "default")
	if err != nil {
		return linuxDefaultRoute{}, err
	}
	return parseLinuxDefaultRoute(out)
}

func parseLinuxDefaultRoute(output string) (linuxDefaultRoute, error) {
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "default" {
			continue
		}
		var r linuxDefaultRoute
		for i := 1; i+1 < len(fields); i++ {
			switch fields[i] {
			case "via":
				r.Gateway = fields[i+1]
			case "dev":
				r.Dev = fields[i+1]
			}
		}
		if r.Gateway != "" || r.Dev != "" {
			return r, nil
		}
	}
	return linuxDefaultRoute{}, errors.New("no default IPv4 route found")
}

func configureLinuxDNS(iface string, servers []string) (func() error, error) {
	resolvectl, err := exec.LookPath("resolvectl")
	if err != nil {
		return nil, err
	}
	dnsArgs := append([]string{"dns", iface}, servers...)
	if err := runNetCmd(resolvectl, dnsArgs...); err != nil {
		return nil, err
	}
	if err := runNetCmd(resolvectl, "domain", iface, "~."); err != nil {
		_ = runNetCmd(resolvectl, "revert", iface)
		return nil, err
	}
	return func() error {
		return runNetCmd(resolvectl, "revert", iface)
	}, nil
}

func runNetCmd(name string, args ...string) error {
	_, err := runNetCmdOutput(name, args...)
	return err
}

func runNetCmdOutput(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), linuxNetCmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			return "", fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
		}
		return "", fmt.Errorf("%s %s: %s (%w)", name, strings.Join(args, " "), msg, err)
	}
	return string(out), nil
}
