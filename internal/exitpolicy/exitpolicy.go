// Package exitpolicy decides which addresses a protoM exit may connect to.
//
// A tunnel user is a remote client of the server's network position. Without
// this policy any user could reach services bound to the server's loopback or
// its private network, which are usually unauthenticated because they were never
// meant to be reachable from outside.
package exitpolicy

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
)

// ErrBlocked reports a target the policy refuses.
var ErrBlocked = errors.New("exitpolicy: target address is not allowed")

// Everything that is not a globally routable unicast address.
var blocked = mustPrefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
	"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
	"::/96", "::/128", "::1/128", "::ffff:0:0:0/96",
	"64:ff9b::/96", "64:ff9b:1::/48", "100::/64",
	"2001::/32", "2001:2::/48", "2001:10::/28", "2001:20::/28", "2001:db8::/32",
	"2002::/16", "3fff::/20",
	"fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
)

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// Policy is a set of refused addresses.
type Policy struct {
	allowAll bool
	own      map[netip.Addr]bool
}

// New builds a policy. It also refuses the addresses of this machine's own
// interfaces: a service bound to all interfaces answers on the public address
// too. A public address held by a NAT in front of the server is not visible here.
func New(allowPrivate bool) *Policy {
	p := &Policy{allowAll: allowPrivate, own: make(map[netip.Addr]bool)}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok {
					p.own[ip.Unmap()] = true
				}
			}
		}
	}
	return p
}

// Allowed reports whether a target address may be contacted.
func (p *Policy) Allowed(ip netip.Addr) bool {
	if p.allowAll {
		return true
	}
	ip = ip.Unmap().WithZone("")
	if !ip.IsValid() || p.own[ip] {
		return false
	}
	for _, b := range blocked {
		if b.Contains(ip) {
			return false
		}
	}
	return true
}

// AllowedIP is Allowed for a net.IP.
func (p *Policy) AllowedIP(ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	return ok && p.Allowed(a)
}

// Control is a net.Dialer hook. It runs on the address actually being connected
// after name resolution, so a domain that resolves to a private address, even
// only on a second lookup, is refused too.
func (p *Policy) Control(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !p.Allowed(ap.Addr()) {
		return ErrBlocked
	}
	return nil
}
