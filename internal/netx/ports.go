package netx

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// MaxPortSpan bounds a port range: every port is a listening socket.
const MaxPortSpan = 1024

// SplitPortRange parses "host:port" or "host:low-high". A single port gives
// low == high.
func SplitPortRange(s string) (host string, low, high int, err error) {
	host, ports, err := net.SplitHostPort(s)
	if err != nil {
		return "", 0, 0, err
	}
	lo, hi, found := strings.Cut(ports, "-")
	if low, err = parsePort(lo); err != nil {
		return "", 0, 0, err
	}
	high = low
	if found {
		if high, err = parsePort(hi); err != nil {
			return "", 0, 0, err
		}
	}
	if high < low {
		return "", 0, 0, fmt.Errorf("port range %d-%d is reversed", low, high)
	}
	if high-low >= MaxPortSpan {
		return "", 0, 0, fmt.Errorf("port range %d-%d is larger than %d ports", low, high, MaxPortSpan)
	}
	if found && low == 0 {
		return "", 0, 0, errors.New("a port range cannot start at 0")
	}
	return host, low, high, nil
}

func parsePort(s string) (int, error) {
	p, err := strconv.Atoi(s)
	if err != nil || p < 0 || p > 65535 {
		return 0, fmt.Errorf("bad port %q", s)
	}
	return p, nil
}

// JoinPortRange formats a host with a port or a range.
func JoinPortRange(host string, low, high int) string {
	if high <= low {
		return net.JoinHostPort(host, strconv.Itoa(low))
	}
	return net.JoinHostPort(host, fmt.Sprintf("%d-%d", low, high))
}
