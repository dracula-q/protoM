package config

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/dracula-q/protoM/internal/netx"
)

// LinkScheme starts a connection link.
const LinkScheme = "protom"

// Link is one server as a client needs it. As a string it is everything a user
// needs to connect, so it must travel out of band, like a password:
//
//	protom://USER_ID:PSK@host:port?secret=HEX&epoch=NAME&ports=20000-20100&via=host:port,host:port&days=30&shield=off#name
type Link struct {
	Name   string
	Server string // host:port
	// PortLow and PortHigh, if set, are a port range on Server's host: each
	// connection picks a random port from it.
	PortLow, PortHigh int
	Epoch             string
	UserID            [8]byte
	PSK               [32]byte
	DialectSecret     [32]byte
	Via               []string // entry relays; empty connects directly
	EpochDays         int      // automatic epoch change period; 0 = never
	NoShield          bool     // connections open with plain noise
}

// String formats the link.
func (l Link) String() string {
	q := url.Values{}
	q.Set("secret", hex.EncodeToString(l.DialectSecret[:]))
	q.Set("epoch", l.Epoch)
	if len(l.Via) > 0 {
		q.Set("via", strings.Join(l.Via, ","))
	}
	if l.PortHigh > l.PortLow {
		q.Set("ports", fmt.Sprintf("%d-%d", l.PortLow, l.PortHigh))
	}
	if l.EpochDays > 0 {
		q.Set("days", strconv.Itoa(l.EpochDays))
	}
	if l.NoShield {
		q.Set("shield", "off")
	}
	u := url.URL{
		Scheme:   LinkScheme,
		User:     url.UserPassword(hex.EncodeToString(l.UserID[:]), hex.EncodeToString(l.PSK[:])),
		Host:     l.Server,
		RawQuery: q.Encode(),
		Fragment: l.Name,
	}
	return u.String()
}

// ParseLink parses and validates a link. Errors never quote the link, which
// holds secrets and could end up in a log.
func ParseLink(s string) (Link, error) {
	var l Link
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil {
		return l, errors.New("link: not a valid URL")
	}
	if u.Scheme != LinkScheme {
		return l, fmt.Errorf("link: scheme must be %s", LinkScheme)
	}
	if err := validateHostPort(u.Host); err != nil {
		return l, errors.New("link: server must be host:port with a valid port")
	}
	if u.User == nil {
		return l, errors.New("link: missing user ID and PSK")
	}
	if l.UserID, err = ParseHex8(u.User.Username()); err != nil {
		return l, fmt.Errorf("link: user ID: %w", err)
	}
	psk, _ := u.User.Password()
	if l.PSK, err = ParseHex32(psk); err != nil {
		return l, fmt.Errorf("link: PSK: %w", err)
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return l, errors.New("link: malformed query parameters")
	}
	for key, vals := range q {
		switch key {
		case "secret", "epoch", "via", "ports", "days", "shield":
		default:
			return l, fmt.Errorf("link: unknown parameter %q", key)
		}
		if len(vals) > 1 {
			return l, fmt.Errorf("link: duplicate parameter %q", key)
		}
		if vals[0] == "" {
			return l, fmt.Errorf("link: parameter %q must not be empty", key)
		}
	}
	if l.DialectSecret, err = ParseHex32(q.Get("secret")); err != nil {
		return l, fmt.Errorf("link: secret: %w", err)
	}
	if l.Epoch = q.Get("epoch"); l.Epoch == "" {
		return l, errors.New("link: epoch is required")
	}
	if via, ok := q["via"]; ok {
		for _, v := range strings.Split(via[0], ",") {
			if err := validateHostPort(v); err != nil {
				return l, errors.New("link: via entries must be host:port with a valid port")
			}
			l.Via = append(l.Via, v)
		}
	}
	if ports, ok := q["ports"]; ok {
		_, lo, hi, err := netx.SplitPortRange("h:" + ports[0])
		if err != nil || lo == 0 {
			return l, errors.New("link: ports must be a range like 20000-20100")
		}
		l.PortLow, l.PortHigh = lo, hi
	}
	if days, ok := q["days"]; ok {
		if l.EpochDays, err = strconv.Atoi(days[0]); err != nil || l.EpochDays < 0 || l.EpochDays > maxEpochDays {
			return l, fmt.Errorf("link: days must be between 0 and %d", maxEpochDays)
		}
	}
	if shield, ok := q["shield"]; ok {
		if shield[0] != "off" {
			return l, errors.New(`link: shield can only be "off"`)
		}
		l.NoShield = true
	}
	l.Server, l.Name = u.Host, u.Fragment
	return l, nil
}

func validateHostPort(addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return errors.New("bad host:port")
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return errors.New("bad port")
	}
	return nil
}

// LinkAddress combines a public address (host or host:port) with the server's
// listening port or range. A bare host takes the ports from listen; host:port
// is used as given (for servers behind port forwarding).
func LinkAddress(public, listen string) (server string, lo, hi int, err error) {
	public = strings.TrimSpace(public)
	if public == "" {
		return "", 0, 0, errors.New("empty public address")
	}
	_, lo, hi, err = netx.SplitPortRange(listen)
	if err != nil {
		return "", 0, 0, err
	}
	if host, port, err := net.SplitHostPort(public); err == nil {
		if host == "" {
			return "", 0, 0, errors.New("empty host")
		}
		if hi > lo {
			return "", 0, 0, fmt.Errorf("listen is a port range: give only the host, not %s", public)
		}
		p, perr := strconv.Atoi(port)
		if perr != nil || p < 1 || p > 65535 {
			return "", 0, 0, fmt.Errorf("bad port %q", port)
		}
		return net.JoinHostPort(host, port), 0, 0, nil
	}
	if lo == 0 {
		return "", 0, 0, errors.New("listen has no fixed port: give host:port")
	}
	host := strings.Trim(public, "[]")
	if host == "" || strings.ContainsAny(host, " \t\r\n/") {
		return "", 0, 0, fmt.Errorf("invalid public host %q", public)
	}
	server = net.JoinHostPort(host, strconv.Itoa(lo))
	if hi == lo {
		return server, 0, 0, nil
	}
	return server, lo, hi, nil
}
