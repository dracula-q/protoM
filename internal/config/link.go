package config

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"protom/internal/netx"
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
	if _, _, err := net.SplitHostPort(u.Host); err != nil {
		return l, errors.New("link: server must be host:port")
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
	q := u.Query()
	if l.DialectSecret, err = ParseHex32(q.Get("secret")); err != nil {
		return l, fmt.Errorf("link: secret: %w", err)
	}
	if l.Epoch = q.Get("epoch"); l.Epoch == "" {
		return l, errors.New("link: epoch is required")
	}
	if via := q.Get("via"); via != "" {
		for _, v := range strings.Split(via, ",") {
			if _, _, err := net.SplitHostPort(v); err != nil {
				return l, errors.New("link: via entries must be host:port")
			}
			l.Via = append(l.Via, v)
		}
	}
	if ports := q.Get("ports"); ports != "" {
		_, lo, hi, err := netx.SplitPortRange("h:" + ports)
		if err != nil || lo == 0 {
			return l, errors.New("link: ports must be a range like 20000-20100")
		}
		l.PortLow, l.PortHigh = lo, hi
	}
	if days := q.Get("days"); days != "" {
		if l.EpochDays, err = strconv.Atoi(days); err != nil || l.EpochDays < 0 {
			return l, errors.New("link: days must be a non-negative number")
		}
	}
	switch q.Get("shield") {
	case "":
	case "off":
		l.NoShield = true
	default:
		return l, errors.New(`link: shield can only be "off"`)
	}
	l.Server, l.Name = u.Host, u.Fragment
	return l, nil
}
