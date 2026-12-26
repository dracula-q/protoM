// Package client opens protoM connections from a server-issued profile.
// A Client owns pooled connections; callers close each stream and then the Client.
package client

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/dracula-q/protoM/apis/datagram"
	"github.com/dracula-q/protoM/apis/profile"
	"github.com/dracula-q/protoM/apis/stream"
	"github.com/dracula-q/protoM/internal/diag"
	"github.com/dracula-q/protoM/internal/handshake"
	"github.com/dracula-q/protoM/internal/transport"
)

const Version = transport.Version

// Hooks are optional socket and DNS integrations for application-owned VPN interfaces.
type Hooks struct {
	DialContext      func(context.Context, string, string) (net.Conn, error)
	ListenUDP        func(context.Context, string, string) (*net.UDPConn, error)
	ResolveIP        func(context.Context, string) (net.IP, error)
	ResolveIPs       func(context.Context, string) ([]net.IP, error)
	OnServerUDPPorts func(string, uint16, uint16)
}

// ClientConfig is built from a profile. Its protocol-specific fields remain private.
type ClientConfig struct {
	settings       transport.ClientConfig
	ConnectTimeout time.Duration
}

func (cfg ClientConfig) configured() transport.ClientConfig {
	c := cfg.settings
	c.ConnectTimeout = cfg.ConnectTimeout
	return c
}

// Configure applies a parsed profile and optional local application hooks.
func Configure(link profile.Link, cfg *profile.Client, hooks Hooks, notice func(string)) ClientConfig {
	c := transport.ClientConfig{
		Server: link.Server, PortLow: link.PortLow, PortHigh: link.PortHigh, Entries: link.Via,
		User:          handshake.User{ID: link.UserID, PSK: link.PSK},
		DialectSecret: link.DialectSecret, Epoch: link.Epoch, EpochDays: link.EpochDays, NoShield: link.NoShield,
		Notice: notice, DialContext: hooks.DialContext, ListenUDP: hooks.ListenUDP,
		ResolveIP: hooks.ResolveIP, ResolveIPs: hooks.ResolveIPs, OnServerUDPPorts: hooks.OnServerUDPPorts,
	}
	if cfg != nil {
		c.RotBytes, c.RotSec, c.RotStreams = cfg.Rotation.Bytes, cfg.Rotation.Sec, cfg.Rotation.Streams
		c.GoAwayGraceSec, c.HoldMs = cfg.Rotation.GraceSec, cfg.Rotation.HoldMs
		c.IdleReapSec, c.IdleJunkSec, c.DisableUDP = cfg.IdleReapSec, cfg.IdleJunkSec, cfg.DisableUDP
	}
	return ClientConfig{settings: c}
}

// Client is a reusable session. New and NewClient initiate network I/O lazily.
type Client struct{ backend *transport.Client }

func New(rawLink string) (*Client, error) {
	link, err := profile.ParseLink(rawLink)
	if err != nil {
		return nil, err
	}
	return NewClient(Configure(link, nil, Hooks{}, nil)), nil
}

func NewClient(cfg ClientConfig) *Client {
	return &Client{backend: transport.NewClient(cfg.configured())}
}

type Status = transport.ClientStatus

// DialContext opens a byte stream to a TCP host:port. It is not a DNS or UDP API.
func (c *Client) DialContext(ctx context.Context, address string) (io.ReadWriteCloser, error) {
	host, ps, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(ps, 10, 16)
	if err != nil || port == 0 || host == "" {
		return nil, errors.New("client: invalid target host or port")
	}
	atyp := byte(3)
	if ip, e := netip.ParseAddr(host); e == nil {
		if ip.Zone() != "" {
			return nil, errors.New("client: scoped IP is not a remote endpoint")
		}
		if ip.Is4() {
			atyp = 1
		} else {
			atyp = 4
		}
	}
	return c.DialWithContext(ctx, stream.Addr{ATYP: atyp, Host: host, Port: uint16(port)}, nil)
}

func (c *Client) Dial(a stream.Addr) (*stream.Stream, error) { return c.backend.Dial(a) }
func (c *Client) DialWith(a stream.Addr, first []byte) (*stream.Stream, error) {
	return c.backend.DialWith(a, first)
}
func (c *Client) DialWithContext(ctx context.Context, a stream.Addr, first []byte) (*stream.Stream, error) {
	return c.backend.DialWithContext(ctx, a, first)
}
func (c *Client) Open(a stream.Addr, first []byte) (*stream.Stream, error) {
	return c.backend.Open(a, first)
}
func (c *Client) OpenContext(ctx context.Context, a stream.Addr, first []byte) (*stream.Stream, error) {
	return c.backend.OpenContext(ctx, a, first)
}
func (c *Client) DialUDP(recv func(stream.Addr, []byte), reportLoss bool) (*datagram.Assoc, error) {
	a, err := c.backend.DialUDP(recv, reportLoss)
	if err != nil {
		return nil, err
	}
	return datagram.Wrap(a), nil
}
func (c *Client) ResolvedRemoteIPs() []netip.Addr { return c.backend.ResolvedRemoteIPs() }
func (c *Client) ResetConnections()               { c.backend.ResetConnections() }
func (c *Client) Status() Status                  { return c.backend.Status() }
func (c *Client) Close()                          { c.backend.Close() }

// Probe checks basic server connectivity. It does not measure throughput or transfer cutoffs.
func Probe(ctx context.Context, cfg ClientConfig) (time.Duration, error) {
	return diag.Probe(ctx, cfg.configured())
}
