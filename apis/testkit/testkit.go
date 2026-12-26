// Package testkit provides loopback-only peers for client integration tests.
// It is not the public production server entry point.
package testkit

import (
	"crypto/rand"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/dracula-q/protoM/apis/client"
	"github.com/dracula-q/protoM/apis/profile"
	"github.com/dracula-q/protoM/apis/stream"
	"github.com/dracula-q/protoM/internal/egress"
	"github.com/dracula-q/protoM/internal/handshake"
	"github.com/dracula-q/protoM/internal/transport"
)

type User struct {
	ID  [8]byte
	PSK [32]byte
}

// Server is a disposable local peer with only its listener and usage counters exposed.
type Server struct{ backend *transport.Server }
type ServerConfig struct {
	Users          []User
	DialectSecret  [32]byte
	Epoch          string
	Listen         string
	UDPListen      string
	AllowPrivate   bool
	OutboundSOCKS5 string
	Egress         *EgressConfig
	NoShield       bool
	RotBytes       int
	RotSec         int
	RotStreams     int
	StrangerMin    time.Duration
	StrangerMax    time.Duration
}
type EgressConfig = egress.Config
type EgressRule = egress.Rule

type Counters struct {
	ActiveStreams                                int
	BytesTX, BytesRX, UDPPacketsTX, UDPPacketsRX int64
}

func (s *Server) Listen() error  { return s.backend.Listen() }
func (s *Server) Serve() error   { return s.backend.Serve() }
func (s *Server) Close() error   { return s.backend.Close() }
func (s *Server) Addr() net.Addr { return s.backend.Addr() }
func (s *Server) MetricsSnapshot() Counters {
	m := s.backend.MetricsSnapshot()
	return Counters{ActiveStreams: m.ActiveStreams, BytesTX: m.BytesTX, BytesRX: m.BytesRX, UDPPacketsTX: m.UDPPacketsTX, UDPPacketsRX: m.UDPPacketsRX}
}

func loopback(address string) bool {
	host, _, err := net.SplitHostPort(address)
	return err == nil && (host == "localhost" || net.ParseIP(host).IsLoopback())
}

func NewServer(cfg ServerConfig) (*Server, error) {
	if !loopback(cfg.Listen) || (cfg.UDPListen != "" && !loopback(cfg.UDPListen)) {
		return nil, errors.New("testkit: test server must listen on loopback")
	}
	users := make([]handshake.User, len(cfg.Users))
	for i, u := range cfg.Users {
		users[i] = handshake.User{ID: u.ID, PSK: u.PSK}
	}
	s, err := transport.NewServer(transport.ServerConfig{
		Users:          users,
		DialectSecret:  cfg.DialectSecret,
		Epoch:          cfg.Epoch,
		Listen:         cfg.Listen,
		UDPListen:      cfg.UDPListen,
		AllowPrivate:   cfg.AllowPrivate,
		OutboundSOCKS5: cfg.OutboundSOCKS5,
		Egress:         cfg.Egress,
		NoShield:       cfg.NoShield,
		RotBytes:       cfg.RotBytes,
		RotSec:         cfg.RotSec,
		RotStreams:     cfg.RotStreams,
		StrangerMin:    cfg.StrangerMin,
		StrangerMax:    cfg.StrangerMax,
	})
	if err != nil {
		return nil, err
	}
	return &Server{backend: s}, nil
}

type ClientConfig struct {
	Server         string
	User           User
	DialectSecret  [32]byte
	Epoch          string
	DisableUDP     bool
	ConnectTimeout time.Duration
}

// NewClient constructs a client for a test peer. Test destinations must be local.
func NewClient(c ClientConfig) *client.Client {
	if !loopback(c.Server) {
		panic("testkit: client peer must be loopback")
	}
	l := profile.Link{Server: c.Server, UserID: c.User.ID, PSK: c.User.PSK, DialectSecret: c.DialectSecret, Epoch: c.Epoch}
	cfg := client.Configure(l, &profile.Client{DisableUDP: c.DisableUDP}, client.Hooks{}, nil)
	cfg.ConnectTimeout = c.ConnectTimeout
	return client.NewClient(cfg)
}

// LoopbackDial returns a dial function backed by a disposable local peer.
func LoopbackDial(t testing.TB) func(stream.Addr, []byte) (*stream.Stream, error) {
	t.Helper()
	var u User
	var key [32]byte
	for _, b := range [][]byte{u.ID[:], u.PSK[:], key[:]} {
		if _, e := rand.Read(b); e != nil {
			t.Fatal(e)
		}
	}
	s, err := NewServer(ServerConfig{Listen: "127.0.0.1:0", Users: []User{u}, DialectSecret: key, Epoch: "test", AllowPrivate: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Listen(); err != nil {
		t.Fatal(err)
	}
	go s.Serve()
	t.Cleanup(func() { s.Close() })
	c := NewClient(ClientConfig{Server: s.Addr().String(), User: u, DialectSecret: key, Epoch: "test"})
	t.Cleanup(c.Close)
	return c.DialWith
}
