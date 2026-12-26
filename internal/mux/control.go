// Package mux implements the protoM session layer: multiplexing of
// application streams over one established protoM connection, credit-based
// flow control, graceful half-close, and connection draining for rotation.
//
// Design notes (see docs/protocol.md §8):
//
//   - Control traffic rides stream 0 inside the encrypted frames, so the
//     multiplexer adds no visible constants or headers: to an observer a
//     mux connection is indistinguishable from a single-stream one.
//   - Flow control is per-stream credit windows, so one slow stream never
//     stalls the others (no head-of-line blocking above TCP).
//   - Streams are drained, not migrated: on rotation the connection stops
//     accepting new streams (GOAWAY), finishes the live ones and closes.
//     This keeps the protocol free of a home-grown reliable transport; the
//     cost is that a connection cut mid-stream kills that stream (the
//     application retries).
//   - Every connection multiplexes only a few streams (dialect-capped):
//     many streams over one TCP connection are statistically
//     conspicuous, which is precisely what rotation avoids.
package mux

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	"github.com/dracula-q/protoM/internal/frame"
)

// Errors.
var (
	ErrReset       = errors.New("mux: stream reset by peer")
	ErrClosed      = errors.New("mux: connection closed")
	ErrGoingAway   = errors.New("mux: connection is draining, no new streams")
	ErrStreamGone  = errors.New("mux: stream already closed")
	ErrRefused     = errors.New("mux: connection refused")
	ErrUnreachable = errors.New("mux: host unreachable")
	ErrBadAddr     = errors.New("mux: malformed address")
	ErrProtocol    = errors.New("mux: protocol violation")
	ErrNotClient   = errors.New("mux: only the client opens streams")
	// ErrStalled means the peer stopped answering while we were waiting, the
	// signature of a connection silently cut on the path.
	ErrStalled = errors.New("mux: connection stalled")
)

// Role of the endpoint owning the Conn.
type Role uint8

const (
	Client Role = iota
	Server
)

// Addr is a stream destination, in the compact protoM encoding shared
// with the SOCKS5 layer (ATYP mirrors RFC 1928).
type Addr struct {
	ATYP byte   // 1 = IPv4, 3 = domain name, 4 = IPv6
	Host string // dotted IPv4, IPv6 literal, or domain
	Port uint16
}

func (a Addr) String() string { return net.JoinHostPort(a.Host, strconv.Itoa(int(a.Port))) }

// validDomainHost rejects malformed domain destinations (empty, whitespace,
// control bytes or dot-only labels) before they reach routing or dialing.
func validDomainHost(host string) bool {
	if host == "" || len(host) > 255 {
		return false
	}
	nonDot := false
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c <= 0x20 || c == 0x7f {
			return false
		}
		if c != '.' {
			nonDot = true
		}
	}
	return nonDot
}

// marshal encodes the address in wire form (used inside OPEN).
func (a Addr) marshal() ([]byte, error) {
	out := make([]byte, 0, 1+1+255+2)
	switch a.ATYP {
	case 1:
		ip := net.ParseIP(a.Host)
		if ip == nil || ip.To4() == nil {
			return nil, ErrBadAddr
		}
		out = append(out, 1)
		out = append(out, ip.To4()...)
	case 3:
		if !validDomainHost(a.Host) {
			return nil, ErrBadAddr
		}
		out = append(out, 3, byte(len(a.Host)))
		out = append(out, a.Host...)
	case 4:
		ip := net.ParseIP(a.Host)
		if ip == nil || ip.To16() == nil || ip.To4() != nil {
			return nil, ErrBadAddr
		}
		out = append(out, 4)
		out = append(out, ip.To16()...)
	default:
		return nil, ErrBadAddr
	}
	out = append(out, byte(a.Port>>8), byte(a.Port))
	return out, nil
}

func parseAddr(b []byte) (Addr, error) {
	if len(b) < 1+1+2 {
		return Addr{}, ErrBadAddr
	}
	var a Addr
	a.ATYP = b[0]
	b = b[1:]
	switch a.ATYP {
	case 1:
		if len(b) != 4+2 {
			return Addr{}, ErrBadAddr
		}
		a.Host = net.IP(b[:4]).String()
		b = b[4:]
	case 3:
		n := int(b[0])
		if n == 0 || len(b) != 1+n+2 {
			return Addr{}, ErrBadAddr
		}
		a.Host = string(b[1 : 1+n])
		if !validDomainHost(a.Host) {
			return Addr{}, ErrBadAddr
		}
		b = b[1+n:]
	case 4:
		if len(b) != 16+2 {
			return Addr{}, ErrBadAddr
		}
		a.Host = net.IP(b[:16]).String()
		b = b[16:]
	default:
		return Addr{}, ErrBadAddr
	}
	a.Port = binary.BigEndian.Uint16(b)
	return a, nil
}

// Control message types (stream 0 payloads).
const (
	ctrlOpen     = 1  // [1][streamID u32 LE][addr]
	ctrlOpenOK   = 2  // [2][streamID u32 LE]
	ctrlOpenFail = 3  // [3][streamID u32 LE][reason u8]
	ctrlCredit   = 4  // [4][streamID u32 LE][delta u32 LE]
	ctrlGoAway   = 5  // [5][reason u8]
	ctrlReset    = 6  // [6][streamID u32 LE]
	ctrlUDPBind  = 7  // [7][bindID 8]
	ctrlUDPBound = 8  // [8][bindID 8][low u16 LE][high u16 LE]; 0 = no UDP here
	ctrlPing     = 9  // [9]
	ctrlPong     = 10 // [10]
)

// Open failure reasons (mapped to SOCKS5 replies by the local entry).
const (
	FailRefused     = 1 // connection refused
	FailUnreachable = 2 // host or network unreachable
	FailNetError    = 3 // dial error of another kind
	FailGoingAway   = 4 // connection is draining
	FailBadAddr     = 5 // address could not be parsed or resolved
)

// GOAWAY reasons.
const (
	GoAwayRotation = 1 // rotation limit reached
	GoAwayIdle     = 2 // owner is closing an idle connection
)

func ctrlOpenPayload(id uint32, a Addr) ([]byte, error) {
	addr, err := a.marshal()
	if err != nil {
		return nil, err
	}
	p := make([]byte, 0, 5+len(addr))
	p = append(p, ctrlOpen)
	p = binary.LittleEndian.AppendUint32(p, id)
	return append(p, addr...), nil
}

func ctrlSimple(typ byte, id uint32) []byte {
	p := make([]byte, 0, 5)
	p = append(p, typ)
	return binary.LittleEndian.AppendUint32(p, id)
}

func ctrlOpenFailPayload(id uint32, reason byte) []byte {
	p := ctrlSimple(ctrlOpenFail, id)
	return append(p, reason)
}

func ctrlCreditPayload(id uint32, delta uint32) []byte {
	p := ctrlSimple(ctrlCredit, id)
	return binary.LittleEndian.AppendUint32(p, delta)
}

func ctrlGoAwayPayload(reason byte) []byte { return []byte{ctrlGoAway, reason} }

func isReservedStreamID(id uint32) bool {
	return id == frame.StreamControl || id == frame.StreamJunk
}

func parseControlStreamID(p []byte) (uint32, error) {
	id := binary.LittleEndian.Uint32(p[1:5])
	if isReservedStreamID(id) {
		return 0, ErrProtocol
	}
	return id, nil
}

// parseControl decodes one control payload. Unknown types are an error:
// both ends run the same protocol version.
func parseControl(p []byte) (interface{}, error) {
	if len(p) < 1 {
		return nil, ErrProtocol
	}
	switch p[0] {
	case ctrlOpen:
		if len(p) < 6 {
			return nil, ErrProtocol
		}
		id, err := parseControlStreamID(p)
		if err != nil {
			return nil, err
		}
		a, err := parseAddr(p[5:])
		if err != nil {
			return nil, err
		}
		return openMsg{id: id, addr: a}, nil
	case ctrlOpenOK:
		if len(p) != 5 {
			return nil, ErrProtocol
		}
		id, err := parseControlStreamID(p)
		if err != nil {
			return nil, err
		}
		return idMsg{typ: ctrlOpenOK, id: id}, nil
	case ctrlOpenFail:
		if len(p) != 6 {
			return nil, ErrProtocol
		}
		id, err := parseControlStreamID(p)
		if err != nil {
			return nil, err
		}
		return failMsg{id: id, reason: p[5]}, nil
	case ctrlCredit:
		if len(p) != 9 {
			return nil, ErrProtocol
		}
		id, err := parseControlStreamID(p)
		if err != nil {
			return nil, err
		}
		return creditMsg{
			id:    id,
			delta: binary.LittleEndian.Uint32(p[5:9]),
		}, nil
	case ctrlGoAway:
		if len(p) != 2 {
			return nil, ErrProtocol
		}
		return goAwayMsg{reason: p[1]}, nil
	case ctrlPing, ctrlPong:
		if len(p) != 1 {
			return nil, ErrProtocol
		}
		return pingMsg{typ: p[0]}, nil
	case ctrlUDPBind:
		if len(p) != 9 {
			return nil, ErrProtocol
		}
		var m udpBindMsg
		copy(m.id[:], p[1:])
		return m, nil
	case ctrlUDPBound:
		if len(p) != 13 {
			return nil, ErrProtocol
		}
		var m udpBoundMsg
		copy(m.id[:], p[1:9])
		m.ports = [2]uint16{binary.LittleEndian.Uint16(p[9:]), binary.LittleEndian.Uint16(p[11:])}
		return m, nil
	case ctrlReset:
		if len(p) != 5 {
			return nil, ErrProtocol
		}
		id, err := parseControlStreamID(p)
		if err != nil {
			return nil, err
		}
		return idMsg{typ: ctrlReset, id: id}, nil
	default:
		return nil, fmt.Errorf("%w: control type %d", ErrProtocol, p[0])
	}
}

type openMsg struct {
	id   uint32
	addr Addr
}
type idMsg struct {
	typ byte
	id  uint32
}
type failMsg struct {
	id     uint32
	reason byte
}
type creditMsg struct {
	id    uint32
	delta uint32
}
type goAwayMsg struct {
	reason byte
}
type pingMsg struct {
	typ byte
}
type udpBindMsg struct {
	id [8]byte
}
type udpBoundMsg struct {
	id    [8]byte
	ports [2]uint16
}

// PeekInitial lets a server inspect a bounded prefix without consuming it.
// It confirms the stream if the peer needs that before sending its request.
// inspect returns true once it has enough data. The slice is read-only.
type PeekInitial func(ctx context.Context, limit int, inspect func([]byte) bool) error

// Options tunes a Conn. Zero values derive from the connection's
// dialect-sampled parameters; only tests and power users override.
type Options struct {
	// WriteBatch, if its upper bound is set, overrides Params.WriteBatch.
	WriteBatch [2]int
	// Dial connects a stream target on the server. With no dial callback
	// configured, the Conn refuses every OPEN.
	Dial func(Addr) (io.ReadWriteCloser, error)

	// DialContext, when set, is preferred over Dial so server-side dials
	// cancel promptly on dial timeout or connection teardown.
	DialContext func(context.Context, Addr) (io.ReadWriteCloser, error)

	// DialStream takes precedence over DialContext for servers that need
	// initial application bytes to select an outbound route.
	DialStream func(context.Context, Addr, PeekInitial) (io.ReadWriteCloser, error)

	// UDPBind registers a UDP association and returns the UDP port range
	// (server side). A nil UDPBind or an error tells the client there is no
	// UDP here.
	UDPBind func(id [8]byte) (low, high uint16, err error)

	// Overrides; 0 means "derive from ConnParams".
	RotBytes    int
	RotSec      int
	RotStreams  int
	HoldMs      int
	IdleJunkSec int

	// GoAwayGraceSec bounds how long a draining connection waits for its live
	// streams before force-closing. By default it waits as long as they last:
	// an SSH session or a long download must outlive a rotation limit.
	GoAwayGraceSec int

	// InitialWindow overrides the per-stream credit window in bytes.
	// Explicit flow-control overrides keep the receive window fixed.
	InitialWindow int

	// CreditBatch is the consumption threshold that triggers a CREDIT
	// control frame (default window/2). Periodic credit sweeps only
	// apply to overrides with a batch at least as large as the window.
	CreditBatch int

	// ExtraWindowBudget caps the total extra adaptive receive window
	// granted across all streams of one connection (default 4 MiB). A
	// single stream is still limited to its own 1 MiB ceiling. Setting
	// InitialWindow or CreditBatch explicitly disables adaptive growth.
	ExtraWindowBudget int

	// MaxStreams caps concurrent streams per connection regardless of
	// rotation limits (default: the connection's RotStreams).
	MaxStreams int

	// StallProbe is how long a client waits for an answer before it pings,
	// and then how long it waits for the ping's answer before giving up on
	// the connection (default 5 s).
	StallProbe time.Duration

	// DialTimeout bounds server-side target dials (default 10 s).
	DialTimeout time.Duration

	// Now is a clock override for tests.
	Now func() time.Time
}
