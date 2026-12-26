// Package udp is protoM's datagram transport, for games and calls: one packet
// in, one packet out, with no queues, retransmission or congestion control.
//
// Keys are agreed over an established TCP connection, so the UDP port has no
// handshake and answers nothing to anyone without keys. A packet is
//
//	prefix (0..8, first packets only) | tag(8) | AEAD ciphertext
//
// The tag replaces both a session ID and a nonce: it is a keyed function of the
// packet counter, so it looks random, changes in every packet and lets the
// receiver find session and counter with one table lookup. A receiver holds a
// sliding window of expected tags and deletes each one it accepts, so a replayed
// packet simply matches nothing.
package udp

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/chacha20"

	"github.com/dracula-q/protoM/internal/aead"
	"github.com/dracula-q/protoM/internal/dialect"
	"github.com/dracula-q/protoM/internal/handshake"
	"github.com/dracula-q/protoM/internal/mux"
)

const (
	tagSize = 8

	// Inner header: type (1) + payload length (2).
	innerHeader = 3

	// Overhead is the fixed cost of a packet: tag, AEAD tag, inner header.
	Overhead = tagSize + aead.Overhead + innerHeader

	// windowAhead is how far ahead of the newest packet tags are expected;
	// windowBehind is how late a reordered packet can still arrive.
	windowAhead  = 1024
	windowBehind = 256

	// prefixedPackets is how many packets at the start of a flow may carry
	// a prefix.
	prefixedPackets = 8

	// padMTU limits padding: it must never push a datagram that would
	// otherwise fit a 1500-byte path over the limit.
	padMTU = 1472

	maxDatagram = 65507
)

// Inner packet types.
const (
	typeData      = 1
	typeJunk      = 2
	typePing      = 3
	typePong      = 4
	typeClose     = 5
	typeSizeProbe = 6
	typeSizeReply = 7
)

// ErrBadPacket reports an undecodable inner packet from an authenticated peer.
var ErrBadPacket = errors.New("udp: malformed packet")

func packetTag(key *[32]byte, counter uint64) [tagSize]byte {
	var nonce [chacha20.NonceSize]byte
	binary.LittleEndian.PutUint64(nonce[:], counter)
	s, err := chacha20.NewUnauthenticatedCipher(key[:], nonce[:])
	if err != nil {
		panic("udp: tag: " + err.Error()) // sizes are constants
	}
	var tag [tagSize]byte
	s.XORKeyStream(tag[:], tag[:])
	return tag
}

// sender seals packets of one direction.
type sender struct {
	d       *dialect.Dialect
	cipher  *aead.Cipher
	tagKey  [32]byte
	counter atomic.Uint64
}

func newSender(d *dialect.Dialect, k handshake.UDPDirection) (*sender, error) {
	c, err := aead.New(k.Key[:], k.Base)
	if err != nil {
		return nil, err
	}
	return &sender{d: d, cipher: c, tagKey: k.TagKey}, nil
}

func randRange64(lo, hi int64) int64 {
	if hi <= lo {
		return lo
	}
	span := uint64(hi-lo) + 1
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return lo
	}
	if span == 0 {
		return lo + int64(binary.LittleEndian.Uint64(b[:]))
	}
	return lo + int64(binary.LittleEndian.Uint64(b[:])%span)
}

func randRange(lo, hi int) int {
	return int(randRange64(int64(lo), int64(hi)))
}

// seal builds one packet. Safe for concurrent use.
func (s *sender) seal(typ byte, payload []byte) []byte {
	return s.sealSize(typ, payload, 0)
}

// A diagnostic probe uses an exact UDP payload size including all protoM overhead.
func (s *sender) sealSize(typ byte, payload []byte, size int) []byte {
	counter := s.counter.Add(1) - 1

	prefixLen := 0
	if counter < prefixedPackets {
		prefixLen = randRange(s.d.UDPPrefix.Lo, s.d.UDPPrefix.Hi)
	}
	if len(payload) > 0xFFFF {
		payload = payload[:0xFFFF]
	}
	base := prefixLen + Overhead + len(payload)
	pad := size - base
	if size == 0 {
		pad = min(randRange(s.d.UDPPad.Lo, s.d.UDPPad.Hi), max(0, padMTU-base))
	} else if pad < 0 {
		pad = 0
	}

	pt := make([]byte, innerHeader+len(payload)+pad)
	pt[0] = typ
	binary.LittleEndian.PutUint16(pt[1:3], uint16(len(payload)))
	copy(pt[innerHeader:], payload)
	rand.Read(pt[innerHeader+len(payload):])

	head := make([]byte, prefixLen, prefixLen+tagSize)
	rand.Read(head)
	tag := packetTag(&s.tagKey, counter)
	head = append(head, tag[:]...)

	ct := s.cipher.Seal(counter, pt, head)
	return append(head, ct...)
}

// junk builds a junk packet of a dialect-chosen size.
func (s *sender) junk() []byte {
	n := max(0, randRange(s.d.UDPJunkSize.Lo, s.d.UDPJunkSize.Hi)-Overhead)
	b := make([]byte, n)
	rand.Read(b)
	return s.seal(typeJunk, b)
}

// table finds the receiver and counter a tag belongs to. The server keeps one
// table for all sessions on its port.
type table struct {
	mu sync.Mutex
	m  map[[tagSize]byte]tableEntry
}

type tableEntry struct {
	r       *receiver
	counter uint64
}

func newTable() *table { return &table{m: make(map[[tagSize]byte]tableEntry)} }

// receiver is the receiving side of one direction.
type receiver struct {
	t      *table
	cipher *aead.Cipher
	tagKey [32]byte
	owner  any

	// Guarded by t.mu. Counters in [low, top) have their tags in the table
	// unless already consumed.
	low, top uint64
	tags     map[uint64][tagSize]byte
}

func newReceiver(t *table, k handshake.UDPDirection, owner any) (*receiver, error) {
	c, err := aead.New(k.Key[:], k.Base)
	if err != nil {
		return nil, err
	}
	r := &receiver{t: t, cipher: c, tagKey: k.TagKey, owner: owner, tags: make(map[uint64][tagSize]byte)}
	t.mu.Lock()
	defer t.mu.Unlock()
	r.extendLocked(windowAhead)
	return r, nil
}

func (r *receiver) extendLocked(top uint64) {
	for ; r.top < top; r.top++ {
		tag := packetTag(&r.tagKey, r.top)
		r.tags[r.top] = tag
		r.t.m[tag] = tableEntry{r, r.top}
	}
}

// acceptLocked consumes a counter's tag and slides the window.
func (r *receiver) acceptLocked(counter uint64) {
	if tag, ok := r.tags[counter]; ok {
		delete(r.t.m, tag)
		delete(r.tags, counter)
	}
	r.extendLocked(counter + windowAhead + 1)
	if counter > windowBehind {
		for ; r.low < counter-windowBehind; r.low++ {
			if tag, ok := r.tags[r.low]; ok {
				delete(r.t.m, tag)
				delete(r.tags, r.low)
			}
		}
	}
}

// remove deletes every tag of a closed receiver.
func (r *receiver) remove() {
	r.t.mu.Lock()
	defer r.t.mu.Unlock()
	for _, tag := range r.tags {
		if cur, ok := r.t.m[tag]; ok && cur.r == r {
			delete(r.t.m, tag)
		}
	}
	r.tags = nil
}

// open finds and decrypts a packet. Anything that fails returns nil, and the
// caller drops it silently. Only packets near the start of a flow carry a
// prefix, but the receiver cannot know that before it finds the tag, so it tries
// each possible offset; that costs at most a few map lookups for garbage.
func (t *table) open(pkt []byte, maxPrefix int) (r *receiver, typ byte, payload []byte) {
	for off := 0; off <= maxPrefix && off+tagSize+aead.Overhead+innerHeader <= len(pkt); off++ {
		var tag [tagSize]byte
		copy(tag[:], pkt[off:])
		t.mu.Lock()
		e, ok := t.m[tag]
		t.mu.Unlock()
		if !ok {
			continue
		}
		pt, err := e.r.cipher.Open(e.counter, pkt[off+tagSize:], pkt[:off+tagSize])
		if err != nil {
			continue
		}
		if len(pt) < innerHeader {
			return nil, 0, nil
		}
		n := int(binary.LittleEndian.Uint16(pt[1:3]))
		if innerHeader+n > len(pt) {
			return nil, 0, nil
		}
		t.mu.Lock()
		// The tag may have left the table while the lock was free: a
		// concurrent copy of this packet won, and this one is a replay.
		if cur, still := t.m[tag]; !still || cur.r != e.r {
			t.mu.Unlock()
			return nil, 0, nil
		}
		e.r.acceptLocked(e.counter)
		t.mu.Unlock()
		return e.r, pt[0], pt[innerHeader : innerHeader+n]
	}
	return nil, 0, nil
}

// ---- datagram payload: address, then application bytes ----

// validDomainHost rejects malformed domain destinations (empty, whitespace,
// control bytes or dot-only labels).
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

// appendAddr encodes an address as atyp, host, port.
func appendAddr(b []byte, a mux.Addr) ([]byte, error) {
	switch a.ATYP {
	case 1:
		ip := net.ParseIP(a.Host).To4()
		if ip == nil {
			return nil, mux.ErrBadAddr
		}
		b = append(append(b, 1), ip...)
	case 3:
		if !validDomainHost(a.Host) {
			return nil, mux.ErrBadAddr
		}
		b = append(append(b, 3, byte(len(a.Host))), a.Host...)
	case 4:
		ip := net.ParseIP(a.Host).To16()
		if ip == nil {
			return nil, mux.ErrBadAddr
		}
		b = append(append(b, 4), ip...)
	default:
		return nil, mux.ErrBadAddr
	}
	return binary.BigEndian.AppendUint16(b, a.Port), nil
}

// splitAddr decodes an address and returns the bytes after it.
func splitAddr(b []byte) (mux.Addr, []byte, error) {
	if len(b) < 1 {
		return mux.Addr{}, nil, ErrBadPacket
	}
	var a mux.Addr
	a.ATYP = b[0]
	b = b[1:]
	switch a.ATYP {
	case 1:
		if len(b) < net.IPv4len {
			return a, nil, ErrBadPacket
		}
		a.Host = net.IP(b[:net.IPv4len]).String()
		b = b[net.IPv4len:]
	case 3:
		if len(b) < 1 || int(b[0]) == 0 || len(b) < 1+int(b[0]) {
			return a, nil, ErrBadPacket
		}
		a.Host = string(b[1 : 1+int(b[0])])
		if !validDomainHost(a.Host) {
			return a, nil, ErrBadPacket
		}
		b = b[1+int(b[0]):]
	case 4:
		if len(b) < net.IPv6len {
			return a, nil, ErrBadPacket
		}
		a.Host = net.IP(b[:net.IPv6len]).String()
		b = b[net.IPv6len:]
	default:
		return a, nil, ErrBadPacket
	}
	if len(b) < 2 {
		return a, nil, ErrBadPacket
	}
	a.Port = binary.BigEndian.Uint16(b)
	return a, b[2:], nil
}

// addrOfUDP converts a socket address to the wire form.
func addrOfUDP(u *net.UDPAddr) mux.Addr {
	if ip4 := u.IP.To4(); ip4 != nil {
		return mux.Addr{ATYP: 1, Host: ip4.String(), Port: uint16(u.Port)}
	}
	return mux.Addr{ATYP: 4, Host: u.IP.String(), Port: uint16(u.Port)}
}
