// Package handshake implements the protoM key agreement.
//
// Wire format of the two flights (version 5):
//
//	client: opening | rep_c(32) | frames
//	server: rep_s(32) | frames
//
// The opening is fresh for every connection, and its form and lengths come
// from the dialect (see dialect.NewOpening). Each flight's frames are one
// control frame (the hello), at a random position, and exactly
// ConnParams.JunkFrames (client) or JunkFramesS (server) junk frames, so a
// receiver knows where the flight ends and where session frames begin. The two
// counts are drawn independently, so the server's answer is not sized like the
// client's flight.
//
// Design:
//
//   - Both sides generate fresh X25519 keypairs. Public keys travel in the
//     clear as Elligator 2 representatives, which are uniform random
//     strings, and the opening is fresh random for every connection.
//   - Handshake frame keys mix the PSK with those public, per-connection
//     values, so no (key, nonce) pair ever repeats across connections. They
//     also authenticate the values: changing the opening or a representative
//     yields other keys and the hello no longer opens.
//   - Authentication is by a per-user PSK (pre-shared key) distributed
//     out of band; there are no certificates, no domains and no TLS.
//   - Forward secrecy: session keys are derived from the ephemeral Diffie-
//     Hellman secret mixed with the PSK. A later PSK compromise does not
//     decrypt recorded traffic, because the ephemeral secrets are gone.
//   - Replay protection combines a coarse clock with a server-side cache: a
//     hello is valid for MaxClockSkew around its timestamp, and the cache
//     (which survives restarts, see the transport package) remembers every
//     hello for as long as it can be valid.
//   - The server never transmits or confirms which user connected:
//     it simply answers from the correct PSK. To an observer all
//     handshakes look identical; the server tries each configured user's
//     key in turn (the design targets servers with up to ~20 users).
//
// Stranger handling: input that does not decode under any user key is not
// answered at all, and the transport layer handles every failure cause
// identically, so probing clients cannot distinguish "wrong password" from
// "not protoM".
package handshake

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"time"

	"github.com/dracula-q/protoM/internal/aead"
	"github.com/dracula-q/protoM/internal/dialect"
	"github.com/dracula-q/protoM/internal/elligator"
	"github.com/dracula-q/protoM/internal/frame"
	"github.com/dracula-q/protoM/internal/kdf"
)

// Version is the handshake version; both sides must match.
const Version uint16 = 5

const (
	// RepresentativeSize is the size of a clear ephemeral key on the wire.
	RepresentativeSize = 32

	// MaxFlight bounds one handshake flight. A real flight is at most about
	// 13 KiB: opening, representative, the hello and MaxJunkHS large junk
	// frames.
	MaxFlight = 16 << 10

	// MaxClockSkew is how far a hello's timestamp may be from the server's
	// clock, in either direction.
	MaxClockSkew = 10 * time.Minute
)

// User is a server-side user identity: a public (within the server) ID
// and a secret PSK. IDs and PSKs are provisioned out of band.
type User struct {
	ID  [8]byte
	PSK [32]byte
}

// Errors.
var (
	ErrNotHandshake = errors.New("handshake: peer does not speak protoM")
	ErrAuth         = errors.New("handshake: authentication failed")
	ErrReplay       = errors.New("handshake: replayed client hello")
	ErrVersion      = errors.New("handshake: unsupported protocol version")
	ErrProtocol     = errors.New("handshake: protocol violation")
	ErrStale        = errors.New("handshake: hello timestamp outside the allowed clock skew")

	// ErrIncomplete means the flight may still be valid but more bytes are
	// needed. It is the only non-terminal error.
	ErrIncomplete = errors.New("handshake: flight incomplete")
)

// IsReplayFunc reports whether a (representative, nonce, user) triple has
// been seen before, and records it. timestamp is the hello's Unix time, so
// the implementation knows how long the record must be kept.
type IsReplayFunc func(representative [32]byte, nonce [16]byte, user [8]byte, timestamp uint64) bool

// ClientHello is the first handshake message. Representative travels in the
// clear before the frame; all other fields are the frame payload.
type ClientHello struct {
	Representative [32]byte // client ephemeral, Elligator 2 encoded
	Nonce          [16]byte // connection nonce; seeds per-connection params
	UserID         [8]byte
	Version        uint16
	Timestamp      uint64 // client's Unix time, seconds
}

// ServerHello is the second handshake message. Representative travels in the
// clear before the frame; all other fields are the frame payload.
type ServerHello struct {
	Representative [32]byte // server ephemeral, Elligator 2 encoded
	Nonce          [16]byte
	Version        uint16
}

// Session is the established session material shared by both sides.
type Session struct {
	UserID  [8]byte // filled by the server; zero on the client
	KeyC2S  [32]byte
	KeyS2C  [32]byte
	BaseC2S [24]byte
	BaseS2C [24]byte
	// UDPSecret is the root of this session's UDP association keys.
	UDPSecret [32]byte
	// ConnParams are the per-connection frame parameters derived from
	// the client nonce; both endpoints compute the same values.
	ConnParams *dialect.ConnParams
}

// UDPDirection holds the keys of one direction of a UDP association.
type UDPDirection struct {
	Key    [32]byte
	Base   [24]byte
	TagKey [32]byte
}

// UDPKeys are the keys of one UDP association.
type UDPKeys struct {
	C2S, S2C UDPDirection
}

// UDPKeys derives an association's keys from this session. The bind ID is fresh
// per association, so two associations of a session never share keys.
func (s *Session) UDPKeys(bindID [8]byte) UDPKeys {
	p := kdf.Sequence("udp/v1", s.UDPSecret[:], bindID[:], 32, 24, 32, 32, 24, 32)
	var k UDPKeys
	copy(k.C2S.Key[:], p[0])
	copy(k.C2S.Base[:], p[1])
	copy(k.C2S.TagKey[:], p[2])
	copy(k.S2C.Key[:], p[3])
	copy(k.S2C.Base[:], p[4])
	copy(k.S2C.TagKey[:], p[5])
	return k
}

// CipherC2S returns the client-to-server session cipher.
func (s *Session) CipherC2S() (*aead.Cipher, error) { return aead.New(s.KeyC2S[:], s.BaseC2S) }

// CipherS2C returns the server-to-client session cipher.
func (s *Session) CipherS2C() (*aead.Cipher, error) { return aead.New(s.KeyS2C[:], s.BaseS2C) }

// WriterC2S returns a session-phase frame writer for the client side.
func (s *Session) WriterC2S(d *dialect.Dialect) (*frame.Writer, error) {
	c, err := s.CipherC2S()
	if err != nil {
		return nil, err
	}
	return frame.NewSessionWriter(d, s.ConnParams, c), nil
}

// ReaderC2S returns a session-phase frame reader for the server side.
func (s *Session) ReaderC2S(d *dialect.Dialect) (*frame.Reader, error) {
	c, err := s.CipherC2S()
	if err != nil {
		return nil, err
	}
	return frame.NewReader(d, c), nil
}

// WriterS2C / ReaderS2C are the mirror images for the server-to-client
// direction.
func (s *Session) WriterS2C(d *dialect.Dialect) (*frame.Writer, error) {
	c, err := s.CipherS2C()
	if err != nil {
		return nil, err
	}
	return frame.NewSessionWriter(d, s.ConnParams, c), nil
}

func (s *Session) ReaderS2C(d *dialect.Dialect) (*frame.Reader, error) {
	c, err := s.CipherS2C()
	if err != nil {
		return nil, err
	}
	return frame.NewReader(d, c), nil
}

// ---- wire encoding of the hello payloads ----

const (
	clientHelloSize = 16 + 8 + 2 + 8
	serverHelloSize = 16 + 2
)

func marshalClientHello(h *ClientHello) []byte {
	buf := make([]byte, 0, clientHelloSize)
	buf = append(buf, h.Nonce[:]...)
	buf = append(buf, h.UserID[:]...)
	buf = binary.LittleEndian.AppendUint16(buf, h.Version)
	return binary.LittleEndian.AppendUint64(buf, h.Timestamp)
}

func unmarshalClientHello(b []byte) (*ClientHello, error) {
	if len(b) != clientHelloSize {
		return nil, ErrProtocol
	}
	h := new(ClientHello)
	copy(h.Nonce[:], b[0:16])
	copy(h.UserID[:], b[16:24])
	h.Version = binary.LittleEndian.Uint16(b[24:])
	h.Timestamp = binary.LittleEndian.Uint64(b[26:])
	return h, nil
}

func marshalServerHello(h *ServerHello) []byte {
	buf := make([]byte, 0, serverHelloSize)
	buf = append(buf, h.Nonce[:]...)
	return binary.LittleEndian.AppendUint16(buf, h.Version)
}

func unmarshalServerHello(b []byte) (*ServerHello, error) {
	if len(b) != serverHelloSize {
		return nil, ErrProtocol
	}
	h := new(ServerHello)
	copy(h.Nonce[:], b[0:16])
	h.Version = binary.LittleEndian.Uint16(b[16:])
	return h, nil
}

// ---- handshake-phase frame ciphers ----

// hsCipherC2S derives the client-to-server frame cipher of one connection.
// The fresh representative makes (key, nonce) unique per connection, and
// mixing in the opening and the representative authenticates both.
func hsCipherC2S(d *dialect.Dialect, u *User, opening []byte, repC [32]byte) (*aead.Cipher, error) {
	return hsCipher("hs-frame-c2s", d, u, opening, repC[:])
}

// hsCipherS2C derives the server-to-client frame cipher of one connection,
// bound to both representatives.
func hsCipherS2C(d *dialect.Dialect, u *User, repC, repS [32]byte) (*aead.Cipher, error) {
	return hsCipher("hs-frame-s2c", d, u, repC[:], repS[:])
}

func hsCipher(domain string, d *dialect.Dialect, u *User, a, b []byte) (*aead.Cipher, error) {
	// Within one server this concatenation is unambiguous: the epoch is
	// pinned by the fixed-size binding, b has a fixed size, and an opening's
	// own first bytes determine its length.
	salt := make([]byte, 0, len(d.Epoch)+16+len(a)+len(b))
	salt = append(salt, d.Epoch...)
	salt = append(salt, d.Binding()...)
	salt = append(salt, a...)
	salt = append(salt, b...)
	parts := kdf.Sequence(domain, u.PSK[:], salt, 32, 24)
	var base [24]byte
	copy(base[:], parts[1])
	return aead.New(parts[0], base)
}

// flightScan walks the frames of one flight. It resumes where it stopped,
// so feeding it a growing buffer never re-decrypts a frame.
type flightScan struct {
	r    *frame.Reader
	off  int // offset of the next undecoded frame
	junk int // junk frames seen
	want int // junk frames expected; -1 until the hello is seen
}

func newFlightScan(r *frame.Reader, off int) *flightScan {
	return &flightScan{r: r, off: off, want: -1}
}

// advance consumes the frames available in buf. It returns nil once the
// flight is complete, with off at the first byte after it, ErrIncomplete if
// more bytes are needed, and any other error if the flight is invalid.
// onHello handles the control frame and returns the expected junk count.
func (s *flightScan) advance(buf []byte, onHello func(payload []byte) (int, error)) error {
	for s.want < 0 || s.junk < s.want {
		hl := s.r.HeaderLen()
		if len(buf)-s.off < hl {
			return ErrIncomplete
		}
		total, err := s.r.FrameLen(buf[s.off : s.off+hl])
		if err != nil {
			return ErrNotHandshake
		}
		if s.off+total > MaxFlight {
			return ErrNotHandshake
		}
		if len(buf)-s.off < total {
			return ErrIncomplete
		}
		f, err := s.r.Decode(buf[s.off : s.off+total])
		if err != nil {
			return ErrNotHandshake
		}
		s.off += total

		switch {
		case f.IsJunk():
			s.junk++
			if s.junk > dialect.MaxJunkHS {
				return ErrProtocol
			}
		case f.StreamID == frame.StreamControl && s.want < 0:
			s.want, err = onHello(f.Payload)
			if err != nil {
				return err
			}
		default:
			return ErrProtocol
		}
		if s.want >= 0 && s.junk > s.want {
			return ErrProtocol
		}
	}
	return nil
}

// ClientInitiation is the client side of an in-flight handshake.
type ClientInitiation struct {
	Wire    []byte // bytes to send: opening, representative, hello, junk
	Keypair *elligator.Keypair
	Nonce   [16]byte
	Hello   *ClientHello
}

// encodeFlight frames a hello and n junk frames, with the hello at a random
// position so that a flight's first frame has no fixed size.
func encodeFlight(wire []byte, w *frame.Writer, hello []byte, n int) ([]byte, error) {
	var b [1]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	at := int(b[0]) % (n + 1)
	for i := 0; i <= n; i++ {
		var f []byte
		var err error
		if i == at {
			f, err = w.Encode(frame.StreamControl, 0, hello, -1)
		} else {
			f, err = w.EncodeJunk()
		}
		if err != nil {
			return nil, err
		}
		wire = append(wire, f...)
	}
	return wire, nil
}

// ClientInitiate builds the first flight: a fresh opening, the client's
// representative, and the hello frame among junk frames sampled from the
// connection's parameters.
func ClientInitiate(d *dialect.Dialect, user User, rng io.Reader) (*ClientInitiation, error) {
	return clientInitiateAt(d, user, rng, time.Now())
}

func clientInitiateAt(d *dialect.Dialect, user User, rng io.Reader, now time.Time) (*ClientInitiation, error) {
	kp, err := elligator.GenerateKeypair(rng)
	if err != nil {
		return nil, err
	}
	var nonce [16]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, err
	}
	opening, err := d.NewOpening(rand.Reader)
	if err != nil {
		return nil, err
	}

	hello := &ClientHello{
		Representative: kp.Representative,
		Nonce:          nonce,
		UserID:         user.ID,
		Version:        Version,
		Timestamp:      uint64(now.Unix()),
	}

	c2s, err := hsCipherC2S(d, &user, opening, kp.Representative)
	if err != nil {
		return nil, err
	}
	w := frame.NewHandshakeWriter(d, c2s)
	wire := append(opening, kp.Representative[:]...)
	wire, err = encodeFlight(wire, w, marshalClientHello(hello), d.ConnectionParams(nonce).JunkFrames)
	if err != nil {
		return nil, err
	}

	return &ClientInitiation{
		Wire:    wire,
		Keypair: kp,
		Nonce:   nonce,
		Hello:   hello,
	}, nil
}

// ServerResult is the server side of a completed handshake.
type ServerResult struct {
	User     User   // credential that authenticated the flight
	Wire     []byte // bytes to send: representative, server hello, junk
	Session  *Session
	Hello    *ClientHello
	Leftover []byte // bytes received after the client's flight: session data
}

// ServerFlight incrementally authenticates one connection's first flight.
//
// A user stays a candidate until a frame fails under that user's keys, so
// each frame is opened at most once per user however the bytes are split
// across reads: a peer sending tiny writes cannot multiply the work.
type ServerFlight struct {
	d        *dialect.Dialect
	users    []User
	isReplay IsReplayFunc
	rng      io.Reader

	buf        []byte
	repC       [32]byte
	started    bool
	candidates []*flightCandidate
	reason     error // why the last candidates failed
	err        error // terminal outcome
}

type flightCandidate struct {
	user  *User
	scan  *flightScan
	hello *ClientHello
}

// NewServerFlight starts authenticating a connection's first flight.
func NewServerFlight(d *dialect.Dialect, users []User, isReplay IsReplayFunc, rng io.Reader) *ServerFlight {
	sf := &ServerFlight{d: d, users: users, isReplay: isReplay, rng: rng}
	if len(users) == 0 {
		sf.err = ErrAuth
	}
	return sf
}

// Feed adds received bytes. It returns ErrIncomplete if more are needed, a
// result on success, and any other error on failure; both outcomes are
// final. Every failure (unknown user, garbage, replay, stale timestamp, bad
// version) must get the same reaction from the transport.
func (sf *ServerFlight) Feed(p []byte) (*ServerResult, error) {
	if sf.err != nil {
		return nil, sf.err
	}
	sf.buf = append(sf.buf, p...)

	if !sf.started {
		if err := sf.start(); err != nil {
			return nil, sf.fail(err)
		}
		if !sf.started {
			return nil, ErrIncomplete
		}
	}

	live := sf.candidates[:0]
	for _, c := range sf.candidates {
		err := c.scan.advance(sf.buf, func(payload []byte) (int, error) {
			return c.onHello(sf.d, payload, time.Now())
		})
		switch {
		case err == nil:
			res, rerr := sf.complete(c)
			if rerr != nil {
				return nil, sf.fail(rerr)
			}
			sf.err = ErrProtocol // the flight is consumed
			return res, nil
		case errors.Is(err, ErrIncomplete):
			live = append(live, c)
		case !errors.Is(err, ErrNotHandshake) && !errors.Is(err, ErrAuth):
			sf.reason = err
		}
	}
	sf.candidates = live
	if len(live) == 0 || len(sf.buf) >= MaxFlight {
		if sf.reason != nil {
			return nil, sf.fail(sf.reason)
		}
		return nil, sf.fail(ErrAuth)
	}
	return nil, ErrIncomplete
}

func (sf *ServerFlight) fail(err error) error {
	sf.err = err
	sf.buf, sf.candidates = nil, nil
	return err
}

// start parses the clear part of the flight once it has arrived and derives
// each user's keys for this connection.
func (sf *ServerFlight) start() error {
	if len(sf.buf) < dialect.OpeningProbe {
		return nil
	}
	pl := sf.d.OpeningLen(sf.buf)
	if len(sf.buf) < pl+RepresentativeSize {
		return nil
	}
	opening := sf.buf[:pl]
	if !sf.d.ValidOpening(opening) {
		return ErrNotHandshake
	}
	copy(sf.repC[:], sf.buf[pl:])
	sf.candidates = make([]*flightCandidate, 0, len(sf.users))
	for i := range sf.users {
		c2s, err := hsCipherC2S(sf.d, &sf.users[i], opening, sf.repC)
		if err != nil {
			return err
		}
		sf.candidates = append(sf.candidates, &flightCandidate{
			user: &sf.users[i],
			scan: newFlightScan(frame.NewReader(sf.d, c2s), pl+RepresentativeSize),
		})
	}
	sf.started = true
	return nil
}

// onHello validates a decrypted hello under this candidate's keys.
func (c *flightCandidate) onHello(d *dialect.Dialect, payload []byte, now time.Time) (int, error) {
	h, err := unmarshalClientHello(payload)
	if err != nil {
		return 0, err
	}
	if h.UserID != c.user.ID {
		// Opened under this PSK but names another user.
		return 0, ErrAuth
	}
	if h.Version != Version {
		return 0, ErrVersion
	}
	if skew := now.Sub(time.Unix(int64(h.Timestamp), 0)); skew > MaxClockSkew || skew < -MaxClockSkew {
		return 0, ErrStale
	}
	c.hello = h
	return d.ConnectionParams(h.Nonce).JunkFrames, nil
}

// complete builds the server's flight for an authenticated client flight.
func (sf *ServerFlight) complete(c *flightCandidate) (*ServerResult, error) {
	hello := c.hello
	hello.Representative = sf.repC
	if sf.isReplay != nil && sf.isReplay(hello.Representative, hello.Nonce, hello.UserID, hello.Timestamp) {
		return nil, ErrReplay
	}

	d := sf.d
	kp, err := elligator.GenerateKeypair(sf.rng)
	if err != nil {
		return nil, err
	}
	dh, err := kp.ECDH(hello.Representative)
	if err != nil {
		return nil, err
	}

	session, err := deriveSession(dh, c.user.PSK[:], d, hello.Representative, hello.Nonce, kp.Representative, kpNonce(kp), hello.UserID)
	if err != nil {
		return nil, err
	}

	serverHello := &ServerHello{
		Representative: kp.Representative,
		Nonce:          kpNonce(kp),
		Version:        Version,
	}

	s2c, err := hsCipherS2C(d, c.user, hello.Representative, kp.Representative)
	if err != nil {
		return nil, err
	}
	w := frame.NewHandshakeWriter(d, s2c)
	wire, err := encodeFlight(append([]byte(nil), kp.Representative[:]...), w,
		marshalServerHello(serverHello), session.ConnParams.JunkFramesS)
	if err != nil {
		return nil, err
	}

	return &ServerResult{
		User:     *c.user,
		Wire:     wire,
		Session:  session,
		Hello:    hello,
		Leftover: append([]byte(nil), sf.buf[c.scan.off:]...),
	}, nil
}

// ServerRespond processes a client's first flight delivered in one piece.
// ErrIncomplete means the flight ended early.
func ServerRespond(d *dialect.Dialect, users []User, isReplay IsReplayFunc, msg1 []byte, rng io.Reader) (*ServerResult, error) {
	return NewServerFlight(d, users, isReplay, rng).Feed(msg1)
}

// kpNonce derives the server's hello nonce from its keypair entropy,
// keeping the message compact and random-looking.
func kpNonce(kp *elligator.Keypair) [16]byte {
	var n [16]byte
	copy(n[:], kdf.Derive("hs-nonce", kp.PrivateKey[:], nil, 16))
	return n
}

// ClientFinish processes the server's flight and completes the client's
// session material. It returns how many bytes of msg2 the flight used; any
// bytes after that are session data. ErrIncomplete means more bytes are
// needed, so the caller may call it again with a longer msg2.
func ClientFinish(d *dialect.Dialect, user User, init *ClientInitiation, msg2 []byte) (*Session, int, error) {
	if len(msg2) < RepresentativeSize {
		return nil, 0, ErrIncomplete
	}
	var repS [32]byte
	copy(repS[:], msg2)

	s2c, err := hsCipherS2C(d, &user, init.Hello.Representative, repS)
	if err != nil {
		return nil, 0, err
	}
	var h *ServerHello
	scan := newFlightScan(frame.NewReader(d, s2c), RepresentativeSize)
	err = scan.advance(msg2, func(payload []byte) (int, error) {
		var uerr error
		if h, uerr = unmarshalServerHello(payload); uerr != nil {
			return 0, uerr
		}
		if h.Version != Version {
			return 0, ErrVersion
		}
		return d.ConnectionParams(init.Nonce).JunkFramesS, nil
	})
	if err != nil {
		return nil, 0, err
	}

	dh, err := init.Keypair.ECDH(repS)
	if err != nil {
		return nil, 0, err
	}
	session, err := deriveSession(dh, user.PSK[:], d, init.Hello.Representative, init.Hello.Nonce,
		repS, h.Nonce, user.ID)
	if err != nil {
		return nil, 0, err
	}
	return session, scan.off, nil
}

// deriveSession computes the shared session material.
func deriveSession(dh, psk []byte, d *dialect.Dialect,
	clientRep [32]byte, clientNonce [16]byte,
	serverRep [32]byte, serverNonce [16]byte,
	userID [8]byte) (*Session, error) {

	ikm := make([]byte, 0, len(dh)+len(psk))
	ikm = append(ikm, dh...)
	ikm = append(ikm, psk...)

	salt := make([]byte, 0, 32+16+32+16+16)
	salt = append(salt, clientRep[:]...)
	salt = append(salt, clientNonce[:]...)
	salt = append(salt, serverRep[:]...)
	salt = append(salt, serverNonce[:]...)
	salt = append(salt, d.Binding()...)

	parts := kdf.Sequence("session/v1", ikm, salt, 32, 32, 24, 24, 32)

	s := &Session{UserID: userID}
	copy(s.KeyC2S[:], parts[0])
	copy(s.KeyS2C[:], parts[1])
	copy(s.BaseC2S[:], parts[2])
	copy(s.BaseS2C[:], parts[3])
	copy(s.UDPSecret[:], parts[4])
	s.ConnParams = d.ConnectionParams(clientNonce)
	return s, nil
}
