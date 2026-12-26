package handshake

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/dracula-q/protoM/internal/aead"
	"github.com/dracula-q/protoM/internal/dialect"
	"github.com/dracula-q/protoM/internal/frame"
)

func randomUser(t *testing.T) User {
	t.Helper()
	var u User
	if _, err := rand.Read(u.ID[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(u.PSK[:]); err != nil {
		t.Fatal(err)
	}
	return u
}

func randomDialect(t *testing.T, epoch string) *dialect.Dialect {
	t.Helper()
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		t.Fatal(err)
	}
	return dialect.FromServerSecret(secret, epoch)
}

// runHandshake performs a full exchange and returns both sessions.
func runHandshake(t *testing.T, d *dialect.Dialect, users []User, user User) (*Session, *Session) {
	t.Helper()
	init, err := ClientInitiate(d, user, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	res, err := ServerRespond(d, users, nil, init.Wire, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client, used, err := ClientFinish(d, user, init, res.Wire)
	if err != nil {
		t.Fatal(err)
	}
	if used != len(res.Wire) {
		t.Fatalf("flight used %d of %d bytes", used, len(res.Wire))
	}
	return client, res.Session
}

func TestFullFlow(t *testing.T) {
	user := randomUser(t)
	users := []User{randomUser(t), user, randomUser(t)}
	d := randomDialect(t, "full-flow")

	client, server := runHandshake(t, d, users, user)

	if client.KeyC2S != server.KeyC2S || client.KeyS2C != server.KeyS2C ||
		client.BaseC2S != server.BaseC2S || client.BaseS2C != server.BaseS2C ||
		client.UDPSecret != server.UDPSecret {
		t.Fatal("session keys differ between endpoints")
	}
	if server.UserID != user.ID {
		t.Fatal("server identified the wrong user")
	}
	if client.ConnParams == nil || server.ConnParams == nil ||
		client.ConnParams.Window != server.ConnParams.Window {
		t.Fatal("connection parameters differ between endpoints")
	}
}

func TestSessionFramesAfterHandshake(t *testing.T) {
	user := randomUser(t)
	d := randomDialect(t, "post-hs")
	client, server := runHandshake(t, d, []User{user}, user)

	// Client -> server.
	cw, err := client.WriterC2S(d)
	if err != nil {
		t.Fatal(err)
	}
	sr, err := server.ReaderC2S(d)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := cw.Encode(5, frame.FlagFIN, []byte("session payload"), -1)
	if err != nil {
		t.Fatal(err)
	}
	got, err := sr.Decode(wire)
	if err != nil {
		t.Fatal(err)
	}
	if got.StreamID != 5 || string(got.Payload) != "session payload" || got.Flags&frame.FlagFIN == 0 {
		t.Fatalf("session frame corrupted: %+v", got)
	}

	// Server -> client.
	sw, err := server.WriterS2C(d)
	if err != nil {
		t.Fatal(err)
	}
	cr, err := client.ReaderS2C(d)
	if err != nil {
		t.Fatal(err)
	}
	wire, err = sw.Encode(5, 0, []byte("reply"), -1)
	if err != nil {
		t.Fatal(err)
	}
	got, err = cr.Decode(wire)
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Payload) != "reply" {
		t.Fatalf("reply corrupted: %q", got.Payload)
	}
}

func TestWrongPSKRejected(t *testing.T) {
	user := randomUser(t)
	d := randomDialect(t, "wrong-psk")
	init, err := ClientInitiate(d, user, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	others := []User{randomUser(t), randomUser(t)}
	if _, err := ServerRespond(d, others, nil, init.Wire, rand.Reader); err == nil {
		t.Fatal("handshake accepted with wrong PSK")
	}
}

func TestGarbageIsStranger(t *testing.T) {
	user := randomUser(t)
	d := randomDialect(t, "garbage")
	for _, n := range []int{1, 10, 64, 300, 4096} {
		buf := make([]byte, n)
		rand.Read(buf)
		if _, err := ServerRespond(d, []User{user}, nil, buf, rand.Reader); err == nil {
			t.Fatalf("garbage of %d bytes accepted", n)
		}
	}
}

func TestEmptyServerUserList(t *testing.T) {
	d := randomDialect(t, "empty")
	if _, err := ServerRespond(d, nil, nil, []byte("x"), rand.Reader); err == nil {
		t.Fatal("empty user list must fail")
	}
}

func TestReplayRejected(t *testing.T) {
	user := randomUser(t)
	d := randomDialect(t, "replay")
	init, err := ClientInitiate(d, user, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	replay := func(rep [32]byte, nonce [16]byte, uid [8]byte, ts uint64) bool { return true }
	if _, err := ServerRespond(d, []User{user}, replay, init.Wire, rand.Reader); err != ErrReplay {
		t.Fatalf("replay not rejected: %v", err)
	}
}

func TestFreshKeysPerRun(t *testing.T) {
	user := randomUser(t)
	d := randomDialect(t, "fresh")
	a, _ := runHandshake(t, d, []User{user}, user)
	b, _ := runHandshake(t, d, []User{user}, user)
	if a.KeyC2S == b.KeyC2S {
		t.Fatal("two handshakes produced identical session material")
	}
}

func TestCrossServerIsolation(t *testing.T) {
	// Same user PSK, different dialect secrets: the flights must not be
	// accepted by the other server.
	user := randomUser(t)
	d1 := randomDialect(t, "iso-1")
	d2 := randomDialect(t, "iso-2")
	init, err := ClientInitiate(d1, user, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ServerRespond(d2, []User{user}, nil, init.Wire, rand.Reader); err == nil {
		t.Fatal("flight accepted by a server with a different dialect")
	}
}

func TestEpochIsolation(t *testing.T) {
	// Same secret, different epochs: dialects differ, flights must fail.
	user := randomUser(t)
	var secret [32]byte
	rand.Read(secret[:])
	dOld := dialect.FromServerSecret(secret, "epoch-old")
	dNew := dialect.FromServerSecret(secret, "epoch-new")
	init, err := ClientInitiate(dOld, user, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ServerRespond(dNew, []User{user}, nil, init.Wire, rand.Reader); err == nil {
		t.Fatal("flight accepted across epochs")
	}
}

// flightCipher rebuilds the client's frame cipher from a real flight, so
// tests can craft frames under the keys of that exact connection.
func flightCipher(t *testing.T, d *dialect.Dialect, user User, wire []byte) (clear []byte, c *aead.Cipher) {
	t.Helper()
	pl := d.OpeningLen(wire)
	var rep [32]byte
	copy(rep[:], wire[pl:])
	c, err := hsCipherC2S(d, &user, wire[:pl], rep)
	if err != nil {
		t.Fatal(err)
	}
	return wire[:pl+RepresentativeSize], c
}

func TestJunkBeforeHello(t *testing.T) {
	// The flight's junk count is fixed but its order is not: junk may come
	// ahead of the hello, and the server must skip it.
	user := randomUser(t)
	d := randomDialect(t, "junk-first")

	init, err := ClientInitiate(d, user, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clear, c2s := flightCipher(t, d, user, init.Wire)

	n := d.ConnectionParams(init.Nonce).JunkFrames
	before := (n + 1) / 2
	w := frame.NewHandshakeWriter(d, c2s)
	wire := append([]byte(nil), clear...)
	for i := 0; i < before; i++ {
		j, err := w.EncodeJunk()
		if err != nil {
			t.Fatal(err)
		}
		wire = append(wire, j...)
	}
	helloWire, err := w.Encode(frame.StreamControl, 0, marshalClientHello(init.Hello), -1)
	if err != nil {
		t.Fatal(err)
	}
	wire = append(wire, helloWire...)
	for i := before; i < n; i++ {
		j, err := w.EncodeJunk()
		if err != nil {
			t.Fatal(err)
		}
		wire = append(wire, j...)
	}

	res, err := ServerRespond(d, []User{user}, nil, wire, rand.Reader)
	if err != nil {
		t.Fatalf("junk-first flight rejected: %v", err)
	}
	client, _, err := ClientFinish(d, user, init, res.Wire)
	if err != nil {
		t.Fatal(err)
	}
	if client.KeyC2S != res.Session.KeyC2S {
		t.Fatal("session mismatch with junk-first flight")
	}
}

func TestVersionMismatchRejected(t *testing.T) {
	user := randomUser(t)
	d := randomDialect(t, "version")

	// Craft a hello with an unsupported version under the right keys.
	init, err := ClientInitiate(d, user, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clear, c2s := flightCipher(t, d, user, init.Wire)
	hello := *init.Hello
	hello.Version = Version + 1
	w := frame.NewHandshakeWriter(d, c2s)
	f, err := w.Encode(frame.StreamControl, 0, marshalClientHello(&hello), -1)
	if err != nil {
		t.Fatal(err)
	}
	wire := append(append([]byte(nil), clear...), f...)
	if _, err := ServerRespond(d, []User{user}, nil, wire, rand.Reader); err != ErrVersion {
		t.Fatalf("version mismatch not rejected: %v", err)
	}
}

// TestFlightHasNoStableBytes is the regression test for the deterministic
// handshake keys: the same (key, nonce) on every connection made the
// ciphertext of constant hello fields repeat at fixed offsets, identifying
// the user across connections and IP addresses.
func TestFlightHasNoStableBytes(t *testing.T) {
	for di := 0; di < 8; di++ {
		d := randomDialect(t, "stable")
		user := randomUser(t)
		var flights [][]byte
		minLen := 1 << 30
		for i := 0; i < 64; i++ {
			init, err := ClientInitiate(d, user, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			flights = append(flights, init.Wire)
			minLen = min(minLen, len(init.Wire))
		}
		for off := 0; off < minLen; off++ {
			same := true
			for _, f := range flights[1:] {
				if f[off] != flights[0][off] {
					same = false
					break
				}
			}
			if same {
				t.Fatalf("%s: byte at offset %d is identical across 64 connections", d, off)
			}
		}
	}
}

// TestHandshakeNoncesNeverRepeat checks the cause directly: two connections
// of one user must not share a keystream.
func TestHandshakeNoncesNeverRepeat(t *testing.T) {
	d := randomDialect(t, "keystream")
	user := randomUser(t)
	a, err := ClientInitiate(d, user, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ClientInitiate(d, user, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, ca := flightCipher(t, d, user, a.Wire)
	_, cb := flightCipher(t, d, user, b.Wire)
	pt := make([]byte, 64)
	if bytes.Equal(ca.Seal(0, pt, nil), cb.Seal(0, pt, nil)) {
		t.Fatal("two connections share a handshake key and nonce")
	}
}

func TestClearBytesAreAuthenticated(t *testing.T) {
	// Changing the opening or the representative changes the frame keys, so
	// the hello never opens. Under wrong keys the unmasked length is random:
	// the outcome is either a failure or a wait for bytes that never help.
	user := randomUser(t)
	d := randomDialect(t, "clear-auth")
	init, err := ClientInitiate(d, user, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pl := d.OpeningLen(init.Wire)
	for _, off := range []int{0, pl - 1, pl, pl + RepresentativeSize - 1} {
		bad := append([]byte(nil), init.Wire...)
		bad[off] ^= 1
		if _, err := ServerRespond(d, []User{user}, nil, bad, rand.Reader); err == nil {
			t.Fatalf("flight with byte %d changed was accepted", off)
		}
	}
	res, err := ServerRespond(d, []User{user}, nil, init.Wire, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, off := range []int{0, RepresentativeSize - 1} {
		bad := append([]byte(nil), res.Wire...)
		bad[off] ^= 1
		if _, _, err := ClientFinish(d, user, init, bad); err == nil {
			t.Fatalf("server flight with byte %d changed was accepted", off)
		}
	}
}

func TestStaleTimestampRejected(t *testing.T) {
	user := randomUser(t)
	d := randomDialect(t, "clock")
	now := time.Now()
	cases := []struct {
		offset time.Duration
		ok     bool
	}{
		{0, true},
		{MaxClockSkew - time.Minute, true},
		{-MaxClockSkew + time.Minute, true},
		{MaxClockSkew + time.Minute, false},
		{-MaxClockSkew - time.Minute, false},
		{-24 * time.Hour, false},
	}
	for _, c := range cases {
		init, err := clientInitiateAt(d, user, rand.Reader, now.Add(c.offset))
		if err != nil {
			t.Fatal(err)
		}
		_, err = ServerRespond(d, []User{user}, nil, init.Wire, rand.Reader)
		if c.ok && err != nil {
			t.Fatalf("offset %v rejected: %v", c.offset, err)
		}
		if !c.ok && err != ErrStale {
			t.Fatalf("offset %v: got %v, want ErrStale", c.offset, err)
		}
	}
}

// TestFlightsInAnySplit feeds both flights in pieces, as TCP may deliver
// them, and checks that session bytes after a flight are not lost. An early version took
// the first decodable hello as the end of the flight, so a late junk frame
// reached the session reader and killed the connection.
func TestFlightsInAnySplit(t *testing.T) {
	users := []User{randomUser(t), randomUser(t), randomUser(t)}
	user := users[1]
	trailer := []byte("session bytes right after the flight")
	for _, chunk := range []int{1, 2, 7, 64, 536, 1460} {
		d := randomDialect(t, "split")
		init, err := ClientInitiate(d, user, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		// Client flight to the server, in pieces.
		sf := NewServerFlight(d, users, nil, rand.Reader)
		stream := append(append([]byte(nil), init.Wire...), trailer...)
		var res *ServerResult
		fed := 0
		for res == nil {
			if fed >= len(stream) {
				t.Fatalf("chunk %d: flight never completed", chunk)
			}
			n := min(chunk, len(stream)-fed)
			r, err := sf.Feed(stream[fed : fed+n])
			fed += n
			if err != nil && !errors.Is(err, ErrIncomplete) {
				t.Fatalf("chunk %d: %v", chunk, err)
			}
			res = r
		}
		if got := append(res.Leftover, stream[fed:]...); !bytes.Equal(got, trailer) {
			t.Fatalf("chunk %d: server lost session bytes: %q", chunk, got)
		}

		// Server flight to the client, in pieces.
		stream = append(append([]byte(nil), res.Wire...), trailer...)
		var buf []byte
		var client *Session
		used := 0
		for client == nil {
			n := min(chunk, len(stream)-len(buf))
			if n == 0 {
				t.Fatalf("chunk %d: server flight never completed", chunk)
			}
			buf = stream[:len(buf)+n]
			client, used, err = ClientFinish(d, user, init, buf)
			if err != nil && !errors.Is(err, ErrIncomplete) {
				t.Fatalf("chunk %d: %v", chunk, err)
			}
		}
		if used != len(res.Wire) {
			t.Fatalf("chunk %d: client flight ended at %d, want %d", chunk, used, len(res.Wire))
		}
		if client.KeyC2S != res.Session.KeyC2S {
			t.Fatalf("chunk %d: keys differ", chunk)
		}
	}
}

func TestReplayedFlightReachesCacheOnce(t *testing.T) {
	// A flight fed in pieces must consult the replay cache exactly once:
	// a second lookup would report the connection's own hello as a replay.
	user := randomUser(t)
	d := randomDialect(t, "once")
	init, err := ClientInitiate(d, user, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	replay := func(rep [32]byte, nonce [16]byte, uid [8]byte, ts uint64) bool {
		calls++
		if rep != init.Hello.Representative || nonce != init.Nonce || uid != user.ID || ts != init.Hello.Timestamp {
			t.Fatal("replay cache got the wrong identity")
		}
		return false
	}
	sf := NewServerFlight(d, []User{user}, replay, rand.Reader)
	var res *ServerResult
	for i := 0; i < len(init.Wire) && res == nil; i++ {
		res, _ = sf.Feed(init.Wire[i : i+1])
	}
	if res == nil || calls != 1 {
		t.Fatalf("result %v, replay lookups %d", res != nil, calls)
	}
}
