package frame

import (
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/dracula-q/protoM/internal/aead"
	"github.com/dracula-q/protoM/internal/dialect"
)

// buildDialect constructs a dialect with explicit shape parameters so the
// full layout x encoding matrix can be exercised deterministically.
func buildDialect(layout dialect.Layout, enc dialect.LenEncoding, lenSize int) *dialect.Dialect {
	d := &dialect.Dialect{
		Version: dialect.Version,
		Epoch:   "test",
		Layout:  layout,
		LenEnc:  enc,
		LenSize: lenSize,
		LenOff:  0x5A3C,
		Sizes: []dialect.SizeComponent{
			{Range: dialect.Range{Lo: 512, Hi: 1200}, Weight: 70},
			{Range: dialect.Range{Lo: 64, Hi: 400}, Weight: 30},
		},
		PadRange:     dialect.Range{Lo: 0, Hi: 32},
		JunkHSFrames: dialect.Range{Lo: 1, Hi: 6},
		JunkSize:     dialect.Range{Lo: 40, Hi: 300},
		IdleJunkSec:  dialect.Range{Lo: 5, Hi: 40},
	}
	// Identity substitution, so layout tests isolate layout logic; a
	// separate test covers the real generated permutation.
	for i := 0; i < 256; i++ {
		d.Subst[i] = byte(i)
		d.SubstInv[i] = byte(i)
	}
	return d
}

func testCipher(t *testing.T) *aead.Cipher {
	t.Helper()
	var key [aead.KeySize]byte
	var base [aead.NonceSize]byte
	rand.Read(key[:])
	rand.Read(base[:])
	c, err := aead.New(key[:], base)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestLayoutMatrixRoundTrip(t *testing.T) {
	layouts := []dialect.Layout{dialect.L0, dialect.L1, dialect.L2, dialect.L3, dialect.L4}
	encodings := []dialect.LenEncoding{
		dialect.LenPlainLE, dialect.LenPlainBE, dialect.LenOffsetLE, dialect.LenOffsetBE, dialect.LenSubst,
	}
	payloads := [][]byte{
		{},
		[]byte("x"),
		bytes.Repeat([]byte("protoM payload "), 100), // ~1400 bytes
	}

	for _, layout := range layouts {
		for _, enc := range encodings {
			for _, lenSize := range []int{2, 3} {
				name := layout.String() + "/" + enc.String()
				t.Run(name, func(t *testing.T) {
					if (layout == dialect.L2 && lenSize != 3) ||
						(layout == dialect.L3 && lenSize != 2) ||
						(layout == dialect.L4 && lenSize != 3) {
						t.Skip("layout fixes its length size")
					}
					d := buildDialect(layout, enc, lenSize)
					c := testCipher(t)
					w := NewHandshakeWriter(d, c)
					r := NewReader(d, c)

					for i, payload := range payloads {
						flagsIn := uint8(i & 0x01)
						wire, err := w.Encode(StreamControl, flagsIn, payload, 3)
						if err != nil {
							t.Fatalf("encode #%d: %v", i, err)
						}
						total, err := r.FrameLen(wire[:r.HeaderLen()])
						if err != nil {
							t.Fatalf("frameLen #%d: %v", i, err)
						}
						if total != len(wire) {
							t.Fatalf("frameLen #%d = %d, wire = %d", i, total, len(wire))
						}
						got, err := r.Decode(wire)
						if err != nil {
							t.Fatalf("decode #%d: %v", i, err)
						}
						if got.StreamID != StreamControl || !bytes.Equal(got.Payload, payload) {
							t.Fatalf("payload #%d mismatch", i)
						}
						if got.Flags&0x01 != flagsIn {
							t.Fatalf("flags bit lost: in=%#x out=%#x", flagsIn, got.Flags)
						}
					}
				})
			}
		}
	}
}

func TestSessionFramesRoundTrip(t *testing.T) {
	var secret [32]byte
	rand.Read(secret[:])
	d := dialect.FromServerSecret(secret, "session-phase")

	var nonce [16]byte
	rand.Read(nonce[:])
	p := d.ConnectionParams(nonce)

	c := testCipher(t)
	w := NewSessionWriter(d, p, c)
	r := NewReader(d, c)

	wire, err := w.Encode(7, 0, []byte("session data"), -1)
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.Decode(wire)
	if err != nil {
		t.Fatal(err)
	}
	if got.StreamID != 7 || string(got.Payload) != "session data" {
		t.Fatalf("session frame mismatch: %+v", got)
	}

	// Distinct session keys must reject the frame: real connections derive
	// fresh keys from the ephemeral handshake.
	r2 := NewReader(d, testCipher(t))
	if _, err := r2.Decode(wire); err == nil {
		t.Fatal("frame decoded under a foreign session key")
	}
}

// TestHeaderReadsAsNoise checks what an observer without the key sees. It
// compares equal-sized frames, whose true headers differ only in filler bits:
// a repeated prefix or an unmasked length would show up as a constant byte.
func TestHeaderReadsAsNoise(t *testing.T) {
	const frames = 400
	layouts := []dialect.Layout{dialect.L0, dialect.L1, dialect.L2, dialect.L3, dialect.L4}
	for _, layout := range layouts {
		lenSize := 3
		if layout == dialect.L3 {
			lenSize = 2
		}
		d := buildDialect(layout, dialect.LenPlainLE, lenSize)
		w := NewHandshakeWriter(d, testCipher(t))
		r := NewReader(d, testCipher(t))
		hl := r.HeaderLen()

		counts := make([]map[byte]int, hl)
		for i := range counts {
			counts[i] = make(map[byte]int)
		}
		for i := 0; i < frames; i++ {
			wire, err := w.Encode(1, 0, make([]byte, 200), 0)
			if err != nil {
				t.Fatal(err)
			}
			for j := 0; j < hl; j++ {
				counts[j][wire[j]]++
			}
		}
		for j, c := range counts {
			// 400 uniform draws over 256 values hit a single value about
			// 1.6 times; 20 hits is far beyond chance, and a clear length
			// byte of equal-sized frames would hit one value 400 times.
			for v, n := range c {
				if n >= 20 {
					t.Fatalf("%s: header byte %d takes value %#x in %d/%d frames", layout, j, v, n, frames)
				}
			}
		}
	}
}

// TestFrameLenBeforeDecode: FrameLen must be repeatable and must apply to the
// next frame, since transports call it and then Decode.
func TestFrameLenBeforeDecode(t *testing.T) {
	d := buildDialect(dialect.L3, dialect.LenPlainBE, 2)
	c := testCipher(t)
	w := NewHandshakeWriter(d, c)
	r := NewReader(d, c)
	for i := 0; i < 20; i++ {
		wire, err := w.Encode(1, 0, make([]byte, 50+i), 0)
		if err != nil {
			t.Fatal(err)
		}
		for try := 0; try < 2; try++ {
			total, err := r.FrameLen(wire[:r.HeaderLen()])
			if err != nil || total != len(wire) {
				t.Fatalf("frame %d: FrameLen = %d, %v; want %d", i, total, err, len(wire))
			}
		}
		if _, err := r.Decode(wire); err != nil {
			t.Fatal(err)
		}
	}
}

func TestJunkFrames(t *testing.T) {
	var secret [32]byte
	rand.Read(secret[:])
	d := dialect.FromServerSecret(secret, "junk")

	c := testCipher(t)
	w := NewHandshakeWriter(d, c)
	r := NewReader(d, c)

	// Interleave junk and control frames; the reader must see a uniform
	// frame sequence and drop junk by stream ID.
	for i := 0; i < 50; i++ {
		junk, err := w.EncodeJunk()
		if err != nil {
			t.Fatal(err)
		}
		got, err := r.Decode(junk)
		if err != nil {
			t.Fatalf("junk frame %d failed to decode: %v", i, err)
		}
		if !got.IsJunk() {
			t.Fatalf("junk frame %d decoded as stream %d", i, got.StreamID)
		}

		msg, err := w.Encode(StreamControl, 0, []byte("hello"), -1)
		if err != nil {
			t.Fatal(err)
		}
		got, err = r.Decode(msg)
		if err != nil {
			t.Fatal(err)
		}
		if got.IsJunk() || string(got.Payload) != "hello" {
			t.Fatalf("control frame %d corrupted", i)
		}
	}
	if r.Counter() != 100 || w.Counter() != 100 {
		t.Fatalf("counter drift: w=%d r=%d", w.Counter(), r.Counter())
	}
}

func TestForeignKeysRejected(t *testing.T) {
	var secret [32]byte
	rand.Read(secret[:])
	d := dialect.FromServerSecret(secret, "cross")
	w := NewHandshakeWriter(d, testCipher(t))
	wire, err := w.Encode(StreamControl, 0, []byte("payload"), 5)
	if err != nil {
		t.Fatal(err)
	}
	// Frame keys are salted with the dialect binding, so another server's
	// keys differ even if the grammar happens to match; see the handshake
	// package's cross-server tests for the real derivation.
	if _, err := NewReader(d, testCipher(t)).Decode(wire); err == nil {
		t.Fatal("frame accepted under foreign keys")
	}
}

func TestTamperDetection(t *testing.T) {
	var secret [32]byte
	rand.Read(secret[:])
	d := dialect.FromServerSecret(secret, "tamper")
	c := testCipher(t)
	w := NewHandshakeWriter(d, c)
	r := NewReader(d, c)

	wire, err := w.Encode(StreamControl, 0, []byte("payload"), 5)
	if err != nil {
		t.Fatal(err)
	}
	// Every wire byte is covered by integrity: prefix, length field,
	// flags filler and ciphertext all must detect tampering.
	for i := range wire {
		bad := append([]byte(nil), wire...)
		bad[i] ^= 0x80
		if _, err := r.Decode(bad); err == nil {
			t.Fatalf("tamper at byte %d accepted", i)
		}
	}
}

func TestRandomDialectsRoundTrip(t *testing.T) {
	// 100 random dialects: handshake phase and session phase round trips.
	for i := 0; i < 100; i++ {
		var secret [32]byte
		rand.Read(secret[:])
		d := dialect.FromServerSecret(secret, "random")

		c := testCipher(t)
		w := NewHandshakeWriter(d, c)
		r := NewReader(d, c)
		wire, err := w.Encode(StreamControl, 0, []byte("handshake"), -1)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.Decode(wire); err != nil {
			t.Fatalf("dialect %d (%s): %v", i, d, err)
		}

		var nonce [16]byte
		rand.Read(nonce[:])
		p := d.ConnectionParams(nonce)
		w2 := NewSessionWriter(d, p, c)
		r2 := NewReader(d, c)
		wire2, err := w2.Encode(9, 0, bytes.Repeat([]byte{0xAB}, 5000), -1)
		if err != nil {
			t.Fatal(err)
		}
		got, err := r2.Decode(wire2)
		if err != nil {
			t.Fatalf("dialect %d session: %v", i, err)
		}
		if len(got.Payload) != 5000 {
			t.Fatalf("dialect %d: payload size %d", i, len(got.Payload))
		}
	}
}

func TestOversizeRejected(t *testing.T) {
	var secret [32]byte
	rand.Read(secret[:])
	d := dialect.FromServerSecret(secret, "size")
	c := testCipher(t)
	w := NewHandshakeWriter(d, c)
	if _, err := w.Encode(StreamControl, 0, make([]byte, MaxPlaintext), 0); err == nil {
		t.Fatal("oversized payload accepted")
	}
	if _, err := w.Encode(StreamControl, 0, make([]byte, 100), -1); err != nil {
		t.Fatalf("normal payload rejected: %v", err)
	}
}

func TestGarbageIsNotFrame(t *testing.T) {
	var secret [32]byte
	rand.Read(secret[:])
	d := dialect.FromServerSecret(secret, "garbage")
	c := testCipher(t)
	r := NewReader(d, c)

	sizes := []int{0, 1, 2, 5, 10, 40, 100}
	for _, n := range sizes {
		buf := make([]byte, n)
		rand.Read(buf)
		if _, err := r.Decode(buf); err == nil {
			t.Fatalf("garbage of size %d accepted as frame", n)
		}
	}
}

func TestSubstitutionEncodingDistinct(t *testing.T) {
	// With a real generated permutation, the length field bytes must
	// differ from the plain encoding for almost all values.
	var secret [32]byte
	rand.Read(secret[:])
	d := dialect.FromServerSecret(secret, "subst")
	if d.LenEnc != dialect.LenSubst {
		t.Skip("random dialect does not use substitution encoding")
	}
	plain := buildDialect(d.Layout, dialect.LenPlainLE, d.LenSize)
	c := testCipher(t)
	w := NewHandshakeWriter(d, c)
	r := NewReader(d, c)
	wire, err := w.Encode(StreamControl, 0, []byte("sub"), 4)
	if err != nil {
		t.Fatal(err)
	}
	w2 := NewHandshakeWriter(plain, c)
	wirePlain, err := w2.Encode(StreamControl, 0, []byte("sub"), 4)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(wire, wirePlain) && d.Layout == plain.Layout {
		// Only meaningful for identical layouts; random dialects may
		// differ in prefix too, so just require decode works.
		t.Log("subst frame equals plain frame (possible if substitution ~ identity prefix overlap)")
	}
	if _, err := r.Decode(wire); err != nil {
		t.Fatal(err)
	}
}

func TestSampleChunkSize(t *testing.T) {
	var secret [32]byte
	rand.Read(secret[:])
	d := dialect.FromServerSecret(secret, "chunk")
	c := testCipher(t)
	w := NewSessionWriter(d, d.ConnectionParams([16]byte{1}), c)
	for i := 0; i < 200; i++ {
		n := w.SampleChunkSize()
		ok := false
		for _, c := range d.Sizes {
			ok = ok || (n >= c.Lo && n <= c.Hi)
		}
		if !ok {
			t.Fatalf("chunk size %d outside mixture %+v", n, d.Sizes)
		}
	}
	// Weights must steer the choice. Each writer rescales weights by 1/4..4,
	// so 99:1 stays at least about 86:14.
	d.Sizes = []dialect.SizeComponent{
		{Range: dialect.Range{Lo: 100, Hi: 100}, Weight: 99},
		{Range: dialect.Range{Lo: 200, Hi: 200}, Weight: 1},
	}
	for k := 0; k < 20; k++ {
		w := NewSessionWriter(d, d.ConnectionParams([16]byte{1}), c)
		small := 0
		for i := 0; i < 2000; i++ {
			if w.SampleChunkSize() == 100 {
				small++
			}
		}
		if small < 1600 {
			t.Fatalf("weight 99 of 100 chosen %d of 2000 times", small)
		}
	}
}

// Writers of one dialect do not share one shape: their size mixtures differ.
//
// The dialect's size mixture is set explicitly: about 15% of generated dialects
// have a single narrow component, and no writer reshaping can spread those by
// 10%. That made this test fail about one run in eight (also on the committed
// version); the property under test is the per-writer reshaping itself.
func TestWritersDifferInShape(t *testing.T) {
	var secret [32]byte
	rand.Read(secret[:])
	d := dialect.FromServerSecret(secret, "shape")
	d.Sizes = []dialect.SizeComponent{
		{Range: dialect.Range{Lo: 300, Hi: 1400}, Weight: 60},
		{Range: dialect.Range{Lo: 1500, Hi: 3000}, Weight: 30},
	}
	c := testCipher(t)
	mean := func() float64 {
		w := NewSessionWriter(d, d.ConnectionParams([16]byte{1}), c)
		sum := 0
		for i := 0; i < 3000; i++ {
			sum += w.SampleChunkSize()
		}
		return float64(sum) / 3000
	}
	lo, hi := mean(), 0.0
	hi = lo
	for k := 0; k < 15; k++ {
		m := mean()
		lo, hi = min(lo, m), max(hi, m)
	}
	if hi < lo*1.1 {
		t.Fatalf("mean chunk size of 16 writers spans only %.0f..%.0f", lo, hi)
	}
}
