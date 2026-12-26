package frame

import (
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/dracula-q/protoM/internal/aead"
	"github.com/dracula-q/protoM/internal/dialect"
	"github.com/dracula-q/protoM/internal/drbg"
)

// fuzzCipher builds a random cipher without needing a *testing.T.
func fuzzCipher() *aead.Cipher {
	var key [aead.KeySize]byte
	var base [aead.NonceSize]byte
	rand.Read(key[:])
	rand.Read(base[:])
	c, err := aead.New(key[:], base)
	if err != nil {
		panic(err)
	}
	return c
}

// fuzzDialect derives a deterministic dialect from a seed value so the
// fuzzer explores the grammar space, not just one shape.
func fuzzDialect(seed uint64) *dialect.Dialect {
	d := drbg.New("fuzz", []byte{
		byte(seed), byte(seed >> 8), byte(seed >> 16), byte(seed >> 24),
		byte(seed >> 32), byte(seed >> 40), byte(seed >> 48), byte(seed >> 56),
	})
	var secret [32]byte
	d.Read(secret[:])
	return dialect.FromServerSecret(secret, "fuzz")
}

// FuzzDecode asserts that arbitrary input never panics the decoder,
// regardless of the dialect it is parsed under.
func FuzzDecode(f *testing.F) {
	// Seed with valid frames and garbage.
	for i := 0; i < 8; i++ {
		var secret [32]byte
		rand.Read(secret[:])
		d := dialect.FromServerSecret(secret, "seed")
		c := fuzzCipher()
		w := NewHandshakeWriter(d, c)
		wire, err := w.Encode(StreamControl, 0, []byte("fuzz seed"), -1)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(wire, uint64(i))
	}
	f.Add([]byte{}, uint64(0))
	f.Add([]byte{0xFF, 0xFF, 0xFF}, uint64(1))

	f.Fuzz(func(t *testing.T, data []byte, seed uint64) {
		d := fuzzDialect(seed)
		c := testCipher(t)
		r := NewReader(d, c)
		// Any outcome is fine as long as we do not panic.
		if len(data) >= r.HeaderLen() {
			if n, err := r.FrameLen(data[:r.HeaderLen()]); err == nil && n < 0 {
				t.Fatalf("negative frame length %d", n)
			}
		}
		_, _ = r.Decode(data)
	})
}

// FuzzRoundTrip asserts encode -> decode fidelity for arbitrary payloads,
// flags and dialects.
func FuzzRoundTrip(f *testing.F) {
	f.Add([]byte("hello"), uint8(0), uint64(1), int16(-1))
	f.Add(bytes.Repeat([]byte{0x00}, 4096), uint8(1), uint64(42), int16(7))

	f.Fuzz(func(t *testing.T, payload []byte, flags uint8, seed uint64, pad int16) {
		if len(payload) > MaxPlaintext-64 {
			payload = payload[:MaxPlaintext-64]
		}
		d := fuzzDialect(seed)
		c := testCipher(t)
		w := NewHandshakeWriter(d, c)
		r := NewReader(d, c)

		var padLen int
		if pad < 0 {
			padLen = -1
		} else if int(pad) > 128 {
			padLen = 128
		} else {
			padLen = int(pad)
		}

		wire, err := w.Encode(StreamControl, flags, payload, padLen)
		if err != nil {
			t.Skip()
		}
		got, err := r.Decode(wire)
		if err != nil {
			t.Fatalf("round trip failed: %v", err)
		}
		if got.StreamID != StreamControl || !bytes.Equal(got.Payload, payload) {
			t.Fatal("round trip corrupted the payload")
		}
		if got.Flags&0x01 != flags&0x01 {
			t.Fatal("round trip lost the FIN flag")
		}
	})
}
