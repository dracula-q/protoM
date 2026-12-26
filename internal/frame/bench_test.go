package frame

import (
	"testing"

	"github.com/dracula-q/protoM/internal/aead"
	"github.com/dracula-q/protoM/internal/dialect"
)

func BenchmarkEncodeDecode(b *testing.B) {
	d := dialect.FromServerSecret([32]byte{1, 2, 3}, "bench")
	var base [24]byte
	c1, _ := aead.New(make([]byte, 32), base)
	c2, _ := aead.New(make([]byte, 32), base)
	cp := d.ConnectionParams([16]byte{})
	w := NewSessionWriter(d, cp, c1)
	r := NewReader(d, c2)
	payload := make([]byte, 1400)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		wire, err := w.Encode(1, 0, payload, -1)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := r.Decode(wire); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncodeAppendDecodeReuse(b *testing.B) {
	d := dialect.FromServerSecret([32]byte{1, 2, 3}, "bench")
	var base [24]byte
	c1, _ := aead.New(make([]byte, 32), base)
	c2, _ := aead.New(make([]byte, 32), base)
	cp := d.ConnectionParams([16]byte{})
	w := NewSessionWriter(d, cp, c1)
	r := NewReader(d, c2)
	payload := make([]byte, 1400)
	wire := make([]byte, 0, MaxCiphertext+16)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var err error
		wire, err = w.EncodeAppend(wire[:0], 1, 0, payload, -1)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := r.DecodeReuse(wire); err != nil {
			b.Fatal(err)
		}
	}
}
