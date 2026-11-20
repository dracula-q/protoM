// Package drbg provides a deterministic random bit generator used to derive
// server dialects and per-connection traffic parameters.
//
// The generator is deterministic on purpose: both endpoints of a protoM
// connection must be able to reproduce identical parameters from shared
// secrets. It is NOT a substitute for crypto/rand: long-term secrets,
// session keys, nonces and ephemeral keypairs always come from crypto/rand
// or from key derivation. A DRBG stream is predictable to anyone who knows
// its seed, which is exactly the property the dialect system needs.
//
// Construction: HMAC-SHA256 in counter mode. Block i of the output stream
// is HMAC(key, le64(i)) where key = HMAC("protoM/drbg/v1/<domain>", seed).
// The domain label separates streams so that the same seed material reused
// in different roles never yields correlated output.
package drbg

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"math"
)

const blockSize = sha256.Size

// DRBG is a deterministic pseudorandom stream.
type DRBG struct {
	key   [blockSize]byte
	block [blockSize]byte
	off   int
	index uint64
}

// New returns a DRBG keyed by seed under the given domain label.
// Identical (domain, seed) pairs always produce identical streams;
// different domains or seeds produce unrelated streams.
func New(domain string, seed []byte) *DRBG {
	mac := hmac.New(sha256.New, []byte("protoM/drbg/v1/"+domain))
	mac.Write(seed)
	d := new(DRBG)
	copy(d.key[:], mac.Sum(nil))
	// Force a refill on first use: the zero-value block must never be
	// served as output.
	d.off = blockSize
	return d
}

func (d *DRBG) refill() {
	var ctr [8]byte
	binary.LittleEndian.PutUint64(ctr[:], d.index)
	mac := hmac.New(sha256.New, d.key[:])
	mac.Write(ctr[:])
	copy(d.block[:], mac.Sum(nil))
	d.index++
	d.off = 0
}

// Read fills b with deterministic pseudorandom bytes.
func (d *DRBG) Read(b []byte) {
	for len(b) > 0 {
		if d.off == blockSize {
			d.refill()
		}
		n := copy(b, d.block[d.off:])
		d.off += n
		b = b[n:]
	}
}

// Byte returns the next pseudorandom byte.
func (d *DRBG) Byte() byte {
	if d.off == blockSize {
		d.refill()
	}
	b := d.block[d.off]
	d.off++
	return b
}

// Uint16 returns a pseudorandom uint16 (little-endian stream order).
func (d *DRBG) Uint16() uint16 {
	var b [2]byte
	d.Read(b[:])
	return binary.LittleEndian.Uint16(b[:])
}

// Uint32 returns a pseudorandom uint32.
func (d *DRBG) Uint32() uint32 {
	var b [4]byte
	d.Read(b[:])
	return binary.LittleEndian.Uint32(b[:])
}

// Uint64 returns a pseudorandom uint64.
func (d *DRBG) Uint64() uint64 {
	var b [8]byte
	d.Read(b[:])
	return binary.LittleEndian.Uint64(b[:])
}

// Bool returns a pseudorandom boolean.
func (d *DRBG) Bool() bool { return d.Byte()&1 == 1 }

// Intn returns a pseudorandom integer in [0, n) without modulo bias
// (rejection sampling over 64-bit draws).
func (d *DRBG) Intn(n int) int {
	if n <= 1 {
		return 0
	}
	nn := uint64(n)
	threshold := (math.MaxUint64 / nn) * nn
	for {
		v := d.Uint64()
		if v < threshold {
			return int(v % nn)
		}
	}
}

// Range returns a pseudorandom integer in [lo, hi] (inclusive).
// If hi < lo the result is lo.
func (d *DRBG) Range(lo, hi int) int {
	if hi <= lo {
		return lo
	}
	return lo + d.Intn(hi-lo+1)
}

// Perm returns a pseudorandom permutation of [0, n) via Fisher-Yates.
func (d *DRBG) Perm(n int) []int {
	p := make([]int, n)
	for i := range p {
		p[i] = i
	}
	for i := n - 1; i > 0; i-- {
		j := d.Intn(i + 1)
		p[i], p[j] = p[j], p[i]
	}
	return p
}
