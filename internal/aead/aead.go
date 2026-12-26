// Package aead wraps XChaCha20-Poly1305 with protoM's deterministic nonce
// strategy: a per-direction 24-byte base value followed by a little-endian
// 64-bit frame counter XORed into the last 8 bytes.
//
// This gives two properties the wire format needs:
//
//   - Nonces never repeat within a direction of a session, for up to 2^64
//     frames, without transmitting any nonce bytes (an explicit nonce on
//     every frame would be both overhead and a visible counter pattern).
//   - Any single bit flip in the ciphertext, the length field or the frame
//     ordering is detected: the counter doubles as AEAD associated data.
//
// A Cipher also yields a per-frame header mask (HeaderMask): a keystream,
// independent of the AEAD keystream, that hides the frame's clear structural
// bytes. Without the key an observer cannot read lengths or flags, so frame
// boundaries are invisible on the wire.
//
// Callers must never build two Ciphers with the same (key, nonce base) for
// different plaintexts: frame counters restart at zero for every Cipher.
package aead

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/dracula-q/protoM/internal/kdf"
)

// Algorithm parameters.
const (
	KeySize   = chacha20poly1305.KeySize    // 32
	NonceSize = chacha20poly1305.NonceSizeX // 24 (XChaCha20)
	Overhead  = chacha20poly1305.Overhead   // 16

	// HeaderMaskSize covers the largest clear frame header: a 3-byte
	// length, the flags byte and the second filler byte.
	HeaderMaskSize = 5
)

// Cipher seals and opens frames for one direction of a session.
// A Cipher is not safe for concurrent use; each direction of each
// connection gets its own instance, and the transport layer serializes
// access.
type Cipher struct {
	aead    cipher.AEAD
	base    [NonceSize]byte
	maskKey [chacha20.KeySize]byte
}

// New returns a cipher for key with the given per-direction nonce base.
func New(key []byte, nonceBase [NonceSize]byte) (*Cipher, error) {
	if len(key) != KeySize {
		return nil, errors.New("aead: bad key size")
	}
	a, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	c := &Cipher{aead: a}
	c.base = nonceBase
	copy(c.maskKey[:], kdf.Derive("frame-mask", key, nil, chacha20.KeySize))
	return c, nil
}

// HeaderMask returns the mask for the clear header of the frame with the
// given counter. It is a pure function of the key and the counter, so a
// reader can compute it before it knows the frame's length.
func (c *Cipher) HeaderMask(counter uint64) [HeaderMaskSize]byte {
	var nonce [chacha20.NonceSize]byte
	binary.LittleEndian.PutUint64(nonce[:], counter)
	s, err := chacha20.NewUnauthenticatedCipher(c.maskKey[:], nonce[:])
	if err != nil {
		panic("aead: header mask: " + err.Error()) // key and nonce sizes are constants
	}
	var mask [HeaderMaskSize]byte
	s.XORKeyStream(mask[:], mask[:])
	return mask
}

// Nonce derives the nonce for a frame counter.
func (c *Cipher) Nonce(counter uint64) []byte {
	n := c.nonce(counter)
	return n[:]
}

func (c *Cipher) nonce(counter uint64) [NonceSize]byte {
	n := c.base
	var tail [8]byte
	binary.LittleEndian.PutUint64(tail[:], counter)
	for i := 0; i < 8; i++ {
		n[NonceSize-8+i] ^= tail[i]
	}
	return n
}

// Seal encrypts and authenticates plaintext for the given frame counter.
// The counter is also bound as associated data, so frames cannot be
// reordered, dropped or replayed within a direction without detection.
func (c *Cipher) Seal(counter uint64, plaintext, aad []byte) []byte {
	return c.SealTo(nil, counter, plaintext, aad)
}

// SealTo appends the ciphertext and tag for plaintext to dst.
func (c *Cipher) SealTo(dst []byte, counter uint64, plaintext, aad []byte) []byte {
	var aadBuf [32]byte
	fullAAD := withCounterAADBuf(&aadBuf, aad, counter)
	n := c.nonce(counter)
	return c.aead.Seal(dst, n[:], plaintext, fullAAD)
}

// Open decrypts and verifies a frame sealed under the same counter.
func (c *Cipher) Open(counter uint64, ciphertext, aad []byte) ([]byte, error) {
	return c.OpenTo(nil, counter, ciphertext, aad)
}

// OpenTo decrypts and verifies ciphertext, appending the plaintext to dst.
func (c *Cipher) OpenTo(dst []byte, counter uint64, ciphertext, aad []byte) ([]byte, error) {
	if len(ciphertext) < Overhead {
		return nil, errors.New("aead: ciphertext shorter than the tag")
	}
	var aadBuf [32]byte
	fullAAD := withCounterAADBuf(&aadBuf, aad, counter)
	n := c.nonce(counter)
	return c.aead.Open(dst, n[:], ciphertext, fullAAD)
}

// withCounterAADBuf prepends the 8-byte little-endian counter to aad using
// stack storage buf whenever it fits.
func withCounterAADBuf(buf *[32]byte, aad []byte, counter uint64) []byte {
	if 8+len(aad) <= len(buf) {
		binary.LittleEndian.PutUint64(buf[:8], counter)
		copy(buf[8:], aad)
		return buf[:8+len(aad)]
	}
	out := make([]byte, 8+len(aad))
	binary.LittleEndian.PutUint64(out[:8], counter)
	copy(out[8:], aad)
	return out
}
