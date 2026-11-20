package aead

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func newTestCipher(t *testing.T) *Cipher {
	t.Helper()
	var key [KeySize]byte
	var base [NonceSize]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(base[:]); err != nil {
		t.Fatal(err)
	}
	c, err := New(key[:], base)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRoundTrip(t *testing.T) {
	c := newTestCipher(t)
	for counter := uint64(0); counter < 100; counter++ {
		pt := []byte("protoM frame payload")
		ct := c.Seal(counter, pt, nil)
		got, err := c.Open(counter, ct, nil)
		if err != nil {
			t.Fatalf("counter %d: %v", counter, err)
		}
		if !bytes.Equal(got, pt) {
			t.Fatalf("counter %d: plaintext mismatch", counter)
		}
	}
}

func TestTamperDetection(t *testing.T) {
	c := newTestCipher(t)
	pt := []byte("protoM frame payload")
	ct := c.Seal(7, pt, nil)
	for i := 0; i < len(ct); i++ {
		bad := append([]byte(nil), ct...)
		bad[i] ^= 0x40
		if _, err := c.Open(7, bad, nil); err == nil {
			t.Fatalf("tampered ciphertext byte %d accepted", i)
		}
	}
}

func TestCounterBinding(t *testing.T) {
	c := newTestCipher(t)
	pt := []byte("protoM frame payload")
	ct := c.Seal(7, pt, nil)
	// Wrong counter must fail (nonce differs AND AAD differs).
	if _, err := c.Open(8, ct, nil); err == nil {
		t.Fatal("frame opened under wrong counter")
	}
	if _, err := c.Open(6, ct, nil); err == nil {
		t.Fatal("frame opened under previous counter (replay)")
	}
}

func TestAADBinding(t *testing.T) {
	c := newTestCipher(t)
	pt := []byte("payload")
	ct := c.Seal(3, pt, []byte("context-a"))
	if _, err := c.Open(3, ct, []byte("context-b")); err == nil {
		t.Fatal("frame opened under different AAD")
	}
	if _, err := c.Open(3, ct, []byte("context-a")); err != nil {
		t.Fatalf("correct AAD rejected: %v", err)
	}
}

func TestNonceUniqueness(t *testing.T) {
	c := newTestCipher(t)
	seen := make(map[[NonceSize]byte]bool)
	for counter := uint64(0); counter < 1000; counter++ {
		var n [NonceSize]byte
		copy(n[:], c.Nonce(counter))
		if seen[n] {
			t.Fatalf("nonce collision at counter %d", counter)
		}
		seen[n] = true
	}
}

func TestEmptyAndLargePlaintexts(t *testing.T) {
	c := newTestCipher(t)
	for _, size := range []int{0, 1, 64, 1500, 16384} {
		pt := make([]byte, size)
		if _, err := rand.Read(pt); err != nil {
			t.Fatal(err)
		}
		ct := c.Seal(42, pt, nil)
		if len(ct) != size+Overhead {
			t.Fatalf("size %d: ciphertext %d, want %d", size, len(ct), size+Overhead)
		}
		got, err := c.Open(42, ct, nil)
		if err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		if !bytes.Equal(got, pt) {
			t.Fatalf("size %d: plaintext mismatch", size)
		}
	}
}

func TestShortCiphertextRejected(t *testing.T) {
	c := newTestCipher(t)
	if _, err := c.Open(0, make([]byte, 15), nil); err == nil {
		t.Fatal("15-byte ciphertext accepted")
	}
}

func TestHeaderMask(t *testing.T) {
	var key [KeySize]byte
	var base [NonceSize]byte
	rand.Read(key[:])
	a, err := New(key[:], base)
	if err != nil {
		t.Fatal(err)
	}
	b, err := New(key[:], base)
	if err != nil {
		t.Fatal(err)
	}
	if a.HeaderMask(5) != b.HeaderMask(5) {
		t.Fatal("mask is not a function of key and counter")
	}
	if a.HeaderMask(5) == a.HeaderMask(6) {
		t.Fatal("mask does not change with the counter")
	}
	key[0] ^= 1
	c, err := New(key[:], base)
	if err != nil {
		t.Fatal(err)
	}
	if a.HeaderMask(5) == c.HeaderMask(5) {
		t.Fatal("mask does not change with the key")
	}
	// The mask must not expose the AEAD keystream: sealing zeros under the
	// same counter must produce different leading bytes.
	ct := a.Seal(5, make([]byte, HeaderMaskSize), nil)
	mask := a.HeaderMask(5)
	if string(ct[:HeaderMaskSize]) == string(mask[:]) {
		t.Fatal("header mask equals the AEAD keystream")
	}
}
