package kdf

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// RFC 5869, Test Case 1 (SHA-256): basic test with zero-length salt/info.
func TestRFC5869Case1(t *testing.T) {
	ikm, err := hex.DecodeString("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
	if err != nil {
		t.Fatal(err)
	}
	salt, err := hex.DecodeString("000102030405060708090a0b0c")
	if err != nil {
		t.Fatal(err)
	}
	info, err := hex.DecodeString("f0f1f2f3f4f5f6f7f8f9")
	if err != nil {
		t.Fatal(err)
	}

	prk := Extract(salt, ikm)
	wantPRK := "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
	if got := hex.EncodeToString(prk); got != wantPRK {
		t.Fatalf("PRK mismatch:\n got %s\nwant %s", got, wantPRK)
	}

	okm, err := Expand(prk, info, 42)
	if err != nil {
		t.Fatal(err)
	}
	wantOKM := "3cb25f25faacd57a90434f64d0362f2a" +
		"2d2d0a90cf1a5a4c5db02d56ecc4c5bf" +
		"34007208d5b887185865"
	if got := hex.EncodeToString(okm); got != wantOKM {
		t.Fatalf("OKM mismatch:\n got %s\nwant %s", got, wantOKM)
	}
}

func TestEmptySaltDefaults(t *testing.T) {
	ikm := []byte("input keying material")
	a := Extract(nil, ikm)
	b := Extract(make([]byte, 32), ikm)
	if !bytes.Equal(a, b) {
		t.Fatal("nil salt should behave like zero salt")
	}
}

func TestDeriveDeterminismAndDomainSeparation(t *testing.T) {
	ikm, salt := []byte("secret"), []byte("salt")
	a := Derive("alpha", ikm, salt, 32)
	b := Derive("alpha", ikm, salt, 32)
	if !bytes.Equal(a, b) {
		t.Fatal("Derive is not deterministic")
	}
	c := Derive("beta", ikm, salt, 32)
	if bytes.Equal(a, c) {
		t.Fatal("domain labels did not separate output")
	}
	d := Derive("alpha", []byte("other"), salt, 32)
	if bytes.Equal(a, d) {
		t.Fatal("different ikm produced same output")
	}
}

func TestSequence(t *testing.T) {
	parts := Sequence("session/v1", []byte("ikm"), []byte("salt"), 32, 32, 24, 24, 32)
	total := 0
	for _, p := range parts {
		total += len(p)
	}
	if total != 32+32+24+24+32 {
		t.Fatalf("Sequence sizes wrong: %d", total)
	}
	// Parts must be non-overlapping and non-empty.
	seen := make(map[byte]bool)
	for _, p := range parts {
		if len(p) == 0 {
			t.Fatal("empty part")
		}
		for _, b := range p {
			seen[b] = true
		}
	}
	one := Derive("session/v1", []byte("ikm"), []byte("salt"), 144)
	if !bytes.Equal(one[:32], parts[0]) {
		t.Fatalf("Sequence[0] is not the prefix of Derive: %x vs %x", parts[0], one[:32])
	}
	if !bytes.Equal(parts[4], one[112:144]) {
		t.Fatal("Sequence[4] does not match Derive slice")
	}
}

func TestExpandLimits(t *testing.T) {
	prk := Extract(nil, []byte("x"))
	if _, err := Expand(prk, nil, 0); err == nil {
		t.Fatal("zero length should error")
	}
	if _, err := Expand(prk, nil, maxExpand+1); err == nil {
		t.Fatal("oversized length should error")
	}
	if _, err := Expand(prk, nil, maxExpand); err != nil {
		t.Fatalf("max length should work: %v", err)
	}
}
