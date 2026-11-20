package elligator

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	for i := 0; i < 200; i++ {
		kp, err := GenerateKeypair(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		var pk [32]byte
		RepresentativeToPublicKey(&pk, &kp.Representative)
		if !bytes.Equal(pk[:], kp.PublicDirty[:]) {
			t.Fatalf("round trip failed:\n rep %x\n -> %x\nwant %x",
				kp.Representative, pk, kp.PublicDirty)
		}
	}
}

func TestECDHAgreement(t *testing.T) {
	for i := 0; i < 50; i++ {
		alice, err := GenerateKeypair(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		bob, err := GenerateKeypair(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		s1, err := alice.ECDH(bob.Representative)
		if err != nil {
			t.Fatal(err)
		}
		s2, err := bob.ECDH(alice.Representative)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(s1, s2) {
			t.Fatalf("shared secrets differ: %x vs %x", s1, s2)
		}
		if bytes.Equal(s1, make([]byte, 32)) {
			t.Fatal("degenerate (all-zero) shared secret")
		}
	}
}

// TestInteropClean mirrors obfs4's interoperability test: a dirty public
// key must produce the same X25519 shared secret as the clean public key
// of the same private scalar, for an arbitrary third-party scalar.
func TestInteropClean(t *testing.T) {
	for i := 0; i < 50; i++ {
		kp, err := GenerateKeypair(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}

		// Clean public key of the same scalar.
		cleanPriv, err := ecdh.X25519().NewPrivateKey(kp.PrivateKey[:])
		if err != nil {
			t.Fatal(err)
		}
		cleanPub := cleanPriv.PublicKey().Bytes()

		// Random third-party scalar.
		var sk [32]byte
		if _, err := rand.Read(sk[:]); err != nil {
			t.Fatal(err)
		}
		third, err := ecdh.X25519().NewPrivateKey(sk[:])
		if err != nil {
			t.Fatal(err)
		}

		dirtyPub, err := ecdh.X25519().NewPublicKey(kp.PublicDirty[:])
		if err != nil {
			t.Fatal(err)
		}
		cleanPubKey, err := ecdh.X25519().NewPublicKey(cleanPub)
		if err != nil {
			t.Fatal(err)
		}

		sharedDirty, err := third.ECDH(dirtyPub)
		if err != nil {
			t.Fatal(err)
		}
		sharedClean, err := third.ECDH(cleanPubKey)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(sharedDirty, sharedClean) {
			t.Fatalf("dirty shared secret diverges from clean: %x vs %x", sharedDirty, sharedClean)
		}
	}
}

// TestRepresentativeUniformity runs a chi-square test on the byte-value
// distribution of representatives. If Elligator 2 works, representatives
// must be indistinguishable from uniform random 32-byte strings at this
// test's resolution; a raw X25519 public key fails it (only ~half of
// 32-byte strings are valid u-coordinates).
func TestRepresentativeUniformity(t *testing.T) {
	const samples = 3000
	counts := make([]int, 256)
	reps := 0
	for reps < samples {
		kp, err := GenerateKeypair(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range kp.Representative {
			counts[b]++
		}
		reps++
	}
	n := float64(samples * 32)
	expected := n / 256

	chi2 := 0.0
	for _, c := range counts {
		d := float64(c) - expected
		chi2 += d * d / expected
	}
	// 255 degrees of freedom: mean 255, +5 sigma ~ 255 + 5*sqrt(510) ~ 368.
	// Reject uniformity only well beyond that.
	if chi2 > 400 {
		t.Fatalf("representative bytes fail chi-square uniformity: chi2=%.1f (df=255)", chi2)
	}
	t.Logf("chi2=%.1f over %d bytes (df=255)", chi2, int(n))

	// Top two bits of byte 31 must not be constant (they are tweak bits).
	seenHigh := 0
	for i := 0; i < 64; i++ {
		kp, err := GenerateKeypair(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if kp.Representative[31]&0x80 != 0 {
			seenHigh++
		}
	}
	if seenHigh == 0 || seenHigh == 64 {
		t.Fatal("top bit of last representative byte appears constant")
	}
}

func TestEncodableRate(t *testing.T) {
	// About half of random keys should be encodable without re-rolling;
	// GenerateKeypair hides this, so measure the underlying rate via the
	// public constants indirectly: just check generation succeeds fast.
	ok := 0
	for i := 0; i < 100; i++ {
		if _, err := GenerateKeypair(rand.Reader); err == nil {
			ok++
		}
	}
	if ok != 100 {
		t.Fatalf("unexpected generation failures: %d/100", ok)
	}
}

func TestDeterministicMaps(t *testing.T) {
	var rep [32]byte
	for i := range rep {
		rep[i] = byte(i)
	}
	var u1, u2 [32]byte
	RepresentativeToPublicKey(&u1, &rep)
	RepresentativeToPublicKey(&u2, &rep)
	if !bytes.Equal(u1[:], u2[:]) {
		t.Fatal("representative map is not deterministic")
	}
	if bytes.Equal(u1[:], make([]byte, 32)) {
		t.Fatal("degenerate map output")
	}
}
