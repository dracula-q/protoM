// Package elligator implements X25519 key agreement in which ephemeral
// public keys travel on the wire as Elligator 2 representatives: 32-byte
// strings statistically indistinguishable from uniform random data.
//
// Rationale: a raw X25519 public key is a Montgomery u-coordinate, and
// only about half of all 32-byte strings can be u-coordinates of curve
// points of the right shape. A passive observer can therefore score a
// captured handshake cheaply: real X25519 keys always pass a test that
// random noise passes only half the time. Elligator 2 removes that bias,
// which matters for a protocol whose wire format is supposed to look like
// noise from the very first byte.
//
// Provenance: the key generation path ("dirty" scalar multiplication with
// a low-order component, and the u -> representative encoding) is ported
// from obfs4's internal/x25519ell2 (GPLv3, Copyright (c) 2021 Yawning
// Angel), which in turn credits Loup Vaillant's Monocypher for the
// corrected construction. The direct representative -> Montgomery map is
// provided by gitlab.com/yawning/edwards25519-extra (BSD-3-Clause,
// Copyright (c) 2021 Oasis Labs Inc. / Yawning Angel).
package elligator

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"

	"filippo.io/edwards25519"
	"filippo.io/edwards25519/field"
	elligator2 "gitlab.com/yawning/edwards25519-extra/elligator2"
)

// Field constants. All are re-derived at init from the curve parameters,
// mirroring the reference implementations' own tests, so a corrupted
// constant cannot survive to production.
var (
	feOne    = new(field.Element).One()
	feA      = feFromUint64(486662)
	feNegTwo *field.Element // -2
	feSqrtM1 *field.Element // sqrt(-1)
	feLopX   *field.Element // low order point, Edwards x
	feLopY   *field.Element // low order point, Edwards y
)

func feFromUint64(x uint64) *field.Element {
	var b [32]byte
	binary.LittleEndian.PutUint64(b[:], x)
	fe, err := new(field.Element).SetBytes(b[:])
	if err != nil {
		panic("elligator: bad constant: " + err.Error())
	}
	return fe
}

func init() {
	// -2
	feNegTwo = new(field.Element).Add(feOne, feOne)
	feNegTwo.Negate(feNegTwo)

	// sqrt(-1)
	negOne := new(field.Element).Negate(feOne)
	feSqrtM1, _ = new(field.Element).SqrtRatio(feOne, negOne)

	// Low order point: d = -121665/121666,
	//   lop_x = sqrt((sqrt(d+1)+1)/d),  lop_y = -lop_x * sqrt(-1)
	d := feFromUint64(121666)
	d.Invert(d)
	d.Multiply(d, feFromUint64(121665))
	d.Negate(d)

	e := new(field.Element).Add(d, feOne)
	e.Invert(e)
	e.SqrtRatio(feOne, e) // sqrt(d+1)
	e.Add(e, feOne)
	e.SqrtRatio(e, d) // sqrt((sqrt(d+1)+1)/d)
	feLopX = e

	feLopY = new(field.Element).Negate(feLopX)
	feLopY.Multiply(feLopY, feSqrtM1)
}

// selectLowOrderPoint picks one of {0, x, -x, k, -k} based on the
// cofactor selector bits.
func selectLowOrderPoint(out, x, k *field.Element, cofactor uint8) {
	out.Zero()
	out.Select(k, out, int((cofactor>>1)&1)) // bit 1
	out.Select(x, out, int((cofactor>>0)&1)) // bit 0
	var tmp field.Element
	tmp.Negate(out)
	out.Select(&tmp, out, int((cofactor>>2)&1)) // bit 2
}

// scalarBaseMultDirty computes the "dirty" public key for privateKey:
// a clamped scalar-base multiplication plus a low-order point selected
// by the key bytes. The result is a Montgomery u-coordinate that is
// uniformly distributed over the curve, which is what makes roughly half
// of keys Elligator-encodable with uniform representatives.
func scalarBaseMultDirty(privateKey *[32]byte) *field.Element {
	scalar, err := new(edwards25519.Scalar).SetBytesWithClamping(privateKey[:])
	if err != nil {
		panic("elligator: failed to deserialize scalar: " + err.Error())
	}
	pk := new(edwards25519.Point).ScalarBaseMult(scalar)

	// Low order point (order 1, 2 or 4 depending on privateKey[0]).
	var lopX, lopY, lopT field.Element
	selectLowOrderPoint(&lopX, feLopX, feSqrtM1, privateKey[0])
	selectLowOrderPoint(&lopY, feLopY, feOne, privateKey[0]+2)
	lopT.Multiply(&lopX, &lopY)
	lop, err := new(edwards25519.Point).SetExtendedCoordinates(&lopX, &lopY, feOne, &lopT)
	if err != nil {
		panic("elligator: failed to build low order point: " + err.Error())
	}
	pk.Add(pk, lop)

	// Convert to the Montgomery u-coordinate (sign of v ignored).
	_, yExt, zExt, _ := pk.ExtendedCoordinates()
	var t1, t2 field.Element
	t1.Add(zExt, yExt)
	t2.Subtract(zExt, yExt)
	t2.Invert(&t2)
	t1.Multiply(&t1, &t2)
	return &t1
}

// uToRepresentative computes the Elligator 2 representative of a
// Montgomery u-coordinate, if one exists (about half of all u do).
// The two high bits of the last byte are filled from the tweak, so
// representatives cover the full 32-byte space.
func uToRepresentative(representative *[32]byte, u *field.Element, tweak byte) bool {
	t1 := new(field.Element).Set(u)

	t2 := new(field.Element).Add(t1, feA)
	t3 := new(field.Element).Multiply(t1, t2)
	t3.Multiply(t3, feNegTwo)
	if _, isSquare := t3.SqrtRatio(feOne, t3); isSquare == 1 {
		t1.Select(t2, t1, int(tweak&1))
		t3.Multiply(t1, t3)
		t1.Mult32(t3, 2)
		t2.Negate(t3)
		tmp := t1.Bytes()
		t3.Select(t2, t3, int(tmp[0]&1))
		copy(representative[:], t3.Bytes())

		// Pad with two random bits.
		representative[31] |= tweak & 0xc0

		return true
	}

	return false
}

// Keypair is an ephemeral X25519 keypair with an Elligator 2
// representative for its public key.
type Keypair struct {
	// PrivateKey is full 32 bytes of entropy (NOT pre-clamped).
	PrivateKey [32]byte
	// PublicDirty is the Montgomery u-coordinate actually used on the
	// wire side (after decoding the representative). It differs from the
	// clean crypto/ecdh public key of the same scalar by a low-order
	// point, which any clamped X25519 scalar multiplication annihilates.
	PublicDirty [32]byte
	// Representative is the uniform-looking encoding of PublicDirty.
	Representative [32]byte
}

// GenerateKeypair returns a fresh keypair whose public key has a valid
// Elligator 2 representative. Roughly half of random keys qualify, so the
// expected number of attempts is two; the loop is capped as a safeguard.
func GenerateKeypair(rnd io.Reader) (*Keypair, error) {
	if rnd == nil {
		rnd = rand.Reader
	}
	for attempt := 0; attempt < 128; attempt++ {
		var kp Keypair
		if _, err := io.ReadFull(rnd, kp.PrivateKey[:]); err != nil {
			return nil, err
		}
		var tweak [1]byte
		if _, err := io.ReadFull(rnd, tweak[:]); err != nil {
			return nil, err
		}
		u := scalarBaseMultDirty(&kp.PrivateKey)
		if !uToRepresentative(&kp.Representative, u, tweak[0]) {
			continue
		}
		copy(kp.PublicDirty[:], u.Bytes())
		return &kp, nil
	}
	return nil, errors.New("elligator: no encodable key after 128 attempts")
}

// RepresentativeToPublicKey maps a uniform representative back to the
// dirty Montgomery u-coordinate it encodes.
func RepresentativeToPublicKey(publicKey, representative *[32]byte) {
	// Representatives encode 254 bits; the two top bits are random padding.
	var clamped [32]byte
	copy(clamped[:], representative[:])
	clamped[31] &= 63

	var fe field.Element
	if _, err := fe.SetBytes(clamped[:]); err != nil {
		panic("elligator: failed to deserialize representative: " + err.Error())
	}
	u, _ := elligator2.MontgomeryFlavor(&fe)
	copy(publicKey[:], u.Bytes())
}

// ECDH computes the X25519 shared secret with the peer whose Elligator 2
// representative is peerRepresentative.
//
// The private key is full-entropy; crypto/ecdh clamps it internally
// during the scalar multiplication, which also cancels the low-order
// component of the peer's dirty public key. The result therefore matches
// the plain X25519 shared secret of the clean keys (see TestInteropClean).
func (kp *Keypair) ECDH(peerRepresentative [32]byte) ([]byte, error) {
	var peerPublic [32]byte
	RepresentativeToPublicKey(&peerPublic, &peerRepresentative)

	priv, err := ecdh.X25519().NewPrivateKey(kp.PrivateKey[:])
	if err != nil {
		return nil, err
	}
	pub, err := ecdh.X25519().NewPublicKey(peerPublic[:])
	if err != nil {
		return nil, err
	}
	return priv.ECDH(pub)
}
