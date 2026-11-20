// Package kdf implements HKDF-SHA256 (RFC 5869) plus protoM-specific
// derivation helpers with domain separation.
//
// Every derived secret in protoM goes through Derive or Sequence with a
// fixed domain label ("protoM/<domain>"), so that key material from one
// protocol stage can never be confused with material from another, even
// if the input keying material happens to be identical.
package kdf

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
)

const hashLen = sha256.Size

// maxExpand is the HKDF-Expand output limit (RFC 5869: <= 255 * HashLen).
const maxExpand = 255 * hashLen

// Extract performs HKDF-Extract. A nil or empty salt is replaced with a
// zero string of HashLen bytes, as the RFC allows.
func Extract(salt, ikm []byte) []byte {
	if len(salt) == 0 {
		salt = make([]byte, hashLen)
	}
	mac := hmac.New(sha256.New, salt)
	mac.Write(ikm)
	return mac.Sum(nil)
}

// Expand performs HKDF-Expand.
func Expand(prk, info []byte, length int) ([]byte, error) {
	if length <= 0 {
		return nil, errors.New("kdf: non-positive output length")
	}
	if length > maxExpand {
		return nil, errors.New("kdf: output length exceeds 255*HashLen")
	}
	out := make([]byte, 0, length+hashLen)
	var prev []byte
	var counter byte
	for len(out) < length {
		mac := hmac.New(sha256.New, prk)
		mac.Write(prev)
		mac.Write(info)
		counter++
		mac.Write([]byte{counter})
		prev = mac.Sum(nil)
		out = append(out, prev...)
	}
	return out[:length], nil
}

// Derive is a one-shot HKDF with a protoM domain label. It panics only on
// impossible size requests, since callers pass compile-time constants.
func Derive(domain string, ikm, salt []byte, length int) []byte {
	prk := Extract(salt, ikm)
	okm, err := Expand(prk, []byte("protoM/"+domain), length)
	if err != nil {
		panic("kdf: " + err.Error())
	}
	return okm
}

// Sequence derives key material once and returns successive slices with
// the requested sizes. Typical use: session key, two nonce bases and a
// resume key from a single derivation.
func Sequence(domain string, ikm, salt []byte, sizes ...int) [][]byte {
	total := 0
	for _, s := range sizes {
		if s <= 0 {
			panic("kdf: non-positive part size in Sequence")
		}
		total += s
	}
	out := Derive(domain, ikm, salt, total)
	res := make([][]byte, len(sizes))
	off := 0
	for i, s := range sizes {
		res[i] = out[off : off+s]
		off += s
	}
	return res
}
