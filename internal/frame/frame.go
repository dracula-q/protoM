// Package frame implements the protoM wire framing: dialect-driven frame
// layouts carrying multiplexed, encrypted streams.
//
// A wire frame consists of dialect-placed structural fields (length, flags)
// around an AEAD ciphertext. The structural fields are masked by a keyed
// per-frame stream, and the ciphertext decrypts to a small header (stream
// ID, payload length), the payload itself, and random padding. Without the
// key the whole frame is uniform bytes: an observer can read no length and
// find no frame boundary.
//
// Junk frames are structurally identical to carrying frames: they are
// sealed under the same key with a reserved stream ID, and receivers
// decrypt and drop them. This is why junk costs only bandwidth, never
// distinguishability.
package frame

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"

	"protom/internal/aead"
	"protom/internal/dialect"
)

// Stream identifiers. Streams multiplex application connections over one
// protoM session; the IDs below are reserved.
const (
	// StreamControl carries handshake and control messages.
	StreamControl uint32 = 0
	// StreamJunk marks junk frames: structurally perfect frames whose
	// content receivers decrypt and discard.
	StreamJunk uint32 = 0xFFFFFFFF
)

// Frame flags. All other bits of every flags byte are random filler, and
// the whole byte travels masked.
const (
	FlagFIN uint8 = 1 << 0 // no more payload for this stream
)

// Size caps. Frames are intentionally small: throughput comes from many
// frames, not giant ones, which keeps the visible length distribution
// inside the dialect's intended shape.
const (
	MaxPlaintext  = 16384
	MaxCiphertext = MaxPlaintext + aead.Overhead
)

// ptHeaderLen is the encrypted plaintext header: stream ID (4) + payload
// length (2). Padding length is implicit: len(pt) - ptHeaderLen - payloadLen.
const ptHeaderLen = 6

// minCT is the smallest possible ciphertext: tag + plaintext header.
const minCT = aead.Overhead + ptHeaderLen

// Errors. ErrNotFrame signals "this is not our protocol" (the caller
// switches to the stranger path); ErrAuth signals structural frames that
// fail authentication (connection is broken or keys are wrong).
var (
	ErrNotFrame = errors.New("frame: input is not a protoM frame")
	ErrAuth     = errors.New("frame: frame authentication failed")
	ErrTooLarge = errors.New("frame: payload too large")
)

// Frame is a decoded frame.
type Frame struct {
	StreamID uint32
	Flags    uint8
	Payload  []byte
	Counter  uint64
}

// IsJunk reports whether the frame is a junk frame.
func (f *Frame) IsJunk() bool { return f.StreamID == StreamJunk }

// Writer encodes frames for one direction of a connection.
// A Writer is not safe for concurrent use.
type Writer struct {
	d       *dialect.Dialect
	p       *dialect.ConnParams // nil during the handshake phase
	cipher  *aead.Cipher
	counter uint64

	// This writer's own shape within the dialect: frame and junk sizes are the
	// sender's choice alone (the receiver reads lengths from headers), so each
	// writer reweights the dialect's size mixture and narrows its ranges, and
	// connections of one server do not all look alike.
	sizes          []dialect.SizeComponent
	junkLo, junkHi int
}

// NewHandshakeWriter returns a writer for the handshake phase, before
// per-connection parameters exist.
func NewHandshakeWriter(d *dialect.Dialect, cipher *aead.Cipher) *Writer {
	return shaped(&Writer{d: d, cipher: cipher})
}

// NewSessionWriter returns a writer for the session phase, using the
// per-connection parameters derived from the connection nonce.
func NewSessionWriter(d *dialect.Dialect, p *dialect.ConnParams, cipher *aead.Cipher) *Writer {
	return shaped(&Writer{d: d, p: p, cipher: cipher})
}

// shaped draws the writer's own shape inside the dialect's ranges.
func shaped(w *Writer) *Writer {
	for _, c := range w.d.Sizes {
		// Weight scaled by 1/4..4, range narrowed to a random sub-range of at
		// least a quarter of its width.
		weight := c.Weight * (1 << randInt(0, 4)) / 4
		width := c.Hi - c.Lo
		keep := randInt(width/4, width)
		lo := c.Lo + randInt(0, width-keep)
		w.sizes = append(w.sizes, dialect.SizeComponent{Range: dialect.Range{Lo: lo, Hi: lo + keep}, Weight: max(1, weight)})
	}
	width := w.d.JunkSize.Hi - w.d.JunkSize.Lo
	keep := randInt(width/4, width)
	w.junkLo = w.d.JunkSize.Lo + randInt(0, width-keep)
	w.junkHi = w.junkLo + keep
	return w
}

func (w *Writer) padBounds() (lo, hi int) {
	if w.p == nil {
		return w.d.PadRange.Lo, w.d.PadRange.Hi
	}
	return w.p.PadLo, w.p.PadHi
}

// hasFiller reports whether the layout carries a second filler byte.
func hasFiller(l dialect.Layout) bool { return l == dialect.L3 || l == dialect.L4 }

// Encode seals payload into one wire frame. If padLen < 0 the padding
// length is sampled uniformly from the connection's pad range; padding
// bytes are random and travel inside the ciphertext.
//
// Every wire byte outside the ciphertext (masked length field, flags) is
// bound to the ciphertext as associated data, so any in-flight tampering
// with the clear part of the frame is detected on decode.
func (w *Writer) Encode(streamID uint32, flags uint8, payload []byte, padLen int) ([]byte, error) {
	if padLen < 0 {
		lo, hi := w.padBounds()
		padLen = randInt(lo, hi)
	}
	if len(payload) > MaxPlaintext-ptHeaderLen-padLen {
		return nil, ErrTooLarge
	}

	pt := make([]byte, ptHeaderLen+len(payload)+padLen)
	binary.LittleEndian.PutUint32(pt[0:4], streamID)
	binary.LittleEndian.PutUint16(pt[4:6], uint16(len(payload)))
	copy(pt[ptHeaderLen:], payload)
	if _, err := rand.Read(pt[ptHeaderLen+len(payload):]); err != nil {
		return nil, err
	}

	d := w.d
	lenField, err := encodeLen(d, len(pt)+aead.Overhead)
	if err != nil {
		return nil, err
	}

	mask := w.cipher.HeaderMask(w.counter)
	for i := range lenField {
		lenField[i] ^= mask[i]
	}
	flagByte := fillFlags(flags) ^ mask[d.LenSize]
	filler2 := fillerByte() ^ mask[d.LenSize+1]

	// Canonical AAD: every wire byte outside the ciphertext.
	aad := make([]byte, 0, len(lenField)+2)
	aad = append(aad, lenField...)
	aad = append(aad, flagByte)
	if hasFiller(d.Layout) {
		aad = append(aad, filler2)
	}

	ct := w.cipher.Seal(w.counter, pt, aad)
	w.counter++

	wire := make([]byte, 0, len(lenField)+len(ct)+2)
	switch d.Layout {
	case dialect.L0:
		wire = append(wire, lenField...)
		wire = append(wire, flagByte)
		wire = append(wire, ct...)
	case dialect.L1:
		wire = append(wire, lenField...)
		wire = append(wire, ct...)
		wire = append(wire, flagByte)
	case dialect.L2:
		wire = append(wire, flagByte)
		wire = append(wire, lenField...)
		wire = append(wire, ct...)
	case dialect.L3, dialect.L4:
		wire = append(wire, flagByte, filler2)
		wire = append(wire, lenField...)
		wire = append(wire, ct...)
	default:
		return nil, fmt.Errorf("frame: unknown layout %d", d.Layout)
	}
	return wire, nil
}

// EncodeJunk produces one junk frame. Its ciphertext length is sampled from
// this writer's part of the dialect's junk size range.
func (w *Writer) EncodeJunk() ([]byte, error) {
	lo := w.junkLo - minCT
	if lo < 0 {
		lo = 0
	}
	hi := w.junkHi - minCT
	if hi < lo {
		hi = lo
	}
	payload := make([]byte, randInt(lo, hi))
	if _, err := rand.Read(payload); err != nil {
		return nil, err
	}
	return w.Encode(StreamJunk, 0, payload, 0)
}

// SampleChunkSize returns a target payload chunk size drawn from the
// dialect's size mixture. The transport layer uses it to split stream
// data into frames.
func (w *Writer) SampleChunkSize() int {
	total := 0
	for _, c := range w.sizes {
		total += c.Weight
	}
	pick := randInt(0, total-1)
	for _, c := range w.sizes {
		if pick < c.Weight {
			return randInt(c.Lo, c.Hi)
		}
		pick -= c.Weight
	}
	return w.sizes[0].Lo
}

// Counter returns the number of frames encoded so far (diagnostics).
func (w *Writer) Counter() uint64 { return w.counter }

// Reader decodes frames for one direction of a connection.
// A Reader is not safe for concurrent use.
type Reader struct {
	d       *dialect.Dialect
	cipher  *aead.Cipher
	counter uint64
}

// NewReader returns a reader for one direction of a connection. The
// handshake and session phases share the same frame format and differ only
// in their keys.
func NewReader(d *dialect.Dialect, cipher *aead.Cipher) *Reader {
	return &Reader{d: d, cipher: cipher}
}

// HeaderLen returns the number of bytes that must be buffered before the
// frame's total wire length can be determined.
func (r *Reader) HeaderLen() int {
	switch r.d.Layout {
	case dialect.L2:
		return 1 + r.d.LenSize
	case dialect.L3, dialect.L4:
		return 2 + r.d.LenSize
	default:
		return r.d.LenSize
	}
}

// FrameLen returns the total wire length of the frame whose header (the
// first HeaderLen bytes) is given. It unmasks with the current frame
// counter, so it applies to the next frame this reader will decode. It does
// not advance the reader.
func (r *Reader) FrameLen(header []byte) (int, error) {
	hl := r.HeaderLen()
	if len(header) < hl {
		return 0, ErrNotFrame
	}
	field := make([]byte, r.d.LenSize)
	copy(field, header[hl-r.d.LenSize:hl])
	mask := r.cipher.HeaderMask(r.counter)
	for i := range field {
		field[i] ^= mask[i]
	}
	ctLen, err := decodeLen(r.d, field)
	if err != nil {
		return 0, err
	}
	switch r.d.Layout {
	case dialect.L0, dialect.L1:
		return hl + 1 + ctLen, nil
	case dialect.L2, dialect.L3, dialect.L4:
		return hl + ctLen, nil
	default:
		return 0, ErrNotFrame
	}
}

// Decode parses and opens one complete frame. wire must contain at least
// FrameLen(bytes) bytes; trailing bytes beyond the frame are ignored by
// the decoder (the caller slices them off).
func (r *Reader) Decode(wire []byte) (*Frame, error) {
	hl := r.HeaderLen()
	if len(wire) < hl {
		return nil, ErrNotFrame
	}
	total, err := r.FrameLen(wire[:hl])
	if err != nil {
		return nil, err
	}
	if len(wire) < total {
		return nil, ErrNotFrame
	}

	lenBytes := wire[hl-r.d.LenSize : hl]
	var ct []byte
	var flagByte byte
	switch r.d.Layout {
	case dialect.L0:
		flagByte = wire[hl]
		ct = wire[hl+1 : total]
	case dialect.L1:
		ct = wire[hl : total-1]
		flagByte = wire[total-1]
	case dialect.L2, dialect.L3, dialect.L4:
		flagByte = wire[0]
		ct = wire[hl:total]
	default:
		return nil, ErrNotFrame
	}

	// Rebuild the canonical AAD from the wire bytes outside the ciphertext.
	aad := make([]byte, 0, len(lenBytes)+2)
	aad = append(aad, lenBytes...)
	aad = append(aad, flagByte)
	if hasFiller(r.d.Layout) {
		aad = append(aad, wire[1])
	}

	pt, err := r.cipher.Open(r.counter, ct, aad)
	if err != nil {
		return nil, ErrAuth
	}
	mask := r.cipher.HeaderMask(r.counter)
	r.counter++

	if len(pt) < ptHeaderLen {
		return nil, ErrNotFrame
	}
	streamID := binary.LittleEndian.Uint32(pt[0:4])
	payloadLen := int(binary.LittleEndian.Uint16(pt[4:6]))
	if ptHeaderLen+payloadLen > len(pt) {
		return nil, ErrNotFrame
	}

	return &Frame{
		StreamID: streamID,
		Flags:    flagByte ^ mask[r.d.LenSize],
		Payload:  pt[ptHeaderLen : ptHeaderLen+payloadLen],
		Counter:  r.counter - 1,
	}, nil
}

// Counter returns the number of frames decoded so far (diagnostics).
func (r *Reader) Counter() uint64 { return r.counter }

// encodeLen encodes a ciphertext length under the dialect's rules.
func encodeLen(d *dialect.Dialect, n int) ([]byte, error) {
	if n < minCT || n > MaxCiphertext {
		return nil, ErrTooLarge
	}
	mask := (1 << (8 * d.LenSize)) - 1
	v := n
	switch d.LenEnc {
	case dialect.LenOffsetLE, dialect.LenOffsetBE:
		v = (n + int(d.LenOff)) & mask
	}
	field := make([]byte, d.LenSize)
	switch d.LenEnc {
	case dialect.LenPlainLE, dialect.LenOffsetLE, dialect.LenSubst:
		for i := range field {
			field[i] = byte(v >> (8 * i))
		}
	case dialect.LenPlainBE, dialect.LenOffsetBE:
		for i := range field {
			field[i] = byte(v >> (8 * (d.LenSize - 1 - i)))
		}
	default:
		return nil, fmt.Errorf("frame: unknown length encoding %d", d.LenEnc)
	}
	if d.LenEnc == dialect.LenSubst {
		for i := range field {
			field[i] = d.Subst[field[i]]
		}
	}
	return field, nil
}

// decodeLen inverts encodeLen.
func decodeLen(d *dialect.Dialect, field []byte) (int, error) {
	if len(field) != d.LenSize {
		return 0, ErrNotFrame
	}
	f := make([]byte, len(field))
	copy(f, field)
	if d.LenEnc == dialect.LenSubst {
		for i := range f {
			f[i] = d.SubstInv[f[i]]
		}
	}
	v := 0
	switch d.LenEnc {
	case dialect.LenPlainLE, dialect.LenOffsetLE, dialect.LenSubst:
		for i := range f {
			v |= int(f[i]) << (8 * i)
		}
	case dialect.LenPlainBE, dialect.LenOffsetBE:
		for i := range f {
			v |= int(f[i]) << (8 * (len(f) - 1 - i))
		}
	default:
		return 0, ErrNotFrame
	}
	mask := (1 << (8 * d.LenSize)) - 1
	if d.LenEnc == dialect.LenOffsetLE || d.LenEnc == dialect.LenOffsetBE {
		v = (v - int(d.LenOff)) & mask
	}
	if v < minCT || v > MaxCiphertext {
		return 0, ErrNotFrame
	}
	return v, nil
}

// flagMask is the set of defined flag bits; everything else is filler.
const flagMask = FlagFIN

func fillFlags(flags uint8) byte {
	return flags | (fillerByte() &^ flagMask)
}

func fillerByte() byte {
	var b [1]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0
	}
	return b[0]
}

// randInt returns a uniform random int in [lo, hi] (inclusive) from
// crypto/rand. The 32-bit draw makes modulo bias negligible (<= range/2^32).
func randInt(lo, hi int) int {
	if hi <= lo {
		return lo
	}
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return lo
	}
	span := uint32(hi - lo + 1)
	return lo + int(binary.LittleEndian.Uint32(b[:])%span)
}
