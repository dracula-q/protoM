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
	mrand "math/rand/v2"

	"github.com/dracula-q/protoM/internal/aead"
	"github.com/dracula-q/protoM/internal/dialect"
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

	// Per-writer ChaCha8 CSPRNG seeded from crypto/rand once at creation.
	// Used for chunk/padding sizing, filler bits and inner plaintext padding
	// (which is encrypted under XChaCha20-Poly1305) without per-frame syscalls.
	rng *mrand.ChaCha8

	// Reusable scratch buffers (safe: Writer is single-goroutine).
	ptBuf   []byte
	junkBuf []byte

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
	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		panic("frame: crypto/rand failed: " + err.Error())
	}
	w.rng = mrand.NewChaCha8(seed)
	for _, c := range w.d.Sizes {
		// Weight scaled by 1/4..4, range narrowed to a random sub-range of at
		// least a quarter of its width.
		weight := c.Weight * (1 << w.randInt(0, 4)) / 4
		width := c.Hi - c.Lo
		keep := w.randInt(width/4, width)
		lo := c.Lo + w.randInt(0, width-keep)
		w.sizes = append(w.sizes, dialect.SizeComponent{Range: dialect.Range{Lo: lo, Hi: lo + keep}, Weight: max(1, weight)})
	}
	width := w.d.JunkSize.Hi - w.d.JunkSize.Lo
	keep := w.randInt(width/4, width)
	w.junkLo = w.d.JunkSize.Lo + w.randInt(0, width-keep)
	w.junkHi = w.junkLo + keep
	return w
}

func (w *Writer) randInt(lo, hi int) int {
	if hi <= lo {
		return lo
	}
	span := uint64(hi - lo + 1)
	return lo + int(w.rng.Uint64()%span)
}

func (w *Writer) fillerByte() byte {
	return byte(w.rng.Uint64())
}

func (w *Writer) fillFlags(flags uint8) byte {
	return flags | (w.fillerByte() &^ flagMask)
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
	return w.EncodeAppend(nil, streamID, flags, payload, padLen)
}

// EncodeAppend appends one encoded wire frame to dst, reusing internal scratch
// storage to avoid per-frame allocations on the hot path.
func (w *Writer) EncodeAppend(dst []byte, streamID uint32, flags uint8, payload []byte, padLen int) ([]byte, error) {
	if padLen < 0 {
		lo, hi := w.padBounds()
		padLen = w.randInt(lo, hi)
	}
	ptLen := ptHeaderLen + len(payload) + padLen
	if len(payload) > MaxPlaintext-ptHeaderLen-padLen {
		return dst, ErrTooLarge
	}

	if cap(w.ptBuf) < ptLen {
		w.ptBuf = make([]byte, ptLen)
	}
	pt := w.ptBuf[:ptLen]
	binary.LittleEndian.PutUint32(pt[0:4], streamID)
	binary.LittleEndian.PutUint16(pt[4:6], uint16(len(payload)))
	copy(pt[ptHeaderLen:], payload)
	if padLen > 0 {
		w.rng.Read(pt[ptHeaderLen+len(payload):])
	}

	d := w.d
	var lenBuf [3]byte
	lenField, err := encodeLenBuf(&lenBuf, d, ptLen+aead.Overhead)
	if err != nil {
		return dst, err
	}

	mask := w.cipher.HeaderMask(w.counter)
	for i := range lenField {
		lenField[i] ^= mask[i]
	}
	flagByte := w.fillFlags(flags) ^ mask[d.LenSize]
	var filler2 byte
	useFiller := hasFiller(d.Layout)
	if useFiller {
		filler2 = w.fillerByte() ^ mask[d.LenSize+1]
	}

	// Canonical AAD on stack: every wire byte outside the ciphertext.
	var aadBuf [5]byte
	aad := aadBuf[:0]
	aad = append(aad, lenField...)
	aad = append(aad, flagByte)
	if useFiller {
		aad = append(aad, filler2)
	}

	counter := w.counter
	w.counter++

	need := len(lenField) + ptLen + aead.Overhead + 2
	if cap(dst)-len(dst) < need {
		grown := make([]byte, len(dst), max(len(dst)+need, cap(dst)*2))
		copy(grown, dst)
		dst = grown
	}

	switch d.Layout {
	case dialect.L0:
		dst = append(dst, lenField...)
		dst = append(dst, flagByte)
		dst = w.cipher.SealTo(dst, counter, pt, aad)
	case dialect.L1:
		dst = append(dst, lenField...)
		dst = w.cipher.SealTo(dst, counter, pt, aad)
		dst = append(dst, flagByte)
	case dialect.L2:
		dst = append(dst, flagByte)
		dst = append(dst, lenField...)
		dst = w.cipher.SealTo(dst, counter, pt, aad)
	case dialect.L3, dialect.L4:
		dst = append(dst, flagByte, filler2)
		dst = append(dst, lenField...)
		dst = w.cipher.SealTo(dst, counter, pt, aad)
	default:
		return dst, fmt.Errorf("frame: unknown layout %d", d.Layout)
	}
	return dst, nil
}

// EncodeJunk produces one junk frame. Its ciphertext length is sampled from
// this writer's part of the dialect's junk size range.
func (w *Writer) EncodeJunk() ([]byte, error) {
	return w.EncodeJunkAppend(nil)
}

// EncodeJunkAppend appends one junk frame to dst.
func (w *Writer) EncodeJunkAppend(dst []byte) ([]byte, error) {
	lo := w.junkLo - minCT
	if lo < 0 {
		lo = 0
	}
	hi := w.junkHi - minCT
	if hi < lo {
		hi = lo
	}
	n := w.randInt(lo, hi)
	if cap(w.junkBuf) < n {
		w.junkBuf = make([]byte, n)
	}
	payload := w.junkBuf[:n]
	if n > 0 {
		w.rng.Read(payload)
	}
	return w.EncodeAppend(dst, StreamJunk, 0, payload, 0)
}

// SampleChunkSize returns a target payload chunk size drawn from the
// dialect's size mixture. The transport layer uses it to split stream
// data into frames.
func (w *Writer) SampleChunkSize() int {
	total := 0
	for _, c := range w.sizes {
		total += c.Weight
	}
	pick := w.randInt(0, total-1)
	for _, c := range w.sizes {
		if pick < c.Weight {
			return w.randInt(c.Lo, c.Hi)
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

	// Cached header mask for the current counter so FrameLen followed by
	// Decode computes ChaCha20 once instead of three times.
	maskValid bool
	maskCtr   uint64
	mask      [aead.HeaderMaskSize]byte

	ptBuf []byte // reusable plaintext buffer for DecodeReuse
}

// NewReader returns a reader for one direction of a connection. The
// handshake and session phases share the same frame format and differ only
// in their keys.
func NewReader(d *dialect.Dialect, cipher *aead.Cipher) *Reader {
	return &Reader{d: d, cipher: cipher}
}

func (r *Reader) headerMask() [aead.HeaderMaskSize]byte {
	if !r.maskValid || r.maskCtr != r.counter {
		r.mask = r.cipher.HeaderMask(r.counter)
		r.maskCtr = r.counter
		r.maskValid = true
	}
	return r.mask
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
	var fieldBuf [3]byte
	field := fieldBuf[:r.d.LenSize]
	copy(field, header[hl-r.d.LenSize:hl])
	mask := r.headerMask()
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
	f, err := r.decode(wire, false)
	if err != nil {
		return nil, err
	}
	return &f, nil
}

// DecodeReuse parses and opens one complete frame into an internal reusable
// buffer. The returned Frame.Payload is valid only until the next DecodeReuse
// call on this Reader.
func (r *Reader) DecodeReuse(wire []byte) (Frame, error) {
	return r.decode(wire, true)
}

func (r *Reader) decode(wire []byte, reuse bool) (Frame, error) {
	hl := r.HeaderLen()
	if len(wire) < hl {
		return Frame{}, ErrNotFrame
	}
	total, err := r.FrameLen(wire[:hl])
	if err != nil {
		return Frame{}, err
	}
	if len(wire) < total {
		return Frame{}, ErrNotFrame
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
		return Frame{}, ErrNotFrame
	}

	// Rebuild the canonical AAD on stack from the wire bytes outside the ciphertext.
	var aadBuf [5]byte
	aad := aadBuf[:0]
	aad = append(aad, lenBytes...)
	aad = append(aad, flagByte)
	if hasFiller(r.d.Layout) {
		aad = append(aad, wire[1])
	}

	var pt []byte
	if reuse {
		pt, err = r.cipher.OpenTo(r.ptBuf[:0], r.counter, ct, aad)
		if err == nil {
			r.ptBuf = pt
		}
	} else {
		pt, err = r.cipher.Open(r.counter, ct, aad)
	}
	if err != nil {
		return Frame{}, ErrAuth
	}
	mask := r.headerMask()
	r.counter++

	if len(pt) < ptHeaderLen {
		return Frame{}, ErrNotFrame
	}
	streamID := binary.LittleEndian.Uint32(pt[0:4])
	payloadLen := int(binary.LittleEndian.Uint16(pt[4:6]))
	if ptHeaderLen+payloadLen > len(pt) {
		return Frame{}, ErrNotFrame
	}

	return Frame{
		StreamID: streamID,
		Flags:    flagByte ^ mask[r.d.LenSize],
		Payload:  pt[ptHeaderLen : ptHeaderLen+payloadLen],
		Counter:  r.counter - 1,
	}, nil
}

// Counter returns the number of frames decoded so far (diagnostics).
func (r *Reader) Counter() uint64 { return r.counter }

// encodeLenBuf encodes a ciphertext length into caller-provided stack storage.
func encodeLenBuf(buf *[3]byte, d *dialect.Dialect, n int) ([]byte, error) {
	if n < minCT || n > MaxCiphertext {
		return nil, ErrTooLarge
	}
	mask := (1 << (8 * d.LenSize)) - 1
	v := n
	switch d.LenEnc {
	case dialect.LenOffsetLE, dialect.LenOffsetBE:
		v = (n + int(d.LenOff)) & mask
	}
	field := buf[:d.LenSize]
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

// decodeLen inverts encodeLenBuf.
func decodeLen(d *dialect.Dialect, field []byte) (int, error) {
	if len(field) != d.LenSize {
		return 0, ErrNotFrame
	}
	var fBuf [3]byte
	f := fBuf[:len(field)]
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
