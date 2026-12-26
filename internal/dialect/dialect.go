// Package dialect implements protoM server dialects: per-server protocol
// grammars deterministically derived from the server's dialect secret.
//
// A dialect fixes the frame layout, the length-field encoding, prefix
// sizes, payload size distributions, padding ranges, junk frame counts,
// rotation limits and UDP transport parameters. Per-connection parameters
// are then sampled within dialect ranges, so every connection looks
// slightly different while remaining decodable by the server.
//
// Design goals:
//
//   - No single wire signature identifies protoM: layout, encodings,
//     sizes and timing profiles differ between servers, and drift between
//     connections of the same server.
//   - Deterministic derivation: the client and the server derive the same
//     dialect from the shared dialect secret (delivered out of band in
//     the connection profile).
//   - Ranges, not constants: a fixed value is itself a fingerprint, so
//     every tunable is sampled from a range.
//   - Few shared bounds: a censor who knows the generator learns little that
//     holds across servers. Each server draws its own mixture sizes, opening
//     form, flight shape, flow-control rhythm and timing, mostly log-uniformly
//     over wide ranges. All dialects still share one generator.
//   - Every first packet stays exempt from "fully random" blocking (the rules
//     measured by Wu et al., USENIX Security '23), in one of three unrelated
//     forms: at least six printable bytes at the start (Ex2), noise and then
//     more than twenty contiguous printable bytes (Ex4), or enough bytes of
//     skewed bit count that the packet's average leaves 3.4..4.6 (Ex1). This is
//     not protocol imitation: the bytes are fresh random for every connection
//     and carry no semantics.
//
// All derivation is integer-only, so client and server agree on any CPU.
//
// Threat-model note: the dialect secret is distributed to users in their
// connection profiles. A leaked profile lets an adversary craft
// dialect-valid frames, but the handshake still requires the user PSK,
// and the server's reaction to unauthenticated input is uniform (see the
// handshake package). Rotating the epoch string rotates the dialect
// without touching any secret.
package dialect

import (
	"io"
	"math"
	"math/bits"
	"strconv"
	"time"

	"github.com/dracula-q/protoM/internal/drbg"
	"github.com/dracula-q/protoM/internal/kdf"
)

// Version is the dialect derivation scheme version.
const Version uint16 = 4

// Layout identifies a frame layout variant. Wire order (ct = ciphertext
// including the 16-byte tag; len = length field covering len(ct)). The len
// and flags bytes travel masked by a keyed per-frame stream.
//
//	L0: len | flags(1) | ct
//	L1: len | ct | flags(1)
//	L2: flags(1) | len(3) | ct
//	L3: flags(2) | len(2) | ct
//	L4: flags(2) | len(3) | ct
//
// Frames carry no prefix: a repeated prefix would mark frame boundaries for
// any observer. The opening precedes the client's first flight only (see the
// handshake package).
type Layout uint8

const (
	L0 Layout = iota
	L1
	L2
	L3
	L4

	LayoutCount
)

func (l Layout) String() string {
	switch l {
	case L0:
		return "L0"
	case L1:
		return "L1"
	case L2:
		return "L2"
	case L3:
		return "L3"
	case L4:
		return "L4"
	default:
		return "L?"
	}
}

// LenEncoding identifies how the length field is encoded on the wire.
type LenEncoding uint8

const (
	// LenPlainLE/BE store len(ct) directly.
	LenPlainLE LenEncoding = iota
	LenPlainBE
	// LenOffsetLE/BE store (len(ct) + offset) mod 2^(8*LenSize).
	LenOffsetLE
	LenOffsetBE
	// LenSubst stores each byte of the little-endian length through the
	// dialect's bijective byte substitution.
	LenSubst

	LenEncodingCount
)

func (e LenEncoding) String() string {
	switch e {
	case LenPlainLE:
		return "plain-LE"
	case LenPlainBE:
		return "plain-BE"
	case LenOffsetLE:
		return "offset-LE"
	case LenOffsetBE:
		return "offset-BE"
	case LenSubst:
		return "subst"
	default:
		return "?"
	}
}

// Range is an inclusive integer range [Lo, Hi].
type Range struct{ Lo, Hi int }

// Global caps for generated parameters. These are invariants the frame
// codec and the spec rely on; FromServerSecret never exceeds them.
const (
	// Opening limits. RunMax keeps the printable run well inside the first
	// segment, where the exemption rules look.
	MinHeadRun   = 6  // Ex2: the first six bytes are printable
	MinMidRun    = 21 // Ex4: more than 20 contiguous printable bytes
	RunMax       = 600
	LeadMax      = 400 // with MinMidRun, fits a first segment of any usual MSS
	OpeningProbe = 4   // bytes that determine the opening's layout
	MinAlphabet  = 16

	// A skewed opening uses bytes of at most 2 or at least 6 set bits. In a
	// full 1460-byte segment of otherwise uniform bytes (4 bits on average),
	// 438 such bytes reach the 3.4 or 4.6 average that Ex1 needs; 520 leave a
	// margin of three standard deviations for the random rest. A smaller
	// packet needs fewer. Jumbo first packets do not occur on Internet paths.
	// See TestOpeningsPassExemptions.
	MinSkewRun    = 520
	MaxSkewRun    = 900
	printableSize = 0x7f - 0x20 // 95

	MaxPad         = 512
	MaxJunkHS      = 8
	MaxJunkSize    = 1400
	MaxUDPJunkSize = 300
	MaxIdleJunkSec = 180

	// Connection rotation limits (per TCP connection, sampled per
	// connection): a connection is drained and replaced after it carries
	// this much traffic, lives this long, or hosts this many streams.
	// Bounds are deliberately moderate: connection churn that is too
	// rapid is itself an anomaly, while natural keep-alive traffic is
	// heavy-tailed, not tiny.
	MinRotBytes   = 8 << 20   // 8 MiB
	MaxRotBytes   = 256 << 20 // 256 MiB
	MinRotSec     = 60
	MaxRotSec     = 1200
	MinRotStreams = 2
	MaxRotStreams = 12

	// Formation window for a new stream's first data (the nested TLS
	// ClientHello glue; breaks the tiny-request/bursty-response
	// correlation).
	MinHoldMs = 5
	MaxHoldMs = 150

	// Flow control: per-stream window, and how much of it is consumed before
	// a credit frame goes back. Together they set the rhythm of small
	// client-to-server frames during a download.
	MinWindowKiB = 64
	MaxWindowKiB = 768
	MinCreditDiv = 2
	MaxCreditDiv = 8

	// A stream's held first bytes flush early at this many pending bytes.
	MinBulkFlush = 128
	MaxBulkFlush = 3072

	// Bytes of frames gathered into one write while data is waiting. Zero
	// writes each frame on its own.
	MaxWriteBatch = 64 << 10

	// Chunk sizes of the payload mixture.
	MinChunk = 48
	MaxChunk = 4096

	MaxUDPPrefix   = 8
	MaxUDPPad      = 48
	MaxUDPHopSec   = 120
	MaxUDPJunkPkts = 8
)

// OpeningMode is the form of the bytes that open a connection.
type OpeningMode uint8

const (
	// OpenHead starts with a printable run (exemption Ex2).
	OpenHead OpeningMode = iota
	// OpenMid starts with noise, then a long printable run (exemption Ex4).
	OpenMid
	// OpenSkew starts with bytes of skewed bit count (exemption Ex1), with
	// nothing printable required.
	OpenSkew
	// OpenNone starts with plain noise, so the first packet has no shield and
	// falls under "fully random" blocking where it exists. The operator chooses
	// it with WithoutShield; the generator never draws it.
	OpenNone
)

// SizeComponent is one component of the chunk size mixture.
type SizeComponent struct {
	Range
	Weight int
}

// logInt draws from [lo, hi] roughly log-uniformly: first a bit length, then
// a value of that length. Parameters that span orders of magnitude then have
// no typical scale a censor could rely on.
func logInt(r *drbg.DRBG, lo, hi int) int {
	if hi <= lo {
		return lo
	}
	bl, bh := bits.Len(uint(lo)), bits.Len(uint(hi))
	b := bl + r.Intn(bh-bl+1)
	from, to := 1<<(b-1), 1<<b-1
	return r.Range(max(from, lo), min(to, hi))
}

// drawAlphabet picks a dialect's printable subset: sometimes a familiar set,
// usually an arbitrary one, so no alphabet marks protoM as a whole.
func drawAlphabet(r *drbg.DRBG) []byte {
	const (
		lower = "abcdefghijklmnopqrstuvwxyz"
		upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
		digit = "0123456789"
	)
	switch r.Intn(8) {
	case 0:
		return []byte(lower + digit)
	case 1:
		return []byte(lower + upper + digit)
	case 2:
		return []byte(digit + "abcdef")
	case 3:
		return []byte(lower + " ")
	case 4:
		return []byte(upper + digit + "-_")
	}
	n := logInt(r, MinAlphabet, printableSize)
	out := make([]byte, 0, n)
	for _, v := range r.Perm(printableSize)[:n] {
		out = append(out, byte(0x20+v))
	}
	return out
}

// drawSkewAlphabet picks a subset of the bytes with at most 2 set bits, or of
// those with at least 6.
func drawSkewAlphabet(r *drbg.DRBG) []byte {
	high := r.Bool()
	var pool []byte
	for v := 0; v < 256; v++ {
		n := bits.OnesCount8(uint8(v))
		if (!high && n <= 2) || (high && n >= 6) {
			pool = append(pool, byte(v))
		}
	}
	size := MinAlphabet + r.Intn(len(pool)-MinAlphabet+1)
	out := make([]byte, 0, size)
	for _, i := range r.Perm(len(pool))[:size] {
		out = append(out, pool[i])
	}
	return out
}

// Dialect is a server's protocol grammar.
type Dialect struct {
	Version uint16
	Epoch   string

	// Frame shape.
	Layout  Layout
	LenEnc  LenEncoding
	LenSize int    // bytes in the length field: 2 or 3
	LenOff  uint16 // additive offset for LenOffsetLE/BE

	// Subst is a bijective byte substitution used by LenSubst when
	// encoding the length field; SubstInv is its inverse.
	Subst    [256]byte
	SubstInv [256]byte

	// Opening: the bytes before the client's representative, in one of three
	// forms (see OpeningMode). Lengths are per connection, drawn from Run and
	// LeadCap. Alphabet is the byte set of this dialect's run.
	OpenMode OpeningMode
	Run      Range
	LeadCap  int
	Alphabet []byte
	inAlpha  [256]bool
	// noiseCap bounds the noise of OpenNone.
	noiseCap int

	// Payload chunk sizes: a weighted mixture of one to four components.
	Sizes []SizeComponent

	// Padding added inside the ciphertext (invisible length-wise,
	// shapes the visible frame size together with the payload chunk).
	PadRange Range // up to MaxPad

	// Junk frames: normal AEAD frames with a reserved stream ID that
	// receivers decrypt and drop.
	JunkHSFrames Range // client handshake flight, per connection: 0..MaxJunkHS
	// JunkHSFramesS is the server flight's own range, drawn independently, so
	// the server's answer is not sized like the client's flight.
	JunkHSFramesS Range
	JunkSize      Range // junk ciphertext size: up to MaxJunkSize
	IdleJunkSec   Range // idle junk interval, seconds: up to MaxIdleJunkSec

	// Rotation limits, sampled per connection by ConnParams.
	RotBytes   Range // bytes per connection
	RotSec     Range // seconds per connection
	RotStreams Range // streams per connection

	// HoldMsRange bounds the per-stream formation window.
	HoldMsRange Range

	// Flow-control rhythm, sampled per connection by ConnParams.
	WindowKiB Range
	CreditDiv Range
	BulkFlush Range

	// WriteBatch bounds how many bytes of ready frames go into one write, so
	// dialects differ in how their bulk data falls into packets: one frame per
	// write (packet sizes follow the frame mixture) up to large writes that
	// TCP cuts into full segments. It only gathers what is already waiting,
	// so it adds no delay.
	WriteBatch Range

	// StrangerSec bounds how long the server silently keeps reading from
	// a connection that has not authenticated. Each connection samples its
	// own value, and there is no byte limit at all, so a prober measures
	// no threshold (probe resistance).
	StrangerSec Range // from 30..120 to 180..900 s

	// UDP transport parameters (implemented in a later stage; the
	// dialect fixes them now so the whole grammar rotates together).
	UDPPrefix     Range // leading bytes of the first packets of a flow
	UDPPad        Range // padding per datagram
	UDPPortHopSec Range // port rotation interval
	UDPJunkPkts   Range // junk datagrams at flow start
	UDPJunkSize   Range // junk datagram sizes

	// paramsKey derives per-connection parameters; bound to the dialect
	// secret but distinct from every other derived key.
	paramsKey [32]byte
}

// FromServerSecret deterministically derives the dialect for a server
// dialect secret and epoch. The same (secret, epoch) pair always yields
// the same dialect; changing either rotates the grammar.
func FromServerSecret(secret [32]byte, epoch string) *Dialect {
	d := &Dialect{Version: Version, Epoch: epoch}

	seed := make([]byte, 0, 32+len(epoch))
	seed = append(seed, secret[:]...)
	seed = append(seed, epoch...)
	r := drbg.New("dialect", seed)
	copy(d.paramsKey[:], kdf.Derive("params-key", seed, nil, 32))

	d.Layout = Layout(r.Intn(int(LayoutCount)))
	d.LenEnc = LenEncoding(r.Intn(int(LenEncodingCount)))

	switch d.Layout {
	case L2:
		d.LenSize = 3 // fixed by the layout definition
	case L3:
		d.LenSize = 2
	case L4:
		d.LenSize = 3
	default:
		if r.Bool() {
			d.LenSize = 2
		} else {
			d.LenSize = 3
		}
	}

	d.LenOff = r.Uint16()

	perm := r.Perm(256)
	for i, v := range perm {
		d.Subst[i] = byte(v)
		d.SubstInv[byte(v)] = byte(i)
	}

	switch r.Intn(10) {
	case 0, 1, 2, 3:
		d.OpenMode = OpenHead
		d.Alphabet = drawAlphabet(r)
		lo := logInt(r, MinHeadRun, 64)
		d.Run = Range{lo, lo + logInt(r, 1, RunMax-lo)}
	case 4, 5, 6:
		d.OpenMode = OpenMid
		d.Alphabet = drawAlphabet(r)
		lo := logInt(r, MinMidRun, 96)
		d.Run = Range{lo, lo + logInt(r, 1, RunMax-lo)}
		d.LeadCap = logInt(r, OpeningProbe, LeadMax)
	default:
		d.OpenMode = OpenSkew
		d.Alphabet = drawSkewAlphabet(r)
		lo := MinSkewRun + r.Intn(200)
		d.Run = Range{lo, lo + logInt(r, 1, MaxSkewRun-lo)}
	}
	for _, c := range d.Alphabet {
		d.inAlpha[c] = true
	}

	// One component always carries bulk, so no dialect crawls on tiny frames.
	d.Sizes = []SizeComponent{drawSize(r, 256, 1448, 30)}
	for n := r.Intn(4); n > 0; n-- {
		d.Sizes = append(d.Sizes, drawSize(r, MinChunk, MaxChunk/2, 1))
	}

	lo := r.Intn(16)
	d.PadRange = Range{lo, lo + logInt(r, 8, MaxPad-lo)}

	lo = r.Intn(4)
	d.JunkHSFrames = Range{lo, lo + r.Intn(MaxJunkHS-lo+1)}
	lo = 24 + r.Intn(80)
	d.JunkSize = Range{lo, lo + logInt(r, 16, MaxJunkSize-lo)}
	lo = 3 + r.Intn(27)
	d.IdleJunkSec = Range{lo, lo + logInt(r, 2, MaxIdleJunkSec-lo)}

	lo = logInt(r, MinRotBytes, MaxRotBytes/2)
	d.RotBytes = Range{lo, lo + logInt(r, 1<<20, MaxRotBytes-lo)}
	lo = MinRotSec + r.Intn(481)
	d.RotSec = Range{lo, lo + logInt(r, 16, MaxRotSec-lo)}
	lo = MinRotStreams + r.Intn(5)
	d.RotStreams = Range{lo, lo + r.Intn(MaxRotStreams-lo+1)}
	lo = MinHoldMs + r.Intn(46)
	d.HoldMsRange = Range{lo, lo + logInt(r, 2, MaxHoldMs-lo)}

	lo = logInt(r, MinWindowKiB, MaxWindowKiB/2)
	d.WindowKiB = Range{lo, lo + logInt(r, 1, MaxWindowKiB-lo)}
	lo = MinCreditDiv + r.Intn(3)
	d.CreditDiv = Range{lo, lo + r.Intn(MaxCreditDiv-lo+1)}
	lo = logInt(r, MinBulkFlush, MaxBulkFlush/2)
	d.BulkFlush = Range{lo, lo + logInt(r, 16, MaxBulkFlush-lo)}

	d.StrangerSec = Range{30 + r.Intn(91), 180 + r.Intn(721)}
	d.noiseCap = logInt(r, OpeningProbe, LeadMax)

	d.UDPPrefix = Range{r.Intn(3), 2 + r.Intn(MaxUDPPrefix-1)}
	d.UDPPad = Range{r.Intn(8), 16 + r.Intn(MaxUDPPad-15)}
	d.UDPPortHopSec = Range{30 + r.Intn(31), 60 + r.Intn(MaxUDPHopSec-59)}
	d.UDPJunkPkts = Range{2 + r.Intn(3), 5 + r.Intn(MaxUDPJunkPkts-4)}
	d.UDPJunkSize = Range{40 + r.Intn(41), 200 + r.Intn(MaxUDPJunkSize-199)}

	lo = r.Intn(MaxJunkHS)
	d.JunkHSFramesS = Range{lo, lo + r.Intn(MaxJunkHS-lo+1)}

	lo = 0
	if r.Intn(4) != 0 {
		lo = logInt(r, 512, 16<<10)
	}
	d.WriteBatch = Range{lo, lo + logInt(r, 512, MaxWriteBatch-lo)}

	return d
}

// WithoutShield returns the same dialect with an opening of plain noise. Client
// and server must agree on it, like on the secret.
func (d *Dialect) WithoutShield() *Dialect {
	c := *d
	c.OpenMode = OpenNone
	return &c
}

// EffectiveEpoch returns the epoch in force at t. With days > 0 the dialect
// changes by itself every that many days, without touching any configuration.
func EffectiveEpoch(base string, days int, t time.Time) string {
	if days <= 0 {
		return base
	}
	const secsPerDay = 86400
	if int64(days) > math.MaxInt64/secsPerDay {
		return base + "@0"
	}
	return base + "@" + strconv.FormatInt(t.Unix()/(int64(days)*secsPerDay), 10)
}

// drawSize draws one mixture component whose lower bound is in [lo, hi].
func drawSize(r *drbg.DRBG, lo, hi, minWeight int) SizeComponent {
	from := logInt(r, lo, hi)
	return SizeComponent{
		Range:  Range{from, min(MaxChunk, from+logInt(r, 8, MaxChunk/2))},
		Weight: minWeight + r.Intn(100),
	}
}

// ConnParams are per-connection parameters sampled within dialect ranges.
// They are derived from the connection nonce (the client's random nonce
// transmitted inside the encrypted handshake), so both endpoints compute
// identical values without transmitting them.
type ConnParams struct {
	// JunkFrames and JunkFramesS are the exact numbers of junk frames the
	// client's and the server's handshake flights carry, so a receiver knows
	// where a flight ends. They are independent of each other.
	JunkFrames, JunkFramesS int
	// PadLo, PadHi narrow the dialect's pad range for this connection.
	PadLo, PadHi int
	// IdleJunkSec is this connection's idle junk interval.
	IdleJunkSec int
	// Rotation limits for this connection. Both endpoints compute them;
	// each endpoint enforces its own counters against them, and the
	// client can rotate just before the server would, avoiding GOAWAY
	// round trips.
	RotBytes   int
	RotSec     int
	RotStreams int
	// HoldMs is the formation window for a new stream's first data.
	HoldMs int
	// Window is the per-stream credit window in bytes; a credit frame goes
	// back after CreditBatch consumed bytes. BulkFlush ends the formation
	// window early at this many pending bytes.
	Window, CreditBatch, BulkFlush int
	// WriteBatchLo and WriteBatchHi narrow the dialect's WriteBatch; each
	// write draws its own target between them.
	WriteBatchLo, WriteBatchHi int
}

// ConnectionParams samples per-connection parameters for connNonce.
func (d *Dialect) ConnectionParams(connNonce [16]byte) *ConnParams {
	ikm := make([]byte, 0, 16+32)
	ikm = append(ikm, connNonce[:]...)
	ikm = append(ikm, d.paramsKey[:]...)
	r := drbg.New("conn", ikm)

	p := &ConnParams{}
	p.JunkFrames = r.Range(d.JunkHSFrames.Lo, d.JunkHSFrames.Hi)

	p.PadLo = r.Range(d.PadRange.Lo, d.PadRange.Hi)
	p.PadHi = r.Range(p.PadLo, d.PadRange.Hi)

	p.IdleJunkSec = r.Range(d.IdleJunkSec.Lo, d.IdleJunkSec.Hi)
	p.RotBytes = r.Range(d.RotBytes.Lo, d.RotBytes.Hi)
	p.RotSec = r.Range(d.RotSec.Lo, d.RotSec.Hi)
	p.RotStreams = r.Range(d.RotStreams.Lo, d.RotStreams.Hi)
	p.HoldMs = r.Range(d.HoldMsRange.Lo, d.HoldMsRange.Hi)
	p.Window = r.Range(d.WindowKiB.Lo, d.WindowKiB.Hi) << 10
	p.CreditBatch = p.Window / r.Range(d.CreditDiv.Lo, d.CreditDiv.Hi)
	p.BulkFlush = r.Range(d.BulkFlush.Lo, d.BulkFlush.Hi)
	p.JunkFramesS = r.Range(d.JunkHSFramesS.Lo, d.JunkHSFramesS.Hi)
	p.WriteBatchLo = r.Range(d.WriteBatch.Lo, d.WriteBatch.Hi)
	p.WriteBatchHi = r.Range(p.WriteBatchLo, d.WriteBatch.Hi)
	return p
}

// OpeningLen returns the opening's total length, determined by its first
// OpeningProbe bytes and the dialect's key. Lengths therefore vary per
// connection without any length field on the wire, and without the key the
// opening has no visible structure.
func (d *Dialect) OpeningLen(probe []byte) int {
	lead, run := d.openingLayout(probe)
	return lead + run
}

func (d *Dialect) openingLayout(probe []byte) (lead, run int) {
	seed := make([]byte, 0, len(d.paramsKey)+OpeningProbe)
	seed = append(seed, d.paramsKey[:]...)
	seed = append(seed, probe[:OpeningProbe]...)
	r := drbg.New("opening", seed)
	if d.OpenMode == OpenNone {
		return r.Range(OpeningProbe, d.noiseCap), 0
	}
	run = r.Range(d.Run.Lo, d.Run.Hi)
	if d.OpenMode == OpenMid {
		lead = r.Range(OpeningProbe, d.LeadCap)
	}
	return lead, run
}

// NewOpening draws the fresh bytes that open one connection.
func (d *Dialect) NewOpening(rng io.Reader) ([]byte, error) {
	probe := make([]byte, OpeningProbe)
	noiseFirst := d.OpenMode == OpenMid || d.OpenMode == OpenNone
	if !noiseFirst {
		if err := d.fillAlphabet(probe, rng); err != nil {
			return nil, err
		}
	} else if _, err := io.ReadFull(rng, probe); err != nil {
		return nil, err
	}
	lead, run := d.openingLayout(probe)
	out := make([]byte, lead+run)
	copy(out, probe)
	if !noiseFirst {
		return out, d.fillAlphabet(out[OpeningProbe:], rng)
	}
	if _, err := io.ReadFull(rng, out[OpeningProbe:lead]); err != nil {
		return nil, err
	}
	return out, d.fillAlphabet(out[lead:], rng)
}

// fillAlphabet fills b with uniform alphabet bytes, rejecting draws above the
// largest multiple of the alphabet size to avoid modulo bias.
func (d *Dialect) fillAlphabet(b []byte, rng io.Reader) error {
	n := len(d.Alphabet)
	limit := 256 - 256%n
	var buf [64]byte
	for i := 0; i < len(b); {
		if _, err := io.ReadFull(rng, buf[:]); err != nil {
			return err
		}
		for _, v := range buf {
			if int(v) < limit && i < len(b) {
				b[i] = d.Alphabet[int(v)%n]
				i++
			}
		}
	}
	return nil
}

// ValidOpening reports whether b could have come from NewOpening. It is a
// cheap filter before any key derivation; the keys authenticate the opening.
func (d *Dialect) ValidOpening(b []byte) bool {
	if len(b) < OpeningProbe {
		return false
	}
	lead, run := d.openingLayout(b)
	if len(b) != lead+run {
		return false
	}
	for _, c := range b[lead:] {
		if !d.inAlpha[c] {
			return false
		}
	}
	return true
}

// Binding returns a public, deterministic value that uniquely binds this
// dialect's derivation (dialect secret + epoch). Key derivation salts
// include it, so identical PSKs on different servers never produce
// interchangeable handshake or session keys.
func (d *Dialect) Binding() []byte {
	return kdf.Derive("binding", d.paramsKey[:], nil, 16)
}

// String returns a short human-readable description for logs (never
// containing secrets).
func (d *Dialect) String() string {
	return "dialect v" + strconv.Itoa(int(d.Version)) +
		" open=" + strconv.Itoa(int(d.OpenMode)) +
		" layout=" + d.Layout.String() +
		" len=" + d.LenEnc.String() + "/" + strconv.Itoa(d.LenSize)
}
