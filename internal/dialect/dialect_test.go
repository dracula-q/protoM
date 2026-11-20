package dialect

import (
	"bytes"
	"crypto/rand"
	"math/bits"
	"slices"
	"testing"
	"time"
)

func randomSecret(t *testing.T) [32]byte {
	t.Helper()
	var s [32]byte
	if _, err := rand.Read(s[:]); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestDeterminism(t *testing.T) {
	secret := randomSecret(t)
	a := FromServerSecret(secret, "2026-11")
	b := FromServerSecret(secret, "2026-11")
	if a.Layout != b.Layout || a.LenEnc != b.LenEnc || a.LenSize != b.LenSize ||
		a.LenOff != b.LenOff || a.OpenMode != b.OpenMode || a.Run != b.Run ||
		!bytes.Equal(a.Alphabet, b.Alphabet) || !slices.Equal(a.Sizes, b.Sizes) {
		t.Fatal("dialect derivation is not deterministic")
	}
	if !bytes.Equal(a.Subst[:], b.Subst[:]) {
		t.Fatal("dialect arrays are not deterministic")
	}
	if a.RotBytes != b.RotBytes || a.RotSec != b.RotSec || a.RotStreams != b.RotStreams ||
		a.HoldMsRange != b.HoldMsRange {
		t.Fatal("rotation parameters are not deterministic")
	}
	if a.Version != Version {
		t.Fatalf("version mismatch: %d", a.Version)
	}
}

func TestEpochRotatesDialect(t *testing.T) {
	secret := randomSecret(t)
	a := FromServerSecret(secret, "epoch-one")
	b := FromServerSecret(secret, "epoch-two")
	diff := 0
	if a.Layout != b.Layout {
		diff++
	}
	if a.LenEnc != b.LenEnc || a.LenSize != b.LenSize {
		diff++
	}
	if !bytes.Equal(a.Subst[:], b.Subst[:]) {
		diff++
	}
	if a.LenOff != b.LenOff {
		diff++
	}
	if diff == 0 {
		t.Fatal("epoch change produced an identical dialect (implausible)")
	}
}

func TestSecretsProduceVariedGrammars(t *testing.T) {
	const n = 64
	layouts := make(map[Layout]int)
	lenEncs := make(map[LenEncoding]int)
	substs := make(map[[32]byte]bool)
	for i := 0; i < n; i++ {
		d := FromServerSecret(randomSecret(t), "2026-11")
		layouts[d.Layout]++
		lenEncs[d.LenEnc]++
		var head [32]byte
		copy(head[:], d.Subst[:32])
		substs[head] = true
	}
	// With 5 layouts over 64 servers, expect >= 4 distinct ones.
	if len(layouts) < 4 {
		t.Fatalf("too little layout variety: %v", layouts)
	}
	if len(lenEncs) < 3 {
		t.Fatalf("too little length-encoding variety: %v", lenEncs)
	}
	if len(substs) < n-1 {
		t.Fatalf("substitution tables collide across servers: %d distinct", len(substs))
	}
}

func TestParameterRanges(t *testing.T) {
	for i := 0; i < 200; i++ {
		d := FromServerSecret(randomSecret(t), "check")

		switch d.OpenMode {
		case OpenHead:
			if d.Run.Lo < MinHeadRun || d.Run.Hi > RunMax {
				t.Fatalf("head run invalid: %+v", d.Run)
			}
		case OpenMid:
			if d.Run.Lo < MinMidRun || d.Run.Hi > RunMax || d.LeadCap < OpeningProbe || d.LeadCap > LeadMax {
				t.Fatalf("mid opening invalid: %+v lead %d", d.Run, d.LeadCap)
			}
		case OpenSkew:
			if d.Run.Lo < MinSkewRun || d.Run.Hi > MaxSkewRun {
				t.Fatalf("skew run invalid: %+v", d.Run)
			}
		}
		if len(d.Alphabet) < MinAlphabet {
			t.Fatalf("alphabet too small: %d", len(d.Alphabet))
		}
		if d.RotBytes.Lo < MinRotBytes || d.RotBytes.Hi > MaxRotBytes || d.RotBytes.Lo > d.RotBytes.Hi {
			t.Fatalf("rotation bytes invalid: %+v", d.RotBytes)
		}
		if d.RotSec.Lo < MinRotSec || d.RotSec.Hi > MaxRotSec || d.RotSec.Lo > d.RotSec.Hi {
			t.Fatalf("rotation seconds invalid: %+v", d.RotSec)
		}
		if d.RotStreams.Lo < MinRotStreams || d.RotStreams.Hi > MaxRotStreams || d.RotStreams.Lo > d.RotStreams.Hi {
			t.Fatalf("rotation streams invalid: %+v", d.RotStreams)
		}
		if d.HoldMsRange.Lo < MinHoldMs || d.HoldMsRange.Hi > MaxHoldMs || d.HoldMsRange.Lo > d.HoldMsRange.Hi {
			t.Fatalf("hold window invalid: %+v", d.HoldMsRange)
		}
		if len(d.Sizes) < 1 || len(d.Sizes) > 4 || d.Sizes[0].Lo < 256 || d.Sizes[0].Weight < 30 {
			t.Fatalf("size mixture invalid: %+v", d.Sizes)
		}
		for _, c := range d.Sizes {
			if c.Lo < MinChunk || c.Hi > MaxChunk || c.Lo > c.Hi || c.Weight < 1 {
				t.Fatalf("size component invalid: %+v", c)
			}
		}
		if d.WindowKiB.Lo < MinWindowKiB || d.WindowKiB.Hi > MaxWindowKiB || d.WindowKiB.Lo > d.WindowKiB.Hi {
			t.Fatalf("window invalid: %+v", d.WindowKiB)
		}
		if d.CreditDiv.Lo < MinCreditDiv || d.CreditDiv.Hi > MaxCreditDiv || d.CreditDiv.Lo > d.CreditDiv.Hi {
			t.Fatalf("credit divisor invalid: %+v", d.CreditDiv)
		}
		if d.BulkFlush.Lo < MinBulkFlush || d.BulkFlush.Hi > MaxBulkFlush || d.BulkFlush.Lo > d.BulkFlush.Hi {
			t.Fatalf("bulk flush invalid: %+v", d.BulkFlush)
		}
		if d.PadRange.Lo < 0 || d.PadRange.Hi > MaxPad || d.PadRange.Lo > d.PadRange.Hi {
			t.Fatalf("pad range invalid: %+v", d.PadRange)
		}
		if d.JunkHSFrames.Lo < 0 || d.JunkHSFrames.Hi > MaxJunkHS || d.JunkHSFrames.Lo > d.JunkHSFrames.Hi {
			t.Fatalf("junk frames invalid: %+v", d.JunkHSFrames)
		}
		if d.JunkSize.Lo < 24 || d.JunkSize.Hi > MaxJunkSize || d.JunkSize.Lo > d.JunkSize.Hi {
			t.Fatalf("junk size invalid: %+v", d.JunkSize)
		}
		if d.IdleJunkSec.Lo < 3 || d.IdleJunkSec.Hi > MaxIdleJunkSec || d.IdleJunkSec.Lo > d.IdleJunkSec.Hi {
			t.Fatalf("idle junk invalid: %+v", d.IdleJunkSec)
		}
		if d.StrangerSec.Lo < 30 || d.StrangerSec.Hi > 900 || d.StrangerSec.Lo >= d.StrangerSec.Hi {
			t.Fatalf("stranger window invalid: %+v", d.StrangerSec)
		}
		if d.UDPPrefix.Hi > MaxUDPPrefix || d.UDPPad.Hi > MaxUDPPad ||
			d.UDPPortHopSec.Hi > MaxUDPHopSec || d.UDPJunkPkts.Hi > MaxUDPJunkPkts ||
			d.UDPJunkSize.Hi > MaxUDPJunkSize {
			t.Fatalf("UDP ranges exceed caps: %+v %+v %+v %+v %+v",
				d.UDPPrefix, d.UDPPad, d.UDPPortHopSec, d.UDPJunkPkts, d.UDPJunkSize)
		}

		// Layout/length-size consistency.
		switch d.Layout {
		case L2, L4:
			if d.LenSize != 3 {
				t.Fatal("L2/L4 must use a 3-byte length field")
			}
		case L3:
			if d.LenSize != 2 {
				t.Fatal("L3 must use a 2-byte length field")
			}
		default:
			if d.LenSize != 2 && d.LenSize != 3 {
				t.Fatalf("bad LenSize %d", d.LenSize)
			}
		}

		// Subst must be a bijection.
		seen := make([]bool, 256)
		for _, v := range d.Subst {
			if seen[v] {
				t.Fatal("Subst is not a bijection")
			}
			seen[v] = true
		}
	}
}

func TestConnectionParams(t *testing.T) {
	d := FromServerSecret(randomSecret(t), "conn")

	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	a := d.ConnectionParams(nonce)
	b := d.ConnectionParams(nonce)
	if a.JunkFrames != b.JunkFrames || a.PadLo != b.PadLo || a.PadHi != b.PadHi ||
		a.IdleJunkSec != b.IdleJunkSec || a.RotBytes != b.RotBytes ||
		a.RotSec != b.RotSec || a.RotStreams != b.RotStreams || a.HoldMs != b.HoldMs {
		t.Fatal("ConnectionParams is not deterministic")
	}

	if a.JunkFrames < d.JunkHSFrames.Lo || a.JunkFrames > d.JunkHSFrames.Hi {
		t.Fatalf("junk count outside range")
	}
	if a.PadLo < d.PadRange.Lo || a.PadHi > d.PadRange.Hi || a.PadLo > a.PadHi {
		t.Fatalf("pad narrowing invalid: %d..%d in %+v", a.PadLo, a.PadHi, d.PadRange)
	}
	if a.IdleJunkSec < d.IdleJunkSec.Lo || a.IdleJunkSec > d.IdleJunkSec.Hi {
		t.Fatalf("idle junk outside range")
	}
	if a.RotBytes < d.RotBytes.Lo || a.RotBytes > d.RotBytes.Hi ||
		a.RotSec < d.RotSec.Lo || a.RotSec > d.RotSec.Hi ||
		a.RotStreams < d.RotStreams.Lo || a.RotStreams > d.RotStreams.Hi ||
		a.HoldMs < d.HoldMsRange.Lo || a.HoldMs > d.HoldMsRange.Hi {
		t.Fatalf("rotation sample outside range")
	}
	if a.Window < d.WindowKiB.Lo<<10 || a.Window > d.WindowKiB.Hi<<10 || a.CreditBatch < 1 || a.CreditBatch >= a.Window ||
		a.BulkFlush < d.BulkFlush.Lo || a.BulkFlush > d.BulkFlush.Hi {
		t.Fatalf("flow control sample outside range: %+v", a)
	}
}

func TestOpenings(t *testing.T) {
	modes := map[OpeningMode]int{}
	for di := 0; di < 200; di++ {
		d := FromServerSecret(randomSecret(t), "open")
		modes[d.OpenMode]++
		lengths := map[int]bool{}
		for i := 0; i < 50; i++ {
			b, err := d.NewOpening(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			if !d.ValidOpening(b) {
				t.Fatalf("%s: own opening rejected", d)
			}
			if d.OpeningLen(b) != len(b) {
				t.Fatalf("%s: OpeningLen %d for %d bytes", d, d.OpeningLen(b), len(b))
			}
			lengths[len(b)] = true
			lead, run := d.openingLayout(b)
			if run < d.Run.Lo || run > d.Run.Hi {
				t.Fatalf("%s: run %d outside %+v", d, run, d.Run)
			}
			for _, c := range b[lead:] {
				if !slices.Contains(d.Alphabet, c) {
					t.Fatalf("%s: byte %#x outside the alphabet", d, c)
				}
			}
			if d.OpenMode == OpenSkew {
				for _, c := range b {
					if n := bits.OnesCount8(c); n > 2 && n < 6 {
						t.Fatalf("%s: byte %#x has %d bits", d, c, n)
					}
				}
			}
		}
		if d.Run.Hi-d.Run.Lo > 20 && len(lengths) < 3 {
			t.Fatalf("%s: opening length does not vary per connection: %v", d, lengths)
		}
		bad := make([]byte, d.Run.Lo+LeadMax)
		if d.ValidOpening(bad) && d.OpenMode != OpenSkew {
			t.Fatalf("%s: zero bytes accepted", d)
		}
	}
	if len(modes) != 3 {
		t.Fatalf("generator did not produce all opening modes: %v", modes)
	}
}

// TestFewSharedValues guards the goal of the generator: across servers,
// parameters that a censor could use must not cluster.
func TestFewSharedValues(t *testing.T) {
	const n = 300
	comps := map[int]int{}
	var runs, windows, junk []int
	for i := 0; i < n; i++ {
		d := FromServerSecret(randomSecret(t), "spread")
		comps[len(d.Sizes)]++
		runs = append(runs, d.Run.Hi)
		windows = append(windows, d.WindowKiB.Hi)
		junk = append(junk, d.JunkSize.Hi)
	}
	if len(comps) != 4 {
		t.Fatalf("size mixture component counts: %v", comps)
	}
	for name, v := range map[string][]int{"run": runs, "window": windows, "junk": junk} {
		slices.Sort(v)
		lo, hi := v[n/10], v[n*9/10]
		if hi < 3*lo {
			t.Fatalf("%s: 10th to 90th percentile only spans %d..%d", name, lo, hi)
		}
	}
}

func TestString(t *testing.T) {
	d := FromServerSecret(randomSecret(t), "s")
	if len(d.String()) == 0 {
		t.Fatal("empty dialect description")
	}
}

func TestWithoutShield(t *testing.T) {
	d := FromServerSecret(randomSecret(t), "plain")
	n := d.WithoutShield()
	if n.OpenMode != OpenNone || d.OpenMode == OpenNone {
		t.Fatal("WithoutShield must change only the copy")
	}
	if n.Layout != d.Layout || !slices.Equal(n.Sizes, d.Sizes) {
		t.Fatal("WithoutShield changed the rest of the grammar")
	}
	lengths := map[int]bool{}
	for i := 0; i < 200; i++ {
		b, err := n.NewOpening(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if !n.ValidOpening(b) || n.OpeningLen(b) != len(b) || len(b) < OpeningProbe || len(b) > LeadMax {
			t.Fatalf("bad opening of %d bytes", len(b))
		}
		lengths[len(b)] = true
	}
	if n.noiseCap > OpeningProbe+20 && len(lengths) < 3 {
		t.Fatalf("noise length does not vary: %v", lengths)
	}
}

func TestEffectiveEpoch(t *testing.T) {
	at := func(day int64) time.Time { return time.Unix(day*86400+5, 0) }
	if EffectiveEpoch("base", 0, at(100)) != "base" {
		t.Fatal("days=0 must keep the epoch")
	}
	if EffectiveEpoch("base", 30, at(30)) != EffectiveEpoch("base", 30, at(59)) {
		t.Fatal("epoch changed inside a period")
	}
	if EffectiveEpoch("base", 30, at(59)) == EffectiveEpoch("base", 30, at(60)) {
		t.Fatal("epoch did not change at the boundary")
	}
	a := FromServerSecret(randomSecret(t), EffectiveEpoch("base", 30, at(30)))
	if a.Epoch == "base" {
		t.Fatal("derived epoch must differ from the base")
	}
}

// The server's handshake flight is not sized like the client's: its junk count
// has its own range per dialect and its own value per connection.
func TestServerFlightJunkIsIndependent(t *testing.T) {
	rangesDiffer, countsDiffer := 0, 0
	for i := 0; i < 200; i++ {
		var secret [32]byte
		secret[0], secret[1] = byte(i), byte(i>>8)
		d := FromServerSecret(secret, "junk-test")
		if d.JunkHSFramesS != d.JunkHSFrames {
			rangesDiffer++
		}
		var nonce [16]byte
		nonce[0] = byte(i)
		p := d.ConnectionParams(nonce)
		if p.JunkFramesS < d.JunkHSFramesS.Lo || p.JunkFramesS > d.JunkHSFramesS.Hi || p.JunkFramesS > MaxJunkHS {
			t.Fatalf("server junk %d outside %v", p.JunkFramesS, d.JunkHSFramesS)
		}
		if p.JunkFramesS != p.JunkFrames {
			countsDiffer++
		}
	}
	if rangesDiffer < 150 || countsDiffer < 120 {
		t.Fatalf("server and client junk too alike: ranges differ in %d/200, counts in %d/200", rangesDiffer, countsDiffer)
	}
}
