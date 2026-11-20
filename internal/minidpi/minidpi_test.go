package minidpi

import (
	"crypto/rand"
	"math"
	mrand "math/rand/v2"
	"testing"
	"time"

	"protom/internal/dialect"
	"protom/internal/handshake"
)

// TestOpeningsPassExemptions is the invariant of the opening: whatever form a
// dialect draws, the first packet stays exempt from "fully random" blocking, at
// the usual segment sizes.
func TestOpeningsPassExemptions(t *testing.T) {
	modes := map[dialect.OpeningMode]bool{}
	for di := 0; di < 3000; di++ {
		var secret [32]byte
		rand.Read(secret[:])
		d := dialect.FromServerSecret(secret, "shield")
		modes[d.OpenMode] = true
		var u handshake.User
		rand.Read(u.ID[:])
		rand.Read(u.PSK[:])
		for c := 0; c < 10; c++ {
			init, err := handshake.ClientInitiate(d, u, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			for _, mss := range []int{536, 1200, MSS, 1460} {
				first := init.Wire[:min(mss, len(init.Wire))]
				if !GFWExempt(first) {
					t.Fatalf("%s: %d-byte first packet not exempt (mss %d, popcount %.2f)",
						d, len(first), mss, popcountMean(first))
				}
			}
		}
	}
	if len(modes) != 3 {
		t.Fatalf("opening modes seen: %v", modes)
	}
}

func TestGFWExemptRules(t *testing.T) {
	noise := make([]byte, 1000)
	rand.Read(noise)
	// Random bytes are almost never exempt: clear the printable bytes that
	// could form a run, keeping popcount near 4.
	for i, b := range noise {
		if printable(b) {
			noise[i] = 0x80 | b
		}
	}
	if pc := popcountMean(noise); pc <= 3.4 || pc >= 4.6 {
		t.Fatalf("test noise popcount %.2f", pc)
	}
	if GFWExempt(noise) {
		t.Fatal("noise is exempt")
	}
	withHead := append([]byte("abcdef"), noise...)
	if !GFWExempt(withHead) {
		t.Fatal("Ex2: six printable bytes at the start")
	}
	if GFWExempt(append([]byte("abcde"), noise...)) {
		t.Fatal("Ex2: five printable bytes are not enough")
	}
	mid := append(append(noise[:10:10], []byte("aaaaaaaaaaaaaaaaaaaaa")...), noise...)
	if !GFWExempt(mid) {
		t.Fatal("Ex4: 21 printable bytes")
	}
	if GFWExempt(append(append(noise[:10:10], []byte("aaaaaaaaaaaaaaaaaaaa")...), noise...)) {
		t.Fatal("Ex4: 20 printable bytes are not enough")
	}
	low := make([]byte, 100)
	if !GFWExempt(low) {
		t.Fatal("Ex1: low popcount")
	}
}

func TestForestLearnsAndGeneralizes(t *testing.T) {
	rng := mrand.New(mrand.NewPCG(1, 2))
	gen := func(n int) ([][]float64, []bool) {
		x := make([][]float64, n)
		y := make([]bool, n)
		for i := range x {
			y[i] = rng.IntN(2) == 0
			v := rng.NormFloat64()
			if y[i] {
				v += 3
			}
			x[i] = []float64{rng.Float64(), v, rng.Float64()}
		}
		return x, y
	}
	x, y := gen(400)
	f := TrainForest(ForestConfig{Trees: 30, MaxDepth: 6, MinLeaf: 2, Seed: 1}, x, y, nil, nil)
	tx, ty := gen(400)
	var pos, neg []float64
	for i := range tx {
		if ty[i] {
			pos = append(pos, f.Score(tx[i]))
		} else {
			neg = append(neg, f.Score(tx[i]))
		}
	}
	if auc := AUC(pos, neg); auc < 0.9 {
		t.Fatalf("AUC %.3f on an easy problem", auc)
	}

	// Pure noise features must not produce skill on fresh data.
	for i := range x {
		x[i][1] = rng.Float64()
	}
	f = TrainForest(ForestConfig{Trees: 30, MaxDepth: 6, MinLeaf: 2, Seed: 2}, x, y, nil, nil)
	pos, neg = nil, nil
	for i := range tx {
		tx[i][1] = rng.Float64()
		if ty[i] {
			pos = append(pos, f.Score(tx[i]))
		} else {
			neg = append(neg, f.Score(tx[i]))
		}
	}
	if auc := AUC(pos, neg); math.Abs(auc-0.5) > 0.1 {
		t.Fatalf("AUC %.3f on pure noise", auc)
	}
}

func TestMetrics(t *testing.T) {
	if got := AUC([]float64{1, 1}, []float64{0, 0}); got != 1 {
		t.Fatalf("separated AUC = %v", got)
	}
	if got := AUC([]float64{0.5}, []float64{0.5}); got != 0.5 {
		t.Fatalf("tied AUC = %v", got)
	}
	neg := make([]float64, 100)
	for i := range neg {
		neg[i] = float64(i) / 100
	}
	if got := TPRAtFPR([]float64{0.995, 0.5}, neg, 0.01); got != 0.5 {
		t.Fatalf("TPR = %v", got)
	}
}

func TestFeaturesMatchDefinitions(t *testing.T) {
	tr := &Trace{Head: [2][]byte{[]byte("abcdef\x80\x81"), {0xff, 0x00}}}
	tr.Segs = []Segment{
		{At: time.Millisecond, Dir: C2S, Size: 8},
		{At: 20 * time.Millisecond, Dir: S2C, Size: 2},
	}
	s := Extract(tr)
	if len(s.X) != len(featureDefs) {
		t.Fatalf("%d values for %d features", len(s.X), len(featureDefs))
	}
	for i, name := range FeatureNames() {
		if name == "c_lead_printable" && s.X[i] != 6 {
			t.Fatalf("c_lead_printable = %v", s.X[i])
		}
	}
}

// TestBenchEndToEnd runs a tiny capture and evaluation of every traffic class.
func TestBenchEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("captures real traffic")
	}
	samples, err := Collect(Config{Dialects: 6, Conns: 3, SimServers: 1, SimConns: 3, RealConns: 5, Parallel: 4, Seed: 7})
	if err != nil {
		t.Fatal(err)
	}
	classes := map[string]int{}
	for _, s := range samples {
		classes[s.Class]++
		if s.Positive && !GFWExempt(s.First) {
			t.Fatalf("captured protoM first packet is not exempt: %x", s.First)
		}
	}
	for _, c := range []string{"protom", "tls13", "cleartext", "sim-mux-real", "sim-mux-tunnel", "sim-salted-aead"} {
		if classes[c] == 0 {
			t.Fatalf("no samples of %s: %v", c, classes)
		}
	}
	rep := Evaluate(samples, 7)
	if rep.Positives == 0 || rep.UnseenAll.AUC.Mean < 0.5 {
		t.Fatalf("implausible report: %+v", rep)
	}
}

// TestNoShieldIsPlainNoise checks that the toggle really removes the shield, and
// that the handshake still completes through the real stack.
func TestNoShieldIsPlainNoise(t *testing.T) {
	exempt, total := 0, 0
	for di := 0; di < 300; di++ {
		var secret [32]byte
		rand.Read(secret[:])
		d := dialect.FromServerSecret(secret, "plain").WithoutShield()
		var u handshake.User
		rand.Read(u.ID[:])
		rand.Read(u.PSK[:])
		init, err := handshake.ClientInitiate(d, u, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		total++
		if GFWExempt(init.Wire[:min(MSS, len(init.Wire))]) {
			exempt++
		}
	}
	// A short flight of pure noise can pass by chance (popcount of a small
	// packet), so this is a rate, not zero.
	if exempt*100 > total*10 {
		t.Fatalf("%d of %d plain openings are exempt", exempt, total)
	}
	traces, err := CaptureProtoM(DialectSecret(3, 3), "plain", 2, 3, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(traces) == 0 {
		t.Fatal("no traffic with the shield off")
	}
}
