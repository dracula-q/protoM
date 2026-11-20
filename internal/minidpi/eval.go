package minidpi

import (
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"sort"
	"strings"
	"sync"
)

// Config sizes a bench run.
type Config struct {
	Dialects   int    // protoM servers, each with its own dialect
	Conns      int    // client sessions per protoM server
	SimServers int    // simulated servers per noise class
	SimConns   int    // sessions per simulated server
	RealConns  int    // sessions of TLS 1.3 and of cleartext
	Parallel   int    // capture concurrency
	Seed       uint64 // repeatable dialects and workloads
	NoShield   bool   // measure protoM with opening_shield off
}

// Collect captures every traffic class and extracts features.
func Collect(cfg Config) ([]Sample, error) {
	type job func() ([]*Trace, error)
	var jobs []job
	for i := 0; i < cfg.Dialects; i++ {
		jobs = append(jobs, func() ([]*Trace, error) {
			return CaptureProtoM(DialectSecret(cfg.Seed, i), fmt.Sprintf("dialect-%d", i), cfg.Conns, cfg.Seed+uint64(i), cfg.NoShield)
		})
	}
	for pi, prof := range SimProfiles() {
		for s := 0; s < cfg.SimServers; s++ {
			jobs = append(jobs, func() ([]*Trace, error) {
				return CaptureSim(prof, fmt.Sprintf("%s-%d", prof.class, s), cfg.SimConns, cfg.Seed*31+uint64(pi*1000+s))
			})
		}
	}
	for s := 0; s < cfg.SimServers*2; s++ {
		jobs = append(jobs, func() ([]*Trace, error) {
			return CaptureMuxNoise(fmt.Sprintf("sim-mux-real-%d", s), cfg.SimConns, cfg.Seed*43+uint64(s))
		})
	}
	// Real protocols: a few independent "servers" so the group split works.
	const realServers = 5
	for s := 0; s < realServers; s++ {
		jobs = append(jobs,
			func() ([]*Trace, error) {
				return CaptureTLS13(fmt.Sprintf("tls13-%d", s), cfg.RealConns/realServers, cfg.Seed*37+uint64(s))
			},
			func() ([]*Trace, error) {
				return CaptureCleartext(fmt.Sprintf("cleartext-%d", s), cfg.RealConns/realServers, cfg.Seed*41+uint64(s))
			})
	}

	var mu sync.Mutex
	var out []Sample
	var firstErr error
	sem := make(chan struct{}, max(1, cfg.Parallel))
	var wg sync.WaitGroup
	for _, j := range jobs {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			traces, err := j()
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				return
			}
			for _, t := range traces {
				out = append(out, Extract(t))
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	// Goroutines finish in any order; make the split independent of it.
	sort.SliceStable(out, func(a, b int) bool {
		if out[a].Group != out[b].Group {
			return out[a].Group < out[b].Group
		}
		return out[a].X[1] < out[b].X[1]
	})
	return out, nil
}

// isNoise reports whether a class is a fully encrypted look-alike. Separating
// protoM from TLS or cleartext says little: protoM does not imitate them, by
// design. The informative question is whether it stands out among noise.
func isNoise(class string) bool { return strings.HasPrefix(class, "sim-") }

// Result is one evaluation's scores.
type Result struct {
	AUC, TPR1, TPR01 Stat
}

// Stat is a mean and standard deviation over repetitions.
type Stat struct{ Mean, Std float64 }

func (s Stat) String() string { return fmt.Sprintf("%.3f±%.3f", s.Mean, s.Std) }

func stat(v []float64) Stat {
	m, sd := meanStd(v)
	return Stat{m, sd}
}

// Report is the outcome of a run.
type Report struct {
	Samples, Positives, Negatives int

	// Train on most dialects, test on unseen ones, against all negatives and
	// against noise look-alikes only.
	UnseenAll, UnseenNoise Result
	// Train on two dialects, test on a third: three independent servers.
	ThreeServers Result
	// Train and test on the same dialects: the upper bound.
	SameDialects Result

	// How well a classifier tells two dialects apart: higher means more diverse.
	DialectPairAUC Stat
	// A learned box of per-feature bounds, from known dialects: how much of an
	// unseen dialect and how much noise falls inside.
	EnvelopeTPR, EnvelopeFPR Stat

	// Unseen dialects against the hardest negative alone: a tunnel on the same
	// session layer, so simulator quirks cannot help the classifier.
	UnseenMuxReal, ThreeServersMuxReal Result

	GroupAUC map[string]Stat // unseen dialects vs noise, one feature group only
	Top      []string        // most used features

	PrefixRuleTPR, PrefixRuleFPR   float64
	OpeningRuleTPR, OpeningRuleFPR float64
	GFWExemptPos, GFWExemptNoise   float64
}

var benchForest = ForestConfig{Trees: 120, MaxDepth: 12, MinLeaf: 2}

type split struct{ train, test []Sample }

// groupsOf lists the distinct groups of the samples passing keep, sorted.
func groupsOf(samples []Sample, keep func(Sample) bool) []string {
	seen := map[string]bool{}
	for _, s := range samples {
		if keep(s) {
			seen[s.Group] = true
		}
	}
	out := make([]string, 0, len(seen))
	for g := range seen {
		out = append(out, g)
	}
	sort.Strings(out)
	return out
}

// groupSplit holds out the listed groups as the test set.
func groupSplit(samples []Sample, test map[string]bool) split {
	var sp split
	for _, s := range samples {
		if test[s.Group] {
			sp.test = append(sp.test, s)
		} else {
			sp.train = append(sp.train, s)
		}
	}
	return sp
}

func toXY(samples []Sample) ([][]float64, []bool) {
	x := make([][]float64, len(samples))
	y := make([]bool, len(samples))
	for i, s := range samples {
		x[i], y[i] = s.X, s.Positive
	}
	return x, y
}

// scoreSplit trains on sp.train and scores sp.test, split into positives and
// negatives that pass keep.
func scoreSplit(sp split, features []int, seed uint64, importance []float64, keep func(Sample) bool) (pos, neg []float64) {
	cfg := benchForest
	cfg.Seed = seed
	x, y := toXY(sp.train)
	f := TrainForest(cfg, x, y, features, importance)
	for _, s := range sp.test {
		if s.Positive {
			pos = append(pos, f.Score(s.X))
		} else if keep(s) {
			neg = append(neg, f.Score(s.X))
		}
	}
	return
}

type scores struct{ auc, t1, t01 []float64 }

func (sc *scores) add(pos, neg []float64) {
	sc.auc = append(sc.auc, AUC(pos, neg))
	sc.t1 = append(sc.t1, TPRAtFPR(pos, neg, 0.01))
	sc.t01 = append(sc.t01, TPRAtFPR(pos, neg, 0.001))
}

func (sc *scores) result() Result { return Result{stat(sc.auc), stat(sc.t1), stat(sc.t01)} }

// Evaluate runs all experiments on the samples.
func Evaluate(samples []Sample, seed uint64) *Report {
	rep := &Report{GroupAUC: map[string]Stat{}}
	rep.Samples = len(samples)
	for _, s := range samples {
		if s.Positive {
			rep.Positives++
		} else {
			rep.Negatives++
		}
	}
	rng := rand.New(rand.NewPCG(seed, 0x6576616c))
	dialects := groupsOf(samples, func(s Sample) bool { return s.Positive })
	negGroups := groupsOf(samples, func(s Sample) bool { return !s.Positive })
	all := func(Sample) bool { return true }
	noise := func(s Sample) bool { return isNoise(s.Class) }

	// Five folds over dialects, with negatives' servers held out too.
	const folds = 5
	dPerm := shuffled(dialects, rng)
	nPerm := shuffled(negGroups, rng)
	foldSplits := make([]split, folds)
	for k := 0; k < folds; k++ {
		test := map[string]bool{}
		for i, g := range dPerm {
			if i%folds == k {
				test[g] = true
			}
		}
		for i, g := range nPerm {
			if i%folds == k {
				test[g] = true
			}
		}
		foldSplits[k] = groupSplit(samples, test)
	}

	importance := make([]float64, len(featureDefs))
	muxReal := func(s Sample) bool { return s.Class == "sim-mux-real" }
	var sAll, sNoise, sMux scores
	groups := []string{GroupBytes, GroupHS, GroupSizes, GroupTiming}
	groupScores := make(map[string][]float64)
	for k, sp := range foldSplits {
		pos, neg := scoreSplit(sp, nil, seed+uint64(k), importance, all)
		sAll.add(pos, neg)
		pos, neg = scoreSplit(sp, nil, seed+uint64(k), nil, noise)
		sNoise.add(pos, neg)
		pos, neg = scoreSplit(sp, nil, seed+uint64(k), nil, muxReal)
		sMux.add(pos, neg)
		for _, g := range groups {
			// Train against noise only: with TLS in the mix, every group
			// would look strong just by separating TLS.
			gs := split{train: filter(sp.train, func(s Sample) bool { return s.Positive || isNoise(s.Class) }), test: sp.test}
			p, n := scoreSplit(gs, FeatureGroup(g), seed+uint64(k), nil, muxReal)
			groupScores[g] = append(groupScores[g], AUC(p, n))
		}
	}
	rep.UnseenAll, rep.UnseenNoise, rep.UnseenMuxReal = sAll.result(), sNoise.result(), sMux.result()
	for _, g := range groups {
		rep.GroupAUC[g] = stat(groupScores[g])
	}

	order := make([]int, len(importance))
	for i := range order {
		order[i] = i
	}
	sort.Slice(order, func(a, b int) bool { return importance[order[a]] > importance[order[b]] })
	total := 0.0
	for _, v := range importance {
		total += v
	}
	for _, i := range order[:min(8, len(order))] {
		rep.Top = append(rep.Top, fmt.Sprintf("%s (%.0f%%)", featureDefs[i].name, 100*importance[i]/total))
	}

	// Three independent servers: learn two dialects, detect the third.
	var three, threeMux scores
	for r := 0; r < 30 && len(dialects) >= 3; r++ {
		p := rng.Perm(len(dialects))
		trainD := map[string]bool{dialects[p[0]]: true, dialects[p[1]]: true}
		testD := dialects[p[2]]
		test := map[string]bool{testD: true}
		for i, g := range shuffled(negGroups, rng) {
			if i%3 == 0 {
				test[g] = true
			}
		}
		var sp split
		for _, s := range samples {
			switch {
			case test[s.Group]:
				sp.test = append(sp.test, s)
			case !s.Positive || trainD[s.Group]:
				sp.train = append(sp.train, s)
			}
		}
		pos, neg := scoreSplit(sp, nil, seed+uint64(100+r), nil, noise)
		three.add(pos, neg)
		pos, neg = scoreSplit(sp, nil, seed+uint64(100+r), nil, muxReal)
		threeMux.add(pos, neg)
	}
	rep.ThreeServers = three.result()
	rep.ThreeServersMuxReal = threeMux.result()

	// Same dialects in train and test, split by connection: the upper bound.
	var same scores
	for k := 0; k < folds; k++ {
		var sp split
		for i, s := range samples {
			if !s.Positive && !isNoise(s.Class) {
				sp.train = append(sp.train, s)
				continue
			}
			if i%folds == k {
				sp.test = append(sp.test, s)
			} else {
				sp.train = append(sp.train, s)
			}
		}
		pos, neg := scoreSplit(sp, nil, seed+uint64(200+k), nil, noise)
		same.add(pos, neg)
	}
	rep.SameDialects = same.result()

	// Do dialects differ from each other? No negatives involved.
	var pairAUC []float64
	byDialect := map[string][]Sample{}
	for _, s := range samples {
		if s.Positive {
			byDialect[s.Group] = append(byDialect[s.Group], s)
		}
	}
	for r := 0; r < 60 && len(dialects) >= 2; r++ {
		p := rng.Perm(len(dialects))
		a, b := byDialect[dialects[p[0]]], byDialect[dialects[p[1]]]
		var train, test []Sample
		for i, s := range a {
			s.Positive = true
			if i%2 == 0 {
				train = append(train, s)
			} else {
				test = append(test, s)
			}
		}
		for i, s := range b {
			s.Positive = false
			if i%2 == 0 {
				train = append(train, s)
			} else {
				test = append(test, s)
			}
		}
		cfg := benchForest
		cfg.Trees, cfg.Seed = 40, seed+uint64(300+r)
		x, y := toXY(train)
		f := TrainForest(cfg, x, y, nil, nil)
		var ps, ns []float64
		for _, s := range test {
			if s.Positive {
				ps = append(ps, f.Score(s.X))
			} else {
				ns = append(ns, f.Score(s.X))
			}
		}
		if len(ps) > 0 && len(ns) > 0 {
			pairAUC = append(pairAUC, AUC(ps, ns))
		}
	}
	rep.DialectPairAUC = stat(pairAUC)

	// A censor's hand-built envelope: min and max of a few readable features
	// over known dialects, applied to everything else.
	envNames := []string{"c_first_pkt", "c_flight", "s_flight", "c_lead_printable", "c_longest_printable",
		"c_mean", "s_mean", "s_std", "gap_after_s_flight", "c_small_frac"}
	var envT, envF []float64
	for k := 0; k < folds; k++ {
		sp := foldSplits[k]
		box := learnEnvelope(filter(sp.train, func(s Sample) bool { return s.Positive }), envNames)
		tp, fp, np, nn := 0.0, 0.0, 0.0, 0.0
		for _, s := range sp.test {
			switch {
			case s.Positive:
				np++
				if box.inside(s.X) {
					tp++
				}
			case isNoise(s.Class):
				nn++
				if box.inside(s.X) {
					fp++
				}
			}
		}
		envT = append(envT, tp/math.Max(1, np))
		envF = append(envF, fp/math.Max(1, nn))
	}
	rep.EnvelopeTPR, rep.EnvelopeFPR = stat(envT), stat(envF)

	// Rules that need no training.
	var posN, ruleP, exP, noiseN, ruleN, exN, openP, openN float64
	for _, s := range samples {
		switch {
		case s.Positive:
			posN++
			if OpeningRule(s.First) {
				openP++
			}
			if PrefixRule(s.First) {
				ruleP++
			}
			if GFWExempt(s.First) {
				exP++
			}
		case isNoise(s.Class):
			noiseN++
			if OpeningRule(s.First) {
				openN++
			}
			if PrefixRule(s.First) {
				ruleN++
			}
			if GFWExempt(s.First) {
				exN++
			}
		}
	}
	rep.PrefixRuleTPR = ruleP / math.Max(1, posN)
	rep.PrefixRuleFPR = ruleN / math.Max(1, noiseN)
	rep.OpeningRuleTPR = openP / math.Max(1, posN)
	rep.OpeningRuleFPR = openN / math.Max(1, noiseN)
	rep.GFWExemptPos = exP / math.Max(1, posN)
	rep.GFWExemptNoise = exN / math.Max(1, noiseN)
	return rep
}

type envelope struct {
	idx    []int
	lo, hi []float64
}

func learnEnvelope(samples []Sample, names []string) envelope {
	var e envelope
	for _, n := range names {
		for i, d := range featureDefs {
			if d.name == n {
				e.idx = append(e.idx, i)
			}
		}
	}
	e.lo = make([]float64, len(e.idx))
	e.hi = make([]float64, len(e.idx))
	for k, fi := range e.idx {
		v := make([]float64, 0, len(samples))
		for _, s := range samples {
			v = append(v, s.X[fi])
		}
		sort.Float64s(v)
		if len(v) > 0 {
			// 1st and 99th percentiles, so a stray connection does not
			// stretch the box.
			e.lo[k], e.hi[k] = v[len(v)/100], v[len(v)-1-len(v)/100]
		}
	}
	return e
}

func (e envelope) inside(x []float64) bool {
	for k, fi := range e.idx {
		if x[fi] < e.lo[k] || x[fi] > e.hi[k] {
			return false
		}
	}
	return true
}

func filter(samples []Sample, keep func(Sample) bool) []Sample {
	var out []Sample
	for _, s := range samples {
		if keep(s) {
			out = append(out, s)
		}
	}
	return out
}

func shuffled(v []string, rng *rand.Rand) []string {
	out := append([]string(nil), v...)
	rng.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

// Print writes the report as Markdown.
func (r *Report) Print(w io.Writer) {
	fmt.Fprintf(w, "Samples: %d (protoM %d, others %d)\n\n", r.Samples, r.Positives, r.Negatives)
	fmt.Fprintln(w, "| Experiment | AUC | TPR at FPR 1% | TPR at FPR 0.1% |")
	fmt.Fprintln(w, "|---|---|---|---|")
	row := func(name string, x Result) {
		fmt.Fprintf(w, "| %s | %s | %s | %s |\n", name, x.AUC, x.TPR1, x.TPR01)
	}
	row("Three servers: train on 2 dialects, detect a 3rd, vs noise", r.ThreeServers)
	row("Three servers, vs the tunnel on the same session layer", r.ThreeServersMuxReal)
	row("Unseen dialects vs noise", r.UnseenNoise)
	row("Unseen dialects vs the tunnel on the same session layer", r.UnseenMuxReal)
	row("Unseen dialects vs all negatives", r.UnseenAll)
	row("Same dialects in train and test, vs noise (upper bound)", r.SameDialects)
	fmt.Fprintln(w)
	fmt.Fprintln(w, "| Feature group alone, unseen dialects vs same-session-layer tunnel | AUC |")
	fmt.Fprintln(w, "|---|---|")
	for _, g := range []string{GroupBytes, GroupHS, GroupSizes, GroupTiming} {
		fmt.Fprintf(w, "| %s | %s |\n", g, r.GroupAUC[g])
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "Most used features: %s\n\n", strings.Join(r.Top, ", "))
	fmt.Fprintf(w, "Two dialects told apart: AUC %s (0.5 = identical, 1 = fully distinct)\n", r.DialectPairAUC)
	fmt.Fprintf(w, "Envelope of known dialects: holds %s of unseen dialects, %s of noise look-alikes\n", r.EnvelopeTPR, r.EnvelopeFPR)
	fmt.Fprintf(w, "Prefix rule (6-15 printable bytes, then noise): catches %.1f%% of protoM, flags %.1f%% of noise look-alikes\n",
		100*r.PrefixRuleTPR, 100*r.PrefixRuleFPR)
	fmt.Fprintf(w, "Opening rule (printable shield, then noise): catches %.1f%% of protoM, flags %.1f%% of noise look-alikes\n",
		100*r.OpeningRuleTPR, 100*r.OpeningRuleFPR)
	fmt.Fprintf(w, "GFW exemptions (Wu et al. '23): %.1f%% of protoM exempt, %.1f%% of noise look-alikes exempt\n",
		100*r.GFWExemptPos, 100*r.GFWExemptNoise)
}
