package minidpi

import (
	"bytes"
	"math"
	"math/bits"
	"sort"
)

// Feature groups, used to find what gives a protocol away.
const (
	GroupBytes  = "bytes"     // content of the opening bytes
	GroupHS     = "handshake" // sizes and order of the first flights
	GroupSizes  = "sizes"     // packet size distribution
	GroupTiming = "timing"    // inter-packet times
)

type featureDef struct {
	name  string
	group string
}

// Sample is a trace as the classifier sees it.
type Sample struct {
	X        []float64
	Positive bool
	Class    string
	Group    string
	First    []byte // first client packet, for rule-based detectors
}

var featureDefs []featureDef

func def(group string, names ...string) {
	for _, n := range names {
		featureDefs = append(featureDefs, featureDef{n, group})
	}
}

const earlyPackets = 8

func init() {
	def(GroupBytes,
		"c_lead_printable", "c_longest_printable", "c_printable_frac", "c_entropy_64",
		"c_entropy_all", "c_popcount", "c_lead_entropy", "c_alphabet",
		"c_run_start", "s_lead_printable", "s_longest_printable", "s_printable_frac",
		"s_entropy_64", "s_popcount", "stream_chi2",
	)
	def(GroupHS,
		"c_first_pkt", "c_flight", "s_flight", "c_flight_pkts", "s_flight_pkts", "flight_ratio",
		"c_second_flight", "s_second_flight",
	)
	for i := 0; i < earlyPackets; i++ {
		def(GroupSizes, sizeName("c", i), sizeName("s", i))
	}
	def(GroupSizes,
		"c_mean", "c_std", "s_mean", "s_std", "c_mss_frac", "s_mss_frac",
		"c_small_frac", "s_small_frac", "s_distinct", "c_distinct", "byte_ratio",
	)
	for i := 0; i < 8; i++ {
		def(GroupSizes, "s_hist"+string(rune('0'+i)))
	}
	def(GroupTiming,
		"gap_after_s_flight", "c_iat_mean", "c_iat_std", "s_iat_mean", "s_iat_std",
		"s_iat_p90", "duration", "first_reply_time",
	)
}

func sizeName(dir string, i int) string { return dir + "_size" + string(rune('0'+i)) }

// FeatureNames returns the feature names in vector order.
func FeatureNames() []string {
	names := make([]string, len(featureDefs))
	for i, d := range featureDefs {
		names[i] = d.name
	}
	return names
}

// FeatureGroup returns the indices of a group's features.
func FeatureGroup(group string) []int {
	var out []int
	for i, d := range featureDefs {
		if d.group == group {
			out = append(out, i)
		}
	}
	return out
}

func printable(b byte) bool { return b >= 0x20 && b <= 0x7e }

func leadPrintable(b []byte) int {
	for i, c := range b {
		if !printable(c) {
			return i
		}
	}
	return len(b)
}

// longestPrintable returns the longest run of printable bytes and its start.
func longestPrintable(b []byte) (length, start int) {
	cur := 0
	for i, c := range b {
		if printable(c) {
			cur++
			if cur > length {
				length, start = cur, i-cur+1
			}
		} else {
			cur = 0
		}
	}
	return
}

func printableFrac(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	n := 0
	for _, c := range b {
		if printable(c) {
			n++
		}
	}
	return float64(n) / float64(len(b))
}

// entropy returns the Shannon entropy of b in bits per byte.
func entropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var counts [256]int
	for _, c := range b {
		counts[c]++
	}
	e := 0.0
	for _, n := range counts {
		if n > 0 {
			p := float64(n) / float64(len(b))
			e -= p * math.Log2(p)
		}
	}
	return e
}

func popcountMean(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	n := 0
	for _, c := range b {
		n += bits.OnesCount8(c)
	}
	return float64(n) / float64(len(b))
}

func alphabetSize(b []byte) int {
	var seen [256]bool
	n := 0
	for _, c := range b {
		if !seen[c] {
			seen[c] = true
			n++
		}
	}
	return n
}

// chi2 measures how far bytes are from uniform; noise scores near 255.
func chi2(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var counts [256]int
	for _, c := range b {
		counts[c]++
	}
	want := float64(len(b)) / 256
	x := 0.0
	for _, n := range counts {
		d := float64(n) - want
		x += d * d / want
	}
	return x
}

func meanStd(v []float64) (float64, float64) {
	if len(v) == 0 {
		return 0, 0
	}
	sum := 0.0
	for _, x := range v {
		sum += x
	}
	m := sum / float64(len(v))
	ss := 0.0
	for _, x := range v {
		ss += (x - m) * (x - m)
	}
	return m, math.Sqrt(ss / float64(len(v)))
}

// FirstPacket returns the first client segment's bytes.
func (t *Trace) FirstPacket() []byte {
	for _, s := range t.Segs {
		if s.Dir == C2S {
			return t.Head[C2S][:min(s.Size, len(t.Head[C2S]))]
		}
	}
	return nil
}

// Extract computes a trace's feature vector.
func Extract(t *Trace) Sample {
	x := make([]float64, 0, len(featureDefs))
	put := func(v ...float64) { x = append(x, v...) }

	first := t.FirstPacket()
	sHead := t.Head[S2C]
	var sFirst []byte
	for _, s := range t.Segs {
		if s.Dir == S2C {
			sFirst = sHead[:min(s.Size, len(sHead))]
			break
		}
	}

	lead := leadPrintable(first)
	longest, runStart := longestPrintable(first)
	sLongest, _ := longestPrintable(sFirst)
	put(float64(lead), float64(longest), printableFrac(first), entropy(first[:min(64, len(first))]),
		entropy(first), popcountMean(first), entropy(first[:min(lead, len(first))]),
		float64(alphabetSize(first[:lead])), float64(runStart),
		float64(leadPrintable(sFirst)), float64(sLongest), printableFrac(sFirst),
		entropy(sFirst[:min(64, len(sFirst))]), popcountMean(sFirst), chi2(t.Head[S2C]))

	// Flights: the runs of same-direction segments that open the connection.
	flights := [4]int{}
	pkts := [2]int{}
	flight, dir := 0, C2S
	var firstReply float64
	gapAfter := -1.0
	var lastAt float64
	for _, s := range t.Segs {
		at := s.At.Seconds()
		if s.Dir != dir {
			if flight == 1 && gapAfter < 0 {
				gapAfter = at - lastAt
			}
			flight++
			dir = s.Dir
			if flight == 1 {
				firstReply = at
			}
		}
		if flight < 4 {
			flights[flight] += s.Size
		}
		if flight < 2 {
			pkts[flight]++
		}
		lastAt = at
	}
	if gapAfter < 0 {
		gapAfter = 0
	}
	ratio := 0.0
	if flights[0] > 0 {
		ratio = float64(flights[1]) / float64(flights[0])
	}
	put(float64(len(first)), float64(flights[0]), float64(flights[1]), float64(pkts[0]), float64(pkts[1]),
		ratio, float64(flights[2]), float64(flights[3]))

	// Per-direction sizes and times.
	var sizes, times [2][]float64
	var bytesDir [2]float64
	for _, s := range t.Segs {
		sizes[s.Dir] = append(sizes[s.Dir], float64(s.Size))
		times[s.Dir] = append(times[s.Dir], s.At.Seconds())
		bytesDir[s.Dir] += float64(s.Size)
	}
	for i := 0; i < earlyPackets; i++ {
		put(at(sizes[C2S], i), at(sizes[S2C], i))
	}
	cm, cs := meanStd(sizes[C2S])
	sm, ss := meanStd(sizes[S2C])
	byteRatio := 0.0
	if bytesDir[C2S] > 0 {
		byteRatio = bytesDir[S2C] / bytesDir[C2S]
	}
	put(cm, cs, sm, ss, fracOf(sizes[C2S], func(v float64) bool { return v == MSS }),
		fracOf(sizes[S2C], func(v float64) bool { return v == MSS }),
		fracOf(sizes[C2S], func(v float64) bool { return v < 128 }),
		fracOf(sizes[S2C], func(v float64) bool { return v < 128 }),
		float64(distinct(sizes[S2C])), float64(distinct(sizes[C2S])), byteRatio)
	hist := [8]float64{}
	for _, v := range sizes[S2C] {
		hist[min(7, int(math.Log2(max(v, 1)))-4+1)&7]++
	}
	for _, h := range hist {
		put(h / math.Max(1, float64(len(sizes[S2C]))))
	}

	cim, cis := iatStats(times[C2S])
	sim, sis := iatStats(times[S2C])
	duration := 0.0
	if n := len(t.Segs); n > 0 {
		duration = t.Segs[n-1].At.Seconds()
	}
	put(gapAfter, cim, cis, sim, sis, iatP90(times[S2C]), duration, firstReply)

	return Sample{X: x, Positive: t.Positive, Class: t.Class, Group: t.Group, First: bytes.Clone(first)}
}

func at(v []float64, i int) float64 {
	if i < len(v) {
		return v[i]
	}
	return 0
}

func fracOf(v []float64, f func(float64) bool) float64 {
	if len(v) == 0 {
		return 0
	}
	n := 0
	for _, x := range v {
		if f(x) {
			n++
		}
	}
	return float64(n) / float64(len(v))
}

func distinct(v []float64) int {
	seen := make(map[float64]bool, len(v))
	for _, x := range v {
		seen[x] = true
	}
	return len(seen)
}

func iats(times []float64) []float64 {
	if len(times) < 2 {
		return nil
	}
	out := make([]float64, 0, len(times)-1)
	for i := 1; i < len(times); i++ {
		out = append(out, times[i]-times[i-1])
	}
	return out
}

func iatStats(times []float64) (float64, float64) { return meanStd(iats(times)) }

func iatP90(times []float64) float64 {
	v := iats(times)
	if len(v) == 0 {
		return 0
	}
	sort.Float64s(v)
	return v[len(v)*9/10]
}

// ---- rule-based detectors ----

// GFWExempt reports whether a first packet is exempt from the "fully random
// traffic" blocking rules measured by Wu et al. (USENIX Security '23): a
// connection is blocked only if none of the five exemptions applies.
func GFWExempt(first []byte) bool {
	if len(first) == 0 {
		return true
	}
	pc := popcountMean(first)
	if pc <= 3.4 || pc >= 4.6 { // Ex1
		return true
	}
	if len(first) >= 6 && leadPrintable(first) >= 6 { // Ex2
		return true
	}
	if printableFrac(first) > 0.5 { // Ex3
		return true
	}
	if l, _ := longestPrintable(first); l > 20 { // Ex4
		return true
	}
	return isTLSOrHTTPStart(first) // Ex5
}

func isTLSOrHTTPStart(b []byte) bool {
	if len(b) < 3 {
		return false
	}
	if b[0] >= 0x16 && b[0] <= 0x17 && b[1] == 0x03 && b[2] <= 0x09 {
		return true
	}
	for _, m := range []string{"GET", "PUT", "POS", "HEA", "DEL", "OPT", "CON", "PAT", "TRA"} {
		if string(b[:3]) == m {
			return true
		}
	}
	return false
}

// OpeningRule is a hand-written detector that knows both protoM opening forms:
// a shield-giving printable run, then bytes that look random. It needs no
// training, and any traffic built to pass the same exemptions also triggers it.
func OpeningRule(first []byte) bool {
	lead := leadPrintable(first)
	run, start := longestPrintable(first)
	if lead < 6 && run <= 20 {
		return false
	}
	rest := first[start+run:]
	if lead >= 6 {
		rest = first[lead:]
	}
	if len(rest) < 32 {
		return false
	}
	return entropy(rest) > 0.9*math.Log2(math.Min(256, float64(len(rest)))) && printableFrac(rest) < 0.5
}

// PrefixRule is a hand-written detector for the fixed short opening older protoM
// versions used, kept as a yardstick for the bench: 6 to 15 printable bytes
// at the very start, then bytes that look random.
func PrefixRule(first []byte) bool {
	lead := leadPrintable(first)
	if lead < 6 || lead > 15+3 || len(first) < lead+64 {
		return false // a few extra printable bytes can occur by chance
	}
	return entropy(first[lead:]) > 0.9*math.Log2(math.Min(256, float64(len(first)-lead))) &&
		printableFrac(first[lead:]) < 0.5
}
