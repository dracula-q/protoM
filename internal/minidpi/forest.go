package minidpi

import (
	"math"
	"math/rand/v2"
	"sort"
)

// Forest is a small random forest for two classes, kept here so the bench has
// no dependencies.
type Forest struct {
	trees []*treeNode
}

type treeNode struct {
	feature     int
	threshold   float64
	left, right *treeNode
	prob        float64 // leaf: share of positives
}

// ForestConfig sets the forest's size.
type ForestConfig struct {
	Trees    int
	MaxDepth int
	MinLeaf  int
	Seed     uint64
}

// TrainForest fits a forest on rows of features, considering only the features
// listed (all of them if nil). It also adds each split's impurity decrease to
// importance, if given, which must be as long as a row.
func TrainForest(cfg ForestConfig, x [][]float64, y []bool, features []int, importance []float64) *Forest {
	if features == nil {
		features = make([]int, len(x[0]))
		for i := range features {
			features[i] = i
		}
	}
	rng := rand.New(rand.NewPCG(cfg.Seed, 0x666f72657374))
	f := &Forest{}
	mtry := max(1, int(math.Sqrt(float64(len(features)))))
	for t := 0; t < cfg.Trees; t++ {
		idx := balancedBootstrap(y, rng)
		f.trees = append(f.trees, grow(cfg, x, y, idx, features, mtry, 0, rng, importance))
	}
	return f
}

// balancedBootstrap draws the same number of rows from each class, so the
// forest does not lean on the class ratio of the bench.
func balancedBootstrap(y []bool, rng *rand.Rand) []int {
	var pos, neg []int
	for i, v := range y {
		if v {
			pos = append(pos, i)
		} else {
			neg = append(neg, i)
		}
	}
	n := max(len(pos), len(neg))
	out := make([]int, 0, 2*n)
	for i := 0; i < n && len(pos) > 0 && len(neg) > 0; i++ {
		out = append(out, pos[rng.IntN(len(pos))], neg[rng.IntN(len(neg))])
	}
	return out
}

func grow(cfg ForestConfig, x [][]float64, y []bool, idx, features []int, mtry, depth int, rng *rand.Rand, importance []float64) *treeNode {
	pos := 0
	for _, i := range idx {
		if y[i] {
			pos++
		}
	}
	prob := float64(pos) / math.Max(1, float64(len(idx)))
	if depth >= cfg.MaxDepth || len(idx) < 2*cfg.MinLeaf || pos == 0 || pos == len(idx) {
		return &treeNode{feature: -1, prob: prob}
	}

	bestGain, bestF, bestT := 0.0, -1, 0.0
	parent := gini(pos, len(idx))
	order := make([]int, len(idx))
	for _, fi := range pickFeatures(features, mtry, rng) {
		copy(order, idx)
		sort.Slice(order, func(a, b int) bool { return x[order[a]][fi] < x[order[b]][fi] })
		lp := 0
		for k := 0; k < len(order)-1; k++ {
			if y[order[k]] {
				lp++
			}
			nl := k + 1
			if x[order[k]][fi] == x[order[k+1]][fi] || nl < cfg.MinLeaf || len(order)-nl < cfg.MinLeaf {
				continue
			}
			nr := len(order) - nl
			rp := pos - lp
			gain := parent - (float64(nl)*gini(lp, nl)+float64(nr)*gini(rp, nr))/float64(len(order))
			if gain > bestGain {
				bestGain, bestF = gain, fi
				bestT = (x[order[k]][fi] + x[order[k+1]][fi]) / 2
			}
		}
	}
	if bestF < 0 {
		return &treeNode{feature: -1, prob: prob}
	}
	if importance != nil {
		importance[bestF] += bestGain * float64(len(idx))
	}
	var l, r []int
	for _, i := range idx {
		if x[i][bestF] <= bestT {
			l = append(l, i)
		} else {
			r = append(r, i)
		}
	}
	return &treeNode{
		feature:   bestF,
		threshold: bestT,
		left:      grow(cfg, x, y, l, features, mtry, depth+1, rng, importance),
		right:     grow(cfg, x, y, r, features, mtry, depth+1, rng, importance),
	}
}

func pickFeatures(features []int, m int, rng *rand.Rand) []int {
	p := rng.Perm(len(features))[:m]
	out := make([]int, m)
	for i, j := range p {
		out[i] = features[j]
	}
	return out
}

func gini(pos, n int) float64 {
	if n == 0 {
		return 0
	}
	p := float64(pos) / float64(n)
	return 2 * p * (1 - p)
}

// Score returns the forest's probability that the row is positive.
func (f *Forest) Score(row []float64) float64 {
	sum := 0.0
	for _, n := range f.trees {
		for n.feature >= 0 {
			if row[n.feature] <= n.threshold {
				n = n.left
			} else {
				n = n.right
			}
		}
		sum += n.prob
	}
	return sum / float64(len(f.trees))
}

// AUC is the chance a random positive scores above a random negative.
func AUC(pos, neg []float64) float64 {
	if len(pos) == 0 || len(neg) == 0 {
		return math.NaN()
	}
	sorted := append([]float64(nil), neg...)
	sort.Float64s(sorted)
	total := 0.0
	for _, p := range pos {
		lo := sort.SearchFloat64s(sorted, p)
		hi := sort.Search(len(sorted), func(i int) bool { return sorted[i] > p })
		total += float64(lo) + float64(hi-lo)/2
	}
	return total / float64(len(pos)) / float64(len(neg))
}

// TPRAtFPR returns the share of positives caught with a threshold that flags
// at most fpr of the negatives: what a censor gets at a chosen collateral cost.
func TPRAtFPR(pos, neg []float64, fpr float64) float64 {
	if len(pos) == 0 || len(neg) == 0 {
		return math.NaN()
	}
	sorted := append([]float64(nil), neg...)
	sort.Sort(sort.Reverse(sort.Float64Slice(sorted)))
	k := int(fpr * float64(len(sorted)))
	threshold := sorted[min(k, len(sorted)-1)]
	n := 0
	for _, p := range pos {
		if p > threshold {
			n++
		}
	}
	return float64(n) / float64(len(pos))
}
