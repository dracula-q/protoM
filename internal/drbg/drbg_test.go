package drbg

import (
	"bytes"
	"testing"
)

func TestDeterminism(t *testing.T) {
	seed := []byte("protoM test seed material")
	a := New("test", seed)
	b := New("test", seed)
	x, y := make([]byte, 1000), make([]byte, 1000)
	a.Read(x)
	b.Read(y)
	if !bytes.Equal(x, y) {
		t.Fatal("same (domain, seed) produced different streams")
	}
}

func TestDomainSeparation(t *testing.T) {
	seed := []byte("protoM test seed material")
	a := New("dialect", seed)
	b := New("conn", seed)
	x, y := make([]byte, 64), make([]byte, 64)
	a.Read(x)
	b.Read(y)
	if bytes.Equal(x, y) {
		t.Fatal("different domains produced identical streams")
	}
}

func TestSeedSeparation(t *testing.T) {
	a := New("test", []byte("seed one"))
	b := New("test", []byte("seed two"))
	x, y := make([]byte, 64), make([]byte, 64)
	a.Read(x)
	b.Read(y)
	if bytes.Equal(x, y) {
		t.Fatal("different seeds produced identical streams")
	}
}

func TestLongStreamNoShortCycle(t *testing.T) {
	d := New("test", []byte("cycle check"))
	buf := make([]byte, 1<<20)
	d.Read(buf)
	// Every 32-byte block must be distinct (counter mode with a fresh key).
	seen := make(map[[32]byte]bool)
	for i := 0; i+len([32]byte{}) <= len(buf); i += 32 {
		var blk [32]byte
		copy(blk[:], buf[i:i+32])
		if seen[blk] {
			t.Fatalf("repeated block at offset %d", i)
		}
		seen[blk] = true
	}
}

func TestIntnBounds(t *testing.T) {
	for _, n := range []int{1, 2, 3, 5, 100, 1000} {
		d := New("intn", []byte{byte(n)})
		counts := make([]int, n)
		for i := 0; i < 10000; i++ {
			v := d.Intn(n)
			if v < 0 || v >= n {
				t.Fatalf("Intn(%d) out of range: %d", n, v)
			}
			counts[v]++
		}
		if n > 1 {
			min, max := counts[0], counts[0]
			for _, c := range counts {
				if c < min {
					min = c
				}
				if c > max {
					max = c
				}
			}
			// 10000 draws over n bins: allow generous spread, catch bias.
			expected := 10000 / n
			if min < expected/4 || max > expected*4 {
				t.Fatalf("Intn(%d) distribution skewed: min=%d max=%d expected~%d", n, min, max, expected)
			}
		}
	}
}

func TestRange(t *testing.T) {
	d := New("range", []byte("r"))
	for i := 0; i < 1000; i++ {
		v := d.Range(3, 7)
		if v < 3 || v > 7 {
			t.Fatalf("Range(3,7) out of bounds: %d", v)
		}
	}
	if v := d.Range(5, 5); v != 5 {
		t.Fatalf("Range(5,5) != 5: %d", v)
	}
	if v := d.Range(7, 3); v != 7 {
		t.Fatalf("Range(7,3) should clamp to lo: %d", v)
	}
}

func TestPerm(t *testing.T) {
	d := New("perm", []byte("p"))
	for trial := 0; trial < 50; trial++ {
		p := d.Perm(64)
		seen := make([]bool, 64)
		for _, v := range p {
			if v < 0 || v >= 64 || seen[v] {
				t.Fatalf("Perm(64) is not a permutation: %v", p)
			}
			seen[v] = true
		}
	}
}
