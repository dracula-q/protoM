package transport

import (
	"sort"
	"sync"
	"time"
)

// A censor may cut connections at a fixed traffic volume. A cut looks like any
// other failure once, but several failures at about the same volume are a
// pattern. The tracker finds it, and new connections then rotate below that
// volume.
//
// This helps traffic made of many small streams. It cannot save one stream
// larger than the limit: rotation drains connections, it does not migrate live
// streams (specification, section 8.2).
const (
	cutoffWindow   = 6
	cutoffMinHits  = 3
	cutoffMaxBytes = 8 << 20 // above this, equal volumes are not suspicious
	cutoffMinLimit = 4 << 10
	cutoffForget   = 30 * time.Minute // censor rules change; measure again
)

type cutoffTracker struct {
	mu      sync.Mutex
	deaths  []int64
	limit   int
	limitAt time.Time
}

// add records the volume of a connection that died while carrying streams, and
// returns the new limit if this death changed it.
func (t *cutoffTracker) add(volume int64, now time.Time) (int, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.deaths = append(t.deaths, volume)
	if len(t.deaths) > cutoffWindow {
		t.deaths = t.deaths[1:]
	}
	if len(t.deaths) < cutoffMinHits {
		return 0, false
	}
	sorted := append([]int64(nil), t.deaths...)
	sort.Slice(sorted, func(a, b int) bool { return sorted[a] < sorted[b] })
	median := sorted[len(sorted)/2]
	if median <= 0 || median > cutoffMaxBytes {
		return 0, false
	}
	hits := 0
	for _, v := range sorted {
		if v*4 >= median*3 && v*4 <= median*5 { // within 25% of the median
			hits++
		}
	}
	if hits < cutoffMinHits {
		return 0, false
	}
	limit := max(int(median)*6/10, cutoffMinLimit)
	changed := t.limit == 0 || limit < t.limit
	if changed {
		t.limit = limit
	}
	t.limitAt = now
	return t.limit, changed
}

// current returns the active limit, or 0.
func (t *cutoffTracker) current(now time.Time) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.limit != 0 && now.Sub(t.limitAt) > cutoffForget {
		t.limit, t.deaths = 0, nil
	}
	return t.limit
}

// reset clears learned volume-cutoff state (e.g. after wake from sleep or a
// network change where previous path characteristics no longer apply).
func (t *cutoffTracker) reset() {
	t.mu.Lock()
	t.deaths = nil
	t.limit = 0
	t.limitAt = time.Time{}
	t.mu.Unlock()
}
