package logbuf

import (
	"sync"
	"time"
)

// DefaultSampleCapacity is the default number of 1-second throughput samples retained.
const DefaultSampleCapacity = 60

// TrafficSample is a point-in-time TX/RX throughput measurement in bytes/sec.
type TrafficSample struct {
	Time  time.Time `json:"time"`
	TxBps float64   `json:"tx_bps"`
	RxBps float64   `json:"rx_bps"`
}

// ThroughputHistory computes and retains bounded TX/RX bytes/sec sparkline
// samples from monotonic cumulative byte counters.
type ThroughputHistory struct {
	mu      sync.RWMutex
	samples []TrafficSample
	cap     int
	head    int
	count   int

	hasPrev  bool
	prevTime time.Time
	prevTx   int64
	prevRx   int64
}

// NewThroughputHistory creates a bounded ThroughputHistory (defaults to DefaultSampleCapacity if <= 0).
func NewThroughputHistory(capacity int) *ThroughputHistory {
	if capacity <= 0 {
		capacity = DefaultSampleCapacity
	}
	return &ThroughputHistory{
		samples: make([]TrafficSample, capacity),
		cap:     capacity,
	}
}

// Record ingests a cumulative (txBytes, rxBytes) observation at timestamp now,
// computes delta bytes/sec from the previous observation, appends it to the
// ring buffer, and returns the recorded sample.
//
// On the first observation after creation or Reset, a baseline zero-rate sample
// is recorded so sparkline renderers immediately have a starting anchor.
// If counters decrease (for example, across a session restart), deltas are clamped to 0.
func (h *ThroughputHistory) Record(now time.Time, txBytes, rxBytes int64) (TrafficSample, bool) {
	if now.IsZero() {
		now = time.Now()
	}
	if txBytes < 0 {
		txBytes = 0
	}
	if rxBytes < 0 {
		rxBytes = 0
	}
	sampleTime := now.UTC()

	h.mu.Lock()
	defer h.mu.Unlock()

	if !h.hasPrev {
		h.hasPrev = true
		h.prevTime = now
		h.prevTx = txBytes
		h.prevRx = rxBytes
		s := TrafficSample{Time: sampleTime, TxBps: 0, RxBps: 0}
		h.pushLocked(s)
		return s, true
	}

	dt := now.Sub(h.prevTime).Seconds()
	if dt < 0 {
		// Backward wall-clock jump (when caller passed a monotonic-stripped
		// timestamp): reset baseline so subsequent samples are not frozen.
		h.prevTime = now
		h.prevTx = txBytes
		h.prevRx = rxBytes
		return TrafficSample{}, false
	}
	if dt == 0 {
		return TrafficSample{}, false
	}

	var dTx, dRx int64
	if txBytes >= h.prevTx {
		dTx = txBytes - h.prevTx
	}
	if rxBytes >= h.prevRx {
		dRx = rxBytes - h.prevRx
	}

	h.prevTime = now
	h.prevTx = txBytes
	h.prevRx = rxBytes

	s := TrafficSample{
		Time:  sampleTime,
		TxBps: float64(dTx) / dt,
		RxBps: float64(dRx) / dt,
	}
	h.pushLocked(s)
	return s, true
}

func (h *ThroughputHistory) pushLocked(s TrafficSample) {
	if h.count == h.cap {
		h.samples[h.head] = s
		h.head = (h.head + 1) % h.cap
		return
	}
	idx := (h.head + h.count) % h.cap
	h.samples[idx] = s
	h.count++
}

// Samples returns a chronological copy of all retained throughput samples.
func (h *ThroughputHistory) Samples() []TrafficSample {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.count == 0 {
		return []TrafficSample{}
	}
	out := make([]TrafficSample, h.count)
	for i := 0; i < h.count; i++ {
		out[i] = h.samples[(h.head+i)%h.cap]
	}
	return out
}

// Latest returns the most recently recorded sample, or a zero TrafficSample if empty.
func (h *ThroughputHistory) Latest() TrafficSample {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.count == 0 {
		return TrafficSample{}
	}
	idx := (h.head + h.count - 1) % h.cap
	return h.samples[idx]
}

// Len returns the number of samples currently stored.
func (h *ThroughputHistory) Len() int {
	h.mu.RLock()
	n := h.count
	h.mu.RUnlock()
	return n
}

// Reset clears all stored samples and resets the monotonic counter baseline.
func (h *ThroughputHistory) Reset() {
	h.mu.Lock()
	for i := range h.samples {
		h.samples[i] = TrafficSample{}
	}
	h.head = 0
	h.count = 0
	h.hasPrev = false
	h.prevTime = time.Time{}
	h.prevTx = 0
	h.prevRx = 0
	h.mu.Unlock()
}
