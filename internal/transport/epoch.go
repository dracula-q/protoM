package transport

import (
	"sync"
	"time"

	"github.com/dracula-q/protoM/internal/dialect"
)

// epochOverlap is how far around an automatic epoch change both dialects are
// accepted. Clients are within handshake.MaxClockSkew of the server, so this
// covers them with a wide margin.
const epochOverlap = time.Hour

// dialectSource yields the dialect in force at a given time.
type dialectSource struct {
	secret   [32]byte
	epoch    string
	days     int
	noShield bool

	mu    sync.Mutex
	cache map[string]*dialect.Dialect
}

func newDialectSource(secret [32]byte, epoch string, days int, noShield bool) *dialectSource {
	return &dialectSource{secret: secret, epoch: epoch, days: days, noShield: noShield, cache: make(map[string]*dialect.Dialect)}
}

func (s *dialectSource) get(name string) *dialect.Dialect {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d, ok := s.cache[name]; ok {
		return d
	}
	if len(s.cache) >= 4 {
		clear(s.cache) // old epochs are never needed again
	}
	d := dialect.FromServerSecret(s.secret, name)
	if s.noShield {
		d = d.WithoutShield()
	}
	s.cache[name] = d
	return d
}

func (s *dialectSource) current(t time.Time) *dialect.Dialect {
	return s.get(dialect.EffectiveEpoch(s.epoch, s.days, t))
}

// acceptable lists the dialects a server accepts at t, the current one first.
func (s *dialectSource) acceptable(t time.Time) []*dialect.Dialect {
	cur := dialect.EffectiveEpoch(s.epoch, s.days, t)
	out := []*dialect.Dialect{s.get(cur)}
	for _, other := range []time.Time{t.Add(-epochOverlap), t.Add(epochOverlap)} {
		if name := dialect.EffectiveEpoch(s.epoch, s.days, other); name != cur {
			out = append(out, s.get(name))
		}
	}
	return out
}
