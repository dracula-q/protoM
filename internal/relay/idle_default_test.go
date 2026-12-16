package relay

import (
	"testing"
	"time"
)

// Regression: the relay's default idle timeout must outlast the exit's longest
// silent wait for an unauthenticated connection (dialect StrangerSec: at most
// 180+720 = 900 s). Otherwise a prober that sends once and waits sees the relay
// close at a constant time instead of the exit's randomized one.
func TestRelayDefaultIdleOutlastsStrangerWait(t *testing.T) {
	r, err := New(Config{Listen: "127.0.0.1:0", To: "127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if r.cfg.IdleTimeout <= 900*time.Second {
		t.Fatalf("default idle timeout %v does not outlast the exit's 900 s stranger wait", r.cfg.IdleTimeout)
	}
}
