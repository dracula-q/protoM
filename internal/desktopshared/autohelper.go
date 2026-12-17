package desktopshared

import (
	"sync/atomic"
	"testing"
)

const AutoHelperCommand = "_tun-helper"

var autoHelperRegistered atomic.Bool

// RegisterAutoHelper opts the running binary into self-re-exec as a detached
// `_tun-helper` child process. Call this ONLY from production entrypoints
// (`cmd/protom-desktop` and `cmd/protom-gui`) whose main() dispatches
// AutoHelperCommand. Under `go test`, self-re-exec is always refused even if
// registered, preventing recursive test fork bombs.
func RegisterAutoHelper() {
	autoHelperRegistered.Store(true)
}

func canAutoSpawnHelper() bool {
	return autoHelperRegistered.Load() && !testing.Testing()
}
