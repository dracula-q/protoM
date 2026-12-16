//go:build unix

package transport

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// acquireReplayLock takes a non-blocking exclusive advisory lock on a sibling
// lock file whose inode stays stable across atomic rewrites of path.
func acquireReplayLock(path string) (*os.File, error) {
	lockPath := path + ".lock"
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, fmt.Errorf("replay cache %s is already locked by another instance", path)
		}
		return nil, fmt.Errorf("lock replay cache %s: %w", lockPath, err)
	}
	return f, nil
}
