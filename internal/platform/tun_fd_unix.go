//go:build unix

package platform

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// fdTunDevice wraps a raw Unix TUN file descriptor with strict single-owner
// sync.Once close semantics so the descriptor is closed exactly once (never
// leaked, never double-closed).
type fdTunDevice struct {
	name string
	mtu  int
	file *os.File

	closed    atomic.Bool
	closeOnce sync.Once
	closeErr  error
	onClose   func() error
}

func newFDTunDevice(fd int, name string, mtu int, onClose func() error) (*fdTunDevice, error) {
	if fd < 0 {
		return nil, fmt.Errorf("platform: invalid TUN file descriptor %d", fd)
	}
	if mtu < 576 || mtu > 65535 {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("platform: invalid TUN MTU %d", mtu)
	}
	// Non-blocking mode lets Go's runtime netpoller manage Read/Write so Close()
	// immediately unblocks any blocked ReadPacket call without hanging.
	_ = unix.SetNonblock(fd, true)
	f := os.NewFile(uintptr(fd), name)
	if f == nil {
		_ = unix.Close(fd)
		return nil, errors.New("platform: failed to wrap TUN file descriptor")
	}
	return &fdTunDevice{
		name:    name,
		mtu:     mtu,
		file:    f,
		onClose: onClose,
	}, nil
}

func (d *fdTunDevice) ReadPacket(buf []byte) (int, error) {
	if d.closed.Load() {
		return 0, os.ErrClosed
	}
	return d.file.Read(buf)
}

func (d *fdTunDevice) WritePacket(pkt []byte) (int, error) {
	if d.closed.Load() {
		return 0, os.ErrClosed
	}
	return d.file.Write(pkt)
}

func (d *fdTunDevice) MTU() int     { return d.mtu }
func (d *fdTunDevice) Name() string { return d.name }

func (d *fdTunDevice) Close() error {
	d.closeOnce.Do(func() {
		d.closed.Store(true)
		var errs []error
		if d.onClose != nil {
			if err := d.onClose(); err != nil {
				errs = append(errs, err)
			}
		}
		if err := d.file.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
			errs = append(errs, err)
		}
		d.closeErr = errors.Join(errs...)
	})
	return d.closeErr
}
