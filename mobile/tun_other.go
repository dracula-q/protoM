//go:build !unix

package mobile

import (
	"errors"

	"protom/internal/platform"
)

func adoptTunFD(int, int) (platform.TunDevice, error) {
	return nil, errors.New("mobile: TUN file descriptor adoption is unsupported on this OS")
}
