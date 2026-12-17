//go:build android

package mobile

import "protom/internal/platform"

func adoptTunFD(fd int, mtu int) (platform.TunDevice, error) {
	return platform.AdoptTunFD(fd, mtu)
}
