//go:build !linux && !windows

package platform

func openPlatformTun(TunConfig) (TunDevice, error) {
	return nil, ErrUnsupported
}
