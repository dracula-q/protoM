//go:build !linux && !windows

package gui

func checkPlatformTunAvailability(_ string) ModeAvailability {
	return ModeAvailability{
		Available: false,
		Reason:    "TUN unsupported here",
	}
}
