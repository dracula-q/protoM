//go:build linux && !android

package main

import "protom/internal/platform"

func recoverPlatformResolvConf() error {
	return platform.RecoverLinuxResolvConf()
}

func recoverPlatformTunBypassRoutes() error {
	return platform.RecoverPlatformTunBypassRoutes()
}
