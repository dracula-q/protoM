//go:build !linux || android

package main

import "protom/internal/platform"

func recoverPlatformResolvConf() error {
	return nil
}

func recoverPlatformTunBypassRoutes() error {
	return platform.RecoverPlatformTunBypassRoutes()
}
