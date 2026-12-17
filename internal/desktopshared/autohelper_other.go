//go:build (!linux && !windows) || android

package desktopshared

import (
	"context"
	"protom/internal/platform"
)

func EnsureTunHelper(_ context.Context, explicit string) (string, error) { return explicit, nil }
func OpenStandaloneTun(cfg platform.TunConfig) (platform.TunDevice, error) {
	return platform.OpenTun(cfg)
}
func RunAutoHelper() error { return platform.ErrUnsupported }
