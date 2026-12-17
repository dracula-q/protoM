//go:build windows

package gui

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"protom/internal/platform"
)

func checkPlatformTunAvailability(wintunDir string) ModeAvailability {
	dir := strings.TrimSpace(wintunDir)
	if dir == "" {
		if exe, err := os.Executable(); err == nil {
			dir = filepath.Dir(exe)
		}
	}
	if _, err := platform.ValidateWintunDLL(dir, ""); err != nil {
		if errors.Is(err, platform.ErrWintunMissing) {
			return ModeAvailability{Available: false, Reason: "Wintun not found"}
		}
		return ModeAvailability{Available: false, Reason: "Wintun validation failed"}
	}
	if err := platform.CheckWindowsTunPrivileges(); err != nil {
		return ModeAvailability{Available: false, Reason: "helper not installed"}
	}
	return ModeAvailability{Available: true}
}
