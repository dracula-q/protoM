//go:build novulkan || headless_gpu

package gui

import (
	"image"
	"image/png"
	"os"
	"path/filepath"
	"testing"

	"gioui.org/gpu/headless"
)

const defaultArtifactDir = "/home/dracula/.gemini/antigravity/brain/00a570a0-9cdd-4672-8ad4-6fcd061a6fe3"

// TestRenderHeadlessScreenshots renders full-window 440x680 PNG screenshots of
// Idle, Connected, Profiles sheet, and Diagnostics sheet using Gio's GPU/EGL
// headless backend (run with `EGL_PLATFORM=surfaceless XDG_RUNTIME_DIR=/tmp go test -tags novulkan -v ./internal/gui`).
func TestRenderHeadlessScreenshots(t *testing.T) {
	outDir := os.Getenv("PROTOM_SCREENSHOT_DIR")
	if outDir == "" {
		if fi, err := os.Stat(defaultArtifactDir); err == nil && fi.IsDir() {
			outDir = defaultArtifactDir
		} else {
			outDir = t.TempDir()
		}
	}

	const (
		winW = 440
		winH = 680
	)

	hw, err := headless.NewWindow(winW, winH)
	if err != nil {
		t.Skipf("headless EGL/GPU context unavailable in this environment (tip: set EGL_PLATFORM=surfaceless XDG_RUNTIME_DIR=/tmp): %v", err)
	}
	defer hw.Release()

	scenes := []struct {
		file  string
		desc  string
		build func() (*UI, error)
	}{
		{
			file:  "desktop_idle.png",
			desc:  "Idle 440x680 main window with raised warm cream Connect key",
			build: buildIdleScene,
		},
		{
			file:  "desktop_connected.png",
			desc:  "Connected 440x680 main window with latched Disconnect key, cream LED, and live monospace counters",
			build: buildConnectedScene,
		},
		{
			file:  "desktop_profiles_sheet.png",
			desc:  "Profiles bottom sheet over 72% flat scrim with active profile dot and write-only Import memory summary",
			build: buildProfilesSheetScene,
		},
		{
			file:  "desktop_diagnostics_sheet.png",
			desc:  "Diagnostics bottom sheet with server Probe latencies and sanitized monospace Diagnose report",
			build: buildDiagnosticsSheetScene,
		},
	}

	for _, sc := range scenes {
		ui, err := sc.build()
		if err != nil {
			t.Fatalf("build scene %s: %v", sc.file, err)
		}
		// Run two layout frames so Gio widget/list geometry settles completely.
		_ = layoutFrame(ui, winW, winH, 1.0)
		ops := layoutFrame(ui, winW, winH, 1.0)

		if err := hw.Frame(ops); err != nil {
			t.Fatalf("headless.Frame(%s): %v", sc.file, err)
		}
		img := image.NewRGBA(image.Rectangle{Max: image.Pt(winW, winH)})
		if err := hw.Screenshot(img); err != nil {
			t.Fatalf("headless.Screenshot(%s): %v", sc.file, err)
		}

		// Verify rendered frame is non-blank and obsidian background is present.
		var nonZeroPixels, accentPixels int
		for y := 0; y < winH; y++ {
			for x := 0; x < winW; x++ {
				px := img.RGBAAt(x, y)
				if px.A > 0 && (px.R > 0 || px.G > 0 || px.B > 0) {
					nonZeroPixels++
				}
				if px.R > 180 && px.G > 170 && px.B > 150 {
					accentPixels++
				}
			}
		}
		if nonZeroPixels == 0 || accentPixels == 0 {
			t.Fatalf("rendered %s appears blank (nonZero=%d accent=%d)", sc.file, nonZeroPixels, accentPixels)
		}

		fullPath := filepath.Join(outDir, sc.file)
		f, err := os.Create(fullPath)
		if err != nil {
			t.Fatalf("create %s: %v", fullPath, err)
		}
		err = png.Encode(f, img)
		_ = f.Close()
		if err != nil {
			t.Fatalf("encode %s: %v", fullPath, err)
		}
		t.Logf("Screenshot: %s | %s", fullPath, sc.desc)
	}
}
