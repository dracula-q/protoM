// Package theme defines exact design tokens, typography styles, layout metrics,
// motion curves, and number formatters from docs/design-tokens.json and
// docs/design-system.md ("Obsidian, bone, cream").
package theme

import (
	"fmt"
	"image/color"
	"math"
	"strings"
	"time"

	"gioui.org/font"
	"gioui.org/text"
	"gioui.org/unit"
	"gioui.org/widget/material"

	"protom/internal/gui/fonts"
)

// Exact color tokens from docs/design-tokens.json.
var (
	// 1.1 Surface hierarchy (back to front)
	BgBase    = color.NRGBA{R: 0x0A, G: 0x0A, B: 0x0A, A: 0xFF} // #0A0A0A
	BgSunken  = color.NRGBA{R: 0x06, G: 0x06, B: 0x06, A: 0xFF} // #060606
	SurfaceS1 = color.NRGBA{R: 0x11, G: 0x11, B: 0x11, A: 0xFF} // #111111
	SurfaceS2 = color.NRGBA{R: 0x16, G: 0x16, B: 0x16, A: 0xFF} // #161616
	SurfaceS3 = color.NRGBA{R: 0x1C, G: 0x1C, B: 0x1C, A: 0xFF} // #1C1C1C
	SurfaceS4 = color.NRGBA{R: 0x23, G: 0x23, B: 0x23, A: 0xFF} // #232323

	// 1.2 Lines (1dp hairlines)
	LineSubtle    = color.NRGBA{R: 0x1F, G: 0x1F, B: 0x1F, A: 0xFF} // #1F1F1F
	LineDefault   = color.NRGBA{R: 0x2A, G: 0x2A, B: 0x2A, A: 0xFF} // #2A2A2A
	LineHighlight = color.NRGBA{R: 0x2E, G: 0x2E, B: 0x2E, A: 0xFF} // #2E2E2E
	LineStrong    = color.NRGBA{R: 0x3A, G: 0x3A, B: 0x3A, A: 0xFF} // #3A3A3A
	LineHover     = color.NRGBA{R: 0x4A, G: 0x4A, B: 0x4A, A: 0xFF} // #4A4A4A

	// 1.3 Text (bone scale)
	TextPrimary   = color.NRGBA{R: 0xF2, G: 0xF0, B: 0xEB, A: 0xFF} // #F2F0EB
	TextSecondary = color.NRGBA{R: 0xA8, G: 0xA4, B: 0x9C, A: 0xFF} // #A8A49C
	TextTertiary  = color.NRGBA{R: 0x6E, G: 0x6B, B: 0x65, A: 0xFF} // #6E6B65
	TextDisabled  = color.NRGBA{R: 0x45, G: 0x43, B: 0x3F, A: 0xFF} // #45433F
	TextOnAccent  = color.NRGBA{R: 0x0A, G: 0x0A, B: 0x0A, A: 0xFF} // #0A0A0A

	// 1.4 Accent (warm cream) & status
	AccentBase      = color.NRGBA{R: 0xEA, G: 0xE3, B: 0xD2, A: 0xFF} // #EAE3D2
	AccentHover     = color.NRGBA{R: 0xF1, G: 0xEB, B: 0xDD, A: 0xFF} // #F1EBDD
	AccentPressed   = color.NRGBA{R: 0xDD, G: 0xD3, B: 0xBE, A: 0xFF} // #DDD3BE
	AccentHighlight = color.NRGBA{R: 0xF7, G: 0xF3, B: 0xEA, A: 0xFF} // #F7F3EA
	AccentEdge      = color.NRGBA{R: 0xC2, G: 0xB8, B: 0x9F, A: 0xFF} // #C2B89F

	StatusOK            = color.NRGBA{R: 0xEA, G: 0xE3, B: 0xD2, A: 0xFF} // #EAE3D2 (cream, never green)
	StatusWarning       = color.NRGBA{R: 0xC2, G: 0x9A, B: 0x55, A: 0xFF} // #C29A55 (ochre)
	StatusDanger        = color.NRGBA{R: 0xC4, G: 0x66, B: 0x4F, A: 0xFF} // #C4664F (brick)
	StatusDangerLine    = color.NRGBA{R: 0x42, G: 0x26, B: 0x1F, A: 0xFF} // #42261F
	StatusDangerHover   = color.NRGBA{R: 0x20, G: 0x15, B: 0x12, A: 0xFF} // #201512
	StatusDangerPressed = color.NRGBA{R: 0x2B, G: 0x1B, B: 0x16, A: 0xFF} // #2B1B16
	StatusUnknown       = color.NRGBA{R: 0x6E, G: 0x6B, B: 0x65, A: 0xFF} // #6E6B65 (hollow ring)

	OverlayScrim = color.NRGBA{R: 0x00, G: 0x00, B: 0x00, A: 0xB8} // 72% flat black (184)
)

// Opacity tokens.
const (
	OpacityDisabled     = 0.40
	OpacityLEDStopping  = 0.40
	OpacityScrim        = 0.72
	OpacityKeyHintGlyph = 0.55
)

// WithAlpha multiplies c's alpha channel by a in [0, 1].
func WithAlpha(c color.NRGBA, a float32) color.NRGBA {
	if a <= 0 {
		return color.NRGBA{R: c.R, G: c.G, B: c.B, A: 0}
	}
	if a >= 1 {
		return c
	}
	out := c
	out.A = uint8(math.Round(float64(c.A) * float64(a)))
	return out
}

// Spacing scale (strictly 4dp grid values from design-tokens.json).
const (
	Space0  unit.Dp = 0
	Space2  unit.Dp = 2
	Space4  unit.Dp = 4
	Space8  unit.Dp = 8
	Space12 unit.Dp = 12
	Space16 unit.Dp = 16
	Space20 unit.Dp = 20
	Space24 unit.Dp = 24
	Space32 unit.Dp = 32
	Space40 unit.Dp = 40
	Space48 unit.Dp = 48
	Space64 unit.Dp = 64

	GutterDesktop unit.Dp = 24
)

// Corner radii tokens.
const (
	RadiusNone    unit.Dp = 0
	RadiusXS      unit.Dp = 2
	RadiusSM      unit.Dp = 4
	RadiusSegment unit.Dp = 6
	RadiusMD      unit.Dp = 8
	RadiusLG      unit.Dp = 12
)

// Border / stroke widths.
const (
	BorderHairline    unit.Dp = 1
	FocusRingWidth    unit.Dp = 1
	FocusRingOffset   unit.Dp = 2
	ProgressHeight    unit.Dp = 2
	ActiveBarWidth    unit.Dp = 2
	BannerBarWidth    unit.Dp = 2
	StatusRingWidth   unit.Dp = 1
	IconSize          unit.Dp = 12
	IconStrokeWidthDp float32 = 1.5
	CheckboxStrokeDp  float32 = 1.5
)

// Window and layout dimensions (desktop 440x680).
const (
	WindowTitle          = "protoM"
	WindowWidth  unit.Dp = 440
	WindowHeight unit.Dp = 680
	WindowMinW   unit.Dp = 400
	WindowMinH   unit.Dp = 600
	ContentMaxW  unit.Dp = 440

	TopBarHeight       unit.Dp = 52
	DividerHeight      unit.Dp = 1
	BannerMinHeight    unit.Dp = 44
	BannerPaddingH     unit.Dp = 16
	HeroHeight         unit.Dp = 384
	TelemetryRowHeight unit.Dp = 36
	TelemetryPaddingV  unit.Dp = 8
	TelemetryHeight    unit.Dp = 161
	FooterHeight       unit.Dp = 36

	SheetDesktopTop   unit.Dp = 52
	SheetHeaderHeight unit.Dp = 52
	SheetTopRadius    unit.Dp = 12

	ConnectKeyHeight   unit.Dp = 64
	ConnectKeyRadius   unit.Dp = 12
	ConnectKeyLEDSize  unit.Dp = 6
	ConnectKeyLEDInset unit.Dp = 20
	ConnectKeyPressY   unit.Dp = 1
	ConnectKeyHint     string  = "↵"

	SegmentedHeight unit.Dp = 36
	SegmentedPad    unit.Dp = 2
	SegmentHeight   unit.Dp = 32
	SegmentedRadius unit.Dp = 8
	SegmentRadius   unit.Dp = 6

	ButtonSmallHeight   unit.Dp = 40
	ButtonSmallRadius   unit.Dp = 8
	ButtonSmallPadH     unit.Dp = 16
	ButtonOutlineHeight unit.Dp = 40
	ButtonOutlineRadius unit.Dp = 8
	ButtonOutlinePadH   unit.Dp = 16
	ButtonGhostHeight   unit.Dp = 32
	ButtonGhostRadius   unit.Dp = 8
	ButtonGhostPadH     unit.Dp = 12
	ButtonDestructH     unit.Dp = 32
	TouchTargetDesktop  unit.Dp = 32

	ProfileRowHeight unit.Dp = 56
	ProfileRowDot    unit.Dp = 6
	OverflowBtnSize  unit.Dp = 32
	ServerRowHeight  unit.Dp = 48
	ServerRowDot     unit.Dp = 6
	ServerActiveBarH unit.Dp = 24
	PasteFieldMinH   unit.Dp = 88
	PasteFieldPad    unit.Dp = 12
	InputHeight      unit.Dp = 40
	InputPadH        unit.Dp = 12
	CheckboxSize     unit.Dp = 16
	StatusDotHero    unit.Dp = 8
	StatusDotTopBar  unit.Dp = 8
	StatusDotRow     unit.Dp = 6
	ReportWellPadH   unit.Dp = 16
	ReportWellPadV   unit.Dp = 12
	ReportWellMaxH   unit.Dp = 280
	CounterColumnGap unit.Dp = 24
)

// Hero Y-offsets relative to Hero top (384dp total).
const (
	HeroOverlineY    unit.Dp = 32
	HeroTitleRowY    unit.Dp = 50
	HeroSegmentedY   unit.Dp = 96
	HeroConnectKeyY  unit.Dp = 156
	HeroStateLineY   unit.Dp = 244
	HeroCounterCapY  unit.Dp = 284
	HeroCounterValY  unit.Dp = 304
	HeroCounterWireY unit.Dp = 336
)

// Motion durations.
const (
	DurationPress         = 80 * time.Millisecond
	DurationHover         = 120 * time.Millisecond
	DurationState         = 180 * time.Millisecond
	DurationSheetEnter    = 240 * time.Millisecond
	DurationSheetExit     = 200 * time.Millisecond
	DurationProgressSweep = 1200 * time.Millisecond
	DurationInlineConfirm = 5000 * time.Millisecond
	DurationToast         = 3200 * time.Millisecond
	TelemetryTick         = 1000 * time.Millisecond
)

// TextStyle describes one entry in the design system typography scale.
type TextStyle struct {
	Font       font.Font
	Size       unit.Sp
	LineHeight unit.Sp
	Uppercase  bool
	Color      color.NRGBA
}

var (
	SansRegular  = font.Font{Typeface: fonts.SansFamily, Weight: font.Normal}
	SansMedium   = font.Font{Typeface: fonts.SansFamily, Weight: font.Medium}
	SansSemiBold = font.Font{Typeface: fonts.SansFamily, Weight: font.SemiBold}
	MonoRegular  = font.Font{Typeface: fonts.MonoFamily, Weight: font.Normal}
	MonoMedium   = font.Font{Typeface: fonts.MonoFamily, Weight: font.Medium}

	StyleWordmark      = TextStyle{Font: SansSemiBold, Size: 16, LineHeight: 20, Color: TextPrimary}
	StyleTitle         = TextStyle{Font: SansMedium, Size: 20, LineHeight: 26, Color: TextPrimary}
	StyleHeading       = TextStyle{Font: SansMedium, Size: 15, LineHeight: 20, Color: TextPrimary}
	StyleState         = TextStyle{Font: SansMedium, Size: 15, LineHeight: 20, Color: TextPrimary}
	StyleButtonPrimary = TextStyle{Font: SansSemiBold, Size: 15, LineHeight: 20, Color: TextOnAccent}
	StyleBody          = TextStyle{Font: SansRegular, Size: 14, LineHeight: 20, Color: TextPrimary}
	StyleLabel         = TextStyle{Font: SansMedium, Size: 14, LineHeight: 20, Color: TextPrimary}
	StyleLabelSmall    = TextStyle{Font: SansMedium, Size: 13, LineHeight: 18, Color: TextSecondary}
	StyleCaption       = TextStyle{Font: SansRegular, Size: 12, LineHeight: 16, Color: TextSecondary}
	StyleOverline      = TextStyle{Font: SansMedium, Size: 11, LineHeight: 14, Uppercase: true, Color: TextTertiary}
	StyleMonoDisplay   = TextStyle{Font: MonoRegular, Size: 22, LineHeight: 28, Color: TextPrimary}
	StyleMonoState     = TextStyle{Font: MonoRegular, Size: 15, LineHeight: 20, Color: TextSecondary}
	StyleMonoBody      = TextStyle{Font: MonoRegular, Size: 13, LineHeight: 18, Color: TextPrimary}
	StyleMonoReport    = TextStyle{Font: MonoRegular, Size: 12, LineHeight: 18, Color: TextPrimary}
	StyleMonoSmall     = TextStyle{Font: MonoRegular, Size: 11, LineHeight: 16, Color: TextTertiary}
	StyleMonoUnit      = TextStyle{Font: MonoRegular, Size: 13, LineHeight: 18, Color: TextSecondary}
)

// NewMaterialTheme builds a Gio material.Theme wired to our embedded Shaper and
// overridden with the Obsidian/Bone/Cream palette (for Editor/Scrollbar plumbing).
func NewMaterialTheme(shaper *text.Shaper) *material.Theme {
	if shaper == nil {
		shaper = fonts.MustNewShaper()
	}
	th := material.NewTheme()
	th.Shaper = shaper
	th.Face = fonts.SansFamily
	th.TextSize = 14
	th.FingerSize = TouchTargetDesktop
	th.Palette = material.Palette{
		Bg:         BgBase,
		Fg:         TextPrimary,
		ContrastBg: AccentBase,
		ContrastFg: TextOnAccent,
	}
	return th
}

// EaseStandard evaluates cubic-bezier(0.2, 0.0, 0.0, 1.0) at t in [0, 1].
func EaseStandard(t float32) float32 {
	return cubicBezier(0.2, 0.0, 0.0, 1.0, t)
}

// EaseExit evaluates cubic-bezier(0.4, 0.0, 1.0, 1.0) at t in [0, 1].
func EaseExit(t float32) float32 {
	return cubicBezier(0.4, 0.0, 1.0, 1.0, t)
}

func cubicBezier(x1, y1, x2, y2, x float32) float32 {
	if x <= 0 {
		return 0
	}
	if x >= 1 {
		return 1
	}
	// Newton-Raphson solve for curve parameter u where B_x(u) = x.
	u := x
	for i := 0; i < 6; i++ {
		bx := bezierSample(x1, x2, u) - x
		if math.Abs(float64(bx)) < 1e-5 {
			break
		}
		dbx := bezierSlope(x1, x2, u)
		if math.Abs(float64(dbx)) < 1e-5 {
			break
		}
		u -= bx / dbx
		if u < 0 {
			u = 0
		} else if u > 1 {
			u = 1
		}
	}
	return bezierSample(y1, y2, u)
}

func bezierSample(p1, p2, t float32) float32 {
	inv := 1 - t
	return 3*inv*inv*t*p1 + 3*inv*t*t*p2 + t*t*t
}

func bezierSlope(p1, p2, t float32) float32 {
	inv := 1 - t
	return 3*inv*inv*p1 + 6*inv*t*(p2-p1) + 3*t*t*(1-p2)
}

// FormatBytes formats byte counts using SI 1000 steps (B, KB, MB, GB, TB):
// integers for < 1000 B, 1 decimal place at >= 1 KB.
func FormatBytes(b int64) (value, unitStr string) {
	if b < 0 {
		b = 0
	}
	if b < 1000 {
		return fmt.Sprintf("%d", b), "B"
	}
	units := []string{"KB", "MB", "GB", "TB"}
	val := float64(b) / 1000.0
	idx := 0
	for val >= 999.95 && idx < len(units)-1 {
		val /= 1000.0
		idx++
	}
	return fmt.Sprintf("%.1f", val), units[idx]
}

// FormatBytesJoined formats bytes with a single space ("12.4 MB", "0 B") for
// inline captions and wire byte lines.
func FormatBytesJoined(b int64) string {
	v, u := FormatBytes(b)
	return v + " " + u
}

// FormatKBHeld formats memory buffer byte length for the write-only import summary
// (e.g. "0.6 KB held in memory").
func FormatKBHeld(n int) string {
	if n <= 0 {
		return "0.0 KB held in memory"
	}
	kb := float64(n) / 1000.0
	if kb < 0.1 {
		kb = 0.1
	}
	return fmt.Sprintf("%.1f KB held in memory", kb)
}

// FormatLatency formats probe latency per §2.3:
// "84 ms" below 1000 ms, "1.24 s" at >= 1000 ms, "timeout" on timeout, "—" when unknown.
func FormatLatency(ms int64, known bool, timedOut bool) string {
	if timedOut {
		return "timeout"
	}
	if !known || ms < 0 {
		return "—"
	}
	if ms < 1000 {
		return fmt.Sprintf("%d ms", ms)
	}
	return fmt.Sprintf("%.2f s", float64(ms)/1000.0)
}

// FormatUptime formats elapsed session seconds as "HH:MM:SS" or "Nd HH:MM:SS" beyond 24h.
func FormatUptime(sec int64) string {
	if sec < 0 {
		sec = 0
	}
	days := sec / 86400
	rem := sec % 86400
	hours := rem / 3600
	mins := (rem % 3600) / 60
	secs := rem % 60
	if days > 0 {
		return fmt.Sprintf("%dd %02d:%02d:%02d", days, hours, mins, secs)
	}
	return fmt.Sprintf("%02d:%02d:%02d", hours, mins, secs)
}

// ApplyCase transforms s according to st.Uppercase.
func (st TextStyle) ApplyCase(s string) string {
	if st.Uppercase {
		return strings.ToUpper(s)
	}
	return s
}
