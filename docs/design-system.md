# protoM client: design system

Version 1.0. Applies to the desktop client (`internal/gui`, Go Gio, Linux amd64 and Windows amd64) and the Android client (`android/`, Kotlin Jetpack Compose). Exact values live in [design-tokens.json](design-tokens.json). If this document and the JSON disagree, the JSON wins. Functional requirements come from [CLIENT_DEVELOPMENT.md](../CLIENT_DEVELOPMENT.md).

## 0. Direction

**Obsidian, bone, cream.** The style is close to a precision instrument: a dark matte body, crisp bone type, and one warm cream accent that marks the thing you can press or the thing that is live.

- Keep the screen **95%+ black, gray and bone**. Cream appears only on the Connect key, active dots and the LED, the focus ring, progress fills and the focused input border. Ochre and brick appear only as small dots, 2dp bars and short status text.
- **Flat.** Depth comes from surface steps and 1dp hairlines only. No shadows, blur, glass, gradients, glows or orbs.
- **No pictures.** No shields, padlocks, globes, rockets, maps or illustrations. The only allowed glyphs are chevron-down, close, overflow-dots, check and the return keycap hint, all drawn as 1.5dp strokes at 12dp. Everything else is a word.
- **Tactile keys.** Buttons work like physical keys. A raised key has a 1dp light top edge and a 1dp darker bottom edge. A pressed key moves down 1dp and its edges disappear. The engaged Connect key looks pushed in.
- **Swiss rhythm.** Use the 4dp grid, generous margins, uppercase overlines for labels and mono for every number. Sentence case everywhere, no exclamation marks, no emoji.
- **Dark only.** There is no light theme in v1.

## 1. Color

Every color has `hex`, `argb` (`0xAARRGGBB` for Compose `Color(Long)`) and `rgba` (for Gio `color.NRGBA`) in the JSON.

### 1.1 Surface hierarchy (back to front)

| Token | Hex | Use |
| --- | --- | --- |
| `bg.base` | `#0A0A0A` | Window and screen background. Also the inset well for inputs and report blocks inside sheets |
| `bg.sunken` | `#060606` | 1dp inner top edge of the engaged Connect key only |
| `surface.s1` | `#111111` | Sheets, banners, segmented track, toasts |
| `surface.s2` | `#161616` | Engaged Connect key fill, row and ghost hover, disabled key fill |
| `surface.s3` | `#1C1C1C` | Row and ghost pressed, selected segment |
| `surface.s4` | `#232323` | Selected segment pressed, engaged key pressed |

### 1.2 Lines

| Token | Hex | Use |
| --- | --- | --- |
| `line.subtle` | `#1F1F1F` | Dividers, list separators, top bar and footer rules |
| `line.default` | `#2A2A2A` | Input, track and well borders, sheet top edge |
| `line.highlight` | `#2E2E2E` | 1dp inner top highlight on dark key caps |
| `line.strong` | `#3A3A3A` | Outline buttons, engaged key border, checkbox, drag handle |
| `line.hover` | `#4A4A4A` | Desktop hover border for outline and engaged controls |

### 1.3 Text

| Token | Hex | Contrast on `bg.base` | Use |
| --- | --- | --- | --- |
| `text.primary` | `#F2F0EB` | ~17:1 | Titles, live values, primary labels |
| `text.secondary` | `#A8A49C` | 8.0:1 | Supporting copy, unit suffixes, idle ghost labels |
| `text.tertiary` | `#6E6B65` | 3.7:1 | Overlines, captions, placeholders, configured but not live values. Never for essential body text |
| `text.disabled` | `#45433F` | n/a | Disabled labels only |
| `text.onAccent` | `#0A0A0A` | ~15:1 on cream | Text on cream |

### 1.4 Accent and status

| Token | Hex | Use |
| --- | --- | --- |
| `accent.base` | `#EAE3D2` | Raised Connect key, active dot, LED, focus ring, progress fill, focused input border |
| `accent.hover` / `accent.pressed` | `#F1EBDD` / `#DDD3BE` | Cream key hover and pressed |
| `accent.highlight` / `accent.edge` | `#F7F3EA` / `#C2B89F` | 1dp inner top and bottom edges of the raised cream key |
| `status.ok` | `#EAE3D2` | Server `ok`, session connected, secure storage. This is cream. Never use green |
| `status.warning` | `#C29A55` | Server `cooling`, memory-only storage, pending restore, risk not yet acknowledged |
| `status.danger` | `#C4664F` | `failed`, validation error, destructive label |
| `status.dangerLine` / `dangerHover` / `dangerPressed` | `#42261F` / `#201512` / `#2B1B16` | Destructive button border and fills |
| `status.unknown` | `#6E6B65` | Hollow 1dp ring only: `unknown` or not probed |
| `overlay.scrim` | `#000000` at 72% (`0xB8000000`) | Flat scrim behind sheets |

**Rules.**
1. Status is shown by **shape and word as well as color**. A filled dot means a known state and a hollow ring means unknown, and a text label always sits next to the dot. That keeps it readable for colorblind users.
2. Never show more than one cream mass on screen. When the Connect key turns dark (engaged), cream moves to the LED and the state dot.
3. Use ochre and brick only on dots, 2dp bars and short status or error text. Never use them as fills, except the destructive hover and pressed tints.

## 2. Typography

### 2.1 Families

| Role | Primary (bundled) | Gio fallback | Compose fallback |
| --- | --- | --- | --- |
| Sans | **Inter** 400 / 500 / 600 (OFL 1.1) | `gioui.org/font/gofont` Go Regular, Medium, Bold | `FontFamily.Default` (Roboto) |
| Mono | **JetBrains Mono** 400 / 500 (OFL 1.1) | `gofont` Go Mono | `FontFamily.Monospace` |

- **Gio:** embed the TTFs with `//go:embed fonts/*.ttf` in `internal/gui/fonts/`, parse them with `gioui.org/font/opentype`, and pass the faces to `text.NewShaper(text.WithCollection(...))`. Append `gofont.Collection()` last so missing glyphs fall back. Add the OFL text to the release license list.
- **Compose:** put the files in `res/font/` (`inter_regular.ttf` and so on) and build `FontFamily(Font(R.font.inter_regular, FontWeight.Normal), ...)`. Set `includeFontPadding = false` through `PlatformTextStyle` and `LineHeightStyle(Alignment.Center, Trim.None)`.
- Use only the weights listed above. No italics.

### 2.2 Scale (sp, on both platforms)

| Style | Family / weight | Size / line | Tracking | Default color | Used for |
| --- | --- | --- | --- | --- | --- |
| `wordmark` | Sans 600 | 16 / 20 | −0.01em | primary | `proto` in bone, `M` in cream |
| `title` | Sans 500 | 20 / 26 | −0.01em | primary | Active profile name |
| `heading` | Sans 500 | 15 / 20 | −0.005em | primary | Sheet titles |
| `state` | Sans 500 | 15 / 20 | 0 | primary | State word (`Connected`) |
| `buttonPrimary` | Sans 600 | 15 / 20 | +0.01em | onAccent or primary | Connect key label |
| `body` | Sans 400 | 14 / 20 | 0 | primary | Row titles, banner text |
| `label` | Sans 500 | 14 / 20 | 0 | primary | Outline and small primary buttons |
| `labelSmall` | Sans 500 | 13 / 18 | 0 | secondary | Ghost buttons, segments |
| `caption` | Sans 400 | 12 / 16 | 0 | secondary | Helper text, validation |
| `overline` | Sans 500 | 11 / 14 | +0.08em, UPPERCASE | tertiary | Labels such as `PROFILE`, `TX`, `SOCKS5` |
| `monoDisplay` | Mono 400 | 22 / 28 | 0 | primary | TX and RX payload counters |
| `monoState` | Mono 400 | 15 / 20 | 0 | secondary | Uptime |
| `monoBody` | Mono 400 | 13 / 18 | 0 | primary | Telemetry values, latency, endpoints |
| `monoReport` | Mono 400 | 12 / 18 | 0 | primary | Diagnose report |
| `monoSmall` | Mono 400 | 11 / 16 | 0 | tertiary | Wire bytes, server index, version, error codes |
| `monoUnit` | Mono 400 | 13 / 18 | 0 | secondary | Unit suffix after a number |

Gio's text stack has no letter spacing, so ignore the tracking values there. The overline still reads correctly in uppercase 11sp 500. Compose uses `letterSpacing = trackingSp.sp`.

### 2.3 Number rules

- **Every live or changing number uses mono:** bytes, latency, ports, uptime, counts and session IDs. JetBrains Mono is fixed width, so digits never jitter. Do not animate digits.
- Bytes use SI 1000 steps (`B KB MB GB TB`). Show 1 decimal at ≥1 KB, and integers for B. The unit is rendered in `monoUnit`/secondary after a thin space: `12.4 MB`. Right-align counters within their column.
- Latency: `84 ms` below 1000 ms, `1.24 s` above, `timeout` on timeout, `—` when unknown.
- Uptime: `HH:MM:SS`, and `Nd HH:MM:SS` beyond 24 h.
- Values are refreshed from `Snapshot` at 1 Hz.

## 3. Space, grid, radii, lines, elevation

- **Spacing scale (dp):** `0 2 4 8 12 16 20 24 32 40 48 64`. Do not use other values.
- **Gutters:** desktop 24. Android 20 when width < 380dp, 24 otherwise. Use a single content column with no side rails.
- **Radii:** `xs 2` (LED, progress), `sm 4` (checkbox, chips), `md 8` (inputs, small, ghost and outline buttons, track, banner, report well), `segment 6` (= md − track padding), `lg 12` (Connect key, sheet top corners), `full` (dots only). Do not use larger radii, and do not make pill-shaped buttons.
- **Hairlines:** every border is **1dp** (Gio `gtx.Dp(1)`, Compose `1.dp`). Draw them inside the shape bounds so the layout never shifts. Dividers span the full window width. List separators are inset by the gutter on the left.
- **Elevation:** `flat`. Compose uses `tonalElevation = 0.dp` and `shadowElevation = 0.dp` everywhere. Gio draws no shadows. A sheet is set apart by `surface.s1`, its 12dp top radius, a 1dp `line.default` top edge and the flat scrim.
- **Focus (keyboard, D-pad):** a 1dp `accent.base` ring with a 2dp offset outside the control, radius = control radius + 2. Show it for keyboard focus only, never on pointer press.
- **Opacity:** disabled content at 40%, scrim at 72%, the keycap hint glyph at 55%.

## 4. Controls and micro-interactions

Motion durations: press 80 ms, hover 120 ms, state crossfade 180 ms, sheet enter 240 ms (`cubic(0.2,0,0,1)`), sheet exit 200 ms (`cubic(0.4,0,1,1)`). There is no overshoot, bounce, pulsing or glow. With reduced motion (Android animator scale 0, or the desktop OS setting) all durations are 0 and the progress sweep becomes a static 30% bar.

**Compose:** disable Material ripple (`LocalRippleConfiguration provides null` or `indication = null`). Read state from `interactionSource.collectIsPressedAsState()` / `collectIsHoveredAsState()` and swap fills. **Gio:** read `widget.Clickable.Pressed()` / `Hovered()` and repaint. Set `pointer.CursorPointer` on every interactive area.

### 4.1 Connect key (the hero control)

Full content width, **64dp** high, radius **12**. It is the only large control on the screen. It acts like a latching push button.

| Session state | Look | Label (`buttonPrimary`) | Action |
| --- | --- | --- | --- |
| `idle` / `failed` | **Raised cream.** Fill `accent.base`. 1dp inner top line `accent.highlight`, 1dp inner bottom line `accent.edge`. On desktop, a `↵` keycap hint in `monoSmall` at 55% sits 20dp from the right | `Connect` (onAccent) | `Start` |
| hover (desktop) | Fill `accent.hover` | | |
| pressed | Fill `accent.pressed`. Top and bottom lines removed. Content moves down 1dp (80 ms) | | |
| `starting` | **Engaged.** Fill `surface.s2`, 1dp `line.strong` border, 1dp inner top line `bg.sunken`. A 2dp cream progress segment (30% width) sweeps along the bottom inner edge, linear 1200 ms, repeating | `Cancel` (secondary) | `Stop` (safe during start) |
| `running` | Engaged look. A 6×6dp cream LED square (radius 2) sits 20dp from the left, vertically centered | `Disconnect` (primary) | `Stop` |
| engaged hover / pressed | Border `line.hover` / fill `surface.s4` | | |
| `stopping` | Engaged look, LED at 40%, no input | `Disconnecting…` (tertiary) | none |
| disabled | Fill `surface.s2`, border `line.subtle` | Label in disabled color | none |

- When there is no profile, the key is cream and reads `Import profile`. Pressing it opens the Profiles sheet with the import panel focused.
- If `Start` comes back `busy`, the key does nothing visible. Show a 3.2 s toast `Already starting`.
- Desktop: Enter or Space activates the key when the main view has focus. Android: perform `HapticFeedbackConstants.CONFIRM` on start and `REJECT` on failure. Use no other haptics.

**Drawing recipe (both platforms).** (1) Fill a rounded rect with the border color. (2) Inset it by 1dp and fill it with the body color, unless the key is borderless cream. (3) Draw a 1dp-high rect along the inner top, clipped to the radius. (4) Draw a 1dp rect along the inner bottom. (5) Draw the label, offset by +1dp y while pressed.

### 4.2 Segmented mode selector (desktop)

- Track: **36dp** high, radius 8, fill `surface.s1`, 1dp `line.default` border, 2dp padding. Segments are equal width and **32dp** high with radius 6. Labels are `Local`, `Proxy`, `TUN`.
- Unselected segment: no fill, `labelSmall` in tertiary. Hover: text secondary.
- Selected segment: fill `surface.s3`, 1dp inner top line `line.highlight` (a small dark key cap), text primary. Pressed: `surface.s4`. Selection moves with a 180 ms crossfade, not a sliding blob.
- The mode is **locked while a session exists** (`starting`, `running`, `stopping`). The whole track drops to 40% and the state line explains why. A mode change applies on the next `Start`.
- An unavailable mode (`unsupported` desktop environment for Proxy, missing `/dev/net/tun`, helper or Wintun for TUN) stays selectable. Selecting it disables the Connect key and puts the exact reason in the state line (§5.2). Never hide a mode.
- Keyboard: Ctrl+1/2/3 and arrow keys inside the track.
- **Android:** the same 36dp track geometry holds one static, non-interactive cell `VPN` in `labelSmall` primary, followed by the tertiary caption `system-wide` right-aligned inside the track. This keeps the vertical rhythm identical.

### 4.3 Secondary buttons

| Kind | Height / radius | Idle | Hover | Pressed | Disabled |
| --- | --- | --- | --- | --- | --- |
| Small primary (cream) | 40 / 8, padding 16 | Same key-cap treatment as §4.1, `label` onAccent | `accent.hover` | `accent.pressed`, +1dp | `surface.s2` fill, disabled text |
| Outline | 40 / 8, padding 16 | Transparent, 1dp `line.strong`, `label` primary | Border `line.hover` | Fill `surface.s3` | Border `line.subtle`, disabled text |
| Ghost | 32 / 8, padding 12 | No fill, `labelSmall` secondary | Fill `surface.s2`, text primary | Fill `surface.s3` | Disabled text |
| Destructive | 32 or 40 / 8 | Transparent, 1dp `status.dangerLine`, text `status.danger` | Fill `dangerHover` | Fill `dangerPressed` | Disabled text, `line.subtle` |

The minimum hit target is 48dp on Android and 32dp on desktop. Pad around the visual box; do not enlarge the box itself.

**Destructive pattern (inline confirm, no modal dialogs).** The first press on `Delete` turns the row in place into `Delete "<name>"?`, with a `Cancel` ghost and a `Delete` destructive button on the right. The row reverts after 5 s or on Esc. Focus moves to `Cancel`. The second press deletes. The active profile cannot be deleted while a session exists; its row shows the caption `Disconnect to delete`.

### 4.4 Rows, inputs, checkbox, dots

- **Profile row:** 56dp, gutter padding. On the left, a 6dp dot: cream filled for the active profile, a 1dp `text.disabled` ring otherwise. Then a 12dp gap and two lines: `body` title (ellipsize at one line) and `monoSmall` meta `3 servers · site`. On the right, an overflow `···` ghost (32dp) that reveals `Rename`, `Set active` and `Delete` inline. Hover `surface.s2`, pressed `surface.s3`. Separators are `line.subtle`.
- **Server row (diagnostics):** 48dp. Status dot, `body` name, `monoSmall` index `#1`, right-aligned `monoBody` latency and a `Probe` ghost. The selected target shows a 2×24dp cream bar on the row's left edge.
- **Input:** 40dp, radius 8, fill `bg.base`, 1dp `line.default`. Focus border `accent.base`, error border `status.danger`. Placeholder is `body` tertiary. The caption below is 4dp away.
- **Checkbox:** 16dp, radius 4, 1dp `line.strong`. Checked: cream fill with a 1.5dp onAccent check.
- **Status dot:** 8dp in the hero and top bar, 6dp in rows. Filled means a known state (cream / ochre / brick). A 1dp ring in `status.unknown` means unknown.
- **Progress bar:** 2dp, track `line.default`, fill `accent.base`, radius 2.
- **Banner:** min 44dp, fill `surface.s1`, 2dp left bar (ochre or brick), `body` text, a ghost action on the right, 1dp `line.subtle` bottom. Banners span the full width under the top bar and are never floating cards.
- **Toast:** `surface.s1`, 1dp `line.default`, radius 8, `caption` primary, 16dp above the bottom inset, 3.2 s, non-blocking.

## 5. Screens

Both platforms share one vertical rhythm. Coordinates are in dp from the top of the content area. The Android content area starts under the status-bar inset and ends above the navigation inset (edge-to-edge, both bars drawn over `bg.base` with light icons).

### 5.1 Main screen: desktop window 440×680

The default window is 440×680 and the minimum is 400×600. When the window is resized larger, the content stays at a maximum width of 440 and is centered on `bg.base`. Use native decorations titled `protoM` (on Windows, enable dark title bar mode). The window icon is the cream `M` on obsidian.

```text
 y    ┌────────────────────────────────────────────┐ 440
   0  │ protoM ●                 Profiles  Diag    │ top bar 52
  52  ├────────────────────────────────────────────┤ line.subtle
      │ [banner slot 44, only when needed]         │
  53  │                                            │ hero 384 (24 gutters)
  85  │ PROFILE                                    │ overline
 103  │ Home · Amsterdam ▾             3 servers   │ title / monoSmall
 149  │ ┌──────────┬──────────┬──────────┐         │ segmented 36
      │ │  Local   │▔Proxy▔▔▔▔│   TUN    │         │
 209  │ ╔════════════════════════════════════════╗ │ Connect key 64
      │ ║ ■            Disconnect                ║ │
 273  │ ╚════════════════════════════════════════╝ │
 297  │ ● Connected                     01:24:07   │ state line 24
 337  │ TX                     RX                  │ overline
 357  │ 12.4 MB                88.1 MB             │ monoDisplay 22
 389  │ wire 13.1 MB           wire 91.0 MB        │ monoSmall
 437  │                                            │ flex 46
 483  ├────────────────────────────────────────────┤ telemetry 161
      │ SOCKS5               127.0.0.1:1080  auth  │ rows 36
      │ HTTP                 127.0.0.1:8080        │
      │ SERVER           nl-ams-1 · 84 ms   ● ok   │
      │ STREAMS             12 active · pool 4/8   │
 644  ├────────────────────────────────────────────┤ footer 36
      │ v1.0.0 · linux/amd64          session 42   │ monoSmall
 680  └────────────────────────────────────────────┘
```

**Top bar (52).** On the left, the wordmark. Then, 8dp later, the **health dot**: cream means secure storage and no warnings, ochre means memory-only storage or a pending proxy restore, brick means `failed` or a failed restore. Its tooltip (desktop) or long-press (Android) explains the state in one line. On the right are two ghost buttons, `Profiles` (Ctrl+P) and `Diagnostics` (Ctrl+D). On Android below 380dp, the second label is shortened to `Diag`. There are no icons.

**Hero (384).** Offsets inside the hero:

| Element | y (from hero top) | Spec |
| --- | --- | --- |
| Overline `PROFILE` | 32–46 | `overline` |
| Title row | 50–76 | `title` with a 12dp chevron 6dp after it. The whole row is a ghost target that opens Profiles. `N servers` in `monoSmall` right-aligned on the baseline. If the active profile was updated, a cream `caption` link `Reconnect to apply` replaces the server count |
| Mode selector | 96–132 | §4.2 |
| Connect key | 156–220 | §4.1 |
| State line | 244–268 | 8dp dot, 8dp gap, `state` word. Right side: `monoState` uptime while running, otherwise secondary context (see below) |
| Counter overlines | 284–300 | `TX` and `RX` overlines, 2 columns, 24 gap |
| Payload counters | 304–332 | `monoDisplay` value with `monoUnit` suffix (payload bytes) |
| Wire counters | 336–352 | `monoSmall` `wire 13.1 MB` (transport bytes, including framing and padding) |

Counters are monotonic within a session. They reset to `0 B` only when a new session ID starts. After `Stop`, the last session's totals stay visible in tertiary until the next `Start`.

**Telemetry strip (161).** A 1dp `line.subtle` top edge, 8 padding, four 36dp rows, 8 padding. Each row has an `overline` label on the left and a right-aligned `monoBody` value. **Live values are primary. Configured but not live values are tertiary.** When idle the strip shows the planned endpoints in tertiary, so it never jumps.

| Mode | Row 1 | Row 2 | Row 3 | Row 4 |
| --- | --- | --- | --- | --- |
| Local | `SOCKS5 127.0.0.1:1080` + `auth`/`no auth` | `HTTP 127.0.0.1:8080` or `off` | `SERVER` active name · latency · dot + word | `STREAMS n active · pool c/limit` |
| Proxy | `SYSTEM PROXY applied`/`restoring`/`not applied` | `HTTP` endpoint (always on in this mode) | same | same |
| TUN | `TUN protom0 · MTU 1500` | `DNS via tunnel · IPv6 blocked` (actual policy) | same | same |
| Android VPN | `VPN active · MTU 1500` | `DNS via tunnel · IPv6 blocked` | same | same |

- `SERVER` shows server status from `Snapshot` and `Probe`: `unknown` (hollow ring, latency `—`) until the first probe or successful exchange, `ok` (cream), `cooling` (ochre, with `cooling 0:42` remaining when known). If there are several servers, add `2/3 ok` in tertiary. Tapping the row opens Diagnostics. Do not run probes on a timer.
- `STREAMS` takes `ActiveStreams`, `PoolConns` and `CutoffLimit`. When `Failures > 0`, append `· n fail` in ochre.
- **There are no graphs, sparklines or charts.**

**Footer (36, desktop only).** `monoSmall` on the left: version and GOOS/GOARCH. On the right: `session <id>` while one exists. On Android this information moves into the Diagnostics sheet.

### 5.2 State line copy

| State | Dot | Word | Right side |
| --- | --- | --- | --- |
| `idle` | Hollow ring | `Idle` | Planned mode summary in secondary, e.g. `Local · 127.0.0.1:1080` |
| `idle`, mode unavailable | Ochre | `TUN unavailable` | Reason in caption secondary: `helper not installed`, `/dev/net/tun missing`, `Wintun not found`, `system proxy unsupported here, use Local` |
| `starting` | Cream at 40% | `Connecting…` | Step if known: `opening listeners` |
| `running` | Cream | `Connected` | Uptime |
| `stopping` | Cream at 40% | `Disconnecting…` | — |
| `failed` | Brick | `Failed · <sanitized reason>` (e.g. `Port 1080 in use`, `VPN permission denied`) | Error code in `monoSmall`, e.g. `PORT_BUSY` |

Late events from an older session ID are dropped and never repaint the line. Reasons come from the sanitized core error, never from raw error text.

### 5.3 Android main screen (360–412dp)

- The same stack in the same order: top bar 52, divider, banner slot, hero 384, flex, telemetry 161. There is no footer. The gutter is 20 (<380dp) or 24.
- The flex gap absorbs extra height on tall screens. When the available height is **under 600dp**, switch to **compact hero (340)**: paddings 32→20 and inter-block gaps 20/24→16. Offsets are in `layout.heroYOffsetsCompact`. If the content still overflows, the whole column scrolls. Never shrink type.
- At 360dp, counter columns are 148dp wide. `999.9 MB` fits.
- The mode cell is the static `VPN` (§4.2). Press `Connect` → call `VpnService.prepare()`. If the system consent dialog is denied, the state becomes `Failed · VPN permission denied` and the key reads `Connect` again. Show no extra pre-permission screen.
- **Foreground notification:** monochrome `M` small icon. Title `protoM · Connected`, text `TX 12.4 MB · RX 88.1 MB`, refreshed no more than once per second, with one action, `Disconnect`. Do not show the server address in the notification.
- **Launcher icon:** adaptive. The background is `#0A0A0A` and the foreground is a cream `M` set in Inter SemiBold, optically centered in the safe zone. The monochrome layer is the same `M`.

### 5.4 Sheets (shared mechanics)

- **Desktop:** a sheet slides up from the bottom and covers the window from y=52 down. The top bar stays visible, and the target button in it shows as pressed (`surface.s3`). Its height is 628 at the default size. The scrim `overlay.scrim` covers everything below the top bar. Esc, a click on the scrim or `Close` dismisses it.
- **Android:** `ModalBottomSheet`, expanded to full height (`skipPartiallyExpanded = true`), `containerColor = surface.s1`, `scrimColor = overlay.scrim`, top radius 12, `tonalElevation = 0.dp`. Custom drag handle: 32×3dp `line.strong`, radius 2, 8dp from the top. Back dismisses it.
- Sheet header: 52dp. `heading` on the left (with a `monoSmall` count in tertiary 8dp after it). `Close` ghost on the right. 1dp `line.subtle` under it.
- Section labels inside sheets are `overline` at 24dp top and 8dp bottom spacing.

### 5.5 Profiles sheet

```text
┌────────────────────────────────────────────┐
│ Profiles  3                         Close  │ header 52
├────────────────────────────────────────────┤
│ ●  Home · Amsterdam                   ···  │ row 56
│    3 servers · site                        │
│ ○  Work                               ···  │
│    1 server · single                       │
│ ○  Travel                             ···  │
│    5 servers · random                      │
│                (list scrolls)              │
├────────────────────────────────────────────┤
│ IMPORT                                     │ panel 242
│ ┌────────────────────────────────────────┐ │
│ │ ● 3 links · 1.2 KB held in memory      │ │ paste field 88
│ │                                 Clear  │ │
│ └────────────────────────────────────────┘ │
│ ● Valid · 3 servers · site · SOCKS5 :1080  │ validation 20
│ [Paste]  [Open file…]           [Import]   │ buttons 40
└────────────────────────────────────────────┘
```

- **List:** profile rows (§4.4). Tapping a row makes it active. Activation applies on the next `Start`. If a session is running, the hero shows `Reconnect to apply`. Inline rename turns the title line into a 40dp input. The empty list shows only the caption `No profiles yet`.
- **Import panel** (docked at the bottom, 24 padding): `IMPORT` overline, the paste field, a validation line and a button row: `Paste` (outline), `Open file…` (ghost; Android opens SAF `ACTION_OPEN_DOCUMENT`), and `Import` (small cream, right-aligned). `Import` is enabled only after `Validate` passes and every required acknowledgement is checked.
- **Paste field (never echoes content).** The field accepts clipboard paste (Ctrl+V or `Paste`) and file content. **It never renders the raw text.** The bytes are held in memory and the field shows only a summary: `● 1 link`, `● 3 links`, `● client JSON` followed by `· 1.2 KB held in memory`, plus a `Clear` ghost. The empty placeholder is `Paste a protom:// link, several links (one per line), or client JSON`. There is no free-typing editor. On Android, any text input used as a paste target is `PasswordVisualTransformation` with `KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Password)` and IME no-personalized-learning.
- **Validation (inline, offline).** `Validate` runs immediately on paste. Success shows a cream dot and a `caption` summary: count, mode, local endpoint. Failure shows a brick dot plus `<problem> · <field path> · line N`, e.g. `Unknown field · servers[1].pskk`, `Duplicate key · socks5`, `Invalid link · line 3 · key length`, and the paste field border turns brick. **Never quote the offending value.**
- **Required acknowledgements** (checkbox rows under the validation line; the panel grows and the list shrinks):
  - Non-loopback listen address: `Allow listening on 0.0.0.0:1080 (reachable from your network)`.
  - Non-loopback address **without** SOCKS5 auth adds an ochre caption: `No proxy auth: anyone on this network can use it.`
- **After import:** zero and drop the buffer, clear the field, select the new row and show a toast `Imported "<name>"`. If the clipboard was the source and still holds the same text, clear it (Android: `clearPrimaryClip()`) and make the toast `Imported "<name>" · clipboard cleared`.
- **Delete:** inline confirm (§4.3).

### 5.6 Diagnostics sheet

```text
┌────────────────────────────────────────────┐
│ Diagnostics                         Close  │ header 52
├────────────────────────────────────────────┤
│ SERVERS                                    │
│▌● nl-ams-1  #1               84 ms  Probe  │ row 48, selected bar
│ ● de-fra-2  #2             cooling  Probe  │
│ ○ fi-hel-1  #3                   —  Probe  │
│                                            │
│ FULL DIAGNOSE                              │
│ Sends test data through the selected       │ caption secondary
│ server. Takes up to 30 s.                  │
│ [Run diagnose]                3/6 handshake│ outline 40 + monoSmall
│ ▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔                           │ progress 2
│ ┌────────────────────────────────────────┐ │
│ │ server     nl-ams-1 (#1)               │ │ report well
│ │ resolve    ok             12 ms        │ │ monoReport
│ │ tcp        ok             41 ms        │ │
│ │ handshake  ok             84 ms        │ │
│ │ transfer   ok   1.0 MB    9.4 MB/s     │ │
│ │ result     PASS                        │ │
│ └────────────────────────────────────────┘ │
│ No addresses, keys or links included.  Copy│ caption + ghost
└────────────────────────────────────────────┘
```

- **Servers:** one row per server, in profile order, showing the name and index only (never host, port or key). Tapping `Probe` runs one short `Probe` with a timeout. While it runs, the latency cell shows `···` in tertiary and the button is disabled. The result updates the dot and the latency. A row tap selects the diagnose target.
- **Full diagnose:** runs only when explicitly requested. `Run diagnose` becomes `Cancel` (outline) while running, with the 2dp determinate progress bar and the `monoSmall` step `n/N step`. Cancel returns to idle with the report line `result     CANCELLED`. The report is `monoReport` in a `bg.base` well (1dp `line.default`, radius 8, padding 12/16, max height 280, scrolls). Columns are aligned with spaces. `PASS` is primary, `FAIL` brick.
- `Copy` puts the same sanitized report on the clipboard. On Android, the footer info (version, ABI, session ID) is shown as the first report lines.

## 6. Security UX rules (non-negotiable)

1. **Never echo secrets.** Raw `protom://` links, PSK, `secret`, user IDs, passwords, server hosts in reports, visited addresses and packet contents never reach any widget, tooltip, toast, notification, clipboard copy, accessibility label or log. Screens show names, indexes, counts, local loopback endpoints and sanitized error codes only.
2. **Import is write-only.** After import there is no `Show`, `Copy link`, `Export` or `Edit raw` action in v1.
3. **Validation errors name the field, never the value.** Wrapped and parser errors go through the core sanitizer before display.
4. **Storage fallback is never silent.** If Secret Service, DPAPI or Keystore is unavailable, import pauses and the panel shows an ochre caption plus two buttons: `Keep in memory only` (outline) and `Cancel`. While any memory-only profile exists, a persistent **warning banner** reads `Secure storage unavailable · profiles are kept in memory and lost on exit.` with a `Retry` action, and the health dot turns ochre. Never fall back to a plain file.
5. **Exposed proxy is always visible.** While a session listens on a non-loopback address, the telemetry row value is ochre with `exposed`, and, if there is no auth, a warning banner reads `Proxy reachable from your network without auth.` with a `Details` action.
6. **Restore problems are shown.** If system proxy or route restore is incomplete, a brick banner reads `Previous network settings not fully restored.` with a `Retry restore` action. On launch after a crash, show it before anything else.
7. **No secrets in arguments or deep links.** The UI never builds command lines or intents containing profile data.
8. The clipboard is cleared after a clipboard import (§5.5). The report copy contains no secrets.

## 7. Implementation notes

### 7.1 Gio (`internal/gui`)

- Generate or hand-write `internal/gui/theme/tokens.go` from [design-tokens.json](design-tokens.json): `color.NRGBA` from `rgba`, `unit.Dp`/`unit.Sp` from sizes. Do not use `material.NewTheme` defaults for colors; override `Palette` with `Bg = bg.base`, `Fg = text.primary`, `ContrastBg = accent.base`, `ContrastFg = text.onAccent`.
- Window: `app.Title("protoM")`, `app.Size(unit.Dp(440), unit.Dp(680))`, `app.MinSize(unit.Dp(400), unit.Dp(600))`.
- Shapes: `clip.UniformRRect(rect, gtx.Dp(r))` plus `paint.FillShape`. Draw hairlines as the outer fill followed by an inset inner fill, which avoids anti-aliased stroke blur. Do not use `clip.Stroke` for 1dp borders.
- Sheets: animate the y offset with `gtx.Now` and `op.InvalidateCmd` only while animating. While idle, redraw at the 1 Hz telemetry tick only.

```go
var (
    BgBase       = color.NRGBA{R: 0x0A, G: 0x0A, B: 0x0A, A: 0xFF}
    SurfaceS1    = color.NRGBA{R: 0x11, G: 0x11, B: 0x11, A: 0xFF}
    LineDefault  = color.NRGBA{R: 0x2A, G: 0x2A, B: 0x2A, A: 0xFF}
    TextPrimary  = color.NRGBA{R: 0xF2, G: 0xF0, B: 0xEB, A: 0xFF}
    AccentBase   = color.NRGBA{R: 0xEA, G: 0xE3, B: 0xD2, A: 0xFF}
    StatusDanger = color.NRGBA{R: 0xC4, G: 0x66, B: 0x4F, A: 0xFF}
)
```

### 7.2 Compose (`android/`)

- Generate or hand-write `ui/theme/PmTokens.kt` from the JSON (`Color(0xFF0A0A0A)` from `argb`). Map them into `darkColorScheme(background = BgBase, surface = SurfaceS1, onSurface = TextPrimary, primary = AccentBase, onPrimary = TextOnAccent, outline = LineStrong, outlineVariant = LineSubtle, error = StatusDanger)`. Build custom components; do not use stock `Button`, `FilledTonalButton` or `Card`.
- Call `enableEdgeToEdge(SystemBarStyle.dark(Color.TRANSPARENT))` and apply `WindowInsets.safeDrawing` padding to the column.

```kotlin
object PmColor {
    val BgBase = Color(0xFF0A0A0A)
    val SurfaceS1 = Color(0xFF111111)
    val LineDefault = Color(0xFF2A2A2A)
    val TextPrimary = Color(0xFFF2F0EB)
    val AccentBase = Color(0xFFEAE3D2)
    val StatusDanger = Color(0xFFC4664F)
    val Scrim = Color(0xB8000000)
}
```

### 7.3 Accessibility

- Every dot has a text label next to it, so meaning never depends on color alone. Content descriptions read state words (`Connected, uptime 1 hour 24 minutes`), never values from the profile.
- The Connect key exposes its role and state: Compose `Role.Button` plus `stateDescription`; Gio sets a semantic description and label.
- Font scaling: layouts must survive 1.3× (Android) without clipping. Rows grow in height; type does not shrink. Fixed heights in the JSON are minimums for text-bearing rows.

## 8. Do / don't checklist

| Do | Don't |
| --- | --- |
| Flat surfaces with 1dp hairlines | Drop shadows, blur, glass, gradients, glow |
| Cream on one primary mass plus small indicators | Cream backgrounds for sections or cards |
| Mono for every number, right-aligned | Proportional digits, rolling or animated numbers |
| Words for actions (`Profiles`, `Probe`) | Shields, globes, locks, rockets, illustrations, emoji |
| Inline confirm for destructive actions | Modal "Are you sure?" dialogs |
| Tertiary for configured values, primary for live values | Hiding rows when idle (layout jumps) |
| Exact sanitized reason and code | Raw error strings, links, keys or hosts |
