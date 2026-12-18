# protoM Clients Guide (Linux, Windows, Android)

Complete feature reference, setup instructions, and CLI/GUI documentation for protoM clients across **Linux amd64**, **Windows amd64**, and **Android arm64-v8a**.

- Protocol & cryptography: [protocol.md](protocol.md)
- Server, relay, Admin API & metrics: [README.en.md](../README.en.md)
- Design system: [design-system.md](design-system.md)
- Полная инструкция на русском: [clients.ru.md](clients.ru.md)

---

## 1. Binaries Overview

| Program | Platforms | Purpose |
| --- | --- | --- |
| **`protom-gui`** | Linux, Windows | Native desktop GUI (Gio): system tray, minimize-to-tray, autostart, auto-connect, URL subscriptions, split tunneling, Kill Switch, live TX/RX sparkline, filtered log viewer & diagnostic bundle export, verified auto-updates, EN/RU localization. |
| **`protom-desktop`** | Linux, Windows | Pure-Go (`CGO_ENABLED=0`) CLI/daemon managing profiles, subscriptions, settings, updates, and the minimal privileged **TUN helper** (`protom-desktop helper`). |
| **`protom-client`** | Linux, Windows, Android CLI | Minimal static CLI proxy (`SOCKS5`/`HTTP`) reading plain `client.json` for servers, routers, and headless scripts. |
| **Android App** | Android 8.0+ (API 26+) | Native Kotlin + Jetpack Compose + `gomobile` (`VpnService`) client with per-app split tunneling, Quick Settings Tile, boot/Always-on VPN, Kill Switch, subscriptions, live sparkline, logs, and EN/RU localization. |
| **`protom-server`** / **`protom-relay`** | Linux (`amd64`, `arm64`) | Exit server (with Admin HTTP API, `/sub/{token}` provider, and Prometheus `/metrics`) and blind entry relay (with `/metrics`). |

---

## 2. Architecture & Session Modes

- [`core/`](../core/): Session lifecycle engine (`idle -> starting -> running -> stopping -> idle`), split tunneling (`disabled`/`exclude`/`include` for domains & CIDRs), Kill Switch lifecycle, sleep/wake pool recovery, in-memory validation, lightweight `Probe`, on-demand cancellable `Diagnose`, monotonic counters, and platform/socket hooks.
- [`internal/profiles/`](../internal/profiles/): In-memory import (single `protom://` link, multi-line links, client JSON), whole-profile XChaCha20-Poly1305 encryption backed by OS secret stores (Linux Secret Service, Windows DPAPI, Android Keystore, or explicit memory-only mode), cross-process directory locking, atomic `MigrateFrom`, and secret redaction.
- [`internal/settings/`](../internal/settings/), [`internal/subscriptions/`](../internal/subscriptions/), [`internal/updater/`](../internal/updater/), [`internal/logbuf/`](../internal/logbuf/), [`internal/desktopshared/`](../internal/desktopshared/): Persisted client settings, URL subscriptions with auto-refresh & `Subscription-Userinfo`, SHA-256 verified release updater, redacted log ring buffer + TX/RX throughput history + diagnostic bundle export, and shared desktop helper/DNS cache code.
- [`internal/platform/`](../internal/platform/): Per-mechanism OS system proxy (Linux GNOME GSettings + KDE `kioslaverc`, Windows WinINet), local authenticated IPC with Unix `SCM_RIGHTS` FD+lease passing & Windows Named Pipe data channel, 3-tier Linux DNS (`resolvectl` when active → `resolvconf` → atomic `/etc/resolv.conf` backup/restore), IPv4+IPv6 TUN routing, OS Kill Switch, autostart (XDG / Windows Registry), sleep/wake monitor, and zero-CGO system tray (Linux StatusNotifierItem / Windows `Shell_NotifyIconW`).
- [`internal/tunnel/`](../internal/tunnel/): Userspace TCP/IP stack (`gvisor.dev/gvisor/pkg/tcpip`) bridging IP packets directly into `balance.Balancer` with TCP half-close, UDP flow table & QUIC filter (`UDP/443`), Throne-style port-53 DNS hijacking over UDP+TCP, split-tunnel direct bypass, explicit IPv6 policy, and fatal-EOF teardown.

### Desktop Modes
1. **`local`**: Local `SOCKS5` and `HTTP/HTTPS` proxy on `127.0.0.1` without OS changes or elevation.
2. **`system-proxy`**: Applies and journal-restores OS proxy settings (independently per GNOME and KDE backend on Linux; WinINet on Windows).
3. **`tun`**: Full-tunnel userspace TCP/IP stack (gVisor) with IPv4 + IPv6 routing, 3-tier Linux DNS cascade (works with or without `systemd-resolved`), port-53 DNS hijacking, pre-resolved server IP cache for both TCP & UDP, and dynamic bypass route refresh on network changes.

---

## 3. Privileged TUN Helper (`protom-desktop helper`)

Running `protom-gui` as `root` is unnecessary and unsafe. Instead, run the minimal privileged helper:

```bash
sudo protom-desktop helper --allow-uid "$(id -u)"
```

- Holds no profiles, keys, or user data; accepts only `tun.up`, `tun.down`, `tun.status`, `tun.update_bypass`, and `tun.kill_switch` over authenticated local IPC (`0600` Unix socket + `SO_PEERCRED` on Linux; SDDL-protected Named Pipe on Windows).
- Passes the TUN fd + a kernel lease fd (`SCM_RIGHTS`) on Linux, or serves a dedicated Named Pipe data channel on Windows.
- **Crash-safe**: if the client crashes or receives `SIGKILL`, the helper immediately sees EOF on the lease/pipe and tears down TUN, IPv4/IPv6 routes, and DNS.

---

## 4. Key Features

- **Encrypted Profiles & Memory-Only**: Whole-profile XChaCha20-Poly1305 encryption with cross-process locking (`flock`/`LockFileEx`), lossless `MigrateFrom` when unlocking secure storage, and zero-disk `--memory-only` operation.
- **URL Subscriptions & Auto-Sync**: Fetches plain/Base64 `protom://` feeds and JSON bundles over HTTP/HTTPS, parses `Profile-Title`, `Profile-Update-Interval`, and `Subscription-Userinfo` (traffic usage & expiry), preserves existing profile IDs on refresh, and runs periodic background updates.
- **Split Tunneling**: `disabled`, `exclude`, or `include` modes for domains and IPv4/IPv6 CIDRs across SOCKS5, HTTP, and TUN, plus per-app selection on Android.
  - On Android, selecting only apps in `include` mode sends all their traffic through the VPN. Adding domains or CIDRs restricts the VPN to matching destinations in those apps.
  - TUN domain rules depend on observed port 53 DNS queries. When two known domains share an IP, VPN routing takes precedence while the entry is valid. DoH, DoT, and cached answers may hide a domain. In `include` mode unknown addresses outside selected CIDRs go direct.
- **Kill Switch** blocks traffic on unexpected VPN failure. Windows installs blackhole routes. Android retains a blocking TUN when available and provides a shortcut to Always-on VPN. Enable Android’s system option to block connections without VPN for protection if the app process exits.
  - On Linux, install `ip` and `nft`. The helper applies a temporary deny filter before changing routes. It rejects a busy routing table `51820` or a foreign nftables table `inet protom_killswitch`.
  - For Linux split tunneling with Kill Switch enabled, the client evaluates domain and subnet rules inside TUN. The helper marks individual direct TCP and UDP sockets over a private session channel. The filter survives a crash of both processes. Their direct sockets close with them.
  - Disconnect normally and stop the old helper before upgrading. Update the client and helper together so they support the same descriptor protocol.
- **System Tray, Minimize-to-Tray, Autostart, Auto-Connect & Sleep Recovery**: Zero-CGO tray (Linux D-Bus StatusNotifierItem / Windows `Shell_NotifyIconW`), `-minimized` launch, XDG / Registry / Android `BootReceiver` autostart, persisted profile & mode restore, and automatic connection pool & bypass-route recovery after system sleep/Doze.
- **Live TX/RX Sparkline, Filtered Logs & Diagnostic Bundle**: 60-second monochrome throughput chart, `Diagnostics | Logs` tabs with level/text filtering and automatic secret redaction, and one-click redacted diagnostic bundle export (`0600` file on Desktop, Android Share sheet on mobile).
- **Verified Auto-Updates**: Semver check against GitHub Releases or custom manifest with strict `SHA256SUMS` verification before staging/applying.
- **Localization & Android Quick Settings Tile**: Full EN / RU / Auto localization with live switching (including tray menu), plus a one-tap Android Quick Settings Tile (`ProtomTileService`).

---

## 5. Desktop CLI Reference (`protom-desktop`)

Never pass raw `protom://` links or keys as CLI arguments (they are rejected). Import via `--file` or `stdin`:

```bash
# 1. Validate a profile in memory (no ports opened, no OS changes)
protom-desktop validate --file configs/client.example.json

# 2. Import from stdin or file into encrypted OS storage
cat my-profile.json | protom-desktop import --name "Home"

# 3. Manage stored profiles
protom-desktop profiles list
protom-desktop profiles rename --id <ID> --name "Office"
protom-desktop profiles delete --id <ID>

# 4. Run in foreground (modes: local | system-proxy | tun)
protom-desktop start --profile <ID> --mode tun --kill-switch
protom-desktop start --profile <ID> --mode local --split-mode exclude --split-domain "local.lan" --split-cidr "10.0.0.0/8"

# Single-process volatile start from file or stdin (zero disk writes)
protom-desktop start --memory-only --file configs/client.example.json --mode local
cat my-profile.json | protom-desktop start --memory-only --file - --mode local

# 5. Manage subscriptions, settings, and verified updates
protom-desktop sub add --url https://example.com/sub/<TOKEN> --name "Main" --auto-update --interval 12
protom-desktop sub list
protom-desktop sub update
protom-desktop sub remove --id <SUB_ID> --delete-profiles

protom-desktop settings show
protom-desktop settings set --language en --autostart=true --auto-connect=true --minimize-to-tray=true --kill-switch=true --split-mode exclude --split-domain "local.lan"

protom-desktop update check
protom-desktop update apply

# 6. Control running session or surviving Kill Switch via local IPC
protom-desktop status
protom-desktop stop
protom-desktop kill-switch status
protom-desktop kill-switch disengage

# 7. Probe latency or run explicit on-demand full diagnostics
protom-desktop probe --profile <ID>
protom-desktop diagnose --profile <ID>
```

## 6. Desktop GUI (`protom-gui`)

```bash
# Linux amd64 (Wayland/X11 + OpenGL ES/EGL or Vulkan)
./protom-gui
./protom-gui -minimized

# Windows amd64 (Win32 + Direct3D11, no console window)
.\protom-gui.exe
```

Optional flags: `-state-dir`, `-memory-only`, `-minimized`, `-wintun-dll`, `-tun-name`, `-tun-cidr`, `-tun-dns`, `-ipv6`, `-version`.

## 7. Building All Artifacts

All toolchain versions are pinned in [`scripts/versions.env`](../scripts/versions.env):

```bash
# Desktop & Android client bundles
bash scripts/build-clients.sh

# Server, relay, VPS bundle & minimal CLI archives
bash scripts/build.sh
```

For Android device installation and tests:

```bash
adb install -r dist/clients/protom-android-arm64-debug.apk
(cd android && ./gradlew :app:testDebugUnitTest :app:lintDebug :app:assembleDebug)
```
