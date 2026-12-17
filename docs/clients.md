# protoM Clients: Linux, Windows, and Android

This guide documents building, running, and testing the unified protoM clients across **Linux amd64**, **Windows amd64**, and **Android arm64-v8a**.

## Architecture

- [`core/`](../core/): Session lifecycle engine (`idle -> starting -> running -> stopping -> idle`), in-memory validation, lightweight `Probe`, on-demand cancellable `Diagnose`, monotonic payload/transport/direct-UDP counters, and platform/socket hooks.
- [`internal/profiles/`](../internal/profiles/): In-memory import (single `protom://` link, multi-line links, client JSON), whole-profile XChaCha20-Poly1305 encryption backed by OS secret stores (Linux Secret Service, Windows DPAPI, Android Keystore, or explicit memory-only mode), atomic updates, and secret redaction.
- [`internal/platform/`](../internal/platform/): OS system proxy with recovery journal and conflict detection (Linux GNOME GSettings + KDE `kioslaverc`, Windows WinINet), local authenticated IPC (Linux `0600` Unix socket + `SO_PEERCRED`, Windows Named Pipe + SDDL ACL — zero TCP control ports), TUN preflight, Linux `/dev/net/tun`, Windows Wintun DLL loader, and Android single-owner detached fd wrapper.
- [`internal/tunnel/`](../internal/tunnel/): Userspace TCP/IP stack (`gvisor.dev/gvisor/pkg/tcpip`) bridging IP packets directly into `balance.Balancer` with TCP half-close, UDP flow table & QUIC filter (`UDP/443`), virtual DNS over UDP+TCP, explicit IPv6 policy, and strict domain-pin refusal.
- [`cmd/protom-desktop/`](../cmd/protom-desktop/): Pure-Go (`CGO_ENABLED=0`) CLI/daemon client and minimal privileged TUN helper.
- [`cmd/protom-gui/`](../cmd/protom-gui/) & [`internal/gui/`](../internal/gui/): Native Gio monochrome/cream desktop GUI (`docs/design-system.md`).
- [`mobile/`](../mobile/) & [`android/`](../android/): `gomobile` AAR bridge and Kotlin/Jetpack Compose `VpnService` client.

## Reproducible Desktop Usage (`protom-desktop`)

Never pass raw `protom://` links as CLI arguments (they are rejected). Import via `--file` or `stdin`:

```bash
# 1. Validate a profile in memory (no ports opened, no OS changes)
protom-desktop validate --file configs/client.example.json

# 2. Import from stdin into encrypted OS storage (or --memory-only for ephemeral testing)
cat my-profile.json | protom-desktop import --name "Home"

# 3. List stored profiles (non-secret metadata only)
protom-desktop profiles list

# 4. Run in foreground (modes: local | system-proxy | tun)
protom-desktop start --profile <PROFILE_ID> --mode local

# 5. Inspect status or stop cleanly from another terminal via local IPC
protom-desktop status
protom-desktop stop

# 6. Probe latency or run explicit on-demand full diagnostics
protom-desktop probe --profile <PROFILE_ID>
protom-desktop diagnose --profile <PROFILE_ID>
```

## Desktop GUI (`protom-gui`)

```bash
# Linux amd64 (Wayland/X11 + OpenGL ES/EGL)
./protom-gui

# Windows amd64 (Win32 + Direct3D11, no console window)
.\protom-gui.exe
```

Optional flags: `-state-dir`, `-memory-only`, `-wintun-dll`, `-tun-name`, `-tun-cidr`, `-tun-dns`.

## Building All Client Artifacts

All toolchain versions are pinned in [`scripts/versions.env`](../scripts/versions.env) (consumed by both `scripts/build-clients.sh` and Gradle). Existing CLI archives in `dist/` are never overwritten — new client artifacts are written to `dist/clients/` (or a custom directory passed as `$1`):

```bash
bash scripts/build-clients.sh
```

For Android device installation and instrumentation tests:

```bash
adb install -r dist/clients/protom-android-arm64-debug.apk
(cd android && ./gradlew :app:connectedDebugAndroidTest)
```
