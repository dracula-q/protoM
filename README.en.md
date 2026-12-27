# protoM

This repository contains the specification, server, relay and public Go SDK `github.com/dracula-q/protoM`. The Linux, Windows and Android apps are released from the separate [`dracula-q/protoM-client`](https://github.com/dracula-q/protoM-client) repository (branch `main`). `scripts/build.sh` here builds the server, relay and VPS installation archive only.

[Русский](README.md) · **English**

protoM 1.0 is a custom TCP/UDP tunneling protocol with polymorphic wire dialects and a complete suite of native clients for **Linux**, **Windows**, and **Android**. Applications connect via local `SOCKS5`/`HTTP`, OS system proxy, or full-system **TUN / Android VPN**; the exit server (`protom-server`) connects to destinations, while an optional blind entry relay (`protom-relay`) forwards encrypted traffic without holding user keys.

[Protocol design](#protocol-design) · [Clients and capabilities](#clients-and-capabilities) · [Server and client](#server-and-client) · [Server setup](#server-setup) · [Client setup](#client-setup) · [Users and connection links](#users-and-connection-links) · [Multiple servers](#multiple-servers) · [Port ranges and entry relays](#port-ranges-and-entry-relays) · [Configuration](#configuration) · [Commands](#commands) · [Troubleshooting](#troubleshooting) · [License](#license)

## Protocol design

- [Public Go SDK for third-party clients](docs/client-sdk.md).

The server secret and current epoch deterministically derive its **dialect**—frame header layout, length encoding, padding distributions, and transmission intervals. Servers with different secrets derive independent dialects with no fixed wire magic bytes. The client receives each server’s parameters from its `protom://` link.

- **Cryptography**: ephemeral **X25519** encoded with **Elligator 2** (uniform wire noise), per-user `PSK` authentication without sending `UserID` in cleartext, domain-separated **HKDF-SHA256**, and **XChaCha20-Poly1305** with frame counters bound as AEAD associated data.
- **Active-probe & replay resistance**: any unauthenticated input is silently drained with no byte threshold and closed after a randomized timeout; replay protection enforces a ±10-minute window plus a persistent `replay.cache` across restarts.
- **Multiplexing, rotation & UDP**: multiple streams share one TCP connection with a write scheduler (coalescing/shaping against nested TLS fingerprints); during byte/stream/time rotation, new streams move to a fresh connection while existing streams drain cleanly on the old one. UDP datagrams travel over direct UDP when reachable or transparently inside the TCP tunnel. The opening shield (`opening_shield`) is disabled by default.

Transfer and concurrency tests ran on loopback (including E2E and `-race` suites). Carrier-network field measurements and an independent cryptographic audit are still pending.

- Full protocol & cryptography specification (RU): [docs/protocol.md](docs/protocol.md)
- Clients guide (Linux / Windows / Android): [clients.md](https://github.com/dracula-q/protoM-client/blob/main/docs/clients.md) · [clients.ru.md](https://github.com/dracula-q/protoM-client/blob/main/docs/clients.ru.md)
- Design system & tokens (Dark Obsidian / Light "Лён"): [design-system.md](https://github.com/dracula-q/protoM-client/blob/main/docs/design-system.md) · [design-tokens.json](https://github.com/dracula-q/protoM-client/blob/main/docs/design-tokens.json)
- Architectural comparison with Throne: [throne-comparison.md](https://github.com/dracula-q/protoM-client/blob/main/docs/throne-comparison.md)
- Acceptance & verification report: [redesign-acceptance-report.md](https://github.com/dracula-q/protoM-client/blob/main/docs/redesign-acceptance-report.md)
- Mascot skeletal rig & atlas pipeline: [mascot-rig.md](https://github.com/dracula-q/protoM-client/blob/main/docs/mascot-rig.md)
- Comparison with Mieru: [docs/benchmark-mieru.md](docs/benchmark-mieru.md) · Historical audit (RU): [docs/audit.ru.md](docs/audit.ru.md)

## Repositories, dependencies and releases

- `dracula-q/protoM` (branch `main`, public repository): protocol, server, relay and public Go SDK. A push to `main` runs `.github/workflows/release.yml`: `go vet`/`go test`, builds the server, relay and `protom-vps.tar.gz`, verifies `SHA256SUMS`, then draft → upload → verify → publish for semantic release `v1.0.0` (then `v1.0.<patch>`). Legacy non-semver tags `v1.0`/`v1.2` and `v0.1.*` releases are never moved or deleted; see [docs/releases.ru.md](docs/releases.ru.md).
- `dracula-q/protoM-client` (branch `main`): Linux/Windows/Android apps. Its `go.mod` pins SDK `github.com/dracula-q/protoM` without `replace`; at build time Go fetches the module at the release tag and verifies `go.sum`, while at runtime the client talks to a running server over the network — no shared files or `internal/` imports are needed. Local development uses an external `go.work` or a local file proxy (see the client README and guide).
- The client `.github/workflows/release.yml` on pushes to `main` builds CLI/desktop/AAR and an unsigned release APK, then signs the APK in a separate publish job with `ANDROID_KEYSTORE_BASE64`/`ANDROID_KEYSTORE_PASSWORD`, writes a unified `SHA256SUMS` and publishes the draft only after verification. See [docs/releases.ru.md](https://github.com/dracula-q/protoM-client/blob/main/docs/releases.ru.md).
- Update checks in the client default to public `dracula-q/protoM-client` releases through the GitHub API without an embedded token; no GitHub login or token is required. Users may configure their own `update_repo`/`update_endpoint` (preserved), or download releases manually via direct release URLs or `gh release download` (when GitHub CLI is configured).

## Clients and capabilities

All clients from `protoM-client` share one native in-process Go engine (`core/`, `internal/tunnel/`, `internal/profiles/`) with zero third-party proxy cores (`sing-box`/`Xray` are not required):

| Client | Platforms | Highlights |
|---|---|---|
| **`protom-gui`** | Linux, Windows | Native Gio desktop GUI with **Dark ("Obsidian")** and **Light ("Лён")** themes, 4-panel dockable telemetry workspace (`1m`/`5m`/`15m` Charts, Statistics, live Connections with process attribution, Logs), shared Server Library, lossless Profiles with decoupled add-on routing layers, 100+ rule Routing Editor, real Throne sources & two-level updater, Desktop per-app split tunneling, native Save-As diagnostic export, URL subscriptions, Kill Switch, tray, and articulated 2D skeletal Mascot (Verlet cloth physics, window-wide continuous eye gaze, 2-bone panel-edge IK). |
| **`protom-desktop`** | Linux, Windows | Pure-Go (`CGO_ENABLED=0`) CLI/daemon with encrypted vault (`XChaCha20-Poly1305` + OS keystore or `--memory-only`), `local` / `system-proxy` / `tun` modes, local IPC control, and minimal privileged **TUN helper** (`protom-desktop helper`). |
| **Android App** | Android 8.0+ (API 26+) | Native Kotlin + Jetpack Compose + `gomobile` (`VpnService`, 16 KB ELF) with Dark & Light themes, decoupled routing layers & Throne catalog, synchronized Rule Sets + CDN mirrors, per-app split tunneling with OS icons, native `CreateDocument` diagnostic export, Quick Settings Tile, Always-on VPN, and boot start. |
| **`protom-client`** | Linux, Windows, Android CLI (Termux) | Minimal static `SOCKS5`/`HTTP` proxy reading `client.json` for servers, routers, and headless scripts. |

- **Decoupled routing layers & real Throne sources**: single canonical routing compiler shared by Draft/Active Route Check and live tunnels with atomic live policy reload (`Saved` / `Pending apply` / `Active`), per-profile add-on layers that never mutate other profiles or personal rules, separated presets (**Bypass Russia** with all 4 GeoIP/GeoSite dependencies, **Proxy Antizapret (`antizapret.srs`)**, **Proxy Refilter**, **Proxy Russia Blocked**, **Bypass Iran**, **Bypass China**, **Proxy China Blocked**), searchable GeoSite/GeoIP service catalog, quick domain-zone chips (`.ru`, `.рф` IDN Punycode, `.ir`, `.cn`, `.by`, `.kz`), two-level Throne index + rule-set content updater via mirrors (`GitHub` / `jsDelivr Fastly` / `jsDelivr CF`), and `.txt`, `.lst`, sing-box `.json`, and binary `.srs` v1..v4 decoding.
- **Per-app split tunneling everywhere**: native Android `VpnService`, Linux Netlink `SOCK_DIAG` + `/proc` + `.desktop`, and Windows `CGO_ENABLED=0` `iphlpapi.dll` (`GetExtendedTcpTable`/`GetExtendedUdpTable`, no kernel driver). See the [client guide](https://github.com/dracula-q/protoM-client/blob/main/docs/clients.md) for full details.

## Server and client

The server and relay run on Linux (amd64 and arm64). Clients run on Linux and Windows (`protom-gui` frameless Gio desktop app, `protom-desktop` daemon/CLI and TUN helper, and `protom-client` CLI proxy) as well as Android (`android/` native Jetpack Compose + `gomobile` VPN client, plus `protom-client` in Termux). See the [client guide](https://github.com/dracula-q/protoM-client/blob/main/docs/clients.md) ([design-system.md](https://github.com/dracula-q/protoM-client/blob/main/docs/design-system.md) · [throne-comparison.md](https://github.com/dracula-q/protoM-client/blob/main/docs/throne-comparison.md) · [redesign-acceptance-report.md](https://github.com/dracula-q/protoM-client/blob/main/docs/redesign-acceptance-report.md)) for the full desktop and mobile guide; GUI installation is covered in [icons.ru.md](https://github.com/dracula-q/protoM-client/blob/main/docs/icons.ru.md) and the client README. Server installation on a VPS requires only `protom-vps.tar.gz` and Python 3.8 or later. The bundle contains the installer, both server builds and their checksums.

```sh
tar -xzf protom-vps.tar.gz
python3 protom-vps/install.py
```

The installer prompts for ports, the public address and user names. An empty password generates a random key. The program and its configuration reside in the installing user’s `~/protoM` directory. Each file in `~/protoM/clients/` contains a connection link with access keys and belongs to one user.

### Fast update of an installed server

For an existing installation, run its installed script as the same owner of `~/protoM`, **without `sudo`**:

```sh
python3 "$HOME/protoM/install.py"
```

At the release/local-archive prompt enter `latest` (explicitly, even if a local archive is offered in brackets), at the archive-number prompt enter `1`, and confirm the service restart with `y` when the `protom-server` systemd unit belongs to this installation. It updates the server in `~/protoM`: replaces `protom-server` (keeping `protom-server.previous`) and preserves `server.json`, `users.json`, `dialect.secret`, `clients/` and `replay.cache`. **It does not update `install.py` itself or a separate `protom-relay`.** Requirements: Linux amd64/arm64, Python 3.8+, network access to GitHub and `sudo` for the restart (otherwise the installer prints a manual restart command); git and the current directory do not matter, no token is needed. **The restart closes active TCP connections and UDP associations.**

Fallback: run the fresh installer from the verified `protom-vps.tar.gz` (it also updates `install.py`); the isolated temporary directory is removed automatically:

```sh
(
  set -eu
  workdir=$(mktemp -d)
  trap 'rm -rf "$workdir"' EXIT
  cd "$workdir"
  curl -fsSL -o SHA256SUMS https://github.com/dracula-q/protoM/releases/latest/download/SHA256SUMS
  curl -fsSL -o protom-vps.tar.gz https://github.com/dracula-q/protoM/releases/latest/download/protom-vps.tar.gz
  grep -E '  protom-vps\.tar\.gz$' SHA256SUMS | sha256sum -c -
  tar -xzf protom-vps.tar.gz
  python3 protom-vps/install.py
)
```

Here keep the local archive from the bundle (press Enter) at the release/archive prompt and confirm the restart with `y`; the separate relay is not touched. Requires `curl`, `tar`, `gzip` and `sha256sum`. Both methods keep settings, keys, users and data (an upgrade from v0.5 may once write the previous `opening_shield` mode explicitly to `server.json`) and do not delete data or regenerate the systemd unit. If the unit points to another `ExecStart`/directory, the installer will not change or restart it — check `systemctl cat protom-server`. A standalone binary without `server.json` in `~/protoM`, another installation or `protom-relay` is updated manually from `protom-server-linux-{amd64,arm64}.tar.gz` / `protom-relay-linux-{amd64,arm64}.tar.gz` preserving `server.json`, `users.json` and `dialect.secret`.

To check the configuration before restarting (answer `n` in the primary method):

```sh
~/protoM/protom-server -config ~/protoM/server.json -test-config && sudo systemctl restart protom-server
```

The following commands start the server on the VPS and the client on the user’s device. The generated client configuration listens on `127.0.0.1:1080`.

```sh
# VPS
cd ~/protoM && ./protom-server -config server.json
```

```sh
# SOCKS5 client
./protom-client -config client-1.json
```

## Server setup

The bundle above supports a fresh installation. The repository is public: the latest release and `protom-vps.tar.gz` can be downloaded without an account or token. The workflow publishes semantic releases `v1.0.0`, then `v1.0.<patch>`; `/releases/latest/download/<file>` serves a file from the latest published release, and tags can be listed with `gh release list --repo dracula-q/protoM` or on the releases page. File purposes: `protom-vps.tar.gz` — recommended VPS install/upgrade bundle; `protom-server-linux-{amd64,arm64}.tar.gz` — standalone server for manual install; `protom-relay-linux-{amd64,arm64}.tar.gz` — blind entry relay; `SHA256SUMS` — checksums for all release files (`sha256sum -c SHA256SUMS`).

```sh
curl -fsSL -o SHA256SUMS https://github.com/dracula-q/protoM/releases/latest/download/SHA256SUMS
curl -fsSL -o protom-vps.tar.gz https://github.com/dracula-q/protoM/releases/latest/download/protom-vps.tar.gz
grep -E '  protom-vps\.tar\.gz$' SHA256SUMS | sha256sum -c -
tar -xzf protom-vps.tar.gz
python3 protom-vps/install.py
```

The `sha256sum -c` check protects against a corrupted download; the installer additionally verifies the inner `SHA256SUMS` and runs `protom-server -version`. If GitHub CLI is installed and configured, you can download the bundle with `gh release download --repo dracula-q/protoM --pattern protom-vps.tar.gz` instead of `curl` (and `SHA256SUMS` separately).

When a password is provided, the installer derives a 32-byte key with scrypt and a per-user salt. The client uses the key in its personal configuration. From a source checkout of branch `main` (switch an old clone to it with `git fetch origin` and `git switch main`), `python3 scripts/install.py` accepts a public release tag or a server archive with an adjacent `SHA256SUMS` file. Verified archives are cached under `~/protoM/downloads/`.

### Manual installation

For a standalone binary, the archive depends on the output of `uname -m`: `x86_64` maps to `amd64` and `aarch64` to `arm64`. This Linux amd64 example creates the configuration and keys under the service owner’s home directory.

```sh
tar -xzf protom-server-linux-amd64.tar.gz
mkdir -p ~/protoM
cp protom-server-linux-amd64/protom-server ~/protoM/
cd ~/protoM
./protom-server -init
./protom-server -link 203.0.113.10 -user default -name home
```

The example address `203.0.113.10` stands for the public address of the VPS. The `-init` command creates `server.json`, `dialect.secret` and `users.json`, with an initial user named `default`. The generated configuration listens on TCP 443 and UDP 8443 and changes epoch every 30 days. These are settings in the starter file. Omitted optional fields use the defaults in the reference below. A second `-init` protects existing keys from being overwritten.

A source build from the repository root requires Go 1.27.4 or later. The example produces a standalone Linux amd64 server. An ARM64 VPS uses `GOARCH=arm64`.

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o protom-server ./cmd/protom-server
```

### Ports and systemd service

External access requires the selected ports to be open in both the VPS firewall and the hosting provider’s network rules. The following UFW rules match the starter configuration. Only the TCP rule is necessary when UDP is disabled.

```sh
sudo ufw allow 443/tcp
sudo ufw allow 8443/udp
```

A foreground run uses `./protom-server -config server.json`; Ctrl+C releases the ports before the service starts. The `-service` command generates a unit with absolute paths for the current installation. Moving the directory requires regenerating the unit. The service status and log are available through systemctl and journalctl.

```sh
cd ~/protoM
./protom-server -config server.json -service | sudo tee /etc/systemd/system/protom-server.service >/dev/null
sudo systemctl daemon-reload
sudo systemctl enable --now protom-server
systemctl status protom-server
journalctl -u protom-server -n 50
```

The generated unit accounts for the directory owner and permissions needed to bind low ports. Changes to the server configuration take effect after `sudo systemctl restart protom-server`.

## Client setup

A user receives either a ready-made file from `~/protoM/clients/` or a connection link from the administrator. The generated file can be used as supplied. For a link, the minimal `client.json` looks like the example below. The placeholder represents the complete user link, including the query string after `?`.

```json
{
  "socks5": "127.0.0.1:1080",
  "links": ["protom://…"]
}
```

On Linux the executable and configuration can share a directory. In the example, the first command stays running and the HTTP check runs in another terminal. On Windows the equivalent PowerShell command is `.\protom-client.exe -config client.json`.

```sh
./protom-client -config client.json
```

```sh
curl --socks5-hostname 127.0.0.1:1080 https://example.com/
```

Browser proxy settings use SOCKS5 at `127.0.0.1`, port `1080`. DNS over SOCKS passes the hostname to the client. Local DNS can bypass the proxy and leave the balancer without the original domain name. By default the SOCKS5 listener has no password, so binding to loopback limits access to the device; optional authentication can be enabled with `socks5_auth` (binding a non-loopback address without auth logs a startup warning). Applications without SOCKS support require separate system routing. Client and server clocks can differ by up to ten minutes regardless of time zone.

### Connection checks and Android

The command `./protom-client -config client.json -check` tests each exit for connectivity, transfers of different sizes and direct UDP. On a direct UDP path, the client tests datagrams of 256, 1000 and 1350 bytes ten times in each direction. Sizes include protoM framing and exclude IP and UDP headers. For example, `udp size 1350 B: upload 10/10, download 0/10` means the server acknowledged every large request and the client received no large reply within the timeout. Probes allow IP fragmentation. Older servers support the basic ping check. The destination is the exit itself. The curl check additionally exercises the local SOCKS5 listener and the exit’s connection to a website.

On Android arm64 the client runs in Termux. The example assumes the client archive and personal `client.json` are in the Termux home directory. The same check can run on Wi-Fi and mobile data to compare the two paths.

```sh
cd ~
pkg install unzip
unzip protom-client-android-arm64.zip
cd protom-client-android-arm64
chmod +x protom-client
./protom-client -config ~/client.json -check
./protom-client -config ~/client.json
```

During normal operation an Android application with SOCKS5 support uses the same local address. If a VPN application handles system routing, Termux needs an exclusion to avoid a routing loop. The `termux-wake-lock` command keeps the device awake during operation.

## Users and connection links

Each entry in `users.json` contains an `id` and a pre-shared key (`psk`). The optional `name` field identifies a user by name. In this example the server adds Anna and prints her link. The running server reloads the user list on `SIGHUP`.

```sh
./protom-server -add-user Anna
sudo systemctl reload protom-server
./protom-server -link 203.0.113.10 -user Anna
```

```text
protom://ID:PSK@host:port?secret=…&epoch=…&days=30&shield=off#home
```

The `secret` and `epoch` parameters specify the dialect secret and epoch. The optional `days` parameter sets the epoch duration, `ports` sets the port range, and `via` lists relay addresses. The fragment `#home` names the server. A link without a `shield` parameter denotes a server with the shield enabled. After a mode change, the server produces updated links with `-link`.

### Revocation, upgrades and backups

The user name in `-user Anna` selects a record in `users.json`. The server name in `-name home` appears after `#` in the link and is used for routing. Without `-user`, the server prints links for every user. Assigning a unique name to a legacy record while keeping its `id` and `psk` preserves the existing link. The following commands revoke Anna’s access and apply the change to the running service.

```sh
cd ~/protoM
./protom-server -remove-user Anna
sudo systemctl reload protom-server
```

A reload closes TCP connections and UDP associations for removed users and users whose keys changed. Other sessions continue. If reading or validating the file fails, the service logs the error and keeps the previous list. An empty list (`[]`) revokes all users. Starting a stopped server requires at least one user. For an older unit without `ExecReload`, send `kill -HUP PID` to the updated server process. The `-add-user` command also works while the service is stopped.

For an upgrade, the new bundle’s installer runs as the original installation owner. It checks the existing configuration and keeps the replaced binary as `protom-server.previous`. When upgrading from v0.5, it preserves the mode used by existing links. During a manual binary upgrade, an explicit `"opening_shield": true` preserves links without a `shield` parameter. Switching to the disabled mode requires `false`, a service restart and new links with `shield=off`.

A backup includes `server.json`, `users.json` and `dialect.secret`. Restoring them preserves the users and dialect. Links remain valid when the public address and relevant settings remain compatible. The `replay.cache` file carries replay protection state across restarts. Automatic epoch rotation via `epoch_days` is already covered by the link. Manual changes to the epoch, secret, shield mode or address require updated links.

## Multiple servers

Each entry in `links` describes one exit. The example has exits named `home` and `fast`; a working configuration contains full links in place of the placeholders. Traffic for `bank.example` and its subdomains is pinned to `home`. Other destinations follow the `site` policy.

```json
{
  "socks5": "127.0.0.1:1080",
  "links": ["protom://…#home", "protom://…#fast"],
  "balance": {
    "mode": "site",
    "active": 0,
    "failover": true,
    "pin": {"bank.example": "home"}
  }
}
```

| Mode | Exit selection |
|---|---|
| `single` | The first entry in `links` has priority. When failover is enabled, subsequent exits are tried in list order. |
| `site` | A site maps to one exit, so concurrent connections to it normally share a public IP. |
| `random` | Each new TCP connection selects a random active exit. Connections to the same site may have different public IPs. |

In `site` and `random` modes, `active` limits the number of exits in use. A subset is chosen at startup and the remaining exits serve as reserves. Each exit uses its own dialect in every mode. A domain or IP pin takes precedence over mode selection. An unavailable pinned exit results in an error even with `failover` enabled.

An established TCP connection stays on its original exit. If the exit fails, the application reconnects. For UDP, a SOCKS5 association remembers the exit for each destination. Recovery can move a destination to another server while preserving the application’s local port. The public IP then changes, and datagrams sent during the switch may be lost.

## Port ranges and entry relays

The `listen` and `udp_listen` fields accept a single port or a range of up to 1,024 ports, such as `0.0.0.0:20000-20100`. Every port in the selected range requires a matching firewall rule and an available file descriptor. The client learns the TCP range from `ports` in the link and selects a port for each new connection. The server advertises the UDP range.

The relay path is client → entry → exit → site. One `protom-relay` process forwards TCP to one fixed exit without storing user keys. The example listens on port 443 of a separate entry host and forwards to `203.0.113.10:443`.

```sh
./protom-relay -listen 0.0.0.0:443 -to 203.0.113.10:443
```

The exit link includes the entry address as `&via=198.51.100.1:443` before `#home`. Multiple entries are comma-separated. Two exits on one entry host use separate relay processes on different listening ports. Direct UDP travels to the exit address. With `disable_udp: true`, datagrams travel inside TCP through the relay, which can increase latency on lossy paths.

For a persistent relay, the following unit can be stored in `/etc/systemd/system/protom-relay.service`. Its `ExecStart` path corresponds to the binary on the entry host.

```ini
[Unit]
Description=protoM relay
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/root/protoM/protom-relay -listen 0.0.0.0:443 -to 203.0.113.10:443
Restart=on-failure
RestartSec=3
LimitNOFILE=65535
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now protom-relay
```

## Configuration

Relative paths in the server configuration resolve from the directory containing `server.json`. [Server example](configs/server.example.json) · [Client example](https://github.com/dracula-q/protoM-client/blob/main/configs/client.example.json)

The `balance` object controls server selection.

The server and client reject unknown JSON fields. The example enables direct UDP and automatic epoch changes. The `-init` command creates the user and secret files.

```json
{
  "listen": "0.0.0.0:443",
  "udp_listen": "0.0.0.0:8443",
  "epoch": "home",
  "epoch_days": 30,
  "opening_shield": false
}
```

### Server: `server.json`

| Field | Default | Purpose |
|---|---|---|
| `listen` | required | TCP bind address and port or port range. |
| `epoch` | required | Epoch name used with the secret to derive the dialect. |
| `udp_listen` | disabled | UDP bind address and port. When omitted, datagrams travel inside TCP. |
| `epoch_days` | `0` | Automatic epoch duration in days. Zero keeps the epoch fixed. |
| `opening_shield` | `false` | Enables the opening shield. The connection link carries the setting to the client. |
| `allow_private` | `false` | Allows users to reach loopback and private networks from the exit. |
| `outbound_socks5` | disabled | Server-side SOCKS5 endpoint in `host:port` or `socks5://[user:pass@]host:port` form. Applies to all traffic without rules. |
| `egress` | disabled | Server-side TCP and UDP routing by domain, IP or CIDR. [Named proxy example](configs/server.egress.example.json). |
| `secret_file` | `dialect.secret` | File containing the 32-byte dialect secret. |
| `users_file` | `users.json` | User records and pre-shared keys. |
| `replay_file` | `replay.cache` | Persistent cache used to reject replayed handshakes. |
| `max_conns` | `256` | Maximum concurrent authenticated connections. |
| `max_pending` | `1024` | Maximum concurrent connections awaiting authentication. |
| `dial_timeout_sec` | `10` | Time allowed for the exit to connect to a destination, in seconds. |
| `idle_junk_sec` | dialect-derived | Cover traffic interval in seconds. An override should match the client. |
| `rotation` | per field below | Rotation thresholds and draining behavior are described below. |
| `metrics_listen` | disabled | Prometheus/OpenMetrics HTTP endpoint (`/metrics`), e.g. `127.0.0.1:9100`. |
| `admin_listen` | disabled | Admin HTTP API (`/api/v1/*`) and (when `sub_listen` is empty) subscription endpoint (`/sub/{token}`). Non-loopback binds require TLS. |
| `admin_token` | disabled | Bearer token authenticating `/api/v1/*` requests. |
| `admin_token_file` | disabled | Path to a file containing the Admin API Bearer token. |
| `admin_tls_cert` | disabled | Path to TLS PEM certificate for the Admin API. |
| `admin_tls_key` | disabled | Path to TLS PEM private key for the Admin API. |
| `admin_tls_client_ca` | disabled | Optional client CA PEM bundle enabling mandatory mTLS on the Admin API. |
| `sub_listen` | disabled | Dedicated listener with mandatory TLS outside loopback for `GET /sub/{token}` with `Profile-Title`, `Profile-Update-Interval`, and `Subscription-Userinfo`. |
| `sub_public_addr` | disabled | Public `host[:port]` embedded in `protom://` links returned by the Admin API and `/sub/{token}`. |
| `sub_title` | host from `sub_public_addr` | Display title sent in `Profile-Title`. |
| `sub_interval_hours` | `24` | Suggested subscription refresh interval in hours (`Profile-Update-Interval`). |

#### WARP by default with direct exceptions

Merge these fields into your existing `server.json`. This example assumes MicroWARP listens on port `1081` on the VPS. The server connects to the listed domains and their subdomains from its own IP. All other destinations reaching this server go through WARP.

```json
{
  "outbound_socks5": "127.0.0.1:1081",
  "egress": {
    "rules": [
      {
        "domainNames": ["chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com"],
        "action": "DIRECT"
      },
      { "ipRanges": ["*"], "domainNames": ["*"], "action": "PROXY" }
    ]
  }
}
```

**The first matching rule wins.** Place exceptions above the final rule. Both wildcards are needed to cover names and IP addresses. With rules, unmatched traffic uses `DIRECT`. With no rules, the server uses `outbound_socks5` for all traffic if set, otherwise it connects directly. `REJECT` refuses TCP and drops UDP. Proxy failures never fall back to direct connections. The `allow_private` policy still applies.

**TUN and DNS.** For IP destinations, the server can infer a name from TLS SNI, HTTP Host or an unambiguous DNS answer for the same user. IP rules still apply if no name is available. For standard UDP queries to port 53 matching `PROXY`, the server contacts the original resolver over TCP via SOCKS5. No DNS exception is needed. A TCP exchange failure triggers a UDP attempt through the same proxy. Ordinary UDP traffic still requires `UDP ASSOCIATE`.

The [opposite example](configs/server.egress.example.json) sends only selected destinations through a named proxy. It uses [Mieru-style](https://github.com/enfein/mieru/blob/main/docs/server-install.md#configuring-outbound-proxy) `egress.proxies`. For authentication add `"socks5Authentication":{"user":"login","password":"password"}` to the proxy. With multiple `proxyNames`, protoM consistently selects one proxy per host. Without `proxyNames`, `PROXY` uses `outbound_socks5`.

Run `./protom-server -config server.json -test-config` and restart the service. `SIGHUP` reloads users only. The [VPS guide in Russian](docs/egress.ru.md) includes DNS and exit checks.

### Users: `users.json`

User entries optionally carry accounting, quota, expiry, and subscription metadata alongside the key and name:

| Field | Default | Purpose |
|---|---|---|
| `enabled` | `true` | Enables or disables user access live without restarting the server. |
| `quota_bytes` | `0` | Total traffic quota in bytes (`0` means unlimited). |
| `expire_unix` | `0` | Expiration Unix timestamp in seconds (`0` means never). |
| `sub_token` | generated on creation via Admin API | Token for `GET /sub/{sub_token}`. |
| `upload_bytes` | `0` | Recorded uploaded traffic in bytes. |
| `download_bytes` | `0` | Recorded downloaded traffic in bytes. |

#### Enabling Admin API, Subscriptions, and Metrics

Add the desired fields to `server.json` and store a random Bearer token in `admin.token` (`0600`):

```json
{
  "metrics_listen": "127.0.0.1:9100",
  "admin_listen": "127.0.0.1:9090",
  "admin_token_file": "admin.token",
  "sub_listen": "127.0.0.1:8443",
  "sub_public_addr": "203.0.113.10:443",
  "sub_title": "My protoM",
  "sub_interval_hours": 24
}
```

The example binds both HTTP services locally. For remote access, forward HTTPS requests through a reverse proxy to `127.0.0.1:8443`. A non-loopback `sub_listen` requires `admin_tls_cert` and `admin_tls_key`. Both the Admin API and the external subscription listener then use HTTPS. The dedicated subscription listener does not request the admin client certificate.

The server saves traffic counters to `users_file` every 30 seconds and on graceful shutdown, even with the Admin API disabled. A crash can lose traffic since the last successful write.

Example requests (non-loopback `admin_listen` requires `admin_tls_cert` and `admin_tls_key`, and optionally `admin_tls_client_ca` for mTLS):

```bash
TOKEN=$(cat admin.token)
# Status and user list
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9090/api/v1/status
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9090/api/v1/users

# Create a user live with a 50 GiB quota (returns link and subscription_url)
curl -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"alice","quota_bytes":53687091200}' http://127.0.0.1:9090/api/v1/users

# Disable user / update quota / reset traffic / rotate sub_token / delete
curl -X PATCH -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"enabled":false,"reset_traffic":true}' http://127.0.0.1:9090/api/v1/users/alice
curl -X POST -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9090/api/v1/users/alice/rotate-sub
curl -X DELETE -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9090/api/v1/users/alice

# Subscription feed (Base64 protom:// or ?raw=1) and Prometheus metrics
curl -i "http://127.0.0.1:8443/sub/${SUB_TOKEN}"
curl http://127.0.0.1:9100/metrics
```

### Client: `client.json`

| Field | Default | Purpose |
|---|---|---|
| `socks5` | required | Local SOCKS5 listener, for example 127.0.0.1:1080. |
| `http` | disabled | Optional local HTTP/HTTPS proxy listener (CONNECT and plain HTTP), for example 127.0.0.1:8080. |
| `socks5_auth` | disabled | Optional object with `username` (must not contain `:`) and `password` fields enabling SOCKS5 (RFC 1929) and HTTP Basic auth. |
| `links` | required | List of complete exit-server links. |
| `balance.mode` | `site` | Exit selection policy: single, site or random. |
| `balance.active` | `0` | Number of active exits in site and random modes. Zero includes all exits. |
| `balance.failover` | `true` | Allows an unpinned destination to move to another exit. |
| `balance.pin` | `{}` | Maps a domain or IP to a server name from a link. |
| `block_quic` | `true` | Drops datagrams to UDP port 443. Browsers supporting TCP can retry over TCP. |
| `disable_udp` | `false` | Carries datagrams over TCP even when direct UDP is available. |
| `idle_reap_sec` | `120` | Seconds before the client retires an idle connection with no streams. |
| `idle_junk_sec` | dialect-derived | Cover traffic interval in seconds. |
| `rotation` | per field below | Rotation settings for client connections. |

### Rotation: `rotation`

For dialect-derived thresholds, zero keeps the value chosen by the dialect.

| Field | Default | Purpose |
|---|---|---|
| `bytes` | dialect-derived | Bytes transferred on a connection before rotation starts. |
| `streams` | dialect-derived | Number of streams opened over the life of a connection before rotation. One gives each stream its own connection. |
| `sec` | dialect-derived | Maximum connection age before rotation, in seconds. |
| `hold_ms` | dialect-derived | Window for batching the initial stream data, in milliseconds. Only the client accepts a nonzero override. |
| `grace_sec` | `0` | Seconds a draining connection waits for active streams. Zero lets them finish without a forced timeout. |

### Opening shield

Each server sets its own `opening_shield` value. With `false`, client links include `shield=off`. With `true`, the opening uses the shield format selected by the dialect. Older links without the parameter enable the shield. A mode mismatch prevents the handshake from completing. Changing this setting on a running server requires a restart and updated links. The [benchmark report](docs/benchmark-mieru.md) covers both modes.

## Commands

| Program | Options |
|---|---|
| `protom-server` | `-init` creates the configuration and keys. `-add-user`, `-remove-user` and `-list-users` manage user records. `-test-config` validates the config and keys without starting. `-link` prints connection links, `-user` selects a user, and `-name` labels the server in the link. `-admin-listen` and `-metrics-listen` override Admin API and Prometheus `/metrics` addresses. `-config` selects the configuration file, `-service` prints a systemd unit, and `-version` reports the version. `SIGUSR1` logs a runtime status snapshot. |
| `protom-client` | `-config` selects the configuration file, `-test-config` validates the config without starting, `-check` tests the path to each server, and `-version` reports the version. `SIGUSR1` (on Unix) logs pool and balancer status. |
| `protom-desktop` | Desktop client for Linux and Windows with lossless encrypted shared server library & profile storage (`import`, `validate`, `profiles`, `start`, `status`, `stop`, `probe`, `diagnose`, `sub`, `settings` including `--theme dark\|light` and `--mirror direct\|jsdelivr_fastly\|jsdelivr_cf`, `update`, `helper`, `version`), URL subscriptions, single canonical routing compiler (`routingcompile.BuildCoreRoutingConfig`), 1-click Throne-style presets (`Bypass Russia`, `Proxy AntiZapret`, `Proxy Russia Blocked`, `Bypass Iran`, `Bypass China`), IDN Punycode zones (`.ru`, `.рф`), GeoSite/GeoIP/AntiZapret rule sets (`.txt`/`.lst`/`.json`/`.srs` with CDN mirrors), Desktop per-app split tunneling (`SOCK_DIAG`/`/proc` & `IPHelper`), Kill Switch, auto-updates, local IPC, and `local`, `system-proxy`, and `tun` modes. See the [client guide](https://github.com/dracula-q/protoM-client/blob/main/docs/clients.md). |
| `protom-gui` | Native frameless desktop GUI for Linux and Windows (Gio, Dark Obsidian `#0A0A0A` & Light "Лён" `#F8F5ED` themes) with single-window sidebar navigation, 4-panel dockable monitoring workspace (`1m`/`5m`/`15m` RX/TX & stream charts, statistics, live connections with per-flow UDP & process attribution, logs), shared Server Library & lossless Connection Profiles, multiline Import editor & native OS file dialogs, scrollable 100+ rule Routing Editor with 1-click presets (`Bypass Russia`, `Proxy AntiZapret`, `Proxy Russia Blocked`, `Bypass Iran`, `Bypass China`), IDN domain-zone chips (`.ru`, `.рф`), synchronized Rule Sets with mirror selector (`GitHub`/`jsDelivr`) & exact-parity Route Check, Desktop Per-App Split Tunneling (`Apps`), URL subscriptions, Kill Switch, articulated 2D skeletal mascot (Desktop 50 parts/47 bones), system tray, verified auto-updates, and EN/RU localization. Flags: `-state-dir`, `-memory-only`, `-minimized`, `-wintun-dll`, `-tun-name`, `-tun-cidr`, `-tun-dns`, `-ipv6`, `-version`. See the [client guide](https://github.com/dracula-q/protoM-client/blob/main/docs/clients.md). |
| `protom-relay` | `-listen` sets the TCP listener address, `-to` selects the TCP exit server, `-udp-listen` and `-udp-to` enable optional blind UDP forwarding, `-max-conns` limits concurrent TCP connections, `-max-conns-per-ip` optionally caps TCP connections per source IP, `-idle-timeout` sets the silent TCP timeout, `-metrics-listen` enables Prometheus `/metrics`, and `-version` reports the version. |

## Troubleshooting

| Symptom | Cause or check |
|---|---|
| `unknown field "egress"` | Compare the systemd `ExecStart` path and the installed binary checksum with the server archive. |
| Server check passes but sites fail in TUN | Check DNS over UDP and TCP separately. The built-in check stops at the server. With the example above, check `/cdn-cgi/trace` on both `chatgpt.com` (direct) and `www.cloudflare.com` (WARP). |
| `no handshake reply` | Checks include the address and port, firewall, link settings and clock skew. Failed authentication produces no server reply. |
| `Empty reply` | An early SOCKS5 acknowledgement can turn a destination refusal into a closed stream. The client log distinguishes connection refused from host unreachable. |
| `pinned server unavailable` | The pinned exit is unavailable. A pin prevents fallback to another exit. |
| `CUT` | The path check found a transfer cutoff. A large download may fail even when short requests succeed. |
| `udp: not available directly` | Checks include udp_listen and external reachability of the UDP port. Datagrams can travel through TCP. |

A refused connection to a private address can be explained by `allow_private`. A port-range bind failure can indicate an occupied port or a file descriptor limit. A failure to write `replay.cache` warrants checking the service account’s permissions on its directory.

## License

protoM is licensed under [GPLv3](LICENSE). Elligator 2 key generation was ported from obfs4 (© 2021 Yawning Angel) and is based on a construction from Monocypher (Loup Vaillant). The inverse mapping uses edwards25519-extra (BSD-3-Clause, © 2021 Oasis Labs Inc. / Yawning Angel). Mieru contributed design ideas.
