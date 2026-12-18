# protoM

[Русский](README.md) · **English**

protoM 1.0 tunnels TCP and UDP traffic through a local SOCKS5 proxy. An application connects to the client, and an exit server connects to the destination. An optional relay (`protom-relay`) forwards encrypted traffic between the client and the exit server.

[Protocol design](#protocol-design) · [Server and client](#server-and-client) · [Server setup](#server-setup) · [Client setup](#client-setup) · [Users and connection links](#users-and-connection-links) · [Multiple servers](#multiple-servers) · [Port ranges and entry relays](#port-ranges-and-entry-relays) · [Configuration](#configuration) · [Commands](#commands) · [Troubleshooting](#troubleshooting) · [License](#license)

## Protocol design

The server secret and the current epoch determine its dialect, including frame layout, sizes and transmission intervals. Servers with different secrets derive independent dialects. The client obtains each server’s settings from its connection link. The handshake uses X25519, key derivation uses HKDF, and traffic is encrypted with XChaCha20-Poly1305.

Multiple streams can share a TCP connection. During rotation, new streams move to another connection while existing streams can finish on the old one. SOCKS5 datagrams travel over UDP when a path is available, or through the TCP tunnel. The opening shield is disabled by default.

Transfer tests ran on loopback. Carrier-network results and an independent cryptographic audit are still pending. The detailed reports are in Russian. [Specification](docs/protocol.md) · [Comparison with Mieru](docs/benchmark-mieru.md)

## Server and client

The server and relay run on Linux (amd64 and arm64). The client also runs on Windows (amd64 and arm64) and Android (arm64, Termux). Server installation on a VPS requires only `protom-vps.tar.gz` and Python 3.8 or later. The bundle contains the installer, both server builds and their checksums.

```sh
tar -xzf protom-vps.tar.gz
python3 protom-vps/install.py
```

The installer prompts for ports, the public address and user names. An empty password generates a random key. The program and its configuration reside in the installing user’s `~/protoM` directory. Each file in `~/protoM/clients/` contains a connection link with access keys and belongs to one user.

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

The bundle above supports a fresh installation. For a private release, GitHub CLI uses an account with read access to the repository. The example tag denotes version 1.0 and must match the published release tag.

```sh
gh auth login --hostname github.com --web
gh release download v1.0 --repo dracula-q/protoM --pattern protom-vps.tar.gz
tar -xzf protom-vps.tar.gz
python3 protom-vps/install.py
```

When a password is provided, the installer derives a 32-byte key with scrypt and a per-user salt. The client uses the key in its personal configuration. From a source checkout, `python3 scripts/install.py` accepts a public release tag or a server archive with an adjacent `SHA256SUMS` file. Verified archives are cached under `~/protoM/downloads/`.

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

A source build from the repository root requires Go 1.26 or later. The example produces a standalone Linux amd64 server. An ARM64 VPS uses `GOARCH=arm64`.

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

Relative paths in the server configuration resolve from the directory containing `server.json`. [Server example](configs/server.example.json) · [Client example](configs/client.example.json)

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
| `sub_title` | server name | Display title sent in `Profile-Title`. |
| `sub_interval_hours` | `24` | Suggested subscription refresh interval in hours (`Profile-Update-Interval`). |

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
| `protom-desktop` | Desktop client for Linux and Windows with encrypted profile storage (`import`, `validate`, `profiles`, `start`, `status`, `stop`, `probe`, `diagnose`, `sub`, `settings`, `update`, `helper`, `version`), URL subscriptions, split tunneling, Kill Switch, auto-updates, local IPC, and `local`, `system-proxy`, and `tun` modes. See [docs/clients.md](docs/clients.md). |
| `protom-gui` | Native desktop GUI for Linux and Windows (Gio) with system tray, minimize-to-tray, autostart, auto-connect, URL subscriptions, split tunneling, Kill Switch, live TX/RX sparkline, filtered log viewer & redacted diagnostic bundle export, auto-updates, and EN/RU localization. Flags: `-state-dir`, `-memory-only`, `-minimized`, `-wintun-dll`, `-tun-name`, `-tun-cidr`, `-tun-dns`, `-ipv6`, `-version`. See [docs/clients.md](docs/clients.md). |
| `protom-relay` | `-listen` sets the TCP listener address, `-to` selects the TCP exit server, `-udp-listen` and `-udp-to` enable optional blind UDP forwarding, `-max-conns` limits concurrent TCP connections, `-max-conns-per-ip` optionally caps TCP connections per source IP, `-idle-timeout` sets the silent TCP timeout, `-metrics-listen` enables Prometheus `/metrics`, and `-version` reports the version. |

## Troubleshooting

| Symptom | Cause or check |
|---|---|
| `no handshake reply` | Checks include the address and port, firewall, link settings and clock skew. Failed authentication produces no server reply. |
| `Empty reply` | An early SOCKS5 acknowledgement can turn a destination refusal into a closed stream. The client log distinguishes connection refused from host unreachable. |
| `pinned server unavailable` | The pinned exit is unavailable. A pin prevents fallback to another exit. |
| `CUT` | The path check found a transfer cutoff. A large download may fail even when short requests succeed. |
| `udp: not available directly` | Checks include udp_listen and external reachability of the UDP port. Datagrams can travel through TCP. |

A refused connection to a private address can be explained by `allow_private`. A port-range bind failure can indicate an occupied port or a file descriptor limit. A failure to write `replay.cache` warrants checking the service account’s permissions on its directory.

## License

protoM is licensed under [GPLv3](LICENSE). Elligator 2 key generation was ported from obfs4 (© 2021 Yawning Angel) and is based on a construction from Monocypher (Loup Vaillant). The inverse mapping uses edwards25519-extra (BSD-3-Clause, © 2021 Oasis Labs Inc. / Yawning Angel). Mieru contributed design ideas.
