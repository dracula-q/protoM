// protom-server runs a protoM TCP server.
//
// Usage:
//
//	protom-server -init                      # secrets and a starter server.json, here
//	protom-server -link 203.0.113.10         # print user links
//	protom-server                            # run
//	protom-server -service                   # print a systemd unit for this folder
//
// Files named in the config are found next to it, so a server is one folder.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	osuser "os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"protom/internal/config"
	"protom/internal/netx"
	"protom/internal/transport"
)

func main() {
	cfgPath := flag.String("config", "server.json", "configuration file")
	initMode := flag.Bool("init", false, "create dialect.secret, users.json and, if missing, a starter config next to -config, then exit")
	service := flag.Bool("service", false, "print a systemd unit that runs this binary with this config, then exit")
	linkHost := flag.String("link", "", "print each user's connection link for this public address (host, or host:port), then exit")
	linkName := flag.String("name", "", "with -link: the server name written into the links, used by client pins")
	version := flag.Bool("version", false, "print the version, then exit")
	flag.Parse()

	if *version {
		fmt.Println("protoM", transport.Version)
		return
	}

	if *initMode {
		if err := initFiles(*cfgPath); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *service {
		unit, err := serviceUnit(*cfgPath)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Print(unit)
		return
	}

	cfg, err := config.LoadServer(*cfgPath)
	if err != nil {
		log.Fatalf("loading config: %v", err)
	}
	secret, err := config.LoadSecret(cfg.SecretFile)
	if err != nil {
		log.Fatalf("loading dialect secret (%s): %v — run with -init to create one", cfg.SecretFile, err)
	}
	users, err := config.LoadUsers(cfg.UsersFile)
	if err != nil {
		log.Fatalf("loading users (%s): %v", cfg.UsersFile, err)
	}

	if *linkHost != "" {
		server, lo, hi, err := linkAddress(*linkHost, cfg.Listen)
		if err != nil {
			log.Fatalf("-link: %v", err)
		}
		for _, u := range users {
			fmt.Println(config.Link{Name: *linkName, Server: server, PortLow: lo, PortHigh: hi,
				Epoch: cfg.Epoch, UserID: u.ID, PSK: u.PSK, DialectSecret: secret,
				EpochDays: cfg.EpochDays, NoShield: cfg.NoShield()})
		}
		return
	}

	srvCfg := transport.ServerConfig{
		Users:          users,
		DialectSecret:  secret,
		Epoch:          cfg.Epoch,
		Listen:         cfg.Listen,
		MaxConns:       cfg.MaxConns,
		MaxPending:     cfg.MaxPending,
		ReplayFile:     cfg.ReplayFile,
		UDPListen:      cfg.UDPListen,
		EpochDays:      cfg.EpochDays,
		NoShield:       cfg.NoShield(),
		AllowPrivate:   cfg.AllowPrivate,
		RotBytes:       cfg.Rotation.Bytes,
		RotSec:         cfg.Rotation.Sec,
		RotStreams:     cfg.Rotation.Streams,
		GoAwayGraceSec: cfg.Rotation.GraceSec,
	}
	if cfg.DialTimeoutSec > 0 {
		srvCfg.DialTimeout = time.Duration(cfg.DialTimeoutSec) * time.Second
	}
	srvCfg.IdleJunkSec = cfg.IdleJunkSec

	srv, err := transport.NewServer(srvCfg)
	if err != nil {
		log.Fatalf("server: %v", err)
	}
	if err := srv.Listen(); err != nil {
		log.Fatalf("listen: %v", err)
	}
	udpLo, udpHi := srv.UDPPorts()
	log.Printf("protoM %s server listening on %s, UDP ports %d-%d (%d users, epoch %q)",
		transport.Version, cfg.Listen, udpLo, udpHi, len(users), cfg.Epoch)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sig
		log.Print("shutting down")
		srv.Close()
	}()

	if err := srv.Serve(); err != nil {
		log.Fatalf("serve: %v", err)
	}
}

// linkAddress combines the public address given to -link with the listening
// port or range. A bare host takes the ports from listen; host:port is used as
// given, for a server behind port forwarding.
func linkAddress(public, listen string) (server string, lo, hi int, err error) {
	_, lo, hi, err = netx.SplitPortRange(listen)
	if err != nil {
		return "", 0, 0, err
	}
	if host, port, err := net.SplitHostPort(public); err == nil {
		if hi > lo {
			return "", 0, 0, fmt.Errorf("listen is a port range: give only the host, not %s", public)
		}
		return net.JoinHostPort(host, port), 0, 0, nil
	}
	if lo == 0 {
		return "", 0, 0, errors.New("listen has no fixed port: give host:port")
	}
	server = net.JoinHostPort(strings.Trim(public, "[]"), strconv.Itoa(lo))
	if hi == lo {
		return server, 0, 0, nil
	}
	return server, lo, hi, nil
}

// starterConfig is the server.json -init writes when there is none.
const starterConfig = `{
  "listen": "0.0.0.0:443",
  "udp_listen": "0.0.0.0:8443",
  "epoch": "%s",
  "epoch_days": 30
}
`

// initFiles generates a fresh dialect secret, a users file with one user and,
// if there is none, a starter config, all in the config's folder.
func initFiles(cfgPath string) error {
	dir := filepath.Dir(cfgPath)
	secretPath := filepath.Join(dir, "dialect.secret")
	usersPath := filepath.Join(dir, "users.json")
	if _, err := os.Stat(secretPath); err == nil {
		return fmt.Errorf("%s already exists; not overwriting", secretPath)
	}
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return err
	}
	if err := os.WriteFile(secretPath, []byte(hex.EncodeToString(secret[:])+"\n"), 0o600); err != nil {
		return err
	}

	var uid [8]byte
	var psk [32]byte
	rand.Read(uid[:])
	rand.Read(psk[:])
	users := []config.UserEntry{
		{ID: hex.EncodeToString(uid[:]), PSK: hex.EncodeToString(psk[:])},
	}
	blob, _ := json.MarshalIndent(users, "", "  ")
	if err := os.WriteFile(usersPath, append(blob, '\n'), 0o600); err != nil {
		return err
	}
	fmt.Printf("wrote %s and %s (one user)\n", secretPath, usersPath)
	if _, err := os.Stat(cfgPath); errors.Is(err, os.ErrNotExist) {
		epoch := time.Now().UTC().Format("2006-01")
		if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf(starterConfig, epoch)), 0o600); err != nil {
			return err
		}
		fmt.Printf("wrote %s: TCP 443, UDP 8443; edit it if you want other ports\n", cfgPath)
	}
	fmt.Println("next: open the ports in the firewall, then get each user's link with: protom-server -link PUBLIC_IP")
	return nil
}

// serviceUnit returns a systemd unit that runs this binary with this config
// from the config's folder.
func serviceUnit(cfgPath string) (string, error) {
	cfgAbs, err := filepath.Abs(cfgPath)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(cfgAbs); err != nil {
		return "", fmt.Errorf("%s: %w (run -init first)", cfgAbs, err)
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return "", err
	}
	st, err := os.Stat(filepath.Dir(cfgAbs))
	if err != nil {
		return "", err
	}
	user := ""
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && sys.Uid != 0 {
		if u, err := osuser.LookupId(strconv.Itoa(int(sys.Uid))); err == nil {
			user = u.Username
		} else {
			// Typically a folder unpacked from an archive made elsewhere. Root
			// with stripped powers still works; say so rather than fail.
			fmt.Fprintf(os.Stderr, "note: the folder's owner (uid %d) is not a user here; the unit runs as root. To silence this: chown -R root: %s\n",
				sys.Uid, filepath.Dir(cfgAbs))
		}
	}
	return unitText(exe, cfgAbs, user), nil
}

// unitText builds the unit. It runs as the folder's owner, user; for a folder
// owned by root it runs as root, but stripped of every root power except binding
// ports below 1024. The service may write only its own folder. A folder under
// /home or /root keeps those read-only rather than hidden, or the service could
// not reach its own files.
func unitText(exe, cfgAbs, user string) string {
	who := "# Runs as root, but with no root powers except binding ports below 1024.\n"
	if user != "" {
		who = "User=" + user + "\nAmbientCapabilities=CAP_NET_BIND_SERVICE\n"
	}
	dir := filepath.Dir(cfgAbs)
	protectHome := "true"
	if dir == "/root" || strings.HasPrefix(dir, "/root/") || strings.HasPrefix(dir, "/home/") {
		protectHome = "read-only"
	}
	return fmt.Sprintf(`# protoM server. Save as /etc/systemd/system/protom-server.service, then:
#   systemctl daemon-reload && systemctl enable --now protom-server
[Unit]
Description=protoM server
After=network-online.target
Wants=network-online.target

[Service]
%sWorkingDirectory=%s
ExecStart=%s -config %s
Restart=on-failure
RestartSec=3
LimitNOFILE=65535
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=%s
ReadWritePaths=%s
PrivateTmp=true

[Install]
WantedBy=multi-user.target
`, who, dir, exe, cfgAbs, protectHome, dir)
}
