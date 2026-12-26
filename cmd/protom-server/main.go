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
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	osuser "os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/dracula-q/protoM/internal/adminapi"
	"github.com/dracula-q/protoM/internal/config"
	"github.com/dracula-q/protoM/internal/metrics"
	"github.com/dracula-q/protoM/internal/netx"
	"github.com/dracula-q/protoM/internal/transport"
)

func main() {
	cfgPath := flag.String("config", "server.json", "configuration file")
	initMode := flag.Bool("init", false, "create dialect.secret, users.json and, if missing, a starter config next to -config, then exit")
	service := flag.Bool("service", false, "print a systemd unit that runs this binary with this config, then exit")
	linkHost := flag.String("link", "", "print each user's connection link for this public address (host, or host:port), then exit")
	linkName := flag.String("name", "", "with -link: the server name written into the links, used by client pins")
	add := flag.String("add-user", "", "add a named user to the users file, then exit")
	remove := flag.String("remove-user", "", "remove a named user from the users file, then exit")
	listUsers := flag.Bool("list-users", false, "list configured users without printing keys, then exit")
	testCfg := flag.Bool("test-config", false, "validate config, secret and users files, then exit")
	userName := flag.String("user", "", "with -link: print only this named user's link")
	metricsListenFlag := flag.String("metrics-listen", "", "optional address to expose Prometheus /metrics on (overrides metrics_listen in config)")
	adminListenFlag := flag.String("admin-listen", "", "optional address for the HTTP/HTTPS Admin API (overrides admin_listen in config)")
	version := flag.Bool("version", false, "print the version, then exit")
	flag.Parse()

	modes := 0
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "user", "add-user", "remove-user":
			if err := config.ValidateUserName(f.Value.String()); err != nil {
				log.Fatalf("-%s: %v", f.Name, err)
			}
		}
	})
	for _, active := range []bool{*version, *initMode, *service, *linkHost != "", *add != "", *remove != "", *listUsers, *testCfg} {
		if active {
			modes++
		}
	}
	if modes > 1 || flag.NArg() != 0 {
		log.Fatal("choose one server command; quote names containing spaces")
	}
	if (*userName != "" || *linkName != "") && *linkHost == "" {
		log.Fatal("-user and -name require -link ADDRESS")
	}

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
	if *metricsListenFlag != "" {
		if err := metrics.ValidateListenAddr(*metricsListenFlag); err != nil {
			log.Fatalf("-metrics-listen: %v", err)
		}
		cfg.MetricsListen = *metricsListenFlag
	}
	if *adminListenFlag != "" {
		if err := metrics.ValidateListenAddr(*adminListenFlag); err != nil {
			log.Fatalf("-admin-listen: %v", err)
		}
		cfg.AdminListen = *adminListenFlag
	}
	if err := cfg.ValidateListenConflicts(); err != nil {
		log.Fatalf("loading config: %v", err)
	}
	if *add != "" || *remove != "" {
		if err := editUsers(cfg.UsersFile, *add, *remove); err != nil {
			log.Fatal(err)
		}
		fmt.Println("updated users file; send SIGHUP to the running protom-server to apply")
		if *add != "" {
			fmt.Printf("get link with: protom-server -config %s -link PUBLIC_IP -user %q\n", *cfgPath, *add)
		}
		return
	}
	if *listUsers {
		if err := printUsers(os.Stdout, cfg.UsersFile); err != nil {
			log.Fatal(err)
		}
		return
	}
	secret, err := config.LoadSecret(cfg.SecretFile)
	if err != nil {
		log.Fatalf("loading dialect secret (%s): %v — run with -init to create one", cfg.SecretFile, err)
	}
	if *testCfg {
		users, err := config.LoadNamedUsers(cfg.UsersFile)
		if err != nil {
			log.Fatalf("loading users (%s): %v", cfg.UsersFile, err)
		}
		if len(users) == 0 {
			log.Fatalf("users file (%s) has no users; add one before starting the server", cfg.UsersFile)
		}
		if cfg.AdminListen != "" || cfg.SubListen != "" {
			tok, err := config.LoadAdminToken(cfg)
			if err != nil {
				log.Fatalf("admin token: %v", err)
			}
			if err := adminapi.ValidateStaticConfig(adminapi.Config{
				AdminListen:      cfg.AdminListen,
				Token:            tok,
				TLSCert:          cfg.AdminTLSCert,
				TLSKey:           cfg.AdminTLSKey,
				TLSClientCA:      cfg.AdminTLSClientCA,
				SubListen:        cfg.SubListen,
				SubPublicAddr:    cfg.SubPublicAddr,
				SubTitle:         cfg.SubTitle,
				SubIntervalHours: cfg.SubIntervalHours,
				ServerListen:     cfg.Listen,
				UsersFile:        cfg.UsersFile,
			}); err != nil {
				log.Fatalf("admin config: %v", err)
			}
		}
		extra := ""
		if cfg.OutboundSOCKS5 != "" {
			if ep, err := netx.ParseSOCKS5Endpoint(cfg.OutboundSOCKS5); err == nil {
				extra = " outbound_socks5=" + ep.Redacted()
			}
		}
		if cfg.Egress != nil {
			extra += fmt.Sprintf(" egress_rules=%d egress_proxies=%d", len(cfg.Egress.Rules), len(cfg.Egress.Proxies))
		}
		fmt.Printf("config ok: listen=%s udp=%s epoch=%q users=%d shield=%t%s\n",
			cfg.Listen, cfg.UDPListen, cfg.Epoch, len(users), !cfg.NoShield(), extra)
		return
	}
	if *linkHost != "" {
		if err := printLinks(os.Stdout, cfg, secret, *linkHost, *linkName, *userName); err != nil {
			log.Fatal(err)
		}
		return
	}
	reload := make(chan os.Signal, 1)
	signal.Notify(reload, syscall.SIGHUP)
	defer signal.Stop(reload)
	namedUsers, err := config.LoadNamedUsers(cfg.UsersFile)
	if err != nil {
		log.Fatalf("loading users (%s): %v", cfg.UsersFile, err)
	}

	srvCfg := transport.ServerConfig{
		Accounts:       adminapi.AccountsFromUsers(namedUsers),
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
		OutboundSOCKS5: cfg.OutboundSOCKS5,
		Egress:         cfg.Egress,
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

	var metricsSrv *http.Server
	if cfg.MetricsListen != "" {
		reg := metrics.NewRegistry()
		reg.Register(metrics.ServerCollector(transport.Version, func() metrics.ServerMetrics {
			snap := srv.MetricsSnapshot()
			um := make([]metrics.UserMetrics, len(snap.Users))
			for i, u := range snap.Users {
				um[i] = metrics.UserMetrics{
					User:           u.Label,
					ActiveSessions: u.ActiveSessions,
					BytesTX:        u.DownloadBytes,
					BytesRX:        u.UploadBytes,
					QuotaBytes:     u.QuotaBytes,
				}
			}
			return metrics.ServerMetrics{
				UptimeSeconds:      snap.UptimeSeconds,
				ActiveSessions:     int64(snap.ActiveSessions),
				ActiveStreams:      int64(snap.ActiveStreams),
				HandshakesOK:       snap.HandshakesOK,
				HandshakesFailed:   snap.HandshakesFailed,
				HandshakesRejected: snap.HandshakesRejected,
				BytesTX:            snap.BytesTX,
				BytesRX:            snap.BytesRX,
				UDPPacketsTX:       snap.UDPPacketsTX,
				UDPPacketsRX:       snap.UDPPacketsRX,
				Users:              um,
			}
		}))
		ms, mln, err := metrics.StartHTTPServer(cfg.MetricsListen, reg)
		if err != nil {
			srv.Close()
			log.Fatalf("metrics: %v", err)
		}
		metricsSrv = ms
		log.Printf("protoM %s metrics listening on http://%s/metrics", transport.Version, mln.Addr())
	}

	var adminSvc *adminapi.Service
	if cfg.AdminListen != "" || cfg.SubListen != "" {
		tok, err := config.LoadAdminToken(cfg)
		if err != nil {
			if metricsSrv != nil {
				_ = metricsSrv.Close()
			}
			srv.Close()
			log.Fatalf("admin token: %v", err)
		}
		svc, err := adminapi.New(adminapi.Config{
			AdminListen:      cfg.AdminListen,
			Token:            tok,
			TLSCert:          cfg.AdminTLSCert,
			TLSKey:           cfg.AdminTLSKey,
			TLSClientCA:      cfg.AdminTLSClientCA,
			SubListen:        cfg.SubListen,
			SubPublicAddr:    cfg.SubPublicAddr,
			SubTitle:         cfg.SubTitle,
			SubIntervalHours: cfg.SubIntervalHours,
			ServerListen:     cfg.Listen,
			Epoch:            cfg.Epoch,
			EpochDays:        cfg.EpochDays,
			NoShield:         cfg.NoShield(),
			DialectSecret:    secret,
			UsersFile:        cfg.UsersFile,
			Version:          transport.Version,
			Backend:          srv,
		})
		if err != nil {
			if metricsSrv != nil {
				_ = metricsSrv.Close()
			}
			srv.Close()
			log.Fatalf("admin api: %v", err)
		}
		if err := svc.Start(); err != nil {
			if metricsSrv != nil {
				_ = metricsSrv.Close()
			}
			srv.Close()
			log.Fatalf("admin api start: %v", err)
		}
		adminSvc = svc
		if addr := svc.AdminAddr(); addr != nil {
			scheme := "http"
			if cfg.AdminTLSCert != "" {
				scheme = "https"
			}
			log.Printf("protoM %s admin API listening on %s://%s", transport.Version, scheme, addr)
		}
		if addr := svc.SubAddr(); addr != nil {
			scheme := "https"
			if adminapi.IsLoopbackAddr(cfg.SubListen) {
				scheme = "http"
			}
			log.Printf("protoM %s subscription provider listening on %s://%s", transport.Version, scheme, addr)
		}
	}

	udpLo, udpHi := srv.UDPPorts()
	log.Printf("protoM %s server listening on %s, UDP ports %d-%d (%d users, epoch %q)",
		transport.Version, cfg.Listen, udpLo, udpHi, len(namedUsers), cfg.Epoch)

	sig := make(chan os.Signal, 2)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sig)
	statusSig := make(chan os.Signal, 1)
	signal.Notify(statusSig, syscall.SIGUSR1)
	defer signal.Stop(statusSig)
	flushTraffic := func() {
		var err error
		if adminSvc != nil {
			err = adminSvc.FlushTraffic()
		} else {
			err = adminapi.PersistTraffic(cfg.UsersFile, srv.MetricsSnapshot())
		}
		if err != nil {
			log.Printf("flushing user traffic: %v", err)
		}
	}
	shutdownDone := make(chan struct{})
	var shuttingDown atomic.Bool
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				flushTraffic()
			case <-sig:
				shuttingDown.Store(true)
				log.Print("shutting down gracefully (send signal again to force)")
				go func() {
					defer close(shutdownDone)
					if adminSvc != nil {
						ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
						_ = adminSvc.Shutdown(ctx)
						cancel()
					}
					if metricsSrv != nil {
						ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
						_ = metricsSrv.Shutdown(ctx)
						cancel()
					}
					// Drain active sessions BEFORE flushing final user traffic counters.
					srv.Shutdown(5 * time.Second)
					flushTraffic()
				}()
				select {
				case <-shutdownDone:
				case <-sig:
					log.Print("forcing shutdown")
					if adminSvc != nil {
						_ = adminSvc.Close()
					}
					if metricsSrv != nil {
						_ = metricsSrv.Close()
					}
					srv.Close()
					<-shutdownDone
				}
				return
			case <-statusSig:
				st := srv.Status()
				log.Printf("status: conns=%d pending=%d udp=%d users=%d accepts=%d",
					st.Conns, st.Pending, st.UDPSessions, st.Users, st.Accepts)
				continue
			case <-reload:
			}
			var accounts []transport.UserAccount
			var reloadErr error
			if adminSvc != nil {
				// ReloadFromDisk applies accounts to srv while holding adminSvc.mu
				// so concurrent Admin API mutations cannot be overwritten.
				accounts, reloadErr = adminSvc.ReloadFromDisk()
			} else {
				var loaded []config.NamedUser
				loaded, reloadErr = config.LoadNamedUsers(cfg.UsersFile)
				if reloadErr == nil {
					accounts = adminapi.AccountsFromUsers(loaded)
					srv.ReplaceAccounts(accounts)
				}
			}
			if reloadErr != nil {
				log.Printf("users reload failed, keeping previous list: %v", reloadErr)
				continue
			}
			log.Printf("reloaded %d users", len(accounts))
		}
	}()

	if err := srv.Serve(); err != nil {
		log.Fatalf("serve: %v", err)
	}
	if shuttingDown.Load() {
		<-shutdownDone
	}
}

func printUsers(out io.Writer, path string) error {
	users, err := config.LoadNamedUsers(path)
	if err != nil {
		return err
	}
	if len(users) == 0 {
		_, err = fmt.Fprintln(out, "(no users)")
		return err
	}
	for _, u := range users {
		name := u.Name
		if name == "" {
			name = "(unnamed)"
		}
		if _, err := fmt.Fprintf(out, "%s\t%s\n", name, hex.EncodeToString(u.Keys.ID[:])); err != nil {
			return err
		}
	}
	return nil
}

func printLinks(out io.Writer, cfg *config.Server, secret [32]byte, host, serverName, userName string) error {
	server, lo, hi, err := linkAddress(host, cfg.Listen)
	if err != nil {
		return fmt.Errorf("-link: %w", err)
	}
	users, err := config.LoadNamedUsers(cfg.UsersFile)
	if err != nil {
		return err
	}
	for _, u := range users {
		if userName != "" && u.Name != userName {
			continue
		}
		_, err := fmt.Fprintln(out, config.Link{Name: serverName, Server: server, PortLow: lo, PortHigh: hi,
			Epoch: cfg.Epoch, UserID: u.Keys.ID, PSK: u.Keys.PSK, DialectSecret: secret,
			EpochDays: cfg.EpochDays, NoShield: cfg.NoShield()})
		if err != nil || userName != "" {
			return err
		}
	}
	if userName != "" {
		return fmt.Errorf("no user named %q", userName)
	}
	return nil
}

// linkAddress combines the public address given to -link with the listening
// port or range. A bare host takes the ports from listen; host:port is used as
// given, for a server behind port forwarding.
func linkAddress(public, listen string) (server string, lo, hi int, err error) {
	return config.LinkAddress(public, listen)
}

// starterConfig is the server.json -init writes when there is none.
const starterConfig = `{
  "listen": "0.0.0.0:443",
  "udp_listen": "0.0.0.0:8443",
  "epoch": "%s",
  "epoch_days": 30,
  "opening_shield": false
}
`

// initFiles generates a fresh dialect secret, a users file with one user and,
// if there is none, a starter config, all in the config's folder.
func initFiles(cfgPath string) (err error) {
	dir := filepath.Dir(cfgPath)
	lock, err := lockUserDir(dir)
	if err != nil {
		return err
	}
	defer lock.Close()

	secretPath := filepath.Join(dir, "dialect.secret")
	usersPath := filepath.Join(dir, "users.json")
	for _, path := range []string{secretPath, usersPath} {
		if filepath.Clean(cfgPath) == path {
			return fmt.Errorf("config path conflicts with %s", path)
		}
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("%s already exists", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}

	var secret [32]byte
	rand.Read(secret[:])
	users := []config.UserEntry{newUser("default").Entry()}
	blob, err := json.MarshalIndent(users, "", "  ")
	if err != nil {
		return err
	}

	// Reserve each name exclusively. On failure, roll back only this run's
	// files, releasing the first reservation last so another -init can retry.
	var created []string
	defer func() {
		if err != nil {
			for i := len(created) - 1; i >= 0; i-- {
				if removeErr := os.Remove(created[i]); removeErr != nil {
					err = errors.Join(err, removeErr)
				}
			}
		}
	}()
	create := func(path string, data []byte) error {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		created = append(created, path)
		_, err = f.Write(data)
		return errors.Join(err, f.Close())
	}
	if err := create(secretPath, []byte(hex.EncodeToString(secret[:])+"\n")); err != nil {
		return err
	}
	if err := create(usersPath, append(blob, '\n')); err != nil {
		return err
	}
	epoch := time.Now().UTC().Format("2006-01")
	err = create(cfgPath, []byte(fmt.Sprintf(starterConfig, epoch)))
	switch {
	case errors.Is(err, os.ErrExist):
		info, statErr := os.Stat(cfgPath)
		if statErr != nil {
			return statErr
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular config file", cfgPath)
		}
	case err != nil:
		return err
	default:
		fmt.Printf("wrote %s: TCP 443, UDP 8443; edit it if you want other ports\n", cfgPath)
	}
	fmt.Printf("wrote %s and %s (one user)\n", secretPath, usersPath)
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
	dir := filepath.Dir(cfgAbs)
	for _, v := range []struct {
		label string
		val   string
	}{
		{"executable path", exe},
		{"config path", cfgAbs},
		{"config directory", dir},
		{"user name", user},
	} {
		if strings.ContainsAny(v.val, "\r\n\x00") {
			return "", fmt.Errorf("refusing to generate systemd unit: %s contains newline or NUL byte", v.label)
		}
	}
	return unitText(exe, cfgAbs, user), nil
}

// unitText builds the unit. It runs as the folder's owner, user; for a folder
// owned by root it runs as root, but stripped of every root power except binding
// ports below 1024. The service may write only its own folder. A folder under
// /home or /root keeps those read-only rather than hidden, or the service could
// not reach its own files.
func systemdEscapeSpecifiers(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	s = strings.ReplaceAll(s, "\x00", "")
	return strings.ReplaceAll(s, "%", "%%")
}

func systemdQuote(s string) string {
	s = systemdEscapeSpecifiers(s)
	if !strings.ContainsAny(s, " \t\"'\\") {
		return s
	}
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return `"` + r.Replace(s) + `"`
}

func systemdExecArg(s string) string {
	return systemdQuote(strings.ReplaceAll(s, "$", "$$"))
}

func unitText(exe, cfgAbs, user string) string {
	who := "# Runs as root, but with no root powers except binding ports below 1024.\n"
	if user != "" {
		who = "User=" + systemdEscapeSpecifiers(user) + "\nAmbientCapabilities=CAP_NET_BIND_SERVICE\n"
	}
	dir := filepath.Dir(cfgAbs)
	protectHome := "true"
	if dir == "/root" || strings.HasPrefix(dir, "/root/") || strings.HasPrefix(dir, "/home/") {
		protectHome = "read-only"
	}
	// WorkingDirectory= in systemd takes a single unquoted absolute path;
	// ExecStart= and ReadWritePaths= take space-separated lists and use quoting.
	wdDir := systemdEscapeSpecifiers(dir)
	qDir := systemdQuote(dir)
	qExe := systemdExecArg(exe)
	qCfg := systemdExecArg(cfgAbs)
	return fmt.Sprintf(`# protoM server. Save as /etc/systemd/system/protom-server.service, then:
#   systemctl daemon-reload && systemctl enable --now protom-server
[Unit]
Description=protoM server
After=network-online.target
Wants=network-online.target

[Service]
%sWorkingDirectory=%s
ExecStart=%s -config %s
ExecReload=/bin/kill -HUP $MAINPID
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
`, who, wdDir, qExe, qCfg, protectHome, qDir)
}
