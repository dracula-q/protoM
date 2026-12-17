//go:build linux && !android

package platform

import (
	"errors"
	"strings"
	"testing"
)

func TestLinuxProxyDriver_GNOMEAndKDE_Mocked(t *testing.T) {
	// 1. Unsupported desktop (neither gsettings nor KDE tools).
	unsupported := &linuxProxyDriver{
		lookPath: func(string) (string, error) { return "", errors.New("not found") },
		getenv:   func(string) string { return "i3" },
		homeDir:  func() (string, error) { return "/tmp", nil },
		run:      func(string, ...string) ([]byte, error) { return nil, errors.New("unexpected") },
	}
	if err := unsupported.Supported(); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("unsupported.Supported() = %v, want ErrUnsupported", err)
	}

	// 2. GNOME + KDE session: write updates both GNOME gsettings and KDE kioslaverc + dbus-send.
	gstore := map[string]string{
		"org.gnome.system.proxy mode":           "'none'",
		"org.gnome.system.proxy autoconfig-url": "''",
		"org.gnome.system.proxy ignore-hosts":   "['localhost', '127.0.0.0/8', '::1']",
		"org.gnome.system.proxy.http host":      "''",
		"org.gnome.system.proxy.http port":      "0",
		"org.gnome.system.proxy.https host":     "''",
		"org.gnome.system.proxy.https port":     "0",
		"org.gnome.system.proxy.ftp host":       "''",
		"org.gnome.system.proxy.ftp port":       "0",
		"org.gnome.system.proxy.socks host":     "''",
		"org.gnome.system.proxy.socks port":     "0",
	}
	kstore := map[string]string{
		"ProxyType":           "0",
		"httpProxy":           "",
		"httpsProxy":          "",
		"ftpProxy":            "",
		"socksProxy":          "",
		"NoProxyFor":          "localhost,127.0.0.0/8,::1",
		"Proxy Config Script": "",
	}
	dbusNotified := 0

	drv := &linuxProxyDriver{
		lookPath: func(name string) (string, error) {
			switch name {
			case "gsettings", "kreadconfig6", "kwriteconfig6", "dbus-send":
				return "/usr/bin/" + name, nil
			default:
				return "", errors.New("not found")
			}
		},
		getenv: func(k string) string {
			if k == "XDG_CURRENT_DESKTOP" {
				return "KDE"
			}
			if k == "XDG_CONFIG_HOME" {
				return "/tmp/kde-test-cfg"
			}
			return ""
		},
		homeDir: func() (string, error) { return "/tmp/home", nil },
		run: func(name string, args ...string) ([]byte, error) {
			switch {
			case strings.HasSuffix(name, "gsettings"):
				switch args[0] {
				case "list-schemas":
					return []byte("org.gnome.system.proxy\n"), nil
				case "get":
					return []byte(gstore[args[1]+" "+args[2]] + "\n"), nil
				case "set":
					val := args[3]
					if args[2] == "host" || args[2] == "mode" || args[2] == "autoconfig-url" {
						val = "'" + val + "'"
					}
					gstore[args[1]+" "+args[2]] = val
					return nil, nil
				}
			case strings.HasSuffix(name, "kreadconfig6"):
				return []byte(kstore[args[5]] + "\n"), nil
			case strings.HasSuffix(name, "kwriteconfig6"):
				kstore[args[5]] = args[6]
				return nil, nil
			case strings.HasSuffix(name, "dbus-send"):
				dbusNotified++
				return nil, nil
			}
			return nil, errors.New("unexpected command")
		},
	}

	if err := drv.Supported(); err != nil {
		t.Fatalf("drv.Supported(): %v", err)
	}
	want, err := ManualProxyState("127.0.0.1:8080", "127.0.0.1:1080", []string{"localhost", "127.0.0.0/8", "::1"})
	if err != nil {
		t.Fatalf("ManualProxyState: %v", err)
	}
	if err := drv.WriteState(want); err != nil {
		t.Fatalf("WriteState: %v", err)
	}
	if dbusNotified != 1 {
		t.Fatalf("dbus-send notifications = %d, want 1", dbusNotified)
	}
	if gstore["org.gnome.system.proxy mode"] != "'manual'" {
		t.Fatalf("GNOME mode not updated under KDE: %q", gstore["org.gnome.system.proxy mode"])
	}
	got, err := drv.ReadState()
	if err != nil {
		t.Fatalf("ReadState: %v", err)
	}
	if !got.Equal(want) {
		t.Fatalf("ReadState() = %+v, want %+v", got, want)
	}

	// Test PAC restore on GNOME-only session.
	gnomeOnly := &linuxProxyDriver{
		lookPath: func(name string) (string, error) {
			if name == "gsettings" {
				return "/usr/bin/gsettings", nil
			}
			return "", errors.New("not found")
		},
		getenv:  func(string) string { return "GNOME" },
		homeDir: func() (string, error) { return "/tmp/home", nil },
		run:     drv.run,
	}
	pac := ProxyState{
		Enabled: true,
		Mode:    ProxyModePAC,
		PACURL:  "http://pac.local/wpad.dat",
	}
	if err := gnomeOnly.WriteState(pac); err != nil {
		t.Fatalf("gnomeOnly.WriteState(pac): %v", err)
	}
	gotPAC, err := gnomeOnly.ReadState()
	if err != nil {
		t.Fatalf("gnomeOnly.ReadState(): %v", err)
	}
	if !gotPAC.Equal(pac) {
		t.Fatalf("gnomeOnly PAC readback = %+v, want %+v", gotPAC, pac)
	}
}
