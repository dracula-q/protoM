package main

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRelayCLIVersionAndArgs(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "protom-relay")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	out, err := exec.Command(bin, "-version").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "protoM ") {
		t.Fatalf("-version = %q, %v", out, err)
	}
	if _, err := exec.Command(bin, "unexpected-arg").CombinedOutput(); err == nil {
		t.Fatal("relay accepted unexpected positional argument")
	}

	exitLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer exitLn.Close()

	// Let the relay bind ephemeral ports itself and read the bound metrics
	// address from its log. Reserving and closing a port in the test races
	// with other packages and can point the probe at an unrelated listener.
	cmd := exec.Command(bin, "-listen", "127.0.0.1:0", "-to", exitLn.Addr().String(), "-metrics-listen", "127.0.0.1:0")
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		_ = cmd.Wait()
	}()
	metricsCh := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			const marker = "relay metrics listening on http://"
			line := sc.Text()
			i := strings.Index(line, marker)
			if i < 0 {
				continue
			}
			rest := line[i+len(marker):]
			j := strings.Index(rest, "/metrics")
			if j < 0 {
				continue
			}
			select {
			case metricsCh <- "http://" + rest[:j] + "/metrics":
			default:
			}
		}
	}()
	var metricsURL string
	select {
	case metricsURL = <-metricsCh:
	case <-time.After(5 * time.Second):
		t.Fatal("relay did not report its metrics address")
	}

	var body string
	client := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := client.Get(metricsURL)
		if err == nil {
			b, readErr := io.ReadAll(resp.Body)
			resp.Body.Close()
			if readErr == nil && resp.StatusCode == http.StatusOK {
				body = string(b)
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if body == "" {
		t.Fatal("relay metrics endpoint did not become ready")
	}
	for _, want := range []string{
		"protom_relay_build_info",
		"protom_relay_uptime_seconds",
		"protom_relay_active_conns",
		`protom_relay_conns_total{result="ok"}`,
		`protom_relay_bytes_total{direction="client_to_exit"}`,
		`protom_relay_udp_packets_total{direction="tx"}`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("relay /metrics missing %q\nbody:\n%s", want, body)
		}
	}
}
