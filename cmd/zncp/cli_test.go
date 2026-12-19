package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jfriend/zncp/internal/fakencp"
)

func startFake(t *testing.T) (host string, port string) {
	t.Helper()
	n := &fakencp.NCP{ProtocolVersion: 13}
	ln, err := n.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	h, p, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return h, p
}

func runCLI(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	cmd := newRootCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetIn(strings.NewReader(stdin))
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func TestCLISetupFormInfoBackupRun(t *testing.T) {
	h, p := startFake(t)
	dir := t.TempDir()

	out, err := runCLI(t, "",
		"--data-dir", dir, "--host", h, "--port", p,
		"setup", "--form", "--channel", "15", "--yes",
	)
	if err != nil {
		t.Fatalf("setup: %v\n%s", err, out)
	}
	if !strings.Contains(out, "Wrote") {
		t.Fatalf("setup output:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(dir, "coordinator.json")); err != nil {
		t.Fatal(err)
	}
	backupPath := filepath.Join(dir, "ncp-backup.json")
	fi, err := os.Stat(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode %o", fi.Mode().Perm())
	}

	out, err = runCLI(t, "", "--data-dir", dir, "info")
	if err != nil {
		t.Fatalf("info: %v\n%s", err, out)
	}
	if !strings.Contains(out, "JOINED") || !strings.Contains(out, "Channel: 15") {
		t.Fatalf("info:\n%s", out)
	}

	out, err = runCLI(t, "", "--data-dir", dir, "backup")
	if err != nil {
		t.Fatalf("backup: %v\n%s", err, out)
	}
	if !strings.Contains(out, "ncp-backup.json") {
		t.Fatalf("backup:\n%s", out)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	cmd := newRootCmd()
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetIn(strings.NewReader("help\ninfo\nbackup\nquit\n"))
	cmd.SetArgs([]string{"--data-dir", dir, "run", "--no-ui"})
	if err := cmd.ExecuteContext(ctx); err != nil {
		t.Fatalf("run: %v\n%s", err, buf.String())
	}
	got := buf.String()
	if !strings.Contains(got, "connected") || !strings.Contains(got, "bye") {
		t.Fatalf("run:\n%s", got)
	}
}

func TestCLISetupAdopt(t *testing.T) {
	h, p := startFake(t)
	dir := t.TempDir()
	out, err := runCLI(t, "",
		"--data-dir", dir, "--host", h, "--port", p,
		"setup", "--form", "--channel", "20", "--yes",
	)
	if err != nil {
		t.Fatalf("form: %v\n%s", err, out)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "ncp-backup.json"))
	if err != nil {
		t.Fatal(err)
	}
	adoptPath := filepath.Join(t.TempDir(), "open-coordinator.json")
	if err := os.WriteFile(adoptPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	h2, p2 := startFake(t)
	dir2 := t.TempDir()
	out, err = runCLI(t, "",
		"--data-dir", dir2, "--host", h2, "--port", p2,
		"setup", "--adopt", adoptPath, "--yes",
	)
	if err != nil {
		t.Fatalf("adopt: %v\n%s", err, out)
	}
	out, err = runCLI(t, "", "--data-dir", dir2, "info")
	if err != nil {
		t.Fatalf("info after adopt: %v\n%s", err, out)
	}
	if !strings.Contains(out, "JOINED") || !strings.Contains(out, "Channel: 20") {
		t.Fatalf("adopted info:\n%s", out)
	}
}

func TestCLISetupTakeOver(t *testing.T) {
	h, p := startFake(t)
	dir := t.TempDir()
	out, err := runCLI(t, "",
		"--data-dir", dir, "--host", h, "--port", p,
		"setup", "--form", "--channel", "25", "--yes",
	)
	if err != nil {
		t.Fatalf("form: %v\n%s", err, out)
	}
	dir2 := t.TempDir()
	out, err = runCLI(t, "",
		"--data-dir", dir2, "--host", h, "--port", p,
		"setup", "--take-over", "--yes",
	)
	if err != nil {
		t.Fatalf("take-over: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(dir2, "ncp-backup.json")); err != nil {
		t.Fatal(err)
	}
}

func TestCLIVersionStillWorks(t *testing.T) {
	out, err := runCLI(t, "", "version")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "EZSP protocol") {
		t.Fatalf("%s", out)
	}
}

func TestCLIPermitJoinDevicesInterview(t *testing.T) {
	n := &fakencp.NCP{ProtocolVersion: 13}
	ln, err := n.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	h, p, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()

	out, err := runCLI(t, "",
		"--data-dir", dir, "--host", h, "--port", p,
		"setup", "--form", "--channel", "18", "--yes",
	)
	if err != nil {
		t.Fatalf("setup: %v\n%s", err, out)
	}

	out, err = runCLI(t, "", "--data-dir", dir, "permit-join", "--seconds", "60")
	if err != nil {
		t.Fatalf("permit-join: %v\n%s", err, out)
	}
	if !strings.Contains(out, "permit-join 60") {
		t.Fatalf("%s", out)
	}

	plug := fakencp.DefaultPlug()
	n.AddDevice(plug)

	out, err = runCLI(t, "", "--data-dir", dir, "devices")
	if err != nil {
		t.Fatalf("devices: %v\n%s", err, out)
	}
	if !strings.Contains(out, plug.EUI64.Hex()) && !strings.Contains(out, "child table") {
		// child table should list the plug even before interview
		t.Fatalf("devices:\n%s", out)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := newRootCmd()
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetIn(strings.NewReader(
		"permit-join 30\ninterview " + plug.EUI64.String() + "\ndevices\non " + plug.EUI64.String() + "\noff " + plug.EUI64.String() + "\nquit\n",
	))
	cmd.SetArgs([]string{"--data-dir", dir, "run", "--no-ui"})
	if err := cmd.ExecuteContext(ctx); err != nil {
		t.Fatalf("run: %v\n%s", err, buf.String())
	}
	got := buf.String()
	if !strings.Contains(got, "interviewed") || !strings.Contains(got, "PLUG-1") {
		t.Fatalf("run interview:\n%s", got)
	}
	if !strings.Contains(got, "bye") {
		t.Fatalf("run:\n%s", got)
	}
}
