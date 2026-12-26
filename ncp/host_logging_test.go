package ncp_test

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jfriend/zncp/converter"
	"github.com/jfriend/zncp/device"
	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/internal/fakencp"
	"github.com/jfriend/zncp/ncp"
)

// lockedBuffer is a concurrency-safe slog sink: the callback pump logs
// from its own goroutine while tests poll the contents.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func (l *lockedBuffer) Reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.b.Reset()
}

func newInfoLogger(buf *lockedBuffer) *slog.Logger {
	return slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
}

// formHostWithLogger mirrors formHost but starts the host with the given
// logger via HostOptions, so startup logging is captured (#10).
func formHostWithLogger(t *testing.T, logger *slog.Logger) (*ncp.Host, *fakencp.NCP) {
	t.Helper()
	fake := &fakencp.NCP{ProtocolVersion: 13}
	rw := fake.Pipe()
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	s, err := ncp.Open(ctx, rw, ncp.Options{DataDir: dir, Source: "zncp@test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.FormNetwork(ctx, ncp.FormOpts{Channel: 15}); err != nil {
		_ = s.Close()
		t.Fatal(err)
	}
	cat, err := device.Open(dir)
	if err != nil {
		_ = s.Close()
		t.Fatal(err)
	}
	h, err := ncp.StartHostWithOptions(ctx, s, cat, converter.DefaultRegistry(), ncp.HostOptions{Logger: logger})
	if err != nil {
		_ = s.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	return h, fake
}

func waitForLog(t *testing.T, buf *lockedBuffer, want string) string {
	t.Helper()
	waitForLogCount(t, buf, want, 1)
	out := buf.String()
	if !strings.Contains(out, want) {
		t.Fatalf("log %q missing %q", out, want)
	}
	return out
}

func waitForLogCount(t *testing.T, buf *lockedBuffer, substr string, n int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Count(buf.String(), substr) >= n {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %d occurrences of %q; log:\n%s", n, substr, buf.String())
}

func TestStartupSummaryLogging(t *testing.T) {
	buf := &lockedBuffer{}
	logger := newInfoLogger(buf)
	h, _ := formHostWithLogger(t, logger)
	if h.Logger() != logger {
		t.Fatal("StartHostWithOptions logger not installed on Host")
	}

	inf, err := h.S.Info(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !inf.HasNetwork {
		t.Fatal("expected formed network")
	}

	out := buf.String()
	for _, want := range []string{
		"level=INFO",
		`msg="zncp coordinator startup"`,
		"ezsp_protocol_version=13",
		"coordinator_eui64=00:12:4b:00:00:00:00:01",
		"channel=15",
		fmt.Sprintf("pan_id=0x%04x", inf.Parameters.PANID),
		"extended_pan_id=" + inf.Parameters.ExtendedPANID.Hex(),
		"radio_tx_power_dbm=8",
		"node_type=coordinator",
		"network_status=JOINED",
		"has_network=true",
		// ConfigureStack ran in Open: packet buffers allocated last
		// (0xFF), profile/security set, minimums already >= target in
		// the fake (32) left alone, the rest show the stored writes.
		"config_packet_buffer_count=255",
		"config_key_table_size=32",
		"config_stack_profile=2",
		"config_security_level=5",
		"config_max_end_device_children=32",
		"config_end_device_poll_timeout=8",
		"config_address_table_size=32",
		"config_aps_unicast_message_count=32",
		"config_indirect_transmission_timeout_ms=7680",
		"config_fragment_window_size=32",
		"config_tc_address_cache_size=2",
		"config_source_route_table_size=200",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("startup log missing %q:\n%s", want, out)
		}
	}
	// Mislabeled fields from before #12 must not reappear.
	for _, stale := range []string{"config_end_device_binding_timeout", "config_aps_unicast_table_size"} {
		if strings.Contains(out, stale) {
			t.Fatalf("startup log still contains mislabeled %q:\n%s", stale, out)
		}
	}
}

func TestHostLoggerDefaultFallback(t *testing.T) {
	h, _ := formHost(t)
	if h.Logger() != slog.Default() {
		t.Fatal("host without a logger must fall back to slog.Default()")
	}
	buf := &lockedBuffer{}
	custom := newInfoLogger(buf)
	h.SetLogger(custom)
	if h.Logger() != custom {
		t.Fatal("SetLogger logger not effective")
	}
	h.SetLogger(nil)
	if h.Logger() != slog.Default() {
		t.Fatal("SetLogger(nil) must restore the slog.Default() fallback")
	}
}

func TestPermitJoinStepLogging(t *testing.T) {
	buf := &lockedBuffer{}
	h, fake := formHostWithLogger(t, newInfoLogger(buf))
	ctx := context.Background()
	buf.Reset()

	// Transient-key failure: step logged at WARN with the error, the
	// window never opens, and no later step is attempted.
	fake.SetTransientKeyStatus(1)
	err := h.PermitJoin(ctx, 120)
	if err == nil || !strings.Contains(err.Error(), "transient link key") {
		t.Fatalf("err = %v, want transient link key failure", err)
	}
	out := buf.String()
	for _, want := range []string{
		"permitJoin",
		"duration_seconds=120",
		"step=importTransientKey",
		"permitJoin step failed",
		"level=WARN",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("transient failure log missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "step=permitJoining") {
		t.Fatalf("permitJoining must not run after transient failure:\n%s", out)
	}
	fake.SetTransientKeyStatus(0)
	buf.Reset()

	// permitJoining failure: reported with its numeric status.
	fake.SetPermitJoiningStatus(ezsp.EmberInvalidCall)
	err = h.PermitJoin(ctx, 30)
	if err == nil {
		t.Fatal("expected permitJoining failure")
	}
	out = buf.String()
	for _, want := range []string{
		"duration_seconds=30",
		"step=permitJoining",
		"permitJoin step failed",
		"status_code=0x70",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("permitJoining failure log missing %q:\n%s", want, out)
		}
	}
	fake.SetPermitJoiningStatus(0)
	buf.Reset()

	// Successful open: every step at INFO, in order.
	if err := h.PermitJoin(ctx, 120); err != nil {
		t.Fatal(err)
	}
	out = buf.String()
	steps := []string{"step=importTransientKey", "step=permitJoining", "step=mgmtPermitJoining"}
	prev := -1
	for _, step := range steps {
		i := strings.Index(out, step)
		if i < 0 {
			t.Fatalf("missing %q in log:\n%s", step, out)
		}
		if i <= prev {
			t.Fatalf("step %q out of order in log:\n%s", step, out)
		}
		prev = i
	}
	for _, want := range []string{"level=INFO", "duration_seconds=120", "outcome=ok"} {
		if !strings.Contains(out, want) {
			t.Fatalf("open-window log missing %q:\n%s", want, out)
		}
	}
	buf.Reset()

	// Successful close: permitJoining(0), clearTransientLinkKeys, broadcast.
	if err := h.PermitJoin(ctx, 0); err != nil {
		t.Fatal(err)
	}
	out = buf.String()
	for _, want := range []string{
		"duration_seconds=0",
		"step=permitJoining",
		"step=clearTransientLinkKeys",
		"step=mgmtPermitJoining",
		"outcome=ok",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("close-window log missing %q:\n%s", want, out)
		}
	}
}

func TestPairingWindowCallbackLogging(t *testing.T) {
	buf := &lockedBuffer{}
	h, fake := formHostWithLogger(t, newInfoLogger(buf))
	ctx := context.Background()
	buf.Reset()
	sensor := fakencp.DefaultSensor()

	joinChild := func() {
		t.Helper()
		if err := fake.InjectChildJoin(ezsp.ChildJoin{
			Index: 0, Joining: true, ChildID: sensor.NWK,
			EUI64: sensor.EUI64, Type: ezsp.NodeTypeEndDevice,
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Outside a pairing window an unknown callback ID is not logged
	// (bounded logging), but the childJoin sentinel right behind it is.
	if err := fake.InjectCallback(0x00c8, []byte{0x01, 0x02, 0x03}); err != nil {
		t.Fatal(err)
	}
	joinChild()
	waitForLogCount(t, buf, "frame_id=0x0023", 1)
	out := buf.String()
	if !strings.Contains(out, "frame_name=childJoinHandler") {
		t.Fatalf("childJoin callback not logged:\n%s", out)
	}
	if strings.Contains(out, "pairing_active=true") {
		t.Fatalf("pairing must not be active before PermitJoin:\n%s", out)
	}
	if n := strings.Count(out, "frame_id=0x00c8"); n != 0 {
		t.Fatalf("unknown callback logged outside pairing window (%d times):\n%s", n, out)
	}

	// A ZDO Device_annce incomingMessageHandler is join-related and is
	// logged even outside a window, with its APS cluster (0x0013).
	injectDeviceAnnce(t, fake, sensor)
	out = waitForLog(t, buf, "aps_cluster_id=0x0013")
	if !strings.Contains(out, "frame_id=0x0045") || !strings.Contains(out, "frame_name=incomingMessageHandler") {
		t.Fatalf("device announce callback not logged:\n%s", out)
	}

	// Open the window: now every callback frame ID is logged.
	if err := h.PermitJoin(ctx, 120); err != nil {
		t.Fatal(err)
	}
	joinChild()
	if err := fake.InjectTrustCenterJoin(ezsp.TrustCenterJoin{
		NodeID:         sensor.NWK,
		EUI64:          sensor.EUI64,
		Status:         ezsp.DeviceUpdateUnsecuredJoin,
		PolicyDecision: ezsp.JoinDecisionUsePreconfiguredKey,
		ParentID:       0x0000,
	}); err != nil {
		t.Fatal(err)
	}
	injectDeviceAnnce(t, fake, sensor)
	if err := fake.InjectCallback(0x00c8, []byte{0x01, 0x02, 0x03}); err != nil {
		t.Fatal(err)
	}
	if err := fake.InjectCallback(ezsp.IDMessageSentHandler, []byte{0x00, 0x01, 0x02}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"frame_id=0x0023",
		"frame_name=childJoinHandler",
		"frame_id=0x0024",
		"frame_name=trustCenterJoinHandler",
		"frame_id=0x0045",
		"frame_name=incomingMessageHandler",
		"frame_id=0x00c8",
		"frame_name=messageSentHandler",
		"pairing_active=true",
	} {
		waitForLog(t, buf, want)
	}

	// Closing the window stops the generic logging again; the unknown
	// frame behind the childJoin sentinel stays at one occurrence.
	if err := h.PermitJoin(ctx, 0); err != nil {
		t.Fatal(err)
	}
	children := strings.Count(buf.String(), "frame_id=0x0023")
	if err := fake.InjectCallback(0x00c8, []byte{0x01, 0x02, 0x03}); err != nil {
		t.Fatal(err)
	}
	joinChild()
	waitForLogCount(t, buf, "frame_id=0x0023", children+1)
	if n := strings.Count(buf.String(), "frame_id=0x00c8"); n != 1 {
		t.Fatalf("unknown callback logged after window closed (%d times, want 1):\n%s", n, buf.String())
	}
}
