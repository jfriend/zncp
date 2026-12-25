package ncp_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jfriend/zncp/backup"
	"github.com/jfriend/zncp/converter"
	"github.com/jfriend/zncp/device"
	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/internal/fakencp"
	"github.com/jfriend/zncp/ncp"
)

// Regression tests for #6: the local HA endpoint must be registered with
// addEndpoint before the stack reaches NETWORK_UP. Once joined, a real NCP
// rejects addEndpoint with EzspStatus 0x38 (SL_ZIGBEE_EZSP_ERROR_INVALID_CALL),
// and internal/fakencp now models that, so these flows fail if registration
// slips back behind networkInit/formNetwork.

func endpointTestCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func mustOpenSession(t *testing.T, ctx context.Context, fake *fakencp.NCP, dir string) *ncp.Session {
	t.Helper()
	s, err := ncp.Open(ctx, fake.Pipe(), testOpt(dir))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func mustStartHost(t *testing.T, ctx context.Context, s *ncp.Session, dir string) *ncp.Host {
	t.Helper()
	cat, err := device.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	h, err := ncp.StartHost(ctx, s, cat, converter.DefaultRegistry())
	if err != nil {
		t.Fatalf("StartHost: %v", err)
	}
	t.Cleanup(func() { _ = h.Close() })
	return h
}

func firstCall(calls []uint16, id uint16) int {
	for i, c := range calls {
		if c == id {
			return i
		}
	}
	return -1
}

func lastCall(calls []uint16, id uint16) int {
	for i := len(calls) - 1; i >= 0; i-- {
		if calls[i] == id {
			return i
		}
	}
	return -1
}

func countCall(calls []uint16, id uint16) int {
	n := 0
	for _, c := range calls {
		if c == id {
			n++
		}
	}
	return n
}

// Dial -> ResumeNetwork (stored PAN) -> StartHost, mirroring cmd/zncp
// openSession+openHost and the Circus plugin startup sequence.
func TestResumeThenStartHostRegistersEndpointBeforeNetworkInit(t *testing.T) {
	ctx := endpointTestCtx(t)
	fake := &fakencp.NCP{ProtocolVersion: 13}
	dir := t.TempDir()
	epid, _ := ezsp.ParseEUI64("00124b00aabbccdd")

	// First session forms a PAN so the fake holds a stored network.
	s1 := mustOpenSession(t, ctx, fake, dir)
	if err := s1.FormNetwork(ctx, ncp.FormOpts{
		Channel:       15,
		PANID:         0x1234,
		ExtendedPANID: epid,
		NetworkKey:    fakencp.SyntheticTestKey,
		HashedTCLK:    fakencp.SyntheticTCLK,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s1.Close(); err != nil {
		t.Fatal(err)
	}

	// Fresh ASH session: opening it sends ASH RST, which reboots the fake
	// and clears its endpoint table (as a real NCP would).
	s2 := mustOpenSession(t, ctx, fake, dir)
	if fake.HasEndpoint() {
		t.Fatal("fake endpoint should be cleared by the new ASH session reset")
	}
	callsBefore := fake.Calls()

	st, err := s2.ResumeNetwork(ctx)
	if err != nil {
		t.Fatalf("ResumeNetwork: %v", err)
	}
	if st != ezsp.NetworkStatusJoined {
		t.Fatalf("network state after resume = 0x%02x, want JOINED", st)
	}
	if !fake.HasEndpoint() {
		t.Fatal("endpoint not registered by ResumeNetwork")
	}

	h := mustStartHost(t, ctx, s2, dir)
	_ = h

	calls := fake.Calls()
	if len(calls) < len(callsBefore) {
		t.Fatal("call log shrank")
	}
	sessionCalls := calls[len(callsBefore):]
	addAt := firstCall(sessionCalls, ezsp.IDAddEndpoint)
	initAt := firstCall(sessionCalls, ezsp.IDNetworkInit)
	if addAt < 0 {
		t.Fatal("addEndpoint not sent in resume session")
	}
	if initAt < 0 {
		t.Fatal("networkInit not sent in resume session")
	}
	if addAt > initAt {
		t.Fatalf("addEndpoint (call %d) sent after networkInit (call %d)", addAt, initAt)
	}
	if n := countCall(sessionCalls, ezsp.IDAddEndpoint); n != 1 {
		t.Fatalf("addEndpoint sent %d times, want exactly 1 (deduped in StartHost)", n)
	}
}

// Dial -> FormNetwork (blank coordinator) -> StartHost.
func TestFormThenStartHostRegistersEndpointBeforeFormNetwork(t *testing.T) {
	ctx := endpointTestCtx(t)
	fake := &fakencp.NCP{ProtocolVersion: 13}
	dir := t.TempDir()
	epid, _ := ezsp.ParseEUI64("00124b00aabbccdd")

	s := mustOpenSession(t, ctx, fake, dir)
	if err := s.FormNetwork(ctx, ncp.FormOpts{
		Channel:       15,
		PANID:         0x1234,
		ExtendedPANID: epid,
		NetworkKey:    fakencp.SyntheticTestKey,
		HashedTCLK:    fakencp.SyntheticTCLK,
	}); err != nil {
		t.Fatalf("FormNetwork: %v", err)
	}
	if !fake.HasEndpoint() {
		t.Fatal("endpoint not registered by FormNetwork")
	}

	_ = mustStartHost(t, ctx, s, dir)

	calls := fake.Calls()
	addAt := firstCall(calls, ezsp.IDAddEndpoint)
	formAt := firstCall(calls, ezsp.IDFormNetwork)
	if addAt < 0 || formAt < 0 {
		t.Fatalf("missing calls: addEndpoint at %d, formNetwork at %d", addAt, formAt)
	}
	if addAt > formAt {
		t.Fatalf("addEndpoint (call %d) sent after formNetwork (call %d)", addAt, formAt)
	}
	if n := countCall(calls, ezsp.IDAddEndpoint); n != 1 {
		t.Fatalf("addEndpoint sent %d times, want exactly 1 (deduped in StartHost)", n)
	}
}

// Dial -> ResumeNetwork -> Restore -> StartHost, mirroring the Circus plugin
// adopt path and `zncp setup --adopt`. Restore factory-resets first, so the
// endpoint must be re-registered (or its survival tolerated) before forming.
func TestRestoreThenStartHostRegistersEndpointBeforeFormNetwork(t *testing.T) {
	ctx := endpointTestCtx(t)
	fake := &fakencp.NCP{ProtocolVersion: 13}
	dir := t.TempDir()
	epid, _ := ezsp.ParseEUI64("00124b00aabbccdd")

	s := mustOpenSession(t, ctx, fake, dir)
	if _, err := s.ResumeNetwork(ctx); err != nil {
		t.Fatalf("ResumeNetwork on blank NCP: %v", err)
	}

	snap := backup.Snapshot{
		CoordinatorIEEE: fakencp.DefaultEUI64,
		PANID:           0x2345,
		ExtendedPANID:   epid,
		Channel:         20,
		ChannelMask:     []uint8{20},
		NetworkKey:      fakencp.SyntheticTestKey,
		HashedTCLK:      fakencp.SyntheticTCLK,
		HasHashedTCLK:   true,
	}
	if err := s.Restore(ctx, snap); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if !fake.HasEndpoint() {
		t.Fatal("endpoint not registered by Restore")
	}
	callsAfterRestore := fake.Calls()
	addsAfterRestore := countCall(callsAfterRestore, ezsp.IDAddEndpoint)
	if addsAfterRestore == 0 {
		t.Fatal("addEndpoint not sent by Restore flow")
	}
	if lastCall(callsAfterRestore, ezsp.IDAddEndpoint) > lastCall(callsAfterRestore, ezsp.IDFormNetwork) {
		t.Fatal("last addEndpoint sent after formNetwork in Restore")
	}

	_ = mustStartHost(t, ctx, s, dir)

	if n := countCall(fake.Calls(), ezsp.IDAddEndpoint); n != addsAfterRestore {
		t.Fatalf("StartHost sent another addEndpoint: %d before, %d after", addsAfterRestore, n)
	}
	inf, err := s.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !inf.HasNetwork || inf.Parameters.PANID != 0x2345 || inf.Parameters.RadioChannel != 20 {
		t.Fatalf("restored network: %+v", inf)
	}
}

// StartHost must not blanket-ignore 0x38: if the network was brought up
// bypassing the Session methods (so this session never registered the
// endpoint), configureStack's addEndpoint gets 0x38 and StartHost fails.
func TestStartHostFailsInvalidCallWhenNetworkUpWithoutRegistration(t *testing.T) {
	ctx := endpointTestCtx(t)
	fake := &fakencp.NCP{ProtocolVersion: 13}
	dir := t.TempDir()
	epid, _ := ezsp.ParseEUI64("00124b00aabbccdd")

	s := mustOpenSession(t, ctx, fake, dir)
	ez := s.EZSP()
	if err := ez.SetInitialSecurityState(ctx, ezsp.InitialSecurityState{
		Bitmask:            ezsp.SecFormZ3,
		PreconfiguredKey:   fakencp.SyntheticTCLK,
		NetworkKey:         fakencp.SyntheticTestKey,
		NetworkKeySequence: 0,
	}); err != nil {
		t.Fatal(err)
	}
	if err := ez.FormNetwork(ctx, ezsp.NetworkParameters{
		ExtendedPANID: epid,
		PANID:         0x1234,
		RadioTxPower:  ezsp.DefaultRadioTxPower,
		RadioChannel:  15,
		JoinMethod:    ezsp.JoinMACAssociation,
		Channels:      ezsp.ChannelMaskAll,
	}); err != nil {
		t.Fatal(err)
	}
	if fake.HasEndpoint() {
		t.Fatal("endpoint unexpectedly registered")
	}

	cat, err := device.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = ncp.StartHost(ctx, s, cat, converter.DefaultRegistry())
	if err == nil {
		t.Fatal("StartHost succeeded despite addEndpoint after NETWORK_UP; want 0x38 error")
	}
	if !errors.Is(err, ezsp.ErrStatus) {
		t.Fatalf("StartHost error %v does not wrap ErrStatus", err)
	}
	if code, ok := ezsp.StatusCode(err); !ok || code != ezsp.EzspErrorInvalidCall {
		t.Fatalf("StartHost error status = 0x%02x ok=%v, want 0x38", code, ok)
	}
	if fake.HasEndpoint() {
		t.Fatal("endpoint registered despite 0x38")
	}
}
