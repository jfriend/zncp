package ncp_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/jfriend/zncp/backup"
	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/internal/fakencp"
	"github.com/jfriend/zncp/ncp"
)

// expectedSuccessfulConfigWrites is the set-entry sequence (plus the
// minimum entries whose fake default of 32 is below target) written by
// ConfigureStack on a fresh fake, in table order. Minimum entries at
// or above target in the fake (supported networks, multicast, address
// table, key table, max end-device children at the default 32) are
// skipped and appear in TestConfigureStackMinimumSkips.
func expectedSuccessfulConfigWrites() []fakencp.ConfigWriteRecord {
	cw := func(id byte, v uint16) fakencp.ConfigWriteRecord {
		return fakencp.ConfigWriteRecord{ID: id, Value: v}
	}
	return []fakencp.ConfigWriteRecord{
		cw(ezsp.ConfigSourceRouteTableSize, 200),
		cw(ezsp.ConfigEndDevicePollTimeout, 8),
		cw(ezsp.ConfigTCRejoinsUsingWellKnownKeyTimeoutS, 90),
		cw(ezsp.ConfigIndirectTransmissionTimeout, 7680),
		cw(ezsp.ConfigStackProfile, 2),
		cw(ezsp.ConfigTrustCenterAddressCacheSize, 2),
		cw(ezsp.ConfigSecurityLevel, 5),
		cw(ezsp.ConfigPANIDConflictReportThreshold, 2),
		cw(ezsp.ConfigApplicationZDOFlags, 0x03),
		cw(ezsp.ConfigMaxHops, 30),
		cw(ezsp.ConfigTransientKeyTimeoutS, 300),
		cw(ezsp.ConfigPacketBufferCount, 0xFF),
	}
}

func assertConfigWriteSequence(t *testing.T, got []fakencp.ConfigWriteRecord) {
	t.Helper()
	want := expectedSuccessfulConfigWrites()
	if len(got) != len(want) {
		t.Fatalf("successful config writes = %+v, want %d entries %+v", got, len(want), want)
	}
	for i := range want {
		if got[i].ID != want[i].ID || got[i].Value != want[i].Value || got[i].Rejected {
			t.Fatalf("config write[%d] = %+v, want id 0x%02x value %d", i, got[i], want[i].ID, want[i].Value)
		}
	}
	if last := got[len(got)-1]; last.ID != ezsp.ConfigPacketBufferCount || last.Value != 0xFF {
		t.Fatalf("last config write = %+v, want PACKET_BUFFER_COUNT=0xFF last", last)
	}
}

func assertAllConfigCallsBefore(t *testing.T, calls []uint16, stopIDs ...uint16) {
	t.Helper()
	lastConfig := lastCall(calls, ezsp.IDSetConfigurationValue)
	if lastConfig < 0 {
		t.Fatalf("no setConfigurationValue calls in %v", calls)
	}
	for _, stop := range stopIDs {
		at := firstCall(calls, stop)
		if at < 0 {
			t.Fatalf("call 0x%04x missing in %v", stop, calls)
		}
		if lastConfig > at {
			t.Fatalf("setConfigurationValue (call %d, 0x%04x) after stop call 0x%04x (call %d): %v",
				lastConfig, ezsp.IDSetConfigurationValue, stop, at, calls)
		}
	}
}

// Open must configure the stack immediately (after version, before any
// endpoint/network call), writing STACK_PROFILE=2 / SECURITY_LEVEL=5
// and PACKET_BUFFER_COUNT=0xFF last, plus the setValue 0x3A entry in
// its documented position.
func TestOpenConfiguresStackBeforeEndpointNetworkAndForm(t *testing.T) {
	ctx := endpointTestCtx(t)
	fake := &fakencp.NCP{ProtocolVersion: 13}
	buf := &lockedBuffer{}
	opt := testOpt(t.TempDir())
	opt.Logger = newInfoLogger(buf)
	s, err := ncp.Open(ctx, fake.Pipe(), opt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	assertConfigWriteSequence(t, fake.SuccessfulConfigWrites())
	if got := fake.ConfigValue(ezsp.ConfigStackProfile); got != 2 {
		t.Fatalf("stored stack profile = %d, want 2 (Zigbee Pro)", got)
	}
	if got := fake.ConfigValue(ezsp.ConfigSecurityLevel); got != 5 {
		t.Fatalf("stored security level = %d, want 5 (Zigbee 3.0)", got)
	}

	// setValue 0x3A = uint8 1, after exactly the first three config
	// writes (source-route, poll-timeout, TC-rejoins timeout).
	vw := fake.ValueWrites()
	if len(vw) != 1 || vw[0].ID != ezsp.ValueForceTxAfterFailedCcaAttempts ||
		len(vw[0].Value) != 1 || vw[0].Value[0] != 1 {
		t.Fatalf("value writes %+v, want one FORCE_TX_AFTER_FAILED_CCA_ATTEMPTS=1", vw)
	}
	calls := fake.Calls()
	setValueAt := firstCall(calls, ezsp.IDSetValue)
	if setValueAt < 0 {
		t.Fatalf("no setValue call in %v", calls)
	}
	configsBeforeSetValue := 0
	for i, id := range calls {
		if id == ezsp.IDSetConfigurationValue && i < setValueAt {
			configsBeforeSetValue++
		}
	}
	if configsBeforeSetValue != 3 {
		t.Fatalf("setValue at call %d after %d config writes, want 3: %v", setValueAt, configsBeforeSetValue, calls)
	}

	// Every configure outcome is logged, including skipped minimums.
	out := buf.String()
	for _, want := range []string{
		"config_id=0x0c",
		"config_name=config_stack_profile",
		"config_value=2",
		"outcome=set",
		"config_id=0x0d",
		"config_name=config_security_level",
		"config_value=5",
		"config_id=0x01",
		"config_value=255",
		"config_id=0x2d",
		"outcome=skipped",
		"value_id=0x3a",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("configure log missing %q:\n%s", want, out)
		}
	}

	// Resume (blank: networkInit runs) and Form must not emit any
	// further config writes after their network-up calls; the writes
	// from Open already precede addEndpoint/networkInit/formNetwork.
	if _, err := s.ResumeNetwork(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.FormNetwork(ctx, ncp.FormOpts{Channel: 15}); err != nil {
		t.Fatal(err)
	}
	assertAllConfigCallsBefore(t, fake.Calls(), ezsp.IDAddEndpoint, ezsp.IDNetworkInit, ezsp.IDFormNetwork)
	assertConfigWriteSequence(t, fake.SuccessfulConfigWrites())
}

// A fresh session against a stored PAN configures before addEndpoint
// and networkInit via ResumeNetwork (Open does the writes; Resume's
// ensure runs before its already-joined early return).
func TestResumeNewSessionConfiguresBeforeNetworkInit(t *testing.T) {
	ctx := endpointTestCtx(t)
	fake := &fakencp.NCP{ProtocolVersion: 13}
	dir := t.TempDir()
	epid, _ := ezsp.ParseEUI64("00124b00aabbccdd")

	s1 := mustOpenSession(t, ctx, fake, dir)
	if err := s1.FormNetwork(ctx, ncp.FormOpts{
		Channel: 15, PANID: 0x1234, ExtendedPANID: epid,
		NetworkKey: fakencp.SyntheticTestKey, HashedTCLK: fakencp.SyntheticTCLK,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s1.Close(); err != nil {
		t.Fatal(err)
	}

	callsBefore := fake.Calls()
	writesBefore := len(fake.SuccessfulConfigWrites())
	s2 := mustOpenSession(t, ctx, fake, dir)
	if st, err := s2.ResumeNetwork(ctx); err != nil {
		t.Fatalf("ResumeNetwork: %v", err)
	} else if st != ezsp.NetworkStatusJoined {
		t.Fatalf("state after resume = 0x%02x, want JOINED", st)
	}
	calls := fake.Calls()
	sessionCalls := calls[len(callsBefore):]
	assertAllConfigCallsBefore(t, sessionCalls, ezsp.IDAddEndpoint, ezsp.IDNetworkInit)
	newWrites := fake.SuccessfulConfigWrites()[writesBefore:]
	assertConfigWriteSequence(t, newWrites)

	// Second ResumeNetwork in the same session (already joined early
	// return) is a no-op for config: no new writes, no error.
	before := len(fake.SuccessfulConfigWrites())
	if _, err := s2.ResumeNetwork(ctx); err != nil {
		t.Fatal(err)
	}
	if got := len(fake.SuccessfulConfigWrites()); got != before {
		t.Fatalf("second ResumeNetwork wrote config (%d -> %d), want no-op", before, got)
	}
}

// Minimum entries: a current value at/above target skips the write
// (logged outcome=skipped, stored value untouched); below target it
// writes. Seeding simulates a firmware default above the target.
func TestConfigureStackMinimumSkipsWhenCurrentAtLeastTarget(t *testing.T) {
	ctx := endpointTestCtx(t)
	fake := &fakencp.NCP{ProtocolVersion: 13}
	buf := &lockedBuffer{}
	opt := testOpt(t.TempDir())
	opt.Logger = newInfoLogger(buf)
	s, err := ncp.Open(ctx, fake.Pipe(), opt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	buf.Reset()

	fake.SeedConfigValue(ezsp.ConfigSourceRouteTableSize, 250)
	// Open already wrote PACKET_BUFFER_COUNT=0xFF, which #14 now
	// skips when already at target; seed it below target so this
	// test can still assert it is written last when needed.
	fake.SeedConfigValue(ezsp.ConfigPacketBufferCount, 32)
	before := len(fake.SuccessfulConfigWrites())
	if err := s.ConfigureStack(ctx); err != nil {
		t.Fatal(err)
	}
	segment := fake.SuccessfulConfigWrites()[before:]
	for _, w := range segment {
		switch w.ID {
		case ezsp.ConfigSourceRouteTableSize, ezsp.ConfigSupportedNetworks,
			ezsp.ConfigMulticastTableSize, ezsp.ConfigAddressTableSize,
			ezsp.ConfigKeyTableSize, ezsp.ConfigMaxEndDeviceChildren,
			ezsp.ConfigTrustCenterAddressCacheSize:
			t.Fatalf("minimum config 0x%02x written despite current >= target: %+v", w.ID, segment)
		}
	}
	if got := fake.ConfigValue(ezsp.ConfigSourceRouteTableSize); got != 250 {
		t.Fatalf("source route size = %d, want seeded 250 untouched", got)
	}
	// Set entries still rewrite, packet buffer still last.
	if last := segment[len(segment)-1]; last.ID != ezsp.ConfigPacketBufferCount || last.Value != 0xFF {
		t.Fatalf("last write in explicit ConfigureStack = %+v, want packet buffer 0xFF", last)
	}
	foundProfile, foundSecurity := false, false
	for _, w := range segment {
		foundProfile = foundProfile || (w.ID == ezsp.ConfigStackProfile && w.Value == 2)
		foundSecurity = foundSecurity || (w.ID == ezsp.ConfigSecurityLevel && w.Value == 5)
	}
	if !foundProfile || !foundSecurity {
		t.Fatalf("explicit ConfigureStack segment %+v missing profile=2/security=5", segment)
	}
	out := buf.String()
	for _, want := range []string{"config_id=0x1a", "config_current=250", "outcome=skipped"} {
		if !strings.Contains(out, want) {
			t.Fatalf("minimum-skip log missing %q:\n%s", want, out)
		}
	}
}

// PACKET_BUFFER_COUNT (0x01, #14): when the current value already
// equals the target 0xFF (as on EZSP v13 boot readback), ConfigureStack
// must read it via getConfigurationValue and skip setConfigurationValue
// entirely (no write attempt, logged outcome=skipped) instead of
// provoking the firmware's spurious WARN (status 0x37). When current
// differs from 0xFF the write is still issued, and still last.
func TestConfigureStackSkipsPacketBufferCountWhenAlreadyTarget(t *testing.T) {
	ctx := endpointTestCtx(t)
	fake := &fakencp.NCP{ProtocolVersion: 13}
	buf := &lockedBuffer{}
	opt := testOpt(t.TempDir())
	opt.Logger = newInfoLogger(buf)
	s, err := ncp.Open(ctx, fake.Pipe(), opt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	// Already at target: no setConfigurationValue for 0x01 at all.
	buf.Reset()
	fake.SeedConfigValue(ezsp.ConfigPacketBufferCount, 0xFF)
	beforeSuccess := len(fake.SuccessfulConfigWrites())
	beforeAll := len(fake.ConfigWrites())
	callsBefore := len(fake.Calls())
	if err := s.ConfigureStack(ctx); err != nil {
		t.Fatal(err)
	}
	segment := fake.SuccessfulConfigWrites()[beforeSuccess:]
	if len(segment) == 0 {
		t.Fatal("ConfigureStack segment empty, want unconditional entries rewritten")
	}
	for _, w := range segment {
		if w.ID == ezsp.ConfigPacketBufferCount {
			t.Fatalf("PACKET_BUFFER_COUNT written despite current == 0xFF: %+v", segment)
		}
	}
	for _, w := range fake.ConfigWrites()[beforeAll:] {
		if w.ID == ezsp.ConfigPacketBufferCount {
			t.Fatalf("PACKET_BUFFER_COUNT write attempted despite current == 0xFF: %+v", w)
		}
	}
	// The skip must come from a getConfigurationValue readback.
	foundGet := false
	for _, id := range fake.Calls()[callsBefore:] {
		foundGet = foundGet || id == ezsp.IDGetConfigurationValue
	}
	if !foundGet {
		t.Fatalf("no getConfigurationValue calls in %v", fake.Calls()[callsBefore:])
	}
	out := buf.String()
	for _, want := range []string{
		"config_id=0x01",
		"config_name=config_packet_buffer_count",
		"config_value=255",
		"config_current=255",
		"outcome=skipped",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("packet-buffer skip log missing %q:\n%s", want, out)
		}
	}
	if got := fake.ConfigValue(ezsp.ConfigPacketBufferCount); got != 0xFF {
		t.Fatalf("packet buffer count = %d, want seeded 0xFF untouched", got)
	}

	// Below target: the write is issued, exactly once, and last.
	buf.Reset()
	fake.SeedConfigValue(ezsp.ConfigPacketBufferCount, 32)
	beforeSuccess = len(fake.SuccessfulConfigWrites())
	if err := s.ConfigureStack(ctx); err != nil {
		t.Fatal(err)
	}
	segment = fake.SuccessfulConfigWrites()[beforeSuccess:]
	if len(segment) == 0 {
		t.Fatal("ConfigureStack segment empty, want packet buffer write last")
	}
	packetWrites := 0
	for _, w := range segment {
		if w.ID == ezsp.ConfigPacketBufferCount {
			packetWrites++
		}
	}
	if packetWrites != 1 {
		t.Fatalf("PACKET_BUFFER_COUNT writes = %d in %+v, want exactly 1", packetWrites, segment)
	}
	if last := segment[len(segment)-1]; last.ID != ezsp.ConfigPacketBufferCount || last.Value != 0xFF {
		t.Fatalf("last write in explicit ConfigureStack = %+v, want PACKET_BUFFER_COUNT=0xFF last", last)
	}
	if got := fake.ConfigValue(ezsp.ConfigPacketBufferCount); got != 0xFF {
		t.Fatalf("packet buffer count = %d, want 0xFF after write", got)
	}
	out = buf.String()
	for _, want := range []string{
		"config_id=0x01",
		"config_name=config_packet_buffer_count",
		"config_value=255",
		"outcome=set",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("packet-buffer set log missing %q:\n%s", want, out)
		}
	}
}

// After the stack is up, SetConfigurationValue is rejected by the fake
// and an explicit ConfigureStack surfaces it as a hard INVALID_CALL
// startup error naming NETWORK_UP.
func TestConfigureStackAfterNetworkUpHardFails(t *testing.T) {
	ctx := endpointTestCtx(t)
	fake := &fakencp.NCP{ProtocolVersion: 13}
	s := mustOpenSession(t, ctx, fake, t.TempDir())
	if err := s.FormNetwork(ctx, ncp.FormOpts{Channel: 15}); err != nil {
		t.Fatal(err)
	}

	err := s.EZSP().SetConfigurationValue(ctx, ezsp.ConfigStackProfile, 2)
	if err == nil {
		t.Fatal("SetConfigurationValue after formNetwork must fail")
	}
	if !errors.Is(err, ezsp.ErrStatus) {
		t.Fatalf("err %v does not wrap ErrStatus", err)
	}
	if code, ok := ezsp.StatusCode(err); !ok || code != ezsp.EzspErrorInvalidCall {
		t.Fatalf("status = 0x%02x ok=%v, want 0x38", code, ok)
	}

	err = s.ConfigureStack(ctx)
	if err == nil {
		t.Fatal("ConfigureStack after NETWORK_UP must hard-fail")
	}
	for _, want := range []string{"INVALID_CALL", "0x38", "NETWORK_UP", "setConfigurationValue"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("ConfigureStack error %q missing %q", err.Error(), want)
		}
	}
	if !errors.Is(err, ezsp.ErrStatus) {
		t.Fatalf("ConfigureStack error %v does not wrap ErrStatus", err)
	}
	if code, ok := ezsp.StatusCode(err); !ok || code != ezsp.EzspErrorInvalidCall {
		t.Fatalf("ConfigureStack status = 0x%02x ok=%v, want 0x38", code, ok)
	}
}

// Restore factory-resets first, then re-applies the stack config
// (profile/security, packet buffer last) before forming.
func TestRestoreReappliesStackConfigAfterFactoryReset(t *testing.T) {
	ctx := endpointTestCtx(t)
	fake := &fakencp.NCP{ProtocolVersion: 13}
	s := mustOpenSession(t, ctx, fake, t.TempDir())
	if _, err := s.ResumeNetwork(ctx); err != nil {
		t.Fatal(err)
	}
	epid, _ := ezsp.ParseEUI64("00124b00aabbccdd")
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
	callsBefore := fake.Calls()
	writesBefore := len(fake.SuccessfulConfigWrites())
	if err := s.Restore(ctx, snap); err != nil {
		t.Fatal(err)
	}
	calls := fake.Calls()[len(callsBefore):]
	tokenAt := firstCall(calls, ezsp.IDTokenFactoryReset)
	formAt := firstCall(calls, ezsp.IDFormNetwork)
	if tokenAt < 0 || formAt < 0 {
		t.Fatalf("restore calls missing tokenFactoryReset/formNetwork: %v", calls)
	}
	seenConfigAfterReset := false
	for i, id := range calls {
		if id == ezsp.IDSetConfigurationValue {
			if i < tokenAt {
				t.Fatalf("config write before tokenFactoryReset in restore segment: %v", calls)
			}
			if i > formAt {
				t.Fatalf("config write after formNetwork in restore segment: %v", calls)
			}
			seenConfigAfterReset = true
		}
	}
	if !seenConfigAfterReset {
		t.Fatalf("restore segment has no config writes after reset: %v", calls)
	}
	segment := fake.SuccessfulConfigWrites()[writesBefore:]
	assertConfigWriteSequence(t, segment)
}
