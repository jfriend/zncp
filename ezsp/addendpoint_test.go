package ezsp_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/internal/fakencp"
)

// The fake must mirror UG100 addEndpoint semantics (see #6): adding an
// endpoint while the stack is down succeeds, a duplicate while down is
// EzspStatus 0x36, and any add after the network is up (NETWORK_UP) is
// EzspStatus 0x38 SL_ZIGBEE_EZSP_ERROR_INVALID_CALL.
func TestAddEndpointStatusCodes(t *testing.T) {
	fake := &fakencp.NCP{ProtocolVersion: 13}
	rw := fake.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := ezsp.Open(ctx, rw, ezsp.Options{Ash: testAsh(), CommandTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })

	add := func() error {
		return c.AddEndpoint(ctx, 1, ezsp.ProfileHA, 0x0005, 0, []uint16{0x0000}, []uint16{0x0006})
	}

	if err := add(); err != nil {
		t.Fatalf("addEndpoint while stack down: %v", err)
	}
	if !fake.HasEndpoint() {
		t.Fatal("fake did not record endpoint")
	}

	err = add()
	if code, ok := ezsp.StatusCode(err); !ok || code != ezsp.EzspErrorInvalidValue {
		t.Fatalf("duplicate addEndpoint status = 0x%02x ok=%v err=%v, want 0x36", code, ok, err)
	}
	if !errors.Is(err, ezsp.ErrStatus) {
		t.Fatalf("duplicate addEndpoint error %v does not wrap ErrStatus", err)
	}

	epid, _ := ezsp.ParseEUI64("00124b00aabbccdd")
	if err := c.SetInitialSecurityState(ctx, ezsp.InitialSecurityState{
		Bitmask:            ezsp.SecFormZ3,
		PreconfiguredKey:   fakencp.SyntheticTCLK,
		NetworkKey:         fakencp.SyntheticTestKey,
		NetworkKeySequence: 0,
	}); err != nil {
		t.Fatal(err)
	}
	if err := c.FormNetwork(ctx, ezsp.NetworkParameters{
		ExtendedPANID: epid,
		PANID:         0x1a2b,
		RadioTxPower:  8,
		RadioChannel:  25,
		JoinMethod:    ezsp.JoinMACAssociation,
		Channels:      ezsp.ChannelMaskAll,
	}); err != nil {
		t.Fatal(err)
	}

	err = add()
	if code, ok := ezsp.StatusCode(err); !ok || code != ezsp.EzspErrorInvalidCall {
		t.Fatalf("addEndpoint after NETWORK_UP status = 0x%02x ok=%v err=%v, want 0x38", code, ok, err)
	}
	if !errors.Is(err, ezsp.ErrStatus) {
		t.Fatalf("addEndpoint after NETWORK_UP error %v does not wrap ErrStatus", err)
	}
}
