package ezsp_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/internal/fakencp"
)

func TestFormNetworkAndExportKey(t *testing.T) {
	ncp := &fakencp.NCP{ProtocolVersion: 13}
	rw := ncp.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := ezsp.Open(ctx, rw, ezsp.Options{Ash: testAsh(), CommandTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })

	eui, err := c.GetEui64(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if eui != fakencp.DefaultEUI64 {
		t.Fatalf("eui %s", eui)
	}
	st, err := c.NetworkState(ctx)
	if err != nil || st != ezsp.NetworkStatusNoNetwork {
		t.Fatalf("state %d err %v", st, err)
	}

	var nwk, tclk [16]byte
	copy(nwk[:], fakencp.SyntheticTestKey[:])
	copy(tclk[:], fakencp.SyntheticTCLK[:])
	if err := c.SetInitialSecurityState(ctx, ezsp.InitialSecurityState{
		Bitmask:          ezsp.SecFormZ3,
		PreconfiguredKey: tclk,
		NetworkKey:       nwk,
	}); err != nil {
		t.Fatal(err)
	}
	epid, _ := ezsp.ParseEUI64("00124b00aabbccdd")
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
	st, err = c.NetworkState(ctx)
	if err != nil || st != ezsp.NetworkStatusJoined {
		t.Fatalf("joined? %d %v", st, err)
	}
	nt, p, err := c.GetNetworkParameters(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if nt != ezsp.NodeTypeCoordinator || p.PANID != 0x1a2b || p.RadioChannel != 25 {
		t.Fatalf("nt=%d p=%+v", nt, p)
	}
	key, info, err := c.ExportNetworkKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(key[:], nwk[:]) {
		t.Fatal("network key mismatch")
	}
	if !info.NetworkKeySet || info.NetworkKeyFrameCounter == 0 {
		t.Fatalf("%+v", info)
	}
	gotTCLK, err := c.ExportTCLinkKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotTCLK[:], tclk[:]) {
		t.Fatal("tclk mismatch")
	}
}
