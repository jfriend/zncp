package ncp_test

import (
	"context"
	"testing"
	"time"

	"github.com/jfriend/zncp/converter"
	"github.com/jfriend/zncp/device"
	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/internal/fakencp"
	"github.com/jfriend/zncp/ncp"
	"github.com/jfriend/zncp/zdo"
)

func TestHostMgmtLqiRtgPagination(t *testing.T) {
	h, fake := formHost(t)
	ctx := context.Background()
	plug := fakencp.DefaultPlug()
	eui2, _ := ezsp.ParseEUI64("00124b0000000002")
	eui3, _ := ezsp.ParseEUI64("00124b0000000003")
	plug.Neighbors = []zdo.NeighborEntry{
		{NWK: 0x0000, DeviceType: 0, Depth: 0, LQI: 250},
		{EUI64: eui2, NWK: 0x2222, DeviceType: 1, Relationship: 1, Depth: 1, LQI: 180},
		{EUI64: eui3, NWK: 0x3333, DeviceType: 2, Relationship: 1, Depth: 2, LQI: 90},
	}
	plug.Routes = []zdo.RoutingEntry{
		{Destination: 0x2222, Status: 0, NextHop: plug.NWK},
		{Destination: 0x3333, Status: 0, NextHop: 0x2222},
		{Destination: 0x4444, Status: 3, NextHop: 0xFFFF},
	}
	fake.AddDevice(plug)
	if _, err := h.Interview(ctx, plug.EUI64); err != nil {
		t.Fatal(err)
	}

	gotN, err := h.MgmtLqi(ctx, plug.NWK)
	if err != nil {
		t.Fatal(err)
	}
	if len(gotN) != 3 || gotN[0].LQI != 250 || gotN[1].NWK != 0x2222 || gotN[2].LQI != 90 || gotN[2].Depth != 2 {
		t.Fatalf("neighbors %+v", gotN)
	}
	gotR, err := h.MgmtRtg(ctx, plug.NWK)
	if err != nil {
		t.Fatal(err)
	}
	if len(gotR) != 3 || gotR[1].NextHop != 0x2222 || gotR[2].Status != 3 {
		t.Fatalf("routes %+v", gotR)
	}

	// Error-status device: the walk fails, with no entries.
	bad := fakencp.DefaultDimmer()
	bad.MgmtLqiStatus = 0x86
	fake.AddDevice(bad)
	if _, err := h.MgmtLqi(ctx, bad.NWK); err == nil {
		t.Fatal("error status accepted")
	}

	// Cancelled context aborts before traffic.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := h.MgmtLqi(cctx, plug.NWK); err == nil {
		t.Fatal("cancelled walk succeeded")
	}
	if _, err := h.MgmtRtg(cctx, plug.NWK); err == nil {
		t.Fatal("cancelled rtg walk succeeded")
	}
}

func TestHostNeighborAndRouteTables(t *testing.T) {
	fake := &fakencp.NCP{ProtocolVersion: 13}
	coordEUI2, _ := ezsp.ParseEUI64("00124b00aaaa0002")
	fake.NeighborTable = []ezsp.Neighbor{
		{NWK: 0x1111, EUI64: fakencp.DefaultPlug().EUI64, AverageLQI: 200, InCost: 2, Age: 1},
		{NWK: 0x2222, EUI64: coordEUI2, AverageLQI: 150, InCost: 3, Age: 2},
	}
	fake.RouteTable = []ezsp.RouteTableEntry{
		{Destination: 0x1111, NextHop: 0x1111, Status: ezsp.RouteStatusActive},
		{Destination: 0x2222, NextHop: 0x1111, Status: ezsp.RouteStatusActive, Age: 5},
	}
	rw := fake.Pipe()
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	s, err := ncp.Open(ctx, rw, ncp.Options{DataDir: dir, Source: "zncp@test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.FormNetwork(ctx, ncp.FormOpts{Channel: 15}); err != nil {
		t.Fatal(err)
	}
	cat, err := device.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	h, err := ncp.StartHost(ctx, s, cat, converter.DefaultRegistry())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })

	gotN, err := h.NeighborTable(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(gotN) != 2 || gotN[0].NWK != 0x1111 || gotN[0].AverageLQI != 200 || gotN[1].EUI64 != coordEUI2 {
		t.Fatalf("neighbor table %+v", gotN)
	}

	fake.SeedConfigValue(ezsp.ConfigRouteTableSize, 4)
	gotR, err := h.RouteTable(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Indexes 2-3 are unused (0xFFFF) in the fake and must be skipped.
	if len(gotR) != 2 || gotR[1].Destination != 0x2222 || gotR[1].NextHop != 0x1111 {
		t.Fatalf("route table %+v", gotR)
	}
}
