package ezsp

import (
	"context"
	"testing"
)

func TestNeighborCodec(t *testing.T) {
	eui, _ := ParseEUI64("00124b0011223344")
	want := Neighbor{NWK: 0x1234, EUI64: eui, AverageLQI: 210, InCost: 2, OutCost: 3, Age: 4}
	p := EncodeNeighbor(want)
	if len(p) != 14 {
		t.Fatalf("len %d want 14: %x", len(p), p)
	}
	got, err := DecodeNeighbor(p)
	if err != nil || got != want {
		t.Fatalf("got %+v err=%v want %+v", got, err, want)
	}
	if _, err := DecodeNeighbor(p[:5]); err == nil {
		t.Fatal("short neighbor accepted")
	}
}

func TestRouteTableEntryCodec(t *testing.T) {
	want := RouteTableEntry{Destination: 0xabcd, NextHop: 0x0001, Status: RouteStatusActive, Age: 9, ConcentratorType: 2, RouteRecordState: 1}
	p := EncodeRouteTableEntry(want)
	if len(p) != 8 {
		t.Fatalf("len %d want 8", len(p))
	}
	got, err := DecodeRouteTableEntry(p)
	if err != nil || got != want {
		t.Fatalf("got %+v err=%v want %+v", got, err, want)
	}
	if _, err := DecodeRouteTableEntry(p[:4]); err == nil {
		t.Fatal("short route entry accepted")
	}
}

func TestTableFrameIDsAndNames(t *testing.T) {
	if IDGetNeighbor != 0x0079 || IDNeighborCount != 0x007a || IDGetRouteTableEntry != 0x007b {
		t.Fatalf("ids %04x %04x %04x", IDGetNeighbor, IDNeighborCount, IDGetRouteTableEntry)
	}
	for id, want := range map[uint16]string{
		IDGetNeighbor:        "getNeighbor",
		IDNeighborCount:      "neighborCount",
		IDGetRouteTableEntry: "getRouteTableEntry",
	} {
		if got := FrameName(id); got != want {
			t.Fatalf("FrameName(%#04x)=%q want %q", id, got, want)
		}
	}
	if ConfigRouteTableSize != 0x07 {
		t.Fatalf("ConfigRouteTableSize %#02x want 0x07", ConfigRouteTableSize)
	}
}

// tableStatus is exercised through a Conn at both protocol versions
// via the fake-NCP host tests; here we check the version branch
// directly with a zero Conn (protocol 0 = EmberStatus byte).
func TestTableStatusShort(t *testing.T) {
	c := &Conn{}
	if _, err := c.tableStatus("getNeighbor", nil); err == nil {
		t.Fatal("empty params accepted")
	}
	off, err := c.tableStatus("getNeighbor", []byte{EmberSuccess, 0x34, 0x12})
	if err != nil || off != 1 {
		t.Fatalf("off=%d err=%v", off, err)
	}
	if _, err := c.tableStatus("getNeighbor", []byte{0x01}); err == nil {
		t.Fatal("error status accepted")
	}
	_ = context.Background
}
