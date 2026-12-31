package ezsp

import (
	"reflect"
	"testing"
)

func TestDecodeIncomingRouteRecord(t *testing.T) {
	eui, _ := ParseEUI64("00158d0001234567")
	cases := []struct {
		name   string
		relays []uint16
	}{
		{"direct 1-hop", nil},
		{"one relay", []uint16{0x2222}},
		{"multiple relays", []uint16{0x2222, 0x3333, 0x4444}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want := IncomingRouteRecord{
				Source: 0xab12, SourceEUI64: eui,
				LastHopLQI: 187, LastHopRSSI: -61, Relays: tc.relays,
			}
			p, err := EncodeIncomingRouteRecord(want)
			if err != nil {
				t.Fatal(err)
			}
			got, err := DecodeIncomingRouteRecord(p)
			if err != nil {
				t.Fatal(err)
			}
			if got.Source != want.Source || got.SourceEUI64 != want.SourceEUI64 ||
				got.LastHopLQI != want.LastHopLQI || got.LastHopRSSI != want.LastHopRSSI {
				t.Fatalf("got %+v want %+v", got, want)
			}
			// Nil and empty relay lists both decode to an empty list.
			if len(got.Relays) != len(want.Relays) {
				t.Fatalf("relays %v want %v", got.Relays, want.Relays)
			}
			for i := range want.Relays {
				if got.Relays[i] != want.Relays[i] {
					t.Fatalf("relays %v want %v", got.Relays, want.Relays)
				}
			}
		})
	}
}

func TestDecodeIncomingRouteRecordWireLayout(t *testing.T) {
	eui, _ := ParseEUI64("00158d0001234567")
	p, err := EncodeIncomingRouteRecord(IncomingRouteRecord{
		Source: 0xab12, SourceEUI64: eui, LastHopLQI: 55, LastHopRSSI: -70,
		Relays: []uint16{0x0001, 0x0002},
	})
	if err != nil {
		t.Fatal(err)
	}
	// source LE, eui LE, lqi, rssi, count, relays LE.
	if p[0] != 0x12 || p[1] != 0xab || p[10] != 55 || p[11] != 0xba || p[12] != 2 {
		t.Fatalf("layout %x", p)
	}
	if !reflect.DeepEqual(p[13:], []byte{0x01, 0x00, 0x02, 0x00}) {
		t.Fatalf("relays %x", p[13:])
	}
	if _, err := DecodeIncomingRouteRecord(p[:10]); err == nil {
		t.Fatal("short frame accepted")
	}
	if _, err := DecodeIncomingRouteRecord(p[:15]); err == nil {
		t.Fatal("truncated relay list accepted")
	}
}

func TestIncomingRouteRecordFrameName(t *testing.T) {
	if got := FrameName(IDIncomingRouteRecordHandler); got != "incomingRouteRecordHandler" {
		t.Fatalf("FrameName = %q", got)
	}
	if IDIncomingRouteRecordHandler != 0x0059 {
		t.Fatalf("ID = %#04x, want 0x0059", IDIncomingRouteRecordHandler)
	}
}
