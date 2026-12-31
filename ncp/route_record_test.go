package ncp_test

import (
	"context"
	"encoding/binary"
	"reflect"
	"testing"
	"time"

	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/internal/fakencp"
	"github.com/jfriend/zncp/ncp"
	"github.com/jfriend/zncp/zcl"
)

func TestHostPassiveLinkMetricsOnReportEvent(t *testing.T) {
	h, fake := formHost(t)
	ctx := context.Background()
	sensor := fakencp.DefaultSensor()
	fake.AddDevice(sensor)
	if _, err := h.Interview(ctx, sensor.EUI64); err != nil {
		t.Fatal(err)
	}
	payload := zcl.Encode(zcl.Frame{
		Seq: 9, Command: zcl.CmdReportAttributes, DirectionToClient: true, DisableDefaultResp: true,
		Payload: reportAttr(zcl.AttrMeasuredValue, zcl.TypeInt16, binary.LittleEndian.AppendUint16(nil, uint16(int16(2100)))),
	})
	if err := fake.InjectIncoming(ezsp.IncomingMessage{
		Type: ezsp.InUnicast, LastHopLQI: 173, LastHopRSSI: -58,
		APS: ezsp.APSFrame{
			ProfileID: ezsp.ProfileHA, ClusterID: zcl.ClusterTemperature,
			SourceEndpoint: 1, DestinationEndpoint: zcl.LocalHAEndpoint,
		},
		Sender: sensor.NWK, Contents: payload,
	}); err != nil {
		t.Fatal(err)
	}
	ev := waitEvent(t, h, ncp.EventReport, 3*time.Second)
	if ev.LastHopLQI != 173 || ev.LastHopRSSI != -58 {
		t.Fatalf("event link metrics LQI=%d RSSI=%d, want 173/-58", ev.LastHopLQI, ev.LastHopRSSI)
	}
	if len(ev.Attrs) == 0 {
		t.Fatal("no attrs")
	}
	for _, a := range ev.Attrs {
		if a.LastHopLQI != 173 || a.LastHopRSSI != -58 {
			t.Fatalf("attr %s link metrics LQI=%d RSSI=%d, want 173/-58", a.Key, a.LastHopLQI, a.LastHopRSSI)
		}
	}
	m, ok := h.LastHopMetrics(sensor.NWK)
	if !ok || m.LQI != 173 || m.RSSI != -58 || m.MeasuredAt.IsZero() {
		t.Fatalf("LastHopMetrics = %+v ok=%v", m, ok)
	}
}

func TestHostRouteRecordCache(t *testing.T) {
	h, fake := formHost(t)
	sensor := fakencp.DefaultSensor()
	plug := fakencp.DefaultPlug()
	fake.AddDevice(sensor)
	fake.AddDevice(plug)
	ctx := context.Background()
	if _, err := h.Interview(ctx, sensor.EUI64); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Interview(ctx, plug.EUI64); err != nil {
		t.Fatal(err)
	}

	// Direct 1-hop device: route record with no relays.
	if err := fake.InjectRouteRecord(ezsp.IncomingRouteRecord{
		Source: sensor.NWK, SourceEUI64: sensor.EUI64,
		LastHopLQI: 210, LastHopRSSI: -40,
	}); err != nil {
		t.Fatal(err)
	}
	ev := waitEvent(t, h, ncp.EventRouteRecord, 3*time.Second)
	if ev.NWK != sensor.NWK || ev.IEEE != sensor.EUI64 || len(ev.Relays) != 0 ||
		ev.LastHopLQI != 210 || ev.LastHopRSSI != -40 {
		t.Fatalf("route record event %+v", ev)
	}
	rec, ok := h.RouteRecordFor(sensor.NWK)
	if !ok || len(rec.Relays) != 0 || rec.MeasuredAt.IsZero() {
		t.Fatalf("direct record %+v ok=%v", rec, ok)
	}
	if want := []uint16{sensor.NWK, 0x0000}; !reflect.DeepEqual(rec.Path(), want) {
		t.Fatalf("direct path %v want %v", rec.Path(), want)
	}

	// Multi-hop device: ordered relay list.
	if err := fake.InjectRouteRecord(ezsp.IncomingRouteRecord{
		Source: plug.NWK, SourceEUI64: plug.EUI64,
		LastHopLQI: 150, LastHopRSSI: -66, Relays: []uint16{0x3000, 0x4000},
	}); err != nil {
		t.Fatal(err)
	}
	ev = waitEvent(t, h, ncp.EventRouteRecord, 3*time.Second)
	if !reflect.DeepEqual(ev.Relays, []uint16{0x3000, 0x4000}) {
		t.Fatalf("relays %v", ev.Relays)
	}
	rec, ok = h.RouteRecordByEUI64(plug.EUI64)
	if !ok {
		t.Fatal("record by EUI missing")
	}
	if want := []uint16{plug.NWK, 0x3000, 0x4000, 0x0000}; !reflect.DeepEqual(rec.Path(), want) {
		t.Fatalf("path %v want %v", rec.Path(), want)
	}

	// A newer record replaces the cached one for the same source.
	if err := fake.InjectRouteRecord(ezsp.IncomingRouteRecord{
		Source: plug.NWK, SourceEUI64: plug.EUI64,
		LastHopLQI: 99, LastHopRSSI: -80, Relays: []uint16{0x5000},
	}); err != nil {
		t.Fatal(err)
	}
	ev = waitEvent(t, h, ncp.EventRouteRecord, 3*time.Second)
	if ev.LastHopLQI != 99 {
		t.Fatalf("updated event %+v", ev)
	}
	rec, _ = h.RouteRecordFor(plug.NWK)
	if !reflect.DeepEqual(rec.Relays, []uint16{0x5000}) {
		t.Fatalf("updated relays %v", rec.Relays)
	}

	all := h.RouteRecords()
	if len(all) != 2 || all[0].SourceNWK >= all[1].SourceNWK {
		t.Fatalf("RouteRecords sorted = %+v", all)
	}
	if _, ok := h.RouteRecordFor(0x9999); ok {
		t.Fatal("unknown source reported found")
	}
}
