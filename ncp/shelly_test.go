package ncp_test

import (
	"context"
	"testing"
	"time"

	"github.com/jfriend/zncp/converter"
	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/internal/fakencp"
	"github.com/jfriend/zncp/ncp"
	"github.com/jfriend/zncp/zcl"
)

func TestHostShellyDoorWindowFromIASZone(t *testing.T) {
	h, fake := formHost(t)
	ctx := context.Background()
	eui, _ := ezsp.ParseEUI64("083af20000aabb10")
	dev := fakencp.FakeDevice{
		EUI64: eui, NWK: 0xbe01, NodeType: ezsp.NodeTypeEndDevice,
		Mfr: "Shelly", Model: "SBDW-203C",
		Endpoints: []fakencp.FakeEndpoint{{
			ID: 1, ProfileID: ezsp.ProfileHA, DeviceID: 0x0402,
			InClusters: []uint16{
				zcl.ClusterBasic, zcl.ClusterPowerConfig, zcl.ClusterIASZone,
				converter.ClusterShellyLightLevel,
			},
			ZoneType: zcl.ZoneTypeDoorWindow, ZoneID: zcl.DefaultZoneID, Battery: 180,
		}},
	}
	fake.AddDevice(dev)
	if _, err := h.Interview(ctx, eui); err != nil {
		t.Fatal(err)
	}

	injectZCL(t, fake, dev.NWK, zcl.ClusterIASZone, zcl.Frame{
		Seq: 11, ClusterSpecific: true, DirectionToClient: true,
		Command: zcl.CmdZoneStatusChangeNotification,
		Payload: []byte{0x09, 0x00, 0x00, zcl.DefaultZoneID, 0x00, 0x00}, // alarm1+battery_low
	})
	ev := waitEvent(t, h, ncp.EventCommand, 3*time.Second)
	if !hasAttr(ev.Attrs, "contact", "tilted") || !hasAttr(ev.Attrs, "tilt", true) ||
		!hasAttr(ev.Attrs, "battery_low", true) {
		t.Fatalf("door/window attrs %+v", ev.Attrs)
	}
}

func TestHostShellyButtonCommands(t *testing.T) {
	h, fake := formHost(t)
	ctx := context.Background()
	eui, _ := ezsp.ParseEUI64("083af20000aabb20")
	dev := fakencp.FakeDevice{
		EUI64: eui, NWK: 0xbe02, NodeType: ezsp.NodeTypeEndDevice,
		Mfr: "Shelly", Model: "SBBT-102C",
		Endpoints: []fakencp.FakeEndpoint{
			{ID: 1, ProfileID: ezsp.ProfileHA, DeviceID: 0x0000, InClusters: []uint16{zcl.ClusterBasic, zcl.ClusterPowerConfig}, Battery: 170},
			{ID: 2, ProfileID: ezsp.ProfileHA, DeviceID: 0x0000},
			{ID: 3, ProfileID: ezsp.ProfileHA, DeviceID: 0x0000},
		},
	}
	fake.AddDevice(dev)
	if _, err := h.Interview(ctx, eui); err != nil {
		t.Fatal(err)
	}

	injectZCL(t, fake, dev.NWK, zcl.ClusterOnOff, zcl.Frame{
		Seq: 21, ClusterSpecific: true, Command: zcl.CmdToggle,
	})
	ev := waitEvent(t, h, ncp.EventCommand, 3*time.Second)
	if ev.Endpoint != 1 || !hasAttr(ev.Attrs, "action", "single") || !hasAttr(ev.Attrs, "command", "toggle") {
		t.Fatalf("button toggle attrs %+v", ev.Attrs)
	}

	injectZCL(t, fake, dev.NWK, zcl.ClusterScenes, zcl.Frame{
		Seq: 22, ClusterSpecific: true, Command: zcl.CmdSceneRecall,
		Payload: []byte{0x07, 0x00, 0x0a, 0x00},
	})
	ev = waitEvent(t, h, ncp.EventCommand, 3*time.Second)
	if ev.Endpoint != 1 || !hasAttr(ev.Attrs, "action", "single_long") ||
		!hasAttr(ev.Attrs, "scene_id", 7) || !hasAttr(ev.Attrs, "transition_time", 10) {
		t.Fatalf("button scene attrs %+v", ev.Attrs)
	}
}

func TestHostShellyFloodZoneTypeFallback(t *testing.T) {
	h, fake := formHost(t)
	ctx := context.Background()
	eui, _ := ezsp.ParseEUI64("083af20000aabb30")
	dev := fakencp.FakeDevice{
		EUI64: eui, NWK: 0xbe03, NodeType: ezsp.NodeTypeEndDevice,
		Mfr: "Shelly", Model: "UNKNOWN-FLOOD-VARIANT",
		Endpoints: []fakencp.FakeEndpoint{{
			ID: 1, ProfileID: ezsp.ProfileHA, DeviceID: 0x0402,
			InClusters: []uint16{zcl.ClusterBasic, zcl.ClusterPowerConfig, zcl.ClusterIASZone},
			ZoneType:   zcl.ZoneTypeWaterSensor, ZoneID: zcl.DefaultZoneID, Battery: 150,
		}},
	}
	fake.AddDevice(dev)
	if _, err := h.Interview(ctx, eui); err != nil {
		t.Fatal(err)
	}

	injectZCL(t, fake, dev.NWK, zcl.ClusterIASZone, zcl.Frame{
		Seq: 31, ClusterSpecific: true, DirectionToClient: true,
		Command: zcl.CmdZoneStatusChangeNotification,
		Payload: []byte{0x05, 0x00, 0x00, zcl.DefaultZoneID, 0x00, 0x00}, // water_leak+tamper
	})
	ev := waitEvent(t, h, ncp.EventCommand, 3*time.Second)
	if !hasAttr(ev.Attrs, "water_leak", true) || !hasAttr(ev.Attrs, "tamper", true) ||
		!hasAttr(ev.Attrs, "battery_low", false) || !hasAttr(ev.Attrs, "trouble", false) {
		t.Fatalf("flood fallback attrs %+v", ev.Attrs)
	}
}
