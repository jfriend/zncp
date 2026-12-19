package converter

import (
	"encoding/binary"
	"encoding/hex"
	"testing"

	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/zcl"
)

func mustParseFrame(t *testing.T, h string) zcl.Frame {
	t.Helper()
	raw, err := hex.DecodeString(h)
	if err != nil {
		t.Fatal(err)
	}
	f, err := zcl.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func mustReports(t *testing.T, h string) []zcl.AttributeReport {
	t.Helper()
	raw, err := hex.DecodeString(h)
	if err != nil {
		t.Fatal(err)
	}
	reps, err := zcl.ParseReportAttributes(raw)
	if err != nil {
		t.Fatal(err)
	}
	return reps
}

func TestShellyDoorWindowModelsAndStatus(t *testing.T) {
	reg := DefaultRegistry()
	for _, model := range []string{"SBDW-203C", "SBDW-103C", "BLU DoorWindow Mini ZB", "BLU DoorWindow ZB"} {
		def, ok := reg.Match("Shelly", model)
		if !ok || def.FromIASZone == nil || def.FromReport == nil {
			t.Fatalf("%s: missing converter: %+v", model, def)
		}
	}

	def, _ := reg.Match("Shelly", "SBDW-203C")
	cases := []struct {
		name    string
		status  uint16
		contact string
		tilt    bool
		low     bool
	}{
		{"closed", 0x0000, "closed", false, false},
		{"tilted", 0x0001, "tilted", true, false},
		{"open", 0x0003, "open", false, false},
		{"closed-battery-low", 0x0008, "closed", false, true},
		{"tilted-battery-low", 0x0009, "tilted", true, true},
		{"open-battery-low", 0x000b, "open", false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Golden Zone Status Change Notification frame:
			// FC=cluster-specific|server-to-client, seq, cmd=0x00,
			// status LE, extended status, zone ID, delay LE.
			raw := []byte{0x09, 0x01, zcl.CmdZoneStatusChangeNotification, 0, 0, 0x00, zcl.DefaultZoneID, 0, 0}
			binary.LittleEndian.PutUint16(raw[3:5], tc.status)
			f, err := zcl.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			ev := def.FromIASZone(ezsp.EUI64{}, 0x1234, 1, zcl.ClusterIASZone, f)
			if len(ev) != 3 {
				t.Fatalf("events %+v", ev)
			}
			if !hasKeyValue(ev, "contact", tc.contact) || !hasKeyValue(ev, "tilt", tc.tilt) || !hasKeyValue(ev, "battery_low", tc.low) {
				t.Fatalf("events %+v", ev)
			}
			for _, e := range ev {
				if e.Endpoint != 1 || e.Cluster != zcl.ClusterIASZone {
					t.Fatalf("event meta %+v", e)
				}
			}

			// Attribute report vector for the same status bitmap.
			payload := binary.LittleEndian.AppendUint16(nil, zcl.AttrZoneStatus)
			payload = append(payload, zcl.TypeBitmap16)
			payload = binary.LittleEndian.AppendUint16(payload, tc.status)
			reps := mustReports(t, hex.EncodeToString(payload))
			rev := def.FromReport(ezsp.EUI64{}, 0x1234, 1, zcl.ClusterIASZone, zcl.Frame{}, reps)
			if !hasKeyValue(rev, "contact", tc.contact) || !hasKeyValue(rev, "tilt", tc.tilt) || !hasKeyValue(rev, "battery_low", tc.low) {
				t.Fatalf("report events %+v", rev)
			}
		})
	}
}

func TestShellyDoorWindowLightLevelGoldenFrames(t *testing.T) {
	reg := DefaultRegistry()
	for _, model := range []string{"SBDW-203C", "SBDW-103C"} {
		def, ok := reg.Match("Shelly", model)
		if !ok {
			t.Fatalf("%s: missing converter", model)
		}
		for raw, want := range map[byte]string{0: "dark", 1: "twilight", 2: "bright"} {
			// Golden manufacturer-specific Report Attributes frame:
			// FC=mfr-specific|server-to-client, MFC=0x1490, seq=1,
			// cmd=ReportAttributes, attr 0x0000 uint8 value.
			rawFrame := []byte{0x0c, 0x90, 0x14, 0x01, zcl.CmdReportAttributes, 0x00, 0x00, zcl.TypeUint8, raw}
			f := mustParseFrame(t, hex.EncodeToString(rawFrame))
			if !f.ManufacturerSpecific || f.ManufacturerCode != ShellyManufacturerCode || !f.DirectionToClient {
				t.Fatalf("frame %+v", f)
			}
			reps := mustReports(t, hex.EncodeToString(f.Payload))
			ev := def.FromReport(ezsp.EUI64{}, 0x1234, 1, ClusterShellyLightLevel, f, reps)
			if len(ev) != 1 || !hasKeyValue(ev, "light_level", want) {
				t.Fatalf("%s light %d: %+v", model, raw, ev)
			}
		}
	}
}

func TestShellyFloodGen4AndSGen4(t *testing.T) {
	reg := DefaultRegistry()
	for _, model := range []string{"S4SN-0071A", "S4SN-0071Z", "Flood", "Flood S", "Flood Gen 4", "Flood S Gen 4"} {
		def, ok := reg.Match("Shelly", model)
		if !ok || def.FromIASZone == nil || def.FromReport == nil {
			t.Fatalf("%s: missing converter: %+v", model, def)
		}
	}
	def, _ := reg.Match("Shelly", "S4SN-0071A")

	// Golden IAS status notification: water leak (bit0), tamper (bit2),
	// battery low (bit3), trouble (bit6) -> 0x004d.
	raw := []byte{0x09, 0x02, zcl.CmdZoneStatusChangeNotification, 0x4d, 0x00, 0x00, zcl.DefaultZoneID, 0, 0}
	f := mustParseFrame(t, hex.EncodeToString(raw))
	ev := def.FromIASZone(ezsp.EUI64{}, 0x2222, 1, zcl.ClusterIASZone, f)
	if len(ev) != 4 {
		t.Fatalf("flood events %+v", ev)
	}
	if !hasKeyValue(ev, "water_leak", true) || !hasKeyValue(ev, "tamper", true) ||
		!hasKeyValue(ev, "battery_low", true) || !hasKeyValue(ev, "trouble", true) {
		t.Fatalf("flood events %+v", ev)
	}

	// Clear status notification.
	raw = []byte{0x09, 0x03, zcl.CmdZoneStatusChangeNotification, 0x00, 0x00, 0x00, zcl.DefaultZoneID, 0, 0}
	f = mustParseFrame(t, hex.EncodeToString(raw))
	ev = def.FromIASZone(ezsp.EUI64{}, 0x2222, 1, zcl.ClusterIASZone, f)
	if !hasKeyValue(ev, "water_leak", false) || !hasKeyValue(ev, "tamper", false) ||
		!hasKeyValue(ev, "battery_low", false) || !hasKeyValue(ev, "trouble", false) {
		t.Fatalf("flood clear events %+v", ev)
	}

	// Golden attribute report for zone status.
	payload := binary.LittleEndian.AppendUint16(nil, zcl.AttrZoneStatus)
	payload = append(payload, zcl.TypeBitmap16)
	payload = binary.LittleEndian.AppendUint16(payload, zcl.ZoneStatusAlarm1)
	reps := mustReports(t, hex.EncodeToString(payload))
	rev := def.FromReport(ezsp.EUI64{}, 0x2222, 1, zcl.ClusterIASZone, zcl.Frame{}, reps)
	if !hasKeyValue(rev, "water_leak", true) || !hasKeyValue(rev, "tamper", false) ||
		!hasKeyValue(rev, "battery_low", false) || !hasKeyValue(rev, "trouble", false) {
		t.Fatalf("flood report events %+v", rev)
	}

	// Power Config battery percentage: attr 0x0021 uint8 170 -> 85%.
	payload = binary.LittleEndian.AppendUint16(nil, zcl.AttrBatteryPercentageRemaining)
	payload = append(payload, zcl.TypeUint8, 170)
	reps = mustReports(t, hex.EncodeToString(payload))
	rev = def.FromReport(ezsp.EUI64{}, 0x2222, 1, zcl.ClusterPowerConfig, zcl.Frame{}, reps)
	if len(rev) != 1 || rev[0].Key != "battery" || rev[0].Value != 85.0 || rev[0].Unit != "%" {
		t.Fatalf("flood battery %+v", rev)
	}

	// IAS water-leak zone type fallback for an unknown Shelly model ID.
	fallback, ok := reg.MatchIASZone("Shelly", "S4SN-UNKNOWN", zcl.ZoneTypeWaterSensor)
	if !ok || fallback.FromIASZone == nil {
		t.Fatalf("fallback missing: %+v", fallback)
	}
	ev = fallback.FromIASZone(ezsp.EUI64{}, 0x2222, 1, zcl.ClusterIASZone, f)
	if !hasKeyValue(ev, "water_leak", false) {
		t.Fatalf("fallback events %+v", ev)
	}
}

func TestShellyBLUButtonTough1Commands(t *testing.T) {
	reg := DefaultRegistry()
	def, ok := reg.Match("Shelly", "SBBT-102C")
	if !ok || def.FromCommand == nil || def.FromReport == nil {
		t.Fatalf("missing converter: %+v", def)
	}

	// Golden On/Off Toggle frames from EP 1/2/3 -> single/double/triple.
	for ep, want := range map[byte]string{1: "single", 2: "double", 3: "triple"} {
		raw := []byte{0x01, 0x10, zcl.CmdToggle}
		f := mustParseFrame(t, hex.EncodeToString(raw))
		ev := def.FromCommand(ezsp.EUI64{}, 0x3333, ep, zcl.ClusterOnOff, f)
		if !hasKeyValue(ev, "action", want) || !hasKeyValue(ev, "command", "toggle") || !hasKeyValue(ev, "button", int(ep)) {
			t.Fatalf("toggle ep %d: %+v", ep, ev)
		}
		for _, e := range ev {
			if e.Endpoint != ep || e.Cluster != zcl.ClusterOnOff {
				t.Fatalf("toggle event meta %+v", e)
			}
		}
	}

	// Golden Scenes RecallScene frame: scene ID 0x0007, transition 0x000a.
	for ep, want := range map[byte]string{1: "single_long", 2: "double_long", 3: "triple_long"} {
		raw := []byte{0x01, 0x11, zcl.CmdSceneRecall, 0x07, 0x00, 0x0a, 0x00}
		f := mustParseFrame(t, hex.EncodeToString(raw))
		ev := def.FromCommand(ezsp.EUI64{}, 0x3333, ep, zcl.ClusterScenes, f)
		if !hasKeyValue(ev, "action", want) || !hasKeyValue(ev, "command", "recall_scene") ||
			!hasKeyValue(ev, "scene_id", 7) || !hasKeyValue(ev, "transition_time", 10) {
			t.Fatalf("scene ep %d: %+v", ep, ev)
		}
	}

	// Golden Level Control Step frame on EP 1: mode=up(0), size=16, transition=5.
	raw := []byte{0x01, 0x12, zcl.CmdStep, 0x00, 0x10, 0x05, 0x00, 0x00}
	f := mustParseFrame(t, hex.EncodeToString(raw))
	ev := def.FromCommand(ezsp.EUI64{}, 0x3333, 1, zcl.ClusterLevelControl, f)
	if !hasKeyValue(ev, "action", "step_up") || !hasKeyValue(ev, "command", "step") ||
		!hasKeyValue(ev, "step_mode", 0) || !hasKeyValue(ev, "step_size", 16) ||
		!hasKeyValue(ev, "transition_time", 5) || !hasKeyValue(ev, "level_step", 16) {
		t.Fatalf("step: %+v", ev)
	}

	// EP 1 Power Config battery percentage: attr 0x0021 uint8 160 -> 80%.
	payload := binary.LittleEndian.AppendUint16(nil, zcl.AttrBatteryPercentageRemaining)
	payload = append(payload, zcl.TypeUint8, 160)
	reps := mustReports(t, hex.EncodeToString(payload))
	rev := def.FromReport(ezsp.EUI64{}, 0x3333, 1, zcl.ClusterPowerConfig, zcl.Frame{}, reps)
	if len(rev) != 1 || rev[0].Key != "battery" || rev[0].Value != 80.0 || rev[0].Endpoint != 1 {
		t.Fatalf("button battery %+v", rev)
	}
}

func TestShellyHTZbAndDisplayVectors(t *testing.T) {
	reg := DefaultRegistry()
	for _, model := range []string{"SBHT-203C", "SBHT-103C", "BLU H&T ZB", "BLU H&T Display ZB"} {
		def, ok := reg.Match("Shelly", model)
		if !ok || def.FromReport == nil {
			t.Fatalf("%s: missing converter: %+v", model, def)
		}
	}
	ht, _ := reg.Match("Shelly", "SBHT-203C")
	display, _ := reg.Match("Shelly", "SBHT-103C")

	// Golden Temperature report: 21.50 C (2150 = 0x0866).
	tempPayload := binary.LittleEndian.AppendUint16(nil, zcl.AttrMeasuredValue)
	tempPayload = append(tempPayload, zcl.TypeInt16)
	tempPayload = binary.LittleEndian.AppendUint16(tempPayload, 2150)
	tempReps := mustReports(t, hex.EncodeToString(tempPayload))

	// Golden Humidity report: 52.00% (5200 = 0x1450).
	humPayload := binary.LittleEndian.AppendUint16(nil, zcl.AttrMeasuredValue)
	humPayload = append(humPayload, zcl.TypeUint16)
	humPayload = binary.LittleEndian.AppendUint16(humPayload, 5200)
	humReps := mustReports(t, hex.EncodeToString(humPayload))

	// Golden Power Config reports: battery 90.0% (180), voltage 3.0V (30).
	battPayload := binary.LittleEndian.AppendUint16(nil, zcl.AttrBatteryPercentageRemaining)
	battPayload = append(battPayload, zcl.TypeUint8, 180)
	battReps := mustReports(t, hex.EncodeToString(battPayload))
	voltPayload := binary.LittleEndian.AppendUint16(nil, zcl.AttrBatteryVoltage)
	voltPayload = append(voltPayload, zcl.TypeUint8, 30)
	voltReps := mustReports(t, hex.EncodeToString(voltPayload))

	// Standard decoder vectors.
	stdTemp := DecodeStandard(ezsp.EUI64{}, 0x4444, 1, zcl.ClusterTemperature, tempReps)
	if !hasKeyValue(stdTemp, "temperature", 21.5) || stdTemp[0].Unit != "°C" {
		t.Fatalf("std temp %+v", stdTemp)
	}
	stdHum := DecodeStandard(ezsp.EUI64{}, 0x4444, 1, zcl.ClusterHumidity, humReps)
	if !hasKeyValue(stdHum, "humidity", 52.0) || stdHum[0].Unit != "%" {
		t.Fatalf("std hum %+v", stdHum)
	}
	stdBatt := DecodeStandard(ezsp.EUI64{}, 0x4444, 1, zcl.ClusterPowerConfig, battReps)
	if !hasKeyValue(stdBatt, "battery", 90.0) {
		t.Fatalf("std batt %+v", stdBatt)
	}
	stdVolt := DecodeStandard(ezsp.EUI64{}, 0x4444, 1, zcl.ClusterPowerConfig, voltReps)
	if !hasKeyValue(stdVolt, "battery_voltage", 3.0) {
		t.Fatalf("std voltage %+v", stdVolt)
	}

	// SBHT-203C converter vectors.
	ev := ht.FromReport(ezsp.EUI64{}, 0x4444, 1, zcl.ClusterTemperature, zcl.Frame{}, tempReps)
	if len(ev) != 1 || !hasKeyValue(ev, "temperature", 21.5) {
		t.Fatalf("ht temp %+v", ev)
	}
	ev = ht.FromReport(ezsp.EUI64{}, 0x4444, 1, zcl.ClusterHumidity, zcl.Frame{}, humReps)
	if len(ev) != 1 || !hasKeyValue(ev, "humidity", 52.0) {
		t.Fatalf("ht hum %+v", ev)
	}
	ev = ht.FromReport(ezsp.EUI64{}, 0x4444, 1, zcl.ClusterPowerConfig, zcl.Frame{}, battReps)
	if len(ev) != 1 || !hasKeyValue(ev, "battery", 90.0) {
		t.Fatalf("ht batt %+v", ev)
	}

	// SBHT-103C vectors: light level + battery percentage + battery voltage.
	rawFrame := []byte{0x0c, 0x90, 0x14, 0x01, zcl.CmdReportAttributes, 0x00, 0x00, zcl.TypeUint8, 1}
	f := mustParseFrame(t, hex.EncodeToString(rawFrame))
	lightReps := mustReports(t, hex.EncodeToString(f.Payload))
	ev = display.FromReport(ezsp.EUI64{}, 0x5555, 1, ClusterShellyLightLevel, f, lightReps)
	if len(ev) != 1 || !hasKeyValue(ev, "light_level", "twilight") {
		t.Fatalf("display light %+v", ev)
	}
	ev = display.FromReport(ezsp.EUI64{}, 0x5555, 1, zcl.ClusterPowerConfig, zcl.Frame{}, battReps)
	if !hasKeyValue(ev, "battery", 90.0) {
		t.Fatalf("display batt %+v", ev)
	}
	ev = display.FromReport(ezsp.EUI64{}, 0x5555, 1, zcl.ClusterPowerConfig, zcl.Frame{}, voltReps)
	if !hasKeyValue(ev, "battery_voltage", 3.0) || ev[0].Unit != "V" {
		t.Fatalf("display voltage %+v", ev)
	}
}

func TestDecodeStandardBatteryVoltage(t *testing.T) {
	payload := binary.LittleEndian.AppendUint16(nil, zcl.AttrBatteryVoltage)
	payload = append(payload, zcl.TypeUint8, 31)
	reps := mustReports(t, hex.EncodeToString(payload))
	ev := DecodeStandard(ezsp.EUI64{}, 1, 1, zcl.ClusterPowerConfig, reps)
	if len(ev) != 1 || ev[0].Key != "battery_voltage" || ev[0].Value != 3.1 || ev[0].Unit != "V" {
		t.Fatalf("voltage %+v", ev)
	}
}
