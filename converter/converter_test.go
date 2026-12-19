package converter

import (
	"encoding/binary"
	"testing"

	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/zcl"
)

func TestDecodeStandardOnOff(t *testing.T) {
	reps := []zcl.AttributeReport{{ID: zcl.AttrOnOff, Type: zcl.TypeBool, Data: []byte{1}}}
	ev := DecodeStandard(ezsp.EUI64{}, 1, 1, zcl.ClusterOnOff, reps)
	if len(ev) != 1 || ev[0].Key != "state" || ev[0].Value != "ON" {
		t.Fatalf("%+v", ev)
	}
}

func TestShellyLightLevel(t *testing.T) {
	reg := DefaultRegistry()
	def, ok := reg.Match("shelly", "SBHT-103C")
	if !ok || def.FromReport == nil {
		t.Fatal("missing converter")
	}
	reps := []zcl.AttributeReport{{ID: AttrShellyLightLevel, Type: zcl.TypeUint8, Data: []byte{0}}}
	ev := def.FromReport(ezsp.EUI64{}, 1, 1, ClusterShellyLightLevel, zcl.Frame{}, reps)
	if len(ev) != 1 || ev[0].Value != "dark" {
		t.Fatalf("%+v", ev)
	}
}

func TestDecodeStandardCommand(t *testing.T) {
	ev := DecodeStandardCommand(ezsp.EUI64{}, 1, 1, zcl.ClusterOnOff, zcl.Frame{
		ClusterSpecific: true, Command: zcl.CmdToggle,
	})
	if len(ev) != 1 || ev[0].Key != "command" || ev[0].Value != "toggle" {
		t.Fatalf("onoff %+v", ev)
	}

	level := zcl.Frame{ClusterSpecific: true, Command: zcl.CmdMoveToLevel, Payload: []byte{42, 0, 0}}
	ev = DecodeStandardCommand(ezsp.EUI64{}, 1, 1, zcl.ClusterLevelControl, level)
	if len(ev) != 1 || ev[0].Key != "level" || ev[0].Value != 42 {
		t.Fatalf("level %+v", ev)
	}

	scene := zcl.Frame{ClusterSpecific: true, Command: zcl.CmdSceneRecall, Payload: []byte{0, 0, 1, 0, 0}}
	ev = DecodeStandardCommand(ezsp.EUI64{}, 1, 1, zcl.ClusterScenes, scene)
	if len(ev) != 1 || ev[0].Key != "scene_command" || ev[0].Value != "recall_scene" {
		t.Fatalf("scene %+v", ev)
	}

	payload := binary.LittleEndian.AppendUint16(nil, 0x0009)
	payload = append(payload, 0x00, 0x01)
	ias := zcl.Frame{ClusterSpecific: true, DirectionToClient: true, Command: zcl.CmdZoneStatusChangeNotification, Payload: payload}
	ev = DecodeStandardCommand(ezsp.EUI64{}, 1, 1, zcl.ClusterIASZone, ias)
	if len(ev) != 7 || ev[0].Key != "zone_status" || ev[0].Value != 9 || ev[1].Key != "zone_id" || ev[1].Value != 1 {
		t.Fatalf("ias %+v", ev)
	}
	want := map[string]any{
		"alarm1": true, "alarm2": false, "tamper": false, "battery_low": true, "trouble": false,
	}
	for _, e := range ev {
		if v, ok := want[e.Key]; ok {
			if e.Value != v {
				t.Fatalf("ias %s = %v, want %v", e.Key, e.Value, v)
			}
			delete(want, e.Key)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing IAS attrs: %v", want)
	}

	enroll := zcl.Frame{ClusterSpecific: true, DirectionToClient: true, Command: zcl.CmdZoneEnrollRequest, Payload: []byte{0x0d, 0x00, 0x90, 0x14}}
	ev = DecodeStandardCommand(ezsp.EUI64{}, 1, 1, zcl.ClusterIASZone, enroll)
	if len(ev) != 1 || ev[0].Key != "zone_enroll_request" || ev[0].Value != 0x0d {
		t.Fatalf("enroll %+v", ev)
	}
}

func TestDecodeStandardIASZoneReport(t *testing.T) {
	reps := []zcl.AttributeReport{
		{ID: zcl.AttrZoneStatus, Type: zcl.TypeBitmap16, Data: binary.LittleEndian.AppendUint16(nil, zcl.ZoneStatusTamper|zcl.ZoneStatusTrouble)},
		{ID: zcl.AttrZoneType, Type: zcl.TypeEnum16, Data: binary.LittleEndian.AppendUint16(nil, zcl.ZoneTypeWaterSensor)},
	}
	ev := DecodeStandard(ezsp.EUI64{}, 1, 1, zcl.ClusterIASZone, reps)
	if !hasKeyValue(ev, "alarm1", false) || !hasKeyValue(ev, "tamper", true) ||
		!hasKeyValue(ev, "trouble", true) || !hasKeyValue(ev, "zone_type", int(zcl.ZoneTypeWaterSensor)) {
		t.Fatalf("ias report %+v", ev)
	}
}

func hasKeyValue(evs []Event, key string, value any) bool {
	for _, e := range evs {
		if e.Key == key && e.Value == value {
			return true
		}
	}
	return false
}
