package converter

import (
	"context"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/jfriend/zncp/device"
	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/zcl"
)

// Shelly manufacturer code and custom light-level cluster (SBHT-103C Display,
// SBDW-103C / SBDW-203C Door/Window).
const (
	ShellyManufacturerCode    uint16 = 0x1490
	ClusterShellyLightLevel   uint16 = 0xFC21
	AttrShellyLightLevel      uint16 = 0x0000
	AttrShellyDarkThreshold   uint16 = 0x0001
	AttrShellyBrightThreshold uint16 = 0x0002
)

// shellyLightLevelEvents decodes the Shelly custom light-level attribute.
func shellyLightLevelEvents(ieee ezsp.EUI64, nwk uint16, ep byte, cluster uint16, reps []zcl.AttributeReport) []Event {
	if cluster != ClusterShellyLightLevel {
		return nil
	}
	var out []Event
	for _, r := range reps {
		if r.ID != AttrShellyLightLevel {
			continue
		}
		v, ok := r.Uint()
		if !ok {
			continue
		}
		name := "unknown"
		switch v {
		case 0:
			name = "dark"
		case 1:
			name = "twilight"
		case 2:
			name = "bright"
		}
		out = append(out, Event{
			IEEE: ieee, NWK: nwk, Endpoint: ep, Cluster: cluster,
			Key: "light_level", Value: name,
		})
	}
	return out
}

// batteryReportEvents decodes standard Power Config battery percentage and
// battery voltage attributes.
func batteryReportEvents(ieee ezsp.EUI64, nwk uint16, ep byte, cluster uint16, reps []zcl.AttributeReport) []Event {
	if cluster != zcl.ClusterPowerConfig {
		return nil
	}
	var out []Event
	for _, r := range reps {
		v, ok := r.Uint()
		if !ok {
			continue
		}
		ev := Event{IEEE: ieee, NWK: nwk, Endpoint: ep, Cluster: cluster}
		switch r.ID {
		case zcl.AttrBatteryPercentageRemaining:
			ev.Key = "battery"
			ev.Value = zcl.BatteryPercent(uint8(v))
			ev.Unit = "%"
			out = append(out, ev)
		case zcl.AttrBatteryVoltage:
			ev.Key = "battery_voltage"
			ev.Value = zcl.BatteryVoltageVolts(uint8(v))
			ev.Unit = "V"
			out = append(out, ev)
		}
	}
	return out
}

// sensorReportEvents decodes standard temperature and humidity reports.
func sensorReportEvents(ieee ezsp.EUI64, nwk uint16, ep byte, cluster uint16, reps []zcl.AttributeReport) []Event {
	var out []Event
	for _, r := range reps {
		if r.ID != zcl.AttrMeasuredValue {
			continue
		}
		ev := Event{IEEE: ieee, NWK: nwk, Endpoint: ep, Cluster: cluster}
		switch cluster {
		case zcl.ClusterTemperature:
			if v, ok := r.Int(); ok {
				ev.Key = "temperature"
				ev.Value = zcl.TemperatureCelsius(int16(v))
				ev.Unit = "°C"
				out = append(out, ev)
			}
		case zcl.ClusterHumidity:
			if v, ok := r.Uint(); ok {
				ev.Key = "humidity"
				ev.Value = zcl.HumidityPercent(uint16(v))
				ev.Unit = "%"
				out = append(out, ev)
			}
		}
	}
	return out
}

// Door/Window status helpers.
func doorWindowStatusEvents(ieee ezsp.EUI64, nwk uint16, ep byte, cluster uint16, status uint16) []Event {
	st := zcl.ZoneStatus(status)
	contact := "closed"
	tilt := false
	switch {
	case !st.Alarm1() && !st.Alarm2():
		contact, tilt = "closed", false
	case st.Alarm1() && !st.Alarm2():
		contact, tilt = "tilted", true
	default:
		contact, tilt = "open", false
	}
	base := Event{IEEE: ieee, NWK: nwk, Endpoint: ep, Cluster: cluster}
	add := func(key string, value any) Event {
		e := base
		e.Key, e.Value = key, value
		return e
	}
	return []Event{
		add("contact", contact),
		add("tilt", tilt),
		add("battery_low", st.BatteryLow()),
	}
}

func doorWindowFromReport(ieee ezsp.EUI64, nwk uint16, ep byte, cluster uint16, f zcl.Frame, reps []zcl.AttributeReport) []Event {
	switch cluster {
	case zcl.ClusterIASZone:
		var out []Event
		for _, r := range reps {
			if r.ID != zcl.AttrZoneStatus {
				continue
			}
			if v, ok := r.Uint(); ok {
				out = append(out, doorWindowStatusEvents(ieee, nwk, ep, cluster, uint16(v))...)
			}
		}
		return out
	case ClusterShellyLightLevel:
		return shellyLightLevelEvents(ieee, nwk, ep, cluster, reps)
	case zcl.ClusterPowerConfig:
		return batteryReportEvents(ieee, nwk, ep, cluster, reps)
	}
	return nil
}

func doorWindowFromIASZone(ieee ezsp.EUI64, nwk uint16, ep byte, cluster uint16, f zcl.Frame) []Event {
	if cluster != zcl.ClusterIASZone || f.Command != zcl.CmdZoneStatusChangeNotification {
		return nil
	}
	n, err := zcl.ParseZoneStatusNotification(f.Payload)
	if err != nil {
		return nil
	}
	return doorWindowStatusEvents(ieee, nwk, ep, cluster, n.Status)
}

// Flood status helpers.
func floodStatusEvents(ieee ezsp.EUI64, nwk uint16, ep byte, cluster uint16, status uint16) []Event {
	st := zcl.ZoneStatus(status)
	base := Event{IEEE: ieee, NWK: nwk, Endpoint: ep, Cluster: cluster}
	add := func(key string, value any) Event {
		e := base
		e.Key, e.Value = key, value
		return e
	}
	return []Event{
		add("water_leak", st.Alarm1()),
		add("tamper", st.Tamper()),
		add("battery_low", st.BatteryLow()),
		add("trouble", st.Trouble()),
	}
}

func floodFromReport(ieee ezsp.EUI64, nwk uint16, ep byte, cluster uint16, f zcl.Frame, reps []zcl.AttributeReport) []Event {
	switch cluster {
	case zcl.ClusterIASZone:
		var out []Event
		for _, r := range reps {
			if r.ID != zcl.AttrZoneStatus {
				continue
			}
			if v, ok := r.Uint(); ok {
				out = append(out, floodStatusEvents(ieee, nwk, ep, cluster, uint16(v))...)
			}
		}
		return out
	case zcl.ClusterPowerConfig:
		return batteryReportEvents(ieee, nwk, ep, cluster, reps)
	}
	return nil
}

func floodFromIASZone(ieee ezsp.EUI64, nwk uint16, ep byte, cluster uint16, f zcl.Frame) []Event {
	if cluster != zcl.ClusterIASZone || f.Command != zcl.CmdZoneStatusChangeNotification {
		return nil
	}
	n, err := zcl.ParseZoneStatusNotification(f.Payload)
	if err != nil {
		return nil
	}
	return floodStatusEvents(ieee, nwk, ep, cluster, n.Status)
}

// BLU Button Tough 1 ZB helpers.
func buttonPressAction(ep byte, long bool) string {
	var base string
	switch ep {
	case 1:
		base = "single"
	case 2:
		base = "double"
	case 3:
		base = "triple"
	default:
		base = fmt.Sprintf("button_%d", ep)
	}
	if long {
		base += "_long"
	}
	return base
}

func buttonFromCommand(ieee ezsp.EUI64, nwk uint16, ep byte, cluster uint16, f zcl.Frame) []Event {
	base := Event{IEEE: ieee, NWK: nwk, Endpoint: ep, Cluster: cluster}
	var out []Event
	add := func(key string, value any) {
		e := base
		e.Key, e.Value = key, value
		out = append(out, e)
	}
	switch cluster {
	case zcl.ClusterOnOff:
		if f.Command != zcl.CmdToggle {
			return nil
		}
		add("action", buttonPressAction(ep, false))
		add("command", "toggle")
		add("button", int(ep))
	case zcl.ClusterScenes:
		if f.Command != zcl.CmdSceneRecall {
			return nil
		}
		add("action", buttonPressAction(ep, true))
		add("command", "recall_scene")
		add("button", int(ep))
		if len(f.Payload) >= 2 {
			scene := int(binary.LittleEndian.Uint16(f.Payload[0:2]))
			add("scene", scene)
			add("scene_id", scene)
		}
		if len(f.Payload) >= 4 {
			add("transition_time", int(binary.LittleEndian.Uint16(f.Payload[2:4])))
		}
	case zcl.ClusterLevelControl:
		if f.Command != zcl.CmdStep || len(f.Payload) < 1 {
			return nil
		}
		mode := f.Payload[0]
		direction := "up"
		if mode != 0 {
			direction = "down"
		}
		add("action", "step_"+direction)
		add("command", "step")
		add("button", int(ep))
		add("step_mode", int(mode))
		add("step_direction", direction)
		if len(f.Payload) >= 2 {
			add("step_size", int(f.Payload[1]))
			add("level_step", int(f.Payload[1]))
		}
		if len(f.Payload) >= 4 {
			add("transition_time", int(binary.LittleEndian.Uint16(f.Payload[2:4])))
		}
	default:
		return nil
	}
	return out
}

func buttonFromReport(ieee ezsp.EUI64, nwk uint16, ep byte, cluster uint16, f zcl.Frame, reps []zcl.AttributeReport) []Event {
	if cluster == zcl.ClusterPowerConfig {
		return batteryReportEvents(ieee, nwk, ep, cluster, reps)
	}
	return nil
}

// H&T sensor helpers.
func shellyHTFromReport(ieee ezsp.EUI64, nwk uint16, ep byte, cluster uint16, f zcl.Frame, reps []zcl.AttributeReport) []Event {
	switch cluster {
	case zcl.ClusterTemperature, zcl.ClusterHumidity:
		return sensorReportEvents(ieee, nwk, ep, cluster, reps)
	case zcl.ClusterPowerConfig:
		return batteryReportEvents(ieee, nwk, ep, cluster, reps)
	case ClusterShellyLightLevel:
		return shellyLightLevelEvents(ieee, nwk, ep, cluster, reps)
	}
	return nil
}

// shellyLightLevelAfterInterview binds and configures reporting for the custom
// Shelly light-level cluster on any endpoint that exposes it.
func shellyLightLevelAfterInterview(ctx context.Context, h Hooks, rec device.Record) error {
	coord, err := h.CoordinatorEUI64(ctx)
	if err != nil {
		return err
	}
	ieee, err := rec.EUI64()
	if err != nil {
		return err
	}
	nwk, err := rec.NWKAddr()
	if err != nil {
		return err
	}
	for _, ep := range rec.Endpoints {
		has := false
		for _, c := range ep.InClusters {
			if c == ClusterShellyLightLevel {
				has = true
				break
			}
		}
		if !has {
			continue
		}
		_ = h.Bind(ctx, ieee, ep.ID, ClusterShellyLightLevel, coord, zcl.LocalHAEndpoint)
		entry := zcl.ConfigureReportingEntry(AttrShellyLightLevel, zcl.TypeUint8, 60, 900, []byte{1})
		_ = h.ConfigureReporting(ctx, nwk, ep.ID, ClusterShellyLightLevel, entry)
	}
	return nil
}

// shellyButtonAfterInterview binds the button client clusters on every
// endpoint to the coordinator so incoming C->S commands are delivered.
func shellyButtonAfterInterview(ctx context.Context, h Hooks, rec device.Record) error {
	coord, err := h.CoordinatorEUI64(ctx)
	if err != nil {
		return err
	}
	ieee, err := rec.EUI64()
	if err != nil {
		return err
	}
	for _, ep := range rec.Endpoints {
		_ = h.Bind(ctx, ieee, ep.ID, zcl.ClusterOnOff, coord, zcl.LocalHAEndpoint)
		_ = h.Bind(ctx, ieee, ep.ID, zcl.ClusterScenes, coord, zcl.LocalHAEndpoint)
		if ep.ID == 1 {
			_ = h.Bind(ctx, ieee, ep.ID, zcl.ClusterLevelControl, coord, zcl.LocalHAEndpoint)
		}
	}
	return nil
}

// ShellyBLUHTDisplay is a converter for Shelly BLU H&T Display ZB (SBHT-103C).
// It decodes standard temperature/humidity/battery plus the manufacturer
// light_level cluster.
var ShellyBLUHTDisplay = Definition{
	Manufacturer:   "Shelly",
	Model:          "SBHT-103C",
	FromReport:     shellyHTFromReport,
	AfterInterview: shellyLightLevelAfterInterview,
}

// ShellyBLUHT is a converter for Shelly BLU H&T ZB (SBHT-203C).
var ShellyBLUHT = Definition{
	Manufacturer: "Shelly",
	Model:        "SBHT-203C",
	FromReport:   shellyHTFromReport,
}

// ShellyBLUDoorWindowMini is a converter for Shelly BLU Door/Window Mini ZB
// (SBDW-203C): 3-state contact/tilt via IAS Zone plus light level.
var ShellyBLUDoorWindowMini = Definition{
	Manufacturer:   "Shelly",
	Model:          "SBDW-203C",
	FromReport:     doorWindowFromReport,
	FromCommand:    doorWindowFromIASZone,
	FromIASZone:    doorWindowFromIASZone,
	AfterInterview: shellyLightLevelAfterInterview,
}

// ShellyBLUDoorWindow is a converter for Shelly BLU Door/Window ZB
// (SBDW-103C): 3-state contact/tilt via IAS Zone plus light level.
var ShellyBLUDoorWindow = Definition{
	Manufacturer:   "Shelly",
	Model:          "SBDW-103C",
	FromReport:     doorWindowFromReport,
	FromCommand:    doorWindowFromIASZone,
	FromIASZone:    doorWindowFromIASZone,
	AfterInterview: shellyLightLevelAfterInterview,
}

// ShellyFloodGen4 is a converter for Shelly Flood Gen4 (S4SN-0071A, Zigbee
// mode): water leak, tamper, battery low and trouble from IAS Zone plus
// battery percentage from Power Config.
var ShellyFloodGen4 = Definition{
	Manufacturer: "Shelly",
	Model:        "S4SN-0071A",
	FromReport:   floodFromReport,
	FromCommand:  floodFromIASZone,
	FromIASZone:  floodFromIASZone,
}

// ShellyFloodSGen4 is a converter for Shelly Flood S Gen4 (S4SN-0071Z,
// Zigbee mode).
var ShellyFloodSGen4 = Definition{
	Manufacturer: "Shelly",
	Model:        "S4SN-0071Z",
	FromReport:   floodFromReport,
	FromCommand:  floodFromIASZone,
	FromIASZone:  floodFromIASZone,
}

// ShellyBLUButtonTough1 is a converter for Shelly BLU Button Tough 1 ZB
// (SBBT-102C): decodes C->S On/Off, Scenes and Level Control button commands
// across endpoints 1-3 plus Power Config battery percentage.
var ShellyBLUButtonTough1 = Definition{
	Manufacturer:   "Shelly",
	Model:          "SBBT-102C",
	FromReport:     buttonFromReport,
	FromCommand:    buttonFromCommand,
	AfterInterview: shellyButtonAfterInterview,
}

func withModel(d Definition, model string) Definition {
	d.Model = model
	return d
}

// DefaultRegistry returns built-in converters.
func DefaultRegistry() *Registry {
	defs := []Definition{
		ShellyBLUHTDisplay,
		ShellyBLUHT,
		ShellyBLUDoorWindowMini,
		ShellyBLUDoorWindow,
		ShellyFloodGen4,
		ShellyFloodSGen4,
		ShellyBLUButtonTough1,
		// Also accept the Basic cluster model strings reported by some
		// firmware revisions / white-label variants.
		withModel(ShellyBLUHTDisplay, "BLU H&T Display ZB"),
		withModel(ShellyBLUHT, "BLU H&T ZB"),
		withModel(ShellyBLUDoorWindow, "BLU DoorWindow ZB"),
		withModel(ShellyBLUDoorWindowMini, "BLU DoorWindow Mini ZB"),
		withModel(ShellyBLUButtonTough1, "BLU Button Tough 1 ZB"),
		withModel(ShellyFloodGen4, "Flood"),
		withModel(ShellyFloodSGen4, "Flood S"),
		withModel(ShellyFloodGen4, "Flood Gen 4"),
		withModel(ShellyFloodSGen4, "Flood S Gen 4"),
		withModel(ShellyFloodGen4, "Flood Gen4"),
		withModel(ShellyFloodSGen4, "Flood S Gen4"),
	}
	return NewRegistry(defs...)
}

// Aliases for callers that prefer shorter converter names.
var (
	ShellyFlood               = ShellyFloodGen4
	ShellyFloodS              = ShellyFloodSGen4
	ShellyDoorWindow          = ShellyBLUDoorWindow
	ShellyDoorWindowMini      = ShellyBLUDoorWindowMini
	ShellyButtonTough1        = ShellyBLUButtonTough1
	ShellyBLUHTZB             = ShellyBLUHT
	ShellyBLUDoorWindowZB     = ShellyBLUDoorWindow
	ShellyBLUDoorWindowMiniZB = ShellyBLUDoorWindowMini
	ShellyBLUButtonTough1ZB   = ShellyBLUButtonTough1
	ShellyBLUHTDisplayZB      = ShellyBLUHTDisplay
)

// MatchIASZone resolves a converter using the manufacturer/model first and
// falls back to the device's IAS Zone type when the model ID is unknown
// (notably Shelly Flood Gen4/S firmware variants that only advertise a
// water-sensor zone).
func (r *Registry) MatchIASZone(mfr, model string, zoneType uint16) (Definition, bool) {
	if d, ok := r.Match(mfr, model); ok {
		return d, true
	}
	if !equalFold(mfr, "Shelly") {
		return Definition{}, false
	}
	lower := strings.ToLower(model)
	if zoneType == zcl.ZoneTypeWaterSensor || strings.Contains(lower, "flood") || strings.Contains(lower, "s4sn") {
		return ShellyFloodGen4, true
	}
	if zoneType == zcl.ZoneTypeDoorWindow || strings.Contains(lower, "doorwindow") || strings.Contains(lower, "sbdw") {
		return ShellyBLUDoorWindow, true
	}
	if strings.Contains(lower, "button") || strings.Contains(lower, "sbbt") {
		return ShellyBLUButtonTough1, true
	}
	if strings.Contains(lower, "h&t") || strings.Contains(lower, "sbht") {
		return ShellyBLUHT, true
	}
	return Definition{}, false
}
