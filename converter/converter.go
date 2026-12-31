// Package converter provides a device-quirk framework on top of generic ZCL.
//
// Standard clusters (OnOff, Level, Temperature, Humidity, Power Config) are
// handled by the host without a converter. Converters add manufacturer-specific
// clusters and post-interview setup.
package converter

import (
	"context"
	"fmt"
	"sync"

	"github.com/jfriend/zncp/device"
	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/zcl"
)

// Event is a decoded device update suitable for UIs / plugins.
type Event struct {
	IEEE     ezsp.EUI64
	NWK      uint16
	Endpoint byte
	Cluster  uint16
	Key      string
	Value    any
	Unit     string
	Raw      bool // true if this is an uninterpreted attribute
	// LastHopLQI (0-255) and LastHopRSSI (dBm) are the passive link
	// metrics of the frame that carried this report, stamped by the
	// host from EZSP incomingMessageHandler. They describe only the
	// final hop into the coordinator (#17).
	LastHopLQI  uint8
	LastHopRSSI int8
}

// Definition matches a manufacturer/model and optionally decodes extra clusters.
type Definition struct {
	Manufacturer string
	Model        string
	// FromReport may return extra events for manufacturer-specific reports.
	FromReport func(ieee ezsp.EUI64, nwk uint16, ep byte, cluster uint16, f zcl.Frame, reps []zcl.AttributeReport) []Event
	// FromCommand may return extra events for incoming cluster-specific commands.
	FromCommand func(ieee ezsp.EUI64, nwk uint16, ep byte, cluster uint16, f zcl.Frame) []Event
	// OnCommand is an alias for FromCommand.
	OnCommand func(ieee ezsp.EUI64, nwk uint16, ep byte, cluster uint16, f zcl.Frame) []Event
	// FromIASZone may return extra events for incoming IAS Zone commands
	// (server-to-client status/enroll notifications and client-to-server
	// enroll responses).
	FromIASZone func(ieee ezsp.EUI64, nwk uint16, ep byte, cluster uint16, f zcl.Frame) []Event
	// AfterInterview may bind / configure quirks.
	AfterInterview func(ctx context.Context, h Hooks, rec device.Record) error
}

// Hooks are host operations converters may use after interview.
type Hooks interface {
	ConfigureReporting(ctx context.Context, nwk uint16, ep byte, cluster uint16, entries ...[]byte) error
	WriteAttributes(ctx context.Context, nwk uint16, ep byte, cluster uint16, records ...zcl.WriteAttr) error
	Bind(ctx context.Context, src ezsp.EUI64, srcEP byte, cluster uint16, dst ezsp.EUI64, dstEP byte) error
	CoordinatorEUI64(ctx context.Context) (ezsp.EUI64, error)
}

// Registry holds converter definitions.
type Registry struct {
	mu   sync.RWMutex
	defs []Definition
}

func NewRegistry(defs ...Definition) *Registry {
	r := &Registry{}
	r.defs = append(r.defs, defs...)
	return r
}

func (r *Registry) Register(d Definition) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.defs = append(r.defs, d)
}

func (r *Registry) Match(mfr, model string) (Definition, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, d := range r.defs {
		if equalFold(d.Manufacturer, mfr) && equalFold(d.Model, model) {
			return d, true
		}
	}
	return Definition{}, false
}

func equalFold(a, b string) bool {
	if len(a) != len(b) {
		// still allow case-insensitive compare via simple scan
	}
	if a == b {
		return true
	}
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

// DecodeStandard maps common ZCL reports to events.
func DecodeStandard(ieee ezsp.EUI64, nwk uint16, ep byte, cluster uint16, reps []zcl.AttributeReport) []Event {
	var out []Event
	for _, r := range reps {
		ev := Event{IEEE: ieee, NWK: nwk, Endpoint: ep, Cluster: cluster}
		switch cluster {
		case zcl.ClusterOnOff:
			if r.ID == zcl.AttrOnOff {
				if v, ok := r.Uint(); ok {
					ev.Key = "state"
					if v != 0 {
						ev.Value = "ON"
					} else {
						ev.Value = "OFF"
					}
					out = append(out, ev)
				}
			}
		case zcl.ClusterLevelControl:
			if r.ID == zcl.AttrCurrentLevel {
				if v, ok := r.Uint(); ok {
					ev.Key = "brightness"
					ev.Value = int(v)
					out = append(out, ev)
				}
			}
		case zcl.ClusterTemperature:
			if r.ID == zcl.AttrMeasuredValue {
				if v, ok := r.Int(); ok {
					ev.Key = "temperature"
					ev.Value = zcl.TemperatureCelsius(int16(v))
					ev.Unit = "°C"
					out = append(out, ev)
				}
			}
		case zcl.ClusterHumidity:
			if r.ID == zcl.AttrMeasuredValue {
				if v, ok := r.Uint(); ok {
					ev.Key = "humidity"
					ev.Value = zcl.HumidityPercent(uint16(v))
					ev.Unit = "%"
					out = append(out, ev)
				}
			}
		case zcl.ClusterPowerConfig:
			switch r.ID {
			case zcl.AttrBatteryPercentageRemaining:
				if v, ok := r.Uint(); ok {
					ev.Key = "battery"
					ev.Value = zcl.BatteryPercent(uint8(v))
					ev.Unit = "%"
					out = append(out, ev)
				}
			case zcl.AttrBatteryVoltage:
				if v, ok := r.Uint(); ok {
					ev.Key = "battery_voltage"
					ev.Value = zcl.BatteryVoltageVolts(uint8(v))
					ev.Unit = "V"
					out = append(out, ev)
				}
			}
		case zcl.ClusterIASZone:
			switch r.ID {
			case zcl.AttrZoneStatus:
				if v, ok := r.Uint(); ok {
					out = append(out, zoneStatusEvents(ev, uint16(v), 0, false)...)
				}
			case zcl.AttrZoneState, zcl.AttrZoneType, zcl.AttrZoneID:
				if v, ok := r.Uint(); ok {
					switch r.ID {
					case zcl.AttrZoneState:
						ev.Key = "zone_state"
					case zcl.AttrZoneType:
						ev.Key = "zone_type"
					case zcl.AttrZoneID:
						ev.Key = "zone_id"
					}
					ev.Value = int(v)
					out = append(out, ev)
				}
			default:
				ev.Key = fmt.Sprintf("attr_0x%04x", r.ID)
				if v, ok := r.Uint(); ok {
					ev.Value = v
				} else {
					ev.Value = r.Data
				}
				ev.Raw = true
				out = append(out, ev)
			}
		default:
			ev.Key = fmt.Sprintf("attr_0x%04x", r.ID)
			if v, ok := r.Uint(); ok {
				ev.Value = v
			} else if v, ok := r.Int(); ok {
				ev.Value = v
			} else if s, ok := r.String(); ok {
				ev.Value = s
			} else {
				ev.Value = r.Data
			}
			ev.Raw = true
			out = append(out, ev)
		}
	}
	return out
}

// DecodeStandardCommand maps common incoming cluster-specific commands to
// events. It handles server-to-client notifications (IAS Zone) and
// client-to-server button commands (OnOff, Scenes, Level Control).
func DecodeStandardCommand(ieee ezsp.EUI64, nwk uint16, ep byte, cluster uint16, f zcl.Frame) []Event {
	ev := Event{IEEE: ieee, NWK: nwk, Endpoint: ep, Cluster: cluster}
	switch cluster {
	case zcl.ClusterOnOff:
		switch f.Command {
		case zcl.CmdOff:
			ev.Key, ev.Value = "command", "off"
		case zcl.CmdOn:
			ev.Key, ev.Value = "command", "on"
		case zcl.CmdToggle:
			ev.Key, ev.Value = "command", "toggle"
		default:
			return nil
		}
		return []Event{ev}
	case zcl.ClusterLevelControl:
		switch f.Command {
		case zcl.CmdMoveToLevel, zcl.CmdMoveToLevelOnOff:
			if len(f.Payload) < 1 {
				return nil
			}
			ev.Key, ev.Value = "level", int(f.Payload[0])
		case zcl.CmdMove, zcl.CmdMoveOnOff:
			if len(f.Payload) < 2 {
				return nil
			}
			ev.Key, ev.Value = "level_move", int(f.Payload[1])
		case zcl.CmdStep, zcl.CmdStepOnOff:
			if len(f.Payload) < 2 {
				return nil
			}
			ev.Key, ev.Value = "level_step", int(f.Payload[1])
		case zcl.CmdStop, zcl.CmdStopOnOff:
			ev.Key, ev.Value = "level_stop", true
		default:
			return nil
		}
		return []Event{ev}
	case zcl.ClusterScenes:
		name, ok := sceneCommandName(f.Command, f.DirectionToClient)
		if !ok {
			return nil
		}
		ev.Key, ev.Value = "scene_command", name
		return []Event{ev}
	case zcl.ClusterIASZone:
		if f.Command == zcl.CmdZoneStatusChangeNotification &&
			(f.DirectionToClient || len(f.Payload) >= 4) {
			n, err := zcl.ParseZoneStatusNotification(f.Payload)
			if err != nil {
				return nil
			}
			return zoneStatusEvents(ev, n.Status, n.ZoneID, true)
		}
		if f.Command == zcl.CmdZoneEnrollRequest {
			req, err := zcl.ParseZoneEnrollRequest(f.Payload)
			if err != nil {
				return nil
			}
			ev.Key, ev.Value = "zone_enroll_request", int(req.ZoneType)
			return []Event{ev}
		}
		if f.Command == zcl.CmdZoneEnrollResponse &&
			(!f.DirectionToClient || len(f.Payload) == 2) {
			resp, err := zcl.ParseZoneEnrollResponse(f.Payload)
			if err != nil {
				return nil
			}
			ev.Key, ev.Value = "zone_enroll_response", int(resp.ZoneID)
			return []Event{ev}
		}
	}
	return nil
}

// zoneStatusEvents decodes the IAS Zone status bitmap into structured events.
func zoneStatusEvents(ev Event, status uint16, zoneID byte, includeZoneID bool) []Event {
	st := zcl.ZoneStatus(status)
	out := make([]Event, 0, 7)
	add := func(key string, value any) {
		e := ev
		e.Key, e.Value = key, value
		out = append(out, e)
	}
	add("zone_status", int(status))
	if includeZoneID {
		add("zone_id", int(zoneID))
	}
	add("alarm1", st.Alarm1())
	add("alarm2", st.Alarm2())
	add("tamper", st.Tamper())
	add("battery_low", st.BatteryLow())
	add("trouble", st.Trouble())
	return out
}

func sceneCommandName(cmd byte, toClient bool) (string, bool) {
	base := ""
	switch cmd {
	case zcl.CmdSceneAdd:
		base = "add_scene"
	case zcl.CmdSceneView:
		base = "view_scene"
	case zcl.CmdSceneRemove:
		base = "remove_scene"
	case zcl.CmdSceneRemoveAll:
		base = "remove_all_scenes"
	case zcl.CmdSceneStore:
		base = "store_scene"
	case zcl.CmdSceneRecall:
		base = "recall_scene"
	case zcl.CmdSceneGetMembership:
		base = "get_scene_membership"
	case zcl.CmdSceneEnhancedAdd:
		base = "enhanced_add_scene"
	case zcl.CmdSceneEnhancedView:
		base = "enhanced_view_scene"
	case zcl.CmdSceneCopy:
		base = "copy_scene"
	default:
		return "", false
	}
	if toClient {
		base += "_response"
	}
	return base, true
}
