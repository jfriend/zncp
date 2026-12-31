// Package converter provides a device-quirk framework on top of generic ZCL.
//
// Standard clusters (OnOff, Level, Temperature, Humidity, Power Config) are
// handled by the host without a converter. Converters add manufacturer-specific
// clusters and post-interview setup.
package converter

import (
	"context"
	"fmt"
	"sync/atomic"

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

// registrySnapshot is an immutable definition set. Writers build a
// new snapshot and swap it in atomically; readers only ever observe
// a whole old or whole new set, never a partial one (#20).
type registrySnapshot struct {
	builtins []Definition
	admin    []Definition
}

// Registry holds converter definitions in two layers: built-ins
// (shipped Go definitions) and admin definitions (supplied at
// runtime, e.g. built from data by ADR-0028 plugins). Match searches
// the admin layer first, so an admin definition replaces a built-in
// for the same manufacturer/model; removing the admin definition
// (ReplaceAdmin) brings the built-in back. The zero value is an
// empty registry. Safe for concurrent use.
type Registry struct {
	snap atomic.Pointer[registrySnapshot]
}

func NewRegistry(defs ...Definition) *Registry {
	r := &Registry{}
	r.snap.Store(&registrySnapshot{builtins: append([]Definition(nil), defs...)})
	return r
}

func (r *Registry) current() *registrySnapshot {
	if s := r.snap.Load(); s != nil {
		return s
	}
	return &registrySnapshot{}
}

// swap atomically installs next built on top of the current snapshot.
func (r *Registry) swap(mutate func(*registrySnapshot)) {
	for {
		old := r.current()
		next := &registrySnapshot{
			builtins: append([]Definition(nil), old.builtins...),
			admin:    append([]Definition(nil), old.admin...),
		}
		mutate(next)
		if r.snap.CompareAndSwap(old, next) {
			return
		}
		// Lost a race with another writer (or the zero-value path
		// where old is a fresh empty snapshot): retry on the latest.
		if r.snap.Load() == nil {
			if r.snap.CompareAndSwap(nil, next) {
				return
			}
		}
	}
}

// Register appends a built-in definition. Existing callers'
// behaviour is unchanged: Match returns the first match in
// registration order within the built-in layer.
func (r *Registry) Register(d Definition) {
	r.swap(func(s *registrySnapshot) { s.builtins = append(s.builtins, d) })
}

// RegisterAdmin appends an administrator-supplied definition, which
// Match prefers over any built-in for the same manufacturer/model.
func (r *Registry) RegisterAdmin(d Definition) {
	r.swap(func(s *registrySnapshot) { s.admin = append(s.admin, d) })
}

// Replace atomically replaces the built-in definitions, keeping the
// admin layer. Concurrent Match calls see either the old or the new
// built-in set, never a mixture.
func (r *Registry) Replace(defs ...Definition) {
	r.swap(func(s *registrySnapshot) { s.builtins = append([]Definition(nil), defs...) })
}

// ReplaceAdmin atomically replaces the admin definitions, keeping
// the built-ins. ReplaceAdmin() with no arguments removes every
// admin definition, restoring built-in matching.
func (r *Registry) ReplaceAdmin(defs ...Definition) {
	r.swap(func(s *registrySnapshot) { s.admin = append([]Definition(nil), defs...) })
}

// ReplaceAll atomically replaces both layers in a single swap: the
// supported way for a running host's owner to rebuild its registry
// beside the old one and swap it in without restarting (#20).
func (r *Registry) ReplaceAll(builtins, admin []Definition) {
	r.swap(func(s *registrySnapshot) {
		s.builtins = append([]Definition(nil), builtins...)
		s.admin = append([]Definition(nil), admin...)
	})
}

// Definitions returns a snapshot copy of all definitions in match
// order: admin definitions first, then built-ins.
func (r *Registry) Definitions() []Definition {
	s := r.current()
	out := make([]Definition, 0, len(s.admin)+len(s.builtins))
	out = append(out, s.admin...)
	out = append(out, s.builtins...)
	return out
}

func (r *Registry) Match(mfr, model string) (Definition, bool) {
	s := r.current()
	for _, layer := range [][]Definition{s.admin, s.builtins} {
		for _, d := range layer {
			if equalFold(d.Manufacturer, mfr) && equalFold(d.Model, model) {
				return d, true
			}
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
