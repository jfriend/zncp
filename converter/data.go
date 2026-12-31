package converter

import (
	"context"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"

	"github.com/jfriend/zncp/device"
	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/zcl"
)

type clusterAttrKey struct{ cluster, attr uint16 }

// DataDefinition is a converter definition supplied as data rather
// than Go functions (ADR-0028 §11.1, #20): manufacturer-specific
// cluster descriptions plus device-quirk state mappings. Convert it
// with NewDataDefinition, which validates it and returns an ordinary
// Definition; an invalid DataDefinition is rejected with an error
// and never enters a registry.
type DataDefinition struct {
	Manufacturer string              `json:"manufacturer"`
	Model        string              `json:"model"`
	Clusters     []ClusterDefinition `json:"clusters,omitempty"`
	States       []QuirkState        `json:"states"`
}

// ClusterDefinition describes one manufacturer-specific cluster:
// its manufacturer code and cluster id, a name, and its attributes.
type ClusterDefinition struct {
	ManufacturerCode uint16             `json:"manufacturer_code"`
	ID               uint16             `json:"id"`
	Name             string             `json:"name,omitempty"`
	Attributes       []ClusterAttribute `json:"attributes,omitempty"`
}

// ClusterAttribute describes one attribute of a ClusterDefinition.
type ClusterAttribute struct {
	ID   uint16 `json:"id"`
	Name string `json:"name,omitempty"`
	// Type is a ZCL data type name such as "uint8" or "enum8"
	// (see ZCLTypeByName). Empty means unknown.
	Type string `json:"type,omitempty"`
	// Scale multiplies the raw numeric value (e.g. 0.01 for a
	// centi-unit measurement). Zero or 1 means unscaled.
	Scale float64 `json:"scale,omitempty"`
	Unit  string  `json:"unit,omitempty"`
	// Values optionally labels raw unsigned values, e.g.
	// {"0":"dark","1":"twilight","2":"bright"} for an enum8.
	Values map[string]string `json:"values,omitempty"`
}

// QuirkState maps one cluster attribute to a state key. Endpoint 0
// matches any endpoint.
type QuirkState struct {
	State     string           `json:"state"`
	Cluster   uint16           `json:"cluster"`
	Attribute uint16           `json:"attribute"`
	Endpoint  byte             `json:"endpoint,omitempty"`
	Reporting *ReportingConfig `json:"reporting,omitempty"`
}

// ReportingConfig asks for report configuration after interview.
// Type is a ZCL type name; empty falls back to the matching
// cluster attribute's type, then uint8.
type ReportingConfig struct {
	Type             string `json:"type,omitempty"`
	MinInterval      uint16 `json:"min_interval,omitempty"`
	MaxInterval      uint16 `json:"max_interval,omitempty"`
	ReportableChange int64  `json:"reportable_change,omitempty"`
}

// ZCLTypeByName maps a ZCL data type name to its ZCL type byte.
func ZCLTypeByName(name string) (byte, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "bool", "boolean":
		return zcl.TypeBool, true
	case "bitmap8":
		return zcl.TypeBitmap8, true
	case "bitmap16":
		return zcl.TypeBitmap16, true
	case "bitmap32":
		return zcl.TypeBitmap32, true
	case "uint8":
		return zcl.TypeUint8, true
	case "uint16":
		return zcl.TypeUint16, true
	case "uint24":
		return zcl.TypeUint24, true
	case "uint32":
		return zcl.TypeUint32, true
	case "int8":
		return zcl.TypeInt8, true
	case "int16":
		return zcl.TypeInt16, true
	case "int24":
		return zcl.TypeInt24, true
	case "int32":
		return zcl.TypeInt32, true
	case "enum8":
		return zcl.TypeEnum8, true
	case "enum16":
		return zcl.TypeEnum16, true
	case "string":
		return zcl.TypeString, true
	case "octet_string", "octetstring":
		return zcl.TypeOctetString, true
	case "utc":
		return zcl.TypeUTC, true
	case "ieee_address", "ieee", "eui64":
		return zcl.TypeIEEEAddress, true
	default:
		return 0, false
	}
}

func typeWidth(t byte) int {
	switch t {
	case zcl.TypeBool, zcl.TypeBitmap8, zcl.TypeUint8, zcl.TypeInt8, zcl.TypeEnum8:
		return 1
	case zcl.TypeBitmap16, zcl.TypeUint16, zcl.TypeInt16, zcl.TypeEnum16:
		return 2
	case zcl.TypeUint24, zcl.TypeInt24:
		return 3
	case zcl.TypeBitmap32, zcl.TypeUint32, zcl.TypeInt32, zcl.TypeUTC:
		return 4
	default:
		return 1
	}
}

// encodeReportableChange renders a numeric reportable-change value
// at the width of the attribute's ZCL type.
func encodeReportableChange(t byte, v int64) []byte {
	switch typeWidth(t) {
	case 2:
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], uint16(v))
		return b[:]
	case 3:
		u := uint32(v)
		return []byte{byte(u), byte(u >> 8), byte(u >> 16)}
	case 4:
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(v))
		return b[:]
	default:
		return []byte{byte(v)}
	}
}

// NewDataDefinition validates dd and builds the equivalent
// data-driven Definition. Validation rejects (among others):
// missing manufacturer/model/states, duplicate states, duplicate
// clusters or attributes, unknown type names, negative scales, and
// states referencing a bundled cluster attribute that the bundle
// does not define. States referencing clusters not bundled at all
// (standard clusters) are allowed.
func NewDataDefinition(dd DataDefinition) (Definition, error) {
	if strings.TrimSpace(dd.Manufacturer) == "" {
		return Definition{}, fmt.Errorf("converter: data definition missing manufacturer")
	}
	if strings.TrimSpace(dd.Model) == "" {
		return Definition{}, fmt.Errorf("converter: data definition missing model")
	}
	if len(dd.States) == 0 {
		return Definition{}, fmt.Errorf("converter: data definition for %s/%s has no states", dd.Manufacturer, dd.Model)
	}

	// Index bundled cluster attributes for cross-reference checks
	// and decode-time metadata (scale/unit/labels).
	attrs := make(map[clusterAttrKey]ClusterAttribute)
	bundledClusters := make(map[uint16]bool)
	seenClusters := make(map[[2]uint16]bool)
	for ci, cl := range dd.Clusters {
		ck := [2]uint16{cl.ManufacturerCode, cl.ID}
		if seenClusters[ck] {
			return Definition{}, fmt.Errorf("converter: clusters[%d]: duplicate cluster 0x%04x/0x%04x", ci, cl.ManufacturerCode, cl.ID)
		}
		seenClusters[ck] = true
		bundledClusters[cl.ID] = true
		seenAttrs := make(map[uint16]bool)
		for ai, a := range cl.Attributes {
			if seenAttrs[a.ID] {
				return Definition{}, fmt.Errorf("converter: clusters[%d].attributes[%d]: duplicate attribute 0x%04x", ci, ai, a.ID)
			}
			seenAttrs[a.ID] = true
			if a.Type != "" {
				if _, ok := ZCLTypeByName(a.Type); !ok {
					return Definition{}, fmt.Errorf("converter: clusters[%d].attributes[%d]: unknown type %q", ci, ai, a.Type)
				}
			}
			if a.Scale < 0 {
				return Definition{}, fmt.Errorf("converter: clusters[%d].attributes[%d]: negative scale %v", ci, ai, a.Scale)
			}
			attrs[clusterAttrKey{cl.ID, a.ID}] = a
		}
	}

	seenStates := make(map[string]bool)
	hasReporting := false
	for si, st := range dd.States {
		if strings.TrimSpace(st.State) == "" {
			return Definition{}, fmt.Errorf("converter: states[%d]: missing state name", si)
		}
		if seenStates[st.State] {
			return Definition{}, fmt.Errorf("converter: states[%d]: duplicate state %q", si, st.State)
		}
		seenStates[st.State] = true
		if bundledClusters[st.Cluster] {
			if _, ok := attrs[clusterAttrKey{st.Cluster, st.Attribute}]; !ok {
				return Definition{}, fmt.Errorf("converter: states[%d]: attribute 0x%04x is not defined in cluster 0x%04x", si, st.Attribute, st.Cluster)
			}
		}
		if st.Reporting != nil {
			hasReporting = true
			if st.Reporting.Type != "" {
				if _, ok := ZCLTypeByName(st.Reporting.Type); !ok {
					return Definition{}, fmt.Errorf("converter: states[%d].reporting: unknown type %q", si, st.Reporting.Type)
				}
			}
			if st.Reporting.MaxInterval != 0 && st.Reporting.MinInterval > st.Reporting.MaxInterval {
				return Definition{}, fmt.Errorf("converter: states[%d].reporting: min_interval %d exceeds max_interval %d", si, st.Reporting.MinInterval, st.Reporting.MaxInterval)
			}
		}
	}

	// Deep-copy the input so later caller mutation cannot change
	// the built definition.
	cp := dd
	cp.Clusters = append([]ClusterDefinition(nil), dd.Clusters...)
	for i := range cp.Clusters {
		cp.Clusters[i].Attributes = append([]ClusterAttribute(nil), dd.Clusters[i].Attributes...)
	}
	cp.States = append([]QuirkState(nil), dd.States...)
	for i := range cp.States {
		if dd.States[i].Reporting != nil {
			r := *dd.States[i].Reporting
			cp.States[i].Reporting = &r
		}
	}
	attrByKey := attrs

	def := Definition{
		Manufacturer: dd.Manufacturer,
		Model:        dd.Model,
		FromReport: func(ieee ezsp.EUI64, nwk uint16, ep byte, cluster uint16, _ zcl.Frame, reps []zcl.AttributeReport) []Event {
			return dataFromReport(cp, attrByKey, ieee, nwk, ep, cluster, reps)
		},
	}
	if hasReporting {
		def.AfterInterview = func(ctx context.Context, h Hooks, rec device.Record) error {
			return dataAfterInterview(ctx, h, rec, cp, attrByKey)
		}
	}
	return def, nil
}

func dataFromReport(dd DataDefinition, attrs map[clusterAttrKey]ClusterAttribute, ieee ezsp.EUI64, nwk uint16, ep byte, cluster uint16, reps []zcl.AttributeReport) []Event {
	var out []Event
	for _, rep := range reps {
		for _, st := range dd.States {
			if st.Cluster != cluster || st.Attribute != rep.ID {
				continue
			}
			if st.Endpoint != 0 && st.Endpoint != ep {
				continue
			}
			ev := Event{IEEE: ieee, NWK: nwk, Endpoint: ep, Cluster: cluster, Key: st.State}
			if meta, ok := attrs[clusterAttrKey{cluster, rep.ID}]; ok {
				ev.Unit = meta.Unit
				if len(meta.Values) > 0 {
					if v, ok := rep.Uint(); ok {
						if label, has := meta.Values[strconv.FormatUint(v, 10)]; has {
							ev.Value = label
							out = append(out, ev)
							continue
						}
					}
				}
				if meta.Scale != 0 && meta.Scale != 1 {
					if v, ok := rep.Int(); ok {
						ev.Value = float64(v) * meta.Scale
						out = append(out, ev)
						continue
					}
					if v, ok := rep.Uint(); ok {
						ev.Value = float64(v) * meta.Scale
						out = append(out, ev)
						continue
					}
				}
			}
			switch {
			case rep.Type == zcl.TypeBool:
				if v, ok := rep.Uint(); ok {
					ev.Value = v != 0
					out = append(out, ev)
				}
			case rep.Type == zcl.TypeString:
				if s, ok := rep.String(); ok {
					ev.Value = s
					out = append(out, ev)
				}
			default:
				if v, ok := rep.Int(); ok {
					ev.Value = v
					out = append(out, ev)
				} else if v, ok := rep.Uint(); ok {
					ev.Value = v
					out = append(out, ev)
				} else {
					ev.Value = rep.Data
					ev.Raw = true
					out = append(out, ev)
				}
			}
		}
	}
	return out
}

func dataAfterInterview(ctx context.Context, h Hooks, rec device.Record, dd DataDefinition, attrs map[clusterAttrKey]ClusterAttribute) error {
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
	bound := make(map[string]bool)
	boundKey := func(ep byte, cluster uint16) string {
		return fmt.Sprintf("%d/%04x", ep, cluster)
	}
	configured := make(map[string]bool)
	for _, st := range dd.States {
		if st.Reporting == nil {
			continue
		}
		// Resolve endpoints: the state's endpoint if set, otherwise
		// every recorded endpoint exposing the cluster.
		var eps []byte
		for _, ep := range rec.Endpoints {
			if st.Endpoint != 0 && ep.ID != st.Endpoint {
				continue
			}
			for _, c := range ep.InClusters {
				if c == st.Cluster {
					eps = append(eps, ep.ID)
					break
				}
			}
		}
		if len(eps) == 0 && st.Endpoint != 0 {
			eps = []byte{st.Endpoint}
		}
		typ := reportingType(st, attrs)
		for _, ep := range eps {
			bk := boundKey(ep, st.Cluster)
			if !bound[bk] {
				bound[bk] = true
				_ = h.Bind(ctx, ieee, ep, st.Cluster, coord, zcl.LocalHAEndpoint)
			}
			ck := fmt.Sprintf("%s/%04x", bk, st.Attribute)
			if configured[ck] {
				continue
			}
			configured[ck] = true
			entry := zcl.ConfigureReportingEntry(st.Attribute, typ,
				st.Reporting.MinInterval, st.Reporting.MaxInterval,
				encodeReportableChange(typ, st.Reporting.ReportableChange))
			_ = h.ConfigureReporting(ctx, nwk, ep, st.Cluster, entry)
		}
	}
	return nil
}

func reportingType(st QuirkState, attrs map[clusterAttrKey]ClusterAttribute) byte {
	if st.Reporting != nil && st.Reporting.Type != "" {
		if t, ok := ZCLTypeByName(st.Reporting.Type); ok {
			return t
		}
	}
	if meta, ok := attrs[clusterAttrKey{st.Cluster, st.Attribute}]; ok && meta.Type != "" {
		if t, ok := ZCLTypeByName(meta.Type); ok {
			return t
		}
	}
	return zcl.TypeUint8
}

// RegisterDataDefinition builds dd and appends it to the built-in
// layer. An invalid dd is rejected with an error and the registry
// is left unchanged.
func (r *Registry) RegisterDataDefinition(dd DataDefinition) error {
	def, err := NewDataDefinition(dd)
	if err != nil {
		return err
	}
	r.Register(def)
	return nil
}

// RegisterAdminDataDefinition builds dd and appends it to the admin
// layer (matched ahead of built-ins). An invalid dd is rejected
// with an error and the registry is left unchanged.
func (r *Registry) RegisterAdminDataDefinition(dd DataDefinition) error {
	def, err := NewDataDefinition(dd)
	if err != nil {
		return err
	}
	r.RegisterAdmin(def)
	return nil
}
