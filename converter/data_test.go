package converter

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/jfriend/zncp/device"
	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/zcl"
)

func sampleDataDefinition() DataDefinition {
	return DataDefinition{
		Manufacturer: "ACME",
		Model:        "TS-01",
		Clusters: []ClusterDefinition{{
			ManufacturerCode: 0x1490,
			ID:               0xfc01,
			Name:             "acmeCustom",
			Attributes: []ClusterAttribute{
				{ID: 0, Name: "lightLevel", Type: "enum8", Values: map[string]string{"0": "dark", "1": "twilight", "2": "bright"}},
				{ID: 1, Name: "probeTemp", Type: "uint16", Scale: 0.01, Unit: "°C"},
			},
		}},
		States: []QuirkState{
			{
				State: "light_level", Cluster: 0xfc01, Attribute: 0,
				Reporting: &ReportingConfig{Type: "uint8", MinInterval: 60, MaxInterval: 900, ReportableChange: 1},
			},
			{State: "probe_temp", Cluster: 0xfc01, Attribute: 1},
			// Standard cluster (not bundled) state: allowed.
			{State: "temperature", Cluster: zcl.ClusterTemperature, Attribute: zcl.AttrMeasuredValue},
		},
	}
}

func TestDataDefinitionDecode(t *testing.T) {
	dd := sampleDataDefinition()
	def, err := NewDataDefinition(dd)
	if err != nil {
		t.Fatal(err)
	}
	if def.Manufacturer != "ACME" || def.Model != "TS-01" || def.FromReport == nil || def.AfterInterview == nil {
		t.Fatalf("def %+v", def)
	}
	eui, _ := ezsp.ParseEUI64("00124b00abcdef01")

	reps := []zcl.AttributeReport{
		{ID: 0, Type: zcl.TypeEnum8, Data: []byte{2}},
		{ID: 1, Type: zcl.TypeUint16, Data: binary.LittleEndian.AppendUint16(nil, 2345)},
		{ID: 9, Type: zcl.TypeUint8, Data: []byte{7}}, // unmapped: no event
	}
	ev := def.FromReport(eui, 0x1234, 1, 0xfc01, zcl.Frame{}, reps)
	if len(ev) != 2 {
		t.Fatalf("events %+v", ev)
	}
	if ev[0].Key != "light_level" || ev[0].Value != "bright" || ev[0].IEEE != eui {
		t.Fatalf("light_level %+v", ev[0])
	}
	fv, isFloat := ev[1].Value.(float64)
	if ev[1].Key != "probe_temp" || !isFloat || fv < 23.44 || fv > 23.46 || ev[1].Unit != "°C" {
		t.Fatalf("probe_temp %+v", ev[1])
	}

	// Endpoint filtering: endpoint-0 state matches any endpoint.
	stDD := dd
	stDD.States = []QuirkState{{State: "only_ep2", Cluster: 0xfc01, Attribute: 0, Endpoint: 2}}
	stDef, err := NewDataDefinition(stDD)
	if err != nil {
		t.Fatal(err)
	}
	if got := stDef.FromReport(eui, 1, 1, 0xfc01, zcl.Frame{}, reps[:1]); len(got) != 0 {
		t.Fatalf("ep1 should not match: %+v", got)
	}
	if got := stDef.FromReport(eui, 1, 2, 0xfc01, zcl.Frame{}, reps[:1]); len(got) != 1 {
		t.Fatalf("ep2 should match: %+v", got)
	}
}

func TestDataDefinitionInvalidRejected(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(dd *DataDefinition)
	}{
		{"missing manufacturer", func(dd *DataDefinition) { dd.Manufacturer = "" }},
		{"missing model", func(dd *DataDefinition) { dd.Model = "" }},
		{"no states", func(dd *DataDefinition) { dd.States = nil }},
		{"duplicate state", func(dd *DataDefinition) { dd.States = append(dd.States, dd.States[0]) }},
		{"missing state name", func(dd *DataDefinition) { dd.States[0].State = "" }},
		{"unknown attr type", func(dd *DataDefinition) { dd.Clusters[0].Attributes[0].Type = "frobnicator" }},
		{"negative scale", func(dd *DataDefinition) { dd.Clusters[0].Attributes[1].Scale = -1 }},
		{"duplicate cluster", func(dd *DataDefinition) {
			c := dd.Clusters[0]
			dd.Clusters = append(dd.Clusters, c)
		}},
		{"duplicate attribute", func(dd *DataDefinition) {
			a := dd.Clusters[0].Attributes[0]
			dd.Clusters[0].Attributes = append(dd.Clusters[0].Attributes, a)
		}},
		{"cross-ref missing attribute", func(dd *DataDefinition) { dd.States[1].Attribute = 0x7777 }},
		{"reporting min>max", func(dd *DataDefinition) { dd.States[0].Reporting.MinInterval = 1000 }},
		{"reporting unknown type", func(dd *DataDefinition) { dd.States[0].Reporting.Type = "frobnicator" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dd := sampleDataDefinition()
			tc.mutate(&dd)
			if _, err := NewDataDefinition(dd); err == nil {
				t.Fatal("invalid definition accepted")
			}
		})
	}
}

func TestRegisterDataDefinitionLeavesRegistryIntactOnError(t *testing.T) {
	r := NewRegistry(markerDef("ACME", "KEEP", "keep"))
	before := len(r.Definitions())

	bad := sampleDataDefinition()
	bad.States[1].Attribute = 0x7777 // cross-reference failure
	if err := r.RegisterAdminDataDefinition(bad); err == nil {
		t.Fatal("invalid admin data definition accepted")
	}
	if err := r.RegisterDataDefinition(bad); err == nil {
		t.Fatal("invalid data definition accepted")
	}
	if got := len(r.Definitions()); got != before {
		t.Fatalf("registry changed by rejected definitions: %d -> %d", before, got)
	}
	d, ok := r.Match("ACME", "KEEP")
	if !ok || reportKey(t, d) != "keep" {
		t.Fatalf("existing definition disturbed: %+v ok=%v", d, ok)
	}

	// Valid admin data definition wins over a built-in for same model.
	r.Replace(markerDef("ACME", "TS-01", "builtin"))
	if err := r.RegisterAdminDataDefinition(sampleDataDefinition()); err != nil {
		t.Fatal(err)
	}
	d, ok = r.Match("ACME", "TS-01")
	if !ok {
		t.Fatal("data definition not matched")
	}
	eui, _ := ezsp.ParseEUI64("00124b00abcdef01")
	ev := d.FromReport(eui, 1, 1, 0xfc01, zcl.Frame{}, []zcl.AttributeReport{{ID: 0, Type: zcl.TypeEnum8, Data: []byte{0}}})
	if len(ev) != 1 || ev[0].Value != "dark" {
		t.Fatalf("admin data decode %+v", ev)
	}
}

type stubHooks struct {
	coord       ezsp.EUI64
	binds       int
	lastEntry   []byte
	lastCluster uint16
	lastEP      byte
	configures  int
}

func (s *stubHooks) ConfigureReporting(_ context.Context, _ uint16, ep byte, cluster uint16, entries ...[]byte) error {
	s.configures++
	s.lastEP = ep
	s.lastCluster = cluster
	if len(entries) > 0 {
		s.lastEntry = append([]byte(nil), entries[0]...)
	}
	return nil
}
func (s *stubHooks) WriteAttributes(_ context.Context, _ uint16, _ byte, _ uint16, _ ...zcl.WriteAttr) error {
	return nil
}
func (s *stubHooks) Bind(_ context.Context, _ ezsp.EUI64, _ byte, _ uint16, _ ezsp.EUI64, _ byte) error {
	s.binds++
	return nil
}
func (s *stubHooks) CoordinatorEUI64(_ context.Context) (ezsp.EUI64, error) { return s.coord, nil }

func TestDataDefinitionAfterInterviewReporting(t *testing.T) {
	def, err := NewDataDefinition(sampleDataDefinition())
	if err != nil {
		t.Fatal(err)
	}
	coord, _ := ezsp.ParseEUI64("00124b0000000001")
	ieee, _ := ezsp.ParseEUI64("00124b00abcdef01")
	rec := device.Record{
		IEEE: ieee.Hex(), NWK: "1234",
		Endpoints: []device.Endpoint{{ID: 1, InClusters: []uint16{0xfc01}}},
	}
	h := &stubHooks{coord: coord}
	if err := def.AfterInterview(context.Background(), h, rec); err != nil {
		t.Fatal(err)
	}
	if h.binds != 1 || h.configures != 1 || h.lastEP != 1 || h.lastCluster != 0xfc01 {
		t.Fatalf("binds=%d configures=%d ep=%d cluster=%#04x", h.binds, h.configures, h.lastEP, h.lastCluster)
	}
	// Entry: direction(0) attr(0 LE) type(uint8=0x20) min(60) max(900) change(1).
	want := []byte{0x00, 0x00, 0x00, 0x20, 60, 0x00, 0x84, 0x03, 0x01}
	if len(h.lastEntry) != len(want) {
		t.Fatalf("entry %x want %x", h.lastEntry, want)
	}
	for i := range want {
		if h.lastEntry[i] != want[i] {
			t.Fatalf("entry %x want %x", h.lastEntry, want)
		}
	}
}

func TestDataDefinitionJSONRoundTrip(t *testing.T) {
	data, err := json.Marshal(sampleDataDefinition())
	if err != nil {
		t.Fatal(err)
	}
	var dd DataDefinition
	if err := json.Unmarshal(data, &dd); err != nil {
		t.Fatal(err)
	}
	def, err := NewDataDefinition(dd)
	if err != nil {
		t.Fatal(err)
	}
	eui, _ := ezsp.ParseEUI64("00124b00abcdef01")
	ev := def.FromReport(eui, 1, 1, 0xfc01, zcl.Frame{}, []zcl.AttributeReport{{ID: 0, Type: zcl.TypeEnum8, Data: []byte{1}}})
	if len(ev) != 1 || ev[0].Value != "twilight" {
		t.Fatalf("json round-trip decode %+v", ev)
	}
}
