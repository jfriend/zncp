package ncp_test

import (
	"context"
	"testing"
	"time"

	"github.com/jfriend/zncp/converter"
	"github.com/jfriend/zncp/device"
	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/internal/fakencp"
	"github.com/jfriend/zncp/ncp"
	"github.com/jfriend/zncp/zcl"
)

// formHostWithRegistry builds a host over a caller-owned registry
// (no converters initially), mirroring formHostVersion.
func formHostWithRegistry(t *testing.T, reg *converter.Registry) (*ncp.Host, *fakencp.NCP) {
	t.Helper()
	fake := &fakencp.NCP{ProtocolVersion: 13}
	rw := fake.Pipe()
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	s, err := ncp.Open(ctx, rw, ncp.Options{DataDir: dir, Source: "zncp@test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.FormNetwork(ctx, ncp.FormOpts{Channel: 15}); err != nil {
		_ = s.Close()
		t.Fatal(err)
	}
	cat, err := device.Open(dir)
	if err != nil {
		_ = s.Close()
		t.Fatal(err)
	}
	h, err := ncp.StartHostWithOptions(ctx, s, cat, reg, ncp.HostOptions{})
	if err != nil {
		_ = s.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	return h, fake
}

func TestHostRegistryAtomicReplaceVisibleWhileRunning(t *testing.T) {
	reg := converter.NewRegistry()
	h, fake := formHostWithRegistry(t, reg)
	ctx := context.Background()

	sensor := fakencp.DefaultSensor()
	// Expose the manufacturer cluster so reporting setup can bind it.
	sensor.Endpoints[0].InClusters = append(sensor.Endpoints[0].InClusters, 0xfc01)
	fake.AddDevice(sensor)
	if _, err := h.Interview(ctx, sensor.EUI64); err != nil {
		t.Fatal(err)
	}

	report := func() ncp.Event {
		t.Helper()
		payload := zcl.Encode(zcl.Frame{
			Seq: 4, Command: zcl.CmdReportAttributes, DirectionToClient: true, DisableDefaultResp: true,
			Payload: reportAttr(0x0000, zcl.TypeEnum8, []byte{2}),
		})
		if err := fake.InjectIncoming(ezsp.IncomingMessage{
			Type: ezsp.InUnicast,
			APS: ezsp.APSFrame{
				ProfileID: ezsp.ProfileHA, ClusterID: 0xfc01,
				SourceEndpoint: 1, DestinationEndpoint: zcl.LocalHAEndpoint,
			},
			Sender: sensor.NWK, Contents: payload,
		}); err != nil {
			t.Fatal(err)
		}
		return waitEvent(t, h, ncp.EventReport, 3*time.Second)
	}

	// Before the swap: no data converter, so no light_level state.
	if ev := report(); hasAttr(ev.Attrs, "light_level", "bright") {
		t.Fatalf("light_level present before replace: %+v", ev.Attrs)
	}

	// Swap in a data-driven admin definition on the same registry
	// object the running host holds (ADR-0028 flow).
	def, err := converter.NewDataDefinition(converter.DataDefinition{
		Manufacturer: "TestCo",
		Model:        "TH-1",
		Clusters: []converter.ClusterDefinition{{
			ManufacturerCode: 0x1490, ID: 0xfc01, Name: "acmeCustom",
			Attributes: []converter.ClusterAttribute{
				{ID: 0, Name: "lightLevel", Type: "enum8", Values: map[string]string{"2": "bright"}},
			},
		}},
		States: []converter.QuirkState{{
			State: "light_level", Cluster: 0xfc01, Attribute: 0,
			Reporting: &converter.ReportingConfig{Type: "uint8", MinInterval: 60, MaxInterval: 900, ReportableChange: 1},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	// The host still points at the caller-owned registry.
	if h.Converters != reg {
		t.Fatal("host registry pointer changed")
	}
	reg.ReplaceAdmin(def)

	if ev := report(); !hasAttr(ev.Attrs, "light_level", "bright") {
		t.Fatalf("light_level missing after replace: %+v", ev.Attrs)
	}

	// Re-interview now runs the data definition's AfterInterview:
	// bind + configure reporting for the custom cluster must reach
	// the fake device without a host restart.
	before := len(fake.Sent())
	if _, err := h.Interview(ctx, sensor.EUI64); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, s := range fake.Sent()[before:] {
		if s.APS.ClusterID != 0xfc01 {
			continue
		}
		f, err := zcl.Parse(s.Contents)
		if err == nil && !f.ClusterSpecific && f.Command == zcl.CmdConfigureReporting {
			found = true
		}
	}
	if !found {
		t.Fatal("no configure-reporting for custom cluster after swap+re-interview")
	}

	// Removing the admin definition restores prior behaviour.
	reg.ReplaceAdmin()
	if ev := report(); hasAttr(ev.Attrs, "light_level", "bright") {
		t.Fatalf("light_level still present after admin removal: %+v", ev.Attrs)
	}
}
