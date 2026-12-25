package ncp_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	_ "time/tzdata"

	"github.com/jfriend/zncp/converter"
	"github.com/jfriend/zncp/device"
	"github.com/jfriend/zncp/ezsp"
	"github.com/jfriend/zncp/internal/fakencp"
	"github.com/jfriend/zncp/ncp"
	"github.com/jfriend/zncp/zcl"
	"github.com/jfriend/zncp/zdo"
)

func formHost(t *testing.T) (*ncp.Host, *fakencp.NCP) {
	t.Helper()
	return formHostVersion(t, 13)
}

func formHostVersion(t *testing.T, proto uint8) (*ncp.Host, *fakencp.NCP) {
	t.Helper()
	fake := &fakencp.NCP{ProtocolVersion: proto}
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
	h, err := ncp.StartHost(ctx, s, cat, converter.DefaultRegistry())
	if err != nil {
		_ = s.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	return h, fake
}

func TestHostInterviewOnOffAndReport(t *testing.T) {
	h, fake := formHost(t)
	ctx := context.Background()

	plug := fakencp.DefaultPlug()
	fake.AddDevice(plug)

	rec, err := h.Interview(ctx, plug.EUI64)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Manufacturer != "TestCo" || rec.Model != "PLUG-1" {
		t.Fatalf("identity: %+v", rec)
	}
	if len(h.Catalog.List()) != 1 {
		t.Fatalf("catalog size %d", len(h.Catalog.List()))
	}
	if _, err := os.Stat(filepath.Join(h.S.Dir.Path, device.FileName)); err != nil {
		t.Fatal(err)
	}

	if err := h.OnOff(ctx, plug.EUI64, zcl.CmdOff); err != nil {
		t.Fatal(err)
	}
	d, ok := fake.Device(plug.NWK)
	if !ok || d.Endpoints[0].OnOff {
		t.Fatal("expected off")
	}
	if err := h.OnOff(ctx, plug.EUI64, zcl.CmdOn); err != nil {
		t.Fatal(err)
	}
	d, ok = fake.Device(plug.NWK)
	if !ok || !d.Endpoints[0].OnOff {
		t.Fatal("expected on")
	}
}

func TestHostDimmerLevel(t *testing.T) {
	h, fake := formHost(t)
	ctx := context.Background()
	dim := fakencp.DefaultDimmer()
	fake.AddDevice(dim)
	if _, err := h.Interview(ctx, dim.EUI64); err != nil {
		t.Fatal(err)
	}
	if err := h.SetLevel(ctx, dim.EUI64, 42); err != nil {
		t.Fatal(err)
	}
	d, ok := fake.Device(dim.NWK)
	if !ok || d.Endpoints[0].Level != 42 {
		t.Fatalf("level %+v", d)
	}
}

func TestHostSensorReportAndShellyConverter(t *testing.T) {
	h, fake := formHost(t)
	ctx := context.Background()

	sensor := fakencp.DefaultSensor()
	fake.AddDevice(sensor)
	if _, err := h.Interview(ctx, sensor.EUI64); err != nil {
		t.Fatal(err)
	}

	payload := zcl.Encode(zcl.Frame{
		Seq: 9, Command: zcl.CmdReportAttributes, DirectionToClient: true, DisableDefaultResp: true,
		Payload: reportAttr(zcl.AttrMeasuredValue, zcl.TypeInt16, binary.LittleEndian.AppendUint16(nil, uint16(int16(2345)))),
	})
	if err := fake.InjectIncoming(ezsp.IncomingMessage{
		Type: ezsp.InUnicast,
		APS: ezsp.APSFrame{
			ProfileID: ezsp.ProfileHA, ClusterID: zcl.ClusterTemperature,
			SourceEndpoint: 1, DestinationEndpoint: zcl.LocalHAEndpoint,
		},
		Sender: sensor.NWK, Contents: payload,
	}); err != nil {
		t.Fatal(err)
	}
	ev := waitEvent(t, h, ncp.EventReport, 3*time.Second)
	if len(ev.Attrs) == 0 || ev.Attrs[0].Key != "temperature" {
		t.Fatalf("attrs %+v", ev.Attrs)
	}

	shelly := fakencp.ShellyDisplaySensor()
	fake.AddDevice(shelly)
	if _, err := h.Interview(ctx, shelly.EUI64); err != nil {
		t.Fatal(err)
	}
	payload = zcl.Encode(zcl.Frame{
		Seq: 3, Command: zcl.CmdReportAttributes, DirectionToClient: true, DisableDefaultResp: true,
		Payload: reportAttr(converter.AttrShellyLightLevel, zcl.TypeUint8, []byte{2}),
	})
	if err := fake.InjectIncoming(ezsp.IncomingMessage{
		Type: ezsp.InUnicast,
		APS: ezsp.APSFrame{
			ProfileID: ezsp.ProfileHA, ClusterID: converter.ClusterShellyLightLevel,
			SourceEndpoint: 1, DestinationEndpoint: zcl.LocalHAEndpoint,
		},
		Sender: shelly.NWK, Contents: payload,
	}); err != nil {
		t.Fatal(err)
	}
	ev = waitEvent(t, h, ncp.EventReport, 3*time.Second)
	found := false
	for _, a := range ev.Attrs {
		if a.Key == "light_level" && a.Value == "bright" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected shelly light_level: %+v", ev.Attrs)
	}
}

func TestHostPermitJoinAndLeave(t *testing.T) {
	h, fake := formHost(t)
	ctx := context.Background()
	if err := h.PermitJoin(ctx, 60); err != nil {
		t.Fatal(err)
	}
	plug := fakencp.DefaultPlug()
	fake.AddDevice(plug)
	if _, err := h.Interview(ctx, plug.EUI64); err != nil {
		t.Fatal(err)
	}
	if err := h.LeaveDevice(ctx, plug.EUI64, true); err != nil {
		t.Fatal(err)
	}
	if len(h.Catalog.List()) != 0 {
		t.Fatal("expected forget")
	}
}

func TestHostWriteAttributesRoundTrip(t *testing.T) {
	h, fake := formHost(t)
	ctx := context.Background()

	sensor := fakencp.DefaultSensor()
	fake.AddDevice(sensor)
	if _, err := h.Interview(ctx, sensor.EUI64); err != nil {
		t.Fatal(err)
	}
	coord, err := h.CoordinatorEUI64(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cie := zcl.WriteAttrEUI64(zcl.AttrIASCIEAddress, coord)
	level := zcl.WriteAttrUint8(0x0013, 2)
	if err := h.WriteAttributes(ctx, sensor.NWK, 1, zcl.ClusterIASZone, cie, level); err != nil {
		t.Fatal(err)
	}
	d, ok := fake.Device(sensor.NWK)
	if !ok {
		t.Fatal("missing device")
	}
	got, ok := d.Endpoints[0].Written[zcl.AttrIASCIEAddress]
	if !ok || got.Type != zcl.TypeIEEEAddress || !bytes.Equal(got.Data, ezsp.EncodeEUI64LE(coord)) {
		t.Fatalf("written CIE address: %+v", got)
	}
	gotLevel, ok := d.Endpoints[0].Written[0x0013]
	if !ok || gotLevel.Type != zcl.TypeUint8 || !bytes.Equal(gotLevel.Data, []byte{2}) {
		t.Fatalf("written threshold: %+v", gotLevel)
	}
	reps, err := h.ReadAttrs(ctx, sensor.EUI64, 1, zcl.ClusterIASZone, zcl.AttrIASCIEAddress)
	if err != nil {
		t.Fatal(err)
	}
	if len(reps) != 1 || reps[0].Type != zcl.TypeIEEEAddress || !bytes.Equal(reps[0].Data, ezsp.EncodeEUI64LE(coord)) {
		t.Fatalf("read back: %+v", reps)
	}

	plug := fakencp.DefaultPlug()
	plug.Endpoints[0].WriteStatus = map[uint16]byte{0x0010: zcl.StatusUnsupportedAttribute}
	fake.AddDevice(plug)
	err = h.WriteAttributes(ctx, plug.NWK, 1, zcl.ClusterIASZone, zcl.WriteAttrUint8(0x0010, 1))
	var werr *zcl.WriteError
	if !errors.As(err, &werr) {
		t.Fatalf("expected WriteError, got %v", err)
	}
	if len(werr.Failures) != 1 || werr.Failures[0].ID != 0x0010 || werr.Failures[0].Status != zcl.StatusUnsupportedAttribute {
		t.Fatalf("failures: %+v", werr.Failures)
	}
}

func TestHostIncomingReadAttributesDispatch(t *testing.T) {
	h, fake := formHost(t)
	ctx := context.Background()
	sensor := fakencp.DefaultSensor()
	fake.AddDevice(sensor)
	if _, err := h.Interview(ctx, sensor.EUI64); err != nil {
		t.Fatal(err)
	}

	gotIDs := make(chan []uint16, 1)
	h.RegisterClusterReadHandler(zcl.ClusterOnOff, func(_ context.Context, _ ezsp.IncomingMessage, _ zcl.Frame, ids []uint16) ([]zcl.AttributeReport, error) {
		gotIDs <- append([]uint16(nil), ids...)
		return []zcl.AttributeReport{{ID: zcl.AttrOnOff, Type: zcl.TypeBool, Data: []byte{1}}}, nil
	})

	req := zcl.Encode(zcl.Frame{
		Seq: 42, Command: zcl.CmdReadAttributes, DisableDefaultResp: true,
		Payload: zcl.ReadAttributes(zcl.AttrOnOff, 0x1234),
	})
	if err := fake.InjectIncoming(ezsp.IncomingMessage{
		Type: ezsp.InUnicast,
		APS: ezsp.APSFrame{
			ProfileID: ezsp.ProfileHA, ClusterID: zcl.ClusterOnOff,
			SourceEndpoint: 1, DestinationEndpoint: zcl.LocalHAEndpoint,
		},
		Sender: sensor.NWK, Contents: req,
	}); err != nil {
		t.Fatal(err)
	}
	ev := waitEvent(t, h, ncp.EventReadRequest, 3*time.Second)
	if ev.Cluster != zcl.ClusterOnOff || ev.Endpoint != 1 || ev.NWK != sensor.NWK {
		t.Fatalf("event %+v", ev)
	}
	select {
	case ids := <-gotIDs:
		if len(ids) != 2 || ids[0] != zcl.AttrOnOff || ids[1] != 0x1234 {
			t.Fatalf("ids %v", ids)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("handler not called")
	}
	sent := waitSent(t, fake, func(s fakencp.SentZCL) bool {
		if s.NWK != sensor.NWK || s.APS.ClusterID != zcl.ClusterOnOff {
			return false
		}
		f, err := zcl.Parse(s.Contents)
		return err == nil && f.Seq == 42 && f.Command == zcl.CmdReadAttributesResponse
	})
	zf, err := zcl.Parse(sent.Contents)
	if err != nil {
		t.Fatal(err)
	}
	if !zf.DirectionToClient || zf.Seq != 42 {
		t.Fatalf("response frame %+v", zf)
	}
	if len(zf.Payload) != 8 {
		t.Fatalf("response payload %x", zf.Payload)
	}
	if binary.LittleEndian.Uint16(zf.Payload[0:2]) != zcl.AttrOnOff || zf.Payload[2] != zcl.StatusSuccess ||
		zf.Payload[3] != zcl.TypeBool || zf.Payload[4] != 1 {
		t.Fatalf("response payload %x", zf.Payload)
	}
	if binary.LittleEndian.Uint16(zf.Payload[5:7]) != 0x1234 || zf.Payload[7] != zcl.StatusUnsupportedAttribute {
		t.Fatalf("response payload %x", zf.Payload)
	}

	timeReq := zcl.Encode(zcl.Frame{
		Seq: 43, Command: zcl.CmdReadAttributes, DisableDefaultResp: true,
		Payload: zcl.ReadAttributes(zcl.AttrTime, zcl.AttrTimeStatus, 0x9999),
	})
	if err := fake.InjectIncoming(ezsp.IncomingMessage{
		Type: ezsp.InUnicast,
		APS: ezsp.APSFrame{
			ProfileID: ezsp.ProfileHA, ClusterID: zcl.ClusterTime,
			SourceEndpoint: 1, DestinationEndpoint: zcl.LocalHAEndpoint,
		},
		Sender: sensor.NWK, Contents: timeReq,
	}); err != nil {
		t.Fatal(err)
	}
	sent = waitSent(t, fake, func(s fakencp.SentZCL) bool {
		if s.NWK != sensor.NWK || s.APS.ClusterID != zcl.ClusterTime {
			return false
		}
		f, err := zcl.Parse(s.Contents)
		return err == nil && f.Seq == 43 && f.Command == zcl.CmdReadAttributesResponse
	})
	zf, err = zcl.Parse(sent.Contents)
	if err != nil {
		t.Fatal(err)
	}
	if len(zf.Payload) < 15 {
		t.Fatalf("time response too short: %x", zf.Payload)
	}
	if binary.LittleEndian.Uint16(zf.Payload[0:2]) != zcl.AttrTime || zf.Payload[2] != zcl.StatusSuccess ||
		zf.Payload[3] != zcl.TypeUTC {
		t.Fatalf("time response %x", zf.Payload)
	}
}

func TestHostTimeClusterReadAttributes(t *testing.T) {
	h, fake := formHost(t)
	ctx := context.Background()
	sensor := fakencp.DefaultSensor()
	fake.AddDevice(sensor)
	if _, err := h.Interview(ctx, sensor.EUI64); err != nil {
		t.Fatal(err)
	}
	loc, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	fixed := time.Date(2024, time.July, 1, 12, 0, 0, 0, time.UTC)
	h.SetClock(func() time.Time { return fixed }, loc)

	ids := []uint16{
		zcl.AttrTime, zcl.AttrTimeStatus, zcl.AttrTimeZone,
		zcl.AttrDstStart, zcl.AttrDstEnd, zcl.AttrDstShift,
		zcl.AttrLocalTime, 0x9999,
	}
	req := zcl.Encode(zcl.Frame{
		Seq: 50, Command: zcl.CmdReadAttributes, DisableDefaultResp: true,
		Payload: zcl.ReadAttributes(ids...),
	})
	if err := fake.InjectIncoming(ezsp.IncomingMessage{
		Type: ezsp.InUnicast,
		APS: ezsp.APSFrame{
			ProfileID: ezsp.ProfileHA, ClusterID: zcl.ClusterTime,
			SourceEndpoint: 1, DestinationEndpoint: zcl.LocalHAEndpoint,
		},
		Sender: sensor.NWK, Contents: req,
	}); err != nil {
		t.Fatal(err)
	}
	sent := waitSent(t, fake, func(s fakencp.SentZCL) bool {
		if s.NWK != sensor.NWK || s.APS.ClusterID != zcl.ClusterTime {
			return false
		}
		f, err := zcl.Parse(s.Contents)
		return err == nil && f.Seq == 50 && f.Command == zcl.CmdReadAttributesResponse
	})
	zf, err := zcl.Parse(sent.Contents)
	if err != nil {
		t.Fatal(err)
	}
	if !zf.DirectionToClient || !zf.DisableDefaultResp {
		t.Fatalf("response frame %+v", zf)
	}
	reports, statuses := parseReadResponse(t, zf.Payload)
	if statuses[0x9999] != zcl.StatusUnsupportedAttribute {
		t.Fatalf("unsupported status %+v", statuses)
	}
	for _, id := range ids[:len(ids)-1] {
		if statuses[id] != zcl.StatusSuccess {
			t.Fatalf("attr 0x%04x status %+v", id, statuses)
		}
	}

	ztime := uint32(fixed.Unix() - zcl.ZigbeeEpochOffset)
	if v, ok := reports[zcl.AttrTime].Uint(); !ok || v != uint64(ztime) || reports[zcl.AttrTime].Type != zcl.TypeUTC {
		t.Fatalf("time %+v", reports[zcl.AttrTime])
	}
	if r := reports[zcl.AttrTimeStatus]; r.Type != zcl.TypeBitmap8 || len(r.Data) != 1 || r.Data[0] != zcl.TimeStatusMaster|zcl.TimeStatusSynchronized {
		t.Fatalf("time status %+v", r)
	}
	if v, ok := reports[zcl.AttrTimeZone].Int(); !ok || v != 3600 || reports[zcl.AttrTimeZone].Type != zcl.TypeInt32 {
		t.Fatalf("timezone %+v", reports[zcl.AttrTimeZone])
	}
	dstStart := time.Date(2024, time.March, 31, 1, 0, 0, 0, time.UTC)
	dstEnd := time.Date(2024, time.October, 27, 1, 0, 0, 0, time.UTC)
	if v, ok := reports[zcl.AttrDstStart].Uint(); !ok || v != uint64(dstStart.Unix()-zcl.ZigbeeEpochOffset) || reports[zcl.AttrDstStart].Type != zcl.TypeUint32 {
		t.Fatalf("dst start %+v", reports[zcl.AttrDstStart])
	}
	if v, ok := reports[zcl.AttrDstEnd].Uint(); !ok || v != uint64(dstEnd.Unix()-zcl.ZigbeeEpochOffset) || reports[zcl.AttrDstEnd].Type != zcl.TypeUint32 {
		t.Fatalf("dst end %+v", reports[zcl.AttrDstEnd])
	}
	if v, ok := reports[zcl.AttrDstShift].Int(); !ok || v != 3600 || reports[zcl.AttrDstShift].Type != zcl.TypeInt32 {
		t.Fatalf("dst shift %+v", reports[zcl.AttrDstShift])
	}
	if v, ok := reports[zcl.AttrLocalTime].Uint(); !ok || v != uint64(ztime+7200) || reports[zcl.AttrLocalTime].Type != zcl.TypeUTC {
		t.Fatalf("local time %+v", reports[zcl.AttrLocalTime])
	}
}

func TestHostIncomingClusterCommands(t *testing.T) {
	h, fake := formHost(t)
	ctx := context.Background()
	sensor := fakencp.DefaultSensor()
	fake.AddDevice(sensor)
	if _, err := h.Interview(ctx, sensor.EUI64); err != nil {
		t.Fatal(err)
	}
	h.Converters.Register(converter.Definition{
		Manufacturer: "TestCo",
		Model:        "TH-1",
		FromCommand: func(ieee ezsp.EUI64, nwk uint16, ep byte, cluster uint16, f zcl.Frame) []converter.Event {
			return []converter.Event{{
				IEEE: ieee, NWK: nwk, Endpoint: ep, Cluster: cluster,
				Key: "converter_cmd", Value: int(f.Command),
			}}
		},
	})

	statusPayload := binary.LittleEndian.AppendUint16(nil, 0x0009)
	statusPayload = append(statusPayload, 0x00, 0x01)
	injectZCL(t, fake, sensor.NWK, zcl.ClusterIASZone, zcl.Frame{
		Seq: 5, ClusterSpecific: true, DirectionToClient: true,
		Command: zcl.CmdZoneStatusChangeNotification, Payload: statusPayload,
	})
	ev := waitEvent(t, h, ncp.EventCommand, 3*time.Second)
	if ev.IEEE != sensor.EUI64 || ev.Cluster != zcl.ClusterIASZone || ev.Command != zcl.CmdZoneStatusChangeNotification ||
		ev.Endpoint != 1 || ev.NWK != sensor.NWK || !ev.DirectionToClient {
		t.Fatalf("event %+v", ev)
	}
	if !hasAttr(ev.Attrs, "zone_status", 9) || !hasAttr(ev.Attrs, "converter_cmd", int(zcl.CmdZoneStatusChangeNotification)) {
		t.Fatalf("attrs %+v", ev.Attrs)
	}

	enrollPayload := []byte{0x0d, 0x00, 0x90, 0x14}
	injectZCL(t, fake, sensor.NWK, zcl.ClusterIASZone, zcl.Frame{
		Seq: 6, ClusterSpecific: true, DirectionToClient: true,
		Command: zcl.CmdZoneEnrollRequest, Payload: enrollPayload,
	})
	ev = waitEvent(t, h, ncp.EventCommand, 3*time.Second)
	if !hasAttr(ev.Attrs, "zone_enroll_request", 0x0d) {
		t.Fatalf("enroll attrs %+v", ev.Attrs)
	}
	waitSent(t, fake, func(s fakencp.SentZCL) bool {
		if s.NWK != sensor.NWK || s.APS.ClusterID != zcl.ClusterIASZone {
			return false
		}
		f, err := zcl.Parse(s.Contents)
		return err == nil && f.ClusterSpecific && f.Command == zcl.CmdZoneEnrollResponse &&
			len(f.Payload) == 2 && f.Payload[0] == zcl.ZoneEnrollSuccess
	})

	injectZCL(t, fake, sensor.NWK, zcl.ClusterOnOff, zcl.Frame{
		Seq: 7, ClusterSpecific: true, DirectionToClient: false, Command: zcl.CmdToggle,
	})
	ev = waitEvent(t, h, ncp.EventCommand, 3*time.Second)
	if ev.Cluster != zcl.ClusterOnOff || ev.Command != zcl.CmdToggle || ev.DirectionToClient {
		t.Fatalf("button event %+v", ev)
	}
	if !hasAttr(ev.Attrs, "command", "toggle") {
		t.Fatalf("button attrs %+v", ev.Attrs)
	}

	injectZCL(t, fake, sensor.NWK, zcl.ClusterScenes, zcl.Frame{
		Seq: 8, ClusterSpecific: true, Command: zcl.CmdSceneRecall, Payload: []byte{0, 0, 1, 0, 0},
	})
	ev = waitEvent(t, h, ncp.EventCommand, 3*time.Second)
	if !hasAttr(ev.Attrs, "scene_command", "recall_scene") {
		t.Fatalf("scene attrs %+v", ev.Attrs)
	}

	injectZCL(t, fake, sensor.NWK, zcl.ClusterLevelControl, zcl.Frame{
		Seq: 9, ClusterSpecific: true, Command: zcl.CmdMoveToLevel, Payload: []byte{42, 0, 0},
	})
	ev = waitEvent(t, h, ncp.EventCommand, 3*time.Second)
	if !hasAttr(ev.Attrs, "level", 42) {
		t.Fatalf("level attrs %+v", ev.Attrs)
	}
}

func TestConverterHookWriteAttributesAfterInterview(t *testing.T) {
	h, fake := formHost(t)
	ctx := context.Background()
	plug := fakencp.DefaultPlug()
	fake.AddDevice(plug)
	h.Converters.Register(converter.Definition{
		Manufacturer: "TestCo",
		Model:        "PLUG-1",
		AfterInterview: func(ctx context.Context, hooks converter.Hooks, rec device.Record) error {
			nwk, err := rec.NWKAddr()
			if err != nil {
				return err
			}
			return hooks.WriteAttributes(ctx, nwk, 1, zcl.ClusterOnOff,
				zcl.WriteAttrUint8(0x4000, 7))
		},
	})
	if _, err := h.Interview(ctx, plug.EUI64); err != nil {
		t.Fatal(err)
	}
	d, ok := fake.Device(plug.NWK)
	if !ok {
		t.Fatal("missing plug")
	}
	got, ok := d.Endpoints[0].Written[0x4000]
	if !ok || got.Type != zcl.TypeUint8 || !bytes.Equal(got.Data, []byte{7}) {
		t.Fatalf("post-interview write: %+v", got)
	}
}

func TestHostIASZoneSleepyJoinEnrollAndNotifications(t *testing.T) {
	h, fake := formHost(t)
	ctx := context.Background()
	sensor := fakencp.DefaultWaterSensor()
	fake.AddDevice(sensor)

	// Sleepy end device joins and announces itself before the post-join interview.
	injectDeviceAnnce(t, fake, sensor)
	ev := waitEvent(t, h, ncp.EventAnnounce, 3*time.Second)
	if ev.IEEE != sensor.EUI64 || ev.NWK != sensor.NWK {
		t.Fatalf("announce event %+v", ev)
	}

	if _, err := h.Interview(ctx, sensor.EUI64); err != nil {
		t.Fatal(err)
	}
	coord, err := h.CoordinatorEUI64(ctx)
	if err != nil {
		t.Fatal(err)
	}
	d, ok := fake.Device(sensor.NWK)
	if !ok {
		t.Fatal("missing sensor")
	}
	got, ok := d.Endpoints[0].Written[zcl.AttrIASCIEAddress]
	if !ok || got.Type != zcl.TypeIEEEAddress || !bytes.Equal(got.Data, ezsp.EncodeEUI64LE(coord)) {
		t.Fatalf("CIE address write: %+v", got)
	}
	if !d.Endpoints[0].Enrolled || d.Endpoints[0].EnrollResponseCode != zcl.ZoneEnrollSuccess ||
		d.Endpoints[0].EnrolledZoneID != zcl.DefaultZoneID {
		t.Fatalf("sensor enrollment state: %+v", d.Endpoints[0])
	}
	if got := enrollResponses(fake, sensor.NWK); len(got) < 1 {
		t.Fatal("expected proactive ZoneEnrollResponse during interview")
	} else if got[0].ResponseCode != zcl.ZoneEnrollSuccess || got[0].ZoneID != zcl.DefaultZoneID {
		t.Fatalf("proactive enroll response: %+v", got[0])
	}

	// A sleepy sensor may re-send ZoneEnrollRequest after waking; host replies
	// automatically with Success and the assigned zone ID.
	before := len(enrollResponses(fake, sensor.NWK))
	injectZCL(t, fake, sensor.NWK, zcl.ClusterIASZone, zcl.Frame{
		Seq: 6, ClusterSpecific: true, DirectionToClient: true,
		Command: zcl.CmdZoneEnrollRequest,
		Payload: zcl.EncodeZoneEnrollRequest(zcl.ZoneEnrollRequest{
			ZoneType: zcl.ZoneTypeWaterSensor, ManufacturerCode: 0x1490,
		}),
	})
	ev = waitEvent(t, h, ncp.EventCommand, 3*time.Second)
	if !hasAttr(ev.Attrs, "zone_enroll_request", int(zcl.ZoneTypeWaterSensor)) {
		t.Fatalf("enroll request attrs %+v", ev.Attrs)
	}
	deadline := time.Now().Add(3 * time.Second)
	for len(enrollResponses(fake, sensor.NWK)) <= before {
		if time.Now().After(deadline) {
			t.Fatal("timeout waiting for ZoneEnrollResponse reply")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Alarm then clear notification.
	if err := fake.InjectZoneStatusNotification(sensor.NWK, 1, zcl.ZoneStatusNotification{
		Status: zcl.ZoneStatusAlarm1 | zcl.ZoneStatusBatteryLow,
		ZoneID: zcl.DefaultZoneID,
	}); err != nil {
		t.Fatal(err)
	}
	ev = waitEvent(t, h, ncp.EventCommand, 3*time.Second)
	if ev.Cluster != zcl.ClusterIASZone || ev.Command != zcl.CmdZoneStatusChangeNotification {
		t.Fatalf("notification event %+v", ev)
	}
	if !hasAttr(ev.Attrs, "zone_status", int(zcl.ZoneStatusAlarm1|zcl.ZoneStatusBatteryLow)) ||
		!hasAttr(ev.Attrs, "alarm1", true) || !hasAttr(ev.Attrs, "alarm2", false) ||
		!hasAttr(ev.Attrs, "tamper", false) || !hasAttr(ev.Attrs, "battery_low", true) ||
		!hasAttr(ev.Attrs, "trouble", false) {
		t.Fatalf("alarm attrs %+v", ev.Attrs)
	}

	if err := fake.InjectZoneStatusNotification(sensor.NWK, 1, zcl.ZoneStatusNotification{
		ZoneID: zcl.DefaultZoneID,
	}); err != nil {
		t.Fatal(err)
	}
	ev = waitEvent(t, h, ncp.EventCommand, 3*time.Second)
	if !hasAttr(ev.Attrs, "alarm1", false) || !hasAttr(ev.Attrs, "battery_low", false) {
		t.Fatalf("clear attrs %+v", ev.Attrs)
	}
}

func TestHostIASZoneConverterOverrideAndEnrich(t *testing.T) {
	h, fake := formHost(t)
	ctx := context.Background()
	sensor := fakencp.DefaultWaterSensor()
	fake.AddDevice(sensor)
	h.Converters.Register(converter.Definition{
		Manufacturer: "TestCo",
		Model:        "WL-1",
		FromCommand: func(ieee ezsp.EUI64, nwk uint16, ep byte, cluster uint16, f zcl.Frame) []converter.Event {
			if cluster != zcl.ClusterIASZone || f.Command != zcl.CmdZoneStatusChangeNotification {
				return nil
			}
			n, err := zcl.ParseZoneStatusNotification(f.Payload)
			if err != nil {
				return nil
			}
			state := "dry"
			if n.Alarm1() {
				state = "leak"
			}
			return []converter.Event{
				{IEEE: ieee, NWK: nwk, Endpoint: ep, Cluster: cluster, Key: "water_leak", Value: n.Alarm1()},
				// Override the standard alarm1 event with water-specific semantics.
				{IEEE: ieee, NWK: nwk, Endpoint: ep, Cluster: cluster, Key: "alarm1", Value: state},
			}
		},
	})
	if _, err := h.Interview(ctx, sensor.EUI64); err != nil {
		t.Fatal(err)
	}
	if err := fake.InjectZoneStatusNotification(sensor.NWK, 1, zcl.ZoneStatusNotification{
		Status: zcl.ZoneStatusAlarm1, ZoneID: zcl.DefaultZoneID,
	}); err != nil {
		t.Fatal(err)
	}
	ev := waitEvent(t, h, ncp.EventCommand, 3*time.Second)
	if !hasAttr(ev.Attrs, "water_leak", true) || !hasAttr(ev.Attrs, "alarm1", "leak") ||
		!hasAttr(ev.Attrs, "alarm2", false) || !hasAttr(ev.Attrs, "tamper", false) {
		t.Fatalf("converter override attrs %+v", ev.Attrs)
	}
	if err := fake.InjectZoneStatusNotification(sensor.NWK, 1, zcl.ZoneStatusNotification{
		ZoneID: zcl.DefaultZoneID,
	}); err != nil {
		t.Fatal(err)
	}
	ev = waitEvent(t, h, ncp.EventCommand, 3*time.Second)
	if !hasAttr(ev.Attrs, "water_leak", false) || !hasAttr(ev.Attrs, "alarm1", "dry") {
		t.Fatalf("converter clear attrs %+v", ev.Attrs)
	}
}

func injectDeviceAnnce(t *testing.T, fake *fakencp.NCP, d fakencp.FakeDevice) {
	t.Helper()
	p := []byte{0x00}
	p = binary.LittleEndian.AppendUint16(p, d.NWK)
	p = append(p, ezsp.EncodeEUI64LE(d.EUI64)...)
	p = append(p, 0x80)
	if err := fake.InjectIncoming(ezsp.IncomingMessage{
		Type: ezsp.InUnicast,
		APS: ezsp.APSFrame{
			ProfileID: ezsp.ProfileZDO, ClusterID: zdo.ClusterDeviceAnnce,
		},
		Sender: d.NWK, Contents: p,
	}); err != nil {
		t.Fatal(err)
	}
}

func enrollResponses(fake *fakencp.NCP, nwk uint16) []zcl.ZoneEnrollResponse {
	var out []zcl.ZoneEnrollResponse
	for _, s := range fake.Sent() {
		if s.NWK != nwk || s.APS.ClusterID != zcl.ClusterIASZone {
			continue
		}
		f, err := zcl.Parse(s.Contents)
		if err != nil || !f.ClusterSpecific || f.Command != zcl.CmdZoneEnrollResponse {
			continue
		}
		resp, err := zcl.ParseZoneEnrollResponse(f.Payload)
		if err != nil {
			continue
		}
		out = append(out, resp)
	}
	return out
}

func reportAttr(id uint16, typ byte, data []byte) []byte {
	p := binary.LittleEndian.AppendUint16(nil, id)
	p = append(p, typ)
	p = append(p, data...)
	return p
}

func waitEvent(t *testing.T, h *ncp.Host, kind string, d time.Duration) ncp.Event {
	t.Helper()
	deadline := time.After(d)
	for {
		select {
		case ev := <-h.Events():
			if ev.Kind == kind {
				return ev
			}
		case <-deadline:
			t.Fatalf("timeout waiting for %s", kind)
			return ncp.Event{}
		}
	}
}

func injectZCL(t *testing.T, fake *fakencp.NCP, sender uint16, cluster uint16, f zcl.Frame) {
	t.Helper()
	if err := fake.InjectIncoming(ezsp.IncomingMessage{
		Type: ezsp.InUnicast,
		APS: ezsp.APSFrame{
			ProfileID: ezsp.ProfileHA, ClusterID: cluster,
			SourceEndpoint: 1, DestinationEndpoint: zcl.LocalHAEndpoint,
		},
		Sender: sender, Contents: zcl.Encode(f),
	}); err != nil {
		t.Fatal(err)
	}
}

func waitSent(t *testing.T, fake *fakencp.NCP, match func(fakencp.SentZCL) bool) fakencp.SentZCL {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for _, s := range fake.Sent() {
			if match(s) {
				return s
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("timeout waiting for sent ZCL frame")
	return fakencp.SentZCL{}
}

func parseReadResponse(t *testing.T, p []byte) (map[uint16]zcl.AttributeReport, map[uint16]byte) {
	t.Helper()
	reports := make(map[uint16]zcl.AttributeReport)
	statuses := make(map[uint16]byte)
	for off := 0; off < len(p); {
		if off+3 > len(p) {
			t.Fatalf("short read response: %x", p)
		}
		id := binary.LittleEndian.Uint16(p[off : off+2])
		status := p[off+2]
		off += 3
		statuses[id] = status
		if status != zcl.StatusSuccess {
			continue
		}
		if off >= len(p) {
			t.Fatalf("short read response data: %x", p)
		}
		typ := p[off]
		off++
		var n int
		switch typ {
		case zcl.TypeUTC, zcl.TypeUint32, zcl.TypeInt32:
			n = 4
		case zcl.TypeBitmap8:
			n = 1
		default:
			t.Fatalf("unexpected attribute type 0x%02x", typ)
		}
		if off+n > len(p) {
			t.Fatalf("short read response value: %x", p)
		}
		reports[id] = zcl.AttributeReport{ID: id, Type: typ, Data: append([]byte(nil), p[off:off+n]...)}
		off += n
	}
	return reports, statuses
}

func hasAttr(attrs []converter.Event, key string, value any) bool {
	for _, a := range attrs {
		if a.Key == key && a.Value == value {
			return true
		}
	}
	return false
}

// --- Trust Center joining (#8) ---

func policyRecord(fake *fakencp.NCP, id byte) (fakencp.PolicyRecord, bool) {
	for _, p := range fake.Policies() {
		if p.ID == id {
			return p, true
		}
	}
	return fakencp.PolicyRecord{}, false
}

func TestHostConfigureStackPolicies(t *testing.T) {
	h, fake := formHost(t)
	_ = h

	tc, ok := policyRecord(fake, ezsp.PolicyTrustCenter)
	if !ok {
		t.Fatalf("no EZSP_TRUST_CENTER_POLICY (0x00) set; policies=%v", fake.Policies())
	}
	if tc.Decision != byte(ezsp.DecisionAllowJoins|ezsp.DecisionAllowUnsecuredRejoin) {
		t.Fatalf("trust center decision %#02x, want ALLOW_JOINS|ALLOW_UNSECURED_REJOIN", tc.Decision)
	}
	if len(tc.Raw) != 2 || tc.Raw[0] != 0x00 || tc.Raw[1] != 0x03 {
		t.Fatalf("trust center wire %x, want [00 03]", tc.Raw)
	}

	tck, ok := policyRecord(fake, ezsp.PolicyTCKeyRequest)
	if !ok {
		t.Fatalf("no EZSP_TC_KEY_REQUEST_POLICY (0x05) set; policies=%v", fake.Policies())
	}
	if tck.Decision != byte(ezsp.DecisionAllowTCKeyRequestsAndSendCurrent) {
		t.Fatalf("TC key request decision %#02x, want %#02x (allow + send current key)",
			tck.Decision, ezsp.DecisionAllowTCKeyRequestsAndSendCurrent)
	}

	mc, ok := policyRecord(fake, ezsp.PolicyMessageContents)
	if !ok || mc.Decision != byte(ezsp.DecisionMessageTagAndContentsInCallback) {
		t.Fatalf("message contents policy %+v, want decision %#02x", mc, ezsp.DecisionMessageTagAndContentsInCallback)
	}

	// 0x07 is packet-validate; the old bug sent the TC bitmask there.
	if _, ok := policyRecord(fake, ezsp.PolicyPacketValidate); ok {
		t.Fatalf("policy 0x07 must not carry the trust-center decision; policies=%v", fake.Policies())
	}
}

func TestHostStartFailsWhenTrustCenterPolicyRejected(t *testing.T) {
	fake := &fakencp.NCP{ProtocolVersion: 13}
	rw := fake.Pipe()
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	s, err := ncp.Open(ctx, rw, ncp.Options{DataDir: dir, Source: "zncp@test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if err := s.FormNetwork(ctx, ncp.FormOpts{Channel: 15}); err != nil {
		t.Fatal(err)
	}
	cat, err := device.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	fake.SetSetPolicyStatus(0x37) // EZSP_ERROR_INVALID_ID
	_, err = ncp.StartHost(ctx, s, cat, converter.DefaultRegistry())
	if err == nil {
		t.Fatal("StartHost must surface a rejected trust-center policy")
	}
	if !strings.Contains(err.Error(), "trust center policy") {
		t.Fatalf("err = %v, want wrapped trust center policy error", err)
	}
}

func TestHostPermitJoinInstallsTransientKeyAndClears(t *testing.T) {
	h, fake := formHost(t)
	ctx := context.Background()

	if err := h.PermitJoin(ctx, 120); err != nil {
		t.Fatal(err)
	}
	keys := fake.TransientKeys()
	if len(keys) != 1 {
		t.Fatalf("transient keys %+v, want 1 install on permit-join", keys)
	}
	rec := keys[0]
	if rec.FrameID != ezsp.IDImportTransientKey {
		t.Fatalf("frame %#04x, want importTransientKey %#04x on EZSP v13", rec.FrameID, ezsp.IDImportTransientKey)
	}
	if !rec.EUI64.IsWildcard() {
		t.Fatalf("transient key EUI %s, want wildcard FF:FF:FF:FF:FF:FF:FF:FF", rec.EUI64)
	}
	if rec.Key != ezsp.ZigBeeAlliance09 {
		t.Fatalf("transient key %x, want ZigBeeAlliance09 %x", rec.Key, ezsp.ZigBeeAlliance09)
	}
	if !rec.HasFlags || rec.Flags != 0 || len(rec.Raw) != 25 {
		t.Fatalf("v13 transient record flags=%v value=%d rawlen=%d, want flags byte 0, 25 bytes", rec.HasFlags, rec.Flags, len(rec.Raw))
	}
	permits := fake.PermitHistory()
	if len(permits) == 0 || permits[len(permits)-1] != 120 {
		t.Fatalf("permit history %v, want last 120", permits)
	}

	// Extending the window re-installs/refreshes the transient key.
	if err := h.PermitJoin(ctx, 120); err != nil {
		t.Fatal(err)
	}
	if got := len(fake.TransientKeys()); got != 2 {
		t.Fatalf("transient installs after extend = %d, want 2", got)
	}

	// Closing the window disables joining and clears transient keys.
	if err := h.PermitJoin(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if got := fake.ClearTransientCalls(); got != 1 {
		t.Fatalf("clearTransientLinkKeys calls %d, want 1", got)
	}
	permits = fake.PermitHistory()
	if permits[len(permits)-1] != 0 {
		t.Fatalf("permit history %v, want last 0", permits)
	}
	if got := len(fake.TransientKeys()); got != 2 {
		t.Fatalf("transient installs after close = %d, want still 2", got)
	}
}

func TestHostPermitJoinTransientKeyV14(t *testing.T) {
	h, fake := formHostVersion(t, 14)
	ctx := context.Background()
	if err := h.PermitJoin(ctx, 30); err != nil {
		t.Fatal(err)
	}
	keys := fake.TransientKeys()
	if len(keys) != 1 {
		t.Fatalf("transient keys %+v, want 1", keys)
	}
	if keys[0].HasFlags || len(keys[0].Raw) != 24 {
		t.Fatalf("v14 transient rawlen=%d hasFlags=%v, want 24 bytes no flags", len(keys[0].Raw), keys[0].HasFlags)
	}
	if err := h.PermitJoin(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if got := fake.ClearTransientCalls(); got != 1 {
		t.Fatalf("clear calls %d, want 1", got)
	}
}

func TestHostPermitJoinTransientFailureDoesNotOpen(t *testing.T) {
	h, fake := formHost(t)
	ctx := context.Background()
	fake.SetTransientKeyStatus(1) // SL_STATUS_FAIL
	err := h.PermitJoin(ctx, 120)
	if err == nil || !strings.Contains(err.Error(), "transient link key") {
		t.Fatalf("err = %v, want wrapped transient link key error", err)
	}
	for _, s := range fake.PermitHistory() {
		if s == 120 {
			t.Fatalf("permit-join opened despite transient install failure: %v", fake.PermitHistory())
		}
	}
	fake.SetTransientKeyStatus(0)
}

func TestHostTrustCenterJoinLoggingAndEvent(t *testing.T) {
	h, fake := formHost(t)
	var buf bytes.Buffer
	h.SetLogger(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})))

	sensor := fakencp.DefaultSensor()
	if err := fake.InjectTrustCenterJoin(ezsp.TrustCenterJoin{
		NodeID:         sensor.NWK,
		EUI64:          sensor.EUI64,
		Status:         ezsp.DeviceUpdateUnsecuredJoin,
		PolicyDecision: ezsp.JoinDecisionUsePreconfiguredKey,
		ParentID:       0x0000,
	}); err != nil {
		t.Fatal(err)
	}
	ev := waitEvent(t, h, ncp.EventJoin, 3*time.Second)
	if ev.IEEE != sensor.EUI64 || ev.NWK != sensor.NWK {
		t.Fatalf("join event %+v, want %s/%04x", ev, sensor.EUI64, sensor.NWK)
	}
	for _, want := range []string{"unsecured_join", "use_preconfigured_key", "parent=0x0000"} {
		if !strings.Contains(ev.Message, want) {
			t.Fatalf("event message %q missing %q", ev.Message, want)
		}
	}
	out := buf.String()
	for _, want := range []string{
		"level=INFO",
		"msg=trustCenterJoinHandler",
		"eui64=" + sensor.EUI64.String(),
		"device_update=unsecured_join",
		"policy_decision=use_preconfigured_key",
		"parent_node_id=0",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("host log %q missing %q", out, want)
		}
	}

	// A leave is dispatched as a leave event and logged at info too.
	if err := fake.InjectTrustCenterJoin(ezsp.TrustCenterJoin{
		NodeID:         sensor.NWK,
		EUI64:          sensor.EUI64,
		Status:         ezsp.DeviceUpdateDeviceLeft,
		PolicyDecision: ezsp.JoinDecisionDenyJoin,
		ParentID:       0x0002,
	}); err != nil {
		t.Fatal(err)
	}
	ev = waitEvent(t, h, ncp.EventLeave, 3*time.Second)
	if ev.IEEE != sensor.EUI64 || !strings.Contains(ev.Message, "device_left") || !strings.Contains(ev.Message, "deny_join") {
		t.Fatalf("leave event %+v", ev)
	}
	if out = buf.String(); !strings.Contains(out, "device_update=device_left") {
		t.Fatalf("host log after leave %q missing device_left", out)
	}
}
