package zcl

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"github.com/jfriend/zncp/ezsp"
)

func TestWriteAttrBuildersAndParse(t *testing.T) {
	eui, _ := ezsp.ParseEUI64("00124b0000000001")
	records := []WriteAttr{
		WriteAttrEUI64(AttrIASCIEAddress, eui),
		WriteAttrUint8(0x0013, 2),
		WriteAttrUint16(0x0100, 0x1234),
		WriteAttrUint32(0x0101, 0x01020304),
		WriteAttrBool(AttrOnOff, true),
		WriteAttrEnum8(0x0002, 7),
		WriteAttrEnum(0x0003, TypeEnum16, 0xabcd),
	}
	if records[0].Type != TypeIEEEAddress || !bytes.Equal(records[0].Data, ezsp.EncodeEUI64LE(eui)) {
		t.Fatalf("eui64 record: %+v", records[0])
	}
	if records[1].Type != TypeUint8 || !bytes.Equal(records[1].Data, []byte{2}) {
		t.Fatalf("uint8 record: %+v", records[1])
	}
	if records[2].Type != TypeUint16 || binary.LittleEndian.Uint16(records[2].Data) != 0x1234 {
		t.Fatalf("uint16 record: %+v", records[2])
	}
	if records[3].Type != TypeUint32 || binary.LittleEndian.Uint32(records[3].Data) != 0x01020304 {
		t.Fatalf("uint32 record: %+v", records[3])
	}
	if records[4].Type != TypeBool || records[4].Data[0] != 1 {
		t.Fatalf("bool record: %+v", records[4])
	}
	if records[5].Type != TypeEnum8 || records[5].Data[0] != 7 {
		t.Fatalf("enum8 record: %+v", records[5])
	}
	if records[6].Type != TypeEnum16 || binary.LittleEndian.Uint16(records[6].Data) != 0xabcd {
		t.Fatalf("enum16 record: %+v", records[6])
	}

	payload := WriteAttributes(records...)
	got, err := ParseWriteAttributes(payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(records) {
		t.Fatalf("got %d records, want %d", len(got), len(records))
	}
	for i := range records {
		if got[i].ID != records[i].ID || got[i].Type != records[i].Type || !bytes.Equal(got[i].Data, records[i].Data) {
			t.Fatalf("record %d: got %+v want %+v", i, got[i], records[i])
		}
	}
}

func TestParseWriteAttributesResponse(t *testing.T) {
	payload := []byte{StatusUnsupportedAttribute, 0x10, 0x00, StatusInvalidValue, 0x11, 0x00}
	got, err := ParseWriteAttributesResponse(payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	if got[0].ID != 0x0010 || got[0].Status != StatusUnsupportedAttribute ||
		got[1].ID != 0x0011 || got[1].Status != StatusInvalidValue {
		t.Fatalf("got %+v", got)
	}
	if _, err := ParseWriteAttributesResponse([]byte{0x01, 0x02}); err == nil {
		t.Fatal("expected short response error")
	}
}

func TestWriteError(t *testing.T) {
	err := &WriteError{Cluster: ClusterIASZone, Failures: []AttributeStatus{
		{ID: AttrIASCIEAddress, Status: StatusUnsupportedAttribute},
	}}
	msg := err.Error()
	if !bytes.Contains([]byte(msg), []byte("0x0500")) || !bytes.Contains([]byte(msg), []byte("0x0010")) || !bytes.Contains([]byte(msg), []byte("0x86")) {
		t.Fatalf("error message %q", msg)
	}
}

func TestDecodeFramePreservesHeader(t *testing.T) {
	raw := Encode(Frame{
		ManufacturerSpecific: true,
		ManufacturerCode:     0x1490,
		ClusterSpecific:      true,
		DirectionToClient:    true,
		DisableDefaultResp:   true,
		Seq:                  0x2a,
		Command:              0x05,
		Payload:              []byte{1, 2, 3},
	})
	f, err := DecodeFrame(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !f.ManufacturerSpecific || f.ManufacturerCode != 0x1490 ||
		!f.ClusterSpecific || !f.DirectionToClient || !f.DisableDefaultResp ||
		f.Seq != 0x2a || f.Command != 0x05 || !bytes.Equal(f.Payload, []byte{1, 2, 3}) {
		t.Fatalf("decoded %+v", f)
	}
}

func TestReadAttributesPayloadAndResponse(t *testing.T) {
	ids, err := ParseReadAttributes(ReadAttributes(AttrOnOff, AttrCurrentLevel))
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 2 || ids[0] != AttrOnOff || ids[1] != AttrCurrentLevel {
		t.Fatalf("ids %v", ids)
	}
	if _, err := ParseReadAttributes([]byte{1}); err == nil {
		t.Fatal("expected odd payload error")
	}
	resp := EncodeReadAttributesResponse([]uint16{AttrOnOff, 0x1234}, []AttributeReport{
		{ID: AttrOnOff, Type: TypeBool, Data: []byte{1}},
	})
	if len(resp) < 4 {
		t.Fatalf("response too short: %x", resp)
	}
	if binary.LittleEndian.Uint16(resp[0:2]) != AttrOnOff || resp[2] != StatusSuccess || resp[3] != TypeBool || resp[4] != 1 {
		t.Fatalf("response %x", resp)
	}
	off := 5
	if binary.LittleEndian.Uint16(resp[off:off+2]) != 0x1234 || resp[off+2] != StatusUnsupportedAttribute {
		t.Fatalf("response %x", resp)
	}
}

func TestTimeAttributes(t *testing.T) {
	now := time.Unix(ZigbeeEpochOffset+1234, 0).UTC()
	reps := TimeAttributes([]uint16{AttrTime, AttrTimeStatus, AttrTimeZone, AttrValidUntilTime, 0x9999}, now)
	if len(reps) != 4 {
		t.Fatalf("reports %+v", reps)
	}
	v, ok := reps[0].Uint()
	if !ok || v != 1234 || reps[0].Type != TypeUTC {
		t.Fatalf("time report %+v", reps[0])
	}
	if reps[1].ID != AttrTimeStatus || reps[1].Type != TypeBitmap8 {
		t.Fatalf("time status %+v", reps[1])
	}
	valid, ok := reps[3].Uint()
	if !ok || valid != 1534 {
		t.Fatalf("valid until %+v", reps[3])
	}
}

func TestIASPayloadParsers(t *testing.T) {
	p := binary.LittleEndian.AppendUint16(nil, 0x0009)
	p = append(p, 0x00, 0x01)
	p = binary.LittleEndian.AppendUint16(p, 5)
	n, err := ParseZoneStatusNotification(p)
	if err != nil {
		t.Fatal(err)
	}
	if n.Status != 0x0009 || n.ExtendedStatus != 0 || n.ZoneID != 1 || n.Delay != 5 {
		t.Fatalf("notification %+v", n)
	}
	req, err := ParseZoneEnrollRequest([]byte{0x0d, 0x00, 0x90, 0x14})
	if err != nil {
		t.Fatal(err)
	}
	if req.ZoneType != 0x000d || req.ManufacturerCode != 0x1490 {
		t.Fatalf("request %+v", req)
	}
	if _, err := ParseZoneEnrollRequest([]byte{1}); err == nil {
		t.Fatal("expected short enroll request error")
	}
}
