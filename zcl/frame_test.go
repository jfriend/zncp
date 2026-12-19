package zcl

import (
	"encoding/binary"
	"testing"
)

func TestEncodeParseRoundTrip(t *testing.T) {
	f := Frame{
		Seq: 7, Command: CmdReadAttributes, DisableDefaultResp: true,
		Payload: ReadAttributes(AttrManufacturerName, AttrModelIdentifier),
	}
	raw := Encode(f)
	got, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.Seq != 7 || got.Command != CmdReadAttributes || len(got.Payload) != 4 {
		t.Fatalf("%+v", got)
	}
}

func TestReportTemperature(t *testing.T) {
	payload := binary.LittleEndian.AppendUint16(nil, AttrMeasuredValue)
	payload = append(payload, TypeInt16)
	payload = binary.LittleEndian.AppendUint16(payload, uint16(int16(2150)))
	raw := Encode(Frame{Seq: 1, Command: CmdReportAttributes, DirectionToClient: true, Payload: payload})
	_, reps, err := DecodeReport(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(reps) != 1 {
		t.Fatal(reps)
	}
	v, ok := reps[0].Int()
	if !ok || v != 2150 {
		t.Fatalf("%v", reps[0])
	}
	if TemperatureCelsius(int16(v)) != 21.5 {
		t.Fatal(TemperatureCelsius(int16(v)))
	}
}

func TestStringAttr(t *testing.T) {
	s := "Shelly"
	data := append([]byte{byte(len(s))}, []byte(s)...)
	a := AttributeReport{ID: AttrManufacturerName, Type: TypeString, Data: data}
	got, ok := a.String()
	if !ok || got != s {
		t.Fatalf("%q", got)
	}
}
