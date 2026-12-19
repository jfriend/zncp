package ezsp

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestParseUG101VersionCommand(t *testing.T) {
	p, _ := hex.DecodeString("00000002")
	f, err := Parse(p, false)
	if err != nil {
		t.Fatal(err)
	}
	if f.Seq != 0 || f.ID != IDVersion || f.Response || !bytes.Equal(f.Params, []byte{0x02}) {
		t.Fatalf("%+v", f)
	}
	wire, err := Encode(Frame{Seq: 0, ID: IDVersion, Params: []byte{0x02}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(wire, p) {
		t.Fatalf("encode %x", wire)
	}
}

func TestParseUG101VersionResponse(t *testing.T) {
	p, _ := hex.DecodeString("00800002021130")
	f, err := Parse(p, false)
	if err != nil {
		t.Fatal(err)
	}
	if !f.Response || f.ID != IDVersion {
		t.Fatalf("%+v", f)
	}
	info, err := parseVersionParams(f.Params)
	if err != nil {
		t.Fatal(err)
	}
	if info.Protocol != 2 || info.StackType != 2 || info.StackVersion != 0x3011 {
		t.Fatalf("%+v (stack bytes are little-endian 11 30)", info)
	}
}

func TestEncodeParseNopExtended(t *testing.T) {
	wire, err := Encode(Frame{Seq: 3, ID: IDNop}, true)
	if err != nil {
		t.Fatal(err)
	}
	// seq=3, fcL=command, fcH=format v1, id=0x0005 LE
	want, _ := hex.DecodeString("0300010500")
	if !bytes.Equal(wire, want) {
		t.Fatalf("got %x want %x", wire, want)
	}
	f, err := Parse(wire, true)
	if err != nil {
		t.Fatal(err)
	}
	if f.Seq != 3 || f.ID != IDNop || f.Response || len(f.Params) != 0 {
		t.Fatalf("%+v", f)
	}

	resp, err := Encode(Frame{Seq: 3, ID: IDNop, Response: true}, true)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Parse(resp, true)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Response || got.ID != IDNop {
		t.Fatalf("%+v", got)
	}
}

func TestVersionAlwaysLegacy(t *testing.T) {
	wire, err := Encode(Frame{Seq: 1, ID: IDVersion, Params: []byte{13}}, true)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := hex.DecodeString("0100000d")
	if !bytes.Equal(wire, want) {
		t.Fatalf("version must stay legacy, got %x", wire)
	}
}
