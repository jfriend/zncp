package zdo

import (
	"encoding/binary"
	"testing"

	"github.com/jfriend/zncp/ezsp"
)

func TestParseDeviceAnnce(t *testing.T) {
	eui, _ := ezsp.ParseEUI64("00158d0001234567")
	p := []byte{0x01} // seq
	p = binary.LittleEndian.AppendUint16(p, 0xabcd)
	p = append(p, ezsp.EncodeEUI64LE(eui)...)
	p = append(p, 0x8e)
	ann, err := ParseDeviceAnnce(p)
	if err != nil {
		t.Fatal(err)
	}
	if ann.NWK != 0xabcd || ann.EUI64 != eui || ann.Cap != 0x8e {
		t.Fatalf("%+v", ann)
	}
}

func TestParseSimpleDesc(t *testing.T) {
	desc := []byte{11, 1} // length, ep
	desc = binary.LittleEndian.AppendUint16(desc, 0x0104)
	desc = binary.LittleEndian.AppendUint16(desc, 0x0009)
	desc = append(desc, 1) // version
	desc = append(desc, 2) // in count
	desc = binary.LittleEndian.AppendUint16(desc, 0x0000)
	desc = binary.LittleEndian.AppendUint16(desc, 0x0006)
	desc = append(desc, 0) // out
	sd, err := parseSimpleDesc(desc)
	if err != nil {
		t.Fatal(err)
	}
	if sd.Endpoint != 1 || len(sd.InClusters) != 2 || sd.InClusters[1] != 0x0006 {
		t.Fatalf("%+v", sd)
	}
}
