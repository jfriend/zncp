package ezsp

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestEUI64RoundTrip(t *testing.T) {
	e, err := ParseEUI64("00:12:4b:00:00:00:00:01")
	if err != nil {
		t.Fatal(err)
	}
	if e.String() != "00:12:4b:00:00:00:00:01" {
		t.Fatalf("string %q", e.String())
	}
	if e.Hex() != "00124b0000000001" {
		t.Fatalf("hex %q", e.Hex())
	}
	le := EncodeEUI64LE(e)
	want, _ := hex.DecodeString("01000000004b1200")
	if !bytes.Equal(le, want) {
		t.Fatalf("LE %x want %x", le, want)
	}
	got, err := DecodeEUI64LE(le)
	if err != nil {
		t.Fatal(err)
	}
	if got != e {
		t.Fatalf("got %s", got)
	}
	e2, err := ParseEUI64("00124b0000000001")
	if err != nil || e2 != e {
		t.Fatalf("bare hex: %v %s", err, e2)
	}
}

func TestNetworkParametersWire(t *testing.T) {
	epid, _ := ParseEUI64("00124b00aabbccdd")
	p := NetworkParameters{
		ExtendedPANID: epid,
		PANID:         0x1a2b,
		RadioTxPower:  8,
		RadioChannel:  25,
		JoinMethod:    JoinMACAssociation,
		NWKManagerID:  0,
		NWKUpdateID:   0,
		Channels:      ChannelMaskAll,
	}
	wire := EncodeNetworkParameters(p)
	if len(wire) != networkParametersSize {
		t.Fatalf("len %d", len(wire))
	}
	got, err := DecodeNetworkParameters(wire)
	if err != nil {
		t.Fatal(err)
	}
	if got != p {
		t.Fatalf("%+v vs %+v", got, p)
	}
	if !bytes.Equal(ChannelsFromMask(ChannelMaskAll), []byte{
		11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
	}) {
		t.Fatalf("mask decode %v", ChannelsFromMask(ChannelMaskAll))
	}
}

func TestSecManContextSize(t *testing.T) {
	c := NetworkKeyContext()
	wire := EncodeSecManContext(c)
	if len(wire) != secManContextSize {
		t.Fatalf("len %d", len(wire))
	}
	got, err := DecodeSecManContext(wire)
	if err != nil {
		t.Fatal(err)
	}
	if got.CoreKeyType != SecManKeyNetwork || got.KeyIndex != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestInitialSecuritySize(t *testing.T) {
	var s InitialSecurityState
	s.Bitmask = SecFormZ3
	s.NetworkKey[0] = 0xa5
	wire := EncodeInitialSecurity(s)
	if len(wire) != initialSecuritySize {
		t.Fatalf("len %d", len(wire))
	}
	got, err := DecodeInitialSecurity(wire)
	if err != nil {
		t.Fatal(err)
	}
	if got.Bitmask != SecFormZ3 || got.NetworkKey[0] != 0xa5 {
		t.Fatalf("%+v", got)
	}
}

func TestNetworkKeyInfoWire(t *testing.T) {
	in := NetworkKeyInfo{NetworkKeySet: true, NetworkKeySequence: 0, NetworkKeyFrameCounter: 0x12345678}
	wire := EncodeNetworkKeyInfo(in)
	got, err := DecodeNetworkKeyInfo(wire)
	if err != nil {
		t.Fatal(err)
	}
	if got != in {
		t.Fatalf("%+v", got)
	}
}
