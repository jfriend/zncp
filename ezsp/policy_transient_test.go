package ezsp

import (
	"bytes"
	"errors"
	"testing"
)

func TestPolicyIDs(t *testing.T) {
	// Regression for #8: 0x07 is packet-validate, not the trust center.
	if PolicyTrustCenter != 0x00 {
		t.Fatalf("PolicyTrustCenter = %#x, want 0x00", PolicyTrustCenter)
	}
	if PolicyTCKeyRequest != 0x05 {
		t.Fatalf("PolicyTCKeyRequest = %#x, want 0x05", PolicyTCKeyRequest)
	}
	if PolicyPacketValidate != 0x07 {
		t.Fatalf("PolicyPacketValidate = %#x, want 0x07", PolicyPacketValidate)
	}
}

func TestEncodeSetPolicyParams(t *testing.T) {
	// Decision is a single EzspDecisionId byte at v13 and v14; the trust
	// center bitmask travels in that byte.
	for _, proto := range []uint8{13, 14} {
		p, err := EncodeSetPolicyParams(proto, PolicyTrustCenter, DecisionAllowJoins|DecisionAllowUnsecuredRejoin)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(p, []byte{0x00, 0x03}) {
			t.Fatalf("v%d TC policy wire %x, want [00 03]", proto, p)
		}
		p, err = EncodeSetPolicyParams(proto, PolicyTCKeyRequest, DecisionAllowTCKeyRequestsAndSendCurrent)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(p, []byte{0x05, 0x51}) {
			t.Fatalf("v%d TC key request wire %x, want [05 51]", proto, p)
		}
	}
	if _, err := EncodeSetPolicyParams(13, PolicyTrustCenter, 0x0100); err == nil {
		t.Fatal("decision above one byte must be rejected, not truncated or widened")
	}
}

func TestEncodeTransientKeyParams(t *testing.T) {
	eui, _ := ParseEUI64("00124b00000000ff")
	key := ZigBeeAlliance09

	add := EncodeAddTransientLinkKeyParams(eui, key)
	if len(add) != 24 {
		t.Fatalf("addTransientLinkKey len %d, want 24", len(add))
	}
	if !bytes.Equal(add[:8], EncodeEUI64LE(eui)) || !bytes.Equal(add[8:], key[:]) {
		t.Fatalf("addTransientLinkKey wire %x", add)
	}

	// v13 importTransientKey carries a trailing flags byte.
	v13 := EncodeImportTransientKeyParams(13, WildcardEUI64, key, 0)
	if len(v13) != 25 || v13[24] != 0 {
		t.Fatalf("v13 importTransientKey len %d wire %x, want 25 bytes ending in flags 0", len(v13), v13)
	}
	// v14 dropped the flags parameter.
	v14 := EncodeImportTransientKeyParams(14, WildcardEUI64, key, 0)
	if len(v14) != 24 {
		t.Fatalf("v14 importTransientKey len %d, want 24 (no flags)", len(v14))
	}
	if !bytes.Equal(v13[:24], v14) {
		t.Fatalf("v13/v14 transient key prefix mismatch: %x vs %x", v13[:24], v14)
	}
	if !WildcardEUI64.IsWildcard() {
		t.Fatal("WildcardEUI64 must report IsWildcard")
	}
}

func TestTrustCenterJoinWire(t *testing.T) {
	eui, _ := ParseEUI64("00158d0001234567")
	tc := TrustCenterJoin{
		NodeID:         0xab12,
		EUI64:          eui,
		Status:         DeviceUpdateUnsecuredJoin,
		PolicyDecision: JoinDecisionUsePreconfiguredKey,
		ParentID:       0x0000,
	}
	wire := EncodeTrustCenterJoin(tc)
	if len(wire) != 14 {
		t.Fatalf("trustCenterJoin wire len %d, want 14", len(wire))
	}
	got, err := DecodeTrustCenterJoin(wire)
	if err != nil {
		t.Fatal(err)
	}
	if got != tc {
		t.Fatalf("round trip %+v want %+v", got, tc)
	}
	if _, err := DecodeTrustCenterJoin(wire[:13]); !errors.Is(err, ErrShort) {
		t.Fatalf("short decode err = %v, want ErrShort", err)
	}
	if DeviceUpdateName(DeviceUpdateDeviceLeft) != "device_left" ||
		JoinDecisionName(JoinDecisionDenyJoin) != "deny_join" {
		t.Fatalf("names: %s / %s", DeviceUpdateName(DeviceUpdateDeviceLeft), JoinDecisionName(JoinDecisionDenyJoin))
	}
}
