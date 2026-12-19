package zcl

import (
	"bytes"
	"testing"
)

func TestZoneStatusBits(t *testing.T) {
	status := ZoneStatusAlarm1 | ZoneStatusTamper | ZoneStatusBatteryLow | ZoneStatusTrouble
	st := ZoneStatus(status)
	if !st.Alarm1() || st.Alarm2() || !st.Tamper() || !st.BatteryLow() || !st.Trouble() {
		t.Fatalf("unexpected bits for 0x%04x", status)
	}
	if !HasZoneStatusBit(status, ZoneStatusAlarm1) {
		t.Fatal("expected Alarm1 bit")
	}
	if HasZoneStatusBit(status, ZoneStatusAlarm2) {
		t.Fatal("unexpected Alarm2 bit")
	}
	ntf := ZoneStatusNotification{Status: status}
	if !ntf.Alarm1() || !ntf.Tamper() || !ntf.BatteryLow() || !ntf.Trouble() {
		t.Fatalf("notification helpers: %+v", ntf)
	}
	if ntf.Bits() != st {
		t.Fatalf("bits %x != %x", ntf.Bits(), st)
	}
}

func TestIASZoneCodecs(t *testing.T) {
	ntf := ZoneStatusNotification{
		Status:         ZoneStatusAlarm1 | ZoneStatusBatteryLow,
		ExtendedStatus: 0x02,
		ZoneID:         1,
		Delay:          15,
	}
	payload := EncodeZoneStatusNotification(ntf)
	if len(payload) != 6 {
		t.Fatalf("notification payload len %d: %x", len(payload), payload)
	}
	if !bytes.Equal(payload, EncodeZoneStatusChangeNotification(ntf)) {
		t.Fatal("status notification aliases differ")
	}
	if !bytes.Equal(payload, EncodeZoneStatusNotification(ntf.Status, ntf.ExtendedStatus, ntf.ZoneID, ntf.Delay)) {
		t.Fatal("status notification raw-field encoding differs")
	}
	got, err := ParseZoneStatusNotification(payload)
	if err != nil {
		t.Fatal(err)
	}
	if got != ntf {
		t.Fatalf("round-trip %+v != %+v", got, ntf)
	}
	if _, err := ParseZoneStatusNotification([]byte{1, 2}); err == nil {
		t.Fatal("expected short notification error")
	}

	req := ZoneEnrollRequest{ZoneType: ZoneTypeWaterSensor, ManufacturerCode: 0x1490}
	reqPayload := EncodeZoneEnrollRequest(req)
	if !bytes.Equal(reqPayload, EncodeZoneEnrollRequest(req.ZoneType, req.ManufacturerCode)) {
		t.Fatal("enroll request raw-field encoding differs")
	}
	gotReq, err := ParseZoneEnrollRequest(reqPayload)
	if err != nil {
		t.Fatal(err)
	}
	if gotReq != req {
		t.Fatalf("enroll request round-trip %+v != %+v", gotReq, req)
	}

	resp := ZoneEnrollResponse{ResponseCode: ZoneEnrollSuccess, ZoneID: DefaultZoneID}
	respPayload := EncodeZoneEnrollResponse(resp)
	if !bytes.Equal(respPayload, EncodeZoneEnrollResponse(resp.ResponseCode, resp.ZoneID)) {
		t.Fatal("enroll response raw-field encoding differs")
	}
	if !bytes.Equal(respPayload, EncodeZoneEnrollResponsePayload(resp.ResponseCode, resp.ZoneID)) {
		t.Fatal("enroll response aliases differ")
	}
	gotResp, err := ParseZoneEnrollResponse(respPayload)
	if err != nil {
		t.Fatal(err)
	}
	if gotResp != resp {
		t.Fatalf("enroll response round-trip %+v != %+v", gotResp, resp)
	}
	if _, err := ParseZoneEnrollResponse([]byte{1}); err == nil {
		t.Fatal("expected short enroll response error")
	}
}
