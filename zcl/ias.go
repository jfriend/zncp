package zcl

import (
	"encoding/binary"
	"fmt"
)

// IAS Zone status bitmap bits (ZoneStatus attribute and
// ZoneStatusChangeNotification status field).
const (
	ZoneStatusAlarm1        uint16 = 1 << 0
	ZoneStatusAlarm2        uint16 = 1 << 1
	ZoneStatusTamper        uint16 = 1 << 2
	ZoneStatusBatteryLow    uint16 = 1 << 3
	ZoneStatusSupervisory   uint16 = 1 << 4
	ZoneStatusRestore       uint16 = 1 << 5
	ZoneStatusTrouble       uint16 = 1 << 6
	ZoneStatusACMains       uint16 = 1 << 7
	ZoneStatusTest          uint16 = 1 << 8
	ZoneStatusBatteryDefect uint16 = 1 << 9
)

// Aliases for callers that prefer an explicit "Bit" suffix.
const (
	ZoneStatusBitAlarm1        = ZoneStatusAlarm1
	ZoneStatusBitAlarm2        = ZoneStatusAlarm2
	ZoneStatusBitTamper        = ZoneStatusTamper
	ZoneStatusBitBatteryLow    = ZoneStatusBatteryLow
	ZoneStatusBitSupervisory   = ZoneStatusSupervisory
	ZoneStatusBitRestore       = ZoneStatusRestore
	ZoneStatusBitTrouble       = ZoneStatusTrouble
	ZoneStatusBitACMains       = ZoneStatusACMains
	ZoneStatusBitTest          = ZoneStatusTest
	ZoneStatusBitBatteryDefect = ZoneStatusBatteryDefect
)

// IAS Zone Type attribute values (ZCL 8.2.2.2.1.6).
const (
	ZoneTypeStandardCIE             uint16 = 0x0000
	ZoneTypeMotionSensor            uint16 = 0x000D
	ZoneTypeContactSwitch           uint16 = 0x0015
	ZoneTypeDoorWindow              uint16 = 0x0016
	ZoneTypeDoorWindowHandle        uint16 = ZoneTypeDoorWindow
	ZoneTypeFireSensor              uint16 = 0x0028
	ZoneTypeWaterSensor             uint16 = 0x002A
	ZoneTypeGasSensor               uint16 = 0x002B
	ZoneTypePersonalEmergency       uint16 = 0x002C
	ZoneTypeVibrationMovementSensor uint16 = 0x002D
	ZoneTypeRemoteControl           uint16 = 0x002E
	ZoneTypeKeyFob                  uint16 = 0x002F
	ZoneTypeKeypad                  uint16 = 0x0030
	ZoneTypeStandardWarningDevice   uint16 = 0x0031
	ZoneTypeGlassBreakSensor        uint16 = 0x0032
	ZoneTypeTiltSensor              uint16 = 0x0033
	ZoneTypeDoorwaySensor           uint16 = 0x0034
	ZoneTypeDoorLock                uint16 = 0x0035
	ZoneTypeWindowLock              uint16 = 0x0036
)

// ZoneStatus is the 16-bit IAS Zone status bitmap.
type ZoneStatus uint16

// Has reports whether bit is set in the status bitmap.
func (s ZoneStatus) Has(bit uint16) bool { return uint16(s)&bit != 0 }

func (s ZoneStatus) Alarm1() bool        { return s.Has(ZoneStatusAlarm1) }
func (s ZoneStatus) Alarm2() bool        { return s.Has(ZoneStatusAlarm2) }
func (s ZoneStatus) Tamper() bool        { return s.Has(ZoneStatusTamper) }
func (s ZoneStatus) BatteryLow() bool    { return s.Has(ZoneStatusBatteryLow) }
func (s ZoneStatus) Supervisory() bool   { return s.Has(ZoneStatusSupervisory) }
func (s ZoneStatus) Restore() bool       { return s.Has(ZoneStatusRestore) }
func (s ZoneStatus) Trouble() bool       { return s.Has(ZoneStatusTrouble) }
func (s ZoneStatus) ACMains() bool       { return s.Has(ZoneStatusACMains) }
func (s ZoneStatus) Test() bool          { return s.Has(ZoneStatusTest) }
func (s ZoneStatus) BatteryDefect() bool { return s.Has(ZoneStatusBatteryDefect) }

// HasZoneStatusBit reports whether bit is set in a raw ZoneStatus value.
func HasZoneStatusBit(status, bit uint16) bool { return status&bit != 0 }

// ZoneStatusNotification is a decoded IAS Zone Status Change Notification.
type ZoneStatusNotification struct {
	Status         uint16
	ExtendedStatus byte
	ZoneID         byte
	Delay          uint16
}

// Bits returns the notification status as a ZoneStatus bitmap.
func (n ZoneStatusNotification) Bits() ZoneStatus { return ZoneStatus(n.Status) }

func (n ZoneStatusNotification) Has(bit uint16) bool { return HasZoneStatusBit(n.Status, bit) }
func (n ZoneStatusNotification) Alarm1() bool        { return n.Bits().Alarm1() }
func (n ZoneStatusNotification) Alarm2() bool        { return n.Bits().Alarm2() }
func (n ZoneStatusNotification) Tamper() bool        { return n.Bits().Tamper() }
func (n ZoneStatusNotification) BatteryLow() bool    { return n.Bits().BatteryLow() }
func (n ZoneStatusNotification) Supervisory() bool   { return n.Bits().Supervisory() }
func (n ZoneStatusNotification) Restore() bool       { return n.Bits().Restore() }
func (n ZoneStatusNotification) Trouble() bool       { return n.Bits().Trouble() }
func (n ZoneStatusNotification) ACMains() bool       { return n.Bits().ACMains() }
func (n ZoneStatusNotification) Test() bool          { return n.Bits().Test() }
func (n ZoneStatusNotification) BatteryDefect() bool { return n.Bits().BatteryDefect() }
func (n ZoneStatusNotification) HasAlarm1() bool     { return n.Alarm1() }
func (n ZoneStatusNotification) HasAlarm2() bool     { return n.Alarm2() }
func (n ZoneStatusNotification) HasTamper() bool     { return n.Tamper() }
func (n ZoneStatusNotification) HasBatteryLow() bool { return n.BatteryLow() }
func (n ZoneStatusNotification) HasTrouble() bool    { return n.Trouble() }

// ParseZoneStatusNotification decodes a Zone Status Change Notification payload.
func ParseZoneStatusNotification(payload []byte) (ZoneStatusNotification, error) {
	if len(payload) < 4 {
		return ZoneStatusNotification{}, fmt.Errorf("zcl: short zone status notification")
	}
	n := ZoneStatusNotification{
		Status:         binary.LittleEndian.Uint16(payload[0:2]),
		ExtendedStatus: payload[2],
		ZoneID:         payload[3],
	}
	if len(payload) >= 6 {
		n.Delay = binary.LittleEndian.Uint16(payload[4:6])
	}
	return n, nil
}

// ParseZoneStatusChangeNotification is an alias for
// ParseZoneStatusNotification.
func ParseZoneStatusChangeNotification(payload []byte) (ZoneStatusNotification, error) {
	return ParseZoneStatusNotification(payload)
}

// EncodeZoneStatusNotification encodes a Zone Status Change Notification
// payload (status bitmap, extended status, zone ID, delay). It accepts either
// a ZoneStatusNotification or the four raw fields.
func EncodeZoneStatusNotification(args ...any) []byte {
	var n ZoneStatusNotification
	switch len(args) {
	case 1:
		switch v := args[0].(type) {
		case ZoneStatusNotification:
			n = v
		case *ZoneStatusNotification:
			if v != nil {
				n = *v
			}
		default:
			n.Status, _ = asUint16(v)
		}
	case 4:
		n.Status, _ = asUint16(args[0])
		n.ExtendedStatus, _ = asByte(args[1])
		n.ZoneID, _ = asByte(args[2])
		n.Delay, _ = asUint16(args[3])
	default:
		return nil
	}
	out := make([]byte, 0, 6)
	out = binary.LittleEndian.AppendUint16(out, n.Status)
	out = append(out, n.ExtendedStatus, n.ZoneID)
	out = binary.LittleEndian.AppendUint16(out, n.Delay)
	return out
}

// EncodeZoneStatusChangeNotification is an alias for
// EncodeZoneStatusNotification.
func EncodeZoneStatusChangeNotification(args ...any) []byte {
	return EncodeZoneStatusNotification(args...)
}

// ZoneEnrollRequest is a decoded IAS Zone Enroll Request.
type ZoneEnrollRequest struct {
	ZoneType         uint16
	ManufacturerCode uint16
}

// ParseZoneEnrollRequest decodes a Zone Enroll Request payload.
func ParseZoneEnrollRequest(payload []byte) (ZoneEnrollRequest, error) {
	if len(payload) < 4 {
		return ZoneEnrollRequest{}, fmt.Errorf("zcl: short zone enroll request")
	}
	return ZoneEnrollRequest{
		ZoneType:         binary.LittleEndian.Uint16(payload[0:2]),
		ManufacturerCode: binary.LittleEndian.Uint16(payload[2:4]),
	}, nil
}

// EncodeZoneEnrollRequest encodes a Zone Enroll Request payload (zone type,
// manufacturer code). It accepts either a ZoneEnrollRequest or the two raw
// fields.
func EncodeZoneEnrollRequest(args ...any) []byte {
	var req ZoneEnrollRequest
	switch len(args) {
	case 1:
		switch v := args[0].(type) {
		case ZoneEnrollRequest:
			req = v
		case *ZoneEnrollRequest:
			if v != nil {
				req = *v
			}
		default:
			req.ZoneType, _ = asUint16(v)
		}
	case 2:
		req.ZoneType, _ = asUint16(args[0])
		req.ManufacturerCode, _ = asUint16(args[1])
	default:
		return nil
	}
	out := binary.LittleEndian.AppendUint16(nil, req.ZoneType)
	return binary.LittleEndian.AppendUint16(out, req.ManufacturerCode)
}

// ZoneEnrollResponse is a decoded/encoded IAS Zone Enroll Response.
type ZoneEnrollResponse struct {
	ResponseCode byte
	ZoneID       byte
}

// ParseZoneEnrollResponse decodes a Zone Enroll Response payload (response
// code, zone ID).
func ParseZoneEnrollResponse(payload []byte) (ZoneEnrollResponse, error) {
	if len(payload) < 2 {
		return ZoneEnrollResponse{}, fmt.Errorf("zcl: short zone enroll response")
	}
	return ZoneEnrollResponse{ResponseCode: payload[0], ZoneID: payload[1]}, nil
}

// EncodeZoneEnrollResponse encodes a Zone Enroll Response payload (response
// code, zone ID). It accepts either a ZoneEnrollResponse or the two raw fields.
func EncodeZoneEnrollResponse(args ...any) []byte {
	var resp ZoneEnrollResponse
	switch len(args) {
	case 1:
		switch v := args[0].(type) {
		case ZoneEnrollResponse:
			resp = v
		case *ZoneEnrollResponse:
			if v != nil {
				resp = *v
			}
		default:
			resp.ResponseCode, _ = asByte(v)
		}
	case 2:
		resp.ResponseCode, _ = asByte(args[0])
		resp.ZoneID, _ = asByte(args[1])
	default:
		return nil
	}
	return []byte{resp.ResponseCode, resp.ZoneID}
}

// EncodeZoneEnrollResponsePayload encodes a Zone Enroll Response from raw
// response code and zone ID values.
func EncodeZoneEnrollResponsePayload(responseCode, zoneID byte) []byte {
	return EncodeZoneEnrollResponse(ZoneEnrollResponse{ResponseCode: responseCode, ZoneID: zoneID})
}

func asUint16(v any) (uint16, bool) {
	switch x := v.(type) {
	case uint16:
		return x, true
	case uint8:
		return uint16(x), true
	case uint32:
		return uint16(x), true
	case uint64:
		return uint16(x), true
	case uint:
		return uint16(x), true
	case int:
		return uint16(x), true
	case int8:
		return uint16(x), true
	case int16:
		return uint16(x), true
	case int32:
		return uint16(x), true
	case int64:
		return uint16(x), true
	case ZoneStatus:
		return uint16(x), true
	}
	return 0, false
}

func asByte(v any) (byte, bool) {
	n, ok := asUint16(v)
	return byte(n), ok
}
