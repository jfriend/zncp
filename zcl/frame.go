// Package zcl implements a practical Zigbee Cluster Library foundation and common clusters.
package zcl

import (
	"encoding/binary"
	"fmt"
)

// Frame control bits.
const (
	FCTypeProfileWide         byte = 0x00
	FCTypeClusterSpecific     byte = 0x01
	FCManufacturerSpecific    byte = 0x04
	FCDirectionServerToClient byte = 0x08
	FCDisableDefaultResponse  byte = 0x10
)

// Global commands.
const (
	CmdReadAttributes             byte = 0x00
	CmdReadAttributesResponse     byte = 0x01
	CmdWriteAttributes            byte = 0x02
	CmdWriteAttributesResponse    byte = 0x04
	CmdConfigureReporting         byte = 0x06
	CmdConfigureReportingResponse byte = 0x07
	CmdReportAttributes           byte = 0x0A
	CmdDefaultResponse            byte = 0x0B
)

// Common ZCL status codes.
const (
	StatusSuccess                   byte = 0x00
	StatusFailure                   byte = 0x01
	StatusMalformedCommand          byte = 0x80
	StatusUnsupportedClusterCommand byte = 0x81
	StatusUnsupportedGeneralCommand byte = 0x82
	StatusUnsupportedAttribute      byte = 0x86
	StatusInvalidValue              byte = 0x87
)

// Data types.
const (
	TypeNull        byte = 0x00
	TypeBool        byte = 0x10
	TypeBitmap8     byte = 0x18
	TypeBitmap16    byte = 0x19
	TypeBitmap32    byte = 0x1b
	TypeUint8       byte = 0x20
	TypeUint16      byte = 0x21
	TypeUint24      byte = 0x22
	TypeUint32      byte = 0x23
	TypeInt8        byte = 0x28
	TypeInt16       byte = 0x29
	TypeInt24       byte = 0x2a
	TypeInt32       byte = 0x2b
	TypeEnum8       byte = 0x30
	TypeEnum16      byte = 0x31
	TypeOctetString byte = 0x41
	TypeString      byte = 0x42
	TypeUTC         byte = 0xe2
	TypeIEEEAddress byte = 0xf0
	TypeEUI64       byte = TypeIEEEAddress
)

// Common cluster IDs.
const (
	ClusterBasic        uint16 = 0x0000
	ClusterPowerConfig  uint16 = 0x0001
	ClusterIdentify     uint16 = 0x0003
	ClusterGroups       uint16 = 0x0004
	ClusterScenes       uint16 = 0x0005
	ClusterOnOff        uint16 = 0x0006
	ClusterLevelControl uint16 = 0x0008
	ClusterTime         uint16 = 0x000A
	ClusterTemperature  uint16 = 0x0402
	ClusterHumidity     uint16 = 0x0405
	ClusterOccupancy    uint16 = 0x0406
	ClusterIASZone      uint16 = 0x0500
)

// Basic attributes.
const (
	AttrZCLVersion       uint16 = 0x0000
	AttrManufacturerName uint16 = 0x0004
	AttrModelIdentifier  uint16 = 0x0005
	AttrPowerSource      uint16 = 0x0007
)

// OnOff
const (
	AttrOnOff uint16 = 0x0000
	CmdOff    byte   = 0x00
	CmdOn     byte   = 0x01
	CmdToggle byte   = 0x02
)

// Level
const (
	AttrCurrentLevel    uint16 = 0x0000
	CmdMoveToLevel      byte   = 0x00
	CmdMove             byte   = 0x01
	CmdStep             byte   = 0x02
	CmdStop             byte   = 0x03
	CmdMoveToLevelOnOff byte   = 0x04
	CmdMoveOnOff        byte   = 0x05
	CmdStepOnOff        byte   = 0x06
	CmdStopOnOff        byte   = 0x07
)

// Scenes
const (
	CmdSceneAdd           byte = 0x00
	CmdSceneView          byte = 0x01
	CmdSceneRemove        byte = 0x02
	CmdSceneRemoveAll     byte = 0x03
	CmdSceneStore         byte = 0x04
	CmdSceneRecall        byte = 0x05
	CmdSceneGetMembership byte = 0x06
	CmdSceneEnhancedAdd   byte = 0x40
	CmdSceneEnhancedView  byte = 0x41
	CmdSceneCopy          byte = 0x42
)

// Time cluster attributes.
const (
	AttrTime           uint16 = 0x0000
	AttrTimeStatus     uint16 = 0x0001
	AttrTimeZone       uint16 = 0x0002
	AttrDstStart       uint16 = 0x0003
	AttrDstEnd         uint16 = 0x0004
	AttrDstShift       uint16 = 0x0005
	AttrStandardTime   uint16 = 0x0006
	AttrLocalTime      uint16 = 0x0007
	AttrLastSetTime    uint16 = 0x0008
	AttrValidUntilTime uint16 = 0x0009
)

// IAS Zone cluster attributes, commands and statuses.
const (
	AttrZoneState                   uint16 = 0x0000
	AttrZoneType                    uint16 = 0x0001
	AttrZoneStatus                  uint16 = 0x0002
	AttrIASCIEAddress               uint16 = 0x0010
	AttrZoneID                      uint16 = 0x0011
	AttrZoneSensitivityLevel        uint16 = 0x0013
	CmdZoneStatusChangeNotification byte   = 0x00 // server to client
	CmdZoneEnrollRequest            byte   = 0x01 // server to client
	CmdZoneEnrollResponse           byte   = 0x00 // client to server
	CmdInitiateNormalOperation      byte   = 0x01 // client to server
	CmdInitiateTestMode             byte   = 0x02 // client to server
	ZoneEnrollSuccess               byte   = 0x00
	ZoneEnrollNotSupported          byte   = 0x01
	ZoneEnrollNoEnrollPermit        byte   = 0x02
	ZoneEnrollTooManyZones          byte   = 0x03
	DefaultZoneID                   byte   = 0x01
)

// Temperature / Humidity measured value attrs.
const (
	AttrMeasuredValue uint16 = 0x0000
)

// Power config
const (
	AttrBatteryPercentageRemaining uint16 = 0x0021
	AttrBatteryVoltage             uint16 = 0x0020
)

// Frame is a decoded ZCL APS payload.
type Frame struct {
	ManufacturerSpecific bool
	ManufacturerCode     uint16
	ClusterSpecific      bool
	DirectionToClient    bool
	DisableDefaultResp   bool
	Seq                  byte
	Command              byte
	Payload              []byte
}

func Parse(p []byte) (Frame, error) {
	if len(p) < 3 {
		return Frame{}, fmt.Errorf("zcl: short frame")
	}
	fc := p[0]
	f := Frame{
		ManufacturerSpecific: fc&FCManufacturerSpecific != 0,
		ClusterSpecific:      fc&FCTypeClusterSpecific != 0,
		DirectionToClient:    fc&FCDirectionServerToClient != 0,
		DisableDefaultResp:   fc&FCDisableDefaultResponse != 0,
	}
	off := 1
	if f.ManufacturerSpecific {
		if len(p) < off+2+2 {
			return Frame{}, fmt.Errorf("zcl: short mfr frame")
		}
		f.ManufacturerCode = binary.LittleEndian.Uint16(p[off : off+2])
		off += 2
	}
	if len(p) < off+2 {
		return Frame{}, fmt.Errorf("zcl: short header")
	}
	f.Seq = p[off]
	f.Command = p[off+1]
	f.Payload = append([]byte(nil), p[off+2:]...)
	return f, nil
}

// DecodeFrame decodes a general ZCL frame (profile-wide or cluster-specific)
// from an HA APS payload, preserving the frame control flags, manufacturer
// code, sequence number, command ID, and a copy of the raw payload.
func DecodeFrame(contents []byte) (Frame, error) {
	return Parse(contents)
}

func Encode(f Frame) []byte {
	fc := byte(0)
	if f.ClusterSpecific {
		fc |= FCTypeClusterSpecific
	}
	if f.ManufacturerSpecific {
		fc |= FCManufacturerSpecific
	}
	if f.DirectionToClient {
		fc |= FCDirectionServerToClient
	}
	if f.DisableDefaultResp {
		fc |= FCDisableDefaultResponse
	}
	out := []byte{fc}
	if f.ManufacturerSpecific {
		out = binary.LittleEndian.AppendUint16(out, f.ManufacturerCode)
	}
	out = append(out, f.Seq, f.Command)
	out = append(out, f.Payload...)
	return out
}

// AttributeReport is one Report Attributes entry.
type AttributeReport struct {
	ID   uint16
	Type byte
	Data []byte
}

func ParseReportAttributes(payload []byte) ([]AttributeReport, error) {
	var out []AttributeReport
	off := 0
	for off+3 <= len(payload) {
		id := binary.LittleEndian.Uint16(payload[off : off+2])
		typ := payload[off+2]
		off += 3
		n, err := typeSize(typ, payload[off:])
		if err != nil {
			return out, err
		}
		if off+n > len(payload) {
			return out, fmt.Errorf("zcl: short attribute data")
		}
		out = append(out, AttributeReport{ID: id, Type: typ, Data: append([]byte(nil), payload[off:off+n]...)})
		off += n
	}
	return out, nil
}

func typeSize(typ byte, rest []byte) (int, error) {
	switch typ {
	case TypeNull, TypeBool, TypeBitmap8, TypeUint8, TypeInt8, TypeEnum8:
		return 1, nil
	case TypeBitmap16, TypeUint16, TypeInt16, TypeEnum16:
		return 2, nil
	case TypeUint24, TypeInt24:
		return 3, nil
	case TypeBitmap32, TypeUint32, TypeInt32, TypeUTC:
		return 4, nil
	case TypeIEEEAddress:
		return 8, nil
	case TypeString, TypeOctetString:
		if len(rest) < 1 {
			return 0, fmt.Errorf("zcl: short string")
		}
		return 1 + int(rest[0]), nil
	default:
		return 0, fmt.Errorf("zcl: unsupported type 0x%02x", typ)
	}
}

func (a AttributeReport) Uint() (uint64, bool) {
	switch a.Type {
	case TypeBool, TypeBitmap8, TypeUint8, TypeEnum8:
		if len(a.Data) >= 1 {
			return uint64(a.Data[0]), true
		}
	case TypeBitmap16, TypeUint16, TypeEnum16:
		if len(a.Data) >= 2 {
			return uint64(binary.LittleEndian.Uint16(a.Data)), true
		}
	case TypeUint24:
		if len(a.Data) >= 3 {
			return uint64(a.Data[0]) | uint64(a.Data[1])<<8 | uint64(a.Data[2])<<16, true
		}
	case TypeBitmap32, TypeUint32, TypeUTC:
		if len(a.Data) >= 4 {
			return uint64(binary.LittleEndian.Uint32(a.Data)), true
		}
	}
	return 0, false
}

func (a AttributeReport) Int() (int64, bool) {
	switch a.Type {
	case TypeInt8:
		if len(a.Data) >= 1 {
			return int64(int8(a.Data[0])), true
		}
	case TypeInt16:
		if len(a.Data) >= 2 {
			return int64(int16(binary.LittleEndian.Uint16(a.Data))), true
		}
	case TypeInt24:
		if len(a.Data) >= 3 {
			v := int32(a.Data[0]) | int32(a.Data[1])<<8 | int32(a.Data[2])<<16
			if v&0x800000 != 0 {
				v |= ^0xFFFFFF
			}
			return int64(v), true
		}
	case TypeInt32:
		if len(a.Data) >= 4 {
			return int64(int32(binary.LittleEndian.Uint32(a.Data))), true
		}
	}
	return 0, false
}

func (a AttributeReport) String() (string, bool) {
	if a.Type != TypeString || len(a.Data) < 1 {
		return "", false
	}
	n := int(a.Data[0])
	if len(a.Data) < 1+n {
		return "", false
	}
	return string(a.Data[1 : 1+n]), true
}

// ReadAttributes builds a Read Attributes command payload.
func ReadAttributes(ids ...uint16) []byte {
	out := make([]byte, 0, 2*len(ids))
	for _, id := range ids {
		out = binary.LittleEndian.AppendUint16(out, id)
	}
	return out
}

// ParseReadAttributes decodes a Read Attributes request payload.
func ParseReadAttributes(payload []byte) ([]uint16, error) {
	if len(payload)%2 != 0 {
		return nil, fmt.Errorf("zcl: short read attributes payload")
	}
	ids := make([]uint16, 0, len(payload)/2)
	for off := 0; off < len(payload); off += 2 {
		ids = append(ids, binary.LittleEndian.Uint16(payload[off:off+2]))
	}
	return ids, nil
}

// EncodeReadAttributesResponse builds a Read Attributes Response payload for
// the requested IDs. Reports not present in reports are answered with
// StatusUnsupportedAttribute.
func EncodeReadAttributesResponse(ids []uint16, reports []AttributeReport) []byte {
	byID := make(map[uint16]AttributeReport, len(reports))
	for _, r := range reports {
		byID[r.ID] = r
	}
	out := make([]byte, 0, len(ids)*4)
	for _, id := range ids {
		out = binary.LittleEndian.AppendUint16(out, id)
		r, ok := byID[id]
		if !ok {
			out = append(out, StatusUnsupportedAttribute)
			continue
		}
		out = append(out, StatusSuccess, r.Type)
		out = append(out, r.Data...)
	}
	return out
}

// ConfigureReportingEntry builds one configure-reporting record (direction 0 = reported).
func ConfigureReportingEntry(attr uint16, dataType byte, min, max uint16, reportableChange []byte) []byte {
	out := []byte{0x00} // direction: reported
	out = binary.LittleEndian.AppendUint16(out, attr)
	out = append(out, dataType)
	out = binary.LittleEndian.AppendUint16(out, min)
	out = binary.LittleEndian.AppendUint16(out, max)
	out = append(out, reportableChange...)
	return out
}

// TemperatureCelsius converts ZCL Temperature MeasuredValue (0.01°C) to °C.
func TemperatureCelsius(raw int16) float64 {
	return float64(raw) / 100.0
}

// HumidityPercent converts ZCL RelativeHumidity MeasuredValue (0.01%) to %.
func HumidityPercent(raw uint16) float64 {
	return float64(raw) / 100.0
}

// BatteryPercent converts Power Config BatteryPercentageRemaining (0.5% units) to %.
func BatteryPercent(raw uint8) float64 {
	return float64(raw) / 2.0
}

// BatteryVoltageVolts converts Power Config BatteryVoltage (100 mV units) to V.
func BatteryVoltageVolts(raw uint8) float64 {
	return float64(raw) / 10.0
}
