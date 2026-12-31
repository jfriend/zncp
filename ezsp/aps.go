package ezsp

import (
	"encoding/binary"
	"fmt"
)

// EmberOutgoingMessageType
const (
	OutDirect          byte = 0x00
	OutViaAddressTable byte = 0x01
	OutViaBinding      byte = 0x02
	OutMulticast       byte = 0x03
	OutBroadcast       byte = 0x04
)

// EmberIncomingMessageType
const (
	InUnicast           byte = 0x00
	InUnicastReply      byte = 0x01
	InMulticast         byte = 0x02
	InMulticastLoopback byte = 0x03
	InBroadcast         byte = 0x04
	InBroadcastLoopback byte = 0x05
	InManyToOne         byte = 0x06
)

// Common broadcast addresses.
const (
	BroadcastAllDevices    uint16 = 0xFFFF
	BroadcastRoutersCoords uint16 = 0xFFFC
	BroadcastRxOnWhenIdle  uint16 = 0xFFFD
)

// EmberApsOption bits used by the host.
const (
	APSOptionNONE                   uint16 = 0x0000
	APSOptionEncryption             uint16 = 0x0020
	APSOptionRetry                  uint16 = 0x0040
	APSOptionEnableRouteDiscovery   uint16 = 0x0100
	APSOptionEnableAddressDiscovery uint16 = 0x1000
)

// Zigbee profile IDs.
const (
	ProfileZDO uint16 = 0x0000
	ProfileHA  uint16 = 0x0104
)

// APSFrame is EmberApsFrame (11 bytes on the wire).
type APSFrame struct {
	ProfileID           uint16
	ClusterID           uint16
	SourceEndpoint      byte
	DestinationEndpoint byte
	Options             uint16
	GroupID             uint16
	Sequence            byte
}

const apsFrameSize = 11

func EncodeAPSFrame(f APSFrame) []byte {
	out := make([]byte, 0, apsFrameSize)
	out = binary.LittleEndian.AppendUint16(out, f.ProfileID)
	out = binary.LittleEndian.AppendUint16(out, f.ClusterID)
	out = append(out, f.SourceEndpoint, f.DestinationEndpoint)
	out = binary.LittleEndian.AppendUint16(out, f.Options)
	out = binary.LittleEndian.AppendUint16(out, f.GroupID)
	out = append(out, f.Sequence)
	return out
}

func DecodeAPSFrame(p []byte) (APSFrame, error) {
	if len(p) < apsFrameSize {
		return APSFrame{}, ErrShort
	}
	return APSFrame{
		ProfileID:           binary.LittleEndian.Uint16(p[0:2]),
		ClusterID:           binary.LittleEndian.Uint16(p[2:4]),
		SourceEndpoint:      p[4],
		DestinationEndpoint: p[5],
		Options:             binary.LittleEndian.Uint16(p[6:8]),
		GroupID:             binary.LittleEndian.Uint16(p[8:10]),
		Sequence:            p[10],
	}, nil
}

// IncomingMessage is the EZSP v13 incomingMessageHandler payload.
type IncomingMessage struct {
	Type         byte
	APS          APSFrame
	LastHopLQI   byte
	LastHopRSSI  int8
	Sender       uint16
	BindingIndex byte
	AddressIndex byte
	Contents     []byte
}

func DecodeIncomingMessage(p []byte) (IncomingMessage, error) {
	if len(p) < 1+apsFrameSize+6 {
		return IncomingMessage{}, ErrShort
	}
	aps, err := DecodeAPSFrame(p[1 : 1+apsFrameSize])
	if err != nil {
		return IncomingMessage{}, err
	}
	off := 1 + apsFrameSize
	m := IncomingMessage{
		Type:         p[0],
		APS:          aps,
		LastHopLQI:   p[off],
		LastHopRSSI:  int8(p[off+1]),
		Sender:       binary.LittleEndian.Uint16(p[off+2 : off+4]),
		BindingIndex: p[off+4],
		AddressIndex: p[off+5],
	}
	off += 6
	if len(p) < off+1 {
		return IncomingMessage{}, ErrShort
	}
	n := int(p[off])
	off++
	if len(p) < off+n {
		return IncomingMessage{}, ErrShort
	}
	m.Contents = append([]byte(nil), p[off:off+n]...)
	return m, nil
}

// ChildJoin is the childJoinHandler callback.
type ChildJoin struct {
	Index   byte
	Joining bool
	ChildID uint16
	EUI64   EUI64
	Type    byte
}

func DecodeChildJoin(p []byte) (ChildJoin, error) {
	if len(p) < 1+1+2+8+1 {
		return ChildJoin{}, ErrShort
	}
	e, err := DecodeEUI64LE(p[4:12])
	if err != nil {
		return ChildJoin{}, err
	}
	return ChildJoin{
		Index:   p[0],
		Joining: p[1] != 0,
		ChildID: binary.LittleEndian.Uint16(p[2:4]),
		EUI64:   e,
		Type:    p[12],
	}, nil
}

// EmberDeviceUpdate (trustCenterJoinHandler status byte).
const (
	DeviceUpdateSecuredRejoin   byte = 0x00
	DeviceUpdateUnsecuredJoin   byte = 0x01
	DeviceUpdateDeviceLeft      byte = 0x02
	DeviceUpdateUnsecuredRejoin byte = 0x03
)

// DeviceUpdateName names an EmberDeviceUpdate value.
func DeviceUpdateName(s byte) string {
	switch s {
	case DeviceUpdateSecuredRejoin:
		return "secured_rejoin"
	case DeviceUpdateUnsecuredJoin:
		return "unsecured_join"
	case DeviceUpdateDeviceLeft:
		return "device_left"
	case DeviceUpdateUnsecuredRejoin:
		return "unsecured_rejoin"
	default:
		return fmt.Sprintf("0x%02x", s)
	}
}

// EmberJoinDecision (trustCenterJoinHandler policyDecision byte).
const (
	JoinDecisionUsePreconfiguredKey byte = 0x00
	JoinDecisionSendKeyInTheClear   byte = 0x01
	JoinDecisionDenyJoin            byte = 0x02
	JoinDecisionNoAction            byte = 0x03
	JoinDecisionAllowRejoinsOnly    byte = 0x04
)

// JoinDecisionName names an EmberJoinDecision value.
func JoinDecisionName(d byte) string {
	switch d {
	case JoinDecisionUsePreconfiguredKey:
		return "use_preconfigured_key"
	case JoinDecisionSendKeyInTheClear:
		return "send_key_in_the_clear"
	case JoinDecisionDenyJoin:
		return "deny_join"
	case JoinDecisionNoAction:
		return "no_action"
	case JoinDecisionAllowRejoinsOnly:
		return "allow_rejoins_only"
	default:
		return fmt.Sprintf("0x%02x", d)
	}
}

// TrustCenterJoin is the trustCenterJoinHandler callback (0x0024): the
// NCP's Trust Center decision for a node that joined, rejoined, or left.
// Wire: newNodeId (uint16 LE), newNodeEui64 (EUI64 LE), status (uint8
// EmberDeviceUpdate), policyDecision (uint8 EmberJoinDecision),
// parentOfNewNodeId (uint16 LE).
type TrustCenterJoin struct {
	NodeID         uint16
	EUI64          EUI64
	Status         byte
	PolicyDecision byte
	ParentID       uint16
}

const trustCenterJoinSize = 2 + 8 + 1 + 1 + 2

// DecodeTrustCenterJoin reads trustCenterJoinHandler params.
func DecodeTrustCenterJoin(p []byte) (TrustCenterJoin, error) {
	if len(p) < trustCenterJoinSize {
		return TrustCenterJoin{}, ErrShort
	}
	e, err := DecodeEUI64LE(p[2:10])
	if err != nil {
		return TrustCenterJoin{}, err
	}
	return TrustCenterJoin{
		NodeID:         binary.LittleEndian.Uint16(p[0:2]),
		EUI64:          e,
		Status:         p[10],
		PolicyDecision: p[11],
		ParentID:       binary.LittleEndian.Uint16(p[12:14]),
	}, nil
}

// EncodeTrustCenterJoin marshals trustCenterJoinHandler params (fake NCP / tests).
func EncodeTrustCenterJoin(tc TrustCenterJoin) []byte {
	out := make([]byte, 0, trustCenterJoinSize)
	out = binary.LittleEndian.AppendUint16(out, tc.NodeID)
	out = append(out, EncodeEUI64LE(tc.EUI64)...)
	out = append(out, tc.Status, tc.PolicyDecision)
	out = binary.LittleEndian.AppendUint16(out, tc.ParentID)
	return out
}

// EncodeLVBytes prefixes a uint8 length (EZSP messageContents style).
func EncodeLVBytes(msg []byte) ([]byte, error) {
	if len(msg) > 255 {
		return nil, fmt.Errorf("ezsp: message longer than 255 bytes")
	}
	out := make([]byte, 0, 1+len(msg))
	out = append(out, byte(len(msg)))
	out = append(out, msg...)
	return out, nil
}

// IncomingRouteRecord is the EZSP incomingRouteRecordHandler payload
// (0x0059, UG600 "Messaging Frames"): a passive route record the NCP
// reports when a routed packet arrives carrying its relay chain. Wire:
// source (uint16 LE), sourceEui (EUI64 LE), lastHopLqi (uint8),
// lastHopRssi (int8), relayCount (uint8), relayList (relayCount uint16
// LE node IDs). Relays are in the order they appended themselves to the
// record as the packet travelled toward the coordinator — first hop
// from the source first — and do not include the source or the
// coordinator (0x0000). Capturing it costs no extra radio traffic.
type IncomingRouteRecord struct {
	Source      uint16
	SourceEUI64 EUI64
	LastHopLQI  byte
	LastHopRSSI int8
	Relays      []uint16
}

// DecodeIncomingRouteRecord reads incomingRouteRecordHandler params.
func DecodeIncomingRouteRecord(p []byte) (IncomingRouteRecord, error) {
	// source(2) + sourceEui(8) + lqi(1) + rssi(1) + relayCount(1)
	if len(p) < 13 {
		return IncomingRouteRecord{}, ErrShort
	}
	eui, err := DecodeEUI64LE(p[2:10])
	if err != nil {
		return IncomingRouteRecord{}, err
	}
	n := int(p[12])
	if len(p) < 13+2*n {
		return IncomingRouteRecord{}, ErrShort
	}
	rr := IncomingRouteRecord{
		Source:      binary.LittleEndian.Uint16(p[0:2]),
		SourceEUI64: eui,
		LastHopLQI:  p[10],
		LastHopRSSI: int8(p[11]),
		Relays:      make([]uint16, 0, n),
	}
	for i := 0; i < n; i++ {
		rr.Relays = append(rr.Relays, binary.LittleEndian.Uint16(p[13+2*i:15+2*i]))
	}
	return rr, nil
}

// EncodeIncomingRouteRecord marshals incomingRouteRecordHandler params
// (fake NCP / tests).
func EncodeIncomingRouteRecord(rr IncomingRouteRecord) ([]byte, error) {
	if len(rr.Relays) > 255 {
		return nil, fmt.Errorf("ezsp: route record relays %d exceeds uint8 relayCount", len(rr.Relays))
	}
	out := make([]byte, 0, 13+2*len(rr.Relays))
	out = binary.LittleEndian.AppendUint16(out, rr.Source)
	out = append(out, EncodeEUI64LE(rr.SourceEUI64)...)
	out = append(out, rr.LastHopLQI, byte(rr.LastHopRSSI), byte(len(rr.Relays)))
	for _, r := range rr.Relays {
		out = binary.LittleEndian.AppendUint16(out, r)
	}
	return out, nil
}

func DecodeLVBytes(p []byte) ([]byte, int, error) {
	if len(p) < 1 {
		return nil, 0, ErrShort
	}
	n := int(p[0])
	if len(p) < 1+n {
		return nil, 0, ErrShort
	}
	return append([]byte(nil), p[1:1+n]...), 1 + n, nil
}
