package ezsp

import (
	"encoding/binary"
	"fmt"
)

// EmberOutgoingMessageType
const (
	OutDirect    byte = 0x00
	OutViaAddressTable byte = 0x01
	OutViaBinding      byte = 0x02
	OutMulticast       byte = 0x03
	OutBroadcast       byte = 0x04
)

// EmberIncomingMessageType
const (
	InUnicast         byte = 0x00
	InUnicastReply    byte = 0x01
	InMulticast       byte = 0x02
	InMulticastLoopback byte = 0x03
	InBroadcast       byte = 0x04
	InBroadcastLoopback byte = 0x05
	InManyToOne       byte = 0x06
)

// Common broadcast addresses.
const (
	BroadcastAllDevices   uint16 = 0xFFFF
	BroadcastRoutersCoords uint16 = 0xFFFC
	BroadcastRxOnWhenIdle uint16 = 0xFFFD
)

// EmberApsOption bits used by the host.
const (
	APSOptionNONE            uint16 = 0x0000
	APSOptionEncryption      uint16 = 0x0020
	APSOptionRetry           uint16 = 0x0040
	APSOptionEnableRouteDiscovery uint16 = 0x0100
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
	Type          byte
	APS           APSFrame
	LastHopLQI    byte
	LastHopRSSI   int8
	Sender        uint16
	BindingIndex  byte
	AddressIndex  byte
	Contents      []byte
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
