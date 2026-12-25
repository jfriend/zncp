package ezsp

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
)

// EUI64 is an IEEE address in canonical (MSB-first / display) order.
type EUI64 [8]byte

func (e EUI64) String() string {
	var b strings.Builder
	b.Grow(23)
	for i, x := range e {
		if i > 0 {
			b.WriteByte(':')
		}
		fmt.Fprintf(&b, "%02x", x)
	}
	return b.String()
}

// Hex is 16 lowercase hex characters with no separators (open-coordinator-backup).
func (e EUI64) Hex() string {
	return hex.EncodeToString(e[:])
}

func (e EUI64) IsZero() bool {
	return e == EUI64{}
}

// IsWildcard reports whether every byte is 0xFF (matches any device).
func (e EUI64) IsWildcard() bool {
	return e == WildcardEUI64
}

// ParseEUI64 accepts "00124b0000000001" or "00:12:4b:00:00:00:00:01".
func ParseEUI64(s string) (EUI64, error) {
	s = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "0x")
	s = strings.ReplaceAll(s, ":", "")
	s = strings.ReplaceAll(s, "-", "")
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != 8 {
		return EUI64{}, fmt.Errorf("ezsp: invalid EUI64 %q", s)
	}
	var e EUI64
	copy(e[:], raw)
	return e, nil
}

// EncodeEUI64LE writes Ember little-endian EUI64 bytes.
func EncodeEUI64LE(e EUI64) []byte {
	out := make([]byte, 8)
	for i := 0; i < 8; i++ {
		out[i] = e[7-i]
	}
	return out
}

// DecodeEUI64LE reads Ember little-endian EUI64 bytes into canonical order.
func DecodeEUI64LE(p []byte) (EUI64, error) {
	if len(p) < 8 {
		return EUI64{}, ErrShort
	}
	var e EUI64
	for i := 0; i < 8; i++ {
		e[i] = p[7-i]
	}
	return e, nil
}

// NetworkParameters is EmberNetworkParameters (UG100).
type NetworkParameters struct {
	ExtendedPANID EUI64
	PANID         uint16
	RadioTxPower  byte
	RadioChannel  byte
	JoinMethod    byte
	NWKManagerID  uint16
	NWKUpdateID   byte
	Channels      uint32
}

const networkParametersSize = 20

func EncodeNetworkParameters(p NetworkParameters) []byte {
	out := make([]byte, 0, networkParametersSize)
	out = append(out, EncodeEUI64LE(p.ExtendedPANID)...)
	out = binary.LittleEndian.AppendUint16(out, p.PANID)
	out = append(out, p.RadioTxPower, p.RadioChannel, p.JoinMethod)
	out = binary.LittleEndian.AppendUint16(out, p.NWKManagerID)
	out = append(out, p.NWKUpdateID)
	out = binary.LittleEndian.AppendUint32(out, p.Channels)
	return out
}

func DecodeNetworkParameters(p []byte) (NetworkParameters, error) {
	if len(p) < networkParametersSize {
		return NetworkParameters{}, ErrShort
	}
	epid, err := DecodeEUI64LE(p[0:8])
	if err != nil {
		return NetworkParameters{}, err
	}
	return NetworkParameters{
		ExtendedPANID: epid,
		PANID:         binary.LittleEndian.Uint16(p[8:10]),
		RadioTxPower:  p[10],
		RadioChannel:  p[11],
		JoinMethod:    p[12],
		NWKManagerID:  binary.LittleEndian.Uint16(p[13:15]),
		NWKUpdateID:   p[15],
		Channels:      binary.LittleEndian.Uint32(p[16:20]),
	}, nil
}

// InitialSecurityState is EmberInitialSecurityState.
type InitialSecurityState struct {
	Bitmask            uint16
	PreconfiguredKey   [16]byte
	NetworkKey         [16]byte
	NetworkKeySequence byte
	TrustCenterEUI64   EUI64
}

const initialSecuritySize = 2 + 16 + 16 + 1 + 8

func EncodeInitialSecurity(s InitialSecurityState) []byte {
	out := make([]byte, 0, initialSecuritySize)
	out = binary.LittleEndian.AppendUint16(out, s.Bitmask)
	out = append(out, s.PreconfiguredKey[:]...)
	out = append(out, s.NetworkKey[:]...)
	out = append(out, s.NetworkKeySequence)
	out = append(out, EncodeEUI64LE(s.TrustCenterEUI64)...)
	return out
}

func DecodeInitialSecurity(p []byte) (InitialSecurityState, error) {
	if len(p) < initialSecuritySize {
		return InitialSecurityState{}, ErrShort
	}
	var s InitialSecurityState
	s.Bitmask = binary.LittleEndian.Uint16(p[0:2])
	copy(s.PreconfiguredKey[:], p[2:18])
	copy(s.NetworkKey[:], p[18:34])
	s.NetworkKeySequence = p[34]
	e, err := DecodeEUI64LE(p[35:43])
	if err != nil {
		return InitialSecurityState{}, err
	}
	s.TrustCenterEUI64 = e
	return s, nil
}

// SecManContext is sl_zb_sec_man_context_t as of EZSP v13
// (derived_type widened to uint16 vs v12).
type SecManContext struct {
	CoreKeyType         byte
	KeyIndex            byte
	DerivedType         uint16
	EUI64               EUI64
	MultiNetworkIndex   byte
	Flags               byte
	PSAKeyAlgPermission uint32
}

const secManContextSize = 18

func EncodeSecManContext(c SecManContext) []byte {
	out := make([]byte, 0, secManContextSize)
	out = append(out, c.CoreKeyType, c.KeyIndex)
	out = binary.LittleEndian.AppendUint16(out, c.DerivedType)
	out = append(out, EncodeEUI64LE(c.EUI64)...)
	out = append(out, c.MultiNetworkIndex, c.Flags)
	out = binary.LittleEndian.AppendUint32(out, c.PSAKeyAlgPermission)
	return out
}

func DecodeSecManContext(p []byte) (SecManContext, error) {
	if len(p) < secManContextSize {
		return SecManContext{}, ErrShort
	}
	e, err := DecodeEUI64LE(p[4:12])
	if err != nil {
		return SecManContext{}, err
	}
	return SecManContext{
		CoreKeyType:         p[0],
		KeyIndex:            p[1],
		DerivedType:         binary.LittleEndian.Uint16(p[2:4]),
		EUI64:               e,
		MultiNetworkIndex:   p[12],
		Flags:               p[13],
		PSAKeyAlgPermission: binary.LittleEndian.Uint32(p[14:18]),
	}, nil
}

func NetworkKeyContext() SecManContext {
	return SecManContext{CoreKeyType: SecManKeyNetwork, KeyIndex: 0}
}

func TCLinkKeyContext() SecManContext {
	return SecManContext{CoreKeyType: SecManKeyTCLink}
}

// NetworkKeyInfo is sl_zb_sec_man_network_key_info_t.
type NetworkKeyInfo struct {
	NetworkKeySet          bool
	AlternateNetworkKeySet bool
	NetworkKeySequence     byte
	AltNetworkKeySequence  byte
	NetworkKeyFrameCounter uint32
}

const networkKeyInfoSize = 8

func DecodeNetworkKeyInfo(p []byte) (NetworkKeyInfo, error) {
	if len(p) < networkKeyInfoSize {
		return NetworkKeyInfo{}, ErrShort
	}
	return NetworkKeyInfo{
		NetworkKeySet:          p[0] != 0,
		AlternateNetworkKeySet: p[1] != 0,
		NetworkKeySequence:     p[2],
		AltNetworkKeySequence:  p[3],
		NetworkKeyFrameCounter: binary.LittleEndian.Uint32(p[4:8]),
	}, nil
}

func EncodeNetworkKeyInfo(i NetworkKeyInfo) []byte {
	out := make([]byte, networkKeyInfoSize)
	if i.NetworkKeySet {
		out[0] = 1
	}
	if i.AlternateNetworkKeySet {
		out[1] = 1
	}
	out[2] = i.NetworkKeySequence
	out[3] = i.AltNetworkKeySequence
	binary.LittleEndian.PutUint32(out[4:8], i.NetworkKeyFrameCounter)
	return out
}

// ChannelMask sets bits for each 802.15.4 channel in chs.
func ChannelMask(chs ...byte) uint32 {
	var m uint32
	for _, c := range chs {
		if c <= 31 {
			m |= 1 << c
		}
	}
	return m
}

// ChannelsFromMask returns channels 11–26 present in mask.
func ChannelsFromMask(mask uint32) []byte {
	out := make([]byte, 0, 16)
	for c := MinChannel; c <= MaxChannel; c++ {
		if mask&(1<<c) != 0 {
			out = append(out, c)
		}
	}
	return out
}

func ValidChannel(ch byte) bool {
	return ch >= MinChannel && ch <= MaxChannel
}

func NetworkStatusName(s byte) string {
	switch s {
	case NetworkStatusNoNetwork:
		return "BLANK"
	case NetworkStatusJoining:
		return "JOINING"
	case NetworkStatusJoined:
		return "JOINED"
	case NetworkStatusJoinedNoParent:
		return "JOINED_NO_PARENT"
	case NetworkStatusLeaving:
		return "LEAVING"
	default:
		return fmt.Sprintf("0x%02x", s)
	}
}

func NodeTypeName(t byte) string {
	switch t {
	case NodeTypeCoordinator:
		return "coordinator"
	case NodeTypeRouter:
		return "router"
	case NodeTypeEndDevice:
		return "end-device"
	default:
		return "unknown"
	}
}
