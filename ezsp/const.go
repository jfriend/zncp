package ezsp

import "fmt"

const (
	// MinProtocolVersion is the oldest EZSP version zncp will speak (EmberZNet 7.4.x).
	MinProtocolVersion = 13
	// DesiredProtocolVersion is sent in the first version command.
	DesiredProtocolVersion = MinProtocolVersion
	StackTypeMesh          = 0x02
)

// Frame IDs used in v0.1 (numeric list in UG100 / EmberZNet 7.4).
const (
	IDVersion uint16 = 0x0000
	IDNop     uint16 = 0x0005

	IDNetworkInit             uint16 = 0x0017
	IDNetworkState            uint16 = 0x0018
	IDStackStatusHandler      uint16 = 0x0019
	IDFormNetwork             uint16 = 0x001E
	IDLeaveNetwork            uint16 = 0x0020
	IDGetEui64                uint16 = 0x0026
	IDGetNodeId               uint16 = 0x0027
	IDGetNetworkParameters    uint16 = 0x0028
	IDSetInitialSecurity      uint16 = 0x0068
	IDGetCurrentSecurity      uint16 = 0x0069
	IDTokenFactoryReset       uint16 = 0x0077
	IDGetValue                uint16 = 0x00AA
	IDSetValue                uint16 = 0x00AB
	IDSecManExportKey         uint16 = 0x0114
	IDSecManImportKey         uint16 = 0x0115
	IDSecManGetNetworkKeyInfo uint16 = 0x0116
)

// EmberStatus (uint8) values used by the host.
const (
	EmberSuccess     byte = 0x00
	EmberInvalidCall byte = 0x70
	EmberNetworkUp   byte = 0x90
	EmberNetworkDown byte = 0x91
	EmberNotJoined   byte = 0x93
)

// EzspStatus (uint8) values.
const (
	EzspSuccess           byte = 0x00
	EzspErrorInvalidValue byte = 0x36 // SL_ZIGBEE_EZSP_ERROR_INVALID_VALUE (e.g. duplicate endpoint)
	EzspErrorInvalidCall  byte = 0x38 // SL_ZIGBEE_EZSP_ERROR_INVALID_CALL (e.g. addEndpoint after NETWORK_UP)
)

// sl_Status (uint32, little-endian on the wire).
const (
	SLStatusOK   uint32 = 0x0000
	SLStatusFail uint32 = 0x0001
)

// EmberNetworkStatus
const (
	NetworkStatusNoNetwork      byte = 0x00
	NetworkStatusJoining        byte = 0x01
	NetworkStatusJoined         byte = 0x02
	NetworkStatusJoinedNoParent byte = 0x03
	NetworkStatusLeaving        byte = 0x04
)

// EmberNodeType
const (
	NodeTypeUnknown     byte = 0x00
	NodeTypeCoordinator byte = 0x01
	NodeTypeRouter      byte = 0x02
	NodeTypeEndDevice   byte = 0x03
)

// EmberJoinMethod
const (
	JoinMACAssociation     byte = 0x00
	JoinConfiguredNWKState byte = 0x03
)

// EmberInitialSecurityBitmask (uint16)
const (
	SecTrustCenterGlobalLinkKey uint16 = 0x0004
	SecHaveTrustCenterEUI64     uint16 = 0x0040
	SecTrustCenterHashedLinkKey uint16 = 0x0084
	SecHavePreconfiguredKey     uint16 = 0x0100
	SecHaveNetworkKey           uint16 = 0x0200
	SecRequireEncryptedKey      uint16 = 0x0800
	SecNoFrameCounterReset      uint16 = 0x1000
)

// ZigBee 3 coordinator form bitmask (hashed TCLK, global link key, encrypted NWK key).
const SecFormZ3 uint16 = SecTrustCenterGlobalLinkKey | SecHavePreconfiguredKey |
	SecHaveNetworkKey | SecTrustCenterHashedLinkKey | SecRequireEncryptedKey

// EzspValueId
const (
	ValueNWKFrameCounter byte = 0x23
	ValueAPSFrameCounter byte = 0x24
	// ValueForceTxAfterFailedCcaAttempts is written via setValue
	// (0x00AB), not setConfigurationValue, with a uint8 payload (#12).
	ValueForceTxAfterFailedCcaAttempts byte = 0x3A
	ValueForceTXAfterFailedCCAAttempts      = ValueForceTxAfterFailedCcaAttempts
)

// Security manager core key types (sl_zb_sec_man_key_type_t).
const (
	SecManKeyNone    byte = 0
	SecManKeyNetwork byte = 1
	SecManKeyTCLink  byte = 2
)

// EmberNetworkInitBitmask (uint16). EZSP v6+ networkInit takes this as the sole parameter.
const NetworkInitNoOptions uint16 = 0

// DefaultRadioTxPower is the form-network TX power in dBm (matches bellows).
const DefaultRadioTxPower byte = 8

// DefaultChannel is used when setup asks for "auto" (energy scan is later work).
const DefaultChannel byte = 25

// MinChannel / MaxChannel are 802.15.4 2.4 GHz Zigbee channels.
const (
	MinChannel byte = 11
	MaxChannel byte = 26
)

// ChannelMaskAll is bits 11–26 set (0x07FFF800).
const ChannelMaskAll uint32 = 0x07FFF800

// ZigBeeAlliance09 is the well-known default Trust Center link key (not a secret).
var ZigBeeAlliance09 = [16]byte{
	0x5A, 0x69, 0x67, 0x42, 0x65, 0x65, 0x41, 0x6C,
	0x6C, 0x69, 0x61, 0x6E, 0x63, 0x65, 0x30, 0x39,
}

// WildcardEUI64 matches any device; used to install ZigBeeAlliance09 for
// whichever device joins during a permit-join window.
var WildcardEUI64 = EUI64{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}

const (
	fcCommand  byte = 0x00
	fcResponse byte = 0x80
	fcOverflow byte = 0x01
	fcTrunc    byte = 0x02
	fcPending  byte = 0x04
	fcAsyncCB  byte = 0x10
	fcDirMask  byte = 0x80

	fcExtFormatV1 byte = 0x01

	legacyMinLen   = 3
	extendedMinLen = 5
)

// VersionInfo is the NCP's reply to the version command.
type VersionInfo struct {
	Protocol     uint8
	StackType    uint8
	StackVersion uint16
}

func (v VersionInfo) String() string {
	return fmt.Sprintf("EZSP v%d stackType=%d stack=0x%04x", v.Protocol, v.StackType, v.StackVersion)
}
