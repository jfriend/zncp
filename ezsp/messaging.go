package ezsp

import (
	"context"
	"encoding/binary"
	"fmt"
)

// Additional frame IDs for messaging / TC / config (UG100).
const (
	IDPermitJoining              uint16 = 0x0022
	IDChildJoinHandler           uint16 = 0x0023
	IDTrustCenterJoinHandler     uint16 = 0x0024
	IDSendUnicast                uint16 = 0x0034
	IDSendBroadcast              uint16 = 0x0036
	IDSendMulticast              uint16 = 0x0038
	IDMessageSentHandler         uint16 = 0x003F
	IDIncomingMessageHandler     uint16 = 0x0045
	IDIncomingRouteRecordHandler uint16 = 0x0059
	IDGetChildData               uint16 = 0x004A
	IDSetConfigurationValue      uint16 = 0x0053
	IDGetConfigurationValue      uint16 = 0x0052
	IDSetPolicy                  uint16 = 0x0055
	IDGetPolicy                  uint16 = 0x0056
	IDLookupEUI64ByNodeId        uint16 = 0x0061
	IDLookupNodeIdByEUI64        uint16 = 0x0060
	IDAddEndpoint                uint16 = 0x0002
	IDSetManufacturerCode        uint16 = 0x0015
	IDClearKeyTable              uint16 = 0x00B1
	IDAddTransientLinkKey        uint16 = 0x00AF
	IDClearTransientLinkKeys     uint16 = 0x006B
	IDImportTransientKey         uint16 = 0x0111
)

// EzspConfigId values (UG100/bellows EzspConfigId). Several IDs were
// previously mislabeled in zncp (#12): 0x12 is the indirect transmission
// timeout, not the binding table (0x04), and 0x1C is the fragment window
// size, not an end-device bind timeout (0x21). 0x03 is the APS unicast
// message count, not a table size.
const (
	ConfigPacketBufferCount                  byte = 0x01
	ConfigPacketBufferHeapSize                    = ConfigPacketBufferCount // herdsman alias
	ConfigAPSUnicastMessageCount             byte = 0x03
	ConfigBindingTableSize                   byte = 0x04
	ConfigAddressTableSize                   byte = 0x05
	ConfigMulticastTableSize                 byte = 0x06
	ConfigStackProfile                       byte = 0x0C
	ConfigSecurityLevel                      byte = 0x0D
	ConfigMaxHops                            byte = 0x10
	ConfigMaxEndDeviceChildren               byte = 0x11
	ConfigIndirectTransmissionTimeout        byte = 0x12
	ConfigEndDevicePollTimeout               byte = 0x13
	ConfigTrustCenterAddressCacheSize        byte = 0x19
	ConfigTCAddressCacheSize                      = ConfigTrustCenterAddressCacheSize
	ConfigSourceRouteTableSize               byte = 0x1A
	ConfigFragmentWindowSize                 byte = 0x1C
	ConfigKeyTableSize                       byte = 0x1E
	ConfigEndDeviceBindTimeout               byte = 0x21
	ConfigPANIDConflictReportThreshold       byte = 0x22
	ConfigPanIDConflictReportThreshold            = ConfigPANIDConflictReportThreshold
	ConfigApplicationZDOFlags                byte = 0x2A
	ConfigSupportedNetworks                  byte = 0x2D
	ConfigTransientKeyTimeoutS               byte = 0x36
	ConfigTCRejoinsUsingWellKnownKeyTimeoutS byte = 0x38
)

// Stack profile and security level values written by the pre-network
// stack configuration (#12): Zigbee Pro with Zigbee 3.0 security.
const (
	StackProfileZigbeePro byte = 2
	SecurityLevelZ3       byte = 5
)

// EzspPolicyId subset (UG100 Table 3.1 / UG600 §3.1).
//
// PolicyTrustCenter (0x00, EZSP_TRUST_CENTER_POLICY) is the policy that
// decides whether joins are allowed. 0x07 is
// EZSP_PACKET_VALIDATE_LIBRARY_POLICY, not a trust-center decision; an
// earlier zncp build misnamed 0x07 PolicyTrustCenterDecision and sent the
// trust-center bitmask to it, so joins stayed denied (#8).
const (
	PolicyTrustCenter     byte = 0x00
	PolicyBindingMod      byte = 0x01
	PolicyUnicastReplies  byte = 0x02
	PolicyPollHandler     byte = 0x03
	PolicyMessageContents byte = 0x04
	PolicyTCKeyRequest    byte = 0x05
	PolicyAppKeyRequest   byte = 0x06
	PolicyPacketValidate  byte = 0x07
	PolicyZLL             byte = 0x08
	PolicyTCRejoinsWKK    byte = 0x09
)

// Trust-center policy decision bitmask (EzspDecisionBitmask). On the wire
// setPolicy carries an EzspDecisionId (uint8); for PolicyTrustCenter the
// NCP extracts this bitmask from that byte (all bits fit in the low byte).
const (
	DecisionAllowJoins            uint16 = 0x0001
	DecisionAllowUnsecuredRejoin  uint16 = 0x0002
	DecisionSendKeyInClear        uint16 = 0x0004 // unused; we prefer encrypted
	DecisionIgnoreUnsecuredRejoin uint16 = 0x0008
	DecisionJoinsUseInstallCode   uint16 = 0x0010
	DecisionDeferJoins            uint16 = 0x0020
)

// EzspDecisionId values for the non-bitmask policies. These are the exact
// bytes sent in setPolicy; e.g. PolicyTCKeyRequest takes 0x50–0x52, not
// small integers.
const (
	DecisionDenyTCKeyRequests                uint16 = 0x50
	DecisionAllowTCKeyRequestsAndSendCurrent uint16 = 0x51
	DecisionAllowTCKeyRequestAndGenerateNew  uint16 = 0x52
	DecisionDenyAppKeyRequests               uint16 = 0x60
	DecisionAllowAppKeyRequests              uint16 = 0x61
	DecisionMessageTagOnlyInCallback         uint16 = 0x40
	DecisionMessageTagAndContentsInCallback  uint16 = 0x41
)

// PermitJoining opens the NCP for MAC association for duration seconds (0 = off, 255 ≈ forever).
func (c *Conn) PermitJoining(ctx context.Context, duration byte) error {
	f, err := c.Call(ctx, IDPermitJoining, []byte{duration})
	if err != nil {
		return err
	}
	if len(f.Params) < 1 {
		return ErrShort
	}
	if f.Params[0] != EmberSuccess {
		return emberErr("permitJoining", f.Params[0])
	}
	return nil
}

// SetConfigurationValue writes an EZSP config id.
func (c *Conn) SetConfigurationValue(ctx context.Context, id byte, value uint16) error {
	var p [3]byte
	p[0] = id
	binary.LittleEndian.PutUint16(p[1:], value)
	f, err := c.Call(ctx, IDSetConfigurationValue, p[:])
	if err != nil {
		return err
	}
	if len(f.Params) < 1 || f.Params[0] != EzspSuccess {
		if len(f.Params) < 1 {
			return ErrShort
		}
		return ezspErr("setConfigurationValue", f.Params[0])
	}
	return nil
}

// GetConfigurationValue reads an EZSP config id.
func (c *Conn) GetConfigurationValue(ctx context.Context, id byte) (uint16, error) {
	f, err := c.Call(ctx, IDGetConfigurationValue, []byte{id})
	if err != nil {
		return 0, err
	}
	if len(f.Params) < 3 {
		return 0, ErrShort
	}
	if f.Params[0] != EzspSuccess {
		return 0, ezspErr("getConfigurationValue", f.Params[0])
	}
	return binary.LittleEndian.Uint16(f.Params[1:3]), nil
}

// EncodeSetPolicyParams marshals a setPolicy request for the negotiated
// protocol version: policyId (uint8) followed by the decision as a single
// EzspDecisionId byte.
//
// The decision is one byte on the wire at every EZSP version UG100/UG600
// define (v9 through the latest): EzspDecisionId is uint8_t, and for
// EZSP_TRUST_CENTER_POLICY that byte carries the EzspDecisionBitmask
// (itself a uint16_t in SDK headers, but always serialized in the low
// byte — bellows EzspDecisionBitmask is a bitmap8 for this reason). All
// decision values zncp sends (TC bitmask ≤0x20, TC-key-request 0x50–0x52,
// message-contents 0x40/0x41) fit in one byte; a decision above 0xFF is
// rejected rather than silently truncated or sent as a spurious
// two-byte bitmask the NCP never asked for (#8).
func EncodeSetPolicyParams(protocol uint8, id byte, decision uint16) ([]byte, error) {
	_ = protocol // wire width does not change across versions; see above
	if decision > 0xFF {
		return nil, fmt.Errorf("ezsp: setPolicy decision 0x%04x does not fit in EzspDecisionId (uint8)", decision)
	}
	return []byte{id, byte(decision)}, nil
}

// SetPolicy writes an EZSP policy. The response status is an EzspStatus
// byte before EZSP v14 and an sl_status_t (uint32) from v14 on (UG600).
func (c *Conn) SetPolicy(ctx context.Context, id byte, decision uint16) error {
	p, err := EncodeSetPolicyParams(c.Version().Protocol, id, decision)
	if err != nil {
		return err
	}
	f, err := c.Call(ctx, IDSetPolicy, p)
	if err != nil {
		return err
	}
	return policyStatus(c.Version().Protocol, "setPolicy", f.Params)
}

func policyStatus(protocol uint8, op string, p []byte) error {
	if protocol >= 14 {
		if len(p) < 4 {
			return ErrShort
		}
		if st := binary.LittleEndian.Uint32(p[:4]); st != SLStatusOK {
			return slErr(op, st)
		}
		return nil
	}
	if len(p) < 1 {
		return ErrShort
	}
	if p[0] != EzspSuccess {
		return ezspErr(op, p[0])
	}
	return nil
}

// AddEndpoint registers a local HA application endpoint on the NCP.
func (c *Conn) AddEndpoint(ctx context.Context, endpoint byte, profileID, deviceID uint16, appFlags byte, inClusters, outClusters []uint16) error {
	p := []byte{endpoint}
	p = binary.LittleEndian.AppendUint16(p, profileID)
	p = binary.LittleEndian.AppendUint16(p, deviceID)
	p = append(p, appFlags, byte(len(inClusters)), byte(len(outClusters)))
	for _, id := range inClusters {
		p = binary.LittleEndian.AppendUint16(p, id)
	}
	for _, id := range outClusters {
		p = binary.LittleEndian.AppendUint16(p, id)
	}
	f, err := c.Call(ctx, IDAddEndpoint, p)
	if err != nil {
		return err
	}
	if len(f.Params) < 1 {
		return ErrShort
	}
	// addEndpoint returns an EzspStatus (UG100), not an EmberStatus:
	// 0x38 once NETWORK_UP, 0x36 for a duplicate endpoint.
	if f.Params[0] != EzspSuccess {
		return ezspErr("addEndpoint", f.Params[0])
	}
	return nil
}

// SendUnicast sends an APS unicast (EZSP v13 layout: messageTag is uint8).
func (c *Conn) SendUnicast(ctx context.Context, dest uint16, aps APSFrame, tag byte, msg []byte) (seq byte, err error) {
	lv, err := EncodeLVBytes(msg)
	if err != nil {
		return 0, err
	}
	p := []byte{OutDirect}
	p = binary.LittleEndian.AppendUint16(p, dest)
	p = append(p, EncodeAPSFrame(aps)...)
	p = append(p, tag)
	p = append(p, lv...)
	f, err := c.Call(ctx, IDSendUnicast, p)
	if err != nil {
		return 0, err
	}
	if len(f.Params) < 2 {
		return 0, ErrShort
	}
	if f.Params[0] != EmberSuccess {
		return 0, emberErr("sendUnicast", f.Params[0])
	}
	return f.Params[1], nil
}

// SendBroadcast sends an APS broadcast (EZSP v13 layout).
func (c *Conn) SendBroadcast(ctx context.Context, dest uint16, aps APSFrame, radius, tag byte, msg []byte) (seq byte, err error) {
	lv, err := EncodeLVBytes(msg)
	if err != nil {
		return 0, err
	}
	p := binary.LittleEndian.AppendUint16(nil, dest)
	p = append(p, EncodeAPSFrame(aps)...)
	p = append(p, radius, tag)
	p = append(p, lv...)
	f, err := c.Call(ctx, IDSendBroadcast, p)
	if err != nil {
		return 0, err
	}
	if len(f.Params) < 2 {
		return 0, ErrShort
	}
	if f.Params[0] != EmberSuccess {
		return 0, emberErr("sendBroadcast", f.Params[0])
	}
	return f.Params[1], nil
}

// LookupNodeIdByEUI64 resolves a short address.
func (c *Conn) LookupNodeIdByEUI64(ctx context.Context, e EUI64) (uint16, error) {
	f, err := c.Call(ctx, IDLookupNodeIdByEUI64, EncodeEUI64LE(e))
	if err != nil {
		return 0, err
	}
	if len(f.Params) < 2 {
		return 0, ErrShort
	}
	nwk := binary.LittleEndian.Uint16(f.Params[:2])
	if nwk == 0xFFFF {
		return 0, fmt.Errorf("%w: unknown EUI64 %s", ErrNotFound, e)
	}
	return nwk, nil
}

// NextAPSSequence returns the next host-side APS sequence number.
func (c *Conn) NextAPSSequence() byte {
	return c.nextAPSSequence()
}

// LookupEUI64ByNodeId resolves an IEEE address.
func (c *Conn) LookupEUI64ByNodeId(ctx context.Context, nwk uint16) (EUI64, error) {
	var p [2]byte
	binary.LittleEndian.PutUint16(p[:], nwk)
	f, err := c.Call(ctx, IDLookupEUI64ByNodeId, p[:])
	if err != nil {
		return EUI64{}, err
	}
	if len(f.Params) < 1+8 {
		return EUI64{}, ErrShort
	}
	if f.Params[0] != EmberSuccess {
		return EUI64{}, emberErr("lookupEui64ByNodeId", f.Params[0])
	}
	return DecodeEUI64LE(f.Params[1:9])
}

// GetChildData reads one child table entry.
func (c *Conn) GetChildData(ctx context.Context, index byte) (nwk uint16, eui EUI64, nodeType byte, err error) {
	f, err := c.Call(ctx, IDGetChildData, []byte{index})
	if err != nil {
		return 0, EUI64{}, 0, err
	}
	if len(f.Params) < 1+2+8+1 {
		return 0, EUI64{}, 0, ErrShort
	}
	if f.Params[0] != EmberSuccess {
		return 0, EUI64{}, 0, emberErr("getChildData", f.Params[0])
	}
	nwk = binary.LittleEndian.Uint16(f.Params[1:3])
	eui, err = DecodeEUI64LE(f.Params[3:11])
	if err != nil {
		return 0, EUI64{}, 0, err
	}
	return nwk, eui, f.Params[11], nil
}

// ClearKeyTable erases APS link keys.
func (c *Conn) ClearKeyTable(ctx context.Context) error {
	f, err := c.Call(ctx, IDClearKeyTable, nil)
	if err != nil {
		return err
	}
	if len(f.Params) < 1 {
		return ErrShort
	}
	if f.Params[0] != EmberSuccess {
		return emberErr("clearKeyTable", f.Params[0])
	}
	return nil
}

// nextAPSSequence returns a host-side APS sequence number.
func (c *Conn) nextAPSSequence() byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.apsSeq++
	return c.apsSeq
}

// stackWaiter is registered by WaitStackStatus so FormNetwork does not
// exclusively drain Callbacks().
type stackWaiter struct {
	want byte
	ch   chan struct{}
}

func (c *Conn) addStackWaiter(want byte) *stackWaiter {
	w := &stackWaiter{want: want, ch: make(chan struct{}, 1)}
	c.mu.Lock()
	c.stackWaiters = append(c.stackWaiters, w)
	c.mu.Unlock()
	return w
}

func (c *Conn) removeStackWaiter(w *stackWaiter) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.stackWaiters[:0]
	for _, x := range c.stackWaiters {
		if x != w {
			out = append(out, x)
		}
	}
	c.stackWaiters = out
}

func (c *Conn) notifyStackWaiters(st byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.stackWaiters[:0]
	for _, w := range c.stackWaiters {
		if w.want == st {
			select {
			case w.ch <- struct{}{}:
			default:
			}
			continue
		}
		out = append(out, w)
	}
	c.stackWaiters = out
}
