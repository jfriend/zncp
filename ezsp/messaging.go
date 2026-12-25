package ezsp

import (
	"context"
	"encoding/binary"
	"fmt"
)

// Additional frame IDs for messaging / TC / config (UG100).
const (
	IDPermitJoining          uint16 = 0x0022
	IDChildJoinHandler       uint16 = 0x0023
	IDSendUnicast            uint16 = 0x0034
	IDSendBroadcast          uint16 = 0x0036
	IDSendMulticast          uint16 = 0x0038
	IDMessageSentHandler     uint16 = 0x003F
	IDIncomingMessageHandler uint16 = 0x0045
	IDGetChildData           uint16 = 0x004A
	IDSetConfigurationValue  uint16 = 0x0053
	IDGetConfigurationValue  uint16 = 0x0052
	IDSetPolicy              uint16 = 0x0055
	IDGetPolicy              uint16 = 0x0056
	IDLookupEUI64ByNodeId    uint16 = 0x0061
	IDLookupNodeIdByEUI64    uint16 = 0x0060
	IDAddEndpoint            uint16 = 0x0002
	IDSetManufacturerCode    uint16 = 0x0015
	IDClearKeyTable          uint16 = 0x00B1
	IDImportTransientKey     uint16 = 0x0111
)

// EzspConfigId subset.
const (
	ConfigPacketBufferCount       byte = 0x01
	ConfigAPSUnicastTableSize     byte = 0x03
	ConfigSourceRouteTableSize    byte = 0x1A
	ConfigKeyTableSize            byte = 0x1E
	ConfigTCAddressCacheSize      byte = 0x19
	ConfigEndDeviceBindingTimeout byte = 0x1C
	ConfigBindingTableSize        byte = 0x12
)

// EzspPolicyId subset.
const (
	PolicyTrustCenter        byte = 0x00
	PolicyBindingMod         byte = 0x01
	PolicyUnicastReplies     byte = 0x02
	PolicyPollHandler        byte = 0x03
	PolicyMessageContents    byte = 0x04
	PolicyTCKeyRequest       byte = 0x05
	PolicyAppKeyRequest      byte = 0x06
	PolicyTrustCenterDecision byte = 0x07
)

// Trust center decision policy: allow joins with standard TC behavior.
const (
	DecisionAllowJoins           uint16 = 0x0001
	DecisionAllowUnsecuredRejoin uint16 = 0x0002
	DecisionSendKeyInClear       uint16 = 0x0004 // unused; we prefer encrypted
	DecisionIgnoreUnsecuredRejoin uint16 = 0x0008
	DecisionJoinsUseInstallCode  uint16 = 0x0010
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

// SetPolicy writes an EZSP policy.
func (c *Conn) SetPolicy(ctx context.Context, id byte, decision uint16) error {
	var p [3]byte
	p[0] = id
	binary.LittleEndian.PutUint16(p[1:], decision)
	f, err := c.Call(ctx, IDSetPolicy, p[:])
	if err != nil {
		return err
	}
	if len(f.Params) < 1 || f.Params[0] != EzspSuccess {
		if len(f.Params) < 1 {
			return ErrShort
		}
		return ezspErr("setPolicy", f.Params[0])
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
