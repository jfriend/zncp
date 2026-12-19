package ezsp

import (
	"context"
	"encoding/binary"
)

// SetInitialSecurityState configures keys used on the next form/join.
func (c *Conn) SetInitialSecurityState(ctx context.Context, s InitialSecurityState) error {
	f, err := c.Call(ctx, IDSetInitialSecurity, EncodeInitialSecurity(s))
	if err != nil {
		return err
	}
	if len(f.Params) < 1 {
		return ErrShort
	}
	if f.Params[0] != EmberSuccess {
		return emberErr("setInitialSecurityState", f.Params[0])
	}
	return nil
}

// TokenFactoryReset clears NVM3 tokens (destructive).
func (c *Conn) TokenFactoryReset(ctx context.Context, excludeOutgoingFC, excludeBootCounter bool) error {
	p := []byte{boolByte(excludeOutgoingFC), boolByte(excludeBootCounter)}
	_, err := c.Call(ctx, IDTokenFactoryReset, p)
	return err
}

func boolByte(v bool) byte {
	if v {
		return 1
	}
	return 0
}

// ExportKey returns a 16-byte key for the given security-manager context.
func (c *Conn) ExportKey(ctx context.Context, ctxn SecManContext) (key [16]byte, err error) {
	f, err := c.Call(ctx, IDSecManExportKey, EncodeSecManContext(ctxn))
	if err != nil {
		return key, err
	}
	if len(f.Params) < 16+4 {
		return key, ErrShort
	}
	copy(key[:], f.Params[:16])
	st := binary.LittleEndian.Uint32(f.Params[16:20])
	if st != SLStatusOK {
		return key, slErr("exportKey", st)
	}
	return key, nil
}

// ImportKey writes a 16-byte key into the security manager.
func (c *Conn) ImportKey(ctx context.Context, ctxn SecManContext, key [16]byte) error {
	p := append(EncodeSecManContext(ctxn), key[:]...)
	f, err := c.Call(ctx, IDSecManImportKey, p)
	if err != nil {
		return err
	}
	if len(f.Params) < 4 {
		return ErrShort
	}
	st := binary.LittleEndian.Uint32(f.Params[:4])
	if st != SLStatusOK {
		return slErr("importKey", st)
	}
	return nil
}

// GetNetworkKeyInfo returns sequence and frame-counter metadata for the NWK key.
func (c *Conn) GetNetworkKeyInfo(ctx context.Context) (NetworkKeyInfo, error) {
	f, err := c.Call(ctx, IDSecManGetNetworkKeyInfo, nil)
	if err != nil {
		return NetworkKeyInfo{}, err
	}
	if len(f.Params) < 4+networkKeyInfoSize {
		return NetworkKeyInfo{}, ErrShort
	}
	st := binary.LittleEndian.Uint32(f.Params[:4])
	if st != SLStatusOK {
		return NetworkKeyInfo{}, slErr("getNetworkKeyInfo", st)
	}
	return DecodeNetworkKeyInfo(f.Params[4:])
}

// SetNWKFrameCounter writes EZSP_VALUE_NWK_FRAME_COUNTER. Must be called while
// the NCP has no active network (before form).
func (c *Conn) SetNWKFrameCounter(ctx context.Context, n uint32) error {
	var val [4]byte
	binary.LittleEndian.PutUint32(val[:], n)
	p := []byte{ValueNWKFrameCounter, byte(len(val))}
	p = append(p, val[:]...)
	f, err := c.Call(ctx, IDSetValue, p)
	if err != nil {
		return err
	}
	if len(f.Params) < 1 {
		return ErrShort
	}
	if f.Params[0] != EzspSuccess {
		return ezspErr("setValue(NWK_FRAME_COUNTER)", f.Params[0])
	}
	return nil
}

// GetNWKFrameCounter reads EZSP_VALUE_NWK_FRAME_COUNTER.
func (c *Conn) GetNWKFrameCounter(ctx context.Context) (uint32, error) {
	f, err := c.Call(ctx, IDGetValue, []byte{ValueNWKFrameCounter})
	if err != nil {
		return 0, err
	}
	if len(f.Params) < 2 {
		return 0, ErrShort
	}
	if f.Params[0] != EzspSuccess {
		return 0, ezspErr("getValue(NWK_FRAME_COUNTER)", f.Params[0])
	}
	n := int(f.Params[1])
	if len(f.Params) < 2+n || n < 4 {
		return 0, ErrShort
	}
	return binary.LittleEndian.Uint32(f.Params[2:6]), nil
}

// ExportNetworkKey is exportKey(NETWORK) plus getNetworkKeyInfo.
func (c *Conn) ExportNetworkKey(ctx context.Context) (key [16]byte, info NetworkKeyInfo, err error) {
	key, err = c.ExportKey(ctx, NetworkKeyContext())
	if err != nil {
		return key, info, err
	}
	info, err = c.GetNetworkKeyInfo(ctx)
	if err != nil {
		return key, info, err
	}
	if !info.NetworkKeySet {
		return key, info, ErrNoNetwork
	}
	return key, info, nil
}

// ExportTCLinkKey exports the Trust Center link key (hashed TCLK on Z3).
func (c *Conn) ExportTCLinkKey(ctx context.Context) ([16]byte, error) {
	return c.ExportKey(ctx, TCLinkKeyContext())
}
