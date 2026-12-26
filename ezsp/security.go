package ezsp

import (
	"context"
	"encoding/binary"
	"fmt"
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

// EncodeSetValueParams marshals a setValue (0x00AB) request in EZSP v13
// frame format: valueId (uint8) followed by an LVBytes value (length
// uint8 + payload), matching bellows' setValue schema and the existing
// SetNWKFrameCounter encoding. For
// ValueForceTxAfterFailedCcaAttempts (0x3A), which bellows writes as
// uint8_t(1), the wire bytes are therefore [0x3A 0x01 0x01] (#12).
func EncodeSetValueParams(id byte, value []byte) []byte {
	p := make([]byte, 0, 2+len(value))
	p = append(p, id, byte(len(value)))
	return append(p, value...)
}

// SetValue writes an EZSP value id with an LVBytes payload.
func (c *Conn) SetValue(ctx context.Context, id byte, value []byte) error {
	if len(value) > 0xFF {
		return fmt.Errorf("ezsp: setValue 0x%02x payload too long (%d bytes)", id, len(value))
	}
	f, err := c.Call(ctx, IDSetValue, EncodeSetValueParams(id, value))
	if err != nil {
		return err
	}
	if len(f.Params) < 1 {
		return ErrShort
	}
	if f.Params[0] != EzspSuccess {
		return ezspErr("setValue", f.Params[0])
	}
	return nil
}

// GetValue reads an EZSP value id (status byte + LVBytes payload).
func (c *Conn) GetValue(ctx context.Context, id byte) ([]byte, error) {
	f, err := c.Call(ctx, IDGetValue, []byte{id})
	if err != nil {
		return nil, err
	}
	if len(f.Params) < 2 {
		return nil, ErrShort
	}
	if f.Params[0] != EzspSuccess {
		return nil, ezspErr("getValue", f.Params[0])
	}
	n := int(f.Params[1])
	if len(f.Params) < 2+n {
		return nil, ErrShort
	}
	return append([]byte(nil), f.Params[2:2+n]...), nil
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

// EncodeAddTransientLinkKeyParams marshals the legacy addTransientLinkKey
// request (EZSP < 13, frame 0x00AF): partner EUI64 (LE) + 16-byte key.
func EncodeAddTransientLinkKeyParams(eui EUI64, key [16]byte) []byte {
	out := EncodeEUI64LE(eui)
	return append(out, key[:]...)
}

// EncodeImportTransientKeyParams marshals secManImportTransientKey
// (frame 0x0111): partner EUI64 (LE) + 16-byte key, plus a trailing
// flags byte on EZSP versions below 14. The flags parameter was removed
// in EZSP v14 (UG600 lists only eui64 + plaintext_key); sending it at
// v14+ or omitting it below installs a key parsed from the wrong bytes
// while the NCP still answers OK (#8).
func EncodeImportTransientKeyParams(protocol uint8, eui EUI64, key [16]byte, flags byte) []byte {
	out := EncodeAddTransientLinkKeyParams(eui, key)
	if protocol < 14 {
		out = append(out, flags)
	}
	return out
}

// AddTransientLinkKey installs a transient link key for eui (which may be
// WildcardEUI64) using the frame appropriate for the negotiated EZSP
// version: legacy addTransientLinkKey (0x00AF, EmberStatus response)
// below v13, secManImportTransientKey (0x0111, sl_status response) on
// v13+, with the v14 flags difference handled by
// EncodeImportTransientKeyParams. This mirrors zigbee-herdsman's
// preJoining routing (ZigBeeAlliance09 for FF:FF:… during join windows).
func (c *Conn) AddTransientLinkKey(ctx context.Context, eui EUI64, key [16]byte) error {
	protocol := c.Version().Protocol
	if protocol < 13 {
		f, err := c.Call(ctx, IDAddTransientLinkKey, EncodeAddTransientLinkKeyParams(eui, key))
		if err != nil {
			return err
		}
		if len(f.Params) < 1 {
			return ErrShort
		}
		if f.Params[0] != EmberSuccess {
			return emberErr("addTransientLinkKey", f.Params[0])
		}
		return nil
	}
	return c.importTransientKey(ctx, eui, key, 0)
}

// ImportTransientKey installs a transient link key via
// secManImportTransientKey (0x0111), sending the flags byte only below
// EZSP v14. AddTransientLinkKey picks this automatically on v13+;
// ImportTransientKey is exported for callers that must control flags.
func (c *Conn) ImportTransientKey(ctx context.Context, eui EUI64, key [16]byte, flags byte) error {
	return c.importTransientKey(ctx, eui, key, flags)
}

func (c *Conn) importTransientKey(ctx context.Context, eui EUI64, key [16]byte, flags byte) error {
	f, err := c.Call(ctx, IDImportTransientKey, EncodeImportTransientKeyParams(c.Version().Protocol, eui, key, flags))
	if err != nil {
		return err
	}
	// Response is sl_status_t (uint32 LE) per UG100/UG600 and bellows.
	// Tolerate a single-byte EmberStatus reply from firmware that
	// follows the older zigbee-herdsman schema: OK is 0 either way.
	if len(f.Params) >= 4 {
		if st := binary.LittleEndian.Uint32(f.Params[:4]); st != SLStatusOK {
			return slErr("importTransientKey", st)
		}
		return nil
	}
	if len(f.Params) < 1 {
		return ErrShort
	}
	if f.Params[0] != EmberSuccess {
		return emberErr("importTransientKey", f.Params[0])
	}
	return nil
}

// ClearTransientLinkKeys removes all transient link keys
// (clearTransientLinkKeys, 0x006B; no request or response parameters).
func (c *Conn) ClearTransientLinkKeys(ctx context.Context) error {
	_, err := c.Call(ctx, IDClearTransientLinkKeys, nil)
	return err
}
