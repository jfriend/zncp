package ezsp

import (
	"context"
	"encoding/binary"
	"fmt"
	"time"
)

const defaultStackWait = 20 * time.Second

// Call sends an extended-header EZSP command and waits for the matching response.
func (c *Conn) Call(ctx context.Context, id uint16, params []byte) (Frame, error) {
	return c.call(ctx, id, params, true)
}

// GetEui64 returns the NCP IEEE address.
func (c *Conn) GetEui64(ctx context.Context) (EUI64, error) {
	f, err := c.Call(ctx, IDGetEui64, nil)
	if err != nil {
		return EUI64{}, err
	}
	if f.ID != IDGetEui64 {
		return EUI64{}, fmt.Errorf("%w: got 0x%04x", ErrUnexpectedID, f.ID)
	}
	return DecodeEUI64LE(f.Params)
}

// GetNodeId returns the 16-bit NWK address (0x0000 on a coordinator).
func (c *Conn) GetNodeId(ctx context.Context) (uint16, error) {
	f, err := c.Call(ctx, IDGetNodeId, nil)
	if err != nil {
		return 0, err
	}
	if len(f.Params) < 2 {
		return 0, ErrShort
	}
	return binary.LittleEndian.Uint16(f.Params), nil
}

// NetworkState returns EmberNetworkStatus.
func (c *Conn) NetworkState(ctx context.Context) (byte, error) {
	f, err := c.Call(ctx, IDNetworkState, nil)
	if err != nil {
		return 0, err
	}
	if len(f.Params) < 1 {
		return 0, ErrShort
	}
	return f.Params[0], nil
}

// NetworkInit resumes a network stored in NCP tokens (EZSP v6+ bitmask form).
func (c *Conn) NetworkInit(ctx context.Context) (byte, error) {
	w := c.addStackWaiter(EmberNetworkUp)
	defer c.removeStackWaiter(w)
	var p [2]byte
	binary.LittleEndian.PutUint16(p[:], NetworkInitNoOptions)
	f, err := c.Call(ctx, IDNetworkInit, p[:])
	if err != nil {
		return 0, err
	}
	if len(f.Params) < 1 {
		return 0, ErrShort
	}
	st := f.Params[0]
	if st == EmberSuccess {
		_ = c.waitRegistered(ctx, w, defaultStackWait)
	}
	return st, nil
}

// GetNetworkParameters returns node type and EmberNetworkParameters.
func (c *Conn) GetNetworkParameters(ctx context.Context) (nodeType byte, p NetworkParameters, err error) {
	f, err := c.Call(ctx, IDGetNetworkParameters, nil)
	if err != nil {
		return 0, NetworkParameters{}, err
	}
	if len(f.Params) < 1 {
		return 0, NetworkParameters{}, ErrShort
	}
	st := f.Params[0]
	if st != EmberSuccess {
		return 0, NetworkParameters{}, emberErr("getNetworkParameters", st)
	}
	if len(f.Params) < 2+networkParametersSize {
		return 0, NetworkParameters{}, ErrShort
	}
	nodeType = f.Params[1]
	p, err = DecodeNetworkParameters(f.Params[2:])
	return nodeType, p, err
}

// FormNetwork sends ezspFormNetwork and waits for stackStatusHandler NETWORK_UP.
func (c *Conn) FormNetwork(ctx context.Context, p NetworkParameters) error {
	if !ValidChannel(p.RadioChannel) {
		return fmt.Errorf("%w (%d)", ErrBadChannel, p.RadioChannel)
	}
	w := c.addStackWaiter(EmberNetworkUp)
	defer c.removeStackWaiter(w)
	f, err := c.Call(ctx, IDFormNetwork, EncodeNetworkParameters(p))
	if err != nil {
		return err
	}
	if len(f.Params) < 1 {
		return ErrShort
	}
	if f.Params[0] != EmberSuccess {
		return emberErr("formNetwork", f.Params[0])
	}
	return c.waitRegistered(ctx, w, defaultStackWait)
}

// LeaveNetwork tears down the current PAN and waits for NETWORK_DOWN.
func (c *Conn) LeaveNetwork(ctx context.Context) error {
	st, err := c.NetworkState(ctx)
	if err != nil {
		return err
	}
	if st == NetworkStatusNoNetwork {
		return nil
	}
	w := c.addStackWaiter(EmberNetworkDown)
	defer c.removeStackWaiter(w)
	f, err := c.Call(ctx, IDLeaveNetwork, nil)
	if err != nil {
		return err
	}
	if len(f.Params) < 1 {
		return ErrShort
	}
	if f.Params[0] != EmberSuccess && f.Params[0] != EmberNotJoined {
		return emberErr("leaveNetwork", f.Params[0])
	}
	if f.Params[0] == EmberSuccess {
		_ = c.waitRegistered(ctx, w, defaultStackWait)
	}
	return nil
}

func emberErr(op string, st byte) error {
	return fmt.Errorf("%w: %s ember status 0x%02x", ErrStatus, op, st)
}

func ezspErr(op string, st byte) error {
	return fmt.Errorf("%w: %s ezsp status 0x%02x", ErrStatus, op, st)
}

func slErr(op string, st uint32) error {
	return fmt.Errorf("%w: %s sl_status 0x%08x", ErrStatus, op, st)
}
