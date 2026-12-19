package ash

import (
	"errors"
	"fmt"
)

var (
	ErrCRC             = errors.New("ash: crc mismatch")
	ErrShort           = errors.New("ash: frame too short")
	ErrLong            = errors.New("ash: frame too long")
	ErrControl         = errors.New("ash: invalid control byte")
	ErrLength          = errors.New("ash: invalid length for frame type")
	ErrAckNum          = errors.New("ash: invalid ack number")
	ErrDataLen         = errors.New("ash: DATA payload must be 3–128 bytes")
	ErrDanglingEscape  = errors.New("ash: dangling escape at end of frame")
	ErrRSTACKTimeout   = errors.New("ash: no RSTACK (port held, wrong SLZB socket mode, or NCP unresponsive)")
	ErrRSTACKVersion   = errors.New("ash: incompatible ASH version in RSTACK")
	ErrNotConnected    = errors.New("ash: not connected")
	ErrClosed          = errors.New("ash: closed")
	ErrAckTimeouts     = errors.New("ash: exceeded consecutive ACK timeouts")
	ErrUnexpectedReset = errors.New("ash: unexpected RSTACK while connected")
)

// NCPError is an ERROR frame from the NCP (FAILED state).
type NCPError struct {
	Version byte
	Code    ResetCode
}

func (e *NCPError) Error() string {
	return fmt.Sprintf("ash: ncp error version=0x%02x code=0x%02x (%s)", e.Version, e.Code, e.Code)
}
